package install

// systemd.go renders the hardened service unit.
//
// The directive list is not decoration. The agent executes code a control
// plane sends it, which is the definition of a process you assume will one day
// run something you did not intend. The unit's job is to make that day boring:
// the process cannot gain privilege (NoNewPrivileges, empty
// CapabilityBoundingSet), cannot write outside its own state directory
// (ProtectSystem=strict), cannot see other users' data (ProtectHome,
// ProtectProc=invisible), and cannot reach the kernel's tuning surfaces at all.
//
// The one relaxation the installer makes lives in a separate file, the
// packet-filter drop-in beside the unit (Task 20352): CAP_NET_ADMIN and netlink
// sockets, which installing a sandbox's firewall takes. Keeping it out of the
// unit means the unit is the same with or without it, an upgrade can add or
// remove it without the enrollment bundle a full re-render needs, and an
// operator can see and delete the whole grant as one file.
//
// The syscall filter allows the three Landlock calls, which @system-service
// does not: the agent builds a payload's confinement with them, and a unit
// that denies them makes it refuse every payload the hub asks it to confine.
// A device whose unit predates that line gets it from hostsandbox.go's
// drop-in, written by an upgrade.
//
// Everything is emitted in a fixed order so two installs of the same spec
// produce byte-identical units — a config-management system that re-renders
// the unit on every run must not restart the fleet because a map iterated
// differently.

import (
	"fmt"
	"path/filepath"
	"strings"
)

// hardening is the security block, in the order it appears in the unit.
//
// It is a table rather than a heredoc so the reasoning stays attached to the
// directive, and so a future relaxation is a line removed rather than a
// string edited.
var hardening = []struct{ directive, why string }{
	{"NoNewPrivileges=yes",
		"a harness that finds a setuid binary still cannot use it"},
	{"CapabilityBoundingSet=",
		"an empty set, so no capability can be regained; the packet-filter drop-in adds exactly one"},
	{"AmbientCapabilities=",
		"and none are handed to it at exec"},
	{"ProtectSystem=strict",
		"the entire filesystem is read-only except StateDirectory below"},
	{"ProtectHome=yes",
		"/home, /root and /run/user are invisible — the device's user data is not the agent's business"},
	{"PrivateTmp=yes",
		"a private /tmp, so a workload cannot read another service's scratch files"},
	{"PrivateDevices=yes",
		"only the pseudo-devices; no raw disks, no /dev/kvm"},
	{"ProtectProc=invisible",
		"other users' processes are not listed, so a workload cannot read their argv"},
	{"ProcSubset=pid",
		"and the kernel's /proc tunables are not there to be read either"},
	{"ProtectKernelTunables=yes", ""},
	{"ProtectKernelModules=yes", ""},
	{"ProtectKernelLogs=yes", ""},
	{"ProtectControlGroups=yes", ""},
	{"ProtectClock=yes", ""},
	{"ProtectHostname=yes", ""},
	// systemd names namespace types "user"/"mnt"/…, not by their CLONE_
	// constants; the constant form parses as garbage and is silently ignored,
	// which is the worst possible failure mode for a hardening directive.
	// TestGeneratedUnitPassesSystemdAnalyze is what caught it.
	{"RestrictNamespaces=~user",
		"no user namespaces: the usual first step out of a confined service"},
	{"RestrictRealtime=yes", ""},
	{"RestrictSUIDSGID=yes",
		"a workload cannot create a setuid file to escalate through later"},
	{"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
		"IP and local sockets; no AF_PACKET, and AF_NETLINK only through the packet-filter drop-in"},
	{"LockPersonality=yes", ""},
	{"SystemCallArchitectures=native", ""},
	{"SystemCallFilter=@system-service",
		"the standard service syscall set; @privileged and @obsolete are not in it"},
	{"SystemCallFilter=" + landlockSyscalls,
		"and the three calls that build a Landlock ruleset, which @system-service leaves out (they are\n" +
			"# systemd's @sandbox set). The agent needs them to keep a host payload to its own project; without\n" +
			"# them it refuses every such payload. They can only take rights away from what the agent starts"},
	{"SystemCallErrorNumber=EPERM",
		"a blocked call fails the operation rather than killing the process, so the failure is legible in the logs"},
	{"UMask=0077",
		"anything the agent writes is private by default, including the credential it receives at enrollment"},
}

// relaxationNote is emitted as a comment so an operator whose device runs
// container workloads through the agent knows which lines stand in the way,
// instead of discovering the constraint as an unexplained runtime failure.
//
// It used to name two directives, and two is not enough. A rootless podman
// under this unit fails long before it reaches a device or a nested mount: it
// re-execs itself into a user namespace (RestrictNamespaces=~user), and then
// maps its subuid range with newuidmap(1), a setuid-root helper that
// NoNewPrivileges=yes neuters and the empty CapabilityBoundingSet clips. An
// operator who dropped the two documented lines got "newuidmap: write to
// uid_map failed" and no indication which of the remaining twenty directives
// to try next.
//
// Since Task 20554 the installer makes that relaxation itself, measured line
// by line, in the drop-in podman.go renders — on a device with podman, or when
// asked — so the note says where it is rather than prescribing one.
const relaxationNote = `# If this device runs CONTAINER workloads through the agent with rootless
# podman, several of these stand in the way: user namespaces
# (RestrictNamespaces=~user), the setuid newuidmap(1)/newgidmap(1) that map its
# subordinate IDs (NoNewPrivileges=yes, the empty CapabilityBoundingSet), the
# devices and cgroup it needs (PrivateDevices=yes, ProtectControlGroups=yes),
# and the rest. ` + "`cloop executor agent install`" + ` relaxes exactly those
# in a drop-in of its own when podman is installed, or with --podman, and the
# agent then restricts what it runs on the host itself (no_new_privs, no user
# namespaces, each payload kept to its project); the drop-in says why for each
# line. Edits belong in a drop-in, not here (this file is
# overwritten on re-install).
# A rootful daemon needs none of this: add the service user to the engine's
# socket group (docker: usermod -aG docker, and set the executor's engine to
# docker) and the client here is a thin socket client, with the daemon doing
# the namespace work. The trade is that the socket is root-equivalent.
# The agent tests each engine before advertising it, so the Executors panel
# reports what is still blocking rather than failing at dispatch. Leave the
# rest.`

// ContainerWorkloadRelaxation names, for an operator reading a diagnostic
// rather than the unit, why a hardened agent cannot drive a rootless engine.
//
// It lives here because the directives it names are the ones SystemdUnit
// writes a few lines up: the agent's engine probe quotes this constant, so the
// remedy an operator is given cannot drift from the unit it is about. The
// first way out is the one command that relaxes them (Task 20554), with the
// operator's own unit and account filled in; the engine's own error, which the
// probe reports beside this, says what remains after it.
const ContainerWorkloadRelaxation = "the agent's service unit is hardened against exactly this: " +
	"RestrictNamespaces=~user denies the user namespace a rootless engine re-execs into, and " +
	"NoNewPrivileges=yes with an empty CapabilityBoundingSet stops newuidmap(1) mapping its subuid " +
	"range. Three ways out: on the device, `sudo %[3]s` relaxes %[1]s for rootless podman in a " +
	"drop-in that says why for each line, and gives %[2]s subordinate IDs to map; or point this " +
	"executor at a rootful daemon instead (`usermod -aG docker %[2]s` and set this executor's engine " +
	"to docker — the client is a thin socket client and needs none of the above, at the cost of a " +
	"root-equivalent socket); or leave it on host mode, which needs none of it either. Re-probe from " +
	"this panel afterwards"

// ContainerWorkloadRelaxationFor renders ContainerWorkloadRelaxation for a
// named service and service user, so the sentence an operator reads carries
// the unit they have to edit and the account they have to grant, rather than
// placeholders they have to resolve themselves.
func ContainerWorkloadRelaxationFor(service, user string) string {
	service = strings.TrimSpace(service)
	grant := PodmanGrantProcedure
	if name := strings.TrimSuffix(service, ".service"); name != "" && name != DefaultServiceName {
		grant += " --service-name " + name
	}
	if service == "" {
		service = "<service>"
	}
	user = strings.TrimSpace(user)
	if user == "" {
		user = "<service-user>"
	}
	return fmt.Sprintf(ContainerWorkloadRelaxation, service, user, grant)
}

// SystemdUnit renders the service unit for spec s.
//
// s is expected to have been through Normalize; BuildPlan is the supported
// entry point and does that for you.
func SystemdUnit(s Spec) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# %s — generated by `cloop executor agent install`.\n", s.UnitFileName())
	b.WriteString("#\n")
	b.WriteString("# The enrollment token is NOT in this file. It lives at\n")
	fmt.Fprintf(&b, "#   %s (mode 0600, owned by %s)\n", s.CredentialsFile, s.User)
	b.WriteString("# and reaches the agent as a path, because a unit file is world-readable\n")
	b.WriteString("# and `systemctl show` prints ExecStart to anyone who asks.\n")
	b.WriteString("#\n")
	b.WriteString("# Re-running the installer overwrites this file. Edits belong in a drop-in:\n")
	fmt.Fprintf(&b, "#   %s.d/override.conf\n", s.UnitPath())
	b.WriteString("\n")

	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=cloop remote executor agent (%s)\n", s.ServiceName)
	b.WriteString("Documentation=https://github.com/blechschmidt/cloop\n")
	// network-online rather than network.target: the agent's first action is
	// an outbound TLS dial, and starting it before DNS resolves just burns a
	// reconnect cycle on every boot.
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n")
	// The agent's own backoff is the retry policy. systemd's rate limiter on
	// top of it would put a device that was offline overnight into a failed
	// state that needs a human, which is the one thing an edge fleet cannot
	// afford.
	b.WriteString("StartLimitIntervalSec=0\n")
	b.WriteString("\n")

	b.WriteString("[Service]\n")
	// Type=exec, not simple: systemd reports a failure if the binary cannot
	// be executed, instead of reporting success and leaving a unit that is
	// "active" with nothing running.
	b.WriteString("Type=exec\n")
	fmt.Fprintf(&b, "User=%s\n", s.User)
	fmt.Fprintf(&b, "Group=%s\n", s.Group)
	fmt.Fprintf(&b, "ExecStart=%s\n", execStartLine(s))
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=5s\n")
	// The agent finishes in-flight workloads on SIGTERM; give it room to.
	b.WriteString("TimeoutStopSec=30s\n")
	b.WriteString("KillMode=mixed\n")
	// One payload the kernel kills for memory is not a reason to end the
	// others, which systemd's default of stopping the unit does (Task 57).
	b.WriteString(oomPolicy + "\n")
	b.WriteString("\n")

	// State. StateDirectory is preferred over a bare path because systemd
	// creates it with the right owner and mode on every start, which
	// survives an operator (or an image build) deleting /var/lib contents.
	// It is only usable when the directory actually lives under /var/lib.
	if name, ok := stateDirectoryName(s.StateDir); ok {
		fmt.Fprintf(&b, "StateDirectory=%s\n", name)
		fmt.Fprintf(&b, "StateDirectoryMode=%04o\n", StateDirMode)
	} else {
		b.WriteString("# StateDir is outside /var/lib, so it is granted explicitly instead of\n")
		b.WriteString("# through StateDirectory=. It must exist and be owned by the service user.\n")
		fmt.Fprintf(&b, "ReadWritePaths=%s\n", systemdEscape(s.StateDir))
	}
	// The workload root is granted separately: it defaults to a subdirectory
	// of StateDir (already writable) but an operator who points it at a
	// scratch disk needs the grant, and a redundant ReadWritePaths is free.
	if !underDir(s.StateDir, s.WorkDirRoot) {
		fmt.Fprintf(&b, "ReadWritePaths=%s\n", systemdEscape(s.WorkDirRoot))
	}
	fmt.Fprintf(&b, "WorkingDirectory=%s\n", systemdEscape(s.StateDir))
	// Tools the harness shells out to (git, npm, the claude CLI) all write
	// into $HOME. Without this they would find the service user's real home
	// — which ProtectHome has just made invisible — and fail obscurely.
	fmt.Fprintf(&b, "Environment=HOME=%s\n", systemdEscape(s.StateDir))
	fmt.Fprintf(&b, "Environment=XDG_CONFIG_HOME=%s\n", systemdEscape(filepath.Join(s.StateDir, ".config")))
	fmt.Fprintf(&b, "Environment=XDG_CACHE_HOME=%s\n", systemdEscape(filepath.Join(s.StateDir, ".cache")))
	b.WriteString("\n")

	// Logs go to the journal. An edge device with no log shipper still has
	// `journalctl -u <unit>`, and one with a shipper picks the journal up
	// without further configuration.
	b.WriteString("StandardOutput=journal\n")
	b.WriteString("StandardError=journal\n")
	fmt.Fprintf(&b, "SyslogIdentifier=%s\n", s.ServiceName)
	b.WriteString("\n")

	b.WriteString("# ── Hardening ──────────────────────────────────────────────────────────\n")
	b.WriteString(relaxationNote)
	b.WriteString("\n")
	fmt.Fprintf(&b, "# The rootless-podman relaxation, when this device has it:\n#   %s\n", s.PodmanDropInPath())
	fmt.Fprintf(&b, "# CAP_NET_ADMIN and AF_NETLINK — what installing a sandbox's firewall takes —\n"+
		"# are granted separately, by this drop-in when it exists:\n#   %s\n", s.PacketFilterDropInPath())
	for _, h := range hardening {
		if h.why != "" {
			fmt.Fprintf(&b, "# %s\n", h.why)
		}
		b.WriteString(h.directive)
		b.WriteString("\n")
	}
	b.WriteString("\n")

	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String()
}

// execStartLine renders the command line, escaped for a unit file.
func execStartLine(s Spec) string {
	parts := make([]string, 0, 1+len(s.agentArgs()))
	parts = append(parts, systemdEscape(s.BinaryPath))
	for _, a := range s.agentArgs() {
		parts = append(parts, systemdEscape(a))
	}
	return strings.Join(parts, " ")
}

// systemdEscape quotes a value for a unit file directive.
//
// Two distinct hazards: '%' begins a systemd specifier expansion, and
// whitespace splits an argument. A workdir root containing a space would
// otherwise become two arguments, and one containing "%i" would expand to
// something the operator never typed.
func systemdEscape(v string) string {
	escaped := strings.ReplaceAll(v, "%", "%%")
	if v == "" {
		return `""`
	}
	if !strings.ContainsAny(v, " \t\"'\\$;") {
		return escaped
	}
	// Double-quoted form: systemd unescapes \" and \\ inside it.
	q := strings.ReplaceAll(escaped, `\`, `\\`)
	q = strings.ReplaceAll(q, `"`, `\"`)
	return `"` + q + `"`
}

// stateDirectoryName returns the StateDirectory= value for dir when dir is a
// direct child of /var/lib, which is the only shape systemd accepts.
func stateDirectoryName(dir string) (string, bool) {
	clean := filepath.Clean(dir)
	parent, name := filepath.Split(clean)
	if filepath.Clean(parent) != DefaultStateRoot || name == "" {
		return "", false
	}
	// StateDirectory= takes a relative path with no separators of its own.
	if strings.ContainsRune(name, filepath.Separator) {
		return "", false
	}
	return name, true
}

// underDir reports whether child is parent or lies beneath it.
func underDir(parent, child string) bool {
	p := filepath.Clean(parent)
	c := filepath.Clean(child)
	if p == c {
		return true
	}
	rel, err := filepath.Rel(p, c)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// packetFilterDropInName is the drop-in that grants the agent what installing
// a sandbox's firewall takes.
//
// Numbered so it sorts before override.conf, the name `systemctl edit` uses:
// an operator's own drop-in is read after this one and so has the last word —
// "CapabilityBoundingSet=" there takes the grant away again.
const packetFilterDropInName = "10-packet-filter.conf"

// DropInDir is the unit's drop-in directory.
func (s Spec) DropInDir() string { return s.UnitPath() + ".d" }

// PacketFilterDropInPath is where the packet-filter grant is written.
func (s Spec) PacketFilterDropInPath() string {
	return filepath.Join(s.DropInDir(), packetFilterDropInName)
}

// packetFilterGrant is the whole grant, in the order it is written.
//
// Each directive *adds* to what the unit says rather than restating it:
// systemd merges these three across a unit and its drop-ins, so the unit's
// empty capability set becomes exactly CAP_NET_ADMIN and its address families
// gain exactly AF_NETLINK, whatever else the unit allows. That is what makes
// the drop-in safe to lay over a unit rendered by an older release.
var packetFilterGrant = []struct{ directive, why string }{
	{"CapabilityBoundingSet=CAP_NET_ADMIN",
		"one capability on top of the unit's empty set: nft(8) needs it to load a sandbox's ruleset"},
	{"AmbientCapabilities=CAP_NET_ADMIN",
		"handed over at exec, since the agent runs as a system user. The agent keeps it to itself:\n" +
			"# nothing it starts receives it except nft(8) — not a workload, not git, not a shell"},
	{"RestrictAddressFamilies=AF_NETLINK",
		"one socket family on top of the unit's list: netlink is how nft(8) reaches the kernel's\n" +
			"# packet filter. Still no AF_PACKET"},
}

// PacketFilterDropIn renders the drop-in that grants the agent CAP_NET_ADMIN
// and netlink sockets (Task 20352), so it can install the IP firewall a virtual
// executor's sandboxes carry.
func PacketFilterDropIn(s Spec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — generated by `cloop executor agent install`.\n", packetFilterDropInName)
	b.WriteString("#\n")
	fmt.Fprintf(&b, "# Lets %s install, with nft(8), the IP firewall of a\n", s.UnitFileName())
	b.WriteString("# sandbox that has one. Without it the device refuses every sandbox with a\n")
	b.WriteString("# firewall rather than starting it unfiltered.\n")
	b.WriteString("#\n")
	b.WriteString("# Withdraw it with `cloop executor agent install --upgrade --packet-filter=false`,\n")
	b.WriteString("# or delete this file, run `systemctl daemon-reload` and restart the agent.\n")
	b.WriteString("\n")
	b.WriteString("[Service]\n")
	for _, g := range packetFilterGrant {
		fmt.Fprintf(&b, "# %s\n", g.why)
		b.WriteString(g.directive)
		b.WriteString("\n")
	}
	return b.String()
}

// unitDirectives returns a unit file's directive lines, without comments or
// blank lines, so two renderings that differ only in their prose compare equal.
func unitDirectives(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		out = append(out, line)
	}
	return out
}
