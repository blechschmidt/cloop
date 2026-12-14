package install

// podman.go lets the agent drive a rootless podman (Task 20554).
//
// The unit in systemd.go is hardened against exactly what a rootless engine
// does, and a device with podman installed could not run a single container
// payload until its operator worked out which of twenty directives to relax,
// and how, by hand. This file is that work, done once and measured: each
// directive below was found by running podman — info, a sandbox with the
// driver's own flags and limits, one on a bridged network, a derived-image
// build, a Debian image with setuid files — under the unit on a real systemd
// 255, with runc and with crun, dropping the directives one at a time until
// each step passed (scripts/e2e/podman-device runs the whole path again).
//
// The grant is a drop-in beside the unit, like the packet filter's: the unit
// stays the same file with or without it, an upgrade can add or remove it
// without the enrollment bundle, and an operator sees the whole relaxation as
// one file. Each directive either merges into the unit's own (the capability
// set, the address families, the syscall filter) or replaces a boolean, so the
// drop-in means the same thing laid over a unit rendered by any release.
//
// Its price is the agent's own NoNewPrivileges and RestrictNamespaces=~user:
// podman re-execs itself into a user namespace and maps its subordinate IDs
// with newuidmap(1) and newgidmap(1), which are setuid root, and nothing below
// the agent could do either with the unit's settings. What the hub runs on the
// host gets both back: the drop-in asks the agent, through
// hostsandbox.RestrictPayloadsEnv, to keep every host payload to its project
// in the host sandbox — so a payload cannot plant what the agent itself runs
// next — with no_new_privs and no user namespaces, and to start terminals and
// the harness installer with the same two. What it runs in a container has
// no_new_privs from podman (--security-opt=no-new-privileges). The
// capabilities added to the bounding set are reachable only through a setuid
// binary, which nothing the hub runs can use.
//
// Beside the drop-in, the service user needs subordinate IDs for podman to
// map: a system account is created without any. ensureSubordinateIDs gives it
// a range of its own.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hostsandbox"
)

// podmanDropInName sorts after the packet-filter and Landlock drop-ins and
// before the channel's and override.conf, the name `systemctl edit` uses: an
// operator's own drop-in is read after this one and so has the last word.
const podmanDropInName = "12-rootless-podman.conf"

// PodmanGrantProcedure is the command that gives an installed device the
// grant, for the remedy a device prints when its podman cannot run.
const PodmanGrantProcedure = "cloop executor agent install --upgrade --podman"

// PodmanDropInPath is where the grant is written.
func (s Spec) PodmanDropInPath() string {
	return filepath.Join(s.DropInDir(), podmanDropInName)
}

// podmanGrant is the whole relaxation, in the order it is written. Every line
// was the answer to a failure, which its comment quotes.
var podmanGrant = []struct{ directive, why string }{
	{"RestrictNamespaces=no",
		"podman re-execs itself into a user namespace, and its containers need the rest\n" +
			"# (\"cannot clone: Operation not permitted\")"},
	{"NoNewPrivileges=no",
		"newuidmap(1) and newgidmap(1) map the subordinate IDs, and they are setuid root (or carry file\n" +
			"# capabilities): with no_new_privs they run unprivileged (\"write to uid_map failed\"). The\n" +
			"# agent restores it, and the namespace restriction above, on what it runs on the host for the\n" +
			"# hub (the last line), and podman sets it on every container"},
	{"CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_DAC_OVERRIDE CAP_SYS_ADMIN CAP_SYS_PTRACE",
		"what those helpers do as root: map IDs (SETUID, SETGID), open and write the target's uid_map\n" +
			"# (DAC_OVERRIDE, SYS_ADMIN), and find it in a /proc that hides other users' processes\n" +
			"# (SYS_PTRACE). Only a setuid binary reaches these; the agent itself holds none of them"},
	{"RestrictSUIDSGID=no",
		"an image's setuid and setgid files have to be unpacked as they are (\"open /usr/bin/chage:\n" +
			"# operation not permitted\" for Debian's)"},
	{"RestrictAddressFamilies=AF_NETLINK",
		"one family on top of the unit's list, as the packet filter adds it: the OCI runtime sets\n" +
			"# up a container's loopback, and netavark its network, over netlink"},
	{"SystemCallFilter=@mount seccomp sethostname setdomainname",
		"on top of the unit's @system-service: mounting the container's root and /proc, installing its\n" +
			"# seccomp filter (crun calls seccomp(2) itself: \"seccomp (SECCOMP_SET_MODE_FILTER): Operation\n" +
			"# not permitted\"), and naming its host, inside namespaces podman owns"},
	{"ProcSubset=all",
		"podman reads /proc/meminfo and the rest of /proc, not only the process directories"},
	{"ProtectKernelTunables=no",
		"these three cover parts of /proc, and the kernel refuses a fresh /proc for a container's PID\n" +
			"# namespace while anything covers the one it can see (\"error mounting proc ... operation\n" +
			"# not permitted\"). Without CAP_SYS_ADMIN outside a namespace of its own the agent can\n" +
			"# change none of what they guard"},
	{"ProtectKernelLogs=no", ""},
	{"ProtectHostname=no", ""},
	{"PrivateDevices=no",
		"/dev/net/tun for the rootless network (slirp4netns or pasta), /dev/fuse for fuse-overlayfs, and\n" +
			"# the devices a sandbox is given; the agent's user opens only what their modes allow"},
	{"Delegate=yes",
		"a cgroup subtree of the agent's own, so podman can apply a sandbox's CPU, memory and PID\n" +
			"# limits: the agent runs in <unit>/supervisor and has podman make each sandbox's cgroup\n" +
			"# under <unit>/sandboxes"},
	{"DelegateSubgroup=" + podmanSupervisorCgroup,
		"where systemd 254 and later start the agent, so the unit's own cgroup never holds a process\n" +
			"# (an older systemd ignores the line, and the agent moves itself there)"},
	{"ProtectControlGroups=no",
		"which it can only use writable"},
	{"Environment=" + hostsandbox.RestrictPayloadsEnv + "=1",
		"and the agent restores on what it runs on the host for the hub what the lines above take from\n" +
			"# it: every payload and terminal is kept to its directory in the host sandbox, with no_new_privs\n" +
			"# and no way to create or join a user namespace, and the harness installer runs with both"},
}

// PodmanDropIn renders the drop-in that lets the agent drive a rootless podman.
func PodmanDropIn(s Spec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — generated by `cloop executor agent install`.\n", podmanDropInName)
	b.WriteString("#\n")
	fmt.Fprintf(&b, "# Lets %s run the hub's container payloads with rootless\n", s.UnitFileName())
	b.WriteString("# podman. The unit is hardened against what a rootless engine does — it enters\n")
	b.WriteString("# user namespaces, maps IDs with setuid helpers, mounts, and makes cgroups — so\n")
	b.WriteString("# without this file every podman invocation fails. Each line below says which\n")
	b.WriteString("# failure it answers. The rest of the unit's hardening stays.\n")
	b.WriteString("#\n")
	fmt.Fprintf(&b, "# %s also has subordinate IDs (/etc/subuid, /etc/subgid) for podman to map.\n", s.User)
	b.WriteString("#\n")
	b.WriteString("# Withdraw it with `cloop executor agent install --upgrade --podman=false`, or\n")
	b.WriteString("# delete this file, run `systemctl daemon-reload` and restart the agent.\n")
	b.WriteString("\n")
	b.WriteString("[Service]\n")
	for _, g := range podmanGrant {
		if g.why != "" {
			fmt.Fprintf(&b, "# %s\n", g.why)
		}
		b.WriteString(g.directive)
		b.WriteString("\n")
	}
	return b.String()
}

// podmanSupervisorCgroup is the child of the unit's cgroup the agent runs in
// under the grant: container.SupervisorCgroup, which the driver's layout
// expects (TestTheDropInStartsTheAgentWhereTheDriverLooks).
const podmanSupervisorCgroup = "supervisor"

// PodmanWanted decides the grant for an install that was not told: yes when
// podman is installed on this device, the agent does not run as root, and the
// device's own limit on where payloads run (Task 20553) leaves room for it. A
// device limited to its host, or to another engine, never starts podman, and
// keeps the unit as it is; see PodmanUserAllowed for root.
func PodmanWanted(lookPath func(string) (string, error), pin *executor.SandboxPin, user string) bool {
	if !PodmanAllowedBy(pin) || !PodmanUserAllowed(user) {
		return false
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	_, err := lookPath("podman")
	return err == nil
}

// PodmanAllowedBy reports whether a device limited by pin could ever run
// podman: no limit, or containers under podman or an engine left open.
func PodmanAllowedBy(pin *executor.SandboxPin) bool {
	pin = pin.Normalized()
	if pin == nil {
		return true
	}
	if pin.Mode != executor.SandboxModeContainer {
		return false
	}
	return pin.Engine == "" || pin.Engine == "podman"
}

// PodmanUserAllowed reports whether an agent that runs as user — a name, or
// "" for a unit that names none, which systemd runs as root — can have the
// grant. Root cannot. Its podman is rootful and needs none of the drop-in, and
// for uid 0 the bounding set is what the process holds: the drop-in would hand
// the agent, and everything it starts, CAP_SYS_ADMIN and the rest outright,
// which no_new_privs does not take back.
func PodmanUserAllowed(user string) bool {
	user = strings.TrimSpace(user)
	if user == "" || user == "root" || user == "0" {
		return false
	}
	if uid, _, ok := lookupServiceUser(user); ok && uid == 0 {
		return false
	}
	return true
}

// errPodmanForRoot refuses the grant to an agent that runs as root.
func errPodmanForRoot(user string) error {
	if strings.TrimSpace(user) == "" {
		user = "root"
	}
	return fmt.Errorf("install: --podman relaxes the unit for a rootless podman, and this agent runs as %s: "+
		"its podman is rootful and needs none of that, and the drop-in's capabilities would be the agent's "+
		"own; drop --podman", user)
}

// PodmanChange is what an upgrade does to the grant.
type PodmanChange int

const (
	// PodmanKeep leaves the grant as the device has it.
	PodmanKeep PodmanChange = iota
	// PodmanGrant writes the drop-in, and gives the service user subordinate
	// IDs if it has none.
	PodmanGrant
	// PodmanWithdraw removes the drop-in. The subordinate IDs stay: podman's
	// store is laid out under them.
	PodmanWithdraw
)

// unitGrantsPodman reports whether a drop-in body is the grant, by its
// directives rather than its prose.
func unitGrantsPodman(body string) bool {
	return slices.Contains(unitDirectives(body), "NoNewPrivileges=no") &&
		slices.Contains(unitDirectives(body), "Delegate=yes")
}

// planPodman decides what an upgrade does to the grant: the change (nil for
// none) and whether the device has the grant afterwards.
func (in *Installer) planPodman(s Spec, out Output, change PodmanChange) (*dropInChange, bool, error) {
	current, exists, err := in.fileState(s.PodmanDropInPath())
	if err != nil {
		return nil, false, err
	}
	granted := exists && unitGrantsPodman(string(current))
	if change == PodmanKeep {
		return nil, granted, nil
	}
	if out != OutputSystemd {
		return nil, granted, fmt.Errorf("install: --podman with --upgrade applies to --output systemd only: the "+
			"grant is a systemd drop-in, and the %s output has no unit to relax", out)
	}
	switch change {
	case PodmanGrant:
		want := PodmanDropIn(s)
		if exists && slices.Equal(unitDirectives(string(current)), unitDirectives(want)) {
			// Granted by this drop-in already; a prose change is not worth a
			// restart of a device that is working.
			return nil, true, nil
		}
		return &dropInChange{kind: changePodman, path: s.PodmanDropInPath(), next: want,
			previous: current, existed: exists, grantedBefore: granted, grantedAfter: true}, true, nil
	case PodmanWithdraw:
		if !exists {
			return nil, false, nil
		}
		return &dropInChange{kind: changePodman, path: s.PodmanDropInPath(), previous: current,
			existed: true, grantedBefore: granted, grantedAfter: false}, false, nil
	}
	return nil, granted, fmt.Errorf("install: unknown podman change %d", change)
}

// installedUnitUser reads the user the installed unit runs the agent as: its
// User= directive, or "" — root, to systemd — for a unit that names none. ok
// is false when there is no unit to read.
func (in *Installer) installedUnitUser(s Spec) (user string, ok bool) {
	body, err := os.ReadFile(in.path(s.UnitPath()))
	if err != nil {
		return "", false
	}
	for _, d := range unitDirectives(string(body)) {
		if v, found := strings.CutPrefix(d, "User="); found {
			user = strings.TrimSpace(v)
		}
	}
	return user, true
}

// subIDsMissing reports whether the service user lacks a range in either
// subordinate ID file: what a grant has to add before podman can map IDs.
func (in *Installer) subIDsMissing(s Spec) (bool, error) {
	uid := ""
	if !in.staged() {
		if u, err := user.Lookup(s.User); err == nil {
			uid = u.Uid
		}
	}
	for _, path := range []string{subUIDFile, subGIDFile} {
		body, err := os.ReadFile(in.path(path))
		if err != nil && !os.IsNotExist(err) {
			return false, fmt.Errorf("install: read %s: %w", path, err)
		}
		if _, ok := ownedRange(parseSubIDs(body), s.User, uid); !ok {
			return true, nil
		}
	}
	return false, nil
}

// describePodman says what the change did, or with dryRun would do.
func (c *dropInChange) describePodman(dryRun bool) string {
	switch {
	case c.next == "" && dryRun:
		return "would remove " + c.path + ": the unit's hardening would stop rootless podman again"
	case c.next == "":
		return "removed " + c.path + ": the unit's hardening stops rootless podman again"
	case dryRun:
		return "would write " + c.path + ", letting the agent run container payloads with rootless podman"
	}
	verb := "wrote "
	if c.existed {
		verb = "rewrote "
	}
	return verb + c.path + ": the agent may run container payloads with rootless podman, and " +
		"restricts what it runs on the host itself"
}

// ─── subordinate IDs ────────────────────────────────────────────────────────

// The shape of a range the installer hands out: 65536 IDs — a whole 16-bit
// space, what an image's files are owned within — starting at subIDFloor, the
// first ID useradd(8) hands out by default, or at the lowest gap above it that
// no range already handed out covers (nextSubIDStart).
const (
	subIDCount  = 65536
	subIDFloor  = 100000
	subIDCeil   = 1<<32 - 2 // the last valid ID is 2^32-2; 2^32-1 is (uid_t)-1
	subIDsModes = 0o644
)

// The subordinate ID files. Variables so a test of an installer that is not
// staged can point them at its own files rather than the machine's.
var (
	subUIDFile = "/etc/subuid"
	subGIDFile = "/etc/subgid"
)

// subIDRange is one line of a subordinate ID file.
type subIDRange struct {
	owner        string // a name or a numeric ID
	start, count uint64
}

// end is the first ID after the range.
func (r subIDRange) end() uint64 { return r.start + r.count }

// parseSubIDs reads a subordinate ID file's lines, skipping comments and
// lines it cannot read: a file another tool wrote is not this installer's to
// judge, only to avoid colliding with.
func parseSubIDs(body []byte) []subIDRange {
	var out []subIDRange
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != 3 {
			continue
		}
		start, err1 := strconv.ParseUint(f[1], 10, 64)
		count, err2 := strconv.ParseUint(f[2], 10, 64)
		if err1 != nil || err2 != nil || count == 0 {
			continue
		}
		out = append(out, subIDRange{owner: f[0], start: start, count: count})
	}
	return out
}

// ownedRange returns the range in ranges that belongs to the account named
// name with numeric id uid ("" when unknown).
func ownedRange(ranges []subIDRange, name, uid string) (subIDRange, bool) {
	for _, r := range ranges {
		if r.owner == name || (uid != "" && r.owner == uid) {
			return r, true
		}
	}
	return subIDRange{}, false
}

// nextSubIDStart returns the start of the lowest free range of subIDCount
// IDs at or above subIDFloor: clear of every range in either file, so neither
// file's ranges overlap the new one — two accounts sharing host IDs share
// every file their containers write. First fit, as useradd(8) allocates, so a
// range that reaches the top of the ID space (podman documents
// "containers:2147483647:2147483648" for --userns=auto) leaves the gaps below
// it usable.
func nextSubIDStart(files ...[]subIDRange) (uint64, error) {
	var taken []subIDRange
	for _, ranges := range files {
		taken = append(taken, ranges...)
	}
	slices.SortFunc(taken, func(a, b subIDRange) int {
		switch {
		case a.start < b.start:
			return -1
		case a.start > b.start:
			return 1
		}
		return 0
	})
	candidate := uint64(subIDFloor)
	for _, r := range taken {
		if r.end() <= candidate {
			continue
		}
		if r.start >= candidate+subIDCount {
			break
		}
		candidate = r.end()
	}
	if candidate+subIDCount-1 > subIDCeil {
		return 0, errors.New("no free range of 65536 subordinate IDs is left below 2^32")
	}
	return candidate, nil
}

// overlapping returns the owners of the ranges in files that overlap r, other
// than r's own.
func overlapping(r subIDRange, files ...[]subIDRange) []string {
	var out []string
	for _, ranges := range files {
		for _, o := range ranges {
			if o.owner == r.owner || o.start >= r.end() || r.start >= o.end() {
				continue
			}
			if !slices.Contains(out, o.owner) {
				out = append(out, o.owner)
			}
		}
	}
	return out
}

// SubIDResult says what ensureSubordinateIDs found or did.
type SubIDResult struct {
	// Start and Count are the range the service user has, in both files,
	// afterwards. Zero when it could not be given one.
	Start, Count uint64
	// Added reports that this install gave it the range.
	Added bool
	// SharedWith names accounts whose ranges overlap the user's own: the
	// installer never makes such a range, but one it found is left alone.
	SharedWith []string
}

// ensureSubordinateIDs gives the service user a range of subordinate UIDs and
// GIDs for podman to map, unless it has one in each file already. The range is
// added with usermod(8), which locks the files as shadow's tools expect; a
// staged install, or a device without usermod, has the lines appended here.
func (in *Installer) ensureSubordinateIDs(s Spec) (SubIDResult, error) {
	readRanges := func(path string) ([]subIDRange, error) {
		body, err := os.ReadFile(in.path(path))
		switch {
		case err == nil:
			return parseSubIDs(body), nil
		case os.IsNotExist(err):
			return nil, nil
		}
		return nil, fmt.Errorf("install: read %s: %w", path, err)
	}
	uids, err := readRanges(subUIDFile)
	if err != nil {
		return SubIDResult{}, err
	}
	gids, err := readRanges(subGIDFile)
	if err != nil {
		return SubIDResult{}, err
	}
	uid := ""
	if !in.staged() {
		if u, err := user.Lookup(s.User); err == nil {
			uid = u.Uid
		}
	}
	haveUID, okU := ownedRange(uids, s.User, uid)
	haveGID, okG := ownedRange(gids, s.User, uid)
	if okU && okG {
		res := SubIDResult{Start: haveUID.start, Count: haveUID.count}
		res.SharedWith = overlapping(haveUID, uids)
		for _, o := range overlapping(haveGID, gids) {
			if !slices.Contains(res.SharedWith, o) {
				res.SharedWith = append(res.SharedWith, o)
			}
		}
		if len(res.SharedWith) > 0 {
			in.logf("warning: %s's subordinate IDs overlap those of %s: containers of both share host IDs; "+
				"give one of them a range of its own in %s and %s", s.User, strings.Join(res.SharedWith, ", "),
				subUIDFile, subGIDFile)
		}
		return res, nil
	}
	start, err := nextSubIDStart(uids, gids)
	if err != nil {
		return SubIDResult{}, fmt.Errorf("install: subordinate IDs for %s: %w", s.User, err)
	}
	span := fmt.Sprintf("%d-%d", start, start+subIDCount-1)
	var args []string
	if !okU {
		args = append(args, "--add-subuids", span)
	}
	if !okG {
		args = append(args, "--add-subgids", span)
	}
	// usermod refuses to add to a file that does not exist ("does not exist,
	// you cannot use the flags -v or -V"): a host that never had a range has
	// no /etc/subuid, and gets one written here.
	if in.staged() || !hasUsermod() || !in.subIDFilesExist() {
		if !okU {
			if err := in.appendSubIDs(subUIDFile, s.User, start); err != nil {
				return SubIDResult{}, err
			}
		}
		if !okG {
			if err := in.appendSubIDs(subGIDFile, s.User, start); err != nil {
				return SubIDResult{}, err
			}
		}
	} else if err := in.run("usermod", append(args, s.User)...); err != nil {
		return SubIDResult{}, fmt.Errorf("install: give %s subordinate IDs %s: %w", s.User, span, err)
	}
	in.logf("gave %s subordinate IDs %s for rootless podman", s.User, span)
	res := SubIDResult{Start: start, Count: subIDCount, Added: true}
	if okU {
		res.Start, res.Count = haveUID.start, haveUID.count
	}
	return res, nil
}

// subIDFilesExist reports whether both subordinate ID files exist.
func (in *Installer) subIDFilesExist() bool {
	for _, path := range []string{subUIDFile, subGIDFile} {
		if _, err := os.Stat(in.path(path)); err != nil {
			return false
		}
	}
	return true
}

// hasUsermod reports whether usermod(8) is on PATH. A variable so a test can
// take it away.
var hasUsermod = func() bool {
	_, err := exec.LookPath("usermod")
	return err == nil
}

// appendSubIDs adds "<user>:<start>:<count>" to a subordinate ID file,
// replacing it atomically so a reader never sees half a line.
func (in *Installer) appendSubIDs(path, account string, start uint64) error {
	body, err := os.ReadFile(in.path(path))
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("install: read %s: %w", path, err)
	}
	if len(body) > 0 && !bytes.HasSuffix(body, []byte("\n")) {
		body = append(body, '\n')
	}
	body = append(body, fmt.Sprintf("%s:%d:%d\n", account, start, subIDCount)...)
	mode := os.FileMode(subIDsModes)
	if info, err := os.Stat(in.path(path)); err == nil {
		mode = info.Mode().Perm()
	}
	// The file itself is root's and world-readable; writeArtifact asserts the
	// mode, and Owned is false so it stays root's.
	return in.writeArtifact(Spec{}, Artifact{Path: path, Mode: mode, Content: string(body)})
}
