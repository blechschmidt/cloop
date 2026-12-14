package agent

// probes.go holds the capability probes that have to run a program: whether
// nft(8) can install a filter, which OCI runtimes the container engine has
// registered (Task 20345), and whether a container engine on PATH can be
// driven at all (protocol v34). They live apart from Detect so that only the
// agent runs them — every test that builds capabilities would otherwise shell
// out to nft and docker on whatever machine it happens to run on.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/container"
	"github.com/blechschmidt/cloop/pkg/executor/install"
	"github.com/blechschmidt/cloop/pkg/netfilter"
)

// probeTimeout bounds each probe. Both are a local syscall or a local API call
// on a healthy machine; a hello must not wait on one that is not.
const probeTimeout = 5 * time.Second

// probePacketFilter reports whether this process can install a host-side
// nftables ruleset, and the reason when it cannot.
//
// The reason is the point. The two failures an operator meets have different
// fixes — nftables not installed, or the agent's service withholding
// CAP_NET_ADMIN or netlink sockets — and the dashboard shows this string beside
// the firewall it cannot apply. The second is fixed by one command on the
// device, which needs no enrollment bundle, so the string names it.
func probePacketFilter() (bool, string) {
	applier, err := netfilter.NewApplier()
	if err != nil {
		return false, err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	if err := applier.Available(ctx); err != nil {
		return false, err.Error() + " — on the device, `sudo " + executor.PacketFilterGrantProcedure +
			"` grants what nft(8) needs"
	}
	return true, ""
}

// probeOCIRuntimes lists the runtimes an engine can hand a container to.
//
// docker reports its registered table exactly. podman and nerdctl do not have
// one cheap answer, so for them this reports the runtime binaries on PATH that
// an engine would find by name — a hint for the form, never a gate: the
// runtime field stays free text, and the device refuses a name it cannot run.
func probeOCIRuntimes(engine string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	var out []string
	if engine == "docker" {
		raw, err := exec.CommandContext(ctx, "docker", "info", "--format", "{{json .Runtimes}}").Output()
		if err == nil {
			var table map[string]json.RawMessage
			if json.Unmarshal(raw, &table) == nil {
				for name := range table {
					if executor.ValidateRuntimeName(name) == nil {
						out = append(out, name)
					}
				}
			}
		}
	}
	if len(out) == 0 {
		for _, name := range []string{"runc", "crun", "runsc", "kata-runtime", "youki"} {
			if _, err := exec.LookPath(name); err == nil {
				out = append(out, strings.TrimSuffix(name, "-runtime"))
			}
		}
	}
	sort.Strings(out)
	return out
}

// engineProbeTimeout bounds one container-engine probe.
//
// Longer than probeTimeout, and for the opposite reason: this probe is not a
// local syscall. `podman info` initialises the rootless store on its first run
// after a boot, which on a cold or loaded machine is seconds rather than
// milliseconds, and timing that out would report a working engine as broken —
// the exact error in the other direction from the one this probe exists to
// stop. The failures it is actually looking for come back in well under a
// second; the bound only applies to an engine that is genuinely sick, and
// "did not answer in 20s" is the right thing to say about one.
const engineProbeTimeout = 20 * time.Second

// maxEngineIssue bounds the reason text. It is an engine's stderr, which the
// hub stores and renders.
const maxEngineIssue = 1024

// engineServerQuery is the question each engine is asked, chosen so that only
// the engine's *server* side can answer it.
//
// This distinction is the whole probe. `docker version --format
// {{.Client.Version}}` — what HealthCheck asks — is answered by the client
// binary alone and succeeds against a daemon the caller cannot reach, so it
// would have called this very device's docker usable. Both queries below need
// either the daemon (docker) or podman's own re-exec into the user namespace
// its store lives in (podman), which is precisely what a hardened service unit
// denies.
//
// nerdctl is deliberately absent, and its absence means "advertised as
// before": an engine with no query here is not condemned on a probe that was
// never written. Writing one would mean guessing at an `info` schema on a
// machine none of this was tested on, to gate an engine
// container.DetectRuntime refuses outright anyway — so the honest answer is
// to leave that claim exactly as unverified as it was.
var engineServerQuery = map[string]string{
	"docker": "{{.ServerVersion}}",
	"podman": "{{.Host.Kernel}}",
}

// probeContainerEngine reports whether this process can drive the engine named
// engine, and why not when it cannot.
//
// False is only ever returned with a reason, because the reason is the point:
// a device that reports "podman: cannot clone: Operation not permitted" tells
// an admin to look at the agent's unit, while a device that silently reports
// no engine at all tells them to install one they already have.
func probeContainerEngine(engine string) (bool, string) {
	query, ok := engineServerQuery[engine]
	if !ok {
		// An engine Detect knows and this file does not: advertise it as
		// before rather than condemning it on a probe that was never written.
		return true, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), engineProbeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, engine, "info", "--format", query).CombinedOutput()
	text := strings.TrimSpace(string(out))
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return false, engineIssue(engine, "did not answer `"+engine+" info` within "+
			engineProbeTimeout.String(), text)
	case err != nil:
		return false, engineIssue(engine, "`"+engine+" info` failed", text)
	case text == "":
		// It exited 0 and said nothing, so there is no server behind it.
		return false, engineIssue(engine, "`"+engine+" info` answered nothing", "")
	}
	// Answering is not yet running a sandbox: every sandbox carries a limit
	// (the driver caps PIDs at least), and a rootless podman can only apply
	// one in a cgroup subtree of its own (Task 20554). One that cannot would
	// fail every start, so it is reported here rather than at dispatch.
	if engine == "podman" {
		if issue := podmanLimitsIssue(); issue != "" {
			return false, issue
		}
	}
	return true, ""
}

// podmanLimitsIssue says why a podman that answers still could not start a
// sandbox here, with the command that fixes it, or "" when it can.
func podmanLimitsIssue() string {
	issue := podmanCgroupIssue()
	if issue == "" {
		return ""
	}
	return boundIssue(issue + " — on the device, `sudo " + podmanGrantCommand() +
		"` delegates the agent's cgroup to it (Delegate=yes)")
}

// podmanCgroupIssue says why a rootless podman started by this agent could not
// make a sandbox's cgroup. A variable so tests decide it rather than the
// machine running them.
var podmanCgroupIssue = container.RootlessCgroupIssue

// podmanGrantCommand is the installer command that grants this agent what
// rootless podman needs, naming its unit when it is not the default one.
func podmanGrantCommand() string {
	cmd := install.PodmanGrantProcedure
	if name := strings.TrimSuffix(systemdUnitName(), ".service"); name != "" && name != install.DefaultServiceName {
		cmd += " --service-name " + name
	}
	return cmd
}

// engineIssue renders one engine's failure: what was asked, what came back,
// and — when the shape of the answer identifies it — the remedy.
func engineIssue(engine, what, output string) string {
	msg := what
	if line := lastMeaningfulLine(output); line != "" {
		msg += ": " + line
	}
	if hint := engineRemedy(engine, output); hint != "" {
		msg += " — " + hint
	}
	return boundIssue(msg)
}

// engineRemedy maps a failure to what fixes it, and returns "" for one it
// cannot place.
//
// Only two shapes are recognised, and both are things an operator does to the
// device rather than to cloop. Guessing further would be worse than silence:
// an operator acting on a wrong remedy loses more time than one reading the
// engine's own words.
func engineRemedy(engine, output string) string {
	low := strings.ToLower(output)
	switch {
	case strings.Contains(low, "cannot clone") || strings.Contains(low, "cannot re-exec") ||
		strings.Contains(low, "newuidmap") || strings.Contains(low, "newgidmap") ||
		strings.Contains(low, "user namespaces") || strings.Contains(low, "unshare"):
		return install.ContainerWorkloadRelaxationFor(systemdUnitName(), serviceUserName())
	case strings.Contains(low, "permission denied") && strings.Contains(low, "sock"):
		return "the agent's service user cannot open the engine's socket; add it to the socket's " +
			"group on the device (docker: `usermod -aG docker <user>`) and restart the agent, or " +
			"leave this executor on host mode"
	}
	return ""
}

// lastMeaningfulLine picks the line of an engine's output that says what went
// wrong.
//
// The last rather than the first: both podman and docker print the diagnosis
// as a log line and then the error ("cannot clone: Operation not permitted"
// followed by "Error: cannot re-exec process"), and a template that rendered
// an empty field leaves a blank first line. A line prefixed "Error:" wins
// outright, since that is the engine naming its own failure.
func lastMeaningfulLine(output string) string {
	var last string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Error:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Error:"))
		}
		last = line
	}
	return last
}

// boundIssue trims control characters and length from a reason, for the reason
// remote.DecodeIsolationEvidence bounds a device's answer: it is a program's
// stderr on its way into the hub's database and its UI.
func boundIssue(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > maxEngineIssue {
		s = s[:maxEngineIssue]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// procSelfCgroup is where systemdUnitName reads this process's unit. A
// variable so a test can point it at a fixture, and so one can take it away.
var procSelfCgroup = "/proc/self/cgroup"

// systemdUnitName returns the systemd unit this process runs under, or "" when
// it cannot tell.
//
// Read from the cgroup path rather than from the environment because systemd
// exports no variable naming the unit — INVOCATION_ID identifies the start,
// not the unit — and the cgroup line is there even under the installed unit's
// ProcSubset=pid, which hides everything about every *other* process and
// nothing about this one.
//
// Its only use is to put the operator's actual unit into a remediation
// sentence instead of "<service>". Nothing is decided from it, so every
// failure is an empty string rather than an error.
func systemdUnitName() string {
	raw, err := os.ReadFile(procSelfCgroup)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		// cgroup v2: "0::/system.slice/cloop-executor.service". v1 lines carry
		// a controller list in field 2, and the path is still field 3.
		fields := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(fields) != 3 {
			continue
		}
		for _, part := range strings.Split(fields[2], "/") {
			if strings.HasSuffix(part, ".service") {
				return part
			}
		}
	}
	return ""
}

// serviceUserName returns the account this process runs as, for a remediation
// that names it rather than saying "<service-user>".
//
// os/user is avoided deliberately: a cgo build resolves a name through NSS,
// which under the installed unit's ProtectSystem=strict and private namespaces
// is one more thing that can fail at hello time, and the answer is advisory.
// The environment is what systemd sets for the unit's User=, and the numeric
// uid is a correct fallback for usermod(8) either way.
func serviceUserName() string {
	if name := strings.TrimSpace(os.Getenv("USER")); name != "" {
		return name
	}
	if name := strings.TrimSpace(os.Getenv("LOGNAME")); name != "" {
		return name
	}
	return strconv.Itoa(os.Getuid())
}
