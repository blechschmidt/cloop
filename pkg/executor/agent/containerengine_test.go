package agent

// containerengine_test.go covers the rule that a container engine is
// advertised only once it has answered (protocol v34).
//
// The bug this is about was not subtle in its effect and was invisible in its
// cause: a device whose service unit forbids user namespaces has a perfectly
// good podman on its PATH that cannot be invoked even once, and the hub was
// told it had an engine. The admin then selected container mode from the
// panel's own chips and every dispatch — and the isolation probe behind the
// card's "the probe could not run" — failed naming the image.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// lookPathFor answers for exactly the binaries named.
func lookPathFor(present ...string) func(string) (string, error) {
	set := map[string]bool{}
	for _, p := range present {
		set[p] = true
	}
	return func(name string) (string, error) {
		if set[name] {
			return "/usr/bin/" + name, nil
		}
		return "", exec.ErrNotFound
	}
}

func TestDetectAdvertisesOnlyDrivableEngines(t *testing.T) {
	caps := Detect(DetectOptions{
		LookPath: lookPathFor("docker", "podman"),
		MemoryMB: -1,
		ProbeContainerEngine: func(engine string) (bool, string) {
			if engine == "docker" {
				return true, ""
			}
			return false, "cannot re-exec process"
		},
	})
	if len(caps.ContainerRuntimes) != 1 || caps.ContainerRuntimes[0] != "docker" {
		t.Fatalf("ContainerRuntimes = %v, want [docker] — podman answered nothing and must not be advertised",
			caps.ContainerRuntimes)
	}
	if got := caps.ContainerRuntimeIssues["podman"]; got != "cannot re-exec process" {
		t.Errorf("ContainerRuntimeIssues[podman] = %q, want the probe's reason", got)
	}
	if _, ok := caps.ContainerRuntimeIssues["docker"]; ok {
		t.Error("an engine that answered must not carry an issue")
	}
}

// A device with every engine installed and none usable is the case the
// original report came from: the list is empty, and without the reasons the
// hub cannot tell it from a machine with no engine at all.
func TestDetectReportsEveryUnusableEngine(t *testing.T) {
	caps := Detect(DetectOptions{
		LookPath: lookPathFor("docker", "podman"),
		MemoryMB: -1,
		ProbeContainerEngine: func(engine string) (bool, string) {
			return false, engine + " said no"
		},
	})
	if len(caps.ContainerRuntimes) != 0 {
		t.Fatalf("ContainerRuntimes = %v, want none", caps.ContainerRuntimes)
	}
	for _, want := range []string{"docker", "podman"} {
		if !strings.Contains(caps.ContainerRuntimeIssues[want], want+" said no") {
			t.Errorf("no reason recorded for %s: %v", want, caps.ContainerRuntimeIssues)
		}
	}
}

// Without a probe the answer must be what it always was. Every test in this
// package that builds capabilities relies on it, and so does an agent built
// without host probes: "not asked" must never render as "broken".
func TestDetectWithoutProbeKeepsPathAnswer(t *testing.T) {
	caps := Detect(DetectOptions{LookPath: lookPathFor("podman"), MemoryMB: -1})
	if len(caps.ContainerRuntimes) != 1 || caps.ContainerRuntimes[0] != "podman" {
		t.Fatalf("ContainerRuntimes = %v, want [podman]", caps.ContainerRuntimes)
	}
	if len(caps.ContainerRuntimeIssues) != 0 {
		t.Errorf("ContainerRuntimeIssues = %v, want none when nothing was probed", caps.ContainerRuntimeIssues)
	}
}

// A probe that fails without saying why still has to leave something an
// operator can read: an engine silently missing from the list is the failure
// mode being fixed, not a smaller version of it.
func TestDetectNeverRecordsAnEmptyReason(t *testing.T) {
	caps := Detect(DetectOptions{
		LookPath:             lookPathFor("podman"),
		MemoryMB:             -1,
		ProbeContainerEngine: func(string) (bool, string) { return false, "" },
	})
	if caps.ContainerRuntimeIssues["podman"] == "" {
		t.Error("an engine left out with no reason given must still be explained")
	}
}

// The real probe, against a name no engine has: an engine that cannot be
// executed must be reported as unusable rather than crashing the hello.
func TestProbeContainerEngineUnknownName(t *testing.T) {
	if ok, issue := probeContainerEngine("there-is-no-such-engine"); !ok || issue != "" {
		t.Errorf("an engine with no query = (%v, %q), want (true, \"\") — a probe that was never "+
			"written must not condemn the engine", ok, issue)
	}
}

func TestEngineRemedyNamesTheUnitForANamespaceFailure(t *testing.T) {
	for _, out := range []string{
		"cannot clone: Operation not permitted\nError: cannot re-exec process",
		"running `/usr/bin/newuidmap 1 0 993 1`: newuidmap: write to uid_map failed: Operation not permitted",
	} {
		hint := engineRemedy("podman", out)
		if !strings.Contains(hint, "RestrictNamespaces") || !strings.Contains(hint, "NoNewPrivileges") {
			t.Errorf("remedy for %q = %q, want the unit's own directives named", out, hint)
		}
	}
}

func TestEngineRemedyNamesTheSocketGroupForADeniedSocket(t *testing.T) {
	hint := engineRemedy("docker",
		"permission denied while trying to connect to the docker API at unix:///var/run/docker.sock")
	if !strings.Contains(hint, "usermod -aG docker") {
		t.Errorf("remedy = %q, want the group grant named", hint)
	}
}

// A failure the probe cannot place gets no remedy at all: a wrong remedy costs
// an operator more than the engine's own words alone.
func TestEngineRemedySilentOnAnUnrecognisedFailure(t *testing.T) {
	if hint := engineRemedy("podman", "Error: something nobody has seen before"); hint != "" {
		t.Errorf("remedy = %q, want none", hint)
	}
}

func TestEngineIssueQuotesTheEnginesOwnError(t *testing.T) {
	issue := engineIssue("podman", "`podman info` failed",
		"time=\"...\" level=error msg=\"cannot clone\"\nError: cannot re-exec process")
	if !strings.Contains(issue, "cannot re-exec process") {
		t.Errorf("issue = %q, want the engine's Error: line", issue)
	}
	if !strings.Contains(issue, "RestrictNamespaces") {
		t.Errorf("issue = %q, want the remedy appended", issue)
	}
}

// The reason is a program's stderr on its way into the hub's database.
func TestBoundIssueTrimsControlCharactersAndLength(t *testing.T) {
	if got := boundIssue("a\nb\tc"); got != "a b c" {
		t.Errorf("boundIssue = %q, want control characters flattened", got)
	}
	if got := boundIssue(strings.Repeat("x", maxEngineIssue+500)); len(got) != maxEngineIssue {
		t.Errorf("len(boundIssue) = %d, want %d", len(got), maxEngineIssue)
	}
}

func TestLastMeaningfulLinePrefersTheErrorLine(t *testing.T) {
	cases := map[string]string{
		"\nlevel=error msg=\"cannot clone\"\nError: cannot re-exec process": "cannot re-exec process",
		"\n\nonly a warning": "only a warning",
		"":                   "",
	}
	for in, want := range cases {
		if got := lastMeaningfulLine(in); got != want {
			t.Errorf("lastMeaningfulLine(%q) = %q, want %q", in, got, want)
		}
	}
}

// exec.ErrNotFound is what a real LookPath returns; the stand-in above must
// keep that shape so a test cannot pass against an error the caller would
// treat differently.
func TestLookPathStandInMatchesExec(t *testing.T) {
	_, err := lookPathFor()("podman")
	if !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("err = %v, want exec.ErrNotFound", err)
	}
}

// The remedy names the operator's actual unit, so they do not have to work out
// which service the sentence is about.
func TestSystemdUnitNameFromCgroup(t *testing.T) {
	cases := map[string]string{
		"0::/system.slice/cloop-executor.service\n":                "cloop-executor.service",
		"0::/system.slice/system-cloop.slice/edge-agent.service\n": "edge-agent.service",
		"12:pids:/system.slice/cloop-executor.service\n11:cpu:/\n": "cloop-executor.service",
		"0::/user.slice/user-0.slice/session-3.scope\n":            "",
		"":                           "",
		"not a cgroup file at all\n": "",
	}
	for content, want := range cases {
		dir := t.TempDir()
		path := dir + "/cgroup"
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		old := procSelfCgroup
		procSelfCgroup = path
		got := systemdUnitName()
		procSelfCgroup = old
		if got != want {
			t.Errorf("systemdUnitName(%q) = %q, want %q", content, got, want)
		}
	}
}

// An unreadable cgroup file must cost nothing: the remedy still has to be a
// sentence an operator can act on, with a placeholder where the unit goes.
func TestEngineRemedySurvivesAnUnreadableCgroup(t *testing.T) {
	old := procSelfCgroup
	procSelfCgroup = filepath.Join(t.TempDir(), "absent")
	defer func() { procSelfCgroup = old }()

	hint := engineRemedy("podman", "Error: cannot re-exec process")
	// The installer's grant (Task 20554) is the command, and it needs no
	// unit name to be run: the default service is what it acts on.
	if !strings.Contains(hint, "sudo cloop executor agent install --upgrade --podman`") {
		t.Errorf("remedy = %q, want the grant command even with no unit name", hint)
	}
	if !strings.Contains(hint, "<service>") {
		t.Errorf("remedy = %q, want a placeholder where the unit goes", hint)
	}
}

// The grant names the operator's unit when it is not the default one, so the
// command they copy acts on the agent that reported the failure.
func TestEngineRemedyGrantNamesANonDefaultUnit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cgroup")
	if err := os.WriteFile(path, []byte("0::/system.slice/edge-agent.service\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := procSelfCgroup
	procSelfCgroup = path
	defer func() { procSelfCgroup = old }()

	hint := engineRemedy("podman", "cannot clone: Operation not permitted")
	if !strings.Contains(hint, "install --upgrade --podman --service-name edge-agent`") {
		t.Errorf("remedy = %q, want the grant for edge-agent", hint)
	}
	if got := podmanGrantCommand(); got != "cloop executor agent install --upgrade --podman --service-name edge-agent" {
		t.Errorf("podmanGrantCommand() = %q", got)
	}
}

// A podman that answers but could not make a sandbox's cgroup fails every
// start, so the probe leaves it out and says why, with the one command that
// fixes it (Task 20554).
func TestAPodmanThatCannotApplyLimitsIsLeftOut(t *testing.T) {
	old := podmanCgroupIssue
	defer func() { podmanCgroupIssue = old }()
	podmanCgroupIssue = func() string {
		return "rootless podman cannot apply a sandbox's resource limits here: its cgroup is not delegated"
	}
	issue := podmanLimitsIssue()
	if !strings.Contains(issue, "cannot apply a sandbox's resource limits") ||
		!strings.Contains(issue, "install --upgrade --podman") || !strings.Contains(issue, "Delegate=yes") {
		t.Errorf("issue = %q, want the cause and the grant", issue)
	}
	podmanCgroupIssue = func() string { return "" }
	if issue := podmanLimitsIssue(); issue != "" {
		t.Errorf("a delegated cgroup still reported %q", issue)
	}
}

// nerdctl has no query of its own, so it must be advertised exactly as it was
// before the probe existed. An engine this file does not know must not be
// condemned by it.
func TestDetectLeavesAnUnprobedEngineAlone(t *testing.T) {
	caps := Detect(DetectOptions{
		LookPath:             lookPathFor("nerdctl"),
		MemoryMB:             -1,
		ProbeContainerEngine: probeContainerEngine,
	})
	if len(caps.ContainerRuntimes) != 1 || caps.ContainerRuntimes[0] != "nerdctl" {
		t.Fatalf("ContainerRuntimes = %v, want [nerdctl]", caps.ContainerRuntimes)
	}
	if len(caps.ContainerRuntimeIssues) != 0 {
		t.Errorf("ContainerRuntimeIssues = %v, want none", caps.ContainerRuntimeIssues)
	}
}
