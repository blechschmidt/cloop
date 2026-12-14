package container

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/executor"
)

// The rootless-podman cgroup (Task 20554): every sandbox carries a limit, and
// a rootless podman under the executor agent's unit can only apply it inside
// the cgroup that unit delegated to it.

func TestTheCgroupParentComesBeforeTheLimitsItCarries(t *testing.T) {
	req := baseRequest()
	req.Runtime = Runtime{Name: RuntimePodman, Path: "/usr/bin/podman", Rootless: true,
		CgroupParent: "/system.slice/cloop-executor.service/sandboxes"}
	req.User, req.KeepID = "", true
	req.PIDsLimit, req.MemoryMB = 1024, 512
	args := mustBuild(t, req).Args
	if len(args) < 2 || args[0] != "--cgroup-manager=cgroupfs" || args[1] != "run" {
		t.Fatalf("args begin %v, want the cgroupfs manager named before run", args[:2])
	}
	parent := slices.Index(args, "--cgroup-parent=/system.slice/cloop-executor.service/sandboxes")
	if parent < 0 {
		t.Fatalf("no --cgroup-parent in %v", args)
	}
	if sep := slices.Index(args, "--"); sep < parent {
		t.Errorf("--cgroup-parent after the image separator: %v", args)
	}
	if pids := slices.Index(args, "--pids-limit"); pids < parent {
		t.Errorf("--cgroup-parent after the limits: %v", args)
	}

	// Anything else keeps the engine's default: docker, a rootful podman,
	// and a rootless one with a session to ask.
	req.Runtime.CgroupParent = ""
	got := mustBuild(t, req).Args
	if got[0] != "run" || slices.ContainsFunc(got, func(a string) bool { return strings.HasPrefix(a, "--cgroup") }) {
		t.Errorf("a runtime with no parent got cgroup flags: %v", got)
	}

	req.Runtime.CgroupParent = "system.slice/relative"
	if _, err := buildRunArgs(req); err == nil {
		t.Error("a relative cgroup parent was rendered")
	}
}

func TestOperatorExtraArgsMayNotUndoTheCgroup(t *testing.T) {
	for _, arg := range []string{"--cgroups=disabled", "--cgroups=enabled", "--cgroups", "--cgroup-parent=/"} {
		if err := ValidateExtraArgs([]string{arg}); err == nil || !strings.Contains(err.Error(), "--cgroup") {
			t.Errorf("ValidateExtraArgs(%q) = %v, want a refusal", arg, err)
		}
	}
}

func TestUnifiedCgroupPath(t *testing.T) {
	for body, want := range map[string]string{
		"0::/system.slice/cloop-executor.service\n":                     "/system.slice/cloop-executor.service",
		"12:pids:/system.slice/x.service\n0::/system.slice/x.service\n": "/system.slice/x.service",
		"12:pids:/system.slice/x.service\n11:cpu:/\n":                   "",
		"":                   "",
		"0::relative/path\n": "",
	} {
		got, ok := unifiedCgroupPath(body)
		if got != want || ok != (want != "") {
			t.Errorf("unifiedCgroupPath(%q) = %q, %t; want %q", body, got, ok, want)
		}
	}
}

// cgroupFixture points the detection at a cgroup tree of the test's own,
// unified, where this process sits in "/system.slice/agent.service" with
// cgroup.procs, cgroup.controllers and cgroup.subtree_control as the kernel
// would show them, no session bus, and a rootless podman. It returns the
// unit's directory and a record of the processes moveProcesses moved.
func cgroupFixture(t *testing.T) (string, *[]string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "system.slice", "agent.service")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"cgroup.procs":           "4242\n4243\n",
		"cgroup.controllers":     "cpuset cpu io memory pids\n",
		"cgroup.subtree_control": "",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("cpu memory pids\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proc := filepath.Join(t.TempDir(), "cgroup")
	if err := os.WriteFile(proc, []byte("0::/system.slice/agent.service\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var moved []string
	oldProc, oldRoot, oldRun, oldRootful, oldMove := procSelfCgroup, cgroupFSRoot, userRunDir, rootful, moveProcesses
	oldWanted := layoutWanted.Load()
	layoutWanted.Store(false)
	parentMu.Lock()
	oldParent := parentPath
	parentPath = ""
	parentMu.Unlock()
	procSelfCgroup, cgroupFSRoot, userRunDir = proc, root, filepath.Join(t.TempDir(), "run-user")
	rootful = func() bool { return false }
	// The kernel moves a process by its PID written to the new cgroup's
	// procs; an ordinary file only records it.
	moveProcesses = func(from, to string) error {
		pids, err := readPIDs(filepath.Join(from, "cgroup.procs"))
		if err != nil {
			return err
		}
		for _, pid := range pids {
			moved = append(moved, fmt.Sprintf("%d -> %s", pid, filepath.Base(to)))
		}
		return os.WriteFile(filepath.Join(from, "cgroup.procs"), nil, 0o644)
	}
	t.Cleanup(func() {
		procSelfCgroup, cgroupFSRoot, userRunDir, rootful, moveProcesses = oldProc, oldRoot, oldRun, oldRootful, oldMove
		layoutWanted.Store(oldWanted)
		parentMu.Lock()
		parentPath = oldParent
		parentMu.Unlock()
	})
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	return dir, &moved
}

// TestTheAgentLaysItsCgroupOutOnce: the processes move to supervisor, the
// controllers are turned on for the unit's children and for sandboxes, and the
// sandboxes' parent is returned; asked again from supervisor, nothing moves.
func TestTheAgentLaysItsCgroupOutOnce(t *testing.T) {
	dir, moved := cgroupFixture(t)
	got, err := sandboxCgroupParent()
	if err != nil || got != "/system.slice/agent.service/sandboxes" {
		t.Fatalf("sandboxCgroupParent = %q, %v", got, err)
	}
	if want := []string{"4242 -> supervisor", "4243 -> supervisor"}; !slices.Equal(*moved, want) {
		t.Errorf("moved %v, want %v", *moved, want)
	}
	for _, d := range []string{dir, filepath.Join(dir, "sandboxes")} {
		if b, _ := os.ReadFile(filepath.Join(d, "cgroup.subtree_control")); string(b) != "+cpu +memory +pids" {
			t.Errorf("%s/cgroup.subtree_control = %q, want the sandbox controllers", filepath.Base(d), b)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "supervisor")); err != nil || !fi.IsDir() {
		t.Errorf("no supervisor cgroup: %v", err)
	}

	// The next process to ask — a later driver, a child the agent started —
	// sits in supervisor already, and finds the layout as it was left.
	*moved = nil
	if err := os.WriteFile(procSelfCgroup, []byte("0::/system.slice/agent.service/supervisor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "supervisor", "cgroup.subtree_control"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = sandboxCgroupParent()
	if err != nil || got != "/system.slice/agent.service/sandboxes" || len(*moved) != 0 {
		t.Errorf("from supervisor: %q, %v, moved %v; want the same parent and nothing moved", got, err, *moved)
	}
}

// TestOnlyAProcessThatAsksHasItsCgroupLaidOut: a hub's own container
// executor, or any process but the agent, keeps the engine's default and its
// cgroup as it is; the agent, which asks, gets the layout, and a failure is
// tried again on the next start rather than kept.
func TestOnlyAProcessThatAsksHasItsCgroupLaidOut(t *testing.T) {
	dir, moved := cgroupFixture(t)
	if got, err := SandboxCgroupParent(); got != "" || err != nil || len(*moved) != 0 {
		t.Fatalf("unasked: %q, %v, moved %v; want the engine's default and nothing moved", got, err, *moved)
	}
	if issue := RootlessCgroupIssue(); issue != "" {
		t.Errorf("unasked, an issue was reported: %s", issue)
	}

	UseDelegatedCgroup()
	controllers := filepath.Join(dir, "cgroup.controllers")
	if err := os.WriteFile(controllers, []byte("cpuset io\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SandboxCgroupParent(); err == nil {
		t.Fatal("a cgroup without the controllers was laid out")
	}
	if err := os.WriteFile(controllers, []byte("cpu memory pids\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := SandboxCgroupParent()
	if err != nil || got != "/system.slice/agent.service/sandboxes" {
		t.Fatalf("after the failure was fixed: %q, %v; want it tried again", got, err)
	}
	if issue := RootlessCgroupIssue(); issue != "" {
		t.Errorf("laid out, an issue was still reported: %s", issue)
	}
}

// TestAnAgentSystemdStartedInSupervisorMovesNothing: with DelegateSubgroup=,
// systemd 254 and later start the agent in <unit>/supervisor, and the unit's
// cgroup holds no process; the agent only makes sandboxes and turns the
// controllers on.
func TestAnAgentSystemdStartedInSupervisorMovesNothing(t *testing.T) {
	dir, moved := cgroupFixture(t)
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	sup := filepath.Join(dir, "supervisor")
	if err := os.Mkdir(sup, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"cgroup.procs": "4242\n", "cgroup.subtree_control": ""} {
		if err := os.WriteFile(filepath.Join(sup, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(procSelfCgroup, []byte("0::/system.slice/agent.service/supervisor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := sandboxCgroupParent()
	if err != nil || got != "/system.slice/agent.service/sandboxes" {
		t.Fatalf("sandboxCgroupParent = %q, %v", got, err)
	}
	if len(*moved) != 0 {
		t.Errorf("moved %v, want nothing: systemd put the agent where it belongs", *moved)
	}
	for _, d := range []string{dir, filepath.Join(dir, "sandboxes")} {
		if b, _ := os.ReadFile(filepath.Join(d, "cgroup.subtree_control")); string(b) != "+cpu +memory +pids" {
			t.Errorf("%s/cgroup.subtree_control = %q, want the sandbox controllers", filepath.Base(d), b)
		}
	}
}

func TestACgroupWithoutTheControllersIsSaidSo(t *testing.T) {
	dir, _ := cgroupFixture(t)
	if err := os.WriteFile(filepath.Join(dir, "cgroup.controllers"), []byte("cpuset io\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := sandboxCgroupParent(); err == nil || !strings.Contains(err.Error(), "cpu, memory, pids") {
		t.Errorf("sandboxCgroupParent = %v, want the missing controllers named", err)
	}
}

func TestAForeignCgroupIsSaidToNeedDelegation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("making a cgroup another user owns needs root")
	}
	dir, moved := cgroupFixture(t)
	if err := os.Chown(dir, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	_, err := sandboxCgroupParent()
	if err == nil || !strings.Contains(err.Error(), "Delegate=yes") {
		t.Errorf("a foreign cgroup = %v, want a refusal naming Delegate=yes", err)
	}
	if len(*moved) != 0 {
		t.Errorf("processes were moved out of a cgroup that is not this user's: %v", *moved)
	}
}

// Where the engine needs no parent, the agent's cgroup is left alone: on the
// legacy hierarchy, as root, and with a session bus to ask systemd for a scope.
func TestTheCgroupIsLeftAloneWhereTheEngineNeedsNone(t *testing.T) {
	_, moved := cgroupFixture(t)
	run := filepath.Join(t.TempDir(), "xdg")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(run, "bus"))
	if err != nil {
		t.Skipf("no unix socket here: %v", err)
	}
	defer l.Close()
	t.Setenv("XDG_RUNTIME_DIR", run)
	if got, err := sandboxCgroupParent(); got != "" || err != nil {
		t.Errorf("with a session bus: %q, %v", got, err)
	}
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(run, "bus")+",guid=x")
	if !userSessionBus() {
		t.Error("the session bus DBUS_SESSION_BUS_ADDRESS names was not found")
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	rootful = func() bool { return true }
	if got, err := sandboxCgroupParent(); got != "" || err != nil {
		t.Errorf("as root: %q, %v", got, err)
	}
	rootful = func() bool { return false }

	if err := os.Remove(filepath.Join(cgroupFSRoot, "cgroup.controllers")); err != nil {
		t.Fatal(err)
	}
	if got, err := sandboxCgroupParent(); got != "" || err != nil {
		t.Errorf("on the legacy hierarchy: %q, %v", got, err)
	}
	if len(*moved) != 0 {
		t.Errorf("processes were moved where no parent was needed: %v", *moved)
	}
}

// TestRootlessPodmanBuildsOnAPrivateNetwork: buildah refuses a named network
// to a rootless build, so a build that may reach the network gets a user-mode
// stack of its own, and no network is created for it — the runtime here has
// no binary, so any network command would fail the test.
func TestRootlessPodmanBuildsOnAPrivateNetwork(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rt      Runtime
		network string
		disable bool
		want    string
	}{
		{"rootless podman on the bridge", Runtime{Name: RuntimePodman, Rootless: true}, NetworkBridge, false, "private"},
		{"rootless podman with no network", Runtime{Name: RuntimePodman, Rootless: true}, NetworkBridge, true, NetworkNone},
		{"rootless podman, network none", Runtime{Name: RuntimePodman, Rootless: true}, NetworkNone, false, NetworkNone},
		{"docker on the bridge", Runtime{Name: RuntimeDocker}, NetworkBridge, false, NetworkBridge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &Executor{id: "t", rt: tc.rt, opts: Options{Network: tc.network}}
			got, remove, err := e.derivedBuildNetwork(context.Background(), executor.Spec{DisableNetwork: tc.disable})
			if err != nil {
				t.Fatalf("derivedBuildNetwork: %v", err)
			}
			remove()
			if got != tc.want {
				t.Errorf("network = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestStartFailureQuotesTheRuntimesOwnError: podman logs what did not stop it
// before what did. Its log line about a session bus it could not dial says
// "permission denied", and a start that failed for want of iptables was once
// reported as a socket the agent's user could not open. The "Error:" line is
// the failure.
func TestStartFailureQuotesTheRuntimesOwnError(t *testing.T) {
	rt := Runtime{Name: RuntimePodman, Path: "/usr/bin/podman", Rootless: true}
	stderr := `time="2026-12-14T11:12:01Z" level=error msg="failed to move the rootless netns slirp4netns ` +
		`process to the systemd user.slice: dial unix /run/user/0/bus: connect: permission denied"` + "\n" +
		"Error: netavark: No such file or directory (os error 2)\n"
	err := explainRunFailure(rt, "img", cliResult{Stderr: stderr, ExitCode: 126})
	if err == nil || !strings.Contains(err.Error(), "netavark: No such file or directory") {
		t.Fatalf("error = %v, want podman's own Error: line", err)
	}
	if strings.Contains(err.Error(), "socket") || strings.Contains(err.Error(), "level=error") {
		t.Errorf("error = %v, want neither the log line nor a socket remedy", err)
	}
	for in, want := range map[string]string{
		"time=\"x\" level=warning msg=\"a\"\nunparsed reason\n": "unparsed reason",
		"time=\"x\" level=warning msg=\"only a log line\"\n":    `time="x" level=warning msg="only a log line"`,
		"docker: Error response from daemon: boom\n":            "docker: Error response from daemon: boom",
		"": "",
	} {
		if got := failureLine(in); got != want {
			t.Errorf("failureLine(%q) = %q, want %q", in, got, want)
		}
	}
}
