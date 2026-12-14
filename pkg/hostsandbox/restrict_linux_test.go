//go:build linux

package hostsandbox

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// nsProbeArg makes this test binary try every way into a user namespace and
// print how each was answered (probeUserNamespaces). Chosen by argv, like
// byHandleArg: the helpers pass argv through untouched.
const nsProbeArg = "__hostsandbox-test-userns"

// probeUserNamespaces is the child mode nsProbeArg selects. Each line is
// "<call>=<errno or ok>".
func probeUserNamespaces() int {
	name := func(err error) string {
		var errno syscall.Errno
		switch {
		case err == nil:
			return "ok"
		case errors.As(err, &errno):
			return unix.ErrnoName(errno)
		}
		return err.Error()
	}
	// unshare(2): a Go program has threads, so the kernel itself answers
	// EINVAL; the filter answers first, with EPERM.
	fmt.Printf("unshare=%s\n", name(unix.Unshare(unix.CLONE_NEWUSER)))
	// clone(2), the way Go starts a child in new namespaces.
	pid, err := syscall.ForkExec("/bin/true", []string{"true"},
		&syscall.ProcAttr{Sys: &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER}})
	if err == nil {
		var ws syscall.WaitStatus
		_, _ = syscall.Wait4(pid, &ws, 0, nil)
	}
	fmt.Printf("clone=%s\n", name(err))
	// clone3(2) with no arguments: the kernel answers EINVAL, the filter
	// ENOSYS, which sends libc back to clone(2).
	_, _, e := unix.Syscall(unix.SYS_CLONE3, 0, 0, 0)
	if e == 0 {
		fmt.Println("clone3=ok")
	} else {
		fmt.Printf("clone3=%s\n", unix.ErrnoName(e))
	}
	// setns(2) into this process's own user namespace: the kernel answers
	// EINVAL, the filter EPERM, for nstype 0 and for CLONE_NEWUSER alike.
	fd, err := unix.Open("/proc/self/ns/user", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		fmt.Printf("setns-open=%s\n", name(err))
		return 0
	}
	fmt.Printf("setns0=%s\n", name(unix.Setns(fd, 0)))
	fmt.Printf("setnsuser=%s\n", name(unix.Setns(fd, unix.CLONE_NEWUSER)))
	_ = unix.Close(fd)
	return 0
}

func probeResults(t *testing.T, out []byte) map[string]string {
	t.Helper()
	got := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			got[k] = v
		}
	}
	return got
}

// TestRestrictHelperRefusesEveryWayIntoAUserNamespace (Task 20554): what
// RestrictNamespaces=~user did for the agent's unit, the restrict helper does
// for one program. The unrestricted control shows the kernel's own answers,
// which differ, so the restricted ones are the filter's.
func TestRestrictHelperRefusesEveryWayIntoAUserNamespace(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(restricted bool) map[string]string {
		cmd := exec.Command(self, nsProbeArg)
		if restricted {
			if err := WithRestrictions(cmd); err != nil {
				t.Fatalf("WithRestrictions: %v", err)
			}
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("probe: %v\n%s", err, out)
		}
		return probeResults(t, out)
	}

	got := run(true)
	for call, want := range map[string]string{
		"unshare": "EPERM", "clone": "EPERM", "clone3": "ENOSYS", "setns0": "EPERM", "setnsuser": "EPERM",
	} {
		if got[call] != want {
			t.Errorf("restricted %s = %q, want %s", call, got[call], want)
		}
	}
	control := run(false)
	for call, want := range map[string]string{"clone3": "EINVAL", "setns0": "EINVAL", "setnsuser": "EINVAL"} {
		if control[call] != want {
			t.Errorf("unrestricted %s = %q, want the kernel's %s", call, control[call], want)
		}
	}
}

// TestRestrictHelperSetsNoNewPrivsAndBecomesTheProgram: the program runs with
// no_new_privs and a seccomp filter, as the same process (pid), with its own
// argv, environment and exit status — what a driver tracking it relies on.
func TestRestrictHelperSetsNoNewPrivsAndBecomesTheProgram(t *testing.T) {
	if has, err := ProcessHasNoNewPrivs(); err != nil || has {
		t.Skipf("this test process already runs with no_new_privs (%v)", err)
	}
	script := `grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status; echo "pid=$$ argv0=$0 arg=$1 env=$NNP_TEST"; exit 7`
	run := func(wrap bool) (string, int, int) {
		cmd := exec.Command("/bin/sh", "-c", script, "zero", "one")
		cmd.Env = append(os.Environ(), "NNP_TEST=kept")
		if wrap {
			if err := WithRestrictions(cmd); err != nil {
				t.Fatalf("WithRestrictions: %v", err)
			}
		}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pid := cmd.Process.Pid
		err := cmd.Wait()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("wait: %v\n%s", err, out.String())
		}
		return out.String(), pid, exitErr.ExitCode()
	}

	out, pid, code := run(true)
	if !strings.Contains(out, "NoNewPrivs:\t1") || !strings.Contains(out, "Seccomp:\t2") {
		t.Errorf("the program ran without no_new_privs or its filter:\n%s", out)
	}
	if want := "pid=" + strconv.Itoa(pid) + " argv0=zero arg=one env=kept"; !strings.Contains(out, want) {
		t.Errorf("output %q does not carry %q: the program is not the same process with its own argv and env",
			out, want)
	}
	if code != 7 {
		t.Errorf("exit status = %d, want the program's own 7", code)
	}
	if out, _, _ := run(false); !strings.Contains(out, "NoNewPrivs:\t0") {
		t.Errorf("the unwrapped control already has no_new_privs:\n%s", out)
	}
}

// TestRestrictHelperResolvesARelativeProgramFromItsDirectory: "./run.sh" in
// cmd.Dir is the file the child would have run.
func TestRestrictHelperResolvesARelativeProgramFromItsDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "run.sh"), []byte("#!/bin/sh\necho ran-$(basename \"$PWD\")\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("./run.sh")
	cmd.Dir = dir
	if err := WithRestrictions(cmd); err != nil {
		t.Fatalf("WithRestrictions: %v", err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ran-"+filepath.Base(dir) {
		t.Errorf("output = %q, %v", out, err)
	}
}

// TestRestrictHelperRefusesWhatCouldNotStart: a missing or non-executable
// program fails at the wrap, as it would have at Start, rather than as the
// exit status of a process that did start; a program PATH did not find is left
// for Start to report as before.
func TestRestrictHelperRefusesWhatCouldNotStart(t *testing.T) {
	dir := t.TempDir()
	if err := WithRestrictions(exec.Command(filepath.Join(dir, "absent"))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing program: %v, want not-exist", err)
	}
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WithRestrictions(exec.Command(plain)); !errors.Is(err, os.ErrPermission) {
		t.Errorf("non-executable program: %v, want permission", err)
	}
	cmd := exec.Command("cloop-no-such-program-t20554")
	if err := WithRestrictions(cmd); err != nil {
		t.Errorf("a program PATH did not find: %v, want it left for Start", err)
	}
	if err := cmd.Run(); !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("Start = %v, want PATH's own not-found", err)
	}
	started := exec.Command("/bin/true")
	if err := started.Run(); err != nil {
		t.Fatal(err)
	}
	if err := WithRestrictions(started); err == nil {
		t.Error("a command that already ran was rewritten")
	}
}

// TestHelpersHoldTheLoadersVariables: a helper is this binary, and a cgo build
// of it is dynamically linked, so the loader's variables the workload's
// environment names are renamed while it starts and handed back, as they were,
// to the program — and a held name the workload set itself is not.
func TestHelpersHoldTheLoadersVariables(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", `env | grep -E '^(LD_|GLIBC_TUNABLES|CLOOP_HELD_ENV_)' | sort`)
	cmd.Env = append(os.Environ(), "LD_RIG_T20554=preload-me", "GLIBC_TUNABLES=glibc.malloc.check=0",
		heldEnvPrefix+"LD_SMUGGLED=1")
	if err := WithRestrictions(cmd); err != nil {
		t.Fatal(err)
	}
	for _, kv := range cmd.Env {
		if strings.HasPrefix(kv, "LD_") || strings.HasPrefix(kv, "GLIBC_TUNABLES=") {
			t.Errorf("the helper is started with the loader's %q", kv)
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run: %v\n%s", err, out)
	}
	got := strings.Fields(string(out))
	for _, want := range []string{"GLIBC_TUNABLES=glibc.malloc.check=0", "LD_RIG_T20554=preload-me"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the program lost %s: %v", want, got)
		}
	}
	if strings.Contains(string(out), "CLOOP_HELD_ENV_") || strings.Contains(string(out), "LD_SMUGGLED") {
		t.Errorf("the program got a held name or a smuggled variable: %v", got)
	}
}

// TestTheHostSandboxDeniesUserNamespacesWhenAsked: the full helper installs the
// same filter when its policy says so (an agent that gave up
// RestrictNamespaces=~user for podman asks on every payload it confines), and
// leaves a policy that does not ask as it was.
func TestTheHostSandboxDeniesUserNamespacesWhenAsked(t *testing.T) {
	f := newSandboxFixture(t)
	script := `if unshare -U true 2>/dev/null; then echo USERNS-CREATED; else echo USERNS-REFUSED; fi`
	for _, ns := range modes() {
		t.Run(modeName(ns), func(t *testing.T) {
			p := f.policy(ns, script)
			p.DenyUserNamespaces = true
			if out, code := f.run(t, p); code != 0 || !strings.Contains(out, "USERNS-REFUSED") {
				t.Errorf("asked to deny user namespaces: exit %d\n%s", code, out)
			}
			if os.Geteuid() != 0 {
				return // an unprivileged control may be refused by the kernel's own policy
			}
			p.DenyUserNamespaces = false
			if out, code := f.run(t, p); code != 0 || !strings.Contains(out, "USERNS-CREATED") {
				t.Errorf("not asked: exit %d\n%s", code, out)
			}
		})
	}
}

func TestRestrictRequestedOnlyByAYes(t *testing.T) {
	for v, want := range map[string]bool{"1": true, "true": true, "yes": true, "on": true, " ON ": true,
		"": false, "0": false, "false": false, "maybe": false} {
		if got := RestrictPayloadsRequested(v); got != want {
			t.Errorf("RestrictPayloadsRequested(%q) = %t, want %t", v, got, want)
		}
	}
	if IsRestrictInvocation([]string{"cloop", RestrictArg, "/bin/true"}) {
		t.Error("an invocation with no argv0 was accepted")
	}
	if !IsRestrictInvocation([]string{"cloop", RestrictArg, "/bin/true", "true"}) {
		t.Error("a well-formed invocation was refused")
	}
	if IsInvocation([]string{"cloop", RestrictArg}) {
		t.Error("the full helper claims the restrict helper's argument")
	}
}
