package localprocess

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hostsandbox"
)

// TestRestrictPayloadsReachesTheProcess (Task 20554): an executor told to
// starts its payloads with no_new_privs and the user-namespace filter, and one
// not told leaves them as its own process is.
func TestRestrictPayloadsReachesTheProcess(t *testing.T) {
	if has, err := hostsandbox.ProcessHasNoNewPrivs(); err != nil || has {
		t.Skipf("this test process already runs with no_new_privs (%v)", err)
	}
	run := func(on bool) string {
		ex := New("test")
		ex.SetRestrictPayloads(on)
		res, err := executor.Run(context.Background(), ex, executor.Spec{
			Argv:    []string{"/bin/sh", "-c", "grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status"},
			WorkDir: t.TempDir(),
		})
		if err != nil {
			t.Fatalf("run: %v\n%s", err, res.Output)
		}
		return string(res.Output)
	}
	if out := run(true); !strings.Contains(out, "NoNewPrivs:\t1") || !strings.Contains(out, "Seccomp:\t2") {
		t.Errorf("with the option, the payload ran without no_new_privs or its filter:\n%s", out)
	}
	if out := run(false); !strings.Contains(out, "NoNewPrivs:\t0") {
		t.Errorf("without it, the payload had the flag anyway:\n%s", out)
	}
}

// TestRestrictPayloadsRefusesWhatItCannotWrap: a payload that would have to
// run without the restrictions is refused, not started without them.
func TestRestrictPayloadsRefusesWhatItCannotWrap(t *testing.T) {
	ex := New("test")
	ex.SetRestrictPayloads(true)
	_, err := ex.Start(context.Background(), executor.Spec{
		Argv:    []string{t.TempDir() + "/absent"},
		WorkDir: t.TempDir(),
	})
	if err == nil || !strings.Contains(err.Error(), "no_new_privs") {
		t.Errorf("Start = %v, want a refusal naming no_new_privs", err)
	}
}

// TestASandboxedPayloadIsDeniedUserNamespacesWhenItsSandboxAsks: the flag on
// a HostSandbox reaches the helper's policy, so a confined payload of an
// agent that gave up RestrictNamespaces=~user cannot make one either.
func TestASandboxedPayloadIsDeniedUserNamespacesWhenItsSandboxAsks(t *testing.T) {
	if err := hostsandbox.Available(); err != nil {
		t.Skipf("no host sandbox here: %v", err)
	}
	if _, err := os.Stat("/usr/bin/unshare"); err != nil {
		t.Skip("no unshare(1) here")
	}
	run := func(deny bool) string {
		res, err := executor.Run(context.Background(), New("test"), executor.Spec{
			Argv: []string{"/bin/sh", "-c",
				"if unshare -U true 2>/dev/null; then echo USERNS-CREATED; else echo USERNS-REFUSED; fi"},
			WorkDir:     t.TempDir(),
			HostSandbox: &executor.HostSandbox{DenyUserNamespaces: deny},
		})
		if err != nil {
			t.Fatalf("run: %v\n%s", err, res.Output)
		}
		return string(res.Output)
	}
	if out := run(true); !strings.Contains(out, "USERNS-REFUSED") {
		t.Errorf("a sandbox that asks: %s", out)
	}
	if os.Geteuid() == 0 {
		if out := run(false); !strings.Contains(out, "USERNS-CREATED") {
			t.Errorf("a sandbox that does not ask: %s", out)
		}
	}
}
