// Package openrouter_test proves, end to end, that a run on the openrouter
// provider reaches OpenRouter only with its starter's own key, and that the
// key never enters the sandbox the run works in.
//
// The suite runs the real processes on loopback, each with its own HOME and
// none of the environment it was started from (an agent running the suite
// inherits its own hub's CLOOP_SECRET_KEY, which is dropped):
//
//   - a hub with single sign-on (`cloop ui`), against an identity provider on
//     loopback (internal/ssohubtest), that refuses to run anything on its own
//     host, keeps its root key in a file (CLOOP_SECRET_KEY_FILE) rather than
//     its environment, and runs its model relay beside its git proxy, with its
//     OpenRouter upstream pointed at the stand-in below. The hub's own
//     environment holds an OpenRouter key too, which no person's run may ever
//     spend;
//   - an enrolled device (`cloop executor agent`, host mode) whose work root
//     the hub cannot see, so a run there is a sandbox the hub hands a project
//     to and gets an outcome back from;
//   - a stand-in for openrouter.ai on httptest with TLS, which the hub trusts
//     the way an organisation's hub trusts a gateway's CA. It serves
//     /api/v1/chat/completions, streamed and not, /api/v1/models and
//     /api/v1/key, records the Authorization header and User-Agent of every
//     request, refuses any key that is not a person's, and answers a task by
//     the marker in its title: [or:hold] holds the call until the suite lets
//     it go, [or:429] is rate limited once, [or:402] is out of credits.
//
// Four people use the hub. alice (a maintainer of the project) pastes her key
// into the project's OpenRouter key card, carol (an operator) stores hers on the
// Secrets tab and grants it to the project, and bob (an operator) and the
// administrator have none. The scenes, in order:
//
//   - alice's run completes two tasks through OpenRouter on the device. While
//     its first call is held, the suite reads every process of the workload:
//     its environment holds the relay's address and a session token, and no
//     key; its files and the lease directory hold none either. The second task
//     is rate limited once and retried. Every request that reached the stand-in
//     carried alice's key and the relay's User-Agent naming a session the hub
//     minted for her run. Spend: each generation the stand-in billed is on the
//     usage ledger exactly once, with OpenRouter's reported cost, charged to
//     alice's daily counters once, and the project's cost ledger totals the
//     same. The run's dashboard catalogue and key status are fetched with
//     alice's key and show no key.
//   - a task the stand-in answers 402 fails with the reason and what to do
//     about it, is not done, and costs nothing.
//   - carol's run spends carol's key, never alice's.
//   - bob, and the administrator, have no key: their runs are refused with
//     409 harness_credential_missing before anything is dispatched — no
//     executor session, no relay session, no request upstream.
//   - afterwards, none of the three keys (alice's, carol's, the hub's own) is
//     in any file under the suite's directory — the hub's control plane and
//     its databases, the project, the device's work root with its copy of the
//     project, every home — nor in the hub's or the agent's log, nor in a row
//     of the project's event history, the hub's audit trail or the provider
//     call log, in any form a tool writes it in; and the stand-in never saw
//     the hub's key or a relay token.
//
// It needs only the cloop binary, on Linux (it reads the workload's
// environment from /proc), so it is opt-in:
//
//	CLOOP_OPENROUTER_E2E=1 go test ./tests/openrouter/ -v -count=1 -timeout 15m
//
// or `make test-openrouter`. CLOOP_OPENROUTER_BIN names a cloop binary to use;
// otherwise the suite builds one. CLOOP_OPENROUTER_KEEP=1 keeps the suite's
// directory and prints where it is.
package openrouter_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/blechschmidt/cloop/internal/hometest"
)

// keepEnv keeps the suite's directory for a look afterwards.
const keepEnv = "CLOOP_OPENROUTER_KEEP"

// optIn skips the suite unless it was asked for, or where it cannot run.
func optIn(t *testing.T) {
	t.Helper()
	if os.Getenv("CLOOP_OPENROUTER_E2E") != "1" {
		t.Skip("set CLOOP_OPENROUTER_E2E=1 to run the OpenRouter suite")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the suite reads the workload's environment from /proc")
	}
}

var (
	builtOnce sync.Once
	builtBin  string
	builtErr  error
)

// cloopBinary is the cloop under test: the one CLOOP_OPENROUTER_BIN names, or
// one built once for the whole test binary.
func cloopBinary(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("CLOOP_OPENROUTER_BIN"); bin != "" {
		if _, err := os.Stat(bin); err != nil {
			t.Fatalf("CLOOP_OPENROUTER_BIN names %s: %v", bin, err)
		}
		return bin
	}
	builtOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cloop-openrouter-bin-*")
		if err != nil {
			builtErr = err
			return
		}
		builtBin = filepath.Join(dir, "cloop")
		_, thisFile, _, _ := runtime.Caller(0)
		build := exec.Command("go", "build", "-o", builtBin, ".")
		build.Dir = filepath.Join(filepath.Dir(thisFile), "..", "..")
		build.Env = append(os.Environ(), goCaches...)
		if out, err := build.CombinedOutput(); err != nil {
			builtErr = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if builtErr != nil {
		t.Fatal(builtErr)
	}
	return builtBin
}

// goCaches are Go's cache locations as they were before TestMain moved HOME:
// the build the suite makes would otherwise start cold in the isolated home,
// and fill it with a gigabyte of objects.
var goCaches []string

func TestMain(m *testing.M) {
	if os.Getenv("CLOOP_OPENROUTER_E2E") == "1" && os.Getenv("CLOOP_OPENROUTER_BIN") == "" {
		for _, k := range []string{"GOCACHE", "GOMODCACHE", "GOPATH"} {
			if out, err := exec.Command("go", "env", k).Output(); err == nil {
				if v := strings.TrimSpace(string(out)); v != "" {
					goCaches = append(goCaches, k+"="+v)
				}
			}
		}
	}
	code := hometest.Isolate(m)
	if builtBin != "" {
		_ = os.RemoveAll(filepath.Dir(builtBin))
	}
	os.Exit(code)
}
