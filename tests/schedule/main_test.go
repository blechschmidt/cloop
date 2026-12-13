// Package schedule_test proves a project's schedules end to end, with real hub
// processes and the real dispatcher: a schedule creates one task per fire
// time, starts runs only as its owner within the owner's access and budgets,
// and never fires twice.
//
// One test, TestSchedulesEndToEnd, plays six scenes in order on one hub with
// single sign-on (a fake identity provider on loopback, as in tests/upgrade):
//
//   - on-time: a schedule fires when its time comes, creates exactly one task,
//     and the run it starts acting for the schedule's owner finishes that task
//     on the executor the project is bound to;
//   - overlap: a firing that comes due while the previous firing's task still
//     runs is skipped, and the next one after that task finished creates one;
//   - downtime: a hub that is stopped across two fire times creates exactly one
//     catch-up task when it starts again, under the run_once policy, and none
//     under skip;
//   - owner-removed: a schedule whose owner was removed from the project fires
//     nothing and is turned off;
//   - held-and-spent: a firing is skipped, with the reason, while the project's
//     customer is held, while the owner's daily budget is spent, and while the
//     project's own daily budget is spent, and creates its task once none is;
//   - two-members: with two hub processes serving one control plane, each fire
//     time creates one task, including the one whose firing the leader had
//     claimed when it was killed.
//
// The hubs are tests/schedule/schedhub, which is cloop's whole CLI with one
// difference: the clock the hub fires schedules by runs ahead of the wall
// clock by an offset the suite writes to a file (ui.SetScheduleClock). A
// schedule fires again five minutes later at the soonest, and a firing is
// missed only once it is more than ten minutes late, so the suite moves that
// clock instead of waiting. Everything else in the hub keeps the wall clock.
//
// The harness is a stand-in claude on PATH. Every process gets its own HOME
// and CLOOP_HOME under the test's directory, with no inherited CLOOP_*,
// Claude, Copilot or GitHub variable: CLOOP_SECRET_KEY is unset, as on a fresh
// runner. The hubs listen on loopback. They serve six projects on their own
// host, so every run is in the host sandbox, which needs Landlock (Linux 6.2
// or later): without it the suite skips.
//
// The suite builds cloop and starts several processes, so it is opt-in:
//
//	CLOOP_SCHEDULE_E2E=1 go test ./tests/schedule/ -v -count=1 -timeout 15m
//
// CLOOP_SCHEDULE_BIN names a build of ./tests/schedule/schedhub to use instead
// of building one (CI builds it with -race). CLOOP_SCHEDULE_KEEP=1 keeps the
// test's directory, the hubs' logs among it, for a look afterwards.
package schedule_test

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
	"github.com/blechschmidt/cloop/pkg/hostsandbox"
)

// The variables the suite reads.
const (
	enableEnv = "CLOOP_SCHEDULE_E2E"
	binEnv    = "CLOOP_SCHEDULE_BIN"
	keepEnv   = "CLOOP_SCHEDULE_KEEP"
)

// optIn skips a test unless the suite was asked for.
func optIn(t *testing.T) {
	t.Helper()
	if os.Getenv(enableEnv) != "1" {
		t.Skipf("set %s=1 to run the schedules suite: it builds cloop and runs hub processes", enableEnv)
	}
	if runtime.GOOS != "linux" {
		t.Skipf("the suite runs cloop's hub on Linux, and this is %s", runtime.GOOS)
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is required for the stand-in harness")
	}
	// The hub serves several projects on its own host, so it runs each in the
	// host sandbox, which needs Landlock.
	if err := hostsandbox.Available(); err != nil {
		t.Skipf("the hub's runs on its own host need its sandbox: %v", err)
	}
}

var (
	builtOnce sync.Once
	builtBin  string
	builtErr  error
)

// hubBinary is the build of schedhub under test: the one the environment
// names, or one built once for the whole test binary.
func hubBinary(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv(binEnv); bin != "" {
		abs, err := filepath.Abs(bin)
		if err == nil {
			_, err = os.Stat(abs)
		}
		if err != nil {
			t.Fatalf("%s=%s: %v", binEnv, bin, err)
		}
		return abs
	}
	builtOnce.Do(func() {
		_, thisFile, _, _ := runtime.Caller(0)
		repo := filepath.Join(filepath.Dir(thisFile), "..", "..")
		dir, err := os.MkdirTemp("", "cloop-schedule-bin-*")
		if err != nil {
			builtErr = err
			return
		}
		builtBin = filepath.Join(dir, "cloop")
		build := exec.Command("go", "build", "-o", builtBin, "./tests/schedule/schedhub")
		build.Dir = repo
		build.Env = append(os.Environ(), goCaches...)
		if out, err := build.CombinedOutput(); err != nil {
			builtErr = fmt.Errorf("build tests/schedule/schedhub: %v\n%s", err, out)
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
	if os.Getenv(enableEnv) == "1" && os.Getenv(binEnv) == "" {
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
