// Package egressinject_test proves, end to end, that a proxy-only credential
// never reaches a workload while the workload uses it.
//
// A project binds proxy-only credentials (egress_credential secrets) to
// services: the hub's egress proxy presents each on the project's runs'
// requests there, and the run never holds one. This suite runs the real
// thing: a `cloop ui` hub with a private HOME and its own secret key,
// listening on loopback, hosting the egress proxy, with a container executor
// whose sandboxes sit on an --internal network where the proxy is the only
// way out. The credentials are stored and bound through the hub, with `cloop
// secret add --egress-only` and `cloop project egress bind`, as a person does
// from a terminal: one per HTTP scheme the proxy presents (basic, bearer,
// header, query, cookie, digest, both OAuth 2.0 grants, AWS SigV4 and a
// client certificate), a password for a git server over HTTPS, and an SSH key
// for a git server over SSH.
//
// The run's stand-in harness (testdata/claude) calls each service with curl,
// clones and pushes over HTTPS and over SSH, and then attacks: it sends its
// own Authorization (and key, cookie and parameter) to a path that echoes
// back what arrived, follows a redirect from a bound service to a host of its
// own, goes around the proxy, uses the SSH relay for a host no binding names
// and as another user, and keeps the session's credential for a later run.
// It keeps everything it saw where a real agent would: in the workspace, in
// the task's attachments, in the commits it pushes and in its output.
//
// The suite then looks for every value of every credential — as stored and
// in every form a tool writes it in, plus the access tokens, Digest
// responses and SigV4 signatures the proxy worked out from them — in:
//
//   - the live sandbox, read as root with every capability: every file, every
//     process's environment, arguments and file descriptors, and every
//     region of every process's memory that can hold what it received
//     (testdata/sandboxdump);
//   - the container's configuration and its log;
//   - the run's logs: the hub's log and the run's transcript and artifacts;
//   - the task's attachments, read back through the hub;
//   - the event history: the project's journal and the hub's audit trail,
//     both databases searched byte for byte;
//   - the commits pushed to both forges, every object uncompressed;
//
// and checks what each service saw: the credential on every bound request,
// the run's own values never, and on the attacker's host and every path no
// binding names, nothing of any credential. A second run tries the first
// run's session after that run ended, from its own sandbox, and the suite
// tries it from outside too.
//
// It needs Docker, git and the docker bridge, so it is opt-in:
//
//	CLOOP_EGRESSINJECT_E2E=1 go test ./tests/egressinject/ -v -count=1 -timeout 20m
//
// or `make test-egressinject`. CLOOP_EGRESSINJECT_BIN (or CLOOP_FLAGSHIP_BIN,
// as CI's flagship job builds it) names a static cloop to use; otherwise the
// suite builds one. CLOOP_EGRESSINJECT_KEEP=1 keeps the test's directory, and
// prints where it is.
package egressinject_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/hometest"
)

// imageBase is the sandbox image's base, pinned by digest as the other
// container suites pin it, so CI pulls it once for all of them.
const imageBase = "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"

// imagePackages are what the stand-in harness runs besides cloop: curl, git
// and OpenSSH's client. CI builds this layer in a step of its own, with
// retries, so a mirror's failure is named there.
const imagePackages = "git curl openssh-client"

// optIn skips a test unless the suite was asked for, or when it cannot run.
func optIn(t *testing.T) {
	t.Helper()
	if os.Getenv("CLOOP_EGRESSINJECT_E2E") != "1" {
		t.Skip("set CLOOP_EGRESSINJECT_E2E=1 to run the proxy-only credential suite (needs Docker and git)")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	if out, err := exec.Command("docker", "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		t.Skipf("docker is not usable: %v %s", err, out)
	}
}

var (
	builtOnce sync.Once
	builtBin  string
	builtErr  error
)

// cloopBinary is the static cloop under test: the one the environment names,
// or one built once for the whole test binary. Static, because the sandbox
// image is Alpine.
func cloopBinary(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"CLOOP_EGRESSINJECT_BIN", "CLOOP_FLAGSHIP_BIN"} {
		if bin := os.Getenv(name); bin != "" {
			if _, err := os.Stat(bin); err != nil {
				t.Fatalf("%s names %s: %v", name, bin, err)
			}
			return bin
		}
	}
	builtOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cloop-egressinject-bin-*")
		if err != nil {
			builtErr = err
			return
		}
		builtBin = filepath.Join(dir, "cloop")
		builtErr = goBuild(builtBin, ".")
	})
	if builtErr != nil {
		t.Fatal(builtErr)
	}
	return builtBin
}

// goBuild builds pkg of this module, statically, to out.
func goBuild(out, pkg string) error {
	_, thisFile, _, _ := runtime.Caller(0)
	repo := filepath.Join(filepath.Dir(thisFile), "..", "..")
	build := exec.Command("go", "build", "-trimpath", "-o", out, pkg)
	build.Dir = repo
	build.Env = append(append(os.Environ(), goCaches...), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("go build %s: %v\n%s", pkg, err, out)
	}
	return nil
}

// buildImage builds the sandbox image: the pinned base with curl, git and
// ssh, the cloop under test, the stand-in harness as claude, and the dump
// tool the suite runs in the live sandbox.
func buildImage(t *testing.T, bin string) string {
	t.Helper()
	dir := t.TempDir()
	if err := goBuild(filepath.Join(dir, "sandboxdump"), "./tests/egressinject/testdata/sandboxdump"); err != nil {
		t.Fatal(err)
	}
	_, thisFile, _, _ := runtime.Caller(0)
	copyFile(t, bin, filepath.Join(dir, "cloop"), 0o755)
	copyFile(t, filepath.Join(filepath.Dir(thisFile), "testdata", "claude"), filepath.Join(dir, "claude"), 0o755)
	// OpenSSH will not start for a uid with no passwd entry ("No user exists
	// for uid 1000"), and the container driver runs the sandbox as the uid
	// that owns the project's directory: the image names that uid, as an
	// image meant for SSH through the relay has to.
	writeFile(t, filepath.Join(dir, "Dockerfile"), "FROM "+imageBase+"\n"+
		"RUN apk add --no-cache "+imagePackages+"\n"+
		fmt.Sprintf("RUN adduser -D -u %d -h /home/sandbox sandbox\n", sandboxUser())+
		"COPY cloop claude sandboxdump /usr/local/bin/\n"+
		"RUN chmod 0755 /usr/local/bin/cloop /usr/local/bin/claude /usr/local/bin/sandboxdump\n")
	h := sha256.New()
	for _, f := range []string{"cloop", "claude", "sandboxdump", "Dockerfile"} {
		data, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		h.Write(data)
	}
	tag := "cloop-egressinject-e2e:" + hex.EncodeToString(h.Sum(nil)[:6])
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "build", "-q", "-t", tag, dir).CombinedOutput(); err != nil {
		t.Fatalf("docker build: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", tag).Run() })
	return tag
}

// goCaches are Go's cache locations as they were before TestMain moved HOME:
// the builds the suite makes would otherwise start cold in the isolated
// home, and fill it with a gigabyte of objects.
var goCaches []string

func TestMain(m *testing.M) {
	if os.Getenv("CLOOP_EGRESSINJECT_E2E") == "1" {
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

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func copyFile(t *testing.T, from, to string, mode os.FileMode) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, mode); err != nil {
		t.Fatal(err)
	}
}
