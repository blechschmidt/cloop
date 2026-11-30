package serviceprovider_test

// helpers_test.go: how the suite drives its tools and the hub. Everything
// that touches the cluster shells out to the tools an operator uses — docker,
// kubectl, helm — so a failure reads the way it would at a terminal.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// realHome is HOME as the test binary found it, before hometest isolated it:
// docker and helm keep their state under it.
var realHome string

// toolEnv is the environment for go, docker, helm and kubectl.
func toolEnv() []string {
	env := os.Environ()
	if realHome != "" {
		env = append(env, "HOME="+realHome)
	}
	return env
}

// processEnv is the environment for the cloop processes the test starts: this
// process's, without anything cloop or a model client would read from it. A
// test run from a hub's own run inherits that hub's CLOOP_SECRET_KEY and task
// id; a test hub must have neither.
func processEnv(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(k, "CLOOP_"), strings.HasPrefix(k, "ANTHROPIC_"), strings.HasPrefix(k, "CLAUDE_"),
			strings.HasPrefix(k, "AZURE_"), strings.HasPrefix(k, "STRIPE_"), strings.HasPrefix(k, "PAYPAL_"),
			k == "KUBECONFIG", k == "HOME", k == "XDG_CONFIG_HOME", k == "CREDENTIALS_DIRECTORY",
			k == "SSL_CERT_FILE", k == "SSL_CERT_DIR", k == "HTTPS_PROXY", k == "https_proxy", k == "HTTP_PROXY",
			k == "http_proxy", k == "ALL_PROXY", k == "all_proxy", k == "NO_PROXY", k == "no_proxy":
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

// tool runs command-line tools with the cluster's kubeconfig.
type tool struct {
	t          *testing.T
	kubeconfig string
}

// run executes name args with stdin and returns the combined output. It fails
// the test unless allowFail.
func (x tool) run(ctx context.Context, stdin []byte, allowFail bool, name string, args ...string) (string, error) {
	x.t.Helper()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(toolEnv(), "KUBECONFIG="+x.kubeconfig)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil && !allowFail {
		x.t.Fatalf("%s %s: %v\n%s", name, strings.Join(redactArgs(args), " "), err, tail(out.String(), 60))
	}
	return out.String(), err
}

// capture runs name args and returns stdout and stderr apart.
func (x tool) capture(ctx context.Context, stdin []byte, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(toolEnv(), "KUBECONFIG="+x.kubeconfig)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// out runs kubectl and returns its stdout alone, failing the test with both
// streams when it fails: a value the test parses must not include a warning.
func (x tool) out(ctx context.Context, args ...string) string {
	x.t.Helper()
	stdout, stderr, err := x.capture(ctx, nil, "kubectl", args...)
	if err != nil {
		x.t.Fatalf("kubectl %s: %v\n%s\n%s", strings.Join(redactArgs(args), " "), err, tail(stdout, 30), tail(stderr, 30))
	}
	return strings.TrimSpace(stdout)
}

// may runs kubectl and returns its stdout, or the error and both streams,
// without failing the test: for polling.
func (x tool) may(ctx context.Context, args ...string) (string, error) {
	stdout, stderr, err := x.capture(ctx, nil, "kubectl", args...)
	if err != nil {
		return stdout + stderr, err
	}
	return strings.TrimSpace(stdout), nil
}

// apply submits objects (each a JSON-able value) with kubectl apply.
func (x tool) apply(ctx context.Context, objects ...any) {
	x.t.Helper()
	b, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": objects})
	if err != nil {
		x.t.Fatal(err)
	}
	x.run(ctx, b, false, "kubectl", "apply", "-f", "-")
}

// redactArgs keeps a credential passed by flag out of a failure message.
func redactArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.Contains(a, "cloop_pool1_") || strings.Contains(a, "BEGIN CERTIFICATE") ||
			strings.Contains(a, "sk_test_") || strings.Contains(a, "whsec_") || strings.Contains(a, "SECRET") ||
			strings.Contains(a, "OAUTH_TOKEN") || strings.Contains(a, "K3S_TOKEN") {
			a = "<redacted>"
		}
		out[i] = a
	}
	return out
}

func tail(s string, lines int) string {
	parts := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(parts) > lines {
		parts = parts[len(parts)-lines:]
	}
	return strings.Join(parts, "\n")
}

// waitFor polls cond every two seconds until it reports done, failing the
// test after timeout with what it waited for and the last thing cond said.
func waitFor(t *testing.T, what string, timeout time.Duration, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		done, note := cond()
		if done {
			return
		}
		if note != "" {
			last = note
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s; last: %s", timeout, what, last)
		}
		time.Sleep(2 * time.Second)
	}
}

// hubClient speaks the test hub's REST API over its TLS, as its administrator.
type hubClient struct {
	t     *testing.T
	base  string
	token string
	http  *http.Client
}

// newHubClient trusts exactly the suite's CA.
func newHubClient(t *testing.T, base, token string, roots *x509.CertPool) hubClient {
	t.Helper()
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, Proxy: nil}
	return hubClient{t: t, base: base, token: token, http: &http.Client{Timeout: 60 * time.Second, Transport: tr}}
}

// call sends method path with body (JSON-encoded unless nil) and decodes a
// 2xx response into out when it is non-nil.
func (h hubClient) call(method, path string, body, out any) (int, string) {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			h.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, h.base+path, rd)
	if err != nil {
		h.t.Fatal(err)
	}
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.http.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			h.t.Fatalf("%s %s: decode %q: %v", method, path, tail(string(raw), 5), err)
		}
	}
	return resp.StatusCode, string(raw)
}

// get is a GET that reports a transport error instead of failing the test:
// for polling a hub that may not be listening yet.
func (h hubClient) get(path string) (int, string, error) {
	req, err := http.NewRequest(http.MethodGet, h.base+path, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+h.token)
	resp, err := h.http.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(raw), nil
}

// must is call failing the test on anything but a 2xx.
func (h hubClient) must(method, path string, body, out any) {
	h.t.Helper()
	if code, raw := h.call(method, path, body, out); code >= 300 {
		h.t.Fatalf("%s %s: HTTP %d: %s", method, path, code, tail(raw, 10))
	}
}

// post sends a raw body with headers, as a billing system delivers a
// notification: no token, the body exactly as signed.
func (h hubClient) post(path string, body []byte, header http.Header) (int, string) {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.base+path, bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.http.Do(req)
	if err != nil {
		h.t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(raw)
}

// clusterAddress is this host's address on a docker network: the gateway of
// its bridge, which containers on the network — and the Pods inside the
// cluster's nodes, through their NAT — reach this host at. It is a private
// IPv4 address, never loopback, which is the point: the hub and every fake
// listen there alone.
func clusterAddress(t *testing.T, gateway string) string {
	t.Helper()
	ip := net.ParseIP(gateway)
	if ip == nil || ip.To4() == nil || !ip.IsPrivate() {
		t.Fatalf("the docker network's gateway %q is not a private IPv4 address", gateway)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return ip.String()
			}
		}
	}
	t.Fatalf("no interface of this host holds the docker network's gateway %s", gateway)
	return ""
}

// listenOn opens a TCP listener on addr's next free port.
func listenOn(t *testing.T, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(addr, "0"))
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// freePort returns a port nothing listens on now, on addr.
func freePort(t *testing.T, addr string) int {
	t.Helper()
	ln := listenOn(t, addr)
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// randomAlnum is n characters of [a-z0-9].
func randomAlnum(t *testing.T, n int) string {
	t.Helper()
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		x, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			t.Fatal(err)
		}
		b[i] = alphabet[x.Int64()]
	}
	return string(b)
}

// randomHex is n hex digits.
func randomHex(t *testing.T, n int) string {
	t.Helper()
	const alphabet = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		x, err := rand.Int(rand.Reader, big.NewInt(16))
		if err != nil {
			t.Fatal(err)
		}
		b[i] = alphabet[x.Int64()]
	}
	return string(b)
}

// repoRoot is the module root, found from this file's own directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test's source file")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func copyFile(t *testing.T, from, to string, mode os.FileMode) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, mode); err != nil {
		t.Fatal(err)
	}
}

// goBuild builds the suite's static cloop (sphub) for the image's alpine.
func goBuild(ctx context.Context, t *testing.T, root, out string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", out, "./tests/serviceprovider/sphub")
	cmd.Dir = root
	cmd.Env = append(toolEnv(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
}

// runIn runs a command in dir and returns its combined output, failing the
// test with it when the command fails.
func runIn(ctx context.Context, t *testing.T, dir string, env []string, name string, args ...string) string {
	t.Helper()
	out, err := tryIn(ctx, dir, env, name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", filepath.Base(name), strings.Join(redactArgs(args), " "), err, tail(out, 40))
	}
	return out
}

// tryIn runs a command in dir and returns its combined output and error.
func tryIn(ctx context.Context, dir string, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env = dir, env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// stdoutIn runs a command in dir and returns its stdout alone, for JSON.
func stdoutIn(ctx context.Context, t *testing.T, dir string, env []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env = dir, env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %s: %v\n%s\n%s", filepath.Base(name), strings.Join(redactArgs(args), " "), err, tail(stdout.String(), 20),
			tail(stderr.String(), 20))
	}
	return stdout.String()
}

func fmtDuration(d time.Duration) string { return d.Round(100 * time.Millisecond).String() }

// near reports whether a and b agree to within tol, relative to the larger.
func near(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol*math.Max(1, math.Max(math.Abs(a), math.Abs(b)))
}

// cents is an amount in whole cents, as an invoice states it.
func cents(usd float64) int64 { return int64(math.Round(usd * 100)) }

// dayOf is midnight UTC of t.
func dayOf(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// jsonOf renders v for a failure message.
func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%+v", v)
	}
	return string(b)
}
