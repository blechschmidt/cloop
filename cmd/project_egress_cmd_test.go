package cmd

// `cloop secret add --egress-only` and `cloop project egress` (Task 20542):
// the document each scheme's flags make, the host-key confirmation a script
// cannot skip, and a credential stored, bound, shown and unbound on a hub on
// this machine — with no value in anything the commands print.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/hubclient"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/ui"
)

// lines is a value source handing out fixed values in order.
type lines []string

func (l *lines) next(what string) (string, error) {
	if len(*l) == 0 {
		return "", errors.New("no value for " + what)
	}
	v := (*l)[0]
	*l = (*l)[1:]
	return v, nil
}

func TestEgressCredentialDoc_EachScheme(t *testing.T) {
	files := map[string]string{
		"cert.pem": "CERT", "key.pem": "KEY", "pass.txt": "hunter2hunter2\n", "client.txt": "clientsecret0123\n",
		"session.txt": "sessiontoken0123456789\n", "ca.pem": "CA", "id-cert.pub": "ssh-ed25519-cert-v01@openssh.com AAAA\n",
	}
	read := func(p string) ([]byte, error) {
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
	pin := func(string) (map[string]any, error) { return map[string]any{"host_key": "SHA256:abc"}, nil }
	for _, c := range []struct {
		name   string
		flags  egressAddFlags
		values []string
		want   map[string]any
	}{
		{"bearer", egressAddFlags{scheme: "bearer", serverCAFile: "ca.pem"}, []string{"tok"},
			map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "tok"}, "server_ca": "CA"}},
		{"basic", egressAddFlags{scheme: "basic", username: "svc"}, []string{"pw"},
			map[string]any{"scheme": "basic", "basic": map[string]any{"username": "svc", "password": "pw"}}},
		{"header", egressAddFlags{scheme: "header", headers: []string{"X-A", "X-B"}}, []string{"a", "b"},
			map[string]any{"scheme": "header", "header": map[string]any{"headers": []map[string]any{
				{"name": "X-A", "value": "a"}, {"name": "X-B", "value": "b"}}}}},
		{"query", egressAddFlags{scheme: "query", params: []string{"key"}}, []string{"v"},
			map[string]any{"scheme": "query", "query": map[string]any{"params": []map[string]any{{"name": "key", "value": "v"}}}}},
		{"cookie", egressAddFlags{scheme: "cookie", cookies: []string{"sid"}}, []string{"v"},
			map[string]any{"scheme": "cookie", "cookie": map[string]any{"cookies": []map[string]any{{"name": "sid", "value": "v"}}}}},
		{"digest", egressAddFlags{scheme: "digest", username: "u"}, []string{"p"},
			map[string]any{"scheme": "digest", "digest": map[string]any{"username": "u", "password": "p"}}},
		{"oauth cc", egressAddFlags{scheme: "oauth2_client_credentials", tokenURL: "https://a/t", clientID: "c",
			scopes: []string{"r", "w"}, audience: "aud", clientAuth: "post"}, []string{"sec"},
			map[string]any{"scheme": "oauth2_client_credentials", "oauth2_client_credentials": map[string]any{
				"token_url": "https://a/t", "client_id": "c", "scopes": []string{"r", "w"}, "audience": "aud",
				"client_auth": "post", "client_secret": "sec"}}},
		{"oauth rt", egressAddFlags{scheme: "oauth2_refresh_token", tokenURL: "https://a/t", clientID: "c",
			clientSecretFile: "client.txt"}, []string{"rt"},
			map[string]any{"scheme": "oauth2_refresh_token", "oauth2_refresh_token": map[string]any{
				"token_url": "https://a/t", "client_id": "c", "client_secret": "clientsecret0123", "refresh_token": "rt"}}},
		{"sigv4", egressAddFlags{scheme: "aws_sigv4", accessKeyID: "TESTKEYID0123456789", region: "eu-west-1",
			service: "s3", unsignedPayload: true, sessionTokenFile: "session.txt"}, []string{"sak"},
			map[string]any{"scheme": "aws_sigv4", "aws_sigv4": map[string]any{
				"access_key_id": "TESTKEYID0123456789", "region": "eu-west-1", "service": "s3", "unsigned_payload": true,
				"session_token": "sessiontoken0123456789", "secret_access_key": "sak"}}},
		{"mtls", egressAddFlags{scheme: "mtls_client_cert", certFile: "cert.pem", keyFile: "key.pem"}, nil,
			map[string]any{"scheme": "mtls_client_cert", "mtls_client_cert": map[string]any{"certificate": "CERT", "private_key": "KEY"}}},
		{"ssh key", egressAddFlags{scheme: "ssh_private_key", username: "git", keyFile: "key.pem", passphraseFile: "pass.txt"}, nil,
			map[string]any{"scheme": "ssh_private_key", "ssh_private_key": map[string]any{
				"username": "git", "private_key": "KEY", "passphrase": "hunter2hunter2", "host_key": "SHA256:abc"}}},
		{"ssh password", egressAddFlags{scheme: "ssh_password", username: "git"}, []string{"pw"},
			map[string]any{"scheme": "ssh_password", "ssh_password": map[string]any{
				"username": "git", "password": "pw", "host_key": "SHA256:abc"}}},
		{"ssh cert", egressAddFlags{scheme: "ssh_certificate", username: "git", keyFile: "key.pem", certFile: "id-cert.pub"}, nil,
			map[string]any{"scheme": "ssh_certificate", "ssh_certificate": map[string]any{
				"username": "git", "private_key": "KEY", "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA",
				"host_key": "SHA256:abc"}}},
	} {
		vals := lines(c.values)
		got, err := egressCredentialDoc(c.flags, &vals, read, pin)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		g, _ := json.Marshal(got)
		w, _ := json.Marshal(c.want)
		if string(g) != string(w) {
			var gm, wm any
			_ = json.Unmarshal(g, &gm)
			_ = json.Unmarshal(w, &wm)
			if !reflect.DeepEqual(gm, wm) {
				t.Errorf("%s:\n got %s\nwant %s", c.name, g, w)
			}
		}
	}
	// What is missing is named, and an HTTP scheme takes no host pin.
	for _, c := range []struct {
		flags egressAddFlags
		want  string
	}{
		{egressAddFlags{scheme: "basic"}, "--username"},
		{egressAddFlags{scheme: "header"}, "--header NAME"},
		{egressAddFlags{scheme: "oauth2_client_credentials", clientID: "c"}, "--token-url"},
		{egressAddFlags{scheme: "aws_sigv4", accessKeyID: "X", service: "s3"}, "--region"},
		{egressAddFlags{scheme: "mtls_client_cert", certFile: "cert.pem"}, "--key-file"},
		{egressAddFlags{scheme: "bearer", hostKey: "x"}, "HTTP scheme"},
		{egressAddFlags{scheme: "nope"}, "unknown --scheme"},
		{egressAddFlags{}, "--scheme is required"},
	} {
		vals := lines{"v"}
		if _, err := egressCredentialDoc(c.flags, &vals, read, pin); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.flags, err, c.want)
		}
	}
}

// TestSSHPinFromFetchedKeys: --fetch-host-key pins only the keys whose
// fingerprints were compared, refuses a fingerprint the server did not offer,
// and a script that compared nothing stores nothing.
func TestSSHPinFromFetchedKeys(t *testing.T) {
	canned := hostKeysAnswer{Host: "git.example.com", Port: 22, Address: "192.0.2.10:22"}
	canned.Keys = append(canned.Keys, struct {
		Type        string `json:"type"`
		Fingerprint string `json:"fingerprint"`
		KnownHosts  string `json:"known_hosts"`
	}{"ssh-ed25519", "SHA256:edkey", "git.example.com ssh-ed25519 AAAAed"}, struct {
		Type        string `json:"type"`
		Fingerprint string `json:"fingerprint"`
		KnownHosts  string `json:"known_hosts"`
	}{"ecdsa-sha2-nistp256", "SHA256:eckey", "git.example.com ecdsa-sha2-nistp256 AAAAec"})
	var asked map[string]any
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/egress/ssh-host-keys" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&asked)
		_ = json.NewEncoder(w).Encode(canned)
	}))
	t.Cleanup(hub.Close)
	c, err := hubclient.New(hub.URL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	var errOut bytes.Buffer
	cmd.SetErr(&errOut)
	ctx := context.Background()

	got, err := sshPinFromFlags(ctx, cmd, c, egressAddFlags{fetchHostKey: "git.example.com", fingerprints: []string{"SHA256:eckey"}})
	if err != nil || got["known_hosts"] != "git.example.com ecdsa-sha2-nistp256 AAAAec" {
		t.Fatalf("a compared fingerprint: %v %v", got, err)
	}
	if asked["host"] != "git.example.com" || asked["port"] != float64(22) {
		t.Errorf("asked the hub for %v", asked)
	}
	if !strings.Contains(errOut.String(), "SHA256:edkey") || !strings.Contains(errOut.String(), "SHA256:eckey") {
		t.Errorf("the fingerprints were not shown: %s", errOut.String())
	}
	if _, err := sshPinFromFlags(ctx, cmd, c, egressAddFlags{fetchHostKey: "git.example.com:2222",
		fingerprints: []string{"SHA256:other"}}); err == nil || !strings.Contains(err.Error(), "offered no key") {
		t.Errorf("a fingerprint the server did not offer: %v", err)
	}
	if asked["port"] != float64(2222) {
		t.Errorf("the port was not passed: %v", asked)
	}
	// stdin is not a terminal under go test: nothing compared, nothing pinned.
	if _, err := sshPinFromFlags(ctx, cmd, c, egressAddFlags{fetchHostKey: "git.example.com"}); err == nil ||
		!strings.Contains(err.Error(), "--fingerprint") {
		t.Errorf("a script that compared nothing: %v", err)
	}
	if _, err := sshPinFromFlags(ctx, cmd, c, egressAddFlags{hostKey: "x", knownHostsFile: "y"}); err == nil {
		t.Error("two pins were taken")
	}
}

// runEgressCLI runs a command as a terminal would.
func runEgressCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	resetFlags(projectEgressCmd)
	resetFlags(secretAddCmd)
	t.Cleanup(func() {
		resetFlags(projectEgressCmd)
		resetFlags(secretAddCmd)
	})
	var out bytes.Buffer
	rootCmd.SetArgs(args)
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	defer func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := rootCmd.ExecuteContextC(ctx)
	return out.String(), err
}

func TestProjectEgressOnALocalHub(t *testing.T) {
	credentialHome(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv(multiui.EnvRoot, t.TempDir())
	t.Setenv("CLOOP_SECRET_KEY", "project-egress-cli-test-passphrase")
	dir := filepath.Join(t.TempDir(), "shop")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	statedbtest.SeedDir(t, dir)
	if _, err := state.Init(dir, "bind from a terminal", 0); err != nil {
		t.Fatal(err)
	}
	srv := ui.New(dir, 0, "")
	srv.RPS, srv.Burst = 10000, 10000
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	cwd := t.TempDir()
	t.Chdir(cwd)
	const token, h1, h2 = "zzCLItoken0123456789abcdef", "zzCLIheaderA0123456789ab", "zzCLIheaderB0123456789ab"
	values := filepath.Join(t.TempDir(), "values")
	writeValue := func(s string) {
		if err := os.WriteFile(values, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var printed strings.Builder
	run := func(args ...string) string {
		t.Helper()
		out, err := runEgressCLI(t, append(args, "--hub", ts.URL)...)
		printed.WriteString(out)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}

	if _, err := runEgressCLI(t, "secret", "add", "vendor-api", "--scheme", "bearer", "--hub", ts.URL); err == nil ||
		!strings.Contains(err.Error(), "--egress-only") {
		t.Errorf("add without --egress-only: %v", err)
	}
	writeValue(token + "\n")
	out := run("secret", "add", "vendor-api", "--egress-only", "--scheme", "bearer", "--value-file", values)
	if !strings.Contains(out, "stored vendor-api (bearer, the organisation's)") || !strings.Contains(out, "fingerprint sha256:") {
		t.Errorf("add bearer:\n%s", out)
	}
	writeValue(h1 + "\n" + h2 + "\n")
	run("secret", "add", "vendor-headers", "--egress-only", "--scheme", "header", "--header", "X-A", "--header", "X-B",
		"--value-file", values)
	if err := os.Remove(values); err != nil {
		t.Fatal(err)
	}

	out = run("project", "egress", "bind", "shop", "vendor-api", "https://api.example.com/v1", "--methods", "get,post")
	if !strings.Contains(out, "Bound vendor-api to shop as ibd_") {
		t.Errorf("bind:\n%s", out)
	}
	if _, err := runEgressCLI(t, "project", "egress", "bind", "shop", "vendor-headers", "https://api.example.com/v1/x",
		"--hub", ts.URL); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Errorf("an overlapping bind: %v", err)
	}
	out = run("project", "egress", "show", "shop")
	for _, want := range []string{"vendor-api", "https://api.example.com:443/v1  GET POST", "reached via unfiltered",
		"Proxy:", "Executor:"} {
		if !strings.Contains(out, want) {
			t.Errorf("show has no %q:\n%s", want, out)
		}
	}
	out = run("project", "egress", "show", "shop", "--json")
	var ans egressAnswer
	if err := json.Unmarshal([]byte(out), &ans); err != nil || len(ans.Bindings) != 1 {
		t.Fatalf("show --json: %v\n%s", err, out)
	}
	if _, err := runEgressCLI(t, "project", "egress", "unbind", "shop", "not-an-id", "--hub", ts.URL); err == nil {
		t.Error("unbind took something that is no binding id")
	}
	out = run("project", "egress", "unbind", "shop", ans.Bindings[0].ID)
	if !strings.Contains(out, "Unbound "+ans.Bindings[0].ID) {
		t.Errorf("unbind:\n%s", out)
	}
	if out = run("project", "egress", "show", "shop"); !strings.Contains(out, "No credential is bound") {
		t.Errorf("after unbind:\n%s", out)
	}
	for _, v := range []string{token, h1, h2} {
		if strings.Contains(printed.String(), v) {
			t.Errorf("a command printed a value: %s", v)
		}
	}
	if _, err := os.Stat(filepath.Join(cwd, ".cloop")); !os.IsNotExist(err) {
		t.Errorf("the commands left a .cloop where they ran: %v", err)
	}
}
