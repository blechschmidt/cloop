package ui

// The device installer, GET /install.sh/{enrollment} (Task 20521).
//
// The command the Executors panel shows is run on a device that holds the
// enrollment bundle and nothing else. Until this address existed, the command
// fetched GET /install.sh, which wants executor.manage, so on every hub with
// sign-in the device got `curl: (22) … 401` and the command did nothing. What
// these tests hold:
//
//   - a device with no session and no token gets the script while its
//     enrollment could still enroll it, on an SSO hub and a static-token hub;
//   - it is refused, with redemption's reason, for an enrollment that is
//     unknown, malformed, expired, revoked, already used or a pool runner's,
//     and never handed a script in a refusal;
//   - who may not have the script at all is refused before the transport is
//     checked, as at /install.sh;
//   - nothing else rides on the exemption: other methods and longer paths
//     still meet the hub's authentication, and /install.sh is still gated;
//   - the command itself works, run by sh and curl against a hub served over
//     TLS with single sign-on.

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/executorstore"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
)

// enrollmentStore is the hub's own enrollment store, over the handle the
// device installer reads through.
func enrollmentStore(t *testing.T, srv *Server) *executorstore.Store {
	t.Helper()
	pools, err := srv.poolStore()
	if err != nil {
		t.Fatalf("poolStore: %v", err)
	}
	store, err := executorstore.New(pools.DB())
	if err != nil {
		t.Fatalf("executorstore.New: %v", err)
	}
	return store
}

// fetchAs issues one request with c, setting each header in hdr, and returns
// the status, the body and the response headers.
func fetchAs(t *testing.T, c *http.Client, method, url string, hdr map[string]string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

// overTLS is how a reverse proxy on this machine tells the hub the client's
// leg was encrypted.
var overTLS = map[string]string{"X-Forwarded-Proto": "https"}

// TestDeviceInstallScript_ServesADeviceOnAnSSOHub is the report: an SSO hub,
// an administrator who enrolls a device from the panel, and a device that
// fetches the installer holding nothing the hub's sign-in would accept.
func TestDeviceInstallScript_ServesADeviceOnAnSSOHub(t *testing.T) {
	f := newRBACFixture(t)
	t.Cleanup(f.srv.closePools)

	req, err := http.NewRequest(http.MethodPost, f.ts.URL+"/api/executors/enroll", strings.NewReader(`{"name":"edge-sso"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := f.admin.Do(req)
	if err != nil {
		t.Fatalf("POST enroll: %v", err)
	}
	var got enrollResponse
	err = json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || err != nil {
		t.Fatalf("POST enroll = %d (%v)", resp.StatusCode, err)
	}
	deviceURL := f.ts.URL + deviceInstallScriptPrefix + got.ID
	if !strings.Contains(got.InstallCommand, shellSingleQuote(strings.Replace(deviceURL, "http://", "https://", 1))) {
		t.Fatalf("the install command does not fetch the enrollment's own installer %s:\n%s", deviceURL, got.InstallCommand)
	}

	// The device: no cookie jar, no Authorization header.
	device := &http.Client{}
	code, script, hdr := fetchAs(t, device, http.MethodGet, deviceURL, overTLS)
	if code != http.StatusOK {
		t.Fatalf("a device with only its bundle: GET %s = %d, want 200\n%s", deviceURL, code, script)
	}
	if !strings.HasPrefix(script, "#!/bin/sh") || !strings.Contains(script, `main "$@"`) {
		t.Fatalf("the device was not served the installer:\n%s", script)
	}
	bundle, err := remote.DecodeBundle(got.Bundle)
	if err != nil {
		t.Fatalf("the bundle does not decode: %v", err)
	}
	// The script and the bundle send the agent to the same place.
	if !strings.Contains(script, "\nCLOOP_SERVER="+bundle.Server+"\n") {
		t.Errorf("the script's server is not the bundle's (%s)", bundle.Server)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") || hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Content-Type %q, Cache-Control %q", ct, hdr.Get("Cache-Control"))
	}
	if code, body, _ := fetchAs(t, device, http.MethodHead, deviceURL, overTLS); code != http.StatusOK || body != "" {
		t.Errorf("HEAD %s = %d with %d bytes", deviceURL, code, len(body))
	}

	// A session changes nothing: the enrollment is what is asked.
	if code, _, _ := fetchAs(t, f.unmapped, http.MethodGet, deviceURL, overTLS); code != http.StatusOK {
		t.Errorf("a signed-in caller with no role: GET %s = %d, want 200", deviceURL, code)
	}

	// The operator's address is still behind sign-in and executor.manage.
	if code, body, _ := fetchAs(t, device, http.MethodGet, f.ts.URL+installScriptPath, overTLS); code != http.StatusUnauthorized {
		t.Errorf("an anonymous GET /install.sh = %d, want 401\n%s", code, body)
	}
	if code, _, _ := fetchAs(t, f.viewer, http.MethodGet, f.ts.URL+installScriptPath, overTLS); code != http.StatusForbidden {
		t.Errorf("a viewer's GET /install.sh = %d, want 403", code)
	}

	// Fetching spent nothing: the token in the bundle still enrolls a device.
	if _, _, err := remote.Redeem(enrollmentStore(t, f.srv), bundle.Token, remote.RedeemOptions{}); err != nil {
		t.Fatalf("the token no longer redeems after the installer was fetched: %v", err)
	}
	// And once it has, the installer is no longer served for it.
	if code, body, _ := fetchAs(t, device, http.MethodGet, deviceURL, overTLS); code != http.StatusGone {
		t.Errorf("GET %s after the enrollment was redeemed = %d, want 410\n%s", deviceURL, code, body)
	}
}

// TestDeviceInstallScript_RefusesWhatCannotEnrollADevice: on a static-token
// hub, so that every refusal is the handler's and not authMiddleware's.
func TestDeviceInstallScript_RefusesWhatCannotEnrollADevice(t *testing.T) {
	const staticToken = "install-script-static-token"
	dir := setupProjectDir(t, "device installer refusals", nil)
	srv := New(dir, 0, staticToken)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.closePools)
	store := enrollmentStore(t, srv)
	device := &http.Client{}

	mint := func(name string, opts remote.MintOptions) (string, remote.EnrollmentRecord) {
		t.Helper()
		opts.Name = name
		token, rec, err := remote.Mint(store, opts)
		if err != nil {
			t.Fatalf("Mint %s: %v", name, err)
		}
		return token, rec
	}

	_, live := mint("live", remote.MintOptions{})
	if code, body, _ := fetchAs(t, device, http.MethodGet, ts.URL+deviceInstallScriptPrefix+live.ID, overTLS); code != http.StatusOK {
		t.Fatalf("a live enrollment on a static-token hub = %d, want 200\n%s", code, body)
	}

	longAgo := time.Now().Add(-2 * time.Hour)
	_, expired := mint("expired", remote.MintOptions{TTL: time.Minute, Now: func() time.Time { return longAgo }})
	_, revoked := mint("revoked", remote.MintOptions{})
	if _, err := remote.Revoke(store, revoked.ID, time.Now()); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	usedToken, used := mint("used", remote.MintOptions{})
	if _, _, err := remote.Redeem(store, usedToken, remote.RedeemOptions{}); err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	liveToken, _ := mint("token-in-the-path", remote.MintOptions{})

	// A pool runner's enrollment, minted as its controller mints it.
	rig := &poolRig{t: t, dir: dir, srv: srv, ts: ts}
	st, created := rig.call(http.MethodPost, "/api/executor-pools", staticToken, map[string]any{"name": "k8s", "max_runners": 1})
	if st != http.StatusCreated {
		t.Fatalf("create pool: %d %v", st, created)
	}
	poolID := created["pool"].(map[string]any)["id"].(string)
	st, cred := rig.call(http.MethodPost, "/api/executor-pools/"+poolID+"/credentials", staticToken, map[string]any{})
	if st != http.StatusCreated {
		t.Fatalf("mint the pool's credential: %d %v", st, cred)
	}
	st, minted := rig.call(http.MethodPost, poolRunnersPath, cred["token"].(string), map[string]int{"count": 1})
	if st != http.StatusCreated {
		t.Fatalf("mint a runner: %d %v", st, minted)
	}
	runner := minted["runners"].([]any)[0].(map[string]any)["enrollment_id"].(string)

	for _, tc := range []struct {
		name, id string
		want     int
	}{
		{"unknown", "AAAAAAAAAAAAAAAA", http.StatusNotFound},
		{"malformed", "nope", http.StatusNotFound},
		{"too long", live.ID + "A", http.StatusNotFound},
		{"the token itself", liveToken, http.StatusNotFound},
		{"expired", expired.ID, http.StatusGone},
		{"revoked", revoked.ID, http.StatusGone},
		{"already used", used.ID, http.StatusGone},
		{"a pool runner's", runner, http.StatusNotFound},
	} {
		code, body, hdr := fetchAs(t, device, http.MethodGet, ts.URL+deviceInstallScriptPrefix+tc.id, overTLS)
		if code != tc.want {
			t.Errorf("%s: GET /install.sh/{id} = %d, want %d\n%s", tc.name, code, tc.want, body)
		}
		if strings.Contains(body, "#!/bin/sh") || strings.Contains(body, "CLOOP_SERVER") {
			t.Errorf("%s: the refusal carries a script:\n%s", tc.name, body)
		}
		if !strings.HasPrefix(body, "cloop: ") {
			t.Errorf("%s: the refusal does not explain itself: %.200q", tc.name, body)
		}
		if strings.Contains(body, tc.id) && tc.id != "" {
			t.Errorf("%s: the refusal echoes the request's id back", tc.name)
		}
		if hdr.Get("Cache-Control") != "no-store" || hdr.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: Cache-Control %q, X-Content-Type-Options %q", tc.name,
				hdr.Get("Cache-Control"), hdr.Get("X-Content-Type-Options"))
		}
	}
	// Each refusal said why in the words an operator acts on.
	for id, want := range map[string]string{expired.ID: "expired", revoked.ID: "revoked", used.ID: "already enrolled"} {
		if _, body, _ := fetchAs(t, device, http.MethodGet, ts.URL+deviceInstallScriptPrefix+id, overTLS); !strings.Contains(body, want) {
			t.Errorf("the refusal for enrollment %s does not say %q: %q", id, want, body)
		}
	}
	// The token that was put in the path is still unspent: nothing read it.
	if _, _, err := remote.Redeem(store, liveToken, remote.RedeemOptions{}); err != nil {
		t.Errorf("a token sent as the path was spent: %v", err)
	}
}

// TestDeviceInstallScript_TheEnrollmentIsAskedBeforeTheTransport mirrors
// TestInstallScript_RBACIsEvaluatedBeforeTheTLSRefusal: a caller without a
// live enrollment learns nothing about how the hub is served.
func TestDeviceInstallScript_TheEnrollmentIsAskedBeforeTheTransport(t *testing.T) {
	dir := setupProjectDir(t, "device installer ordering", nil)
	srv := New(dir, 0, "ordering-static-token")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.closePools)
	_, rec, err := remote.Mint(enrollmentStore(t, srv), remote.MintOptions{Name: "edge"})
	if err != nil {
		t.Fatal(err)
	}
	device := &http.Client{}

	code, body, _ := fetchAs(t, device, http.MethodGet, ts.URL+deviceInstallScriptPrefix+"AAAAAAAAAAAAAAAA", nil)
	if code != http.StatusNotFound || strings.Contains(body, "plaintext") {
		t.Errorf("an unknown enrollment over plaintext = %d, want the 404 the TLS request gets:\n%s", code, body)
	}
	code, body, _ = fetchAs(t, device, http.MethodGet, ts.URL+deviceInstallScriptPrefix+rec.ID, nil)
	if code != http.StatusForbidden || !strings.Contains(body, "plaintext") {
		t.Errorf("a live enrollment over plaintext = %d, want the plaintext refusal:\n%s", code, body)
	}
	if strings.Contains(body, "#!/bin/sh") {
		t.Error("the plaintext refusal returned a script body")
	}
}

// TestDeviceInstallScript_TheExemptionIsNarrow: only GET and HEAD of exactly
// one segment are answered before authentication. Anything else meets the
// hub's sign-in as it did before.
func TestDeviceInstallScript_TheExemptionIsNarrow(t *testing.T) {
	dir := setupProjectDir(t, "device installer exemption", nil)
	srv := New(dir, 0, "narrow-static-token")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.closePools)
	_, rec, err := remote.Mint(enrollmentStore(t, srv), remote.MintOptions{Name: "edge"})
	if err != nil {
		t.Fatal(err)
	}
	device := &http.Client{}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, deviceInstallScriptPrefix + rec.ID},
		{http.MethodPut, deviceInstallScriptPrefix + rec.ID},
		{http.MethodDelete, deviceInstallScriptPrefix + rec.ID},
		{http.MethodGet, deviceInstallScriptPrefix + rec.ID + "/x"},
		{http.MethodGet, deviceInstallScriptPrefix},
		{http.MethodGet, installScriptPath},
	} {
		// Each of these counts toward the address's sign-in lockout, as an
		// anonymous request to a static-token hub does; start every one
		// below the threshold so the answer is the sign-in's own.
		srv.authMu.Lock()
		clear(srv.authFails)
		srv.authMu.Unlock()
		hdr := map[string]string{"X-Forwarded-Proto": "https", "Content-Type": "application/json"}
		if code, body, _ := fetchAs(t, device, tc.method, ts.URL+tc.path, hdr); code != http.StatusUnauthorized {
			t.Errorf("anonymous %s %s = %d, want 401 from the hub's sign-in\n%s", tc.method, tc.path, code, body)
		}
	}
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{http.MethodGet, "/install.sh/" + rec.ID, true},
		{http.MethodHead, "/install.sh/" + rec.ID, true},
		{http.MethodPost, "/install.sh/" + rec.ID, false},
		{http.MethodGet, "/install.sh", false},
		{http.MethodGet, "/install.sh/", false},
		{http.MethodGet, "/install.sh/a/b", false},
		{http.MethodGet, "/install.shx/" + rec.ID, false},
		{http.MethodGet, "/api/install.sh/" + rec.ID, false},
	} {
		if got := isDeviceInstallScript(httptest.NewRequest(tc.method, tc.path, nil)); got != tc.want {
			t.Errorf("isDeviceInstallScript(%s %s) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}

// TestExecutorEnroll_TheInstallCommandRunsWithNothingButTheBundle runs the
// command the panel shows, as a device would — sh and curl, no session, no
// token — against an SSO hub served over TLS. --help stops the script before
// it would install anything, after the fetch and the parse have both worked.
//
// Beside it, the command as it was before this address existed fails on the
// same hub with the 401 the report quoted, and the command still exits 0:
// `sh -c "$(curl -f …)"` runs an empty script when the download fails.
func TestExecutorEnroll_TheInstallCommandRunsWithNothingButTheBundle(t *testing.T) {
	for _, tool := range []string{"sh", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed: %v", tool, err)
		}
	}
	idp := newUIFakeIdP(t)
	dir := setupProjectDir(t, cloopGoal, nil)
	srv := New(dir, 0, "")
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.StartTLS()
	t.Cleanup(ts.Close)
	t.Cleanup(srv.closePools)
	cfg := oidcauth.Config{
		Enabled:      true,
		Issuer:       idp.server.URL,
		ClientID:     "cloop-dashboard",
		ClientSecret: "test-secret",
		RedirectURL:  ts.URL + "/auth/callback",
	}
	srv.InstallOIDCHooks(&cfg)
	auth, err := oidcauth.New(cfg)
	if err != nil {
		t.Fatalf("oidcauth.New: %v", err)
	}
	srv.OIDC = auth
	resolver, err := authz.New(rbacPolicy())
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	srv.Authz = resolver

	// The administrator, signed in through the identity provider.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	idp.groups = []string{"owners"}
	admin := &http.Client{Jar: jar, Transport: ts.Client().Transport}
	// Over TLS the session cookie is Secure and Strict, so sign-in ends on
	// the landing page rather than a redirect to "/" (completeLogin); the
	// cookie is set by then.
	signIn, err := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	signIn.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := admin.Do(signIn)
	if err != nil {
		t.Fatalf("sign in: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sign-in chain ended with %d at %s", resp.StatusCode, resp.Request.URL.Path)
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/executors/enroll", strings.NewReader(`{"name":"edge-tls"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err = admin.Do(req)
	if err != nil {
		t.Fatalf("POST enroll: %v", err)
	}
	var got enrollResponse
	err = json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || err != nil {
		t.Fatalf("POST enroll = %d (%v)", resp.StatusCode, err)
	}
	if got.InstallCommand == "" {
		t.Fatalf("no install command over TLS: %s", got.InstallUnavailable)
	}

	// curl trusts the test server's certificate and nothing of this
	// machine's: no proxy, no ~/.curlrc.
	ca := filepath.Join(t.TempDir(), "hub.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(command string) (int, string, string) {
		t.Helper()
		cmd := exec.Command("sh", "-c", command)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "CURL_CA_BUNDLE=" + ca, "LC_ALL=C"}
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		code := 0
		if err := cmd.Run(); err != nil {
			exit, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("run %q: %v", command, err)
			}
			code = exit.ExitCode()
		}
		return code, stdout.String(), stderr.String()
	}
	withHelp := func(command string) string {
		if strings.HasSuffix(command, " install.sh --channel edge") {
			return command + " --help"
		}
		return command + " install.sh --help"
	}

	code, stdout, stderr := run(withHelp(got.InstallCommand))
	if code != 0 || !strings.Contains(stdout, "cloop executor agent bootstrap") {
		t.Fatalf("the panel's command, run with nothing but the bundle: exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	// The script that ran is this hub's: it names the hub's protocol.
	if want := "(v" + strconv.Itoa(remote.ProtocolVersion) + ","; !strings.Contains(stdout, want) {
		t.Errorf("the script that ran does not name this hub's protocol %s:\n%s", want, stdout)
	}

	// The command as it was: the operator's address, which a device cannot
	// open. It fails, and says so only on stderr.
	before := strings.Replace(got.InstallCommand, deviceInstallScriptPrefix+got.ID, installScriptPath, 1)
	if before == got.InstallCommand {
		t.Fatalf("the install command does not name %s:\n%s", deviceInstallScriptPrefix+got.ID, got.InstallCommand)
	}
	code, stdout, stderr = run(withHelp(before))
	if !strings.Contains(stderr, "401") || strings.Contains(stdout, "cloop executor agent bootstrap") {
		t.Errorf("the old command on an SSO hub: exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
}
