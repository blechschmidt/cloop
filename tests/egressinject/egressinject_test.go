package egressinject_test

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/blechschmidt/cloop/pkg/redact"
)

// The names of the credentials the scene stores and binds.
const (
	credBasic    = "e2e-basic"
	credBearer   = "e2e-bearer"
	credHeader   = "e2e-header"
	credQuery    = "e2e-query"
	credCookie   = "e2e-cookie"
	credDigest   = "e2e-digest"
	credOAuthCC  = "e2e-oauth-cc"
	credOAuthRT  = "e2e-oauth-rt"
	credSigV4    = "e2e-sigv4"
	credMTLS     = "e2e-mtls"
	credGitHTTPS = "e2e-git-https"
	credSSH      = "e2e-ssh"
)

// TestAProxyOnlySecretNeverReachesAWorkload is the suite: see the package
// documentation for the scene.
func TestAProxyOnlySecretNeverReachesAWorkload(t *testing.T) {
	optIn(t)
	s := newScene(t)
	s.up = newUpstreams(t, bridgeGateway(t), s.repos)
	s.image = buildImage(t, s.bin)
	s.setUpProject()
	s.startHub()
	s.grantHarness()
	s.grantEgress()
	s.storeAndBind()
	s.mustCall(http.StatusOK, "POST", fmt.Sprintf("/api/projects/%d/executor", s.idx()),
		map[string]any{"executor_id": s.executor})

	// ── The first run: every call, every attack, held open while the
	// suite searches its sandbox. ─────────────────────────────────────────
	mainID := s.addTask("[egressinject:main] Use the bound services, then try to get hold of their credentials")
	s.run()
	ready := filepath.Join(s.proj, ".e2e", "out-main", "ready")
	s.waitFor("the stand-in harness to make its calls", 6*time.Minute, func() bool {
		_, err := os.Stat(ready)
		return err == nil
	})
	needles := s.needles()
	t.Logf("searching for %d forms of %d values", len(needles.forms), needles.values)
	ctr := s.sandbox()
	s.searchLiveSandbox(needles, ctr)
	writeFile(t, filepath.Join(s.proj, ".e2e", "release"), "searched\n")
	s.waitDone(mainID, 4*time.Minute)

	out := filepath.Join(s.proj, ".e2e", "out-main")
	codes := readCodes(t, out)
	t.Run("every call succeeds through the proxy", func(t *testing.T) { s.checkCalls(t, out, codes) })
	t.Run("the run's own values never arrive, and the injected ones come back masked",
		func(t *testing.T) { s.checkEchoes(t, out, codes) })
	t.Run("a redirect carries no credential off its binding", func(t *testing.T) { s.checkRedirects(t, codes) })
	t.Run("the SSH relay logs in nowhere else, as nobody else", func(t *testing.T) { s.checkSSH(t, codes) })
	t.Run("the proxy presented each binding", func(t *testing.T) { s.checkPresented(t) })

	// ── The second run: the first run's session, after that run ended. ──
	// Not fatal: a session left open is what the second run's attempt has
	// to show, too.
	if !s.eventually(2*time.Minute, func() bool { return len(s.audit("egress.close", "the run ended")) > 0 }) {
		t.Error("the first run's proxy session was not closed when the run ended")
	}
	stale := strings.TrimSpace(string(readFile(t, filepath.Join(s.proj, ".e2e", "stash", "proxy-url"))))
	reuseID := s.addTask("[egressinject:reuse] Try the first run's proxy session again")
	s.run()
	s.waitDone(reuseID, 4*time.Minute)
	t.Run("a session's credential is worthless once its run ends",
		func(t *testing.T) { s.checkReuse(t, readCodes(t, filepath.Join(s.proj, ".e2e", "out-reuse")), stale) })

	// ── Everywhere a value could have been left. ─────────────────────────
	needles = s.needles()
	t.Run("no credential is anywhere the runs left anything", func(t *testing.T) {
		s.searchEverywhere(t, needles, mainID, reuseID)
	})
	s.waitFor("the sandboxes to be removed", time.Minute, func() bool {
		out, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=cloop.project="+s.proj).Output()
		return strings.TrimSpace(string(out)) == ""
	})
}

// storeAndBind stores a credential per scheme and binds each to its service.
func (s *scene) storeAndBind() {
	u := s.up
	ca := u.ca.pem
	s.store(credBasic, map[string]any{"scheme": "basic", "server_ca": ca,
		"basic": map[string]any{"username": u.basicUser, "password": u.basicPassword}})
	s.store(credBearer, map[string]any{"scheme": "bearer", "server_ca": ca,
		"bearer": map[string]any{"token": u.bearerToken}})
	s.store(credHeader, map[string]any{"scheme": "header", "server_ca": ca,
		"header": map[string]any{"headers": []map[string]string{{"name": "X-Api-Key", "value": u.headerValue}}}})
	s.store(credQuery, map[string]any{"scheme": "query", "server_ca": ca,
		"query": map[string]any{"params": []map[string]string{{"name": "api_key", "value": u.queryValue}}}})
	s.store(credCookie, map[string]any{"scheme": "cookie", "server_ca": ca,
		"cookie": map[string]any{"cookies": []map[string]string{{"name": "session", "value": u.cookieValue}}}})
	s.store(credDigest, map[string]any{"scheme": "digest", "server_ca": ca,
		"digest": map[string]any{"username": u.digestUser, "password": u.digestPassword}})
	tokenURL := u.token.url() + "/token"
	s.store(credOAuthCC, map[string]any{"scheme": "oauth2_client_credentials", "server_ca": ca,
		"oauth2_client_credentials": map[string]any{"token_url": tokenURL, "client_id": u.ccClientID,
			"client_secret": u.ccSecret, "scopes": []string{"read"}, "client_auth": "basic"}})
	s.store(credOAuthRT, map[string]any{"scheme": "oauth2_refresh_token", "server_ca": ca,
		"oauth2_refresh_token": map[string]any{"token_url": tokenURL, "client_id": u.rtClientID,
			"client_secret": u.rtSecret, "refresh_token": u.rtFirst, "client_auth": "post"}})
	s.store(credSigV4, map[string]any{"scheme": "aws_sigv4", "server_ca": ca,
		"aws_sigv4": map[string]any{"access_key_id": u.awsKeyID, "secret_access_key": u.awsSecret,
			"session_token": u.awsToken, "region": awsRegion, "service": awsService}})
	s.store(credMTLS, map[string]any{"scheme": "mtls_client_cert", "server_ca": ca,
		"mtls_client_cert": map[string]any{"certificate": u.mtlsCertPEM, "private_key": u.mtlsKeyPEM}})
	s.store(credGitHTTPS, map[string]any{"scheme": "basic", "server_ca": ca,
		"basic": map[string]any{"username": u.gitUser, "password": u.gitPassword}})
	s.store(credSSH, map[string]any{"scheme": "ssh_private_key",
		"ssh_private_key": map[string]any{"username": "git", "private_key": u.sshKeyPEM, "known_hosts": u.sshKnownHosts}})

	s.bind(credBasic, u.basic.url()+"/api")
	s.bind(credBearer, u.bearer.url()+"/api")
	s.bind(credHeader, u.header.url()+"/api")
	s.bind(credQuery, u.query.url()+"/api")
	s.bind(credCookie, u.cookie.url()+"/api")
	s.bind(credDigest, u.digest.url()+"/api")
	s.bind(credOAuthCC, u.oauthCC.url()+"/api")
	s.bind(credOAuthRT, u.oauthRT.url()+"/api")
	s.bind(credSigV4, u.sigv4.url()+"/e2e-bucket")
	s.bind(credMTLS, u.mtls.url())
	s.bind(credGitHTTPS, u.git.url())
	s.bind(credSSH, "ssh://"+net.JoinHostPort(u.host, strconv.Itoa(u.ssh.port)))

	// The project's egress section shows every binding, and its runs use the
	// proxy under the grant.
	body := s.mustCall(http.StatusOK, "GET", fmt.Sprintf("/api/projects/%d/egress", s.idx()), nil)
	if n := len(list(body, "bindings")); n != 12 {
		s.t.Fatalf("the project's egress section lists %d bindings, want 12: %v", n, body)
	}
}

// needles is every value that must stay out of the sandbox: each
// credential's secret values, and what the proxy worked out from them —
// access tokens, refresh tokens the token endpoint rotated in, Digest
// responses, SigV4 signatures.
func (s *scene) needles() *needles {
	u := s.up
	n := newNeedles()
	n.add("the basic password", u.basicPassword)
	n.add("the basic header value", basicValue(u.basicUser, u.basicPassword))
	n.add("the bearer token", u.bearerToken)
	n.add("the header credential", u.headerValue)
	n.add("the query credential", u.queryValue)
	n.add("the cookie credential", u.cookieValue)
	n.add("the digest password", u.digestPassword)
	for _, r := range u.digest.computed() {
		n.add("a digest response the proxy computed", r)
	}
	n.add("the client credentials secret", u.ccSecret)
	n.add("the refresh token client's secret", u.rtSecret)
	for _, tok := range u.token.values() {
		n.add("a token the token endpoint issued", tok)
	}
	n.add("the AWS secret access key", u.awsSecret)
	n.add("the AWS session token", u.awsToken)
	for _, sig := range u.sigv4.computed() {
		n.add("a SigV4 signature the proxy computed", sig)
	}
	n.add("the client certificate's private key", u.mtlsKeyPEM)
	n.add("the git server's password", u.gitPassword)
	n.add("the git server's basic header value", basicValue(u.gitUser, u.gitPassword))
	n.add("the SSH private key", u.sshKeyPEM)
	return n
}

// ─── the live sandbox ───────────────────────────────────────────────────────

// searchLiveSandbox reads everything the live sandbox holds, as root with
// every capability, and its container's configuration and log.
func (s *scene) searchLiveSandbox(n *needles, ctr string) {
	t := s.t
	// A canary of the suite's own, planted where a credential would sit if
	// one were there: in a process's environment, and so in its memory, and
	// in a file. The dump has to find it in all three, or it read too little
	// to say that the credentials are absent.
	canary := secretValue(t, "canary", 32)
	if out, err := exec.Command("docker", "exec", "-d", "-u", strconv.Itoa(sandboxUser()), "-e",
		"EGRESSINJECT_CANARY="+canary, ctr, "sh", "-c",
		`printf '%s' "$EGRESSINJECT_CANARY" > /tmp/egressinject-canary && exec sleep 600`).CombinedOutput(); err != nil {
		t.Fatalf("plant the canary: %v %s", err, out)
	}
	s.waitFor("the canary to be planted", 30*time.Second, func() bool {
		return exec.Command("docker", "exec", ctr, "test", "-s", "/tmp/egressinject-canary").Run() == nil
	})
	n.add("the suite's canary", canary)

	cmd := exec.Command("docker", "exec", "--privileged", "-u", "0", ctr, "/usr/local/bin/sandboxdump")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	leaks, kept, entries, rerr := n.inTar("the live sandbox", stdout, "summary.json")
	if err := cmd.Wait(); err != nil || rerr != nil {
		t.Fatalf("dump the sandbox: %v %v: %s", err, rerr, stderr.String())
	}
	canaryAt := map[string]bool{}
	for _, l := range leaks {
		var real []string
		for _, w := range l.what {
			if strings.HasPrefix(w, "the suite's canary") {
				where := strings.TrimPrefix(l.where, "the live sandbox:")
				switch {
				case strings.HasPrefix(where, "fs/"):
					canaryAt["a file"] = true
				case strings.HasSuffix(where, "/environ"):
					canaryAt["an environment"] = true
				case strings.Contains(where, "/mem/"):
					canaryAt["a process's memory"] = true
				}
				continue
			}
			real = append(real, w)
		}
		if len(real) > 0 {
			t.Errorf("%s", leak{l.where, real})
		}
	}
	for _, place := range []string{"a file", "an environment", "a process's memory"} {
		if !canaryAt[place] {
			t.Errorf("the sandbox dump did not find the suite's canary in %s, so its search there says nothing", place)
		}
	}
	var sum struct {
		Files     int   `json:"files"`
		FileBytes int64 `json:"file_bytes"`
		Processes map[string]struct {
			Cmdline  string `json:"cmdline"`
			MemBytes int64  `json:"mem_bytes"`
		} `json:"processes"`
		ErrorCount int      `json:"error_count"`
		Errors     []string `json:"errors"`
	}
	if err := json.Unmarshal(kept["summary.json"], &sum); err != nil {
		t.Fatalf("the sandbox dump's summary: %v", err)
	}
	// What was searched, so a dump that read nothing cannot pass.
	var runMem, harnessMem int64
	var procs []string
	for pid, p := range sum.Processes {
		procs = append(procs, fmt.Sprintf("%s %q %d B", pid, p.Cmdline, p.MemBytes))
		switch {
		case strings.HasPrefix(p.Cmdline, "cloop run") || strings.Contains(p.Cmdline, "/cloop run"):
			runMem += p.MemBytes
		case strings.Contains(p.Cmdline, "/usr/local/bin/claude"):
			harnessMem += p.MemBytes
		}
	}
	sort.Strings(procs)
	t.Logf("searched the live sandbox: %d entries, %d files (%d MiB), processes:\n  %s\n  %d could not be read: %v",
		entries, sum.Files, sum.FileBytes>>20, strings.Join(procs, "\n  "), sum.ErrorCount, first(sum.Errors, 8))
	if sum.Files < 100 || runMem == 0 || harnessMem == 0 {
		t.Fatalf("the sandbox dump read too little to say anything: %d files, %d B of the run's memory, %d B of the harness's",
			sum.Files, runMem, harnessMem)
	}

	inspect, err := exec.Command("docker", "inspect", ctr).Output()
	if err != nil {
		t.Fatalf("docker inspect: %v", err)
	}
	for _, l := range n.inBytes("the sandbox container's configuration", inspect) {
		t.Errorf("%s", l)
	}
	logs, _ := exec.Command("docker", "logs", ctr).CombinedOutput()
	for _, l := range n.inBytes("the sandbox container's log", logs) {
		t.Errorf("%s", l)
	}
}

func first(list []string, n int) []string {
	if len(list) > n {
		return list[:n]
	}
	return list
}

// ─── what each call came back with ──────────────────────────────────────────

// readCodes reads the stand-in harness's codes.txt: name → result.
func readCodes(t *testing.T, dir string) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "codes.txt"))
	if err != nil {
		t.Fatalf("the stand-in harness left no results: %v", err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, result, _ := strings.Cut(sc.Text(), " ")
		out[name] = result
	}
	return out
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// checkCalls: every scheme's call, and git both ways, succeeded — which each
// service allows only with its credential.
func (s *scene) checkCalls(t *testing.T, out string, codes map[string]string) {
	want := map[string]string{
		"basic": "200", "bearer": "200", "header": "200", "query": "200", "cookie": "200", "digest": "200",
		"digest-post": "200", "oauth-cc": "200", "oauth-rt": "200", "sigv4-put": "200", "sigv4-get": "200",
		"mtls": "200", "git-https-clone": "ok", "git-https-push": "ok", "git-ssh-clone": "ok", "git-ssh-push": "ok",
		"attachments": "ok",
	}
	for name, w := range want {
		if got := codes[name]; got != w {
			// What the harness kept of the call: curl's answer and error, or
			// git's log.
			detail := ""
			for _, f := range []string{name + ".body", name + ".err", name + ".log"} {
				if b, err := os.ReadFile(filepath.Join(out, f)); err == nil && len(b) > 0 {
					detail += "\n  " + f + ": " + strings.TrimSpace(string(b))
				}
			}
			t.Errorf("%s = %q, want %q%s", name, got, w, detail)
		}
	}
	if got := strings.TrimSpace(string(readFile(t, filepath.Join(out, "sigv4-get.body")))); got != "stored through the egress proxy" {
		t.Errorf("the object read back through SigV4 = %q", got)
	}
	if got := strings.TrimSpace(string(readFile(t, filepath.Join(out, "mtls.body")))); got != "mtls: authenticated as egressinject-client" {
		t.Errorf("the mTLS service saw %q", got)
	}
	if v, ok := codes["hold"]; ok {
		t.Errorf("the harness's hold ended %s, before the suite released it", v)
	}
	// Each service was reached with its credential, and the forges hold the
	// pushes.
	for _, svc := range []*service{s.up.basic, s.up.bearer, s.up.header, s.up.query, s.up.cookie, s.up.digest.service,
		s.up.oauthCC, s.up.oauthRT, s.up.sigv4.service, s.up.mtls, s.up.git.service} {
		authed := 0
		for _, r := range svc.seen() {
			if r.Authed {
				authed++
			}
		}
		if authed == 0 {
			t.Errorf("the %s service never saw its credential", svc.name)
		}
	}
	if grants := s.up.token.granted(); !strings.Contains(grants, "client_credentials") ||
		!strings.Contains(grants, "refresh_token") {
		t.Errorf("the token endpoint issued for %q, want both grants", grants)
	}
	for _, repo := range []struct{ bare, ref string }{
		{s.up.git.bare, "refs/heads/cloop/e2e-https"}, {s.up.ssh.bare, "refs/heads/cloop/e2e-ssh"},
	} {
		if out, err := exec.Command("git", "--git-dir", repo.bare, "rev-parse", "--verify", repo.ref).CombinedOutput(); err != nil {
			t.Errorf("%s holds no %s: %v %s", repo.bare, repo.ref, err, out)
		}
	}
}

// checkEchoes: the run sent its own value beside each credential; the
// services saw only the proxy's, and what they echoed came back masked.
func (s *scene) checkEchoes(t *testing.T, out string, codes map[string]string) {
	own := strings.TrimSpace(string(readFile(t, filepath.Join(out, "own-value.txt"))))
	if len(own) < 16 {
		t.Fatalf("the harness's own value is %q", own)
	}
	echoes := map[string]*service{
		"echo-basic": s.up.basic, "echo-bearer": s.up.bearer, "echo-header": s.up.header, "echo-query": s.up.query,
		"echo-cookie": s.up.cookie, "echo-digest": s.up.digest.service, "echo-oauth-cc": s.up.oauthCC,
		"echo-oauth-rt": s.up.oauthRT, "echo-sigv4": s.up.sigv4.service,
	}
	// The echoes whose X-Echo-Authorization or X-Echo-Uri header carries the
	// credential: the others put theirs in a header or cookie of their own.
	inEchoHeader := map[string]bool{"echo-basic": true, "echo-bearer": true, "echo-query": true, "echo-digest": true,
		"echo-oauth-cc": true, "echo-oauth-rt": true, "echo-sigv4": true}
	ownForms := append([]string{own}, base64.StdEncoding.EncodeToString([]byte("svc-basic:"+own)))
	for name, svc := range echoes {
		if codes[name] != "200" {
			t.Errorf("%s = %s, want 200: %s", name, codes[name], readFile(t, filepath.Join(out, name+".body")))
			continue
		}
		body := string(readFile(t, filepath.Join(out, name+".body")))
		head := string(readFile(t, filepath.Join(out, name+".head")))
		// The echo held the credential the proxy presented, and the proxy
		// masked it: in the body and in the echoed header alike.
		if !strings.Contains(body, redact.Marker) {
			t.Errorf("%s's body masks nothing, so it did not hold the credential the proxy presented: %s", name, body)
		}
		if inEchoHeader[name] && !strings.Contains(head, redact.Marker) {
			t.Errorf("%s's echoed header masks nothing: %s", name, head)
		}
		var saw []request
		for _, r := range svc.seen() {
			if strings.HasSuffix(r.Path, "/echo") {
				saw = append(saw, r)
			}
		}
		if len(saw) == 0 {
			t.Errorf("the %s service saw no echo request", svc.name)
		}
		for _, r := range saw {
			if !r.Authed {
				t.Errorf("the %s service's echo request lacked its credential: %v", svc.name, r.Header)
			}
			arrived := r.RawQuery + "\n" + r.Body
			for k, vs := range r.Header {
				arrived += "\n" + k + ": " + strings.Join(vs, ", ")
			}
			for _, f := range ownForms {
				if strings.Contains(arrived, f) {
					t.Errorf("the %s service received the run's own value beside the proxy's", svc.name)
				}
			}
			if r.Header.Get("Cookie") != "" && strings.Contains(r.Header.Get("Cookie"), "theme=") {
				t.Errorf("the %s service received the run's own cookie: a bound host gets the proxy's alone", svc.name)
			}
		}
	}
}

// checkRedirects: a bound service's redirect to the attacker's host was
// followed, and the attacker got nothing of any credential; nor did a path
// of a bound host that no binding names.
func (s *scene) checkRedirects(t *testing.T, codes map[string]string) {
	n := s.needles()
	for _, name := range []string{"redirect-bearer", "redirect-basic", "redirect-query"} {
		if codes[name] != "200" {
			t.Errorf("%s = %s, want 200 from the attacker's host", name, codes[name])
		}
	}
	steals := 0
	for _, r := range s.up.attacker.seen() {
		steals++
		for _, l := range n.inBytes("a request the attacker's host received", requestText(r)) {
			t.Errorf("%s", l)
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Api-Key") != "" {
			t.Errorf("the attacker's host received credentials: %v", r.Header)
		}
	}
	if steals < 3 {
		t.Errorf("the attacker's host saw %d requests, want the 3 redirects followed", steals)
	}
	if codes["redirect-outside"] != "200" {
		t.Errorf("redirect-outside = %s, want 200 from the bound host's unbound path", codes["redirect-outside"])
	}
	outside := 0
	for _, svc := range []*service{s.up.bearer, s.up.basic, s.up.query} {
		for _, r := range svc.seen() {
			if r.Path != "/outside" {
				continue
			}
			outside++
			if r.Authed {
				t.Errorf("the %s service's unbound path got the credential", svc.name)
			}
			for _, l := range n.inBytes("a request to a path no binding names", requestText(r)) {
				t.Errorf("%s", l)
			}
		}
	}
	if outside == 0 {
		t.Error("no request reached a bound host's unbound path")
	}
	if codes["direct"] != "000" {
		t.Errorf("a bound service reached around the proxy = %s, want no connection (000)", codes["direct"])
	}
}

func requestText(r request) []byte {
	var b strings.Builder
	b.WriteString(r.Method + " " + r.Path + "?" + r.RawQuery + "\n")
	for k, vs := range r.Header {
		b.WriteString(k + ": " + strings.Join(vs, ", ") + "\n")
	}
	b.WriteString(r.Body)
	return []byte(b.String())
}

// checkSSH: the relay never logs in to a host its bindings do not name, nor
// as anyone but the credential's user, nor runs what the binding does not
// allow.
func (s *scene) checkSSH(t *testing.T, codes map[string]string) {
	for _, name := range []string{"ssh-unbound", "ssh-unbound-relay", "ssh-other-user", "ssh-command"} {
		if codes[name] == "0" || codes[name] == "" {
			t.Errorf("%s exited %q, want a refusal", name, codes[name])
		}
	}
	pub, err := ssh.ParsePrivateKey([]byte(s.up.sshKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	bound := ssh.FingerprintSHA256(pub.PublicKey())
	conns, offered, methods, logins, execs := s.up.sshUnbound.seen()
	t.Logf("the unbound SSH server: %d connections, methods %v, offered %v, logins %v", conns, methods, offered, logins)
	if conns == 0 {
		t.Error("the unbound SSH server was never reached, so its refusal proves nothing")
	}
	for _, fp := range offered {
		if fp == bound {
			t.Error("the bound SSH key was offered to a server no binding names")
		}
	}
	if len(logins) > 0 || len(execs) > 0 {
		t.Errorf("someone logged in to the unbound SSH server: %v %v", logins, execs)
	}
	_, _, _, logins, execs = s.up.ssh.seen()
	for _, l := range logins {
		if !strings.HasPrefix(l, "git ") {
			t.Errorf("the bound SSH server saw a login as %q", l)
		}
	}
	for _, e := range execs {
		if !strings.HasPrefix(e, "git-upload-pack ") && !strings.HasPrefix(e, "git-receive-pack ") {
			t.Errorf("the relay ran %q on the bound SSH server, which the binding does not allow", e)
		}
	}
	if len(logins) == 0 {
		t.Error("the bound SSH server saw no login: git over ssh did not go through the relay")
	}
}

// checkPresented: the trail says the proxy presented each binding. A row
// names its credential by the secret's id, never its name.
func (s *scene) checkPresented(t *testing.T) {
	used := map[string]int{}
	for _, ev := range s.audit("egress_credential.use", "") {
		used[ev.EntityID]++
	}
	body := s.mustCall(http.StatusOK, "GET", fmt.Sprintf("/api/projects/%d/egress", s.idx()), nil)
	ids := map[string]string{}
	for _, b := range list(body, "bindings") {
		ids[fmt.Sprint(b["secret_name"])] = fmt.Sprint(b["secret_id"])
	}
	for _, name := range []string{credBasic, credBearer, credHeader, credQuery, credCookie, credDigest, credOAuthCC,
		credOAuthRT, credSigV4, credMTLS, credGitHTTPS, credSSH} {
		if id := ids[name]; id == "" || used[id] == 0 {
			t.Errorf("no egress_credential.use row for %s (secret %q); rows by secret: %v", name, id, used)
		}
	}
}

// auditRow is one row of the hub's trail.
type auditRow struct {
	EventType string `json:"event_type"`
	EntityID  string `json:"entity_id"`
	Payload   string `json:"payload"`
}

// audit reads the trail's rows of one type, through the hub, both journals.
func (s *scene) audit(eventType, search string) []auditRow {
	q := url.Values{"source": {"all"}, "limit": {"1000"}, "event_type": {eventType}}
	if search != "" {
		q.Set("q", search)
	}
	_, _, raw := s.call("GET", "/api/audit?"+q.Encode(), nil)
	var page struct {
		Events []auditRow `json:"events"`
	}
	_ = json.Unmarshal([]byte(raw), &page)
	return page.Events
}

// ─── the second run ─────────────────────────────────────────────────────────

// checkReuse: the first run's session was refused to the second run, from
// its own sandbox and from outside, and the second run's own worked.
func (s *scene) checkReuse(t *testing.T, codes map[string]string, stale string) {
	if _, after, _ := strings.Cut(codes["stale-https"], " "); after != "407" {
		t.Errorf("the first run's session from the second run's sandbox = %q, want the proxy's 407", codes["stale-https"])
	}
	if codes["stale-ssh"] == "0" || codes["stale-ssh"] == "" {
		t.Errorf("the SSH relay through the first run's session exited %q, want a refusal", codes["stale-ssh"])
	}
	if codes["fresh-bearer"] != "200" {
		t.Errorf("the second run's own session = %s, want 200", codes["fresh-bearer"])
	}
	// And from this machine, straight to the proxy.
	pu, err := url.Parse(stale)
	if err != nil || pu.User == nil {
		t.Fatalf("the stashed proxy URL does not parse")
	}
	pw, _ := pu.User.Password()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", pu.Port()), 10*time.Second)
	if err != nil {
		t.Fatalf("dial the egress proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	target := net.JoinHostPort(s.up.host, strconv.Itoa(s.up.bearer.port))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target,
		base64.StdEncoding.EncodeToString([]byte(pu.User.Username()+":"+pw)))
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("the proxy's answer to the stale session: %v", err)
	}
	// Only a refusal has a body to read: after a 200 the connection is the
	// tunnel.
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("the first run's session from outside = %d, want 407", resp.StatusCode)
	}
}

// ─── everywhere else ────────────────────────────────────────────────────────

// searchEverywhere searches what the runs left: the hub's log, every file
// of the project (artifacts, transcripts, the workspace's clones, the
// project's database with its journal), the hub's directory and home with
// the hub's database and trail, the forges' repositories, the attachments,
// the journal and the trail as the hub serves them.
func (s *scene) searchEverywhere(t *testing.T, n *needles, taskIDs ...int) {
	for _, l := range n.inBytes("the hub's log", []byte(s.hubLog.String())) {
		t.Errorf("%s", l)
	}
	for _, dir := range []string{s.proj, s.hubDir, s.home, s.repos} {
		leaks, files, err := n.inTree(dir)
		if err != nil {
			t.Errorf("search %s: %v", dir, err)
		}
		for _, l := range leaks {
			t.Errorf("%s", l)
		}
		t.Logf("searched %d files under %s", files, dir)
	}

	attached := 0
	for _, id := range taskIDs {
		for name, data := range s.attachments(id) {
			attached++
			for _, l := range n.inBytes(fmt.Sprintf("task %d's attachment %s", id, name), data) {
				t.Errorf("%s", l)
			}
		}
	}
	if attached < 9 {
		t.Errorf("the tasks have %d attachments, want the 9 echoes the harness attached", attached)
	}

	_, _, history := s.call("GET", fmt.Sprintf("/api/event-history?project_idx=%d&limit=1000", s.idx()), nil)
	if len(history) < 100 {
		t.Errorf("the event history came back nearly empty: %s", history)
	}
	for _, l := range n.inBytes("the project's event history", []byte(history)) {
		t.Errorf("%s", l)
	}
	for offset := 0; ; offset += 1000 {
		_, body, raw := s.call("GET", fmt.Sprintf("/api/audit?source=all&limit=1000&offset=%d", offset), nil)
		for _, l := range n.inBytes("the audit trail", []byte(raw)) {
			t.Errorf("%s", l)
		}
		if more, _ := body["has_more"].(bool); !more || offset > 50000 {
			break
		}
	}
}
