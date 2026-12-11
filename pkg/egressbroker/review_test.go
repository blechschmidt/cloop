package egressbroker

// Regressions found by an adversarial review of Task 20539's per-request
// credential schemes, each written first as a failing reproduction: a Digest
// server's Authentication-Info sent as a trailer, the held-body budget taken
// by a body declared and never sent, a provider's "never expires" lifetime
// overflowing, invalid_token not retried over HTTP/2 or plain HTTP, one
// refresh token sent twice at once by two bindings of one secret, one
// session's grant refusal served to another, and a rejection left unrecorded
// when the workload hung up. Each comment says what used to happen.

import (
	"context"
	"crypto/md5" //nolint:gosec // RFC 7616 MD5, as the fake destination computes it
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

func md5hex(s string) string {
	sum := md5.Sum([]byte(s)) //nolint:gosec // RFC 7616
	return hex.EncodeToString(sum[:])
}

// TestDigestAuthenticationInfoNeverReachesTheRunAsATrailer: RFC 7616
// §3.5 lets a destination send Authentication-Info in the trailer (it must,
// for a qop=auth-int rspauth over the body). digestDone strips the field from
// the answer's header only; writeAnswer relays every trailer. The rspauth it
// carries is H(H(user:realm:password):nonce:nc:cnonce:qop:H(":"uri)), and with
// the nonce — which any 401 on a path no binding covers relays — the workload
// can test password guesses offline.
func TestDigestAuthenticationInfoNeverReachesTheRunAsATrailer(t *testing.T) {
	const user, realm, nonce = "svc-user", "api@example.com", "time-window-nonce-0123456789abcdef"
	password := "Summer2024!" // a weak, dictionary-style password
	ca := newTestCA(t)
	handler := func(w http.ResponseWriter, r *http.Request) {
		p := parseAuthorization(r.Header.Get("Authorization"))
		if p == nil {
			w.Header().Set("WWW-Authenticate", `Digest realm="`+realm+`", nonce="`+nonce+`", qop="auth", algorithm=MD5`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ha1 := md5hex(user + ":" + realm + ":" + password)
		want := md5hex(ha1 + ":" + p["nonce"] + ":" + p["nc"] + ":" + p["cnonce"] + ":auth:" + md5hex(r.Method+":"+p["uri"]))
		if p["response"] != want {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		rspauth := md5hex(ha1 + ":" + p["nonce"] + ":" + p["nc"] + ":" + p["cnonce"] + ":auth:" + md5hex(":"+p["uri"]))
		w.Header().Set("Trailer", "Authentication-Info")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "the resource\n")
		w.Header().Set("Authentication-Info", `rspauth="`+rspauth+`", cnonce="`+p["cnonce"]+`", nc=`+p["nc"]+`, qop=auth`)
	}
	o := newOrigin(t, ca, "api.example.com", false, handler)
	f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("digest-cred", map[string]any{"scheme": "digest", "digest": map[string]any{"username": user, "password": password}})
	f.bind("digest-cred", httpsDest(t, "api.example.com", o.port, "/api"))
	f.redeem(true)
	c := f.client(f.interceptPool(), false)

	// The nonce, from a path the binding does not cover: its 401 is relayed.
	resp, _ := send(t, c, "GET", o.url("/public"), "")
	chs := parseAuthChallenges(resp.Header.Values("Www-Authenticate"))
	if resp.StatusCode != http.StatusUnauthorized || len(chs) == 0 {
		t.Fatalf("the unbound path got %s %v", resp.Status, resp.Header)
	}
	learned := chs[0].params["nonce"]

	// An authenticated request: the proxy answers the challenge.
	req, _ := http.NewRequest("GET", o.url("/api/items"), nil)
	r2, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("the bound path got %s", r2.Status)
	}
	if r2.Header.Get("Authentication-Info") != "" {
		t.Fatalf("Authentication-Info relayed in the header")
	}
	ai := r2.Trailer.Get("Authentication-Info")
	if ai == "" {
		return // expected: never relayed
	}
	params := parseAuthChallenges([]string{"Digest " + ai})[0].params
	for _, guess := range []string{"password", "letmein1", "Winter2023!", "Summer2024!", "hunter22"} {
		ha1 := md5hex(user + ":" + realm + ":" + guess)
		if md5hex(ha1+":"+learned+":"+params["nc"]+":"+params["cnonce"]+":auth:"+md5hex(":/api/items")) == params["rspauth"] {
			t.Fatalf("the workload received Authentication-Info as a trailer (%q) and, with the nonce %q from an "+
				"unbound path's 401, recovered the Digest password offline: %q", ai, learned, guess)
		}
	}
	t.Fatalf("the workload received Authentication-Info as a trailer: %q", ai)
}

// TestABodyDeclaredAndNeverSentHoldsNoneOfTheBudget: the
// budget of held bodies is reserved by a request's declared Content-Length
// before a byte of the body arrives, nothing bounds how long the read waits,
// and no session's share is limited. One session that declares eight 8 MiB
// bodies and sends none holds the proxy's whole default budget, and every
// other session's signed or Digest request with a body is refused 503.
func TestABodyDeclaredAndNeverSentHoldsNoneOfTheBudget(t *testing.T) {
	f, o, _ := sigv4Fixture(t, "s3", false) // default MaxHeldBody (8 MiB) and budget (64 MiB)
	target := "aws.example.com:" + strconv.Itoa(o.port)
	for i := 0; i < DefaultHeldBodyBudget/DefaultMaxHeldBody; i++ {
		tc, err := f.rawTLS(target, "aws.example.com")
		if err != nil {
			t.Fatal(err)
		}
		// The head of a PUT that declares 8 MiB, and not one byte of it.
		fmt.Fprintf(tc, "PUT /bucket/hold-%d HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", i, target, DefaultMaxHeldBody)
	}
	time.Sleep(300 * time.Millisecond)

	// Another run of the hub: a session of its own.
	red2, err := f.broker.Redeem(context.Background(), RedeemRequest{
		Requester: secretbroker.Requester{ExecutorID: "exec-2", ProjectID: injProject},
		TaskID:    "20539", RunID: "run-victim", Actor: "test", Intercept: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	victim := &injFixture{t: t, red: red2, proxy: f.proxy}
	vc := victim.client(victim.interceptPool(), false)
	for attempt := 0; attempt < 2; attempt++ {
		resp, body := send(t, vc, "PUT", o.url("/bucket/small"), "sixteen bytes!!!")
		if resp.StatusCode != http.StatusOK {
			if attempt == 1 {
				t.Fatalf("another session's 16-byte signed PUT, %v after the first, still got %s (%s): %s",
					time.Second, resp.Status, resp.Header.Get("X-Cloop-Egress-Verdict"), strings.TrimSpace(body))
			}
			time.Sleep(time.Second)
			continue
		}
		return
	}
}

// TestAHugeExpiresInIsCappedNotOverflowed: expires_in is converted
// with time.Duration(secs * 1e9); a value past ~9.2e9 s overflows int64 and
// the lifetime comes out negative, so no token is ever cached and every
// request fetches a new one (and, for a rotating provider, rotates the
// refresh token and rewrites the secret each time).
func TestAHugeExpiresInIsCappedNotOverflowed(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{})
	e.idp.expiresIn = 1e10 // "never expires" in a provider's words
	c := e.client()
	for i := 0; i < 3; i++ {
		if resp, body := get(t, c, "GET", e.api.url(fmt.Sprintf("/v1/x%d", i)), nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", resp.Status, body)
		}
	}
	if fetches, _ := e.idp.stats(); fetches != 1 {
		t.Fatalf("%d token fetches for three requests, want 1 (the token should be cached for up to %s)", fetches,
			maxTokenLifetime)
	}
}

// TestInvalidTokenIsRetriedOverHTTP1AndHTTP2: "invalid_token drops and
// retries once" holds for a bodyless request only when its Body is nil or
// http.NoBody. Go's HTTP/2 server gives every request a body reader, so a GET
// the workload sends over HTTP/2 — what any modern client negotiates — is never
// retried: the destination's 401 is relayed instead.
func TestInvalidTokenIsRetriedOverHTTP1AndHTTP2(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			e := newOAuthEnv(t, oauthOpt{})
			c := e.f.client(e.f.interceptPool(), h2)
			if resp, body := get(t, c, "GET", e.api.url("/v1/a"), nil); resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: %s", resp.Status, body)
			}
			e.idp.revokeAll()
			resp, body := get(t, c, "GET", e.api.url("/v1/b"), nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("a GET over %s after the provider revoked the token got %s, want the retry's 200: %s",
					resp.Proto, resp.Status, strings.TrimSpace(body))
			}
		})
	}
}

// TestOneRefreshTokenIsNeverSentTwiceAtOnce: the rotation state
// (which refresh token was issued in place of which) and the singleflight are
// keyed per binding, while the refresh token belongs to the secret. A shared
// secret bound to two projects is refreshed by both at once with the same
// stored token; a provider that rotates refresh tokens with reuse detection —
// the case refreshrotate.go was written for — sees the retired token used
// again and revokes the client's tokens. The same holds for two hub processes
// (cluster members) refreshing one binding at once.
func TestOneRefreshTokenIsNeverSentTwiceAtOnce(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{doc: refreshTokenDoc})
	e.idp.rotate = true
	e.idp.delay = 300 * time.Millisecond
	const other = "/srv/other"
	ctx := context.Background()
	if _, err := e.f.sb.Bind(ctx, secretbroker.BindRequest{SecretRef: "oauth-cred", ProjectID: other,
		Destinations: []secretbroker.Destination{httpsDest(t, "api.example.com", e.api.port, "/v1")}, Actor: "test",
		Viewer:    secretbroker.Viewer{Identity: "maintainer@example.com"},
		Authority: secretbroker.ProjectAuthorityFunc(func(string, secretbroker.Secret) error { return nil }),
		Reach:     secretbroker.ProjectReach{ProjectID: other, Unfiltered: true}}); err != nil {
		t.Fatalf("bind to %s: %v", other, err)
	}
	sub, _ := secretbroker.ParseSubject("project:" + other)
	if _, err := e.f.broker.Grant(ctx, GrantRequest{Subject: sub, Hosts: e.f.grant.Hosts, CIDRs: e.f.grant.CIDRs,
		Ports: e.f.grant.Ports, TTL: time.Hour, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	red2, err := e.f.broker.Redeem(ctx, RedeemRequest{Requester: secretbroker.Requester{ExecutorID: "exec-2",
		ProjectID: other}, RunID: "run-other", Actor: "test", Intercept: true})
	if err != nil {
		t.Fatal(err)
	}
	f2 := &injFixture{t: t, red: red2, proxy: e.f.proxy}
	clients := []*http.Client{e.client(), f2.client(f2.interceptPool(), false)}
	statuses := make(chan string, 2)
	for i, c := range clients {
		go func() {
			resp, body := get(t, c, "GET", e.api.url(fmt.Sprintf("/v1/p%d", i)), nil)
			statuses <- fmt.Sprintf("%s (%s)", resp.Status, strings.TrimSpace(body))
		}()
	}
	got := []string{<-statuses, <-statuses}
	e.idp.mu.Lock()
	defer e.idp.mu.Unlock()
	used := map[string]int{}
	for _, form := range e.idp.forms {
		used[form.Get("refresh_token")]++
	}
	for rt, n := range used {
		if n > 1 {
			t.Fatalf("the stored refresh token was sent to the provider %d times at once (reuse revokes the client; "+
				"refresh token now %q); the two projects' requests got %v", n, e.idp.refresh, got)
		}
		_ = rt
	}
}

// TestOneSessionsGrantRefusalIsNotServedToAnother: a renewal
// started by a session whose grant does not reach the token endpoint records
// its refusal on the binding's shared cache entry; for the next
// tokenFailureBackoff every session of the project whose token has run out is
// refused with that other session's grant error, though its own grant reaches
// the endpoint.
func TestOneSessionsGrantRefusalIsNotServedToAnother(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{noRedeem: true})
	e.idp.expiresIn = 100
	ctx := context.Background()
	sub, _ := secretbroker.ParseSubject("project:" + injProject)
	narrow, err := e.f.broker.Grant(ctx, GrantRequest{Subject: sub, Hosts: []string{"api.example.com"},
		CIDRs: e.f.grant.CIDRs, Ports: []int{e.api.port}, TTL: time.Hour, Actor: "test"})
	if err != nil {
		t.Fatal(err)
	}
	redeem := func(run, grant string) *injFixture {
		red, err := e.f.broker.Redeem(ctx, RedeemRequest{Requester: secretbroker.Requester{ExecutorID: "exec-" + run,
			ProjectID: injProject}, RunID: run, Actor: "test", Intercept: true, GrantID: grant})
		if err != nil {
			t.Fatal(err)
		}
		return &injFixture{t: t, red: red, proxy: e.f.proxy}
	}
	var wideID string
	all, err := e.f.broker.store.ListGrants()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range all {
		if g.ID != narrow.ID {
			wideID = g.ID
		}
	}
	wide, nar := redeem("run-wide", wideID), redeem("run-narrow", narrow.ID)
	wc, nc := wide.client(wide.interceptPool(), false), nar.client(nar.interceptPool(), false)

	if resp, body := get(t, wc, "GET", e.api.url("/v1/a"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("the wide session: %s: %s", resp.Status, body)
	}
	// Past the renewal point, just short of the end (75 s).
	e.clock.advance(74 * time.Second)
	if resp, body := get(t, nc, "GET", e.api.url("/v1/b"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("the narrow session with a valid cached token: %s: %s", resp.Status, body)
	}
	e.f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
		for _, ev := range evs {
			if ev.Host == "idp.example.com" && ev.RunID == "run-narrow" && ev.Decision == secretbroker.DecisionDeny {
				return true
			}
		}
		return false
	})
	e.clock.advance(2 * time.Second) // the token has run out; the narrow session's failure is 2 s old
	resp, body := get(t, wc, "GET", e.api.url("/v1/c"), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the wide session, whose grant reaches the token endpoint, got %s (%s): %s", resp.Status,
			resp.Header.Get("X-Cloop-Egress-Verdict"), strings.TrimSpace(body))
	}
}

// TestInvalidTokenIsRetriedOnThePlainHTTPPath: handleHTTP
// wraps every request body in a meteredReader, http.NoBody included, so
// exchange.replayable is false for a bodyless GET and a cleartext binding's
// invalid_token is never retried either.
func TestInvalidTokenIsRetriedOnThePlainHTTPPath(t *testing.T) {
	ca := newTestCA(t)
	idp := newFakeIdP(t)
	idpSrv := newOrigin(t, ca, "idp.example.com", false, idp.tokenEndpoint)
	api := httptest.NewServer(http.HandlerFunc(idp.api))
	t.Cleanup(api.Close)
	u, _ := url.Parse(api.URL)
	port, _ := strconv.Atoi(u.Port())
	f := newInjFixture(t, ca, []string{"api.example.com", "idp.example.com"}, []int{port, idpSrv.port},
		withProxyOptions(func(o *Options) { o.UpstreamRoots = ca.pool() }))
	f.mint("oauth-cred", clientCredentialsDoc("")(idpSrv.url("/oauth/token"), idp))
	f.bind("oauth-cred", secretbroker.Destination{Scheme: "http", Host: "api.example.com", Port: port, Cleartext: true})
	f.redeem(false)
	c := f.client(nil, false)
	base := "http://api.example.com:" + strconv.Itoa(port)
	if resp, body := get(t, c, "GET", base+"/v1/a", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	idp.revokeAll()
	if resp, body := get(t, c, "GET", base+"/v1/b", nil); resp.StatusCode != http.StatusOK {
		fetches, _ := idp.stats()
		t.Fatalf("a bodyless GET on the plain-HTTP path after the provider revoked the token got %s after %d "+
			"fetch(es), want the retry's 200: %s", resp.Status, fetches, strings.TrimSpace(body))
	}
}

// TestARejectionIsRecordedWhenTheWorkloadHangsUp: forward
// records x.rejected (the destination refusing the credential the proxy
// presented) only after writeAnswer returns nil. A workload that reads the
// 401's head and hangs up makes the copy fail with a "benign" error, forward
// returns early, and the refusal is neither written to the trail nor counted.
func TestARejectionIsRecordedWhenTheWorkloadHangsUp(t *testing.T) {
	ca := newTestCA(t)
	big := strings.Repeat("x", 16<<20)
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Digest realm="r", nonce="`+randomToken("n")+`", qop="auth", algorithm=SHA-256`)
		w.WriteHeader(http.StatusUnauthorized)
		if r.Header.Get("Authorization") != "" {
			_, _ = io.WriteString(w, big) // an error page; the credential it was sent is wrong
		}
	}
	o := newOrigin(t, ca, "api.example.com", false, handler)
	f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("digest-cred", map[string]any{"scheme": "digest", "digest": map[string]any{
		"username": "svc-user", "password": secretValue(t, "digest")}})
	f.bind("digest-cred", httpsDest(t, "api.example.com", o.port, ""))
	f.redeem(true)
	rejected := func() int {
		n := 0
		for _, ev := range f.audit.all() {
			if ev.Action == secretbroker.ActionEgressRequest && (strings.Contains(ev.Reason, "rejected the credential") ||
				strings.Contains(ev.Reason, "answered the digest credential")) {
				n++
			}
		}
		return n
	}
	// Control: a workload that reads the whole answer gets the row and the count.
	base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "credential_rejected")
	if resp, _ := send(t, f.client(f.interceptPool(), false), "GET", o.url("/control"), ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("control: %s", resp.Status)
	}
	time.Sleep(500 * time.Millisecond)
	if n, d := rejected(), scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "credential_rejected")-base; n != 1 || d != 1 {
		t.Fatalf("control: %d rows, counter +%v", n, d)
	}
	base = scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "credential_rejected")
	target := "api.example.com:" + strconv.Itoa(o.port)
	tc, err := f.rawTLS(target, "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(tc, "GET /x HTTP/1.1\r\nHost: %s\r\n\r\n", target)
	line := make([]byte, 12)
	if _, err := io.ReadFull(tc, line); err != nil || string(line) != "HTTP/1.1 401" {
		t.Fatalf("read %q: %v", line, err)
	}
	_ = tc.Close() // the workload has what it wanted
	time.Sleep(2 * time.Second)
	got := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "credential_rejected")
	if rejected() != 2 || got == base {
		t.Fatalf("the destination rejected the presented Digest credential, and after the workload hung up the trail "+
			"gained %d credential_rejected row(s) and the counter moved by %v; want one row and +1", rejected()-1, got-base)
	}
}
