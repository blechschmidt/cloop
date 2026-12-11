package egressbroker

// OAuth 2.0 credentials (Task 20539): a fake identity provider issues access
// tokens with the client_credentials grant and with refresh tokens it rotates
// and retires, a fake API accepts only the tokens it issued, and the proxy is
// held to obtaining, caching, renewing and presenting them — one fetch for
// many concurrent requests, renewal before expiry with the old token still in
// use, a stale token presented while the endpoint is down and 502 once it has
// expired, a token endpoint the run may not reach refused, a rotated refresh
// token stored for the next hub process, a revoked secret mid-session — and
// never letting the endpoint's answer or the token reach the workload.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// idTokenMarker is in every answer the fake provider gives: it must never
// reach the workload.
const idTokenMarker = "idtok-never-relayed-7f3a"

// fakeIdP is an OAuth 2.0 provider and the API that accepts its tokens.
type fakeIdP struct {
	t            *testing.T
	clientID     string
	clientSecret string

	mu sync.Mutex
	// refresh is the refresh token it accepts now; rotate replaces it on
	// every use and retires the old one, and using a retired one revokes
	// every token (reuse detection).
	refresh string
	rotate  bool
	retired map[string]bool
	// expiresIn is written as expires_in when set.
	expiresIn any
	tokenType string
	// gate, when set, holds the token endpoint until it is closed.
	gate chan struct{}
	// failStatus, when set, is answered with failBody.
	failStatus int
	failBody   string
	delay      time.Duration
	fetches    int
	forms      []url.Values
	basic      []string
	valid      map[string]bool
	apiSeen    []string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	return &fakeIdP{t: t, clientID: "cloop client/1", clientSecret: secretValue(t, "cs"), retired: map[string]bool{},
		valid: map[string]bool{}, tokenType: "Bearer", expiresIn: 3600}
}

func randomToken(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func (i *fakeIdP) tokenEndpoint(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	gate, delay := i.gate, i.delay
	i.mu.Unlock()
	if gate != nil {
		<-gate
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	_ = r.ParseForm()
	i.mu.Lock()
	defer i.mu.Unlock()
	i.fetches++
	i.forms = append(i.forms, r.PostForm)
	i.basic = append(i.basic, r.Header.Get("Authorization"))
	answer := func(status int, v map[string]any) {
		v["id_token"] = idTokenMarker
		raw, _ := json.Marshal(v)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(raw)
	}
	if i.failStatus != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(i.failStatus)
		_, _ = io.WriteString(w, i.failBody)
		return
	}
	// The client authenticates as its client_auth says.
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	switch r.PostForm.Get("grant_type") {
	case "client_credentials":
		if id != i.clientID || secret != i.clientSecret {
			answer(http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
			return
		}
	case "refresh_token":
		if id != i.clientID || secret != "" && secret != i.clientSecret {
			answer(http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
			return
		}
		rt := r.PostForm.Get("refresh_token")
		if i.retired[rt] {
			// Reuse detection: every token of the client is revoked.
			i.valid = map[string]bool{}
			i.refresh = ""
			answer(http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": "reused"})
			return
		}
		if rt != i.refresh || rt == "" {
			answer(http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
			return
		}
	default:
		answer(http.StatusBadRequest, map[string]any{"error": "unsupported_grant_type"})
		return
	}
	tok := randomToken("at-")
	i.valid[tok] = true
	out := map[string]any{"access_token": tok, "token_type": i.tokenType}
	if i.expiresIn != nil {
		out["expires_in"] = i.expiresIn
	}
	if r.PostForm.Get("grant_type") == "refresh_token" && i.rotate {
		i.retired[i.refresh] = true
		i.refresh = randomToken("rt-")
		out["refresh_token"] = i.refresh
	}
	answer(http.StatusOK, out)
}

// api accepts the provider's valid tokens and echoes what it was sent.
func (i *fakeIdP) api(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	i.mu.Lock()
	i.apiSeen = append(i.apiSeen, auth)
	ok := strings.HasPrefix(auth, "Bearer ") && i.valid[strings.TrimPrefix(auth, "Bearer ")]
	i.mu.Unlock()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="api", error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "token refused: "+auth+"\n")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/ws/") {
		wsEcho(w, r, "oauth-ok:")
		return
	}
	raw, _ := json.Marshal(map[string]any{"authorization": auth, "path": r.URL.Path})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Echo-Authorization", auth)
	_, _ = w.Write(raw)
}

func (i *fakeIdP) stats() (fetches int, apiSeen []string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.fetches, append([]string(nil), i.apiSeen...)
}

func (i *fakeIdP) revokeAll() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.valid = map[string]bool{}
}

// oauthEnv is a fixture whose project has an OAuth 2.0 credential bound to the
// fake API.
type oauthEnv struct {
	f        *injFixture
	idp      *fakeIdP
	api      *origin
	idpSrv   *origin
	ca       *testCA
	clock    *testClock
	tokenURL string
}

// testClock is a clock a test moves.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type oauthOpt struct {
	doc      func(tokenURL string, idp *fakeIdP) map[string]any
	grant    func(g *Grant, api, idp *origin)
	injOpts  []injOption
	noRedeem bool
}

func clientCredentialsDoc(auth string) func(string, *fakeIdP) map[string]any {
	return func(tokenURL string, idp *fakeIdP) map[string]any {
		o := map[string]any{"token_url": tokenURL, "client_id": idp.clientID, "client_secret": idp.clientSecret,
			"scopes": []string{"read", "write"}, "audience": "https://api.example.com"}
		if auth != "" {
			o["client_auth"] = auth
		}
		return map[string]any{"scheme": "oauth2_client_credentials", "oauth2_client_credentials": o}
	}
}

func refreshTokenDoc(tokenURL string, idp *fakeIdP) map[string]any {
	return map[string]any{"scheme": "oauth2_refresh_token", "oauth2_refresh_token": map[string]any{
		"token_url": tokenURL, "client_id": idp.clientID, "refresh_token": idp.refresh}}
}

func newOAuthEnv(t *testing.T, o oauthOpt) *oauthEnv {
	t.Helper()
	ca := newTestCA(t)
	idp := newFakeIdP(t)
	idp.refresh = randomToken("rt-")
	api := newOrigin(t, ca, "api.example.com", false, idp.api)
	idpSrv := newOrigin(t, ca, "idp.example.com", false, idp.tokenEndpoint)
	clock := &testClock{t: time.Now()}
	opts := append([]injOption{withClock(clock.now),
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() })}, o.injOpts...)
	if o.grant != nil {
		opts = append(opts, withGrant(func(g *Grant) { o.grant(g, api, idpSrv) }))
	}
	f := newInjFixture(t, ca, []string{"api.example.com", "idp.example.com"}, []int{api.port, idpSrv.port}, opts...)
	tokenURL := idpSrv.url("/oauth/token")
	doc := o.doc
	if doc == nil {
		doc = clientCredentialsDoc("")
	}
	f.mint("oauth-cred", doc(tokenURL, idp))
	f.bind("oauth-cred", httpsDest(t, "api.example.com", api.port, "/v1"))
	if !o.noRedeem {
		f.redeem(true)
	}
	return &oauthEnv{f: f, idp: idp, api: api, idpSrv: idpSrv, ca: ca, clock: clock, tokenURL: tokenURL}
}

func (e *oauthEnv) client() *http.Client { return e.f.client(e.f.interceptPool(), false) }

// noLeak fails when text carries an access token the provider issued, its
// answer's marker, or the client's secrets.
func (e *oauthEnv) noLeak(t *testing.T, where, text string) {
	t.Helper()
	e.idp.mu.Lock()
	var toks []string
	for tok := range e.idp.valid {
		toks = append(toks, tok)
	}
	toks = append(toks, e.idp.clientSecret, e.idp.refresh)
	e.idp.mu.Unlock()
	if strings.Contains(text, idTokenMarker) {
		t.Errorf("%s carries the token endpoint's answer", where)
	}
	if l := leak(text, toks...); l != "" {
		t.Errorf("%s carries a credential as %s", where, l)
	}
}

func TestOAuthClientCredentialsAreObtainedOnceCachedAndNeverReachTheRun(t *testing.T) {
	for _, auth := range []string{"", "post"} {
		t.Run("client_auth="+auth, func(t *testing.T) {
			e := newOAuthEnv(t, oauthOpt{doc: clientCredentialsDoc(auth)})
			base := scrapeValue(t, "cloop_egress_token_fetches_total", "result", "success")
			c := e.client()
			for i := 0; i < 5; i++ {
				resp, body := get(t, c, "GET", e.api.url(fmt.Sprintf("/v1/things/%d", i)), sandboxHeader())
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("request %d: %s: %s", i, resp.Status, body)
				}
				e.noLeak(t, "the answer", body+headerText(resp.Header))
			}
			fetches, seen := e.idp.stats()
			if fetches != 1 {
				t.Fatalf("%d token fetches for five requests, want 1", fetches)
			}
			for _, s := range seen {
				if strings.Contains(s, "sandbox-token") || !strings.HasPrefix(s, "Bearer at-") {
					t.Errorf("the API was sent %q", s)
				}
			}
			form := e.idp.forms[0]
			if form.Get("grant_type") != "client_credentials" || form.Get("scope") != "read write" ||
				form.Get("audience") != "https://api.example.com" {
				t.Errorf("the token request was %v", form)
			}
			switch auth {
			case "post":
				if form.Get("client_id") != e.idp.clientID || form.Get("client_secret") != e.idp.clientSecret ||
					e.idp.basic[0] != "" {
					t.Errorf("client_secret_post sent form %v and Authorization %q", form, e.idp.basic[0])
				}
			default:
				want := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(e.idp.clientID)+":"+
					url.QueryEscape(e.idp.clientSecret)))
				if e.idp.basic[0] != want || form.Get("client_secret") != "" {
					t.Errorf("client_secret_basic sent Authorization %q and form %v", e.idp.basic[0], form)
				}
			}
			if got := scrapeValue(t, "cloop_egress_token_fetches_total", "result", "success"); got != base+1 {
				t.Errorf("token fetches went from %v to %v", base, got)
			}
			// The token went to the run's redaction with the client secret.
			shown := e.f.presented()
			all := ""
			for _, s := range shown {
				all += strings.Join(s.Values, "\x00")
			}
			if !strings.Contains(all, e.idp.clientSecret) || !strings.Contains(all, strings.TrimPrefix(seen[0], "Bearer ")) {
				t.Errorf("OnPresent was not told the client secret and the access token: %+v", shown)
			}
			evs := e.f.audit.waitFor(t, 2*time.Second, func(evs []secretbroker.Event) bool {
				for _, ev := range evs {
					if ev.Action == secretbroker.ActionEgressRequest && ev.Host == "idp.example.com" &&
						ev.Decision == secretbroker.DecisionAllow && strings.Contains(ev.Reason, "access token for binding") {
						return true
					}
				}
				return false
			})
			for _, ev := range evs {
				e.noLeak(t, "the trail", ev.Fields())
			}
		})
	}
}

func TestOAuthConcurrentRequestsShareOneFetch(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{})
	e.idp.delay = 200 * time.Millisecond
	pool := e.f.interceptPool()
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, body := get(t, e.f.client(pool, i%2 == 1), "GET", e.api.url(fmt.Sprintf("/v1/c/%d", i)), nil)
			if resp.StatusCode != http.StatusOK {
				errs <- resp.Status + ": " + body
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if fetches, _ := e.idp.stats(); fetches != 1 {
		t.Errorf("%d token fetches for %d concurrent requests, want 1", fetches, n)
	}
}

func TestOAuthRenewsBeforeExpiryWhileTheOldTokenServes(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{})
	e.idp.expiresIn = 100
	c := e.client()
	if resp, body := get(t, c, "GET", e.api.url("/v1/a"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	// Presented until 75 s (100 less the skew), renewed from 56 s.
	e.clock.advance(60 * time.Second)
	gate := make(chan struct{})
	var release sync.Once
	open := func() { release.Do(func() { close(gate) }) }
	// A failure below must not leave the provider's handler waiting, or the
	// test server's Close waits for it forever.
	t.Cleanup(open)
	e.idp.mu.Lock()
	e.idp.gate = gate
	e.idp.mu.Unlock()
	for i := 0; i < 3; i++ {
		resp, body := get(t, c, "GET", e.api.url("/v1/b"), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("while the renewal is held: %s: %s", resp.Status, body)
		}
	}
	_, seen := e.idp.stats()
	first := seen[0]
	for _, s := range seen {
		if s != first {
			t.Fatalf("a request went out with %q while the renewal was held, want the current token", s)
		}
	}
	open()
	e.idp.mu.Lock()
	e.idp.gate = nil
	e.idp.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for {
		fetches, _ := e.idp.stats()
		if fetches == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d fetches; the renewal did not happen", fetches)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The renewed token is presented once it is cached.
	deadline = time.Now().Add(5 * time.Second)
	for {
		resp, body := get(t, c, "GET", e.api.url("/v1/c"), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("after the renewal: %s: %s", resp.Status, body)
		}
		_, seen = e.idp.stats()
		if seen[len(seen)-1] != first {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the renewed token was never presented")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if fetches, _ := e.idp.stats(); fetches != 2 {
		t.Errorf("%d fetches, want 2: one renewal for many requests", fetches)
	}
	// The renewals left nothing for the proxy's Close to wait out.
	start := time.Now()
	_ = e.f.proxy.Close()
	if took := time.Since(start); took > time.Second {
		t.Errorf("Close took %s after a renewal", took)
	}
}

func TestOAuthUnreachableEndpointServesTheTokenUntilItExpiresThen502(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{})
	e.idp.expiresIn = 100
	c := e.client()
	if resp, body := get(t, c, "GET", e.api.url("/v1/a"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	e.idpSrv.srv.Close()
	e.clock.advance(60 * time.Second)
	if resp, body := get(t, c, "GET", e.api.url("/v1/b"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the endpoint down and the token still good: %s: %s", resp.Status, body)
	}
	// The renewal that failed is recorded, with the token still serving.
	e.f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
		for _, ev := range evs {
			if ev.Action == secretbroker.ActionEgressRequest && ev.Host == "idp.example.com" &&
				ev.Decision == secretbroker.DecisionDeny && strings.Contains(ev.Reason, "could not be reached") &&
				strings.Contains(ev.Reason, "presented until it expires") {
				return true
			}
		}
		return false
	})
	e.clock.advance(30 * time.Second)
	base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "token_endpoint")
	resp, body := get(t, c, "GET", e.api.url("/v1/c"), nil)
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Cloop-Egress-Verdict") != "token_endpoint" ||
		!strings.Contains(body, "could not be reached") || !strings.Contains(body, "idp.example.com") {
		t.Fatalf("after expiry with the endpoint down: %s %s: %s", resp.Status, resp.Header.Get("X-Cloop-Egress-Verdict"), body)
	}
	if got := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "token_endpoint"); got < base+1 {
		t.Errorf("token_endpoint went from %v to %v", base, got)
	}
	// The API was not sent the expired token.
	_, seen := e.idp.stats()
	if len(seen) != 2 {
		t.Errorf("the API saw %d requests, want the two made while a token was good", len(seen))
	}
}

func TestOAuthEndpointRefusalIsAClearAnswerThatLeaksNothing(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{})
	e.idp.failStatus = http.StatusUnauthorized
	e.idp.failBody = `{"error":"invalid_client","error_description":"client secret ` + e.idp.clientSecret +
		` is wrong","id_token":"` + idTokenMarker + `"}`
	resp, body := get(t, e.client(), "GET", e.api.url("/v1/a"), nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "answered 401: invalid_client") ||
		!strings.Contains(body, "[redacted]") {
		t.Fatalf("got %s: %s", resp.Status, body)
	}
	e.noLeak(t, "the refusal", body)
	for _, ev := range e.f.audit.all() {
		e.noLeak(t, "the trail", ev.Fields())
	}
	// Answered from memory for a few seconds, not by asking again.
	resp, _ = get(t, e.client(), "GET", e.api.url("/v1/b"), nil)
	if fetches, _ := e.idp.stats(); resp.StatusCode != http.StatusBadGateway || fetches != 1 {
		t.Errorf("the second request got %s after %d fetches, want 502 after 1", resp.Status, fetches)
	}

	// A token type the proxy does not present is refused the same way.
	e2 := newOAuthEnv(t, oauthOpt{})
	e2.idp.tokenType = "DPoP"
	resp, body = get(t, e2.client(), "GET", e2.api.url("/v1/a"), nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, `issued a "DPoP" token`) {
		t.Fatalf("a DPoP token: %s: %s", resp.Status, body)
	}
	if _, seen := e2.idp.stats(); len(seen) != 0 {
		t.Errorf("the API was sent %v", seen)
	}
}

func TestOAuthTokenEndpointOutsideTheGrantIsRefused(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{grant: func(g *Grant, api, idp *origin) {
		// The run's grant reaches the API's port only.
		g.Ports = []int{api.port}
	}})
	base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "token_endpoint")
	resp, body := get(t, e.client(), "GET", e.api.url("/v1/a"), nil)
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Cloop-Egress-Verdict") != "token_endpoint" ||
		!strings.Contains(body, "is not one this run may reach") {
		t.Fatalf("got %s %s: %s", resp.Status, resp.Header.Get("X-Cloop-Egress-Verdict"), body)
	}
	if fetches, seen := e.idp.stats(); fetches != 0 || len(seen) != 0 {
		t.Errorf("the provider saw %d fetches and the API %d requests", fetches, len(seen))
	}
	if got := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "token_endpoint"); got != base+1 {
		t.Errorf("token_endpoint went from %v to %v", base, got)
	}
}

func TestOAuthInvalidTokenIsDroppedAndTheRequestRetriedOnce(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{})
	c := e.client()
	if resp, body := get(t, c, "GET", e.api.url("/v1/a"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	e.idp.revokeAll()
	resp, body := get(t, c, "GET", e.api.url("/v1/b"), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("after the provider revoked the token: %s: %s", resp.Status, body)
	}
	if fetches, _ := e.idp.stats(); fetches != 2 {
		t.Errorf("%d fetches, want a new token for the retry", fetches)
	}

	// A request with a body is not sent twice: the refusal is relayed and
	// recorded, and the next request gets the new token.
	e.idp.revokeAll()
	base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "credential_rejected")
	req, _ := http.NewRequest("POST", e.api.url("/v1/c"), strings.NewReader("payload"))
	r2, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a POST with a refused token got %s: %s", r2.Status, b2)
	}
	e.noLeak(t, "the relayed refusal", string(b2)+headerText(r2.Header))
	if d := settled(func() float64 {
		return scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "credential_rejected")
	}, base, 1); d != 1 {
		t.Errorf("credential_rejected moved by %v", d)
	}
	if resp, body := get(t, c, "GET", e.api.url("/v1/d"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("the next request: %s: %s", resp.Status, body)
	}
}

func TestOAuthRotatedRefreshTokenIsStoredForTheNextHubProcess(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{doc: refreshTokenDoc})
	e.idp.rotate = true
	e.idp.expiresIn = 100
	first := e.idp.refresh
	if resp, body := get(t, e.client(), "GET", e.api.url("/v1/a"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	if e.idp.forms[0].Get("refresh_token") != first || e.idp.forms[0].Get("client_id") != e.idp.clientID {
		t.Fatalf("the refresh request was %v", e.idp.forms[0])
	}
	// The secret now holds the token the provider issued in its place.
	stored := func() string {
		inj, err := e.f.sb.ProxyCredential(context.Background(), secretbroker.InjectionRequest{
			ProjectID: injProject, Scheme: "https", Host: "api.example.com", Port: e.api.port, Path: "/v1/x",
			Method: "GET"})
		if err != nil {
			t.Fatalf("ProxyCredential: %v", err)
		}
		return inj.Credential.OAuth2RefreshToken.RefreshToken
	}
	e.idp.mu.Lock()
	issued := e.idp.refresh
	e.idp.mu.Unlock()
	if got := stored(); got != issued || got == first {
		t.Fatalf("the secret holds %q after the rotation, want the issued %q", got, issued)
	}
	e.f.audit.waitFor(t, 2*time.Second, func(evs []secretbroker.Event) bool {
		for _, ev := range evs {
			if ev.Action == secretbroker.ActionRenew && ev.Decision == secretbroker.DecisionAllow &&
				strings.Contains(ev.Reason, "new refresh token") {
				return !strings.Contains(ev.Fields(), issued) && !strings.Contains(ev.Fields(), first)
			}
		}
		return false
	})

	// Another hub process — a second proxy over the same secrets — asks
	// with the stored token, which the provider accepts, and rotates it.
	b2, err := New(NewMemStore(), WithAuditor(e.f.audit), WithInjector(e.f.sb), WithClock(e.clock.now))
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := secretbroker.ParseSubject("project:" + injProject)
	if _, err := b2.Grant(context.Background(), GrantRequest{Subject: sub, Hosts: e.f.grant.Hosts, CIDRs: e.f.grant.CIDRs,
		Ports: e.f.grant.Ports, TTL: time.Hour, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	p2, err := NewProxy(b2, Options{ListenAddr: "127.0.0.1:0", UpstreamRoots: e.ca.pool(),
		Resolver: mapResolver{"api.example.com": "127.0.0.1", "idp.example.com": "127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p2.ListenAndServe() }()
	t.Cleanup(func() { _ = p2.Close() })
	for p2.Addr() == "" {
		time.Sleep(time.Millisecond)
	}
	red2, err := b2.Redeem(context.Background(), RedeemRequest{
		Requester: secretbroker.Requester{ExecutorID: "exec-2", ProjectID: injProject}, RunID: "run-2", Actor: "test",
		Intercept: true})
	if err != nil {
		t.Fatal(err)
	}
	f2 := &injFixture{t: t, red: red2, proxy: p2}
	if resp, body := get(t, f2.client(f2.interceptPool(), false), "GET", e.api.url("/v1/b"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("the second hub process: %s: %s", resp.Status, body)
	}
	if got := e.idp.forms[1].Get("refresh_token"); got != issued {
		t.Fatalf("the second process asked with %q, want the stored %q", got, issued)
	}

	// The first process's token runs out; it asks with what the secret
	// holds now, not the one it was issued, which the provider retired.
	e.clock.advance(90 * time.Second)
	if resp, body := get(t, e.client(), "GET", e.api.url("/v1/c"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("the first process after its token expired: %s: %s", resp.Status, body)
	}
	for i, form := range e.idp.forms {
		for j := 0; j < i; j++ {
			if e.idp.forms[j].Get("refresh_token") == form.Get("refresh_token") {
				t.Fatalf("refresh token %d was used again in request %d: reuse revokes the client", j, i)
			}
		}
	}
}

func TestRevokedSecretMidSessionStopsThePresentation(t *testing.T) {
	e := newOAuthEnv(t, oauthOpt{})
	c := e.client()
	if resp, body := get(t, c, "GET", e.api.url("/v1/a"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	if err := e.f.sb.DeleteSecret(context.Background(), "oauth-cred", "test"); err != nil {
		t.Fatal(err)
	}
	// The same terminated connection, the cached token still valid at the
	// provider: nothing is presented any more.
	resp, body := get(t, c, "GET", e.api.url("/v1/b"), nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after the secret was deleted: %s: %s", resp.Status, body)
	}
	_, seen := e.idp.stats()
	if last := seen[len(seen)-1]; last != "" {
		t.Errorf("the API was sent %q after the secret was deleted", last)
	}
	e.noLeak(t, "the answer", body+headerText(resp.Header))
}

func TestTokenFieldsReadEveryShapeProvidersAnswerWith(t *testing.T) {
	for _, tc := range []struct {
		ct, body string
		life     time.Duration
		err      string
	}{
		{"application/json", `{"access_token":"abcdefgh12","expires_in":"120","token_type":"bearer"}`, 120 * time.Second, ""},
		{"application/json; charset=utf-8", `{"access_token":"abcdefgh12","expires_in":3599.5}`, 3599500 * time.Millisecond, ""},
		{"application/x-www-form-urlencoded", `access_token=abcdefgh12&token_type=bearer&expires_in=60`, time.Minute, ""},
		{"application/json", `{"access_token":"abcdefgh12"}`, defaultTokenLifetime, ""},
		{"application/json", `{"access_token":"abcdefgh12","expires_in":999999999}`, maxTokenLifetime, ""},
		{"application/json", `{"token_type":"bearer"}`, 0, "no access_token"},
		{"application/json", `{"access_token":"short"}`, 0, "shorter than"},
		{"application/json", `{"access_token":"has space in it"}`, 0, "cannot carry"},
		{"application/json", `{"access_token":"abcdefgh12","token_type":"mac"}`, 0, `"mac" token`},
		{"text/html", `<html>`, 0, "not a JSON object"},
	} {
		fields, ferr := tokenFields(tc.ct, []byte(tc.body))
		var got obtainedToken
		err := ferr
		if err == nil {
			got, err = parseTokenFields(fields, "idp", "")
		}
		switch {
		case tc.err != "":
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: err %v, want %q", tc.body, err, tc.err)
			}
		case err != nil:
			t.Errorf("%s: %v", tc.body, err)
		case got.lifetime != tc.life || got.access != "abcdefgh12":
			t.Errorf("%s: got %+v", tc.body, got)
		}
	}
	// A refresh token issued in place of the one asked with is kept; one
	// equal to it is not a rotation.
	f, _ := tokenFields("application/json", []byte(`{"access_token":"abcdefgh12","refresh_token":"rt-new-123"}`))
	if got, _ := parseTokenFields(f, "idp", "rt-old-123"); got.refresh != "rt-new-123" {
		t.Errorf("rotation not read: %+v", got)
	}
	if got, _ := parseTokenFields(f, "idp", "rt-new-123"); got.refresh != "" {
		t.Errorf("the same refresh token read as a rotation: %+v", got)
	}
}

// injectorOnly hides everything of the secret broker but the Injector, so a
// rotated refresh token cannot be stored.
type injectorOnly struct{ Injector }

func TestARefreshTokenThisProcessReplacedIsNeverAskedWithAgain(t *testing.T) {
	// The secret cannot be rewritten: it keeps holding the first refresh
	// token, every request opens that one, and the provider retires each
	// token it is asked with.
	e := newOAuthEnv(t, oauthOpt{doc: refreshTokenDoc, injOpts: []injOption{
		withInjector(func(i Injector) Injector { return injectorOnly{i} })}})
	e.idp.rotate = true
	e.idp.expiresIn = 100
	c := e.client()
	for i := 0; i < 4; i++ {
		if resp, body := get(t, c, "GET", e.api.url(fmt.Sprintf("/v1/%d", i)), nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("refresh %d: %s: %s", i, resp.Status, body)
		}
		e.clock.advance(90 * time.Second)
	}
	e.idp.mu.Lock()
	defer e.idp.mu.Unlock()
	seen := map[string]bool{}
	for i, form := range e.idp.forms {
		rt := form.Get("refresh_token")
		if seen[rt] {
			t.Fatalf("request %d asked with a refresh token it had already replaced", i)
		}
		seen[rt] = true
	}
	if len(e.idp.forms) != 4 {
		t.Errorf("%d refreshes, want 4", len(e.idp.forms))
	}
}

func TestOAuthErrorTextScrubsWhatControlCharactersSplit(t *testing.T) {
	secret := "client-secret-value-123456"
	s := newScrubber([]string{secret})
	got := oauthErrorText(map[string]any{"error": "invalid_client",
		"error_description": "secret " + secret[:9] + "\x01\x02" + secret[9:] + " is wrong"}, s)
	if strings.Contains(got, secret) || !strings.Contains(got, "invalid_client") || !strings.Contains(got, "[redacted]") {
		t.Errorf("oauthErrorText = %q", got)
	}
	if got := oauthErrorText(map[string]any{"error": secret}, s); strings.Contains(got, secret) {
		t.Errorf("an error code that is the secret came back as %q", got)
	}
}
