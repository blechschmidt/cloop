package egressbroker

// Digest credentials (Task 20539): the response computation against RFC
// 7616's own examples, the challenge parser, and the proxy answering a fake
// destination that verifies every answer as RFC 7616 says — its nonce counts,
// its -sess session keys, auth-int's body hash, userhash — independently of
// the code under test.

import (
	"context"
	"crypto/md5" //nolint:gosec // RFC 7616's MD5, as the fake destination checks it
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// TestDigestResponseMatchesRFC7616 checks the response computation against
// the worked example of RFC 7616 §3.9.1, for MD5 and SHA-256.
func TestDigestResponseMatchesRFC7616(t *testing.T) {
	for _, tc := range []struct{ alg, want string }{
		{"MD5", "8ca523f5e9506fed4657c9700eebdbec"},
		{"SHA-256", "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"},
	} {
		chs := parseAuthChallenges([]string{`Digest realm="http-auth@example.org", qop="auth, auth-int", ` +
			`algorithm=` + tc.alg + `, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", ` +
			`opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"`})
		ch, why := pickDigest(chs, false)
		if ch == nil {
			t.Fatalf("%s: no challenge picked: %s", tc.alg, why)
		}
		if ch.qop != "auth" || ch.opaque != "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS" {
			t.Fatalf("%s: challenge read as %+v", tc.alg, *ch)
		}
		cnonce := "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"
		ha1 := digestHA1(*ch, "Mufasa", "Circle of Life", cnonce)
		got := digestResponse(*ch, ha1, "GET", "/dir/index.html", nil, 1, cnonce)
		if got != tc.want {
			t.Errorf("%s response = %s, want %s", tc.alg, got, tc.want)
		}
		h := digestAuthorization(*ch, "Mufasa", "/dir/index.html", got, 1, cnonce)
		for _, part := range []string{`username="Mufasa"`, `uri="/dir/index.html"`, `algorithm=` + tc.alg,
			`nc=00000001`, `qop=auth`, `response="` + tc.want + `"`, `cnonce="` + cnonce + `"`} {
			if !strings.Contains(h, part) {
				t.Errorf("%s: Authorization %q lacks %s", tc.alg, h, part)
			}
		}
	}
}

func TestParseAuthChallenges(t *testing.T) {
	chs := parseAuthChallenges([]string{
		`Newauth realm="apps", type=1, title="Login to \"apps\"", Basic realm="simple"`,
		`Negotiate YIIB/w==, Digest realm="a,b", nonce="n1", qop="auth,auth-int", algorithm=SHA-256`,
		`Digest realm="dup", realm="again", nonce="n2"`,
		`Bearer error="invalid_token", error_description="expired"`,
	})
	byScheme := map[string]authChallenge{}
	for _, c := range chs {
		byScheme[c.scheme+"/"+c.params["realm"]] = c
	}
	if c := byScheme["newauth/apps"]; c.params["title"] != `Login to "apps"` || c.params["type"] != "1" || c.bad {
		t.Errorf("Newauth read as %+v", c)
	}
	if _, ok := byScheme["basic/simple"]; !ok {
		t.Errorf("the second challenge of one field was lost: %+v", chs)
	}
	if c := byScheme["digest/a,b"]; c.params["nonce"] != "n1" || c.params["qop"] != "auth,auth-int" || c.bad {
		t.Errorf("a Digest challenge after a token68 one read as %+v", c)
	}
	if c := byScheme["digest/again"]; !c.bad {
		t.Errorf("a challenge naming realm twice was not marked bad: %+v", c)
	}
	if !invalidToken(http.Header{"Www-Authenticate": {chs[len(chs)-1].scheme + ` error="invalid_token"`}}) {
		t.Error("a Bearer invalid_token challenge was not recognised")
	}
	// A bad challenge is never answered, and the strongest good one is.
	ch, _ := pickDigest(parseAuthChallenges([]string{
		`Digest realm="r", nonce="a", algorithm=MD5, qop="auth"`,
		`Digest realm="r", nonce="b", algorithm=SHA-512-256, qop="auth", realm="x"`,
		`Digest realm="r", nonce="c", algorithm=SHA-256, qop="auth"`,
		`Digest realm="r", nonce="d", algorithm=SHA-1024, qop="auth"`,
	}), true)
	if ch == nil || ch.nonce != "c" {
		t.Errorf("picked %+v, want the SHA-256 challenge", ch)
	}
	if ch, why := pickDigest(parseAuthChallenges([]string{`Basic realm="x"`, `Digest realm="r", nonce="n", qop="auth-int"`}), false); ch != nil ||
		!strings.Contains(why, "basic") {
		t.Errorf("an auth-int challenge without a held body was picked (%+v), or the account %q is wrong", ch, why)
	}
	if ch, _ := pickDigest(parseAuthChallenges([]string{`Digest realm="r", nonce="n", algorithm=MD5-sess`}), true); ch != nil {
		t.Errorf("a -sess challenge without qop was picked: %+v", ch)
	}
}

// digestServer is a destination that challenges with Digest and verifies
// every answer as RFC 7616 says.
type digestServer struct {
	t        *testing.T
	user     string
	password string
	realm    string
	// algs are the algorithms offered, one challenge each; "" offers one
	// that names none (RFC 2617: MD5).
	algs []string
	// qop is the qop offered, "" for none (RFC 2069).
	qop       string
	userhash  bool
	nextNonce bool
	// basicOnly challenges with Basic alone.
	basicOnly bool

	mu         sync.Mutex
	nonces     map[string]*serverNonce
	challenges int
	accepted   int
	refusals   []string
	auths      []string
}

type serverNonce struct {
	stale  bool
	seenNC map[uint32]bool
	// cnonce is the first cnonce a -sess answer used with the nonce.
	cnonce string
}

func newDigestServer(t *testing.T, password string, algs []string, qop string) *digestServer {
	return &digestServer{t: t, user: "svc-user", password: password, realm: "api@example.com", algs: algs, qop: qop,
		nonces: map[string]*serverNonce{}}
}

func (d *digestServer) newNonce() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	n := hex.EncodeToString(b)
	d.nonces[n] = &serverNonce{seenNC: map[uint32]bool{}}
	return n
}

// challenge answers 401 with a challenge per algorithm, each with a fresh
// nonce.
func (d *digestServer) challenge(w http.ResponseWriter, stale bool) {
	d.challenges++
	if d.basicOnly {
		w.Header().Add("WWW-Authenticate", `Basic realm="`+d.realm+`"`)
	}
	for _, alg := range d.algs {
		if d.basicOnly {
			break
		}
		c := `Digest realm="` + d.realm + `", nonce="` + d.newNonce() + `", opaque="op-123"`
		if alg != "" {
			c += ", algorithm=" + alg
		}
		if d.qop != "" {
			c += `, qop="` + d.qop + `"`
		}
		if d.userhash {
			c += ", userhash=true"
		}
		if stale {
			c += ", stale=true"
		}
		w.Header().Add("WWW-Authenticate", c)
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, "who are you?\n")
}

// parseAuthorization reads a Digest Authorization field independently of the
// parser under test.
func parseAuthorization(v string) map[string]string {
	out := map[string]string{}
	rest, ok := strings.CutPrefix(v, "Digest ")
	if !ok {
		return nil
	}
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, " ,")
		eq := strings.IndexByte(rest, '=')
		if eq < 0 {
			break
		}
		name := strings.TrimSpace(rest[:eq])
		rest = rest[eq+1:]
		var val string
		if strings.HasPrefix(rest, `"`) {
			var b strings.Builder
			i := 1
			for ; i < len(rest) && rest[i] != '"'; i++ {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				b.WriteByte(rest[i])
			}
			val, rest = b.String(), rest[min(i+1, len(rest)):]
		} else {
			end := strings.IndexByte(rest, ',')
			if end < 0 {
				end = len(rest)
			}
			val, rest = strings.TrimSpace(rest[:end]), rest[end:]
		}
		out[strings.ToLower(name)] = val
	}
	return out
}

func serverHash(alg string) func() hash.Hash {
	switch strings.TrimSuffix(strings.ToUpper(alg), "-SESS") {
	case "SHA-256":
		return sha256.New
	case "SHA-512-256":
		return sha512.New512_256
	}
	return md5.New
}

func hexOf(h func() hash.Hash, s string) string {
	x := h()
	x.Write([]byte(s))
	return hex.EncodeToString(x.Sum(nil))
}

// verify checks an answer; it returns why it is refused, and whether the
// refusal is a stale nonce.
func (d *digestServer) verify(r *http.Request, body []byte) (string, bool) {
	p := parseAuthorization(r.Header.Get("Authorization"))
	if p == nil {
		return "no Digest answer", false
	}
	n, ok := d.nonces[p["nonce"]]
	if !ok {
		return "unknown nonce", false
	}
	if n.stale {
		return "stale nonce", true
	}
	alg := p["algorithm"]
	h := serverHash(alg)
	switch {
	case d.userhash:
		if p["userhash"] != "true" || p["username"] != hexOf(h, d.user+":"+d.realm) {
			return "userhash username wrong", false
		}
	case p["username"] != d.user:
		return "username wrong: " + p["username"], false
	}
	if p["realm"] != d.realm || p["uri"] != r.RequestURI || p["opaque"] != "op-123" {
		return "realm, uri or opaque wrong: " + p["uri"] + " vs " + r.RequestURI, false
	}
	ha1 := hexOf(h, d.user+":"+d.realm+":"+d.password)
	if strings.HasSuffix(strings.ToUpper(alg), "-SESS") {
		if n.cnonce == "" {
			n.cnonce = p["cnonce"]
		}
		if p["cnonce"] != n.cnonce {
			return "a -sess answer changed its cnonce within a nonce", false
		}
		ha1 = hexOf(h, ha1+":"+p["nonce"]+":"+n.cnonce)
	}
	a2 := r.Method + ":" + p["uri"]
	if p["qop"] == "auth-int" {
		a2 += ":" + hexOf(h, string(body))
	}
	var want string
	if p["qop"] == "" {
		want = hexOf(h, ha1+":"+p["nonce"]+":"+hexOf(h, a2))
	} else {
		nc, err := strconv.ParseUint(p["nc"], 16, 32)
		if err != nil || len(p["nc"]) != 8 {
			return "nc malformed", false
		}
		if n.seenNC[uint32(nc)] {
			return fmt.Sprintf("nonce count %d replayed", nc), false
		}
		n.seenNC[uint32(nc)] = true
		want = hexOf(h, ha1+":"+p["nonce"]+":"+p["nc"]+":"+p["cnonce"]+":"+p["qop"]+":"+hexOf(h, a2))
	}
	if p["response"] != want {
		return "response wrong", false
	}
	return "", false
}

func (d *digestServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.auths = append(d.auths, r.Header.Get("Authorization"))
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Digest ") {
		d.challenge(w, false)
		return
	}
	why, stale := d.verify(r, body)
	if why != "" {
		d.refusals = append(d.refusals, why)
		d.challenge(w, stale)
		return
	}
	d.accepted++
	if d.nextNonce {
		w.Header().Set("Authentication-Info", `nextnonce="`+d.newNonce()+`", rspauth="abc123abc123abc1"`)
	}
	raw, _ := json.Marshal(map[string]any{"authorization": r.Header.Get("Authorization"), "body": string(body),
		"path": r.URL.Path})
	w.Header().Set("X-Echo-Authorization", r.Header.Get("Authorization"))
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (d *digestServer) stats() (challenges, accepted int, refusals, auths []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.challenges, d.accepted, append([]string(nil), d.refusals...), append([]string(nil), d.auths...)
}

func (d *digestServer) staleAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range d.nonces {
		n.stale = true
	}
}

// digestFixture serves d on api.example.com and binds a digest credential
// with password to it.
func digestFixture(t *testing.T, d *digestServer, opts ...injOption) (*injFixture, *origin) {
	t.Helper()
	ca := newTestCA(t)
	o := newOrigin(t, ca, "api.example.com", false, d.ServeHTTP)
	opts = append(opts, withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port}, opts...)
	f.mint("digest-cred", map[string]any{"scheme": "digest", "digest": map[string]any{
		"username": d.user, "password": d.password}})
	f.bind("digest-cred", httpsDest(t, "api.example.com", o.port, ""))
	f.redeem(true)
	return f, o
}

// send sends one request with an optional body through the fixture.
func send(t *testing.T, c *http.Client, method, rawURL, body string) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rd)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestDigestAnswersEveryAlgorithmAndCountsNonces(t *testing.T) {
	for _, alg := range []string{"MD5", "MD5-sess", "SHA-256", "SHA-256-sess", "SHA-512-256", "SHA-512-256-sess", "rfc2069"} {
		t.Run(alg, func(t *testing.T) {
			password := secretValue(t, "digest")
			d := newDigestServer(t, password, []string{alg}, "auth")
			if alg == "rfc2069" {
				d.algs, d.qop = []string{""}, ""
			}
			f, o := digestFixture(t, d)
			c := f.client(f.interceptPool(), alg == "SHA-256")
			for i := 0; i < 3; i++ {
				resp, body := send(t, c, "GET", o.url(fmt.Sprintf("/v1/items/%d?q=a%%20b", i)), "")
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("request %d: %s: %s", i, resp.Status, body)
				}
				if l := leak(body+headerText(resp.Header), password); l != "" {
					t.Fatalf("the answer carries the password as %s", l)
				}
			}
			resp, body := send(t, c, "POST", o.url("/v1/items"), `{"name":"thing"}`)
			if resp.StatusCode != http.StatusOK || !strings.Contains(body, `\"name\":\"thing\"`) {
				t.Fatalf("POST: %s: %s", resp.Status, body)
			}
			challenges, accepted, refusals, auths := d.stats()
			if accepted != 4 || len(refusals) != 0 {
				t.Fatalf("accepted %d, refused %v", accepted, refusals)
			}
			// One challenge for the session: every later request answers it
			// up front, with the next nonce count.
			if challenges != 1 {
				t.Errorf("%d challenges, want 1", challenges)
			}
			for _, a := range auths {
				if strings.Contains(a, password) {
					t.Fatal("the destination was sent the password")
				}
				// The answer's response is scrubbed from what the workload
				// gets back (the echo carries it).
				if p := parseAuthorization(a); p != nil && strings.Contains(body, p["response"]) {
					t.Errorf("the workload got the Digest response %s back", p["response"])
				}
			}
			if resp.Header.Get("Authentication-Info") != "" {
				t.Error("Authentication-Info was relayed")
			}
			if n := len(f.rows(secretbroker.ActionEgressCredentialUse)); n != 1 {
				t.Errorf("%d use rows, want 1", n)
			}
			shown := f.presented()
			if len(shown) != 1 || !strings.Contains(strings.Join(shown[0].Values, "\x00"), password) {
				t.Errorf("OnPresent was told %+v", shown)
			}
		})
	}
}

func TestDigestPicksTheStrongestChallengeAndHashesTheBody(t *testing.T) {
	password := secretValue(t, "digest")
	d := newDigestServer(t, password, []string{"MD5", "SHA-256", "SHA-512-256-sess"}, "auth-int")
	d.userhash = true
	f, o := digestFixture(t, d)
	c := f.client(f.interceptPool(), false)
	for _, body := range []string{"first body", "a second, longer body that differs"} {
		resp, got := send(t, c, "PUT", o.url("/objects/a"), body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", resp.Status, got)
		}
	}
	_, _, refusals, auths := d.stats()
	if len(refusals) != 0 {
		t.Fatalf("refused: %v", refusals)
	}
	last := parseAuthorization(auths[len(auths)-1])
	if last["algorithm"] != "SHA-512-256-sess" || last["qop"] != "auth-int" || last["userhash"] != "true" ||
		last["nc"] != "00000002" {
		t.Errorf("the last answer was %v", last)
	}
}

func TestDigestRenewsAStaleNonceAndFollowsNextNonce(t *testing.T) {
	password := secretValue(t, "digest")
	d := newDigestServer(t, password, []string{"SHA-256"}, "auth")
	f, o := digestFixture(t, d)
	c := f.client(f.interceptPool(), false)
	if resp, body := send(t, c, "GET", o.url("/a"), ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	d.staleAll()
	if resp, body := send(t, c, "GET", o.url("/b"), ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("after the nonce went stale: %s: %s", resp.Status, body)
	}
	challenges, accepted, refusals, _ := d.stats()
	if challenges != 2 || accepted != 2 || len(refusals) != 1 || refusals[0] != "stale nonce" {
		t.Fatalf("challenges %d accepted %d refusals %v", challenges, accepted, refusals)
	}

	// A destination that announces the next nonce is answered with it,
	// without another challenge.
	d.mu.Lock()
	d.nextNonce = true
	d.mu.Unlock()
	for i := 0; i < 3; i++ {
		resp, body := send(t, c, "GET", o.url("/c"), "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", resp.Status, body)
		}
		// The destination's rspauth is a hash of the password: never relayed.
		if resp.Header.Get("Authentication-Info") != "" || strings.Contains(headerText(resp.Header), "rspauth") {
			t.Fatalf("Authentication-Info reached the workload: %v", resp.Header)
		}
	}
	challenges, accepted, refusals, auths := d.stats()
	if challenges != 2 || accepted != 5 || len(refusals) != 1 {
		t.Fatalf("challenges %d accepted %d refusals %v", challenges, accepted, refusals)
	}
	// Each announced nonce starts its own count.
	if p := parseAuthorization(auths[len(auths)-1]); p["nc"] != "00000001" {
		t.Errorf("an announced nonce was answered with nc %s", p["nc"])
	}
}

func TestDigestRejectedCredentialIsRelayedRecordedAndCounted(t *testing.T) {
	d := newDigestServer(t, secretValue(t, "right"), []string{"SHA-256"}, "auth")
	ca := newTestCA(t)
	o := newOrigin(t, ca, "api.example.com", false, d.ServeHTTP)
	f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	wrong := secretValue(t, "wrong")
	f.mint("digest-cred", map[string]any{"scheme": "digest", "digest": map[string]any{
		"username": d.user, "password": wrong}})
	f.bind("digest-cred", httpsDest(t, "api.example.com", o.port, ""))
	f.redeem(true)
	base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "credential_rejected")
	resp, body := send(t, f.client(f.interceptPool(), false), "GET", o.url("/a"), "")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "who are you") {
		t.Fatalf("got %s: %s, want the destination's 401 relayed", resp.Status, body)
	}
	// Counted once the answer has been relayed.
	if d := settled(func() float64 {
		return scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "credential_rejected")
	}, base, 1); d != 1 {
		t.Errorf("credential_rejected moved by %v", d)
	}
	f.audit.waitFor(t, 2*time.Second, func(evs []secretbroker.Event) bool {
		for _, ev := range evs {
			if ev.Action == secretbroker.ActionEgressRequest && ev.Decision == secretbroker.DecisionDeny &&
				strings.Contains(ev.Reason, "answered the digest credential") {
				return strings.Contains(ev.Reason, "with 401") && !strings.Contains(ev.Reason, wrong)
			}
		}
		return false
	})
}

func TestDigestWithoutAChallengeItAnswersIsRefused(t *testing.T) {
	d := newDigestServer(t, secretValue(t, "pw"), nil, "auth")
	d.basicOnly = true
	f, o := digestFixture(t, d)
	base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "challenge")
	resp, body := send(t, f.client(f.interceptPool(), false), "GET", o.url("/a"), "")
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Cloop-Egress-Verdict") != "challenge_unanswerable" ||
		!strings.Contains(body, "it offered basic") {
		t.Fatalf("got %s %s: %s", resp.Status, resp.Header.Get("X-Cloop-Egress-Verdict"), body)
	}
	if got := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "challenge"); got != base+1 {
		t.Errorf("challenge went from %v to %v", base, got)
	}
	// Never downgraded to Basic.
	_, _, _, auths := d.stats()
	for _, a := range auths {
		if a != "" {
			t.Errorf("the destination was sent %q", a)
		}
	}
}

func TestDigestBodyOverTheCapIsRefusedBeforeAnythingIsSent(t *testing.T) {
	d := newDigestServer(t, secretValue(t, "pw"), []string{"SHA-256"}, "auth")
	f, o := digestFixture(t, d, withProxyOptions(func(opt *Options) { opt.MaxHeldBody = 1024 }))
	c := f.client(f.interceptPool(), false)
	base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "body_too_large")
	resp, body := send(t, c, "POST", o.url("/upload"), strings.Repeat("x", 4096))
	if resp.StatusCode != http.StatusRequestEntityTooLarge || resp.Header.Get("X-Cloop-Egress-Verdict") != "body_too_large" ||
		!strings.Contains(body, "it is 4 KiB, more than the 1 KiB the proxy holds") {
		t.Fatalf("got %s: %s", resp.Status, body)
	}
	// A body of unknown length is cut at the cap too.
	req, _ := http.NewRequest("POST", o.url("/upload"), io.NopCloser(strings.NewReader(strings.Repeat("y", 4096))))
	req.ContentLength = -1
	r2, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("a chunked body over the cap got %s", r2.Status)
	}
	if got := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "body_too_large"); got != base+2 {
		t.Errorf("body_too_large went from %v to %v", base, got)
	}
	if _, _, _, auths := d.stats(); len(auths) != 0 {
		t.Errorf("the destination saw %d request(s)", len(auths))
	}
	// A body within it goes through.
	if resp, body := send(t, c, "POST", o.url("/upload"), strings.Repeat("z", 1000)); resp.StatusCode != http.StatusOK {
		t.Fatalf("a body within the cap: %s: %s", resp.Status, body)
	}
}

func TestDigestConcurrentRequestsCountEachNonceUseOnce(t *testing.T) {
	password := secretValue(t, "pw")
	d := newDigestServer(t, password, []string{"SHA-256"}, "auth")
	f, o := digestFixture(t, d)
	pool := f.interceptPool()
	// Prime the session's challenge, then send in parallel over separate
	// connections.
	if resp, body := send(t, f.client(pool, false), "GET", o.url("/prime"), ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, body := send(t, f.client(pool, i%2 == 0), "GET", o.url(fmt.Sprintf("/c/%d", i)), "")
			if resp.StatusCode != http.StatusOK {
				errs <- resp.Status + ": " + body
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	_, accepted, refusals, auths := d.stats()
	for _, r := range refusals {
		if strings.Contains(r, "replayed") {
			t.Errorf("a nonce count was used twice: %s", r)
		}
	}
	if accepted != n+1 {
		t.Errorf("accepted %d of %d (refusals %v)", accepted, n+1, refusals)
	}
	seen := map[string]bool{}
	for _, a := range auths {
		p := parseAuthorization(a)
		if p == nil {
			continue
		}
		key := p["nonce"] + "/" + p["nc"]
		if seen[key] {
			t.Errorf("nonce %s was answered with count %s twice", p["nonce"], p["nc"])
		}
		seen[key] = true
	}
}

func TestDigestNeverSendsTheWorkloadsOwnAuthorization(t *testing.T) {
	password := secretValue(t, "pw")
	d := newDigestServer(t, password, []string{"SHA-256"}, "auth")
	f, o := digestFixture(t, d)
	c := f.client(f.interceptPool(), false)
	h := sandboxHeader()
	h.Set("Authorization", `Digest username="sandbox", realm="api@example.com", nonce="x", uri="/a", response="00"`)
	for i := 0; i < 2; i++ {
		if resp, body := get(t, c, "GET", o.url("/a"), h); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", resp.Status, body)
		}
	}
	_, _, _, auths := d.stats()
	if len(auths) != 3 || auths[0] != "" {
		t.Fatalf("the destination saw %q, want an unauthenticated first request and two answers", auths)
	}
	for _, a := range auths {
		if strings.Contains(a, "sandbox") {
			t.Errorf("the workload's own Authorization reached the destination: %q", a)
		}
	}
	for _, r := range o.requests() {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("the destination got Cookie %q, Proxy-Authorization %q", r.Header.Get("Cookie"),
				r.Header.Get("Proxy-Authorization"))
		}
	}
}

// FuzzParseAuthChallenges: whatever a destination writes in WWW-Authenticate,
// the parser returns challenges with a scheme, and an answer to a challenge it
// picks is a header value — no line break or NUL from the destination's
// realm, nonce or opaque survives into the request the proxy sends.
func FuzzParseAuthChallenges(f *testing.F) {
	for _, seed := range []string{
		`Digest realm="api@example.com", nonce="abc", qop="auth,auth-int", algorithm=SHA-256, opaque="o"`,
		`Basic realm="x", Digest realm="y,z", nonce=n, algorithm=MD5-sess, qop=auth`,
		`Negotiate YIIB/w==, Digest realm="r", nonce="n"`,
		`Digest realm="a\"b", nonce="c\\d", userhash=true, stale=TRUE`,
		`,,, =, =", Digest`,
		`Digest realm="r", nonce="n", realm="again"`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, field string) {
		chs := parseAuthChallenges([]string{field})
		for _, c := range chs {
			if c.scheme == "" {
				t.Fatalf("a challenge with no scheme from %q", field)
			}
		}
		ch, _ := pickDigest(chs, true)
		if ch == nil {
			return
		}
		h := digestAuthorization(*ch, "svc-user", "/path?q=1", "response", 1, "cnonce")
		if strings.ContainsAny(h, "\r\n\x00") {
			t.Fatalf("the answer to %q is not a header value: %q", field, h)
		}
		req, _ := http.NewRequest("GET", "https://example.com/", nil)
		req.Header.Set("Authorization", h)
		if err := req.Write(io.Discard); err != nil {
			t.Fatalf("the answer to %q does not write as a request: %v", field, err)
		}
	})
}

func TestRevokedDigestSecretMidSessionIsNoLongerAnswered(t *testing.T) {
	d := newDigestServer(t, secretValue(t, "pw"), []string{"SHA-256"}, "auth")
	f, o := digestFixture(t, d)
	c := f.client(f.interceptPool(), false)
	if resp, body := send(t, c, "GET", o.url("/a"), ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	if err := f.sb.DeleteSecret(context.Background(), "digest-cred", "test"); err != nil {
		t.Fatal(err)
	}
	// The session still holds the challenge it answered; nothing answers it
	// now, and the destination's 401 reaches the run as it is.
	resp, body := send(t, c, "GET", o.url("/b"), "")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "who are you") {
		t.Fatalf("after the secret was deleted: %s: %s", resp.Status, body)
	}
	_, _, _, auths := d.stats()
	if last := auths[len(auths)-1]; last != "" {
		t.Errorf("the destination was answered after the secret was deleted: %q", last)
	}
}
