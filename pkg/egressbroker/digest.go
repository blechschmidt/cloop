package egressbroker

// digest.go answers a destination's HTTP Digest challenge with a digest
// credential (RFC 7616; Task 20539).
//
// The proxy sends a request without credentials, or with an answer to the
// challenge the destination last sent for this binding, and reads a 401's
// WWW-Authenticate fields for a Digest challenge it can answer: MD5, SHA-256
// or SHA-512-256, each also in its "-sess" form, with qop "auth", "auth-int"
// or none (RFC 2069). It answers the strongest one offered and sends the
// request again, once. The body goes twice, so it is held whole (bodybuf.go).
//
// Each session counts its own uses of a nonce (nc), per binding and
// destination, so a destination that refuses a replayed count sees every
// request of the session counted once. A destination that announces its next
// nonce in Authentication-Info is answered with it from then on. For a -sess
// algorithm the session key is made once per nonce, with a cnonce that is
// then kept for that nonce: RFC 7616 makes the key from the first request's
// cnonce, and a server that makes it from each request's cnonce agrees when
// the two are the same.
//
// What the destination learns is the answer, never the password. What the
// workload could learn from an answer echoed back — the response hash, which
// a dictionary attack on the password starts from — is scrubbed like the
// password is, and Authentication-Info, which carries the server's own hash,
// is never relayed.

import (
	"context"
	"crypto/md5" //nolint:gosec // RFC 7616's MD5 is what a destination asking for it is answered with
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// maxDigestNonces bounds the challenges one session keeps answering.
	maxDigestNonces = 64
	// maxDigestParam bounds a challenge's realm, nonce and opaque.
	maxDigestParam = 1024
)

// digestAlgorithm is one algorithm a challenge may name.
type digestAlgorithm struct {
	// name is how a challenge and an answer spell it.
	name string
	hash func() hash.Hash
	sess bool
	// rank orders the algorithms by strength; the highest offered is used.
	rank int
}

// digestAlgorithms are the algorithms the proxy answers, by upper-cased name.
var digestAlgorithms = map[string]digestAlgorithm{
	"MD5":              {"MD5", md5.New, false, 1},
	"MD5-SESS":         {"MD5-sess", md5.New, true, 1},
	"SHA-256":          {"SHA-256", sha256.New, false, 2},
	"SHA-256-SESS":     {"SHA-256-sess", sha256.New, true, 2},
	"SHA-512-256":      {"SHA-512-256", sha512.New512_256, false, 3},
	"SHA-512-256-SESS": {"SHA-512-256-sess", sha512.New512_256, true, 3},
}

// digestChallenge is a Digest challenge the proxy can answer.
type digestChallenge struct {
	realm, nonce, opaque string
	alg                  digestAlgorithm
	// named says the challenge named its algorithm; one that did not means
	// MD5 (RFC 2617), and the answer names none either.
	named bool
	// qop is the protection chosen from those offered: "auth", "auth-int",
	// or "" for a challenge that offered none.
	qop      string
	userhash bool
	stale    bool
}

// authChallenge is one challenge of a WWW-Authenticate field.
type authChallenge struct {
	scheme string
	params map[string]string
	// bad says the challenge did not parse cleanly, or named a parameter
	// twice; it is not answered.
	bad bool
}

// parseAuthChallenges reads the challenges of WWW-Authenticate fields (RFC
// 9110 §11.6.1): each field a list of challenges, each a scheme followed by
// auth-params or a token68. A challenge that does not parse is marked bad and
// the rest are still read.
func parseAuthChallenges(fields []string) []authChallenge {
	var out []authChallenge
	for _, f := range fields {
		p := authParser{s: f}
		out = append(out, p.challenges()...)
	}
	return out
}

type authParser struct {
	s string
	i int
}

func (p *authParser) eof() bool { return p.i >= len(p.s) }

func (p *authParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.i]
}

func (p *authParser) skipSpace() {
	for !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *authParser) skipSpaceAndCommas() {
	for !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t' || p.s[p.i] == ',') {
		p.i++
	}
}

// token reads an RFC 9110 token.
func (p *authParser) token() string {
	start := p.i
	for !p.eof() && isTchar(p.s[p.i]) {
		p.i++
	}
	return p.s[start:p.i]
}

// quoted reads a quoted-string, unescaping it.
func (p *authParser) quoted() (string, bool) {
	if p.peek() != '"' {
		return "", false
	}
	p.i++
	var b strings.Builder
	for !p.eof() {
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), true
		case c == '\\':
			p.i++
			if p.eof() {
				return "", false
			}
			b.WriteByte(p.s[p.i])
		case c < 0x20 && c != '\t' || c == 0x7f:
			return "", false
		default:
			b.WriteByte(c)
		}
		p.i++
	}
	return "", false
}

// skipToComma moves past the rest of a list element.
func (p *authParser) skipToComma() {
	for !p.eof() {
		switch p.s[p.i] {
		case '"':
			if _, ok := p.quoted(); !ok {
				p.i = len(p.s)
			}
			continue
		case ',':
			return
		}
		p.i++
	}
}

// startsParam reports whether the parser stands at "name =", which continues
// the current challenge, rather than at a new challenge's scheme.
func (p *authParser) startsParam() bool {
	save := p.i
	defer func() { p.i = save }()
	if p.token() == "" {
		return false
	}
	p.skipSpace()
	if p.peek() != '=' {
		return false
	}
	// "token68=" ends in '=' and is followed by a separator or the end;
	// an auth-param has a value after its '='.
	p.i++
	p.skipSpace()
	return !p.eof() && p.peek() != ',' && p.peek() != '='
}

func (p *authParser) challenges() []authChallenge {
	var out []authChallenge
	for {
		p.skipSpaceAndCommas()
		if p.eof() {
			return out
		}
		scheme := p.token()
		if scheme == "" {
			p.i++
			p.skipToComma()
			continue
		}
		ch := authChallenge{scheme: strings.ToLower(scheme), params: map[string]string{}}
		p.skipSpace()
		// A token68 instead of parameters.
		if !p.eof() && p.peek() != ',' && !p.startsParam() {
			for !p.eof() && p.peek() != ',' && p.peek() != ' ' {
				p.i++
			}
		}
		for {
			p.skipSpace()
			if p.eof() {
				break
			}
			if p.peek() == ',' {
				p.i++
				p.skipSpaceAndCommas()
				if p.eof() || !p.startsParam() {
					break
				}
			}
			if !p.startsParam() {
				// Something that is neither a parameter nor a separator.
				ch.bad = true
				p.skipToComma()
				continue
			}
			name := strings.ToLower(p.token())
			p.skipSpace()
			p.i++ // '='
			p.skipSpace()
			var val string
			if p.peek() == '"' {
				v, ok := p.quoted()
				if !ok {
					ch.bad = true
					p.skipToComma()
					continue
				}
				val = v
			} else {
				val = p.token()
				if val == "" {
					ch.bad = true
					p.skipToComma()
					continue
				}
			}
			if _, dup := ch.params[name]; dup {
				ch.bad = true
			}
			ch.params[name] = val
		}
		out = append(out, ch)
	}
}

func isTchar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// pickDigest returns the strongest Digest challenge among chs the proxy can
// answer, or nil and a short account of what was offered. canHashBody says
// the request's body is held, so qop=auth-int can be answered.
func pickDigest(chs []authChallenge, canHashBody bool) (*digestChallenge, string) {
	var best *digestChallenge
	var offered []string
	for _, c := range chs {
		desc := clipText(c.scheme, 24)
		if c.scheme == "digest" {
			if a := c.params["algorithm"]; a != "" {
				desc += " (" + clipText(a, 24) + ")"
			}
		}
		offered = append(offered, desc)
		if c.scheme != "digest" || c.bad {
			continue
		}
		dc, ok := digestFrom(c, canHashBody)
		if ok && (best == nil || dc.alg.rank > best.alg.rank) {
			d := dc
			best = &d
		}
	}
	if best != nil {
		return best, ""
	}
	sort.Strings(offered)
	if len(offered) == 0 {
		return nil, "it offered no challenge"
	}
	if len(offered) > 6 {
		offered = append(offered[:6], "…")
	}
	return nil, "it offered " + strings.Join(offered, ", ")
}

// digestFrom reads a Digest challenge, refusing one the proxy cannot answer
// or should not: an algorithm it does not know, a qop it cannot give, a realm,
// nonce or opaque that is missing, too long, or not text.
func digestFrom(c authChallenge, canHashBody bool) (digestChallenge, bool) {
	dc := digestChallenge{realm: c.params["realm"], nonce: c.params["nonce"], opaque: c.params["opaque"]}
	if _, ok := c.params["realm"]; !ok || dc.nonce == "" {
		return dc, false
	}
	for _, v := range []string{dc.realm, dc.nonce, dc.opaque} {
		if len(v) > maxDigestParam || !printableText(v) {
			return dc, false
		}
	}
	if a, ok := c.params["algorithm"]; ok {
		alg, known := digestAlgorithms[strings.ToUpper(a)]
		if !known {
			return dc, false
		}
		dc.alg, dc.named = alg, true
	} else {
		dc.alg = digestAlgorithms["MD5"]
	}
	if q, ok := c.params["qop"]; ok {
		var auth, authInt bool
		for _, t := range strings.Split(q, ",") {
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "auth":
				auth = true
			case "auth-int":
				authInt = true
			}
		}
		switch {
		case auth:
			dc.qop = "auth"
		case authInt && canHashBody:
			dc.qop = "auth-int"
		default:
			return dc, false
		}
	} else if dc.alg.sess {
		// A session key needs a cnonce, which only a qop answer carries.
		return dc, false
	}
	dc.userhash = strings.EqualFold(c.params["userhash"], "true")
	dc.stale = strings.EqualFold(c.params["stale"], "true")
	return dc, true
}

// printableText reports whether v is text a header can carry back.
func printableText(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// digestNonces are the challenges a session answers, per binding and
// destination, with the count of each nonce's uses.
type digestNonces struct {
	mu      sync.Mutex
	entries map[string]*digestNonce
}

type digestNonce struct {
	ch digestChallenge
	nc uint32
	// cnonce and ha1 are a -sess algorithm's: the cnonce the session key
	// was made with, and the key.
	cnonce, ha1 string
	used        time.Time
}

// current returns the challenge last adopted for key.
func (d *digestNonces) current(key string) (digestChallenge, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e, ok := d.entries[key]; ok {
		return e.ch, true
	}
	return digestChallenge{}, false
}

// adopt makes ch the challenge answered for key, with its count at zero.
func (d *digestNonces) adopt(key string, ch digestChallenge) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.entries == nil {
		d.entries = map[string]*digestNonce{}
	}
	if _, ok := d.entries[key]; !ok && len(d.entries) >= maxDigestNonces {
		var oldest string
		var at time.Time
		for k, e := range d.entries {
			if oldest == "" || e.used.Before(at) {
				oldest, at = k, e.used
			}
		}
		delete(d.entries, oldest)
	}
	d.entries[key] = &digestNonce{ch: ch, used: time.Now()}
}

// forget drops what key answers.
func (d *digestNonces) forget(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.entries, key)
}

// nextNonce moves key on to the nonce a destination announced.
func (d *digestNonces) nextNonce(key, nonce string) {
	if nonce == "" || len(nonce) > maxDigestParam || !printableText(nonce) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if e, ok := d.entries[key]; ok && e.ch.nonce != nonce {
		e.ch.nonce, e.ch.stale = nonce, false
		e.nc, e.cnonce, e.ha1 = 0, "", ""
	}
}

// use counts one use of ch's nonce for key and returns the count, the cnonce
// to send, and for a -sess algorithm the session key made for the nonce. A
// challenge that is not key's current one is adopted first.
func (d *digestNonces) use(key string, ch digestChallenge, user, password string) (nc uint32, cnonce, ha1 string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.entries == nil {
		d.entries = map[string]*digestNonce{}
	}
	e, ok := d.entries[key]
	if !ok || e.ch.nonce != ch.nonce || e.ch.realm != ch.realm || e.ch.alg.name != ch.alg.name {
		e = &digestNonce{ch: ch}
		d.entries[key] = e
	}
	e.used = time.Now()
	e.nc++
	if ch.qop == "" {
		return 0, "", digestHA1(ch, user, password, ""), nil
	}
	if ch.alg.sess {
		if e.cnonce == "" {
			if e.cnonce, err = newCnonce(); err != nil {
				return 0, "", "", err
			}
			e.ha1 = digestHA1(ch, user, password, e.cnonce)
		}
		return e.nc, e.cnonce, e.ha1, nil
	}
	if cnonce, err = newCnonce(); err != nil {
		return 0, "", "", err
	}
	return e.nc, cnonce, digestHA1(ch, user, password, cnonce), nil
}

func newCnonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("egressbroker: generate a Digest cnonce: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// digestHash is H(): the hex digest of s.
func digestHash(alg digestAlgorithm, s string) string {
	h := alg.hash()
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))
}

// digestHA1 is H(A1): of user:realm:password, and for a -sess algorithm of
// that hash with the nonce and the cnonce.
func digestHA1(ch digestChallenge, user, password, cnonce string) string {
	ha1 := digestHash(ch.alg, user+":"+ch.realm+":"+password)
	if ch.alg.sess {
		ha1 = digestHash(ch.alg, ha1+":"+ch.nonce+":"+cnonce)
	}
	return ha1
}

// digestResponse is the response value of an answer (RFC 7616 §3.4.1).
func digestResponse(ch digestChallenge, ha1, method, uri string, body []byte, nc uint32, cnonce string) string {
	a2 := method + ":" + uri
	if ch.qop == "auth-int" {
		h := ch.alg.hash()
		h.Write(body)
		a2 += ":" + hex.EncodeToString(h.Sum(nil))
	}
	ha2 := digestHash(ch.alg, a2)
	if ch.qop == "" {
		return digestHash(ch.alg, ha1+":"+ch.nonce+":"+ha2)
	}
	return digestHash(ch.alg, ha1+":"+ch.nonce+":"+fmt.Sprintf("%08x", nc)+":"+cnonce+":"+ch.qop+":"+ha2)
}

// digestAuthorization writes the Authorization field of an answer.
func digestAuthorization(ch digestChallenge, user, uri, response string, nc uint32, cnonce string) string {
	var b strings.Builder
	b.WriteString("Digest ")
	switch {
	case ch.userhash:
		b.WriteString(`username=` + quoteParam(digestHash(ch.alg, user+":"+ch.realm)))
	case asciiParam(user):
		b.WriteString(`username=` + quoteParam(user))
	default:
		// RFC 7616 §3.4.4: a username a quoted-string cannot carry.
		b.WriteString(`username*=UTF-8''` + strings.ReplaceAll(url.QueryEscape(user), "+", "%20"))
	}
	b.WriteString(`, realm=` + quoteParam(ch.realm))
	b.WriteString(`, nonce=` + quoteParam(ch.nonce))
	b.WriteString(`, uri=` + quoteParam(uri))
	if ch.named {
		b.WriteString(`, algorithm=` + ch.alg.name)
	}
	b.WriteString(`, response=` + quoteParam(response))
	if ch.opaque != "" {
		b.WriteString(`, opaque=` + quoteParam(ch.opaque))
	}
	if ch.qop != "" {
		b.WriteString(`, qop=` + ch.qop + `, nc=` + fmt.Sprintf("%08x", nc) + `, cnonce=` + quoteParam(cnonce))
	}
	if ch.userhash {
		b.WriteString(`, userhash=true`)
	}
	return b.String()
}

// quoteParam writes v as a quoted-string.
func quoteParam(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

// asciiParam reports whether a quoted-string carries v as it is.
func asciiParam(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// digest sends the request with an answer to the destination's Digest
// challenge.
func (x *exchange) digest(ctx context.Context) (*http.Response, error) {
	cred := x.inj.Credential.Digest
	if cred == nil {
		return nil, fmt.Errorf("%w: %s holds no digest credential", ErrCredentialRefused, x.inj.SecretName)
	}
	stripForCredential(x.out)
	held, err := x.p.holdBody(x.sess, x.out.Body, x.out.ContentLength, x.what())
	if err != nil {
		return nil, err
	}
	x.held = held
	key := x.inj.BindingID + "\x00" + x.authority()
	nonces := &x.sess.digest

	// attempt sends the request once, answering ch when there is one.
	attempt := func(ch *digestChallenge) (*http.Response, error) {
		req := x.out.Clone(ctx)
		held.attach(req)
		if ch != nil {
			nc, cnonce, ha1, err := nonces.use(key, *ch, cred.Username, cred.Password)
			if err != nil {
				return nil, err
			}
			uri := req.URL.RequestURI()
			resp := digestResponse(*ch, ha1, req.Method, uri, held.data, nc, cnonce)
			x.addExtra(resp)
			req.Header.Set("Authorization", digestAuthorization(*ch, cred.Username, uri, resp, nc, cnonce))
			x.p.recordPresented(x.sess, x.inj)
		}
		return x.rt.RoundTrip(req)
	}

	cached, answered := nonces.current(key)
	var first *http.Response
	if answered {
		first, err = attempt(&cached)
	} else {
		first, err = attempt(nil)
	}
	if err != nil {
		return nil, err
	}
	if first.StatusCode != http.StatusUnauthorized {
		x.digestDone(key, first)
		return first, nil
	}
	ch, offered := pickDigest(parseAuthChallenges(first.Header.Values("Www-Authenticate")), true)
	if ch == nil {
		if answered {
			nonces.forget(key)
			x.rejected = fmt.Errorf("%w: %s answered %s with 401 and no new Digest challenge the proxy answers (%s); "+
				"its answer was relayed", ErrCredentialRejected, x.authority(), x.what(), offered)
			x.digestDone(key, first)
			return first, nil
		}
		discard(first)
		return nil, fmt.Errorf("%w: %s answered 401 without a Digest challenge the proxy can answer with %s (%s)",
			ErrChallenge, x.authority(), x.what(), offered)
	}
	discard(first)
	nonces.adopt(key, *ch)
	second, err := attempt(ch)
	if err != nil {
		return nil, err
	}
	if second.StatusCode == http.StatusUnauthorized {
		nonces.forget(key)
		x.rejected = fmt.Errorf("%w: %s answered %s with 401; its answer was relayed", ErrCredentialRejected,
			x.authority(), x.what())
	}
	x.digestDone(key, second)
	return second, nil
}

// digestDone reads what an answer says about the next request's nonce, and
// keeps the destination's own hash out of what is relayed.
func (x *exchange) digestDone(key string, resp *http.Response) {
	for _, v := range resp.Header.Values("Authentication-Info") {
		for _, c := range parseAuthChallenges([]string{"Digest " + v}) {
			if next := c.params["nextnonce"]; next != "" {
				x.sess.digest.nextNonce(key, next)
			}
		}
	}
	deleteHeaders(resp.Header, "Authentication-Info", "Proxy-Authentication-Info")
}
