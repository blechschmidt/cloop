package egressbroker

// oauth.go presents an OAuth 2.0 credential: the proxy obtains access tokens
// from the credential's token endpoint, with the client_credentials grant or a
// refresh token, and presents them as bearer tokens (Task 20539).
//
// Tokens are cached per binding, in the memory of the hub process whose proxy
// obtained them: each member of a hub cluster keeps its own, and a token never
// leaves the process except in the Authorization field of a request to a
// destination the binding names. A token is renewed when three quarters of
// its life have passed — by the first request that finds it so, in the
// background, while that request and the ones after it go on with the current
// token — and every caller that needs a token while none is valid waits for
// one fetch, not one each (singleflight). The fetch is shared per credential,
// not per binding: projects bound to one credential never send its refresh
// token twice at once. When the endpoint cannot be reached the current token
// is presented until it expires; after that requests are answered 502 with
// the reason, and the endpoint is not asked again for a few seconds. A
// session whose own grant does not reach the endpoint is refused on its own:
// that refusal is never remembered for the other sessions.
//
// What the token endpoint answers never reaches the workload. The proxy reads
// the access token and its lifetime and drops the rest; a failure becomes a
// sentence of the proxy's own that names the endpoint, its status and the
// OAuth error code, with the provider's description scrubbed of the
// credential and clipped.
//
// The endpoint is reached as a CONNECT would be: it must be one the run's
// egress grant reaches — the hub checked the project reaches it when the
// binding was made, and the run's grant can be narrower — every address it
// resolves to must pass the proxy's address guard, the address is dialled as
// resolved, its certificate is verified (against the system roots and the
// credential's server_ca), and a redirect is not followed. The secret broker
// presents a credential only when its token endpoint is the one recorded at
// mint, which the binding was checked against.
//
// A refresh token the endpoint replaces is reported to the secret broker,
// which seals the new one into the credential (RefreshTokenRotator), so the
// next hub process — a restart, another member — asks with the token the
// provider expects. Until that lands, and if it cannot, this process uses the
// new one itself, and never again asks with a token it replaced.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

const (
	// tokenFetchTimeout bounds one request to a token endpoint.
	tokenFetchTimeout = 30 * time.Second
	// maxTokenResponseBytes bounds what a token endpoint may answer.
	maxTokenResponseBytes = 64 << 10
	// defaultTokenLifetime is how long a token whose endpoint said nothing
	// about its lifetime is presented.
	defaultTokenLifetime = 10 * time.Minute
	// maxTokenLifetime caps how long one token is presented, whatever its
	// endpoint said.
	maxTokenLifetime = 24 * time.Hour
	// tokenExpirySkew is how long before its stated end a token stops being
	// presented: a request takes time to arrive, and clocks differ.
	tokenExpirySkew = 30 * time.Second
	// tokenFailureBackoff is how long a failed fetch is answered from memory
	// before the endpoint is asked again.
	tokenFailureBackoff = 5 * time.Second
	// maxTokenEntries bounds the bindings one proxy caches tokens for.
	maxTokenEntries = 1024
	// maxAccessTokenBytes bounds an access token.
	maxAccessTokenBytes = 16 << 10
)

// RefreshTokenRotator is the optional half of an Injector that keeps the
// refresh token an OAuth 2.0 credential holds current: told that a token
// endpoint issued a new refresh token in place of the one it was asked with,
// it stores the new one. *secretbroker.Broker implements it.
type RefreshTokenRotator interface {
	RotateRefreshToken(ctx context.Context, req secretbroker.RefreshTokenRotation) error
}

// tokenSource obtains and caches a proxy's access tokens.
//
// Tokens are cached per binding. What a token is obtained with — the client,
// and the refresh token a provider may replace on every use — belongs to the
// credential, which several projects can bind: so a fetch is shared per
// credential, never run twice at once for one refresh token, and what this
// process knows about the credential's rotated refresh tokens is kept per
// credential too.
type tokenSource struct {
	p *Proxy
	// fpKey keys the fingerprints cache entries are found by, so no plain
	// hash of a client secret is kept.
	fpKey []byte
	group singleflight.Group

	mu      sync.Mutex
	entries map[string]*tokenEntry
	// rotations are per credential: the refresh tokens its endpoint issued
	// in place of others.
	rotations map[string]*rotation
}

// tokenEntry is one binding's token.
type tokenEntry struct {
	token     string
	expiresAt time.Time
	renewAt   time.Time
	// failure is the endpoint's last failure for the credential, answered
	// from memory for tokenFailureBackoff. Never a session's own refusal: a
	// grant that does not reach the endpoint is one session's, not every
	// session's.
	failure  error
	failedAt time.Time
	used     time.Time
	// renewing says a renewal was started for the entry and has not ended.
	renewing bool
}

// rotation is what this process knows of a credential's refresh tokens.
type rotation struct {
	// latest is the newest refresh token the endpoint issued to this process.
	latest string
	// retired are the hashes of the refresh tokens it replaced, newest last:
	// a credential opened before the secret was rewritten still holds one,
	// and asking with it would trip a provider's reuse detection.
	retired [][sha256.Size]byte
	used    time.Time
}

// maxRetiredRefreshTokens bounds the retired tokens kept per credential.
const maxRetiredRefreshTokens = 64

func (r *rotation) isRetired(token string) bool {
	h := sha256.Sum256([]byte(token))
	for _, x := range r.retired {
		if subtle.ConstantTimeCompare(x[:], h[:]) == 1 {
			return true
		}
	}
	return false
}

func (r *rotation) retire(token string) {
	r.retired = append(r.retired, sha256.Sum256([]byte(token)))
	if over := len(r.retired) - maxRetiredRefreshTokens; over > 0 {
		r.retired = append([][sha256.Size]byte(nil), r.retired[over:]...)
	}
}

func newTokenSource(p *Proxy) (*tokenSource, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("egressbroker: generate a token cache key: %w", err)
	}
	return &tokenSource{p: p, fpKey: key, entries: map[string]*tokenEntry{}, rotations: map[string]*rotation{}}, nil
}

// credentialKey names a credential: a keyed hash of the secret and of
// everything about it a token depends on but its refresh token, which the
// endpoint may replace without the credential changing hands.
func (ts *tokenSource) credentialKey(inj *secretbroker.Injection) string {
	m := hmac.New(sha256.New, ts.fpKey)
	field := func(v string) {
		m.Write([]byte(strconv.Itoa(len(v))))
		m.Write([]byte{':'})
		m.Write([]byte(v))
	}
	c := inj.Credential
	field(string(c.Scheme))
	field(inj.SecretID)
	field(c.ServerCA)
	switch {
	case c.OAuth2ClientCredentials != nil:
		o := c.OAuth2ClientCredentials
		field(o.TokenURL)
		field(o.ClientID)
		field(o.ClientSecret)
		field(strings.Join(o.Scopes, " "))
		field(o.Audience)
		field(o.EffectiveClientAuth())
	case c.OAuth2RefreshToken != nil:
		o := c.OAuth2RefreshToken
		field(o.TokenURL)
		field(o.ClientID)
		field(o.ClientSecret)
		field(strings.Join(o.Scopes, " "))
		field(o.EffectiveClientAuth())
	}
	return hex.EncodeToString(m.Sum(nil))
}

// tokenKeys are a binding's cache entry and its credential's fetch.
type tokenKeys struct{ binding, credential string }

func (ts *tokenSource) keys(inj *secretbroker.Injection) tokenKeys {
	cred := ts.credentialKey(inj)
	return tokenKeys{binding: inj.BindingID + "\x00" + cred, credential: cred}
}

func (k tokenKeys) flight() string { return "fetch\x00" + k.credential }

// oauth presents an access token on the request and sends it. A destination
// that answers 401 with error="invalid_token" (RFC 6750) has the token
// dropped; a request without a body is then sent once more with a new one.
func (x *exchange) oauth(ctx context.Context) (*http.Response, error) {
	stripForCredential(x.out)
	ts := x.p.tokens
	key := ts.keys(x.inj)
	token, err := ts.token(ctx, x.sess, x.inj, key)
	if err != nil {
		return nil, err
	}
	send := func(tok string) (*http.Response, error) {
		req := x.out
		if x.replayable() {
			// A request without a body goes as one, however the workload's
			// connection framed it, so it can be sent again.
			req = x.out.Clone(ctx)
			if x.held != nil {
				x.held.attach(req)
			} else {
				req.Body, req.ContentLength, req.GetBody = http.NoBody, 0, nil
			}
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		x.p.recordPresented(x.sess, x.inj, tok)
		return x.rt.RoundTrip(req)
	}
	resp, err := send(token)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || !invalidToken(resp.Header) {
		return resp, err
	}
	ts.drop(key.binding, token)
	if !x.replayable() {
		x.rejected = fmt.Errorf("%w: %s answered %s's access token with 401 invalid_token; the token is dropped, "+
			"and the next request gets a new one", ErrCredentialRejected, x.authority(), x.what())
		return resp, nil
	}
	fresh, ferr := ts.token(ctx, x.sess, x.inj, key)
	if ferr != nil {
		// The destination's own answer says more than the failure to replace
		// the token it refused.
		x.rejected = fmt.Errorf("%w: %s answered %s's access token with 401 invalid_token, and no new one could be "+
			"obtained: %v", ErrCredentialRejected, x.authority(), x.what(), ferr)
		return resp, nil
	}
	discard(resp)
	resp, err = send(fresh)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		x.rejected = fmt.Errorf("%w: %s answered %s's newly obtained access token with 401; its answer was relayed",
			ErrCredentialRejected, x.authority(), x.what())
	}
	return resp, err
}

// invalidToken reports whether a 401's challenge says the bearer token was
// refused as invalid (RFC 6750 §3.1).
func invalidToken(h http.Header) bool {
	for _, c := range parseAuthChallenges(h.Values("Www-Authenticate")) {
		if c.scheme == "bearer" && strings.EqualFold(c.params["error"], "invalid_token") {
			return true
		}
	}
	return false
}

// token returns a valid access token for the binding, from the cache or from
// the endpoint.
func (ts *tokenSource) token(ctx context.Context, sess *Session, inj *secretbroker.Injection, key tokenKeys) (string, error) {
	now := ts.p.broker.now()
	ts.mu.Lock()
	e := ts.entries[key.binding]
	if e != nil && e.token != "" && now.Before(e.expiresAt) {
		tok := e.token
		e.used = now
		renew := !e.renewing && !now.Before(e.renewAt) &&
			(e.failure == nil || !now.Before(e.failedAt.Add(tokenFailureBackoff)))
		if renew {
			e.renewing = true
		}
		ts.mu.Unlock()
		if renew {
			ts.renewInBackground(sess, inj, key)
		}
		return tok, nil
	}
	if e != nil && e.failure != nil && now.Before(e.failedAt.Add(tokenFailureBackoff)) && !now.Before(e.failedAt) {
		err := e.failure
		ts.mu.Unlock()
		return "", err
	}
	ts.mu.Unlock()

	// The request waits for a token. Whether the run may reach the endpoint
	// is decided for this session before it joins anybody's fetch, and is
	// not remembered for anybody else.
	ep, err := ts.endpoint(ctx, sess, inj)
	if err != nil {
		return "", err
	}
	ch := ts.group.DoChan(key.flight(), func() (any, error) { return ts.fetch(sess, inj, key, ep, false) })
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			ts.failed(key.binding, res.Err)
			return "", res.Err
		}
		got := res.Val.(obtainedToken)
		ts.store(key.binding, got)
		return got.access, nil
	}
}

// renewInBackground renews the binding's token without holding up the
// request that noticed it ageing: under the session's own grant, then in the
// credential's shared fetch. The proxy's Close waits for it.
func (ts *tokenSource) renewInBackground(sess *Session, inj *secretbroker.Injection, key tokenKeys) {
	finish := func(got *obtainedToken, err error) {
		if got != nil {
			ts.store(key.binding, *got)
		} else if err != nil {
			ts.failed(key.binding, err)
		}
		ts.mu.Lock()
		if e := ts.entries[key.binding]; e != nil {
			e.renewing = false
		}
		ts.mu.Unlock()
	}
	if !ts.p.startBackground() {
		finish(nil, nil)
		return
	}
	go func() {
		defer ts.p.background.Done()
		// The session that noticed the token ageing may have ended since;
		// the next request of a live one renews it.
		if sess.checkLive(ts.p.broker.now()) != nil {
			finish(nil, nil)
			return
		}
		ctx, cancel := context.WithTimeout(ts.p.lifetime, tokenFetchTimeout)
		ep, err := ts.endpoint(ctx, sess, inj)
		cancel()
		if err != nil {
			// This session's refusal is recorded for it, and is nobody
			// else's: another session's grant may reach the endpoint.
			err = fmt.Errorf("%w; the current token is presented until it expires", err)
			countInjectionRefusal(err)
			ts.p.broker.auditRequest(sess, secretbroker.ActionEgressRequest, tokenEndpointHost(inj),
				tokenEndpointPort(inj), err, "")
			finish(nil, nil)
			return
		}
		res := <-ts.group.DoChan(key.flight(), func() (any, error) { return ts.fetch(sess, inj, key, ep, true) })
		if res.Err != nil {
			finish(nil, res.Err)
			return
		}
		got := res.Val.(obtainedToken)
		finish(&got, nil)
	}()
}

// store caches a token for the binding, unless it already holds one that
// lasts longer: two fetches can finish out of order.
func (ts *tokenSource) store(binding string, got obtainedToken) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	e := ts.entryLocked(binding)
	if e.token != "" && e.expiresAt.After(got.expiresAt) {
		return
	}
	e.token, e.expiresAt, e.renewAt = got.access, got.expiresAt, got.renewAt
	e.failure, e.failedAt = nil, time.Time{}
	e.used = ts.p.broker.now()
}

// drop forgets the binding's token when it is still tok: the destination
// refused it.
func (ts *tokenSource) drop(binding, tok string) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if e := ts.entries[binding]; e != nil && sameSecret(e.token, tok) {
		e.token, e.expiresAt, e.renewAt = "", time.Time{}, time.Time{}
	}
}

// failed records a fetch that failed, keeping any token still valid.
func (ts *tokenSource) failed(binding string, err error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	e := ts.entryLocked(binding)
	e.failure, e.failedAt = err, ts.p.broker.now()
}

// entryLocked returns the binding's entry, making room for it when it is new.
// The caller holds ts.mu.
func (ts *tokenSource) entryLocked(key string) *tokenEntry {
	if e, ok := ts.entries[key]; ok {
		return e
	}
	if len(ts.entries) >= maxTokenEntries {
		now := ts.p.broker.now()
		for k, e := range ts.entries {
			if !now.Before(e.expiresAt) && (e.failure == nil || !now.Before(e.failedAt.Add(tokenFailureBackoff))) {
				delete(ts.entries, k)
			}
		}
	}
	for len(ts.entries) >= maxTokenEntries {
		var oldest string
		var at time.Time
		for k, e := range ts.entries {
			if oldest == "" || e.used.Before(at) {
				oldest, at = k, e.used
			}
		}
		delete(ts.entries, oldest)
	}
	e := &tokenEntry{used: ts.p.broker.now()}
	ts.entries[key] = e
	return e
}

// rotationLocked returns the credential's rotation record, making room for it
// when it is new. The caller holds ts.mu.
func (ts *tokenSource) rotationLocked(credential string) *rotation {
	if r, ok := ts.rotations[credential]; ok {
		return r
	}
	for len(ts.rotations) >= maxTokenEntries {
		var oldest string
		var at time.Time
		for k, r := range ts.rotations {
			if oldest == "" || r.used.Before(at) {
				oldest, at = k, r.used
			}
		}
		delete(ts.rotations, oldest)
	}
	r := &rotation{}
	ts.rotations[credential] = r
	return r
}

// tokenEndpointURL returns the credential's token endpoint.
func tokenEndpointURL(inj *secretbroker.Injection) string {
	switch c := inj.Credential; {
	case c.OAuth2ClientCredentials != nil:
		return c.OAuth2ClientCredentials.TokenURL
	case c.OAuth2RefreshToken != nil:
		return c.OAuth2RefreshToken.TokenURL
	}
	return ""
}

func tokenEndpointHost(inj *secretbroker.Injection) string {
	if ep, ok := inj.Credential.TokenEndpoint(); ok {
		return strings.ToLower(strings.TrimSuffix(ep.Host, "."))
	}
	return ""
}

func tokenEndpointPort(inj *secretbroker.Injection) int {
	if ep, ok := inj.Credential.TokenEndpoint(); ok && ep.Port > 0 {
		return ep.Port
	}
	return 443
}

// endpoint resolves the credential's token endpoint under the session's
// grant, as a CONNECT to it would be.
func (ts *tokenSource) endpoint(ctx context.Context, sess *Session, inj *secretbroker.Injection) (Destination, error) {
	host, port := tokenEndpointHost(inj), tokenEndpointPort(inj)
	if host == "" {
		return Destination{}, fmt.Errorf("%w: %s names no token endpoint", ErrTokenEndpoint, inj.SecretName)
	}
	where := net.JoinHostPort(host, strconv.Itoa(port))
	if err := sess.checkLive(ts.p.broker.now()); err != nil {
		return Destination{}, err
	}
	dest, err := Resolve(ctx, ts.p.opts.Resolver, sess.Grant, host, port)
	if err == nil {
		err = ts.p.refused(dest)
	}
	if err != nil {
		return Destination{}, fmt.Errorf("%w: the token endpoint %s of %s is not one this run may reach: %w",
			ErrTokenEndpoint, where, inj.SecretName, err)
	}
	return dest, nil
}

// fetch asks the token endpoint for an access token. It runs once per
// credential at a time, under the proxy's lifetime rather than any request's,
// so a workload that hangs up does not fail the others waiting on the same
// fetch; each waiter caches the token for its own binding.
func (ts *tokenSource) fetch(sess *Session, inj *secretbroker.Injection, key tokenKeys, ep Destination, background bool) (any, error) {
	ctx, cancel := context.WithTimeout(ts.p.lifetime, tokenFetchTimeout)
	defer cancel()

	// The refresh token to ask with: the one the secret held when the broker
	// opened it for this request — unless this process already replaced
	// that one, when it asks with the newest it was issued.
	stored := ""
	if inj.Credential.OAuth2RefreshToken != nil {
		stored = inj.Credential.OAuth2RefreshToken.RefreshToken
	}
	use := stored
	ts.mu.Lock()
	if r := ts.rotations[key.credential]; r != nil && r.latest != "" && stored != "" && r.isRetired(stored) {
		use = r.latest
	}
	ts.mu.Unlock()

	got, err := ts.request(ctx, inj, ep, use)
	countTokenFetch(err)
	now := ts.p.broker.now()
	if err != nil {
		if background {
			// No request is waiting to be refused with it: the failure is
			// recorded here.
			err = fmt.Errorf("%w; the current token is presented until it expires", err)
			ts.p.broker.auditRequest(sess, secretbroker.ActionEgressRequest, ep.Host, ep.Port, err, "")
			countInjectionRefusal(err)
		}
		return nil, err
	}
	skew := min(tokenExpirySkew, got.lifetime/4)
	got.expiresAt = now.Add(got.lifetime - skew)
	// Renewed three quarters of the way to the moment it stops being
	// presented, so a short-lived token is renewed while it is still good.
	got.renewAt = now.Add((got.lifetime - skew) * 3 / 4)

	if got.refresh != "" && use != "" {
		ts.mu.Lock()
		r := ts.rotationLocked(key.credential)
		r.retire(use)
		r.latest, r.used = got.refresh, now
		ts.mu.Unlock()
		ts.storeRotation(sess, inj, key, use, stored, got.refresh)
	}

	how := "the client_credentials grant"
	if inj.Credential.OAuth2RefreshToken != nil {
		how = "its refresh token"
	}
	ts.p.broker.auditRequest(sess, secretbroker.ActionEgressRequest, ep.Host, ep.Port, nil,
		fmt.Sprintf("an access token for binding %s obtained with %s, presented for up to %s",
			inj.BindingID, how, (got.lifetime-skew).Round(time.Second)))
	return got, nil
}

// storeRotation has the secret broker store the refresh token the endpoint
// issued in place of used. The secret should hold used; if it still holds
// stored, a token this process replaced earlier and could not store, that is
// replaced instead. A secret holding anything else was rewritten by someone
// else — another hub process — and is left alone.
//
// The write is not bound to the proxy's lifetime: once the provider has
// retired a token, the new one must reach the secret even while the hub is
// stopping, or the next process would ask with the retired one.
func (ts *tokenSource) storeRotation(sess *Session, inj *secretbroker.Injection, key tokenKeys, used, stored, issued string) {
	rot, ok := ts.p.broker.injector.(RefreshTokenRotator)
	if !ok || used == "" || sameSecret(used, issued) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), tokenFetchTimeout)
	defer cancel()
	req := secretbroker.RefreshTokenRotation{
		SecretID: inj.SecretID, BindingID: inj.BindingID, ProjectID: sess.ProjectID, RunID: sess.RunID,
		SessionID: sess.ID, Replaces: used, Issued: issued,
	}
	// The broker writes the trail either way; a failure leaves this process
	// using the new token, which is the one the endpoint now expects.
	err := rot.RotateRefreshToken(ctx, req)
	if !errors.Is(err, secretbroker.ErrSecretChanged) || stored == "" || sameSecret(stored, used) {
		return
	}
	ts.mu.Lock()
	r := ts.rotations[key.credential]
	ours := r != nil && r.isRetired(stored)
	ts.mu.Unlock()
	if ours {
		req.Replaces = stored
		_ = rot.RotateRefreshToken(ctx, req)
	}
}

// obtainedToken is what a token endpoint issued.
type obtainedToken struct {
	access   string
	lifetime time.Duration
	// refresh is a refresh token issued in place of the one asked with.
	refresh string
	// expiresAt and renewAt are when the token stops being presented and
	// when it is renewed, set by fetch.
	expiresAt, renewAt time.Time
}

// request makes one token request.
func (ts *tokenSource) request(ctx context.Context, inj *secretbroker.Injection, ep Destination, refresh string) (obtainedToken, error) {
	c := inj.Credential
	where := hostAuthority(ep.Host, ep.Port, 443)
	form := url.Values{}
	var clientID, clientSecret, auth, usedRefresh string
	switch {
	case c.OAuth2ClientCredentials != nil:
		o := c.OAuth2ClientCredentials
		form.Set("grant_type", "client_credentials")
		if len(o.Scopes) > 0 {
			form.Set("scope", strings.Join(o.Scopes, " "))
		}
		if o.Audience != "" {
			form.Set("audience", o.Audience)
		}
		clientID, clientSecret, auth = o.ClientID, o.ClientSecret, o.EffectiveClientAuth()
	case c.OAuth2RefreshToken != nil:
		o := c.OAuth2RefreshToken
		usedRefresh = o.RefreshToken
		if refresh != "" {
			usedRefresh = refresh
		}
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", usedRefresh)
		if len(o.Scopes) > 0 {
			form.Set("scope", strings.Join(o.Scopes, " "))
		}
		clientID, clientSecret, auth = o.ClientID, o.ClientSecret, o.EffectiveClientAuth()
	default:
		return obtainedToken{}, fmt.Errorf("%w: %s is not an OAuth 2.0 credential", ErrTokenEndpoint, inj.SecretName)
	}
	switch auth {
	case secretbroker.OAuthClientAuthPost:
		form.Set("client_id", clientID)
		form.Set("client_secret", clientSecret)
	case secretbroker.OAuthClientAuthNone:
		form.Set("client_id", clientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpointURL(inj), strings.NewReader(form.Encode()))
	if err != nil {
		return obtainedToken{}, fmt.Errorf("%w: %s's token endpoint is not a URL the proxy can ask", ErrTokenEndpoint, inj.SecretName)
	}
	if auth == secretbroker.OAuthClientAuthBasic {
		// RFC 6749 §2.3.1: both form-encoded before they are joined.
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(clientSecret))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cloop-egress-proxy")

	roots, err := ts.roots(c)
	if err != nil {
		return obtainedToken{}, fmt.Errorf("%w: %s's server_ca: %v", ErrTokenEndpoint, inj.SecretName, err)
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// The address resolved under the run's grant, never the name.
			return ts.p.dial(ctx, "tcp", ep.AddrPort())
		},
		TLSClientConfig:        &tls.Config{ServerName: ep.Host, RootCAs: roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    ts.p.opts.dialTimeout(),
		ResponseHeaderTimeout:  tokenFetchTimeout,
		MaxResponseHeaderBytes: maxTokenResponseBytes,
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		switch {
		case isVerifyError(err):
			return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s presented a certificate that %s",
				ErrTokenEndpoint, where, verifyFailure(err))
		case ctx.Err() != nil:
			return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s did not answer within %s", ErrTokenEndpoint,
				where, tokenFetchTimeout)
		}
		return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s could not be reached", ErrTokenEndpoint, where)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes+1))
	if err != nil {
		return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s's answer could not be read", ErrTokenEndpoint, where)
	}
	defer clear(body)
	if len(body) > maxTokenResponseBytes {
		return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s answered with more than %s", ErrTokenEndpoint,
			where, sizeText(maxTokenResponseBytes))
	}
	fields, ferr := tokenFields(resp.Header.Get("Content-Type"), body)
	scrub := newScrubber(append(c.SecretValues(), usedRefresh))
	if resp.StatusCode != http.StatusOK {
		return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s answered %d%s", ErrTokenEndpoint, where,
			resp.StatusCode, oauthErrorText(fields, scrub))
	}
	if ferr != nil {
		return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s answered with %v", ErrTokenEndpoint, where, ferr)
	}
	return parseTokenFields(fields, where, usedRefresh)
}

// roots are the anchors the token endpoint is verified against: the system
// roots (or Options.UpstreamRoots), and the credential's server_ca, which an
// internal identity provider is often signed by too.
func (ts *tokenSource) roots(c secretbroker.EgressCredential) (*x509.CertPool, error) {
	extra := strings.TrimSpace(c.ServerCA)
	if extra == "" {
		return ts.p.opts.UpstreamRoots, nil
	}
	var pool *x509.CertPool
	if ts.p.opts.UpstreamRoots != nil {
		pool = ts.p.opts.UpstreamRoots.Clone()
	} else if sys, err := x509.SystemCertPool(); err == nil && sys != nil {
		pool = sys
	} else {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM([]byte(c.ServerCA)) {
		return nil, errors.New("it holds no certificate")
	}
	return pool, nil
}

// tokenFields reads a token endpoint's answer: JSON (RFC 6749 §5.1), or the
// form encoding some older providers answer with.
func tokenFields(contentType string, body []byte) (map[string]any, error) {
	mt, _, _ := mime.ParseMediaType(contentType)
	trimmed := strings.TrimSpace(string(body))
	if mt == "application/x-www-form-urlencoded" || mt == "text/plain" && !strings.HasPrefix(trimmed, "{") {
		vals, err := url.ParseQuery(trimmed)
		if err != nil {
			return nil, errors.New("a form that does not parse")
		}
		out := make(map[string]any, len(vals))
		for k, v := range vals {
			if len(v) > 0 {
				out[k] = v[0]
			}
		}
		return out, nil
	}
	var out map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil || out == nil {
		return nil, errors.New("something that is not a JSON object")
	}
	return out, nil
}

// oauthErrorText renders an OAuth error answer (RFC 6749 §5.2) for a refusal:
// its error code, and its description scrubbed of the credential and clipped.
func oauthErrorText(fields map[string]any, scrub *scrubber) string {
	code, _ := fields["error"].(string)
	if code == "" || !oauthErrorCode(code) {
		return ""
	}
	out := ": " + scrub.String(code)
	if desc, _ := fields["error_description"].(string); desc != "" {
		// Printable characters first, then the scrub: a value broken up by
		// control characters would otherwise pass it and be joined after.
		var b strings.Builder
		for _, r := range desc {
			if r >= 0x20 && r < 0x7f {
				b.WriteRune(r)
			}
		}
		if d := strings.TrimSpace(scrub.String(b.String())); d != "" {
			out += " (" + clipText(d, 160) + ")"
		}
	}
	return out
}

// oauthErrorCode reports whether v is an error code as RFC 6749 spells one.
func oauthErrorCode(v string) bool {
	if len(v) > 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// parseTokenFields reads a successful answer: the access token, its type and
// lifetime, and a refresh token issued in place of usedRefresh.
func parseTokenFields(fields map[string]any, where, usedRefresh string) (obtainedToken, error) {
	access, _ := fields["access_token"].(string)
	switch {
	case access == "":
		return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s answered with no access_token", ErrTokenEndpoint, where)
	case len(access) > maxAccessTokenBytes:
		return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s issued an access token longer than %s",
			ErrTokenEndpoint, where, sizeText(maxAccessTokenBytes))
	case len(access) < redact.MinLen:
		return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s issued an access token shorter than %d bytes, "+
			"which the proxy could not keep out of what a destination sends back", ErrTokenEndpoint, where, redact.MinLen)
	case !visibleASCII(access):
		return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s issued an access token an Authorization field "+
			"cannot carry", ErrTokenEndpoint, where)
	}
	if tt, ok := fields["token_type"].(string); ok && tt != "" && !strings.EqualFold(tt, "bearer") {
		return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s issued a %q token, and the proxy presents bearer "+
			"tokens only", ErrTokenEndpoint, where, clipText(tokenChars(tt), 24))
	}
	lifetime := defaultTokenLifetime
	if secs, ok := expiresIn(fields["expires_in"]); ok && secs > 0 {
		// Compared in seconds first: a provider's "never" (1e10 and up)
		// overflows a Duration.
		if secs >= maxTokenLifetime.Seconds() {
			lifetime = maxTokenLifetime
		} else {
			lifetime = time.Duration(secs * float64(time.Second))
		}
	}
	out := obtainedToken{access: access, lifetime: lifetime}
	if rt, _ := fields["refresh_token"].(string); rt != "" && usedRefresh != "" && !sameSecret(rt, usedRefresh) {
		if len(rt) > maxAccessTokenBytes || !visibleASCII(rt) {
			return obtainedToken{}, fmt.Errorf("%w: the token endpoint %s issued a refresh token that cannot be kept",
				ErrTokenEndpoint, where)
		}
		out.refresh = rt
	}
	return out, nil
}

// expiresIn reads expires_in, which providers write as a number or a string.
func expiresIn(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	case float64:
		return n, true
	}
	return 0, false
}

// sameSecret compares two credentials in constant time.
func sameSecret(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func visibleASCII(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// tokenChars keeps the token characters of v, for quoting it in a message.
func tokenChars(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if isTchar(v[i]) {
			b.WriteByte(v[i])
		}
	}
	return b.String()
}
