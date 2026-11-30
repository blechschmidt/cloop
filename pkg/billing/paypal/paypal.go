// Package paypal is the PayPal billing provider (Task 20529): pkg/billing's
// Provider over PayPal's REST API, called directly over net/http.
//
// PayPal bills by invoice (billing.PeriodInvoicer). What the hub asks of it:
//
//   - OAuth 2.0 client credentials (POST /v1/oauth2/token): an access token,
//     kept until shortly before PayPal says it expires, fetched again then —
//     and at once when PayPal refuses it sooner, after which the request it
//     refused is asked again: a refused token means PayPal ran nothing.
//   - Invoicing v2: per customer and billing month, an invoice the hub makes
//     (POST /v2/invoicing/invoices) under a number derived from its journal
//     row, sent to the customer's billing contact (POST
//     /v2/invoicing/invoices/{id}/send). PayPal refuses a second invoice
//     under a number, and the hub looks the number up (POST
//     /v2/invoicing/search-invoices) before it makes one: a request sent
//     again — after a lost answer, a restart, a process that died between
//     making the invoice and sending it — finds the invoice and sends it if
//     it is a draft, and never makes another. The customer's invoices are
//     found by the reference the hub puts on each, for the account's
//     standing and the dashboard.
//   - Subscriptions v1, optionally: a fixed base plan a customer subscribes
//     to on PayPal's page (POST /v1/billing/subscriptions), read back for the
//     account's standing (GET /v1/billing/subscriptions/{id}).
//   - Webhooks: every delivery verified before anything in it is read — by
//     PayPal's verify-webhook-signature API, or locally, against the
//     certificate PayPal signs with, fetched from PayPal's own host.
//
// Every POST that changes something carries a PayPal-Request-Id derived from
// the journal row it sends. A provider call reports what came of it as a
// *billing.Error saying whether it may have been applied; the journal decides
// about retrying (pkg/billing).
//
// The client ID and secret are opened from the hub's secret store through
// the functions the Config carries, kept in memory for a few minutes so a
// rotation takes effect without a restart, and never logged: errors are
// scrubbed by pkg/redact, whose registry knows PayPal's access tokens.
package paypal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// Name is the provider's name.
const Name = "paypal"

// Defaults.
const (
	// DefaultAPIBase is PayPal's live API; SandboxAPIBase its sandbox's.
	DefaultAPIBase = "https://api-m.paypal.com"
	SandboxAPIBase = "https://api-m.sandbox.paypal.com"
	// DefaultSecretTTL is how long an opened credential is kept in memory.
	DefaultSecretTTL = 5 * time.Minute
	// DefaultPaymentTerm is an invoice's payment term.
	DefaultPaymentTerm = "NET_30"
	// DefaultSuspendAfter is how long an invoice may stay unpaid past its due
	// date before the account counts as unpaid, which suspends the
	// customer's runs; past due before that holds new ones.
	DefaultSuspendAfter = 30 * 24 * time.Hour
	// DefaultMaxAge bounds how old a delivery's transmission time may be:
	// past the three days PayPal retries a delivery, and well inside the
	// month the hub remembers event IDs, so a delivery replayed later than
	// the hub remembers is refused by its age.
	DefaultMaxAge = 4 * 24 * time.Hour
	// maxAhead bounds how far a transmission time may be ahead of the hub's
	// clock.
	maxAhead = 15 * time.Minute
	// requestTimeout bounds one request.
	requestTimeout = 30 * time.Second
	// maxResponse bounds what is read of an answer.
	maxResponse = 8 << 20
	// maxSearchPages bounds how many pages a search is read to.
	maxSearchPages = 10
	// tokenMargin is how long before PayPal's expiry a token is fetched
	// again, at most half its lifetime.
	tokenMargin = 5 * time.Minute
)

// Webhook verification modes.
const (
	// VerifyAPI asks PayPal's verify-webhook-signature API about each
	// delivery.
	VerifyAPI = "api"
	// VerifyLocal checks each delivery's signature against PayPal's
	// certificate, fetched from PayPal's host and checked against the
	// system's roots.
	VerifyLocal = "local"
)

// PaymentTerms are the payment terms an invoice may have, and the days each
// gives.
var PaymentTerms = map[string]int{
	"DUE_ON_RECEIPT": 0, "NET_10": 10, "NET_15": 15, "NET_30": 30, "NET_45": 45, "NET_60": 60, "NET_90": 90,
}

// Currencies are the ISO 4217 codes PayPal takes amounts in, with the minor
// unit pkg/billing gives them. PayPal takes HUF and TWD in whole units only,
// which ISO gives two decimals: an invoice in them is refused.
var Currencies = map[string]bool{
	"aud": true, "brl": true, "cad": true, "cny": true, "czk": true, "dkk": true, "eur": true, "hkd": true,
	"ils": true, "jpy": true, "myr": true, "mxn": true, "nzd": true, "nok": true, "php": true, "pln": true,
	"gbp": true, "sgd": true, "sek": true, "chf": true, "thb": true, "usd": true,
}

// Config configures the provider.
type Config struct {
	// ClientID and ClientSecret open the REST app's credentials: a shared
	// env secret in the hub's secret store.
	ClientID     func() ([]byte, error)
	ClientSecret func() ([]byte, error)
	// WebhookID is the ID PayPal gave the hub's webhook: a delivery is
	// verified as signed for it. Empty refuses every notification.
	WebhookID string
	// APIBase is PayPal's API; empty is DefaultAPIBase, or SandboxAPIBase
	// with Sandbox.
	APIBase string
	Sandbox bool
	// HTTPClient makes the requests; nil is a client with a 30-second
	// timeout.
	HTTPClient *http.Client
	// Verification is VerifyAPI (empty) or VerifyLocal.
	Verification string
	// CertHosts are the hosts a local verification fetches PayPal's
	// certificate from; empty is PayPal's API hosts of the environment.
	CertHosts []string
	// CertRoots checks the certificate's chain; nil is the system's roots.
	CertRoots *x509.CertPool
	// CertName is the name PayPal's signing certificate is issued to; empty
	// is PayPal's for the environment.
	CertName string
	// MaxAge bounds how old a delivery's transmission time may be; 0 is
	// DefaultMaxAge.
	MaxAge time.Duration
	// PaymentTerm is an invoice's payment term (PaymentTerms); empty is
	// DefaultPaymentTerm.
	PaymentTerm string
	// SuspendAfter is how long past its due date an unpaid invoice makes the
	// account unpaid; 0 is DefaultSuspendAfter.
	SuspendAfter time.Duration
	// PlanID is the base plan a checkout subscribes a customer to (P-…).
	// Empty offers none, and the account's standing is read from its
	// invoices alone.
	PlanID string
	// BrandName is shown on PayPal's subscription page.
	BrandName string
	// Note is printed on every invoice, for the customer.
	Note string
	// SecretTTL is how long an opened credential is kept; 0 is
	// DefaultSecretTTL.
	SecretTTL time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Provider is PayPal.
type Provider struct {
	base         string
	client       *http.Client
	webhookID    string
	verification string
	certHosts    map[string]bool
	certRoots    *x509.CertPool
	certName     string
	maxAge       time.Duration
	term         string
	termDays     int
	suspendAfter time.Duration
	planID       string
	brand        string
	note         string
	now          func() time.Time

	id     secretCache
	secret secretCache

	// tokMu serialises fetching a token: callers wait for the one being
	// fetched rather than each fetching their own.
	tokMu sync.Mutex
	tok   accessToken

	certs certCache
}

type accessToken struct {
	value     string
	refreshAt time.Time
	// of is a digest of the credentials the token was issued for: credentials
	// changed in the secret store under the same name — another app, another
	// merchant — get a token of their own at once.
	of [32]byte
}

var (
	_ billing.Provider          = (*Provider)(nil)
	_ billing.PeriodInvoicer    = (*Provider)(nil)
	_ billing.HostedPages       = (*Provider)(nil)
	_ billing.Reconciler        = (*Provider)(nil)
	_ billing.CustomerChecker   = (*Provider)(nil)
	_ billing.WebhookPrechecker = (*Provider)(nil)
	_ billing.RemoteVerifier    = (*Provider)(nil)
)

// New returns the PayPal provider cfg describes.
func New(cfg Config) (*Provider, error) {
	if cfg.ClientID == nil || cfg.ClientSecret == nil {
		return nil, errors.New("paypal: no client credentials to open")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.APIBase), "/")
	if base == "" {
		base = DefaultAPIBase
		if cfg.Sandbox {
			base = SandboxAPIBase
		}
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname()))) {
		return nil, fmt.Errorf("paypal: api_base %q is not an https URL", cfg.APIBase)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	p := &Provider{base: base, client: client, webhookID: strings.TrimSpace(cfg.WebhookID), certRoots: cfg.CertRoots,
		certName: strings.TrimSpace(cfg.CertName), maxAge: cfg.MaxAge, suspendAfter: cfg.SuspendAfter,
		planID: strings.TrimSpace(cfg.PlanID), brand: strings.TrimSpace(cfg.BrandName), note: strings.TrimSpace(cfg.Note),
		now: cfg.Now, certHosts: map[string]bool{}}
	switch v := strings.ToLower(strings.TrimSpace(cfg.Verification)); v {
	case "", VerifyAPI:
		p.verification = VerifyAPI
	case VerifyLocal:
		p.verification = VerifyLocal
	default:
		return nil, fmt.Errorf("paypal: webhook verification %q is neither api nor local", cfg.Verification)
	}
	p.term = strings.ToUpper(strings.TrimSpace(cfg.PaymentTerm))
	if p.term == "" {
		p.term = DefaultPaymentTerm
	}
	days, ok := PaymentTerms[p.term]
	if !ok {
		return nil, fmt.Errorf("paypal: payment term %q is not one of DUE_ON_RECEIPT, NET_10, NET_15, NET_30, NET_45, "+
			"NET_60, NET_90", cfg.PaymentTerm)
	}
	p.termDays = days
	if p.maxAge <= 0 {
		p.maxAge = DefaultMaxAge
	}
	if p.suspendAfter <= 0 {
		p.suspendAfter = DefaultSuspendAfter
	}
	if p.now == nil {
		p.now = time.Now
	}
	if p.planID != "" && !planIDOK(p.planID) {
		return nil, fmt.Errorf("paypal: plan %q is not a PayPal plan ID (P- and 24 capitals and digits)", p.planID)
	}
	hosts := cfg.CertHosts
	if len(hosts) == 0 {
		hosts = []string{"api.paypal.com", "api-m.paypal.com"}
		if cfg.Sandbox || strings.Contains(u.Host, "sandbox") {
			hosts = []string{"api.sandbox.paypal.com", "api-m.sandbox.paypal.com"}
		}
	}
	for _, h := range hosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			p.certHosts[h] = true
		}
	}
	if p.certName == "" {
		p.certName = "messageverificationcerts.paypal.com"
		if cfg.Sandbox || strings.Contains(u.Host, "sandbox") {
			p.certName = "messageverificationcerts.sandbox.paypal.com"
		}
	}
	ttl := cfg.SecretTTL
	if ttl <= 0 {
		ttl = DefaultSecretTTL
	}
	p.id = secretCache{open: cfg.ClientID, ttl: ttl}
	p.secret = secretCache{open: cfg.ClientSecret, ttl: ttl}
	return p, nil
}

// planIDOK reports whether s is a PayPal plan ID: P- and 24 capitals and
// digits.
func planIDOK(s string) bool {
	if len(s) != 26 || !strings.HasPrefix(s, "P-") {
		return false
	}
	for _, r := range s[2:] {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Name is "paypal".
func (p *Provider) Name() string { return Name }

// Verification returns how deliveries are verified: VerifyAPI or VerifyLocal.
func (p *Provider) Verification() string { return p.verification }

// VerifiesRemotely reports whether a delivery is verified by asking PayPal.
func (p *Provider) VerifiesRemotely() bool { return p.verification == VerifyAPI }

// ── credentials ─────────────────────────────────────────────────────────────

// secretCache keeps a credential opened from the secret store for ttl.
type secretCache struct {
	open func() ([]byte, error)
	ttl  time.Duration

	mu     sync.Mutex
	val    []byte
	opened time.Time
}

// get returns the credential, opened again once it is older than the cache's
// lifetime. The caller gets a copy of its own: the cache clears the one it
// keeps when it opens the credential again, which must not reach a slice a
// request is still using.
func (c *secretCache) get(now time.Time) ([]byte, error) {
	if c.open == nil {
		return nil, errors.New("not configured")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.val == nil || now.Sub(c.opened) >= c.ttl || now.Before(c.opened) {
		v, err := c.open()
		if err != nil {
			return nil, err
		}
		v = bytes.TrimSpace(v)
		if len(v) == 0 {
			return nil, errors.New("it is empty")
		}
		clear(c.val)
		c.val, c.opened = append([]byte(nil), v...), now
	}
	return append([]byte(nil), c.val...), nil
}

// tokenObject is PayPal's answer to a token request.
type tokenObject struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

// token returns an access token: the one kept, unless it is stale — the one
// PayPal just refused — or due to be fetched again.
func (p *Provider) token(ctx context.Context, stale string) (string, error) {
	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	now := p.now()
	id, err := p.id.get(now)
	if err != nil {
		return "", &billing.Error{Provider: Name, Op: "sign in", Message: "the PayPal client ID cannot be opened: " +
			redact.Scrub(err.Error()), Auth: true}
	}
	secret, err := p.secret.get(now)
	if err != nil {
		clear(id)
		return "", &billing.Error{Provider: Name, Op: "sign in", Message: "the PayPal client secret cannot be opened: " +
			redact.Scrub(err.Error()), Auth: true}
	}
	h := sha256.New()
	h.Write(id)
	h.Write([]byte{0})
	h.Write(secret)
	var of [32]byte
	copy(of[:], h.Sum(nil))
	if p.tok.value != "" && p.tok.value != stale && now.Before(p.tok.refreshAt) && p.tok.of == of {
		clear(id)
		clear(secret)
		return p.tok.value, nil
	}
	p.tok = accessToken{}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	rctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, p.base+"/v1/oauth2/token",
		strings.NewReader(form.Encode()))
	if err != nil {
		clear(id)
		clear(secret)
		return "", &billing.Error{Provider: Name, Op: "sign in", Message: "build the request: " + err.Error()}
	}
	req.SetBasicAuth(string(id), string(secret))
	clear(id)
	clear(secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := p.client.Do(req)
	if err != nil {
		// A token request changes nothing at PayPal: it may simply be made
		// again.
		return "", &billing.Error{Provider: Name, Op: "sign in", Message: "no answer: " + redact.Scrub(err.Error()),
			Retry: true}
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", &billing.Error{Provider: Name, Op: "sign in", StatusCode: resp.StatusCode,
			Message: "the answer broke off: " + redact.Scrub(err.Error()), Retry: true}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := classify("sign in", http.MethodGet, resp, data)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
			resp.StatusCode == http.StatusBadRequest {
			// The app's credentials are refused: no request succeeds until
			// a person gives the right ones.
			e.Auth, e.Retry = true, false
		}
		return "", e
	}
	var t tokenObject
	if err := json.Unmarshal(data, &t); err != nil || strings.TrimSpace(t.AccessToken) == "" {
		return "", &billing.Error{Provider: Name, Op: "sign in", StatusCode: resp.StatusCode,
			Message: "the answer holds no access token", Retry: true}
	}
	if t.TokenType != "" && !strings.EqualFold(t.TokenType, "Bearer") {
		return "", &billing.Error{Provider: Name, Op: "sign in", StatusCode: resp.StatusCode,
			Message: "the answer's token is of type " + t.TokenType + ", not Bearer"}
	}
	life := time.Duration(t.ExpiresIn) * time.Second
	if life <= 0 {
		life = 10 * time.Minute
	}
	margin := tokenMargin
	if margin > life/2 {
		margin = life / 2
	}
	p.tok = accessToken{value: strings.TrimSpace(t.AccessToken), refreshAt: now.Add(life - margin), of: of}
	return p.tok.value, nil
}

// ── requests ────────────────────────────────────────────────────────────────

const userAgent = "cloop-billing (+https://github.com/blechschmidt/cloop)"

// apiError is PayPal's error envelope: the REST APIs' (name, message,
// debug_id, details) and the identity APIs' (error, error_description).
type apiError struct {
	Name    string `json:"name"`
	Message string `json:"message"`
	DebugID string `json:"debug_id"`
	Details []struct {
		Field       string `json:"field"`
		Location    string `json:"location"`
		Issue       string `json:"issue"`
		Description string `json:"description"`
	} `json:"details"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// request is one API request.
type request struct {
	op, method, path string
	query            url.Values
	// body is marshalled as JSON; raw, when set, is sent as it is.
	body any
	raw  []byte
	// requestID is the PayPal-Request-Id of a POST that changes something.
	requestID string
	// prefer asks for the whole resource back.
	prefer bool
}

// call makes one request — twice when PayPal refuses the access token, which
// it does before it runs anything. out, when set, takes the answer.
func (p *Provider) call(ctx context.Context, r request, out any) error {
	payload := r.raw
	if payload == nil && r.body != nil {
		var err error
		if payload, err = json.Marshal(r.body); err != nil {
			return &billing.Error{Provider: Name, Op: r.op, Message: "encode the request: " + err.Error()}
		}
	}
	target := p.base + r.path
	if len(r.query) > 0 {
		target += "?" + r.query.Encode()
	}
	// A POST that changes nothing — a search, a verification — is as safe to
	// ask again as a GET.
	mutates := r.method != http.MethodGet && r.requestID != ""
	stale := ""
	for attempt := 0; ; attempt++ {
		tok, err := p.token(ctx, stale)
		if err != nil {
			return asOp(err, r.op)
		}
		resp, data, err := p.do(ctx, r, target, tok, payload)
		if err != nil {
			return &billing.Error{Provider: Name, Op: r.op, Message: "no answer: " + redact.Scrub(err.Error()),
				Retry: true, Uncertain: mutates}
		}
		debugID := strings.TrimSpace(resp.Header.Get("Paypal-Debug-Id"))
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			// The token expired, or PayPal revoked it, before its time:
			// PayPal ran nothing. A new one, and the request again.
			stale = tok
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			if out == nil || len(bytes.TrimSpace(data)) == 0 {
				return nil
			}
			if err := json.Unmarshal(data, out); err != nil {
				// PayPal answered 2xx: it applied the request, whatever this
				// process makes of the answer.
				return &billing.Error{Provider: Name, Op: r.op, StatusCode: resp.StatusCode, RequestID: debugID,
					Message: "the answer is not the JSON expected: " + err.Error(), Retry: true, Uncertain: mutates}
			}
			return nil
		}
		e := classify(r.op, r.method, resp, data)
		if !mutates {
			e.Uncertain = false
		}
		return e
	}
}

// do sends one request and reads its answer, bounded.
func (p *Provider) do(ctx context.Context, r request, target, tok string, payload []byte) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, target, body)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.requestID != "" {
		req.Header.Set("PayPal-Request-Id", r.requestID)
	}
	if r.prefer {
		req.Header.Set("Prefer", "return=representation")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, nil, fmt.Errorf("the answer broke off: %w", err)
	}
	if len(data) > maxResponse {
		return nil, nil, fmt.Errorf("the answer is larger than %d bytes", maxResponse)
	}
	return resp, data, nil
}

// asOp names op in a token error, which is about signing in.
func asOp(err error, op string) error {
	if be, ok := billing.AsError(err); ok {
		c := *be
		c.Op = op + " (sign in)"
		return &c
	}
	return err
}

// classify turns an answer that is no success into a *billing.Error.
func classify(op, method string, resp *http.Response, data []byte) *billing.Error {
	e := &billing.Error{Provider: Name, Op: op, StatusCode: resp.StatusCode,
		RequestID: strings.TrimSpace(resp.Header.Get("Paypal-Debug-Id"))}
	var env apiError
	if json.Unmarshal(data, &env) == nil && (env.Name != "" || env.Message != "" || env.Error != "") {
		e.Type, e.Code = env.Name, env.Name
		msg := env.Message
		if env.Error != "" {
			e.Type, e.Code, msg = env.Error, env.Error, env.ErrorDescription
		}
		for i, d := range env.Details {
			if i == 0 && d.Issue != "" {
				e.Code = d.Issue
			}
			if i < 3 {
				part := d.Issue
				if d.Description != "" {
					part += ": " + d.Description
				}
				if d.Field != "" {
					part += " (" + d.Field + ")"
				}
				msg += "; " + part
			}
		}
		e.Message = redact.Scrub(strings.TrimPrefix(strings.TrimSpace(msg), "; "))
		if e.RequestID == "" {
			e.RequestID = env.DebugID
		}
	} else {
		e.Message = strings.TrimSpace(http.StatusText(resp.StatusCode))
	}
	if e.Message == "" {
		e.Message = strings.TrimSpace(http.StatusText(resp.StatusCode))
	}
	post := method != http.MethodGet
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		// Refused before it ran: PayPal's rate limiter.
		e.Retry = true
	case resp.StatusCode == http.StatusConflict:
		// Another request under this ID is running: it may apply.
		e.Retry, e.Uncertain = true, post
	case resp.StatusCode >= 500:
		e.Retry, e.Uncertain = true, post
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		e.Auth = true
	}
	if s := strings.TrimSpace(resp.Header.Get("Retry-After")); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			e.RetryAfter = time.Duration(n) * time.Second
		}
	}
	return e
}

// requestID derives the PayPal-Request-Id of one operation of a journal row
// from the row's idempotency key: the same for every hub process sending the
// row, distinct per operation, and shaped as the UUID PayPal suggests.
func requestID(idempotencyKey, op string) string {
	sum := sha256.Sum256([]byte("cloop-paypal\x00" + idempotencyKey + "\x00" + op))
	h := hex.EncodeToString(sum[:16])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// money is PayPal's amount: a currency and a decimal string.
type money struct {
	CurrencyCode string `json:"currency_code"`
	Value        string `json:"value"`
}

// moneyOf renders minor units of currency as PayPal's money.
func moneyOf(minor int64, currency string) money {
	exp := billing.MinorUnitExponent(currency)
	neg := minor < 0
	if neg {
		minor = -minor
	}
	s := strconv.FormatInt(minor, 10)
	if exp > 0 {
		for len(s) <= exp {
			s = "0" + s
		}
		s = s[:len(s)-exp] + "." + s[len(s)-exp:]
	}
	if neg {
		s = "-" + s
	}
	return money{CurrencyCode: strings.ToUpper(currency), Value: s}
}

// minorOf reads PayPal's money into minor units of its currency.
func minorOf(m money) (int64, bool) {
	v := strings.TrimSpace(m.Value)
	if v == "" {
		return 0, false
	}
	neg := strings.HasPrefix(v, "-")
	v = strings.TrimPrefix(v, "-")
	whole, frac, _ := strings.Cut(v, ".")
	exp := billing.MinorUnitExponent(m.CurrencyCode)
	if len(frac) > exp {
		// More places than the currency has: cut, as PayPal would not
		// send them.
		frac = frac[:exp]
	}
	for len(frac) < exp {
		frac += "0"
	}
	n, err := strconv.ParseInt(whole+frac, 10, 64)
	if err != nil {
		return 0, false
	}
	if neg {
		n = -n
	}
	return n, true
}
