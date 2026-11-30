// Package stripe is the Stripe billing provider (Task 20528): pkg/billing's
// Provider over Stripe's REST API, called directly over net/http.
//
// What the hub asks of Stripe:
//
//   - Customers: one per hub customer, created under an idempotency key
//     derived from the link (POST /v1/customers), or an existing one checked
//     and marked with the hub's customer ID.
//   - Billing Meters: usage reported as meter events (POST
//     /v1/billing/meter_events), one per customer, meter and hour, each with
//     an identifier Stripe deduplicates on besides the idempotency key.
//   - Invoice items: cloud cost passed through at cost, and its markup, as
//     pending invoice items (POST /v1/invoiceitems) the customer's next
//     invoice takes in, not discountable.
//   - Subscriptions, read back (GET /v1/subscriptions) after each
//     notification, for the account's standing.
//   - Checkout and the customer portal (POST /v1/checkout/sessions, POST
//     /v1/billing_portal/sessions): pages Stripe hosts, where a customer
//     subscribes and manages payment methods, so card data never reaches the
//     hub.
//   - Invoices (GET /v1/invoices), for the dashboard.
//
// Every POST carries an Idempotency-Key. A provider call makes one request and
// reports what came of it as a *billing.Error saying whether it may have been
// applied; the journal decides about retrying (pkg/billing).
//
// The secret key and the webhook's signing secret are opened from the hub's
// secret store through the functions the Config carries, kept in memory for a
// few minutes so a rotation takes effect without a restart, and never logged:
// errors are scrubbed by pkg/redact, whose registry knows Stripe's key shapes.
package stripe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Name is the provider's name.
const Name = "stripe"

// Defaults.
const (
	// DefaultAPIBase is Stripe's API.
	DefaultAPIBase = "https://api.stripe.com"
	// DefaultAPIVersion is the Stripe API version the hub's requests and its
	// reading of Stripe's answers are written for.
	DefaultAPIVersion = "2026-11-18.endive"
	// DefaultSecretTTL is how long an opened credential is kept in memory.
	DefaultSecretTTL = 5 * time.Minute
	// requestTimeout bounds one request.
	requestTimeout = 30 * time.Second
	// maxResponse bounds what is read of an answer.
	maxResponse = 8 << 20
	// maxListPages bounds how many pages a list is read to.
	maxListPages = 20
)

// CheckoutPrice is a price a checkout subscribes the customer to.
type CheckoutPrice struct {
	// Price is Stripe's price ID (price_…).
	Price string
	// Quantity is the quantity of a licensed price; 0 for a metered price,
	// which takes none.
	Quantity int64
}

// Config configures the provider.
type Config struct {
	// SecretKey opens Stripe's secret key (sk_live_…, or a restricted
	// rk_live_… key): a shared env secret in the hub's secret store.
	SecretKey func() ([]byte, error)
	// WebhookSecret opens the webhook endpoint's signing secret (whsec_…).
	WebhookSecret func() ([]byte, error)
	// APIBase is Stripe's API; empty is DefaultAPIBase.
	APIBase string
	// APIVersion is sent as Stripe-Version; empty is DefaultAPIVersion.
	APIVersion string
	// HTTPClient makes the requests; nil is a client with a 30-second
	// timeout.
	HTTPClient *http.Client
	// Tolerance is how far a webhook signature's time may be from the
	// hub's clock; 0 is DefaultTolerance.
	Tolerance time.Duration
	// CheckoutPrices are what a checkout subscribes a customer to.
	CheckoutPrices []CheckoutPrice
	// PortalConfiguration is the customer portal's configuration (bpc_…);
	// empty is the account's default.
	PortalConfiguration string
	// Prices narrows the subscriptions an account's standing is read from
	// to those holding one of these prices or of the checkout prices; with
	// neither, every subscription of the customer counts.
	Prices []string
	// SecretTTL is how long an opened credential is kept; 0 is
	// DefaultSecretTTL.
	SecretTTL time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Provider is Stripe.
type Provider struct {
	base       string
	version    string
	client     *http.Client
	tolerance  time.Duration
	checkout   []CheckoutPrice
	portalConf string
	prices     map[string]bool
	now        func() time.Time

	key     secretCache
	webhook secretCache
}

var _ billing.Provider = (*Provider)(nil)
var _ billing.UsageReporter = (*Provider)(nil)
var _ billing.ItemInvoicer = (*Provider)(nil)
var _ billing.HostedPages = (*Provider)(nil)
var _ billing.Reconciler = (*Provider)(nil)

// New returns the Stripe provider cfg describes.
func New(cfg Config) (*Provider, error) {
	if cfg.SecretKey == nil {
		return nil, errors.New("stripe: no secret key to open")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.APIBase), "/")
	if base == "" {
		base = DefaultAPIBase
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname()))) {
		return nil, fmt.Errorf("stripe: api_base %q is not an https URL", cfg.APIBase)
	}
	version := strings.TrimSpace(cfg.APIVersion)
	if version == "" {
		version = DefaultAPIVersion
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	p := &Provider{base: base, version: version, client: client, tolerance: cfg.Tolerance,
		portalConf: strings.TrimSpace(cfg.PortalConfiguration), now: cfg.Now, prices: map[string]bool{}}
	if p.tolerance <= 0 {
		p.tolerance = DefaultTolerance
	}
	if p.now == nil {
		p.now = time.Now
	}
	ttl := cfg.SecretTTL
	if ttl <= 0 {
		ttl = DefaultSecretTTL
	}
	p.key = secretCache{open: cfg.SecretKey, ttl: ttl}
	p.webhook = secretCache{open: cfg.WebhookSecret, ttl: ttl}
	for _, cp := range cfg.CheckoutPrices {
		if strings.TrimSpace(cp.Price) == "" || cp.Quantity < 0 {
			return nil, fmt.Errorf("stripe: a checkout price needs a price ID and a quantity of 0 or more")
		}
		p.checkout = append(p.checkout, CheckoutPrice{Price: strings.TrimSpace(cp.Price), Quantity: cp.Quantity})
	}
	// The subscriptions an account's standing is read from: those to what
	// the hub bills — the checkout prices and any others named — once any
	// is named; every subscription of the customer otherwise.
	for _, pr := range cfg.Prices {
		if pr = strings.TrimSpace(pr); pr != "" {
			p.prices[pr] = true
		}
	}
	for _, cp := range p.checkout {
		p.prices[cp.Price] = true
	}
	return p, nil
}

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Name is "stripe".
func (p *Provider) Name() string { return Name }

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

// Mode returns "live" or "test" for the secret key's mode, "" when it cannot
// be opened or is of no known shape.
func (p *Provider) Mode() string {
	k, err := p.key.get(p.now())
	if err != nil {
		return ""
	}
	return keyMode(string(k))
}

func keyMode(k string) string {
	switch {
	case strings.HasPrefix(k, "sk_live_"), strings.HasPrefix(k, "rk_live_"):
		return "live"
	case strings.HasPrefix(k, "sk_test_"), strings.HasPrefix(k, "rk_test_"):
		return "test"
	}
	return ""
}

// ── requests ────────────────────────────────────────────────────────────────

// apiError is Stripe's error envelope.
type apiError struct {
	Error struct {
		Type        string `json:"type"`
		Code        string `json:"code"`
		Message     string `json:"message"`
		Param       string `json:"param"`
		DeclineCode string `json:"decline_code"`
	} `json:"error"`
}

// call makes one request. form is the body of a POST and the query of a GET;
// idem is the POST's Idempotency-Key. out, when set, takes the answer.
func (p *Provider) call(ctx context.Context, op, method, path string, form url.Values, idem string, out any) error {
	key, err := p.key.get(p.now())
	if err != nil {
		return &billing.Error{Provider: Name, Op: op, Message: "the Stripe secret key cannot be opened: " +
			redact.Scrub(err.Error()), Auth: true}
	}
	target := p.base + path
	var body io.Reader
	if method == http.MethodGet {
		if len(form) > 0 {
			target += "?" + form.Encode()
		}
	} else {
		body = strings.NewReader(form.Encode())
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return &billing.Error{Provider: Name, Op: op, Message: "build the request: " + err.Error()}
	}
	req.Header.Set("Authorization", "Bearer "+string(key))
	req.Header.Set("Stripe-Version", p.version)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cloop-billing (+https://github.com/blechschmidt/cloop)")
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if idem != "" {
			req.Header.Set("Idempotency-Key", idem)
		}
	}
	resp, err := p.client.Do(req)
	if err != nil {
		// No answer: a POST may have been applied before the connection
		// went; a GET applied nothing.
		return &billing.Error{Provider: Name, Op: op, Message: "no answer: " + redact.Scrub(err.Error()),
			Retry: true, Uncertain: method != http.MethodGet}
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	reqID := strings.TrimSpace(resp.Header.Get("Request-Id"))
	if rerr != nil {
		return &billing.Error{Provider: Name, Op: op, StatusCode: resp.StatusCode, RequestID: reqID,
			Message: "the answer broke off: " + redact.Scrub(rerr.Error()), Retry: true,
			Uncertain: method != http.MethodGet}
	}
	if len(data) > maxResponse {
		return &billing.Error{Provider: Name, Op: op, StatusCode: resp.StatusCode, RequestID: reqID,
			Message: fmt.Sprintf("the answer is larger than %d bytes", maxResponse), Retry: true,
			Uncertain: method != http.MethodGet}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if out == nil {
			return nil
		}
		if err := json.Unmarshal(data, out); err != nil {
			// Stripe answered 2xx: it applied the request, whatever this
			// process makes of the answer.
			return &billing.Error{Provider: Name, Op: op, StatusCode: resp.StatusCode, RequestID: reqID,
				Message: "the answer is not the JSON expected: " + err.Error(), Retry: true,
				Uncertain: method != http.MethodGet}
		}
		return nil
	}
	return classify(op, method, resp, data, reqID)
}

// classify turns an answer that is no success into a *billing.Error.
func classify(op, method string, resp *http.Response, data []byte, reqID string) *billing.Error {
	e := &billing.Error{Provider: Name, Op: op, StatusCode: resp.StatusCode, RequestID: reqID}
	var env apiError
	if json.Unmarshal(data, &env) == nil && env.Error.Message != "" {
		e.Type, e.Code = env.Error.Type, env.Error.Code
		e.Message = redact.Scrub(env.Error.Message)
		if env.Error.Param != "" {
			e.Message += " (param " + env.Error.Param + ")"
		}
	} else {
		e.Message = strings.TrimSpace(http.StatusText(resp.StatusCode))
	}
	post := method != http.MethodGet
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		// Refused before it ran: Stripe's rate limiter.
		e.Retry = true
	case resp.StatusCode == http.StatusConflict:
		// Another request with this key is running: it may apply.
		e.Retry, e.Uncertain = true, post
	case resp.StatusCode >= 500:
		e.Retry, e.Uncertain = true, post
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		e.Auth = true
	case e.Type == "idempotency_error":
		e.KeyConflict = true
	}
	if v := strings.ToLower(strings.TrimSpace(resp.Header.Get("Stripe-Should-Retry"))); v != "" && !e.KeyConflict {
		e.Retry = v == "true"
	}
	if s := strings.TrimSpace(resp.Header.Get("Retry-After")); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			e.RetryAfter = time.Duration(n) * time.Second
		}
	}
	return e
}

// notSent is the error of a line skipped because an earlier one showed the
// rest would fail: nothing was sent.
func notSent(op string, cause *billing.Error) *billing.Error {
	return &billing.Error{Provider: Name, Op: op, StatusCode: cause.StatusCode, Code: cause.Code,
		Message: "not sent: " + cause.Message, Retry: true, Auth: cause.Auth}
}

// ── customers ───────────────────────────────────────────────────────────────

type customerObject struct {
	ID       string            `json:"id"`
	Object   string            `json:"object"`
	Deleted  bool              `json:"deleted"`
	Email    string            `json:"email"`
	Metadata map[string]string `json:"metadata"`
}

// Metadata keys the hub writes on what it creates at Stripe.
const (
	metaCustomer = "cloop_customer_id"
	metaSlug     = "cloop_customer_slug"
	metaLink     = "cloop_link"
	metaSyncKey  = "cloop_sync_key"
)

// EnsureCustomer creates spec's customer under its idempotency key, or checks
// and marks the existing one it names.
func (p *Provider) EnsureCustomer(ctx context.Context, spec billing.CustomerSpec) (string, error) {
	if ref := strings.TrimSpace(spec.ExistingRef); ref != "" {
		return p.adoptCustomer(ctx, spec, ref)
	}
	form := url.Values{}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		name = spec.Slug
	}
	if name != "" {
		form.Set("name", truncate(name, 256))
	}
	if addr, err := mail.ParseAddress(strings.TrimSpace(spec.Email)); err == nil && addr.Address != "" &&
		len(addr.Address) <= 512 {
		form.Set("email", addr.Address)
	}
	form.Set("description", truncate("cloop customer "+spec.Slug, 350))
	form.Set("metadata["+metaCustomer+"]", spec.CustomerID)
	form.Set("metadata["+metaSlug+"]", truncate(spec.Slug, 500))
	form.Set("metadata["+metaLink+"]", strconv.Itoa(spec.LinkGen))
	var c customerObject
	if err := p.call(ctx, "create customer", http.MethodPost, "/v1/customers", form, spec.IdempotencyKey, &c); err != nil {
		return "", err
	}
	if c.ID == "" {
		return "", &billing.Error{Provider: Name, Op: "create customer", Message: "the answer names no customer",
			Retry: true, Uncertain: true}
	}
	return c.ID, nil
}

// adoptCustomer checks that ref is a customer, not deleted and no other hub
// customer's, and marks it with spec's customer.
func (p *Provider) adoptCustomer(ctx context.Context, spec billing.CustomerSpec, ref string) (string, error) {
	var c customerObject
	if err := p.call(ctx, "read customer", http.MethodGet, "/v1/customers/"+url.PathEscape(ref), nil, "", &c); err != nil {
		return "", err
	}
	if c.Deleted || c.ID == "" {
		return "", &billing.Error{Provider: Name, Op: "read customer", StatusCode: http.StatusNotFound,
			Message: "the Stripe customer " + ref + " is deleted"}
	}
	if other := strings.TrimSpace(c.Metadata[metaCustomer]); other != "" && other != spec.CustomerID {
		return "", &billing.Error{Provider: Name, Op: "link customer", StatusCode: http.StatusConflict,
			Message: "the Stripe customer " + ref + " is linked to the hub customer " + other + " already"}
	}
	form := url.Values{}
	form.Set("metadata["+metaCustomer+"]", spec.CustomerID)
	form.Set("metadata["+metaSlug+"]", truncate(spec.Slug, 500))
	form.Set("metadata["+metaLink+"]", strconv.Itoa(spec.LinkGen))
	if err := p.call(ctx, "mark customer", http.MethodPost, "/v1/customers/"+url.PathEscape(ref), form,
		spec.IdempotencyKey, &c); err != nil {
		return "", err
	}
	return ref, nil
}

// ── usage and invoice items ─────────────────────────────────────────────────

type meterEventObject struct {
	Object     string `json:"object"`
	Identifier string `json:"identifier"`
	EventName  string `json:"event_name"`
}

// ReportUsage sends one meter event per line. The event's identifier is the
// line's idempotency key, which Stripe deduplicates on for at least a day
// beyond the key itself.
func (p *Provider) ReportUsage(ctx context.Context, _ billing.Period, lines []billing.UsageLine) []billing.Result {
	out := make([]billing.Result, len(lines))
	var stop *billing.Error
	for i, l := range lines {
		if stop != nil {
			out[i].Err = notSent("report usage", stop)
			continue
		}
		if err := ctx.Err(); err != nil {
			stop = &billing.Error{Provider: Name, Op: "report usage", Message: err.Error(), Retry: true}
			out[i].Err = notSent("report usage", stop)
			continue
		}
		form := url.Values{}
		form.Set("event_name", l.Meter)
		form.Set("identifier", l.IdempotencyKey)
		form.Set("timestamp", strconv.FormatInt(l.Timestamp.Unix(), 10))
		form.Set("payload[stripe_customer_id]", l.CustomerRef)
		form.Set("payload[value]", l.Value)
		var ev meterEventObject
		err := p.call(ctx, "report usage", http.MethodPost, "/v1/billing/meter_events", form, l.IdempotencyKey, &ev)
		if be, ok := billing.AsError(err); ok && be.Code == "duplicate_meter_event" {
			// Stripe has an event with this identifier: this one, sent
			// before under a key it no longer remembers.
			err = nil
			ev.Identifier = l.IdempotencyKey
		}
		if err != nil {
			out[i].Err = err
			if be, ok := billing.AsError(err); ok && be.Auth {
				stop = be
			}
			continue
		}
		out[i].Ref = ev.Identifier
		if out[i].Ref == "" {
			out[i].Ref = l.IdempotencyKey
		}
	}
	return out
}

type invoiceItemObject struct {
	ID       string            `json:"id"`
	Object   string            `json:"object"`
	Customer string            `json:"customer"`
	Amount   int64             `json:"amount"`
	Currency string            `json:"currency"`
	Created  int64             `json:"created"`
	Metadata map[string]string `json:"metadata"`
}

// CreatePassThroughItems creates one pending invoice item per item: at the
// amount given, not discountable — a coupon on the subscription does not
// reduce cost passed through at cost — and dated to the day it is for.
func (p *Provider) CreatePassThroughItems(ctx context.Context, items []billing.PassThroughItem) []billing.Result {
	out := make([]billing.Result, len(items))
	var stop *billing.Error
	for i, it := range items {
		if stop != nil {
			out[i].Err = notSent("create invoice item", stop)
			continue
		}
		if err := ctx.Err(); err != nil {
			stop = &billing.Error{Provider: Name, Op: "create invoice item", Message: err.Error(), Retry: true}
			out[i].Err = notSent("create invoice item", stop)
			continue
		}
		form := url.Values{}
		form.Set("customer", it.CustomerRef)
		form.Set("amount", strconv.FormatInt(it.AmountMinor, 10))
		form.Set("currency", strings.ToLower(it.Currency))
		form.Set("description", truncate(it.Description, 500))
		form.Set("discountable", "false")
		if !it.Period.Start.IsZero() && it.Period.End.After(it.Period.Start) {
			form.Set("period[start]", strconv.FormatInt(it.Period.Start.Unix(), 10))
			// Stripe's period end is inclusive.
			form.Set("period[end]", strconv.FormatInt(it.Period.End.Add(-time.Second).Unix(), 10))
		}
		keys := make([]string, 0, len(it.Metadata))
		for k := range it.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := it.Metadata[k]; v != "" {
				form.Set("metadata["+truncate(k, 40)+"]", truncate(v, 500))
			}
		}
		form.Set("metadata["+metaSyncKey+"]", truncate(it.Key, 500))
		var ii invoiceItemObject
		if err := p.call(ctx, "create invoice item", http.MethodPost, "/v1/invoiceitems", form, it.IdempotencyKey,
			&ii); err != nil {
			out[i].Err = err
			if be, ok := billing.AsError(err); ok && be.Auth {
				stop = be
			}
			continue
		}
		out[i].Ref = ii.ID
	}
	return out
}

// ── reconciling ─────────────────────────────────────────────────────────────

type listEnvelope struct {
	Object   string          `json:"object"`
	Data     json.RawMessage `json:"data"`
	HasMore  bool            `json:"has_more"`
	NextPage string          `json:"next_page"`
}

// Reconcile looks for what a journal row asked for: a customer by the hub's
// marks on it, an invoice item by its journal key. Stripe keeps no list of
// meter events to look in, so a usage row cannot be reconciled.
func (p *Provider) Reconcile(ctx context.Context, kind, request string, since time.Time) (string, bool, error) {
	switch kind {
	case statedb.BillingSyncCustomer:
		spec, err := billing.DecodeCustomer(request)
		if err != nil {
			return "", false, err
		}
		if ref := strings.TrimSpace(spec.ExistingRef); ref != "" {
			var c customerObject
			if err := p.call(ctx, "read customer", http.MethodGet, "/v1/customers/"+url.PathEscape(ref), nil, "",
				&c); err != nil {
				return "", false, err
			}
			return ref, c.ID != "" && !c.Deleted && c.Metadata[metaCustomer] == spec.CustomerID &&
				c.Metadata[metaLink] == strconv.Itoa(spec.LinkGen), nil
		}
		q := url.Values{}
		q.Set("query", fmt.Sprintf("metadata['%s']:'%s' AND metadata['%s']:'%s'", metaCustomer,
			searchQuote(spec.CustomerID), metaLink, strconv.Itoa(spec.LinkGen)))
		q.Set("limit", "10")
		var env listEnvelope
		if err := p.call(ctx, "search customers", http.MethodGet, "/v1/customers/search", q, "", &env); err != nil {
			if be, ok := billing.AsError(err); ok && !be.Retry && !be.Auth {
				return "", false, fmt.Errorf("%w: %v", billing.ErrCannotReconcile, err)
			}
			return "", false, err
		}
		var found []customerObject
		if err := json.Unmarshal(env.Data, &found); err != nil {
			return "", false, fmt.Errorf("stripe: read the customer search: %w", err)
		}
		for _, c := range found {
			if !c.Deleted && c.Metadata[metaCustomer] == spec.CustomerID {
				return c.ID, true, nil
			}
		}
		return "", false, nil
	case statedb.BillingSyncPassThrough:
		it, err := billing.DecodePassThrough(request)
		if err != nil {
			return "", false, err
		}
		q := url.Values{}
		q.Set("customer", it.CustomerRef)
		q.Set("limit", "100")
		q.Set("created[gte]", strconv.FormatInt(since.Unix(), 10))
		for page := 0; page < maxListPages; page++ {
			var env listEnvelope
			if err := p.call(ctx, "list invoice items", http.MethodGet, "/v1/invoiceitems", q, "", &env); err != nil {
				return "", false, err
			}
			var items []invoiceItemObject
			if err := json.Unmarshal(env.Data, &items); err != nil {
				return "", false, fmt.Errorf("stripe: read the invoice items: %w", err)
			}
			for _, ii := range items {
				if ii.Metadata[metaSyncKey] == truncate(it.Key, 500) {
					return ii.ID, true, nil
				}
			}
			if !env.HasMore || len(items) == 0 {
				return "", false, nil
			}
			q.Set("starting_after", items[len(items)-1].ID)
		}
		return "", false, fmt.Errorf("%w: more invoice items than the hub reads", billing.ErrCannotReconcile)
	}
	return "", false, fmt.Errorf("%w: Stripe keeps no list of meter events to look in", billing.ErrCannotReconcile)
}

// searchQuote escapes a value for Stripe's search query language.
func searchQuote(s string) string {
	return strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s)
}

// ── standing ────────────────────────────────────────────────────────────────

type subscriptionObject struct {
	ID       string `json:"id"`
	Object   string `json:"object"`
	Status   string `json:"status"`
	Customer string `json:"customer"`
	Created  int64  `json:"created"`
	Items    struct {
		Data []struct {
			Price struct {
				ID string `json:"id"`
			} `json:"price"`
		} `json:"data"`
	} `json:"items"`
}

// statusOf reads a Stripe subscription status into billing's model:
// incomplete (the first payment has not gone through) counts as past due,
// paused (no invoices for want of a payment method) as unpaid, and
// incomplete_expired as canceled.
func statusOf(s string) billing.Status {
	switch s {
	case "active":
		return billing.StatusActive
	case "trialing":
		return billing.StatusTrialing
	case "past_due", "incomplete":
		return billing.StatusPastDue
	case "unpaid", "paused":
		return billing.StatusUnpaid
	case "canceled", "incomplete_expired":
		return billing.StatusCanceled
	}
	return ""
}

// AccountStatus reads the customer's subscriptions — those holding one of the
// configured prices, when prices are configured — and returns the best
// standing among them.
func (p *Provider) AccountStatus(ctx context.Context, aq billing.AccountQuery) (billing.AccountState, error) {
	customerRef := aq.CustomerRef
	q := url.Values{}
	q.Set("customer", customerRef)
	q.Set("status", "all")
	q.Set("limit", "100")
	var best billing.AccountState
	found := false
	for page := 0; page < maxListPages; page++ {
		var env listEnvelope
		if err := p.call(ctx, "list subscriptions", http.MethodGet, "/v1/subscriptions", q, "", &env); err != nil {
			if be, ok := billing.AsError(err); ok && be.StatusCode == http.StatusNotFound && be.Code == "resource_missing" {
				return billing.AccountState{CustomerDeleted: true, Status: billing.StatusCanceled,
					Detail: "Stripe has no customer " + customerRef}, nil
			}
			return billing.AccountState{}, err
		}
		var subs []subscriptionObject
		if err := json.Unmarshal(env.Data, &subs); err != nil {
			return billing.AccountState{}, fmt.Errorf("stripe: read the subscriptions: %w", err)
		}
		for _, s := range subs {
			if !p.counts(s) {
				continue
			}
			st := statusOf(s.Status)
			if st == "" {
				continue
			}
			if !found || billing.Better(best.Status, st) == st && st != best.Status {
				best = billing.AccountState{Status: st, SubscriptionID: s.ID,
					Detail: "subscription " + s.ID + " is " + s.Status}
				found = true
			}
		}
		if !env.HasMore || len(subs) == 0 {
			break
		}
		q.Set("starting_after", subs[len(subs)-1].ID)
	}
	if !found {
		// No subscription counts. A customer Stripe deleted may still list its
		// ended ones, or none: it is asked about directly.
		var c customerObject
		if err := p.call(ctx, "read customer", http.MethodGet, "/v1/customers/"+url.PathEscape(customerRef), nil, "",
			&c); err != nil {
			if be, ok := billing.AsError(err); ok && be.StatusCode == http.StatusNotFound {
				return billing.AccountState{CustomerDeleted: true, Status: billing.StatusCanceled,
					Detail: "Stripe has no customer " + customerRef}, nil
			}
			return billing.AccountState{}, err
		}
		if c.Deleted {
			return billing.AccountState{CustomerDeleted: true, Status: billing.StatusCanceled,
				Detail: "the customer " + customerRef + " was deleted at Stripe"}, nil
		}
		return billing.AccountState{Detail: "no subscription"}, nil
	}
	return best, nil
}

// counts reports whether s is a subscription to what the hub bills.
func (p *Provider) counts(s subscriptionObject) bool {
	if len(p.prices) == 0 {
		return true
	}
	for _, it := range s.Items.Data {
		if p.prices[it.Price.ID] {
			return true
		}
	}
	return false
}

// ── invoices ────────────────────────────────────────────────────────────────

type invoiceObject struct {
	ID               string `json:"id"`
	Number           string `json:"number"`
	Status           string `json:"status"`
	Currency         string `json:"currency"`
	AmountDue        int64  `json:"amount_due"`
	AmountPaid       int64  `json:"amount_paid"`
	AmountRemaining  int64  `json:"amount_remaining"`
	Total            int64  `json:"total"`
	Created          int64  `json:"created"`
	PeriodStart      int64  `json:"period_start"`
	PeriodEnd        int64  `json:"period_end"`
	DueDate          int64  `json:"due_date"`
	HostedInvoiceURL string `json:"hosted_invoice_url"`
	InvoicePDF       string `json:"invoice_pdf"`
}

func unixTime(s int64) time.Time {
	if s <= 0 {
		return time.Time{}
	}
	return time.Unix(s, 0).UTC()
}

// ListInvoices returns up to limit (1–100) of the customer's invoices, newest
// first.
func (p *Provider) ListInvoices(ctx context.Context, customerRef string, limit int) ([]billing.Invoice, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	q := url.Values{}
	q.Set("customer", customerRef)
	q.Set("limit", strconv.Itoa(limit))
	var env listEnvelope
	if err := p.call(ctx, "list invoices", http.MethodGet, "/v1/invoices", q, "", &env); err != nil {
		return nil, err
	}
	var invs []invoiceObject
	if err := json.Unmarshal(env.Data, &invs); err != nil {
		return nil, fmt.Errorf("stripe: read the invoices: %w", err)
	}
	out := make([]billing.Invoice, 0, len(invs))
	for _, in := range invs {
		out = append(out, billing.Invoice{ID: in.ID, Number: in.Number, Status: in.Status, Currency: in.Currency,
			AmountDue: in.AmountDue, AmountPaid: in.AmountPaid, AmountRemaining: in.AmountRemaining, Total: in.Total,
			Created: unixTime(in.Created), PeriodStart: unixTime(in.PeriodStart), PeriodEnd: unixTime(in.PeriodEnd),
			DueDate: unixTime(in.DueDate), HostedURL: in.HostedInvoiceURL, PDFURL: in.InvoicePDF})
	}
	return out, nil
}

// ── hosted pages ────────────────────────────────────────────────────────────

type sessionObject struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	ExpiresAt int64  `json:"expires_at"`
}

// randomKey is the idempotency key of a request that is not retried: a page
// opened twice is two pages.
func randomKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "cloop-page-" + hex.EncodeToString(b)
}

// Checkout opens a subscription checkout for the configured prices.
func (p *Provider) Checkout(ctx context.Context, spec billing.CheckoutSpec) (billing.HostedSession, error) {
	if len(p.checkout) == 0 {
		return billing.HostedSession{}, errors.New("stripe: billing.stripe.checkout_prices names no price to subscribe to")
	}
	form := url.Values{}
	form.Set("mode", "subscription")
	form.Set("customer", spec.CustomerRef)
	form.Set("success_url", spec.SuccessURL)
	form.Set("cancel_url", spec.CancelURL)
	form.Set("client_reference_id", truncate(spec.CustomerID, 200))
	form.Set("metadata["+metaCustomer+"]", spec.CustomerID)
	form.Set("subscription_data[metadata]["+metaCustomer+"]", spec.CustomerID)
	for i, cp := range p.checkout {
		form.Set(fmt.Sprintf("line_items[%d][price]", i), cp.Price)
		if cp.Quantity > 0 {
			form.Set(fmt.Sprintf("line_items[%d][quantity]", i), strconv.FormatInt(cp.Quantity, 10))
		}
	}
	var s sessionObject
	if err := p.call(ctx, "open checkout", http.MethodPost, "/v1/checkout/sessions", form, randomKey(), &s); err != nil {
		return billing.HostedSession{}, err
	}
	return billing.HostedSession{ID: s.ID, URL: s.URL, ExpiresAt: unixTime(s.ExpiresAt)}, nil
}

// Portal opens the customer portal.
func (p *Provider) Portal(ctx context.Context, spec billing.PortalSpec) (billing.HostedSession, error) {
	form := url.Values{}
	form.Set("customer", spec.CustomerRef)
	form.Set("return_url", spec.ReturnURL)
	if p.portalConf != "" {
		form.Set("configuration", p.portalConf)
	}
	var s sessionObject
	if err := p.call(ctx, "open portal", http.MethodPost, "/v1/billing_portal/sessions", form, randomKey(), &s); err != nil {
		return billing.HostedSession{}, err
	}
	return billing.HostedSession{ID: s.ID, URL: s.URL}, nil
}

// ── notifications ───────────────────────────────────────────────────────────

// statusEvents are the event types that can change an account's standing.
var statusEvents = map[string]bool{
	"customer.subscription.created":                true,
	"customer.subscription.updated":                true,
	"customer.subscription.deleted":                true,
	"customer.subscription.paused":                 true,
	"customer.subscription.resumed":                true,
	"customer.subscription.pending_update_applied": true,
	"customer.subscription.pending_update_expired": true,
	"customer.deleted":                             true,
	"checkout.session.completed":                   true,
	"invoice.paid":                                 true,
	"invoice.payment_failed":                       true,
	"invoice.payment_succeeded":                    true,
	"invoice.marked_uncollectible":                 true,
	"invoice.voided":                               true,
}

// StatusEvents lists the event types the webhook acts on, for the endpoint's
// configuration at Stripe.
func StatusEvents() []string {
	out := make([]string, 0, len(statusEvents))
	for t := range statusEvents {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

type eventEnvelope struct {
	ID       string `json:"id"`
	Object   string `json:"object"`
	Type     string `json:"type"`
	Created  int64  `json:"created"`
	Livemode bool   `json:"livemode"`
	Data     struct {
		Object json.RawMessage `json:"object"`
	} `json:"data"`
}

// HandleWebhook verifies a delivery's signature and reads its event. It asks
// Stripe nothing: the signature is an HMAC the hub checks itself.
func (p *Provider) HandleWebhook(_ context.Context, header http.Header, body []byte, now time.Time) (billing.WebhookEvent, error) {
	secret, err := p.webhook.get(now)
	if err != nil {
		return billing.WebhookEvent{}, fmt.Errorf("stripe: the webhook signing secret cannot be opened: %s",
			redact.Scrub(err.Error()))
	}
	if _, err := VerifySignature(header.Get(SignatureHeader), body, [][]byte{secret}, now, p.tolerance); err != nil {
		return billing.WebhookEvent{}, fmt.Errorf("%w: %v", billing.ErrWebhookRefused, err)
	}
	var env eventEnvelope
	if err := json.Unmarshal(body, &env); err != nil || env.Object != "event" || strings.TrimSpace(env.ID) == "" {
		// Signed by Stripe and still no event: nothing to act on, and nothing
		// a retry would change.
		return billing.WebhookEvent{}, fmt.Errorf("%w: the body is not a Stripe event", billing.ErrWebhookRefused)
	}
	ev := billing.WebhookEvent{ID: strings.TrimSpace(env.ID), Type: env.Type, Created: unixTime(env.Created),
		AffectsStatus: statusEvents[env.Type]}
	var obj struct {
		ID       string          `json:"id"`
		Object   string          `json:"object"`
		Customer json.RawMessage `json:"customer"`
	}
	if len(env.Data.Object) > 0 && json.Unmarshal(env.Data.Object, &obj) == nil {
		if obj.Object == "customer" {
			ev.CustomerRef = obj.ID
		} else {
			ev.CustomerRef = customerOf(obj.Customer)
		}
	}
	if mode := p.Mode(); mode != "" && (mode == "live") != env.Livemode {
		ev.WrongMode = true
	}
	return ev, nil
}

// customerOf reads a customer field: an ID, or an expanded object's ID.
func customerOf(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var id string
	if json.Unmarshal(raw, &id) == nil {
		return strings.TrimSpace(id)
	}
	var obj struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return strings.TrimSpace(obj.ID)
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
