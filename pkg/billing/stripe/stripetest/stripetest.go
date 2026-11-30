// Package stripetest is a fake of the parts of Stripe's API the hub calls,
// for tests (Task 20528).
//
// It is shaped after Stripe's documented requests and answers — form-encoded
// POSTs, bracketed nested parameters, the {"error": {…}} envelope, list
// envelopes with has_more — and it keeps the behaviour the hub's billing
// depends on:
//
//   - Idempotency. A POST's Idempotency-Key is remembered for 24 hours with the
//     request's method, path and parameters and the answer it got: the same
//     request again is answered from memory with Idempotent-Replayed: true,
//     another request under the same key is refused with an
//     idempotency_error. A request refused before it ran — an injected fault
//     that does not apply it — is not remembered.
//   - Meter events are deduplicated by identifier for 24 hours.
//   - Faults. Inject makes the next requests matching a method and path fail:
//     before they run, or after they were applied, with an answer or with the
//     connection dropped — the last being a response lost on the way back.
//   - Notifications. Stripe-shaped events, signed with the endpoint's secret
//     as Stripe signs them, to deliver in any order, twice, or tampered with.
//
// Everything is in memory and serialised by one lock; the clock is the
// server's own, settable.
package stripetest

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing/stripe"
)

// IdentifierWindow is how long the fake deduplicates meter events by
// identifier; idempotency keys are kept 24 hours.
const IdentifierWindow = 30 * time.Hour

// Customer is a fake customer.
type Customer struct {
	ID          string            `json:"id"`
	Object      string            `json:"object"`
	Name        string            `json:"name,omitempty"`
	Email       string            `json:"email,omitempty"`
	Description string            `json:"description,omitempty"`
	Currency    string            `json:"currency,omitempty"`
	Metadata    map[string]string `json:"metadata"`
	Created     int64             `json:"created"`
	Deleted     bool              `json:"deleted,omitempty"`
}

// Subscription is a fake subscription.
type Subscription struct {
	ID       string            `json:"id"`
	Object   string            `json:"object"`
	Customer string            `json:"customer"`
	Status   string            `json:"status"`
	Created  int64             `json:"created"`
	Currency string            `json:"currency"`
	Metadata map[string]string `json:"metadata"`
	Items    subscriptionItems `json:"items"`
}

type subscriptionItems struct {
	Object string             `json:"object"`
	Data   []subscriptionItem `json:"data"`
}

type subscriptionItem struct {
	ID    string `json:"id"`
	Price struct {
		ID string `json:"id"`
	} `json:"price"`
}

// MeterEvent is a meter event the fake took.
type MeterEvent struct {
	Object     string            `json:"object"`
	EventName  string            `json:"event_name"`
	Identifier string            `json:"identifier"`
	Timestamp  int64             `json:"timestamp"`
	Created    int64             `json:"created"`
	Livemode   bool              `json:"livemode"`
	Payload    map[string]string `json:"payload"`
}

// InvoiceItem is an invoice item the fake took.
type InvoiceItem struct {
	ID           string            `json:"id"`
	Object       string            `json:"object"`
	Customer     string            `json:"customer"`
	Amount       int64             `json:"amount"`
	Currency     string            `json:"currency"`
	Description  string            `json:"description"`
	Discountable bool              `json:"discountable"`
	Date         int64             `json:"date"`
	Created      int64             `json:"created"`
	Period       map[string]int64  `json:"period"`
	Metadata     map[string]string `json:"metadata"`
	Invoice      *string           `json:"invoice"`
}

// Invoice is a fake invoice.
type Invoice struct {
	ID               string `json:"id"`
	Object           string `json:"object"`
	Customer         string `json:"customer"`
	Number           string `json:"number,omitempty"`
	Status           string `json:"status"`
	Currency         string `json:"currency"`
	AmountDue        int64  `json:"amount_due"`
	AmountPaid       int64  `json:"amount_paid"`
	AmountRemaining  int64  `json:"amount_remaining"`
	Total            int64  `json:"total"`
	Created          int64  `json:"created"`
	PeriodStart      int64  `json:"period_start"`
	PeriodEnd        int64  `json:"period_end"`
	HostedInvoiceURL string `json:"hosted_invoice_url,omitempty"`
	InvoicePDF       string `json:"invoice_pdf,omitempty"`
}

// Session is a checkout or portal session the fake opened.
type Session struct {
	ID       string     `json:"id"`
	Object   string     `json:"object"`
	URL      string     `json:"url"`
	Customer string     `json:"customer"`
	Params   url.Values `json:"-"`
}

// Request is one request the fake answered.
type Request struct {
	Method         string
	Path           string
	Params         url.Values
	IdempotencyKey string
	StripeVersion  string
	Status         int
	Replayed       bool
}

// Fault makes requests fail.
type Fault struct {
	// Method and Path select the requests: an empty Method matches any, and
	// Path matches a path it is a prefix of.
	Method string
	Path   string
	// Times is how many matching requests fail; 0 is one.
	Times int
	// After applies the request before failing it: the answer is lost, not
	// the request.
	After bool
	// Drop closes the connection without an answer; otherwise Status is
	// answered with Type, Code and Message.
	Drop    bool
	Status  int
	Type    string
	Code    string
	Message string
	// Save remembers the failure under the request's idempotency key, as
	// Stripe remembers an answer it gave after the request ran: a retry
	// under the key gets the same failure.
	Save bool
}

type idemEntry struct {
	method, path, params string
	status               int
	body                 []byte
	at                   time.Time
}

// Server is the fake.
type Server struct {
	// SecretKey is the API key the fake takes.
	SecretKey string
	// WebhookSecret is the signing secret of the hub's webhook endpoint.
	WebhookSecret []byte

	srv *httptest.Server

	mu            sync.Mutex
	now           func() time.Time
	seq           int
	customers     map[string]*Customer
	custOrder     []string
	subs          map[string]*Subscription
	subOrder      []string
	meterEvents   []MeterEvent
	identifiers   map[string]time.Time
	items         []*InvoiceItem
	invoices      []*Invoice
	sessions      []Session
	idem          map[string]*idemEntry
	requests      []Request
	faults        []*Fault
	meters        map[string]bool
	noSearch      bool
	eventsCreated int
}

// New starts a fake on a TLS listener; Close stops it, and a test's Cleanup
// does when t is set.
func New(t testing.TB) *Server { return NewWith(t, Options{}) }

// Options start a fake where an end-to-end test needs it: beyond loopback,
// with a certificate the hub under test trusts, and with a look at every
// request before the fake answers it.
type Options struct {
	// Listener is where the fake listens; a loopback port when nil.
	Listener net.Listener
	// Certificate is what it serves; httptest's own when nil.
	Certificate *tls.Certificate
	// Wrap, when set, is given the fake's handler and returns the one that
	// serves: a test's own look at each request comes first.
	Wrap func(http.Handler) http.Handler
}

// NewWith starts a fake as o says; Close stops it, and a test's Cleanup does
// when t is set.
func NewWith(t testing.TB, o Options) *Server {
	s := &Server{SecretKey: "sk_test_" + randHex(24), WebhookSecret: []byte("whsec_" + randHex(16)),
		now: time.Now, customers: map[string]*Customer{}, subs: map[string]*Subscription{},
		identifiers: map[string]time.Time{}, idem: map[string]*idemEntry{}}
	var h http.Handler = http.HandlerFunc(s.serve)
	if o.Wrap != nil {
		h = o.Wrap(h)
	}
	s.srv = httptest.NewUnstartedServer(h)
	if o.Listener != nil {
		_ = s.srv.Listener.Close()
		s.srv.Listener = o.Listener
	}
	if o.Certificate != nil {
		s.srv.TLS = &tls.Config{Certificates: []tls.Certificate{*o.Certificate}, MinVersion: tls.VersionTLS12}
	}
	s.srv.StartTLS()
	if t != nil {
		t.Cleanup(s.Close)
	}
	return s
}

// Close stops the fake.
func (s *Server) Close() { s.srv.Close() }

// URL is the fake's base URL, the provider's api_base.
func (s *Server) URL() string { return s.srv.URL }

// Client is an HTTP client that trusts the fake's certificate.
func (s *Server) Client() *http.Client { return s.srv.Client() }

// SetNow sets the fake's clock.
func (s *Server) SetNow(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

// SetMeters makes the fake know only these meters' event names: an event for
// another is refused, as Stripe refuses one for a meter that does not exist.
func (s *Server) SetMeters(names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.meters = map[string]bool{}
	for _, n := range names {
		s.meters[n] = true
	}
}

// DisableSearch makes customer search unavailable, as it is in some regions.
func (s *Server) DisableSearch() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noSearch = true
}

// Inject adds a fault.
func (s *Server) Inject(f Fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.Times <= 0 {
		f.Times = 1
	}
	ff := f
	s.faults = append(s.faults, &ff)
}

// ClearFaults removes every fault not used up.
func (s *Server) ClearFaults() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) nextID(prefix string) string {
	s.seq++
	return fmt.Sprintf("%s_%s%04d", prefix, "Fk", s.seq)
}

// ── inspection ──────────────────────────────────────────────────────────────

// MeterEvents returns the meter events taken, in order.
func (s *Server) MeterEvents() []MeterEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]MeterEvent(nil), s.meterEvents...)
}

// InvoiceItems returns the invoice items taken, in order.
func (s *Server) InvoiceItems() []InvoiceItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]InvoiceItem, 0, len(s.items))
	for _, it := range s.items {
		out = append(out, *it)
	}
	return out
}

// Customers returns the customers, in order of creation.
func (s *Server) Customers() []Customer {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Customer, 0, len(s.custOrder))
	for _, id := range s.custOrder {
		out = append(out, *s.customers[id])
	}
	return out
}

// Sessions returns the checkout and portal sessions opened.
func (s *Server) Sessions() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Session(nil), s.sessions...)
}

// Requests returns every request answered, in order.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

// Replays counts the requests answered from an idempotency key's memory.
func (s *Server) Replays() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.requests {
		if r.Replayed {
			n++
		}
	}
	return n
}

// ── state the tests set ─────────────────────────────────────────────────────

// AddCustomer creates a customer directly, as one made in Stripe's dashboard.
func (s *Server) AddCustomer(name string, metadata map[string]string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addCustomerLocked(name, "", metadata).ID
}

func (s *Server) addCustomerLocked(name, email string, metadata map[string]string) *Customer {
	c := &Customer{ID: s.nextID("cus"), Object: "customer", Name: name, Email: email, Metadata: map[string]string{},
		Created: s.now().Unix()}
	for k, v := range metadata {
		c.Metadata[k] = v
	}
	s.customers[c.ID] = c
	s.custOrder = append(s.custOrder, c.ID)
	return c
}

// DeleteCustomer deletes a customer, as Stripe does: its subscriptions end.
func (s *Server) DeleteCustomer(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.customers[id]; ok {
		c.Deleted = true
		for _, sub := range s.subs {
			if sub.Customer == id {
				sub.Status = "canceled"
			}
		}
	}
}

// SetSubscription gives customer a subscription in status to prices, or moves
// its subscription to status, and returns the subscription's ID.
func (s *Server) SetSubscription(customer, status string, prices ...string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range s.subOrder {
		if sub := s.subs[id]; sub.Customer == customer {
			sub.Status = status
			return sub.ID
		}
	}
	sub := &Subscription{ID: s.nextID("sub"), Object: "subscription", Customer: customer, Status: status,
		Created: s.now().Unix(), Currency: "usd", Metadata: map[string]string{},
		Items: subscriptionItems{Object: "list"}}
	for _, p := range prices {
		it := subscriptionItem{ID: s.nextID("si")}
		it.Price.ID = p
		sub.Items.Data = append(sub.Items.Data, it)
	}
	s.subs[sub.ID] = sub
	s.subOrder = append(s.subOrder, sub.ID)
	if c, ok := s.customers[customer]; ok && c.Currency == "" {
		c.Currency = "usd"
	}
	return sub.ID
}

// AddSubscription gives customer another subscription.
func (s *Server) AddSubscription(customer, status string, prices ...string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub := &Subscription{ID: s.nextID("sub"), Object: "subscription", Customer: customer, Status: status,
		Created: s.now().Unix(), Currency: "usd", Metadata: map[string]string{},
		Items: subscriptionItems{Object: "list"}}
	for _, p := range prices {
		it := subscriptionItem{ID: s.nextID("si")}
		it.Price.ID = p
		sub.Items.Data = append(sub.Items.Data, it)
	}
	s.subs[sub.ID] = sub
	s.subOrder = append(s.subOrder, sub.ID)
	return sub.ID
}

// AddInvoice gives customer an invoice.
func (s *Server) AddInvoice(customer, status string, total int64) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	in := &Invoice{ID: s.nextID("in"), Object: "invoice", Customer: customer, Status: status, Currency: "usd",
		Total: total, AmountDue: total, Created: s.now().Unix(), Number: fmt.Sprintf("CLOOP-%04d", s.seq)}
	if status == "paid" {
		in.AmountPaid = total
	} else {
		in.AmountRemaining = total
	}
	if status != "draft" {
		in.HostedInvoiceURL = "https://invoice.stripe.test/i/" + in.ID
		in.InvoicePDF = "https://pay.stripe.test/invoice/" + in.ID + "/pdf"
	}
	s.invoices = append(s.invoices, in)
	return in.ID
}

// ── notifications ───────────────────────────────────────────────────────────

// Event is a Stripe event, as delivered.
type Event struct {
	ID       string `json:"id"`
	Object   string `json:"object"`
	Type     string `json:"type"`
	Created  int64  `json:"created"`
	Livemode bool   `json:"livemode"`
	Data     struct {
		Object json.RawMessage `json:"object"`
	} `json:"data"`
}

// Event returns an event of type about the object — a subscription, a
// customer, an invoice — as it stands now, created at the fake's clock.
func (s *Server) Event(typ string, object any) Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eventsCreated++
	ev := Event{ID: s.nextID("evt"), Object: "event", Type: typ, Created: s.now().Unix()}
	raw, _ := json.Marshal(object)
	ev.Data.Object = raw
	return ev
}

// SubscriptionEvent returns an event of type about subscription id as it
// stands now.
func (s *Server) SubscriptionEvent(typ, id string) Event {
	s.mu.Lock()
	sub := *s.subs[id]
	s.mu.Unlock()
	return s.Event(typ, sub)
}

// Body is ev as Stripe sends it.
func (ev Event) Body() []byte {
	b, _ := json.Marshal(ev)
	return b
}

// Signature is the Stripe-Signature header Stripe sends with body at t.
func (s *Server) Signature(body []byte, t time.Time) string {
	return stripe.Sign(s.WebhookSecret, t, body)
}

// Deliver POSTs ev to target as Stripe delivers it, signed at the fake's
// clock, and returns the answer's status and body.
func (s *Server) Deliver(client *http.Client, target string, ev Event) (int, string, error) {
	body := ev.Body()
	s.mu.Lock()
	now := s.now()
	s.mu.Unlock()
	return Post(client, target, body, s.Signature(body, now))
}

// Post sends body to target with signature as its Stripe-Signature header.
func Post(client *http.Client, target string, body []byte, signature string) (int, string, error) {
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(string(body)))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "Stripe/1.0 (+https://stripe.com/docs/webhooks)")
	if signature != "" {
		req.Header.Set(stripe.SignatureHeader, signature)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close() //nolint:errcheck
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b), nil
}

// ── serving ─────────────────────────────────────────────────────────────────

type answer struct {
	status int
	body   []byte
}

func errorBody(typ, code, msg string) []byte {
	b, _ := json.Marshal(map[string]any{"error": map[string]string{"type": typ, "code": code, "message": msg}})
	return b
}

func jsonBody(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func invalid(msg string) answer {
	return answer{http.StatusBadRequest, errorBody("invalid_request_error", "", msg)}
}

func missing(what, id string) answer {
	return answer{http.StatusNotFound, errorBody("invalid_request_error", "resource_missing",
		"No such "+what+": '"+id+"'")}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	params := r.PostForm
	if r.Method == http.MethodGet {
		params = r.URL.Query()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := Request{Method: r.Method, Path: r.URL.Path, Params: params, StripeVersion: r.Header.Get("Stripe-Version"),
		IdempotencyKey: r.Header.Get("Idempotency-Key")}
	w.Header().Set("Request-Id", "req_"+randHex(8))
	w.Header().Set("Content-Type", "application/json")

	if r.Header.Get("Authorization") != "Bearer "+s.SecretKey {
		rec.Status = http.StatusUnauthorized
		s.requests = append(s.requests, rec)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write(errorBody("invalid_request_error", "", "Invalid API Key provided: sk_****"))
		return
	}

	// A fault that fails a request before it runs fails it before the key's
	// memory is consulted too: the failure is in front of Stripe — a proxy,
	// the rate limiter — and the request never reached it.
	canon := params.Encode()
	key := rec.IdempotencyKey
	fault := s.takeFault(r.Method, r.URL.Path)
	if fault != nil && !fault.After {
		rec.Status = fault.Status
		s.requests = append(s.requests, rec)
		if fault.Drop {
			dropConnection(w)
			return
		}
		ans := answer{fault.Status, errorBody(orDefault(fault.Type, "api_error"), fault.Code,
			orDefault(fault.Message, "An unknown error occurred"))}
		if fault.Save && key != "" {
			s.idem[key] = &idemEntry{method: r.Method, path: r.URL.Path, params: canon, status: ans.status,
				body: ans.body, at: s.now()}
		}
		w.WriteHeader(ans.status)
		_, _ = w.Write(ans.body)
		return
	}

	// Idempotency: an answer remembered for this key and request.
	if r.Method == http.MethodPost && key != "" {
		for k, e := range s.idem {
			if s.now().Sub(e.at) > 24*time.Hour {
				delete(s.idem, k)
			}
		}
		if e, ok := s.idem[key]; ok {
			if e.method != r.Method || e.path != r.URL.Path || e.params != canon {
				rec.Status = http.StatusBadRequest
				s.requests = append(s.requests, rec)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(errorBody("idempotency_error", "", "Keys for idempotent requests can only be used "+
					"with the same parameters they were first used with."))
				return
			}
			rec.Status, rec.Replayed = e.status, true
			s.requests = append(s.requests, rec)
			w.Header().Set("Idempotent-Replayed", "true")
			w.WriteHeader(e.status)
			_, _ = w.Write(e.body)
			return
		}
	}

	ans := s.route(r.Method, r.URL.Path, params)
	if r.Method == http.MethodPost && key != "" && ans.status != http.StatusTooManyRequests {
		s.idem[key] = &idemEntry{method: r.Method, path: r.URL.Path, params: canon, status: ans.status,
			body: ans.body, at: s.now()}
	}
	if fault != nil {
		// Applied; the answer is what fails.
		rec.Status = fault.Status
		s.requests = append(s.requests, rec)
		if fault.Save && key != "" {
			body := errorBody(orDefault(fault.Type, "api_error"), fault.Code, orDefault(fault.Message,
				"An unknown error occurred"))
			s.idem[key] = &idemEntry{method: r.Method, path: r.URL.Path, params: canon, status: fault.Status,
				body: body, at: s.now()}
		}
		if fault.Drop {
			dropConnection(w)
			return
		}
		w.WriteHeader(fault.Status)
		_, _ = w.Write(errorBody(orDefault(fault.Type, "api_error"), fault.Code, orDefault(fault.Message,
			"An unknown error occurred")))
		return
	}
	rec.Status = ans.status
	s.requests = append(s.requests, rec)
	w.WriteHeader(ans.status)
	_, _ = w.Write(ans.body)
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// dropConnection closes the connection without an answer.
func dropConnection(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		panic("stripetest: cannot drop a connection the server does not let go of")
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	if buf != nil {
		_ = buf.Flush()
	}
	_ = conn.Close()
}

func (s *Server) takeFault(method, path string) *Fault {
	for i, f := range s.faults {
		if (f.Method == "" || f.Method == method) && strings.HasPrefix(path, f.Path) {
			f.Times--
			if f.Times <= 0 {
				s.faults = append(s.faults[:i], s.faults[i+1:]...)
			}
			if f.Status == 0 {
				f.Status = http.StatusInternalServerError
			}
			return f
		}
	}
	return nil
}

var (
	customerPath = regexp.MustCompile(`^/v1/customers/([A-Za-z0-9_]+)$`)
	decimalValue = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)
)

func (s *Server) route(method, path string, p url.Values) answer {
	switch {
	case method == http.MethodPost && path == "/v1/customers":
		return s.createCustomer(p)
	case method == http.MethodGet && path == "/v1/customers/search":
		return s.searchCustomers(p)
	case customerPath.MatchString(path):
		id := customerPath.FindStringSubmatch(path)[1]
		c, ok := s.customers[id]
		if !ok {
			return missing("customer", id)
		}
		switch method {
		case http.MethodGet:
			if c.Deleted {
				return answer{http.StatusOK, jsonBody(map[string]any{"id": c.ID, "object": "customer", "deleted": true})}
			}
			return answer{http.StatusOK, jsonBody(c)}
		case http.MethodPost:
			if c.Deleted {
				return missing("customer", id)
			}
			for k, v := range p {
				if m := metaKey(k); m != "" {
					c.Metadata[m] = v[0]
				}
			}
			return answer{http.StatusOK, jsonBody(c)}
		}
	case method == http.MethodPost && path == "/v1/billing/meter_events":
		return s.createMeterEvent(p)
	case method == http.MethodPost && path == "/v1/invoiceitems":
		return s.createInvoiceItem(p)
	case method == http.MethodGet && path == "/v1/invoiceitems":
		return s.listInvoiceItems(p)
	case method == http.MethodGet && path == "/v1/invoices":
		return s.listInvoices(p)
	case method == http.MethodGet && path == "/v1/subscriptions":
		return s.listSubscriptions(p)
	case method == http.MethodPost && path == "/v1/checkout/sessions":
		return s.createCheckout(p)
	case method == http.MethodPost && path == "/v1/billing_portal/sessions":
		return s.createPortal(p)
	}
	return answer{http.StatusNotFound, errorBody("invalid_request_error", "", "Unrecognized request URL ("+method+": "+
		path+").")}
}

func metaKey(k string) string {
	if strings.HasPrefix(k, "metadata[") && strings.HasSuffix(k, "]") {
		return k[len("metadata[") : len(k)-1]
	}
	return ""
}

func metadataOf(p url.Values) map[string]string {
	out := map[string]string{}
	for k, v := range p {
		if m := metaKey(k); m != "" && len(v) > 0 {
			out[m] = v[0]
		}
	}
	return out
}

func (s *Server) createCustomer(p url.Values) answer {
	c := s.addCustomerLocked(p.Get("name"), p.Get("email"), metadataOf(p))
	c.Description = p.Get("description")
	return answer{http.StatusOK, jsonBody(c)}
}

// searchCustomers understands the clauses the hub sends: metadata['k']:'v',
// joined by AND.
func (s *Server) searchCustomers(p url.Values) answer {
	if s.noSearch {
		return answer{http.StatusBadRequest, errorBody("invalid_request_error", "", "Search is not available")}
	}
	clause := regexp.MustCompile(`metadata\['([^']+)'\]:'((?:\\.|[^'\\])*)'`)
	want := map[string]string{}
	for _, m := range clause.FindAllStringSubmatch(p.Get("query"), -1) {
		want[m[1]] = strings.NewReplacer(`\'`, `'`, `\\`, `\`).Replace(m[2])
	}
	var data []*Customer
	for _, id := range s.custOrder {
		c := s.customers[id]
		if c.Deleted {
			continue
		}
		ok := len(want) > 0
		for k, v := range want {
			if c.Metadata[k] != v {
				ok = false
			}
		}
		if ok {
			data = append(data, c)
		}
	}
	return answer{http.StatusOK, jsonBody(map[string]any{"object": "search_result", "data": data, "has_more": false,
		"url": "/v1/customers/search"})}
}

func (s *Server) liveCustomer(id string) (*Customer, *answer) {
	c, ok := s.customers[id]
	if !ok || c.Deleted {
		a := missing("customer", id)
		return nil, &a
	}
	return c, nil
}

func (s *Server) createMeterEvent(p url.Values) answer {
	name := p.Get("event_name")
	if name == "" {
		return invalid("Missing required param: event_name.")
	}
	if s.meters != nil && !s.meters[name] {
		return invalid("No active meter was found for event name " + name + ".")
	}
	cust := p.Get("payload[stripe_customer_id]")
	if _, bad := s.liveCustomer(cust); bad != nil {
		return invalid("No customer found with stripe_customer_id " + cust + ".")
	}
	value := p.Get("payload[value]")
	if !decimalValue.MatchString(value) || significantDigits(value) > 15 {
		return invalid("Meter event value " + value + " is not a number of at most 15 significant digits.")
	}
	now := s.now()
	ts := now.Unix()
	if v := p.Get("timestamp"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return invalid("Invalid timestamp.")
		}
		ts = n
	}
	if ts < now.Add(-35*24*time.Hour).Unix() || ts > now.Add(5*time.Minute).Unix() {
		return invalid("Timestamp must be within the past 35 calendar days or up to 5 minutes in the future.")
	}
	id := p.Get("identifier")
	if id == "" {
		id = "mev_" + randHex(8)
	}
	// Stripe keeps identifiers "at least 24 hours"; the fake keeps them a
	// little longer than idempotency keys, so a key forgotten while its
	// identifier is not can be tested.
	for k, at := range s.identifiers {
		if now.Sub(at) > IdentifierWindow {
			delete(s.identifiers, k)
		}
	}
	if _, dup := s.identifiers[id]; dup {
		return answer{http.StatusBadRequest, errorBody("invalid_request_error", "duplicate_meter_event",
			"A meter event with identifier "+id+" already exists.")}
	}
	s.identifiers[id] = now
	payload := map[string]string{}
	for k, v := range p {
		if strings.HasPrefix(k, "payload[") && strings.HasSuffix(k, "]") {
			payload[k[len("payload["):len(k)-1]] = v[0]
		}
	}
	ev := MeterEvent{Object: "billing.meter_event", EventName: name, Identifier: id, Timestamp: ts,
		Created: now.Unix(), Payload: payload}
	s.meterEvents = append(s.meterEvents, ev)
	return answer{http.StatusOK, jsonBody(ev)}
}

func significantDigits(v string) int {
	v = strings.TrimLeft(strings.Replace(strings.TrimPrefix(v, "-"), ".", "", 1), "0")
	return len(v)
}

func (s *Server) createInvoiceItem(p url.Values) answer {
	c, bad := s.liveCustomer(p.Get("customer"))
	if bad != nil {
		return *bad
	}
	amount, err := strconv.ParseInt(p.Get("amount"), 10, 64)
	if err != nil {
		return invalid("Invalid integer: " + p.Get("amount"))
	}
	cur := p.Get("currency")
	if len(cur) != 3 {
		return invalid("Missing required param: currency.")
	}
	if c.Currency != "" && c.Currency != cur {
		return invalid("You cannot combine currencies on a single customer. This customer has had a subscription, " +
			"coupon, or invoice item with currency " + c.Currency)
	}
	it := &InvoiceItem{ID: s.nextID("ii"), Object: "invoiceitem", Customer: c.ID, Amount: amount, Currency: cur,
		Description: p.Get("description"), Discountable: p.Get("discountable") != "false", Date: s.now().Unix(),
		Created: s.now().Unix(), Metadata: metadataOf(p), Period: map[string]int64{}}
	for _, k := range []string{"start", "end"} {
		if v := p.Get("period[" + k + "]"); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return invalid("Invalid period." + k)
			}
			it.Period[k] = n
		}
	}
	if it.Period["end"] < it.Period["start"] {
		return invalid("The period end must be greater than or equal to the start.")
	}
	s.items = append(s.items, it)
	return answer{http.StatusOK, jsonBody(it)}
}

// page cuts a newest-first list at starting_after and limit.
func page[T any](all []T, idOf func(T) string, p url.Values) ([]T, bool) {
	limit := 10
	if v, err := strconv.Atoi(p.Get("limit")); err == nil && v > 0 {
		limit = v
	}
	if limit > 100 {
		limit = 100
	}
	start := 0
	if after := p.Get("starting_after"); after != "" {
		for i, x := range all {
			if idOf(x) == after {
				start = i + 1
			}
		}
	}
	if start > len(all) {
		start = len(all)
	}
	rest := all[start:]
	if len(rest) > limit {
		return rest[:limit], true
	}
	return rest, false
}

func (s *Server) listInvoiceItems(p url.Values) answer {
	var gte int64
	if v := p.Get("created[gte]"); v != "" {
		gte, _ = strconv.ParseInt(v, 10, 64)
	}
	var all []*InvoiceItem
	for i := len(s.items) - 1; i >= 0; i-- {
		it := s.items[i]
		if c := p.Get("customer"); c != "" && it.Customer != c {
			continue
		}
		if it.Created < gte {
			continue
		}
		all = append(all, it)
	}
	data, more := page(all, func(it *InvoiceItem) string { return it.ID }, p)
	if data == nil {
		data = []*InvoiceItem{}
	}
	return answer{http.StatusOK, jsonBody(map[string]any{"object": "list", "data": data, "has_more": more,
		"url": "/v1/invoiceitems"})}
}

func (s *Server) listInvoices(p url.Values) answer {
	var all []*Invoice
	for i := len(s.invoices) - 1; i >= 0; i-- {
		if c := p.Get("customer"); c == "" || s.invoices[i].Customer == c {
			all = append(all, s.invoices[i])
		}
	}
	data, more := page(all, func(in *Invoice) string { return in.ID }, p)
	if data == nil {
		data = []*Invoice{}
	}
	return answer{http.StatusOK, jsonBody(map[string]any{"object": "list", "data": data, "has_more": more,
		"url": "/v1/invoices"})}
}

func (s *Server) listSubscriptions(p url.Values) answer {
	cust := p.Get("customer")
	if cust != "" {
		if _, bad := s.liveCustomer(cust); bad != nil {
			return *bad
		}
	}
	status := p.Get("status")
	var all []*Subscription
	for i := len(s.subOrder) - 1; i >= 0; i-- {
		sub := s.subs[s.subOrder[i]]
		if cust != "" && sub.Customer != cust {
			continue
		}
		switch status {
		case "all":
		case "":
			if sub.Status == "canceled" || sub.Status == "incomplete_expired" {
				continue
			}
		default:
			if sub.Status != status {
				continue
			}
		}
		all = append(all, sub)
	}
	data, more := page(all, func(sub *Subscription) string { return sub.ID }, p)
	if data == nil {
		data = []*Subscription{}
	}
	return answer{http.StatusOK, jsonBody(map[string]any{"object": "list", "data": data, "has_more": more,
		"url": "/v1/subscriptions"})}
}

func (s *Server) createCheckout(p url.Values) answer {
	if p.Get("mode") != "subscription" && p.Get("mode") != "setup" && p.Get("mode") != "payment" {
		return invalid("Invalid mode.")
	}
	c, bad := s.liveCustomer(p.Get("customer"))
	if bad != nil {
		return *bad
	}
	if p.Get("mode") == "subscription" && p.Get("line_items[0][price]") == "" {
		return invalid("Missing required param: line_items.")
	}
	if p.Get("success_url") == "" {
		return invalid("Missing required param: success_url.")
	}
	id := "cs_test_" + randHex(12)
	sess := Session{ID: id, Object: "checkout.session", URL: "https://checkout.stripe.test/c/pay/" + id,
		Customer: c.ID, Params: p}
	s.sessions = append(s.sessions, sess)
	return answer{http.StatusOK, jsonBody(map[string]any{"id": id, "object": "checkout.session", "url": sess.URL,
		"customer": c.ID, "mode": p.Get("mode"), "status": "open",
		"expires_at": s.now().Add(24 * time.Hour).Unix()})}
}

func (s *Server) createPortal(p url.Values) answer {
	c, bad := s.liveCustomer(p.Get("customer"))
	if bad != nil {
		return *bad
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<40))
	id := "bps_" + strconv.FormatInt(n.Int64(), 36)
	sess := Session{ID: id, Object: "billing_portal.session", URL: "https://billing.stripe.test/p/session/test_" +
		randHex(12), Customer: c.ID, Params: p}
	s.sessions = append(s.sessions, sess)
	return answer{http.StatusOK, jsonBody(map[string]any{"id": id, "object": "billing_portal.session",
		"url": sess.URL, "customer": c.ID, "return_url": p.Get("return_url")})}
}

// SortedKeys is a helper for tests printing parameters.
func SortedKeys(v url.Values) []string {
	out := make([]string, 0, len(v))
	for k := range v {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
