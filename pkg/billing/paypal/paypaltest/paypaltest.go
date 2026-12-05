// Package paypaltest is a fake of the parts of PayPal's REST API the hub calls,
// for tests (Task 20529).
//
// It is shaped after PayPal's documented requests and answers — OAuth client
// credentials with Basic authentication, JSON bodies, the {name, message,
// debug_id, details} error envelope, Invoicing v2's drafts, sending and
// search, Subscriptions v1, and webhook deliveries signed with
// SHA256withRSA over "transmission id|transmission time|webhook id|CRC32" —
// and it keeps the behaviour the hub's billing depends on:
//
//   - Access tokens expire: after the lifetime they are issued with, on the
//     fake's clock, or at once with ExpireTokens; a request with an expired
//     one is refused 401 before it runs.
//   - An invoice number is taken once: a second draft under it is refused
//     DUPLICATE_INVOICE_NUMBER, however long after the first.
//   - A POST's PayPal-Request-Id is remembered with the request and its
//     answer: the same request again is answered from memory, another under
//     the same ID refused. A request refused before it ran is not
//     remembered.
//   - Search finds an invoice only once it is indexed: SetSearchLag makes
//     a new invoice invisible to search for a while, as a search index can.
//   - Faults. Inject makes the next requests matching a method and path
//     fail: before they run, or after they were applied, with an answer or
//     with the connection dropped — the last being a response lost on the
//     way back.
//   - Notifications. Events shaped as PayPal's, signed with the fake's key
//     for a webhook ID, its certificate served on the fake's own host, and
//     verified by its verify-webhook-signature endpoint.
//
// Everything is in memory and serialised by one lock; the clock is the
// server's own, settable.
package paypaltest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash/crc32"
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

	"github.com/blechschmidt/cloop/pkg/billing/paypal"
)

// CertName is the name the fake's signing certificate is issued to.
const CertName = "messageverificationcerts.paypal.test"

// Money is PayPal's amount.
type Money struct {
	CurrencyCode string `json:"currency_code"`
	Value        string `json:"value"`
}

// Item is an invoice's item.
type Item struct {
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	Quantity      string `json:"quantity"`
	UnitAmount    Money  `json:"unit_amount"`
	UnitOfMeasure string `json:"unit_of_measure,omitempty"`
}

// PaymentTerm is an invoice's payment term.
type PaymentTerm struct {
	TermType string `json:"term_type,omitempty"`
	DueDate  string `json:"due_date,omitempty"`
}

// Metadata is what PayPal records of an invoice.
type Metadata struct {
	CreateTime       string `json:"create_time,omitempty"`
	RecipientViewURL string `json:"recipient_view_url,omitempty"`
	InvoicerViewURL  string `json:"invoicer_view_url,omitempty"`
}

// Detail is an invoice's detail.
type Detail struct {
	InvoiceNumber string      `json:"invoice_number,omitempty"`
	Reference     string      `json:"reference,omitempty"`
	InvoiceDate   string      `json:"invoice_date,omitempty"`
	CurrencyCode  string      `json:"currency_code"`
	Note          string      `json:"note,omitempty"`
	Memo          string      `json:"memo,omitempty"`
	PaymentTerm   PaymentTerm `json:"payment_term"`
	Metadata      Metadata    `json:"metadata"`
}

// Recipient is an invoice's recipient.
type Recipient struct {
	BillingInfo struct {
		EmailAddress string `json:"email_address,omitempty"`
		BusinessName string `json:"business_name,omitempty"`
	} `json:"billing_info"`
}

// Payments is what was paid of an invoice.
type Payments struct {
	PaidAmount Money `json:"paid_amount"`
}

// Invoice is a fake invoice.
type Invoice struct {
	ID                string      `json:"id"`
	Status            string      `json:"status"`
	Detail            Detail      `json:"detail"`
	PrimaryRecipients []Recipient `json:"primary_recipients,omitempty"`
	Items             []Item      `json:"items,omitempty"`
	Amount            Money       `json:"amount"`
	DueAmount         *Money      `json:"due_amount,omitempty"`
	Payments          *Payments   `json:"payments,omitempty"`
	// Discount is the invoice-level discount, in minor units.
	Discount int64 `json:"-"`
	// SentTimes counts the sends that sent it.
	SentTimes int       `json:"-"`
	created   time.Time `json:"-"`
}

// Subscription is a fake subscription.
type Subscription struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	PlanID      string `json:"plan_id"`
	CustomID    string `json:"custom_id,omitempty"`
	CreateTime  string `json:"create_time"`
	BillingInfo struct {
		OutstandingBalance  Money `json:"outstanding_balance"`
		FailedPaymentsCount int   `json:"failed_payments_count"`
	} `json:"billing_info"`
	Links     []Link            `json:"links"`
	ReturnURL string            `json:"-"`
	Context   map[string]string `json:"-"`
}

// Link is a HATEOAS link.
type Link struct {
	Href   string `json:"href"`
	Rel    string `json:"rel"`
	Method string `json:"method"`
}

// Request is one request the fake answered.
type Request struct {
	Method    string
	Path      string
	RequestID string
	Status    int
	Replayed  bool
	Body      string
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
	// answered with Name, Issue and Message.
	Drop    bool
	Status  int
	Name    string
	Issue   string
	Message string
	// RetryAfter, when set, is sent as the Retry-After header.
	RetryAfter int
}

type idemEntry struct {
	method, path, body string
	status             int
	answer             []byte
	at                 time.Time
}

// Server is the fake.
type Server struct {
	// ClientID and ClientSecret are the REST app's credentials the fake
	// takes; WebhookID the hub's webhook, which deliveries are signed for.
	ClientID     string
	ClientSecret string
	WebhookID    string

	srv *httptest.Server

	mu            sync.Mutex
	now           func() time.Time
	seq           int
	tokenTTL      time.Duration
	tokens        map[string]time.Time
	tokenRequests int
	invoices      map[string]*Invoice
	invOrder      []string
	subs          map[string]*Subscription
	plans         map[string]bool
	reqIDs        map[string]*idemEntry
	requests      []Request
	faults        []*Fault
	searchLag     time.Duration
	verifyCalls   int
	certFetches   int
	strictSend    bool

	caCert   *x509.Certificate
	caPEM    []byte
	leafKey  *rsa.PrivateKey
	chainPEM []byte
	certID   string
	// certBase is where CertURL says the certificate is.
	certBase string
}

// New starts a fake on a TLS listener; a test's Cleanup stops it.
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
	// CertHost, when set, is the host the deliveries name for the signing
	// certificate, in place of the fake's own: PayPal's, such as
	// api.sandbox.paypal.com, which is the only host the hub takes a
	// certificate URL on. Nothing can fetch the certificate there, so it is
	// for a hub that verifies by PayPal's API, which takes the URL as a name.
	CertHost string
}

// NewWith starts a fake as o says; a test's Cleanup stops it.
func NewWith(t testing.TB, o Options) *Server {
	t.Helper()
	s := &Server{ClientID: "A" + randHex(20), ClientSecret: "E" + randHex(30), WebhookID: strings.ToUpper(randHex(12)),
		now: time.Now, tokenTTL: 9 * time.Hour, tokens: map[string]time.Time{}, invoices: map[string]*Invoice{},
		subs: map[string]*Subscription{}, plans: map[string]bool{}, reqIDs: map[string]*idemEntry{},
		certID: "CERT-" + randHex(8)}
	if err := s.makeCerts(); err != nil {
		t.Fatal(err)
	}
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
	t.Cleanup(s.srv.Close)
	s.certBase = s.srv.URL
	if h := strings.TrimSpace(o.CertHost); h != "" {
		s.certBase = "https://" + h
	}
	return s
}

// URL is the fake's base URL, the provider's api_base.
func (s *Server) URL() string { return s.srv.URL }

// Host is the fake's host and port, a local verification's certificate
// host.
func (s *Server) Host() string {
	u, _ := url.Parse(s.srv.URL)
	return u.Host
}

// Client is an HTTP client that trusts the fake's TLS certificate.
func (s *Server) Client() *http.Client { return s.srv.Client() }

// CertURL is where the fake serves its signing certificate.
func (s *Server) CertURL() string { return s.certBase + paypal.CertPath + s.certID }

// CertRoots is the pool the fake's signing certificate chains to.
func (s *Server) CertRoots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(s.caCert)
	return p
}

// SetNow sets the fake's clock.
func (s *Server) SetNow(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

// SetTokenTTL sets the lifetime of the tokens the fake issues from now on.
func (s *Server) SetTokenTTL(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenTTL = d
}

// ExpireTokens ends every token issued: the next request with one is refused.
func (s *Server) ExpireTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = map[string]time.Time{}
}

// TokenRequests counts the tokens issued.
func (s *Server) TokenRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenRequests
}

// SetClientSecret changes the client secret the fake takes, as rotating the
// REST app's secret at PayPal does.
func (s *Server) SetClientSecret(secret string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ClientSecret = secret
}

// SetSearchLag makes an invoice invisible to search for d after it is made.
func (s *Server) SetSearchLag(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.searchLag = d
}

// SetStrictSend makes a send of an invoice that is not a draft fail, as a
// stricter PayPal than its documentation would.
func (s *Server) SetStrictSend(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.strictSend = on
}

// AddPlan makes a plan known; a subscription to another is refused.
func (s *Server) AddPlan(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.plans[id] = true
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

func (s *Server) nextInvoiceID() string {
	s.seq++
	h := strings.ToUpper(fmt.Sprintf("%016X", s.seq))
	return "INV2-" + h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16]
}

func (s *Server) nextSubscriptionID() string {
	s.seq++
	return fmt.Sprintf("I-FK%010d", s.seq)
}

// ── inspection ──────────────────────────────────────────────────────────────

// Invoices returns the invoices, in order of creation.
func (s *Server) Invoices() []Invoice {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Invoice, 0, len(s.invOrder))
	for _, id := range s.invOrder {
		out = append(out, *s.invoices[id])
	}
	return out
}

// Invoice returns the invoice id.
func (s *Server) Invoice(id string) (Invoice, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inv, ok := s.invoices[id]
	if !ok {
		return Invoice{}, false
	}
	return *inv, true
}

// Subscription returns the subscription id.
func (s *Server) Subscription(id string) (Subscription, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub, ok := s.subs[id]
	if !ok {
		return Subscription{}, false
	}
	return *sub, true
}

// Requests returns every request answered, in order.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

// Count returns how many requests of method to path the fake answered.
func (s *Server) Count(method, path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.requests {
		if r.Method == method && strings.HasPrefix(r.Path, path) {
			n++
		}
	}
	return n
}

// Replays counts the requests answered from a request ID's memory.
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

// VerifyCalls counts the verify-webhook-signature requests answered;
// CertFetches the fetches of the signing certificate.
func (s *Server) VerifyCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verifyCalls
}

// CertFetches counts the signing certificate's fetches.
func (s *Server) CertFetches() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.certFetches
}

// ── state the tests set ─────────────────────────────────────────────────────

// PayInvoice records the invoice paid in full.
func (s *Server) PayInvoice(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if inv, ok := s.invoices[id]; ok {
		inv.Status = "PAID"
		inv.Payments = &Payments{PaidAmount: inv.Amount}
		zero := Money{CurrencyCode: inv.Amount.CurrencyCode, Value: formatMinor(0, inv.Amount.CurrencyCode)}
		inv.DueAmount = &zero
	}
}

// CancelInvoice cancels a sent invoice, as its merchant can.
func (s *Server) CancelInvoice(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if inv, ok := s.invoices[id]; ok {
		inv.Status = "CANCELLED"
	}
}

// DeleteInvoice deletes a draft, as its merchant can: its number is free
// again.
func (s *Server) DeleteInvoice(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.invoices, id)
	for i, v := range s.invOrder {
		if v == id {
			s.invOrder = append(s.invOrder[:i], s.invOrder[i+1:]...)
			break
		}
	}
}

// AddInvoice makes an invoice directly, as one made in PayPal's dashboard,
// and returns its ID.
func (s *Server) AddInvoice(number, reference, currency, status string, totalMinor int64, date, due time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := strings.ToUpper(currency)
	inv := &Invoice{ID: s.nextInvoiceID(), Status: status, created: s.now(),
		Detail: Detail{InvoiceNumber: number, Reference: reference, CurrencyCode: cur,
			InvoiceDate: date.UTC().Format("2006-01-02"),
			PaymentTerm: PaymentTerm{TermType: "DUE_ON_DATE_SPECIFIED", DueDate: due.UTC().Format("2006-01-02")},
			Metadata:    Metadata{CreateTime: s.now().UTC().Format(time.RFC3339)}},
		Amount: Money{CurrencyCode: cur, Value: formatMinor(totalMinor, cur)}}
	due0 := inv.Amount
	inv.DueAmount = &due0
	s.invoices[inv.ID] = inv
	s.invOrder = append(s.invOrder, inv.ID)
	return inv.ID
}

// SetSubscriptionStatus moves a subscription to status.
func (s *Server) SetSubscriptionStatus(id, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sub, ok := s.subs[id]; ok {
		sub.Status = status
	}
}

// FailPayments records failed payments of a subscription.
func (s *Server) FailPayments(id string, n int, outstandingMinor int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sub, ok := s.subs[id]; ok {
		sub.BillingInfo.FailedPaymentsCount = n
		sub.BillingInfo.OutstandingBalance = Money{CurrencyCode: "USD", Value: formatMinor(outstandingMinor, "USD")}
	}
}

// AddSubscription makes a subscription directly and returns its ID.
func (s *Server) AddSubscription(planID, customID, status string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub := &Subscription{ID: s.nextSubscriptionID(), Status: status, PlanID: planID, CustomID: customID,
		CreateTime: s.now().UTC().Format(time.RFC3339)}
	sub.BillingInfo.OutstandingBalance = Money{CurrencyCode: "USD", Value: "0.00"}
	s.subs[sub.ID] = sub
	return sub.ID
}

// ── money ───────────────────────────────────────────────────────────────────

func exponent(currency string) int {
	switch strings.ToUpper(currency) {
	case "JPY", "HUF", "TWD":
		return 0
	}
	return 2
}

var amountRE = regexp.MustCompile(`^\d{1,10}(\.\d{1,2})?$`)

// parseMinor reads a non-negative amount of currency into minor units.
func parseMinor(v, currency string) (int64, bool) {
	if !amountRE.MatchString(v) {
		return 0, false
	}
	whole, frac, _ := strings.Cut(v, ".")
	exp := exponent(currency)
	if len(frac) > exp {
		return 0, false
	}
	for len(frac) < exp {
		frac += "0"
	}
	n, err := strconv.ParseInt(whole+frac, 10, 64)
	return n, err == nil
}

func formatMinor(minor int64, currency string) string {
	exp := exponent(currency)
	s := strconv.FormatInt(minor, 10)
	if exp == 0 {
		return s
	}
	for len(s) <= exp {
		s = "0" + s
	}
	return s[:len(s)-exp] + "." + s[len(s)-exp:]
}

var quantityRE = regexp.MustCompile(`^\d+(\.\d{1,5})?$`)

// ── signing ─────────────────────────────────────────────────────────────────

func (s *Server) makeCerts() error {
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	// Valid from long before any clock a test pins to, not from a day before
	// the real one: a test whose clock is fixed in the past verifies the chain
	// at that instant, and a certificate starting yesterday would have made it
	// fail as soon as the calendar passed the pinned day.
	now := time.Now()
	notBefore := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "paypaltest root"},
		NotBefore: notBefore, NotAfter: now.Add(10 * 365 * 24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	if s.caCert, err = x509.ParseCertificate(caDER); err != nil {
		return err
	}
	if s.leafKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: CertName,
		Organization: []string{"PayPal fake"}}, NotBefore: notBefore,
		NotAfter: now.Add(5 * 365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, s.caCert, &s.leafKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	s.chainPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	s.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return nil
}

// message is what PayPal signs for a delivery.
func message(transmissionID, transmissionTime, webhookID string, body []byte) string {
	return transmissionID + "|" + transmissionTime + "|" + webhookID + "|" +
		strconv.FormatUint(uint64(crc32.ChecksumIEEE(body)), 10)
}

// Sign returns the headers PayPal sends with body delivered to webhookID at
// at, signed with the fake's key.
func (s *Server) Sign(body []byte, webhookID string, at time.Time) http.Header {
	id := randHex(4) + "-" + randHex(2) + "-" + randHex(2) + "-" + randHex(2) + "-" + randHex(6)
	ts := at.UTC().Format(time.RFC3339)
	sum := sha256.Sum256([]byte(message(id, ts, webhookID, body)))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.leafKey, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	h := http.Header{}
	h.Set(paypal.HeaderTransmissionID, id)
	h.Set(paypal.HeaderTransmissionTime, ts)
	h.Set(paypal.HeaderTransmissionSig, base64.StdEncoding.EncodeToString(sig))
	h.Set(paypal.HeaderCertURL, s.CertURL())
	h.Set(paypal.HeaderAuthAlgo, paypal.AuthAlgo)
	h.Set("Content-Type", "application/json")
	return h
}

// Delivery is an event and the headers it is delivered with, to the fake's
// webhook ID, at the fake's time.
func (s *Server) Delivery(ev Event) ([]byte, http.Header) {
	body := ev.Body()
	s.mu.Lock()
	now := s.now()
	s.mu.Unlock()
	return body, s.Sign(body, s.WebhookID, now)
}

// Event is a PayPal event.
type Event struct {
	ID              string          `json:"id"`
	EventVersion    string          `json:"event_version"`
	CreateTime      string          `json:"create_time"`
	ResourceType    string          `json:"resource_type"`
	ResourceVersion string          `json:"resource_version,omitempty"`
	Type            string          `json:"event_type"`
	Summary         string          `json:"summary"`
	Resource        json.RawMessage `json:"resource"`
	Links           []Link          `json:"links"`
}

// Body is the event as PayPal delivers it.
func (e Event) Body() []byte {
	b, _ := json.Marshal(e)
	return b
}

func (s *Server) event(eventType, resourceType string, resource any) Event {
	raw, _ := json.Marshal(resource)
	s.mu.Lock()
	now := s.now()
	s.mu.Unlock()
	id := "WH-" + strings.ToUpper(randHex(8)) + "-" + strings.ToUpper(randHex(8))
	return Event{ID: id, EventVersion: "1.0", CreateTime: now.UTC().Format(time.RFC3339), ResourceType: resourceType,
		ResourceVersion: "2.0", Type: eventType, Summary: eventType, Resource: raw,
		Links: []Link{{Href: s.srv.URL + "/v1/notifications/webhooks-events/" + id, Rel: "self", Method: "GET"}}}
}

// InvoiceEvent is an invoicing event about the invoice id as it stands,
// wrapped as {"invoice": …} when wrap is set.
func (s *Server) InvoiceEvent(eventType, id string, wrap bool) Event {
	inv, _ := s.Invoice(id)
	var resource any = inv
	if wrap {
		resource = map[string]any{"invoice": inv}
	}
	return s.event(eventType, "invoices", resource)
}

// SubscriptionEvent is a subscriptions event about the subscription id as it
// stands.
func (s *Server) SubscriptionEvent(eventType, id string) Event {
	sub, _ := s.Subscription(id)
	return s.event(eventType, "subscription", sub)
}

// ── serving ─────────────────────────────────────────────────────────────────

type answer struct {
	status int
	body   []byte
}

func jsonAnswer(status int, v any) answer {
	b, _ := json.Marshal(v)
	return answer{status, b}
}

func errorAnswer(status int, name, issue, message string) answer {
	body := map[string]any{"name": name, "message": message, "debug_id": randHex(6)}
	if issue != "" {
		body["details"] = []map[string]string{{"issue": issue, "description": message}}
	}
	return jsonAnswer(status, body)
}

var invoicePath = regexp.MustCompile(`^/v2/invoicing/invoices/([A-Z0-9-]+)(/send)?$`)
var subscriptionPath = regexp.MustCompile(`^/v1/billing/subscriptions/([A-Z0-9-]+)$`)

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<22))
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := Request{Method: r.Method, Path: r.URL.Path, RequestID: r.Header.Get("PayPal-Request-Id"), Body: string(raw)}
	w.Header().Set("Paypal-Debug-Id", randHex(6))
	w.Header().Set("Content-Type", "application/json")
	finish := func(a answer) {
		rec.Status = a.status
		s.requests = append(s.requests, rec)
		w.WriteHeader(a.status)
		_, _ = w.Write(a.body)
	}

	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/oauth2/token":
		finish(s.token(r, raw))
		return
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, paypal.CertPath):
		// The certificate is public: no token.
		s.certFetches++
		if strings.TrimPrefix(r.URL.Path, paypal.CertPath) != s.certID {
			finish(errorAnswer(http.StatusNotFound, "RESOURCE_NOT_FOUND", "INVALID_RESOURCE_ID", "No such certificate."))
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		finish(answer{http.StatusOK, append(append([]byte{}, s.chainPEM...), s.caPEM...)})
		return
	}

	if a, ok := s.authorized(r); !ok {
		finish(a)
		return
	}
	// A fault that fails a request before it runs fails it before the
	// request ID's memory is consulted too: the request never reached
	// PayPal.
	fault := s.takeFault(r.Method, r.URL.Path)
	if fault != nil && !fault.After {
		s.fail(w, fault, &rec)
		return
	}
	key := rec.RequestID
	if r.Method == http.MethodPost && key != "" {
		for k, e := range s.reqIDs {
			if s.now().Sub(e.at) > 72*time.Hour {
				delete(s.reqIDs, k)
			}
		}
		if e, ok := s.reqIDs[key]; ok {
			if e.method != r.Method || e.path != r.URL.Path || e.body != string(raw) {
				finish(errorAnswer(http.StatusUnprocessableEntity, "UNPROCESSABLE_ENTITY", "DUPLICATE_REQUEST_ID",
					"The PayPal-Request-Id was used for another request."))
				return
			}
			rec.Replayed = true
			finish(answer{e.status, e.answer})
			return
		}
	}
	ans := s.route(r, raw)
	if r.Method == http.MethodPost && key != "" && ans.status < 500 && ans.status != http.StatusTooManyRequests {
		s.reqIDs[key] = &idemEntry{method: r.Method, path: r.URL.Path, body: string(raw), status: ans.status,
			answer: ans.body, at: s.now()}
	}
	if fault != nil {
		s.fail(w, fault, &rec)
		return
	}
	finish(ans)
}

// fail answers a request with fault.
func (s *Server) fail(w http.ResponseWriter, f *Fault, rec *Request) {
	rec.Status = f.Status
	s.requests = append(s.requests, *rec)
	if f.Drop {
		dropConnection(w)
		return
	}
	if f.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(f.RetryAfter))
	}
	name := f.Name
	if name == "" {
		name = "INTERNAL_SERVICE_ERROR"
	}
	msg := f.Message
	if msg == "" {
		msg = "An internal service error has occurred."
	}
	a := errorAnswer(f.Status, name, f.Issue, msg)
	w.WriteHeader(a.status)
	_, _ = w.Write(a.body)
}

// dropConnection closes the connection without an answer.
func dropConnection(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		panic("paypaltest: cannot drop a connection the server does not let go of")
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
			return f
		}
	}
	return nil
}

// token answers a token request.
func (s *Server) token(r *http.Request, raw []byte) answer {
	id, secret, ok := r.BasicAuth()
	if !ok || subtle.ConstantTimeCompare([]byte(id), []byte(s.ClientID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(secret), []byte(s.ClientSecret)) != 1 {
		return jsonAnswer(http.StatusUnauthorized, map[string]string{"error": "invalid_client",
			"error_description": "Client Authentication failed"})
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil || form.Get("grant_type") != "client_credentials" {
		return jsonAnswer(http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type",
			"error_description": "Grant Type is NULL"})
	}
	if fault := s.takeFault(r.Method, r.URL.Path); fault != nil {
		return errorAnswer(orStatus(fault.Status), "INTERNAL_SERVICE_ERROR", "", "token fault")
	}
	tok := "A21AA" + randHex(40)
	s.tokens[tok] = s.now().Add(s.tokenTTL)
	s.tokenRequests++
	return jsonAnswer(http.StatusOK, map[string]any{"scope": "https://uri.paypal.com/services/invoicing",
		"access_token": tok, "token_type": "Bearer", "app_id": "APP-80W284485P519543T",
		"expires_in": int64(s.tokenTTL / time.Second), "nonce": s.now().UTC().Format(time.RFC3339) + randHex(8)})
}

func orStatus(n int) int {
	if n == 0 {
		return http.StatusInternalServerError
	}
	return n
}

// authorized checks a request's bearer token.
func (s *Server) authorized(r *http.Request) (answer, bool) {
	auth := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || tok == "" {
		return errorAnswer(http.StatusUnauthorized, "AUTHENTICATION_FAILURE", "",
			"Authentication failed due to invalid authentication credentials or a missing Authorization header."), false
	}
	exp, known := s.tokens[tok]
	if !known || !s.now().Before(exp) {
		delete(s.tokens, tok)
		return jsonAnswer(http.StatusUnauthorized, map[string]string{"error": "invalid_token",
			"error_description": "Token signature verification failed"}), false
	}
	return answer{}, true
}

// route answers a request the fault and request ID did not.
func (s *Server) route(r *http.Request, raw []byte) answer {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/v2/invoicing/invoices":
		return s.createInvoice(r, raw)
	case r.Method == http.MethodPost && p == "/v2/invoicing/search-invoices":
		return s.searchInvoices(r, raw)
	case r.Method == http.MethodPost && p == "/v1/billing/subscriptions":
		return s.createSubscription(raw)
	case r.Method == http.MethodPost && p == "/v1/notifications/verify-webhook-signature":
		return s.verify(raw)
	}
	if m := invoicePath.FindStringSubmatch(p); m != nil {
		inv, ok := s.invoices[m[1]]
		if !ok {
			return errorAnswer(http.StatusNotFound, "RESOURCE_NOT_FOUND", "INVALID_RESOURCE_ID",
				"The requested resource ID was not found.")
		}
		switch {
		case r.Method == http.MethodGet && m[2] == "":
			return jsonAnswer(http.StatusOK, inv)
		case r.Method == http.MethodPost && m[2] == "/send":
			return s.send(inv)
		}
	}
	if m := subscriptionPath.FindStringSubmatch(p); m != nil && r.Method == http.MethodGet {
		sub, ok := s.subs[m[1]]
		if !ok {
			return errorAnswer(http.StatusNotFound, "RESOURCE_NOT_FOUND", "INVALID_RESOURCE_ID",
				"The specified resource does not exist.")
		}
		return jsonAnswer(http.StatusOK, sub)
	}
	return errorAnswer(http.StatusNotFound, "RESOURCE_NOT_FOUND", "", "No such route: "+r.Method+" "+p)
}

type invoiceRequest struct {
	Detail            Detail      `json:"detail"`
	PrimaryRecipients []Recipient `json:"primary_recipients"`
	Items             []Item      `json:"items"`
	Amount            *struct {
		Breakdown *struct {
			Discount *struct {
				InvoiceDiscount struct {
					Amount *Money `json:"amount"`
				} `json:"invoice_discount"`
			} `json:"discount"`
		} `json:"breakdown"`
	} `json:"amount"`
}

func invalid(field, issue, msg string) answer {
	return jsonAnswer(http.StatusUnprocessableEntity, map[string]any{"name": "UNPROCESSABLE_ENTITY",
		"message":  "The requested action could not be performed, semantically incorrect, or failed business validation.",
		"debug_id": randHex(6), "details": []map[string]string{{"field": field, "location": "body", "issue": issue,
			"description": msg}}})
}

func (s *Server) createInvoice(r *http.Request, raw []byte) answer {
	var req invoiceRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorAnswer(http.StatusBadRequest, "INVALID_REQUEST", "MALFORMED_REQUEST_JSON", err.Error())
	}
	d := req.Detail
	cur := d.CurrencyCode
	switch {
	case cur == "" || len(cur) != 3:
		return invalid("/detail/currency_code", "MISSING_REQUIRED_PARAMETER", "A currency code is required.")
	case len(d.InvoiceNumber) > 25:
		return invalid("/detail/invoice_number", "INVALID_STRING_LENGTH", "At most 25 characters.")
	case len(d.Reference) > 120:
		return invalid("/detail/reference", "INVALID_STRING_LENGTH", "At most 120 characters.")
	case len(d.Note) > 4000:
		return invalid("/detail/note", "INVALID_STRING_LENGTH", "At most 4000 characters.")
	case len(d.Memo) > 500:
		return invalid("/detail/memo", "INVALID_STRING_LENGTH", "At most 500 characters.")
	case len(req.Items) == 0 || len(req.Items) > 100:
		return invalid("/items", "INVALID_ARRAY_LENGTH", "An invoice has 1 to 100 items.")
	case len(req.PrimaryRecipients) == 0 || req.PrimaryRecipients[0].BillingInfo.EmailAddress == "":
		return invalid("/primary_recipients", "MISSING_REQUIRED_PARAMETER", "A recipient's email address is required.")
	}
	if d.InvoiceNumber != "" {
		for _, inv := range s.invoices {
			if inv.Detail.InvoiceNumber == d.InvoiceNumber {
				return invalid("/detail/invoice_number", "DUPLICATE_INVOICE_NUMBER", "Invoice number is a duplicate.")
			}
		}
	}
	var total int64
	for i, it := range req.Items {
		switch {
		case it.Name == "" || len(it.Name) > 200:
			return invalid(fmt.Sprintf("/items/%d/name", i), "INVALID_STRING_LENGTH", "1 to 200 characters.")
		case len(it.Description) > 1000:
			return invalid(fmt.Sprintf("/items/%d/description", i), "INVALID_STRING_LENGTH", "At most 1000 characters.")
		case !quantityRE.MatchString(it.Quantity):
			return invalid(fmt.Sprintf("/items/%d/quantity", i), "INVALID_PARAMETER_SYNTAX", "Not a quantity.")
		case it.UnitAmount.CurrencyCode != cur:
			return invalid(fmt.Sprintf("/items/%d/unit_amount/currency_code", i), "CURRENCY_MISMATCH",
				"The currency differs from the invoice's.")
		}
		unit, ok := parseMinor(it.UnitAmount.Value, cur)
		if !ok {
			return invalid(fmt.Sprintf("/items/%d/unit_amount/value", i), "INVALID_PARAMETER_SYNTAX", "Not an amount.")
		}
		q, _ := strconv.ParseFloat(it.Quantity, 64)
		total += int64(float64(unit)*q + 0.5)
	}
	var discount int64
	if a := req.Amount; a != nil && a.Breakdown != nil && a.Breakdown.Discount != nil &&
		a.Breakdown.Discount.InvoiceDiscount.Amount != nil {
		m := a.Breakdown.Discount.InvoiceDiscount.Amount
		v, ok := parseMinor(m.Value, cur)
		if !ok || m.CurrencyCode != cur || v > total {
			return invalid("/amount/breakdown/discount/invoice_discount/amount", "INVALID_PARAMETER_VALUE",
				"The discount is not an amount of the invoice's currency within its total.")
		}
		discount = v
	}
	now := s.now()
	inv := &Invoice{ID: s.nextInvoiceID(), Status: "DRAFT", Detail: d, PrimaryRecipients: req.PrimaryRecipients,
		Items: req.Items, Amount: Money{CurrencyCode: cur, Value: formatMinor(total-discount, cur)},
		Discount: discount, created: now}
	inv.Detail.Metadata = Metadata{CreateTime: now.UTC().Format(time.RFC3339),
		InvoicerViewURL: s.srv.URL + "/invoice/details/" + inv.ID}
	if inv.Detail.InvoiceDate == "" {
		inv.Detail.InvoiceDate = now.UTC().Format("2006-01-02")
	}
	s.invoices[inv.ID] = inv
	s.invOrder = append(s.invOrder, inv.ID)
	if strings.Contains(r.Header.Get("Prefer"), "return=representation") {
		return jsonAnswer(http.StatusCreated, inv)
	}
	return jsonAnswer(http.StatusCreated, Link{Href: s.srv.URL + "/v2/invoicing/invoices/" + inv.ID, Rel: "self",
		Method: "GET"})
}

func (s *Server) send(inv *Invoice) answer {
	link := Link{Href: s.srv.URL + "/v2/invoicing/invoices/" + inv.ID, Rel: "self", Method: "GET"}
	if inv.Status != "DRAFT" {
		if s.strictSend {
			return invalid("/status", "INVALID_INVOICE_STATUS", "The invoice is "+inv.Status+", not a draft.")
		}
		// "After you send an invoice, resending it has no effect."
		return jsonAnswer(http.StatusOK, link)
	}
	inv.Status = "SENT"
	inv.SentTimes++
	if days, ok := paypal.PaymentTerms[inv.Detail.PaymentTerm.TermType]; ok {
		if date, err := time.Parse("2006-01-02", inv.Detail.InvoiceDate); err == nil {
			inv.Detail.PaymentTerm.DueDate = date.AddDate(0, 0, days).Format("2006-01-02")
		}
	}
	inv.Detail.Metadata.RecipientViewURL = s.srv.URL + "/invoice/p/#" + inv.ID
	due := inv.Amount
	inv.DueAmount = &due
	return jsonAnswer(http.StatusOK, link)
}

type searchRequest struct {
	InvoiceNumber string   `json:"invoice_number"`
	Reference     string   `json:"reference"`
	Status        []string `json:"status"`
}

func (s *Server) searchInvoices(r *http.Request, raw []byte) answer {
	var q searchRequest
	if err := json.Unmarshal(raw, &q); err != nil {
		return errorAnswer(http.StatusBadRequest, "INVALID_REQUEST", "MALFORMED_REQUEST_JSON", err.Error())
	}
	if len(q.Status) > 5 {
		return invalid("/status", "INVALID_ARRAY_MAX_ITEMS", "At most 5 statuses.")
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 100 {
		return errorAnswer(http.StatusBadRequest, "INVALID_REQUEST", "INVALID_PARAMETER_VALUE", "page_size is at most 100.")
	}
	statuses := map[string]bool{}
	for _, st := range q.Status {
		statuses[st] = true
	}
	var hits []*Invoice
	now := s.now()
	for _, id := range s.invOrder {
		inv := s.invoices[id]
		if now.Sub(inv.created) < s.searchLag {
			continue // not indexed yet
		}
		if q.InvoiceNumber != "" && inv.Detail.InvoiceNumber != q.InvoiceNumber {
			continue
		}
		if q.Reference != "" && inv.Detail.Reference != q.Reference {
			continue
		}
		if len(statuses) > 0 && !statuses[inv.Status] {
			continue
		}
		hits = append(hits, inv)
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].created.After(hits[j].created) })
	total := len(hits)
	pages := (total + size - 1) / size
	from := (page - 1) * size
	var items []*Invoice
	if from < total {
		to := from + size
		if to > total {
			to = total
		}
		items = hits[from:to]
	}
	if items == nil {
		items = []*Invoice{}
	}
	return jsonAnswer(http.StatusOK, map[string]any{"total_items": total, "total_pages": pages, "items": items})
}

func (s *Server) createSubscription(raw []byte) answer {
	var req struct {
		PlanID             string            `json:"plan_id"`
		CustomID           string            `json:"custom_id"`
		ApplicationContext map[string]string `json:"application_context"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorAnswer(http.StatusBadRequest, "INVALID_REQUEST", "MALFORMED_REQUEST_JSON", err.Error())
	}
	switch {
	case !s.plans[req.PlanID]:
		return invalid("/plan_id", "RESOURCE_NOT_FOUND", "The plan does not exist.")
	case len(req.CustomID) > 127:
		return invalid("/custom_id", "INVALID_STRING_LENGTH", "At most 127 characters.")
	case req.ApplicationContext["return_url"] == "" || req.ApplicationContext["cancel_url"] == "":
		return invalid("/application_context", "MISSING_REQUIRED_PARAMETER", "return_url and cancel_url are required.")
	}
	sub := &Subscription{ID: s.nextSubscriptionID(), Status: "APPROVAL_PENDING", PlanID: req.PlanID,
		CustomID: req.CustomID, CreateTime: s.now().UTC().Format(time.RFC3339),
		ReturnURL: req.ApplicationContext["return_url"], Context: req.ApplicationContext}
	sub.BillingInfo.OutstandingBalance = Money{CurrencyCode: "USD", Value: "0.00"}
	sub.Links = []Link{
		{Href: s.srv.URL + "/webapps/billing/subscriptions?ba_token=BA-" + strings.ToUpper(randHex(8)), Rel: "approve",
			Method: "GET"},
		{Href: s.srv.URL + "/v1/billing/subscriptions/" + sub.ID, Rel: "self", Method: "GET"},
	}
	s.subs[sub.ID] = sub
	return jsonAnswer(http.StatusCreated, sub)
}

func (s *Server) verify(raw []byte) answer {
	s.verifyCalls++
	var req struct {
		AuthAlgo         string          `json:"auth_algo"`
		CertURL          string          `json:"cert_url"`
		TransmissionID   string          `json:"transmission_id"`
		TransmissionSig  string          `json:"transmission_sig"`
		TransmissionTime string          `json:"transmission_time"`
		WebhookID        string          `json:"webhook_id"`
		WebhookEvent     json.RawMessage `json:"webhook_event"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorAnswer(http.StatusBadRequest, "VALIDATION_ERROR", "MALFORMED_REQUEST_JSON", err.Error())
	}
	if req.AuthAlgo == "" || req.CertURL == "" || req.TransmissionID == "" || req.TransmissionSig == "" ||
		req.TransmissionTime == "" || req.WebhookID == "" || len(req.WebhookEvent) == 0 {
		return errorAnswer(http.StatusBadRequest, "VALIDATION_ERROR", "MISSING_REQUIRED_PARAMETER",
			"Invalid data provided")
	}
	status := "FAILURE"
	if req.AuthAlgo == paypal.AuthAlgo && req.CertURL == s.CertURL() {
		sig, err := base64.StdEncoding.DecodeString(req.TransmissionSig)
		sum := sha256.Sum256([]byte(message(req.TransmissionID, req.TransmissionTime, req.WebhookID,
			[]byte(req.WebhookEvent))))
		if err == nil && rsa.VerifyPKCS1v15(&s.leafKey.PublicKey, crypto.SHA256, sum[:], sig) == nil {
			status = "SUCCESS"
		}
	}
	return jsonAnswer(http.StatusOK, map[string]string{"verification_status": status})
}
