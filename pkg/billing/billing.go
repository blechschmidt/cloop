// Package billing reports customers' usage to a billing system and takes their
// account standing from it (Task 20528).
//
// A hub a provider runs for several customers records what each of them used
// in its usage ledger (pkg/metering), passes the cloud's bill for their
// dedicated nodes through to it (pkg/cloudcost), and holds their runs when a
// budget, their credit or their billing account says so (pkg/customerbudget).
// This package is how that usage reaches the invoices a billing system sends
// them, and how the billing system's word on an account — paid up, past due,
// canceled — reaches the hold:
//
//   - A customer is linked to an account at the billing system
//     (Provider.EnsureCustomer): one the hub creates, or one that exists.
//   - The cluster leader reports each linked customer's usage from the hourly
//     rollups, one meter event per customer, meter and hour
//     (Provider.ReportUsage), and invoices the cloud cost passed through to it
//     at cost, with any markup as an item of its own
//     (Provider.CreatePassThroughItems).
//   - The billing system notifies the hub of what happens to an account
//     (Provider.HandleWebhook); the hub reads the account's standing back
//     (Provider.AccountStatus) and moves the customer's billing status for cost
//     control with it: past due, and unpaid or canceled (suspended), hold the
//     customer's runs, and active and trialing release them.
//   - People pay on pages the billing system hosts (HostedPages), so card data
//     never reaches the hub.
//
// Billing systems report usage in one of two ways, and a provider says which
// by the interfaces it implements besides Provider: one with meters (Stripe)
// takes usage per meter and hour (UsageReporter) and cloud cost as items its
// own invoices take in (ItemInvoicer); one that bills by invoice (PayPal)
// is sent, per customer and billing month, an invoice the hub makes itself,
// with a line for each kind of usage and of cloud cost (PeriodInvoicer, Task
// 20529). A hub may bill through several at once: each customer is linked to
// one of them, by a hub administrator.
//
// # Exactly once
//
// Everything sent is planned first, as a row of the billing_sync journal
// (pkg/statedb), with the request frozen in it and an idempotency key derived
// from what it reports. A row is sent by whichever hub process claims it, as
// often as it takes, always as the same request under the same key, which the
// billing system answers once — so a leader that dies mid-report, a restart,
// or two members briefly both leading never report anything twice. What the
// journal cannot settle by itself it leaves to a person: a row sent without an
// answer longer ago than the billing system keeps idempotency keys is
// unconfirmed, and sent again only when someone says so.
//
// Usage is planned as the difference between what the rollups hold for an
// hour and what the journal reported of it, so usage the ledger records late
// is reported later, as another row, and nothing is reported twice. An
// invoice is planned the same way, a day at a time: what the ledger holds for
// a day beyond what earlier invoices billed of it (statedb's invoice parts) is
// billed on the next invoice.
package billing

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Status is the standing of a customer's account at a billing system, in the
// model every billing system's own is read into. The values are stored and
// are part of the API: never rename one.
type Status string

const (
	// StatusActive is an account in good standing.
	StatusActive Status = "active"
	// StatusTrialing is an account in a trial: in good standing.
	StatusTrialing Status = "trialing"
	// StatusPastDue is an account with a payment the billing system is still
	// trying to collect.
	StatusPastDue Status = "past_due"
	// StatusUnpaid is an account the billing system gave up collecting from,
	// or that stopped being billed for want of a payment method.
	StatusUnpaid Status = "unpaid"
	// StatusCanceled is an account whose subscription ended, or whose
	// customer was deleted at the billing system.
	StatusCanceled Status = "canceled"
)

// Statuses lists every status, best standing first.
func Statuses() []Status {
	return []Status{StatusActive, StatusTrialing, StatusPastDue, StatusUnpaid, StatusCanceled}
}

// ParseStatus reads a status; "" is no status: an account the billing system
// reports no subscription for.
func ParseStatus(s string) (Status, error) {
	st := Status(strings.ToLower(strings.TrimSpace(s)))
	if st == "" {
		return "", nil
	}
	for _, known := range Statuses() {
		if st == known {
			return st, nil
		}
	}
	return "", fmt.Errorf("billing: unknown account status %q (one of active, trialing, past_due, unpaid, canceled)", s)
}

// Billing statuses for cost control (pkg/quota's BillingStatuses). Repeated
// here rather than imported so this package stays below pkg/quota.
const (
	costControlActive    = "active"
	costControlPastDue   = "past_due"
	costControlSuspended = "suspended"
)

// CostControl returns the customer's billing status for cost control that an
// account in standing s means: active for active and trialing, past_due for
// past_due, suspended for unpaid and canceled. past_due and suspended hold the
// customer alike (pkg/quota.DecideCustomerHold): its new runs are refused, and
// runs that are going stop at their next task boundary. "" for no status,
// which changes nothing.
func (s Status) CostControl() string {
	switch s {
	case StatusActive, StatusTrialing:
		return costControlActive
	case StatusPastDue:
		return costControlPastDue
	case StatusUnpaid, StatusCanceled:
		return costControlSuspended
	}
	return ""
}

// CostControlOf is CostControl for a stored status.
func CostControlOf(s string) string { return Status(s).CostControl() }

// rank orders statuses, best standing first; no status ranks last.
func (s Status) rank() int {
	for i, known := range Statuses() {
		if s == known {
			return i
		}
	}
	return len(Statuses())
}

// Better returns the better standing of a and b: the account of a customer
// with two subscriptions stands as well as the better of them.
func Better(a, b Status) Status {
	if b.rank() < a.rank() {
		return b
	}
	return a
}

// Worse returns the worse standing of a and b, no status ("") counting as
// none: a customer who owes on an invoice and whose subscription stands
// stands as badly as the invoice says.
func Worse(a, b Status) Status {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	case b.rank() > a.rank():
		return b
	}
	return a
}

// Period is a span of time a report covers, [Start, End).
type Period struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// MonthOf returns the calendar month, UTC, that t falls in: a billing period
// of a billing system that bills by invoice.
func MonthOf(t time.Time) Period {
	t = t.UTC()
	start := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	return Period{Start: start, End: start.AddDate(0, 1, 0)}
}

// Label names the period as an invoice does: "November 2026" for a calendar
// month, "2026-11-03 – 2026-11-09" otherwise.
func (p Period) Label() string {
	s, e := p.Start.UTC(), p.End.UTC()
	if s.Day() == 1 && s.Hour() == 0 && s.Minute() == 0 && e.Equal(s.AddDate(0, 1, 0)) {
		return s.Format("January 2006")
	}
	last := e.Add(-time.Second)
	if last.Format("2006-01-02") == s.Format("2006-01-02") {
		return s.Format("2006-01-02")
	}
	return s.Format("2006-01-02") + " – " + last.Format("2006-01-02")
}

// CustomerSpec says which customer to create, or to find, at the billing
// system.
type CustomerSpec struct {
	// CustomerID is the hub's customer; Slug, Name and Email describe it.
	CustomerID string `json:"customer_id"`
	Slug       string `json:"slug,omitempty"`
	Name       string `json:"name,omitempty"`
	Email      string `json:"email,omitempty"`
	// LinkGen is the link's generation (statedb.BillingAccount.LinkGen),
	// recorded with the customer there so a link made anew finds its own.
	LinkGen int `json:"link_gen"`
	// ExistingRef, when set, links an account that exists at the billing
	// system instead of creating one: it is read, and must not be deleted.
	ExistingRef string `json:"existing_ref,omitempty"`
	// IdempotencyKey is what the creation is sent under.
	IdempotencyKey string `json:"idempotency_key"`
}

// UsageLine is one meter event: usage of one customer on one meter.
type UsageLine struct {
	// Key is the journal row it reports.
	Key            string `json:"key"`
	IdempotencyKey string `json:"idempotency_key"`
	// CustomerRef is the billing system's customer.
	CustomerRef string `json:"customer_ref"`
	// Meter is the meter's name at the billing system; Kind the ledger's
	// kind of usage it reports.
	Meter string `json:"meter"`
	Kind  string `json:"kind"`
	// Value is the usage in the meter's unit, as sent.
	Value string `json:"value"`
	// Timestamp is when the usage counts: the last second of its hour.
	Timestamp time.Time `json:"timestamp"`
}

// PassThroughItem is one invoice item: cloud cost passed through to a
// customer at cost, a markup on it, or a correction of either.
type PassThroughItem struct {
	Key            string `json:"key"`
	IdempotencyKey string `json:"idempotency_key"`
	CustomerRef    string `json:"customer_ref"`
	// Currency is the ISO 4217 code, lower case; AmountMinor the amount in
	// its smallest unit, negative for a credit.
	Currency    string `json:"currency"`
	AmountMinor int64  `json:"amount_minor"`
	Description string `json:"description"`
	// Period is the day it is for.
	Period   Period            `json:"period"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// Result is what came of one line or item.
type Result struct {
	// Ref is the billing system's ID for what it recorded.
	Ref string
	// Err is nil, or the reason it was not recorded — an *Error when the
	// billing system said so.
	Err error
}

// InvoiceSpec is an invoice the hub makes for one customer and billing
// period, as it was planned: the request of an invoice row, frozen.
type InvoiceSpec struct {
	// Key is the journal row; IdempotencyKey what it is sent under.
	Key            string `json:"key"`
	IdempotencyKey string `json:"idempotency_key"`
	// Number is the invoice's number: unique at the billing system, which
	// refuses a second invoice under it, and derived from Key alone — so a
	// request sent twice is one invoice, however long ago the first was.
	Number string `json:"number"`
	// CustomerRef is the billing system's customer; CustomerID, Slug, Name
	// and Email the hub's customer, its name and billing contact, to whom the
	// invoice is sent.
	CustomerRef string `json:"customer_ref"`
	CustomerID  string `json:"customer_id"`
	Slug        string `json:"slug,omitempty"`
	Name        string `json:"name,omitempty"`
	Email       string `json:"email"`
	// Currency is the ISO 4217 code, lower case, every amount is in.
	Currency string `json:"currency"`
	// Period is the billing period the invoice is for; Date the day it is
	// dated, UTC.
	Period Period    `json:"period"`
	Date   time.Time `json:"date"`
	// Lines are what it bills, each more than nothing.
	Lines []InvoiceLine `json:"lines"`
	// CreditMinor is what earlier invoices billed beyond what the cloud
	// billed in the end, in minor units: taken off the invoice's total, which
	// it is always less than. CreditNote says what it is for.
	CreditMinor int64  `json:"credit_minor,omitempty"`
	CreditNote  string `json:"credit_note,omitempty"`
	// Closing: the invoice bills up to the hour the customer stopped being
	// billed through the billing system, not a whole period.
	Closing bool `json:"closing,omitempty"`
	// Configured says Kinds and PassThrough record what the hub billed when
	// the invoice was planned: the next one bills a kind, or the cloud's
	// bill, it did not from this one's end only.
	Configured  bool     `json:"configured,omitempty"`
	Kinds       []string `json:"kinds,omitempty"`
	PassThrough bool     `json:"pass_through,omitempty"`
}

// TotalMinor is what the invoice bills: its lines, less its credit.
func (s InvoiceSpec) TotalMinor() int64 {
	var t int64
	for _, l := range s.Lines {
		t += l.AmountMinor
	}
	return t - s.CreditMinor
}

// InvoiceLine is one line of an invoice: one kind of usage, or one cloud cost
// subject, for the days of one month.
type InvoiceLine struct {
	// Kind is the ledger's kind of usage or of cloud cost; Subject the
	// pass-through subject, empty for usage.
	Kind    string `json:"kind"`
	Subject string `json:"subject,omitempty"`
	// Name and Description are what the invoice shows.
	Name        string `json:"name"`
	Description string `json:"description"`
	// AmountMinor is the line's amount in the invoice's currency's smallest
	// unit, more than nothing.
	AmountMinor int64 `json:"amount_minor"`
	// Period spans the days it bills.
	Period Period `json:"period"`
}

// Invoice is one of a customer's invoices.
type Invoice struct {
	ID       string `json:"id"`
	Number   string `json:"number,omitempty"`
	Status   string `json:"status"`
	Currency string `json:"currency"`
	// Amounts are in the currency's smallest unit.
	AmountDue       int64     `json:"amount_due"`
	AmountPaid      int64     `json:"amount_paid"`
	AmountRemaining int64     `json:"amount_remaining"`
	Total           int64     `json:"total"`
	Created         time.Time `json:"created"`
	PeriodStart     time.Time `json:"period_start,omitzero"`
	PeriodEnd       time.Time `json:"period_end,omitzero"`
	DueDate         time.Time `json:"due_date,omitzero"`
	// HostedURL is the billing system's page for the invoice, where it is
	// paid; PDFURL its PDF. Both empty until the invoice is finalized.
	HostedURL string `json:"hosted_url,omitempty"`
	PDFURL    string `json:"pdf_url,omitempty"`
}

// AccountQuery names the account whose standing is read.
type AccountQuery struct {
	// CustomerRef is the billing system's customer.
	CustomerRef string
	// SubscriptionID is the subscription the account's standing was last
	// read from, and Hint one a notification just named, for a billing
	// system that cannot be asked for a customer's subscriptions (PayPal):
	// it reads these. Either may be empty.
	SubscriptionID string
	Hint           string
}

// AccountState is an account's standing as the billing system reports it now.
type AccountState struct {
	// Status is the standing; "" when the account has no subscription.
	Status Status
	// Detail says it in the billing system's own words, for people.
	Detail string
	// SubscriptionID is the subscription the status is read from.
	SubscriptionID string
	// CustomerDeleted: the billing system deleted the customer.
	CustomerDeleted bool
}

// WebhookEvent is a notification the billing system sent, authenticated and
// read.
type WebhookEvent struct {
	ID      string
	Type    string
	Created time.Time
	// CustomerRef is the billing system's customer it concerns; "" when it
	// concerns none.
	CustomerRef string
	// SubscriptionRef is the subscription it concerns, when it names one:
	// read with the account's standing (AccountQuery.Hint).
	SubscriptionRef string
	// AffectsStatus: it may have changed an account's standing.
	AffectsStatus bool
	// WrongMode: it is from the billing system's other mode (a test-mode
	// event at a live-mode hub, or the reverse), and is not acted on.
	WrongMode bool
}

// Provider is a billing system.
//
// A provider sends one request per call and decides nothing about retrying:
// the journal does. It reports a failure as an *Error saying whether the
// request may have been applied.
//
// How usage reaches the billing system is the provider's to say, by the
// interfaces it implements besides this one: UsageReporter and ItemInvoicer
// (a billing system with meters), or PeriodInvoicer (one that bills by
// invoice).
type Provider interface {
	// Name is the provider's stable name: "stripe", "paypal".
	Name() string
	// EnsureCustomer returns the billing system's ID for spec's customer:
	// the account spec.ExistingRef names, checked, or one created under
	// spec.IdempotencyKey.
	EnsureCustomer(ctx context.Context, spec CustomerSpec) (string, error)
	// ListInvoices returns up to limit of the customer's invoices, newest
	// first.
	ListInvoices(ctx context.Context, customerRef string, limit int) ([]Invoice, error)
	// AccountStatus reads the customer's standing as it is now.
	AccountStatus(ctx context.Context, q AccountQuery) (AccountState, error)
	// HandleWebhook authenticates a notification and reads it. A
	// notification that does not authenticate is refused with an error
	// wrapping ErrWebhookRefused; any other error is one the billing system's
	// next delivery may not meet (it could not be verified now).
	HandleWebhook(ctx context.Context, header http.Header, body []byte, now time.Time) (WebhookEvent, error)
}

// UsageReporter is a billing system with meters: usage reaches it as meter
// events, per customer, meter and hour.
type UsageReporter interface {
	// ReportUsage reports usage that counts in period, one result per line,
	// in order.
	ReportUsage(ctx context.Context, period Period, lines []UsageLine) []Result
}

// ItemInvoicer is a billing system whose own invoices take in items the hub
// adds to a customer's next one: the cloud cost passed through.
type ItemInvoicer interface {
	// CreatePassThroughItems adds items to the customers' next invoices, one
	// result per item, in order.
	CreatePassThroughItems(ctx context.Context, items []PassThroughItem) []Result
}

// PeriodInvoicer is a billing system that bills by invoice: the hub makes one
// per customer and billing period, and the billing system sends it.
type PeriodInvoicer interface {
	// CreateInvoice makes spec's invoice and sends it to the customer, and
	// returns the billing system's ID for it. Sent again — after an answer
	// that was lost, or a process that died between making the invoice and
	// sending it — it finds the invoice it made by spec.Number, sends it if
	// it is not sent, and makes no other.
	CreateInvoice(ctx context.Context, spec InvoiceSpec) (string, error)
}

// CustomerChecker is a provider that can say before a customer is linked
// that it cannot bill it: a billing system that bills by invoice needs an
// address to send it to. Its refusal wraps ErrCannotBill.
type CustomerChecker interface {
	CheckCustomer(spec CustomerSpec) error
}

// RemoteVerifier is a provider that may ask the billing system whether a
// notification is its own — a request per delivery, which the hub bounds.
type RemoteVerifier interface {
	VerifiesRemotely() bool
}

// WebhookPrechecker is a provider whose notifications can be refused for
// what costs nothing — missing or malformed signature headers, a delivery too
// old, a body that is no event — before a verification that costs a request
// to the billing system. Its refusal wraps ErrWebhookRefused; any other error
// says nothing can be verified now.
type WebhookPrechecker interface {
	PrecheckWebhook(header http.Header, body []byte, now time.Time) error
}

// Reconciler is a provider that can say whether a request it sent without an
// answer was applied, once the billing system no longer remembers its
// idempotency key.
type Reconciler interface {
	// Reconcile looks for what row (a journal row's request) asked for, sent
	// first at or after since. found reports whether the billing system has
	// it, and ref its ID; an error wrapping ErrCannotReconcile says the
	// billing system cannot tell.
	Reconcile(ctx context.Context, kind, request string, since time.Time) (ref string, found bool, err error)
}

// HostedPages is a provider whose pages take payment details and manage an
// account, so that card data never reaches the hub.
type HostedPages interface {
	// Checkout opens a page where the customer subscribes.
	Checkout(ctx context.Context, spec CheckoutSpec) (HostedSession, error)
	// Portal opens a page where the customer manages its account: payment
	// methods, invoices, the subscription.
	Portal(ctx context.Context, spec PortalSpec) (HostedSession, error)
}

// CheckoutSpec says which customer subscribes, and where the page returns to.
type CheckoutSpec struct {
	CustomerRef string
	CustomerID  string
	SuccessURL  string
	CancelURL   string
	// SubscriptionID is the subscription the account's standing is read
	// from, if any: a billing system that bills by invoice decides by it
	// whether the customer is subscribed already.
	SubscriptionID string
}

// PortalSpec says whose account to manage, and where the page returns to.
type PortalSpec struct {
	CustomerRef string
	ReturnURL   string
}

// HostedSession is an opened hosted page. URL is a credential: whoever holds
// it acts for the customer until it expires, so it is handed to the person
// who asked and nowhere else — never logged or audited.
type HostedSession struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// SubscriptionID is the subscription a checkout opened, for a billing
	// system that cannot be asked for a customer's subscriptions later: the
	// account's standing is read from it.
	SubscriptionID string `json:"-"`
}

// ErrWebhookRefused is wrapped by HandleWebhook's error for a notification
// that does not authenticate: no signature, a wrong one, or one too old.
var ErrWebhookRefused = errors.New("billing: notification refused")

// ErrCannotReconcile is wrapped by Reconcile's error when the billing system
// cannot tell whether a request was applied.
var ErrCannotReconcile = errors.New("billing: the billing system cannot tell whether it has this")

// ErrCannotBill is wrapped by a provider's refusal of a customer it cannot
// bill as it stands (CustomerChecker).
var ErrCannotBill = errors.New("billing: the billing system cannot bill this customer")

// ErrNotLinked is returned for a customer the hub does not bill, or whose
// account at the billing system does not exist yet.
var ErrNotLinked = errors.New("billing: the customer has no account at the billing system")

// Error is a billing system's refusal or failure.
type Error struct {
	Provider string
	// Op is what was asked: "create customer", "report usage", …
	Op string
	// StatusCode is the HTTP status, 0 when no answer came.
	StatusCode int
	// Type and Code are the billing system's classification.
	Type, Code string
	// Message is the billing system's explanation, scrubbed of credentials.
	Message string
	// RequestID is the billing system's ID of the request, for its support.
	RequestID string
	// Retry: sending the same request again later may succeed.
	Retry bool
	// Uncertain: the request may have been applied — no answer came, or a
	// server error.
	Uncertain bool
	// KeyConflict: the idempotency key was used for a different request.
	KeyConflict bool
	// Auth: the hub's credential was refused; no request will succeed until
	// it is fixed.
	Auth bool
	// RetryAfter is how long the billing system asked the hub to wait.
	RetryAfter time.Duration
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString(e.Provider)
	b.WriteString(": ")
	b.WriteString(e.Op)
	if e.StatusCode != 0 {
		b.WriteString(": HTTP ")
		b.WriteString(strconv.Itoa(e.StatusCode))
	}
	if e.Code != "" {
		b.WriteString(" (")
		b.WriteString(e.Code)
		b.WriteString(")")
	}
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	if e.RequestID != "" {
		b.WriteString(" [request ")
		b.WriteString(e.RequestID)
		b.WriteString("]")
	}
	return b.String()
}

// AsError returns err's *Error, if it carries one.
func AsError(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// ── money ───────────────────────────────────────────────────────────────────

// zeroDecimal are the currencies billing systems take in whole units: no minor
// unit. Stripe's list.
var zeroDecimal = map[string]bool{
	"bif": true, "clp": true, "djf": true, "gnf": true, "jpy": true, "kmf": true, "krw": true, "mga": true,
	"pyg": true, "rwf": true, "ugx": true, "vnd": true, "vuv": true, "xaf": true, "xof": true, "xpf": true,
}

// threeDecimal are the currencies with three decimal places.
var threeDecimal = map[string]bool{"bhd": true, "jod": true, "kwd": true, "omr": true, "tnd": true}

// MinorUnitExponent returns how many decimal places currency's smallest unit
// is: 2 for most, 0 for the zero-decimal currencies, 3 for the three-decimal
// ones.
func MinorUnitExponent(currency string) int {
	c := strings.ToLower(strings.TrimSpace(currency))
	switch {
	case zeroDecimal[c]:
		return 0
	case threeDecimal[c]:
		return 3
	}
	return 2
}

// ToMinor converts amount in currency to whole minor units, rounding half away
// from zero. Three-decimal currencies are rounded to tens of their smallest
// unit, as Stripe requires of an amount it charges.
func ToMinor(amount float64, currency string) (int64, error) {
	if math.IsNaN(amount) || math.IsInf(amount, 0) {
		return 0, fmt.Errorf("billing: %v is not an amount", amount)
	}
	exp := MinorUnitExponent(currency)
	scaled := amount * math.Pow10(exp)
	if math.Abs(scaled) > 9e15 {
		return 0, fmt.Errorf("billing: %v %s is beyond what an invoice item holds", amount, strings.ToUpper(currency))
	}
	minor := int64(math.Round(scaled))
	if exp == 3 {
		minor = int64(math.Round(scaled/10)) * 10
	}
	return minor, nil
}

// FromMinor converts whole minor units of currency to an amount.
func FromMinor(minor int64, currency string) float64 {
	return float64(minor) / math.Pow10(MinorUnitExponent(currency))
}

// FormatMinor renders minor units of currency: "12.30 EUR".
func FormatMinor(minor int64, currency string) string {
	exp := MinorUnitExponent(currency)
	return strconv.FormatFloat(FromMinor(minor, currency), 'f', exp, 64) + " " + strings.ToUpper(currency)
}

// maxSignificant is how many significant digits a usage value carries: what
// Stripe takes of a meter event's value is 15.
const maxSignificant = 15

// maxDecimals bounds a usage value's decimal places.
const maxDecimals = 9

// FormatValue renders a usage value as the decimal a meter event carries: no
// exponent, at most nine decimal places and fifteen significant digits,
// trailing zeros dropped. It reports false for a value that rounds to
// nothing, which is not worth an event.
func FormatValue(v float64) (string, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "", false
	}
	abs := math.Abs(v)
	intDigits := 1
	if abs >= 1 {
		intDigits = int(math.Floor(math.Log10(abs))) + 1
	}
	decimals := maxSignificant - intDigits
	if decimals > maxDecimals {
		decimals = maxDecimals
	}
	if decimals < 0 {
		decimals = 0
	}
	s := strconv.FormatFloat(v, 'f', decimals, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	if s == "" || s == "0" || s == "-0" {
		return "", false
	}
	return s, true
}
