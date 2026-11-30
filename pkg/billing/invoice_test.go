package billing_test

// The billing engine with a billing system that bills by invoice — the fake
// PayPal server — and a real control plane: one invoice per customer and
// month, what the ledger gains later on the next one, made once however the
// hub process making it fails, and the account's standing moved by PayPal's
// notifications (Task 20529).

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/billing/paypal"
	"github.com/blechschmidt/cloop/pkg/billing/paypal/paypaltest"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

type invoiceRig struct {
	*rig
	pp *paypaltest.Server
}

func newInvoiceRig(t *testing.T, mutate ...func(*billing.Settings)) *invoiceRig {
	t.Helper()
	db := statedbtest.Open(t)
	for _, c := range []statedb.CustomerRow{
		{ID: "c-acme", Slug: "acme", Name: "Acme Corp", BillingContact: "Accounts <ap@acme.example>"},
		{ID: "c-globex", Slug: "globex", Name: "Globex"},
	} {
		if _, err := db.CreateCustomer(c, nil); err != nil {
			t.Fatal(err)
		}
	}
	c := &clock{t: t0}
	pp := paypaltest.New(t)
	pp.SetNow(c.Now)
	set := billing.Settings{PassThrough: true, CloudProvider: "azure", Holder: "member-a", Now: c.Now}
	for _, m := range mutate {
		m(&set)
	}
	return &invoiceRig{rig: &rig{t: t, db: db, clock: c, set: set}, pp: pp}
}

func (r *invoiceRig) paypal() *paypal.Provider {
	r.t.Helper()
	client := r.pp.Client()
	tr := client.Transport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	p, err := paypal.New(paypal.Config{
		ClientID:     func() ([]byte, error) { return []byte(r.pp.ClientID), nil },
		ClientSecret: func() ([]byte, error) { return []byte(r.pp.ClientSecret), nil },
		WebhookID:    r.pp.WebhookID, APIBase: r.pp.URL(), HTTPClient: &http.Client{Transport: tr, Timeout: 30 * time.Second},
		CertHosts: []string{r.pp.Host()}, SuspendAfter: 20 * 24 * time.Hour, Now: r.clock.Now,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return p
}

func (r *invoiceRig) engine(holder string) *billing.Engine {
	r.t.Helper()
	set := r.set
	set.Holder = holder
	e, err := billing.NewEngine(r.db, r.paypal(), set)
	if err != nil {
		r.t.Fatal(err)
	}
	return e
}

func (r *invoiceRig) link(customer string) statedb.BillingAccount {
	r.t.Helper()
	a, err := r.engine("member-a").Link(context.Background(), billing.LinkRequest{CustomerID: customer, By: "admin",
		Via: "test"})
	if err != nil || !a.Linked() {
		r.t.Fatalf("link %s: %v %+v", customer, err, a)
	}
	return a
}

// spend records usage the ledger prices: model spend at its cost, executor
// time at two dollars an hour.
func (r *invoiceRig) spend(id, customer, kind string, q float64, at time.Time) {
	r.t.Helper()
	l := metering.New(r.db, "test").WithClock(r.clock.Now)
	src, price := metering.SourceRunMeter, 2.0/3600
	if kind == metering.KindModelCostUSD {
		src, price = metering.SourceModelRelay, 1
	}
	if _, err := l.Record(metering.Event{ID: id, CustomerID: customer, Kind: kind, Quantity: q, Source: src,
		UnitPrice: price, OccurredAt: at}); err != nil {
		r.t.Fatal(err)
	}
	if _, err := l.RollUp(); err != nil {
		r.t.Fatal(err)
	}
}

// until moves the clock to at.
func (r *invoiceRig) until(at time.Time) {
	r.t.Helper()
	if d := at.Sub(r.clock.Now()); d > 0 {
		r.clock.Advance(d)
	}
}

func items(inv paypaltest.Invoice) map[string]string {
	out := map[string]string{}
	for _, it := range inv.Items {
		out[it.Name] = it.UnitAmount.Value
	}
	return out
}

var (
	nov  = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	dec  = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	jan  = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	feb  = time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	hour = time.Hour
	day  = 24 * time.Hour
)

// TestAnInvoiceBillsTheMonthOnce: a day after November ends, acme's November
// is one invoice, from the hour it was linked, a line per kind of usage at
// the ledger's prices — and no pass makes another.
func TestAnInvoiceBillsTheMonthOnce(t *testing.T) {
	r := newInvoiceRig(t)
	a := r.link("c-acme")
	if a.ProviderCustomerID != "cloop-c-acme" || a.Status != string(billing.StatusActive) || len(r.pp.Invoices()) != 0 {
		t.Fatalf("account %+v; %d invoices", a, len(r.pp.Invoices()))
	}
	linked := t0.Truncate(hour) // 2026-11-20 10:00
	r.spend("before-link", "c-acme", metering.KindModelCostUSD, 50, linked.Add(-hour))
	r.spend("m1", "c-acme", metering.KindModelCostUSD, 1.25, linked.Add(25*time.Minute))
	r.spend("m2", "c-acme", metering.KindModelCostUSD, 0.5, nov.Add(24*day+12*hour))
	r.spend("x1", "c-acme", metering.KindExecutorSeconds, 5400, nov.Add(20*day+15*hour))
	r.spend("other", "c-globex", metering.KindModelCostUSD, 99, linked.Add(time.Minute))
	r.spend("december", "c-acme", metering.KindModelCostUSD, 7, dec.Add(2*hour))
	e := r.engine("member-a")

	// November has ended, but not a day ago.
	r.until(dec.Add(23 * hour))
	if res := r.pass(e); res.Planned != 0 || len(r.pp.Invoices()) != 0 {
		t.Fatalf("invoiced before the delay: %+v", res)
	}
	r.until(dec.Add(day + 30*time.Minute))
	if res := r.pass(e); res.Planned != 1 || res.Sent != 1 {
		t.Fatalf("pass: %+v", res)
	}
	invs := r.pp.Invoices()
	if len(invs) != 1 {
		t.Fatalf("invoices %+v", invs)
	}
	inv := invs[0]
	got := items(inv)
	if inv.Status != "SENT" || len(got) != 2 || got["Model usage, November 2026"] != "1.75" ||
		got["Executor runtime, November 2026"] != "3.00" {
		t.Fatalf("invoice %s: %+v", inv.Status, got)
	}
	if !strings.HasPrefix(inv.Detail.InvoiceNumber, "CLOOP-2611-") || inv.Detail.Reference != "cloop-c-acme" ||
		inv.PrimaryRecipients[0].BillingInfo.EmailAddress != "ap@acme.example" || inv.Amount.Value != "4.75" {
		t.Fatalf("detail %+v, total %+v", inv.Detail, inv.Amount)
	}
	for _, it := range inv.Items {
		if it.Name == "Executor runtime, November 2026" && !strings.Contains(it.Description, "1.50 executor-hours") {
			t.Fatalf("executor line %+v", it)
		}
	}
	// Again, and again a day later: nothing.
	if res := r.pass(e); res.Planned != 0 {
		t.Fatalf("second pass: %+v", res)
	}
	r.clock.Advance(day)
	if res := r.pass(e); res.Planned != 0 || len(r.pp.Invoices()) != 1 {
		t.Fatalf("a day later: %+v", res)
	}
	sent := r.rows(statedb.BillingSyncInvoice, statedb.BillingSyncSent)
	if len(sent) != 1 || sent[0].ProviderRef != inv.ID || sent[0].Quantity != 4.75 || sent[0].Currency != "usd" ||
		!sent[0].PeriodStart.Equal(nov) || !sent[0].PeriodEnd.Equal(dec) {
		t.Fatalf("journal %+v", sent)
	}
	parts, err := r.db.ListBillingSyncParts(sent[0].Key)
	if err != nil || len(parts) != 3 {
		t.Fatalf("parts %+v %v", parts, err)
	}
	evs := r.audits("billing.invoice.send")
	if len(evs) != 1 || !strings.Contains(evs[0].Payload, inv.Detail.InvoiceNumber) {
		t.Fatalf("audit %+v", evs)
	}
}

// TestLateUsageIsBilledOnTheNextInvoice: usage the ledger records for
// November after November's invoice is a line of December's, said to be
// late; cloud cost that became final after it, too.
func TestLateUsageIsBilledOnTheNextInvoice(t *testing.T) {
	r := newInvoiceRig(t)
	r.link("c-acme")
	r.spend("m1", "c-acme", metering.KindModelCostUSD, 2, nov.Add(21*day))
	e := r.engine("member-a")
	r.until(dec.Add(day + hour))
	if res := r.pass(e); res.Sent != 1 {
		t.Fatalf("November: %+v", res)
	}
	r.spend("late", "c-acme", metering.KindModelCostUSD, 0.4, nov.Add(27*day+5*hour))
	r.spend("m2", "c-acme", metering.KindModelCostUSD, 1, dec.Add(4*day))
	r.until(jan.Add(day + hour))
	if res := r.pass(e); res.Sent != 1 {
		t.Fatalf("December: %+v", res)
	}
	invs := r.pp.Invoices()
	if len(invs) != 2 {
		t.Fatalf("invoices %+v", invs)
	}
	got := items(invs[1])
	if len(got) != 2 || got["Model usage, December 2026"] != "1.00" || got["Model usage, 2026-11-28"] != "0.40" {
		t.Fatalf("December's lines %+v", got)
	}
	for _, it := range invs[1].Items {
		if it.Name == "Model usage, 2026-11-28" && !strings.Contains(it.Description, "after November 2026 was invoiced") {
			t.Fatalf("late line %+v", it)
		}
	}
	if !strings.HasPrefix(invs[1].Detail.InvoiceNumber, "CLOOP-2612-") ||
		invs[1].Detail.InvoiceNumber == invs[0].Detail.InvoiceNumber {
		t.Fatalf("numbers %s %s", invs[0].Detail.InvoiceNumber, invs[1].Detail.InvoiceNumber)
	}
}

// TestACrashBetweenCreateAndSendIsOneInvoice: the leader makes November's
// draft and dies before it is sent — the send is never answered — and the
// next leader sends the same row: PayPal's draft is found by its number and
// sent, and nothing else is made.
func TestACrashBetweenCreateAndSendIsOneInvoice(t *testing.T) {
	r := newInvoiceRig(t)
	r.link("c-acme")
	r.spend("m1", "c-acme", metering.KindModelCostUSD, 3, nov.Add(25*day))
	r.until(dec.Add(day + hour))
	r.pp.Inject(paypaltest.Fault{Method: http.MethodPost, Path: "/v2/invoicing/invoices/", Drop: true})
	a := r.engine("leader-a")
	if res := r.pass(a); res.Planned != 1 || res.Retried != 1 {
		t.Fatalf("the dying leader: %+v", res)
	}
	pending := r.rows(statedb.BillingSyncInvoice, statedb.BillingSyncPending)
	if len(pending) != 1 || pending[0].UncertainSince.IsZero() {
		t.Fatalf("pending %+v", pending)
	}
	if invs := r.pp.Invoices(); len(invs) != 1 || invs[0].Status != "DRAFT" {
		t.Fatalf("PayPal holds %+v", invs)
	}
	b := r.engine("leader-b")
	r.clock.Advance(2 * time.Minute)
	if res := r.pass(b); res.Sent != 1 {
		t.Fatalf("the next leader: %+v", res)
	}
	invs := r.pp.Invoices()
	if len(invs) != 1 || invs[0].Status != "SENT" || invs[0].SentTimes != 1 {
		t.Fatalf("PayPal holds %+v", invs)
	}
	if n := len(r.audits("billing.invoice.send")); n != 1 {
		t.Fatalf("%d invoice audit rows", n)
	}

	// Another month, and a leader that dies after PayPal made and sent the
	// invoice but before it recorded the answer: the next one finds it sent.
	r.spend("m2", "c-acme", metering.KindModelCostUSD, 5, dec.Add(10*day))
	r.until(jan.Add(day + hour))
	c := r.engine("leader-c")
	billing.SetBeforeRecord(c, func() bool { return true })
	if _, err := c.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if invs := r.pp.Invoices(); len(invs) != 2 || invs[1].Status != "SENT" {
		t.Fatalf("PayPal holds %+v", invs)
	}
	d := r.engine("leader-d")
	r.clock.Advance(billing.DefaultLease + time.Second)
	if res := r.pass(d); res.Sent != 1 {
		t.Fatalf("takeover: %+v", res)
	}
	if invs := r.pp.Invoices(); len(invs) != 2 || invs[1].SentTimes != 1 {
		t.Fatalf("PayPal holds %+v", invs)
	}
	if sent := r.rows(statedb.BillingSyncInvoice, statedb.BillingSyncSent); len(sent) != 2 {
		t.Fatalf("journal %+v", sent)
	}
}

// TestCloudCostIsInvoicedAtCostOnceFinal: final days of the cloud's bill are
// lines at cost and markup apart; a day final only after the invoice is on
// the next one, and a day the cloud revised down is credited there.
func TestCloudCostIsInvoicedAtCostOnceFinal(t *testing.T) {
	r := newInvoiceRig(t)
	r.link("c-acme")
	d25, d30 := nov.Add(24*day), nov.Add(29*day)
	r.until(d30.Add(2 * day))
	r.postDay(d25, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 12.34, 1),
		posting("c-acme", "gpu", "usd", metering.KindCloudCostMarkup, 1.23, 1))
	r.postDay(d30, false, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 5, 1))
	e := r.engine("member-a")
	if res := r.pass(e); res.Sent != 1 {
		t.Fatalf("November: %+v", res)
	}
	got := items(r.pp.Invoices()[0])
	if len(got) != 2 || got["Azure compute, pool gpu, November 2026, at cost"] != "12.34" ||
		got["Markup on Azure compute, pool gpu, November 2026"] != "1.23" {
		t.Fatalf("November's lines %+v", got)
	}
	for _, it := range r.pp.Invoices()[0].Items {
		if strings.HasPrefix(it.Name, "Markup") && !strings.Contains(it.Description, "Markup of 10%") {
			t.Fatalf("markup line %+v", it)
		}
	}
	// November 25 is revised down after it was invoiced, and December has
	// usage to bill: the difference is credited, off December's total.
	r.postDay(d25, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 10, 2),
		posting("c-acme", "gpu", "usd", metering.KindCloudCostMarkup, 1.23, 1))
	r.spend("m1", "c-acme", metering.KindModelCostUSD, 4, dec.Add(3*day))
	r.until(jan.Add(day + hour))
	if res := r.pass(e); res.Sent != 1 {
		t.Fatalf("December: %+v", res)
	}
	inv := r.pp.Invoices()[1]
	got = items(inv)
	if len(got) != 1 || got["Model usage, December 2026"] != "4.00" || inv.Discount != 234 || inv.Amount.Value != "1.66" {
		t.Fatalf("December's lines %+v, discount %d, total %s", got, inv.Discount, inv.Amount.Value)
	}
	if !strings.Contains(inv.Detail.Note, "revised down") || !strings.Contains(inv.Detail.Note, "2026-11-25") {
		t.Fatalf("note %q", inv.Detail.Note)
	}
	// November 30 is final at last: on January's invoice, the day named.
	r.postDay(d30, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 5, 2))
	r.until(feb.Add(day + hour))
	if res := r.pass(e); res.Sent != 1 {
		t.Fatalf("January: %+v", res)
	}
	inv = r.pp.Invoices()[2]
	if got = items(inv); len(got) != 1 || got["Azure compute, pool gpu, 2026-11-30, at cost"] != "5.00" {
		t.Fatalf("January's lines %+v", got)
	}
	for _, it := range inv.Items {
		if !strings.Contains(it.Description, "after November 2026 was invoiced") {
			t.Fatalf("late cloud line %+v", it)
		}
	}
}

// TestAMonthWithNothingToBillAsksPayPalNothing: the month is settled with a
// skipped row that says so, once, and a credit alone waits for an invoice
// with something on it.
func TestAMonthWithNothingToBillAsksPayPalNothing(t *testing.T) {
	r := newInvoiceRig(t)
	r.link("c-acme")
	e := r.engine("member-a")
	r.until(dec.Add(day + hour))
	if res := r.pass(e); res.Planned != 0 || res.Sent != 0 {
		t.Fatalf("pass: %+v", res)
	}
	skipped := r.rows(statedb.BillingSyncInvoice, statedb.BillingSyncSkipped)
	if len(skipped) != 1 || !strings.Contains(skipped[0].LastError, "nothing to invoice for November 2026") {
		t.Fatalf("journal %+v", skipped)
	}
	if n := r.pp.Count(http.MethodPost, "/v2/invoicing/invoices"); n != 0 {
		t.Fatalf("PayPal was asked to make %d invoices", n)
	}
	r.pass(e)
	if n := len(r.rows(statedb.BillingSyncInvoice, "")); n != 1 {
		t.Fatalf("%d rows after a second pass", n)
	}
}

// TestPayPalsNotificationsMoveTheStanding: an invoice unpaid past its due
// date holds the customer's runs — read by the leader's pass — and PayPal's
// notification that it was paid releases them, once: the same delivery again
// is a replay, a forged one refused.
func TestPayPalsNotificationsMoveTheStanding(t *testing.T) {
	r := newInvoiceRig(t)
	r.link("c-acme")
	if b, _, _ := r.db.GetCustomerBilling("c-acme"); b.Status != statedb.CustomerBillingActive {
		t.Fatalf("linked: billing %+v", b)
	}
	r.spend("m1", "c-acme", metering.KindModelCostUSD, 9, nov.Add(22*day))
	e := r.engine("member-a")
	r.until(dec.Add(day + hour))
	if res := r.pass(e); res.Sent != 1 {
		t.Fatalf("pass: %+v", res)
	}
	inv := r.pp.Invoices()[0]
	// Due 2027-01-01 (NET 30 from 2026-12-02): past due on the 2nd.
	r.until(jan.Add(day + 7*hour))
	r.pass(e)
	if a, _, _ := r.db.GetBillingAccount("c-acme"); a.Status != string(billing.StatusPastDue) {
		t.Fatalf("overdue: %+v", a)
	}
	if b, _, _ := r.db.GetCustomerBilling("c-acme"); b.Status != statedb.CustomerBillingPastDue || b.Source != "paypal" {
		t.Fatalf("billing %+v", b)
	}
	r.pp.PayInvoice(inv.ID)
	body, h := r.pp.Delivery(r.pp.InvoiceEvent("INVOICING.INVOICE.PAID", inv.ID, true))
	out, err := e.HandleWebhook(context.Background(), h, body)
	if err != nil || out.Outcome != "applied" || out.CustomerID != "c-acme" {
		t.Fatalf("paid: %+v %v", out, err)
	}
	if b, _, _ := r.db.GetCustomerBilling("c-acme"); b.Status != statedb.CustomerBillingActive {
		t.Fatalf("billing after payment %+v", b)
	}
	if out, err := e.HandleWebhook(context.Background(), h, body); err != nil || out.Outcome != "replay" {
		t.Fatalf("replay: %+v %v", out, err)
	}
	forged := []byte(strings.Replace(string(body), "PAID", "PAYD", 1))
	if _, err := e.HandleWebhook(context.Background(), h, forged); !errors.Is(err, billing.ErrWebhookRefused) {
		t.Fatalf("forged: %v", err)
	}
	// An invoice another customer's people paid names no customer here.
	other := r.pp.AddInvoice("X-1", "cloop-c-nobody", "usd", "PAID", 100, jan, jan)
	body, h = r.pp.Delivery(r.pp.InvoiceEvent("INVOICING.INVOICE.PAID", other, false))
	if out, err := e.HandleWebhook(context.Background(), h, body); err != nil || out.Outcome != "ignored" {
		t.Fatalf("another's invoice: %+v %v", out, err)
	}
}

func TestLinkingToPayPalNeedsABillingContact(t *testing.T) {
	r := newInvoiceRig(t)
	_, err := r.engine("member-a").Link(context.Background(), billing.LinkRequest{CustomerID: "c-globex", By: "admin"})
	if err == nil || !strings.Contains(err.Error(), "billing contact") {
		t.Fatalf("link without a contact: %v", err)
	}
	if _, found, _ := r.db.GetBillingAccount("c-globex"); found {
		t.Fatal("an account was recorded")
	}
}

func TestAnEngineBillingByInvoiceHasNoMeters(t *testing.T) {
	r := newInvoiceRig(t)
	_, err := billing.NewEngine(r.db, r.paypal(), billing.Settings{Meters: []billing.Meter{{
		Kind: metering.KindModelCostUSD, Name: "spend"}}})
	if err == nil {
		t.Fatal("meters were taken")
	}
	for _, inv := range []billing.InvoiceSettings{{Kinds: []string{metering.KindModelTokens}},
		{Prefix: "BAD-ONE"}, {Prefix: "TOOLONGPREFIX"}} {
		if _, err := billing.NewEngine(r.db, r.paypal(), billing.Settings{Invoice: inv}); err == nil {
			t.Errorf("%+v was taken", inv)
		}
	}
	if p := billing.DueInvoicePeriod(feb.Add(-time.Minute), day); !p.Start.Equal(dec) || !p.End.Equal(jan) {
		t.Fatalf("due period %+v", p)
	}
}

// TestUnlinkingClosesWhatNoInvoiceBilled: a customer unlinked mid-month is
// sent a closing invoice for what no invoice billed yet — November, whose
// invoice was not due yet, and December so far — and linked again the same
// month, the month's own invoice bills only what came after.
func TestUnlinkingClosesWhatNoInvoiceBilled(t *testing.T) {
	r := newInvoiceRig(t)
	r.link("c-acme")
	r.spend("nov", "c-acme", metering.KindModelCostUSD, 2, nov.Add(25*day))
	r.spend("dec", "c-acme", metering.KindModelCostUSD, 3, dec.Add(5*hour))
	e := r.engine("member-a")
	r.until(dec.Add(10 * hour)) // November's invoice is not due until tomorrow
	if removed, err := e.Unlink("c-acme", "admin", "test"); err != nil || !removed {
		t.Fatalf("unlink: %v %v", removed, err)
	}
	pending := r.rows(statedb.BillingSyncInvoice, statedb.BillingSyncPending)
	if len(pending) != 1 || !pending[0].PeriodStart.Equal(dec) || !pending[0].PeriodEnd.Equal(dec.Add(10*hour)) {
		t.Fatalf("closing invoice %+v", pending)
	}
	if res := r.pass(e); res.Sent != 1 {
		t.Fatalf("the closing invoice was not sent after the unlink: %+v", res)
	}
	got := items(r.pp.Invoices()[0])
	if len(got) != 2 || got["Model usage, 2026-11-26"] != "2.00" || got["Model usage, December 2026"] != "3.00" {
		t.Fatalf("closing lines %+v", got)
	}
	if !strings.Contains(r.pp.Invoices()[0].Detail.Note, "up to 2026-12-01 10:00 UTC") {
		t.Fatalf("note %q", r.pp.Invoices()[0].Detail.Note)
	}
	// Linked again later in December: its own invoice bills the rest.
	r.clock.Advance(2 * day)
	r.link("c-acme")
	r.spend("dec-2", "c-acme", metering.KindModelCostUSD, 4, dec.Add(20*day))
	r.until(jan.Add(day + hour))
	if res := r.pass(e); res.Sent != 1 {
		t.Fatalf("December: %+v", res)
	}
	invs := r.pp.Invoices()
	if len(invs) != 2 {
		t.Fatalf("invoices %+v", invs)
	}
	if got := items(invs[1]); len(got) != 1 || got["Model usage, December 2026"] != "4.00" {
		t.Fatalf("December's lines %+v", got)
	}
	// A customer that cannot be invoiced is not unlinked in silence.
	r.spend("jan", "c-acme", metering.KindModelCostUSD, 1, jan.Add(3*day))
	r.until(jan.Add(5 * day))
	c, _ := r.db.GetCustomer("c-acme")
	c.BillingContact = ""
	if _, _, err := r.db.UpdateCustomer(c, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Unlink("c-acme", "admin", "test"); !errors.Is(err, billing.ErrCannotClose) {
		t.Fatalf("unlink without an address: %v", err)
	}
	if a, found, _ := r.db.GetBillingAccount("c-acme"); !found || !a.Linked() {
		t.Fatalf("unlinked anyway: %+v", a)
	}
}

// TestMonthsWithoutAnInvoiceAreBilledWhenOneIsMade: an address missing for
// three months leaves them to the first invoice made after, however far back
// that reaches.
func TestMonthsWithoutAnInvoiceAreBilledWhenOneIsMade(t *testing.T) {
	r := newInvoiceRig(t)
	r.link("c-acme")
	c, _ := r.db.GetCustomer("c-acme")
	c.BillingContact = "not an address"
	if _, _, err := r.db.UpdateCustomer(c, nil); err != nil {
		t.Fatal(err)
	}
	r.spend("nov", "c-acme", metering.KindModelCostUSD, 1, nov.Add(22*day))
	r.spend("dec", "c-acme", metering.KindModelCostUSD, 2, dec.Add(5*day))
	r.spend("jan", "c-acme", metering.KindModelCostUSD, 3, jan.Add(5*day))
	e := r.engine("member-a")
	for _, at := range []time.Time{dec.Add(day + hour), jan.Add(day + hour), feb.Add(day + hour)} {
		r.until(at)
		if res := r.pass(e); res.Planned != 0 || len(res.Problems) == 0 {
			t.Fatalf("without an address at %s: %+v", at, res)
		}
	}
	mar := feb.AddDate(0, 1, 0)
	r.until(mar.Add(20 * day))
	c.BillingContact = "ap@acme.example"
	if _, _, err := r.db.UpdateCustomer(c, nil); err != nil {
		t.Fatal(err)
	}
	r.spend("feb", "c-acme", metering.KindModelCostUSD, 4, feb.Add(5*day))
	if res := r.pass(e); res.Sent != 1 {
		t.Fatalf("with an address again: %+v", res)
	}
	got := items(r.pp.Invoices()[0])
	if len(got) != 4 || got["Model usage, 2026-11-23"] != "1.00" || got["Model usage, 2026-12-06"] != "2.00" ||
		got["Model usage, 2027-01-06"] != "3.00" || got["Model usage, February 2027"] != "4.00" {
		t.Fatalf("lines %+v", got)
	}
}

// TestAKindBilledFromWhenItWasTurnedOn: executor time the hub did not invoice
// in November is not billed back when December's invoice starts to.
func TestAKindBilledFromWhenItWasTurnedOn(t *testing.T) {
	r := newInvoiceRig(t, func(s *billing.Settings) {
		s.Invoice.Kinds = []string{metering.KindModelCostUSD}
	})
	r.link("c-acme")
	r.spend("m-nov", "c-acme", metering.KindModelCostUSD, 1, nov.Add(22*day))
	r.spend("x-nov", "c-acme", metering.KindExecutorSeconds, 3600, nov.Add(22*day))
	r.until(dec.Add(day + hour))
	if res := r.pass(r.engine("member-a")); res.Sent != 1 {
		t.Fatalf("November: %+v", res)
	}
	r.set.Invoice.Kinds = []string{metering.KindModelCostUSD, metering.KindExecutorSeconds}
	r.spend("x-dec", "c-acme", metering.KindExecutorSeconds, 1800, dec.Add(3*day))
	r.until(jan.Add(day + hour))
	if res := r.pass(r.engine("member-a")); res.Sent != 1 {
		t.Fatalf("December: %+v", res)
	}
	if got := items(r.pp.Invoices()[1]); len(got) != 1 || got["Executor runtime, December 2026"] != "1.00" {
		t.Fatalf("December's lines %+v", got)
	}
}
