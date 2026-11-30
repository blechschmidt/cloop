package billing_test

// The billing engine against the fake Stripe server and a real control plane:
// what reaches Stripe, how often, and what the hub records of it.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/billing/stripe"
	"github.com/blechschmidt/cloop/pkg/billing/stripe/stripetest"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// t0 is the rig's start: mid-morning, mid-month.
var t0 = time.Date(2026, 11, 20, 10, 20, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type rig struct {
	t     *testing.T
	db    *statedb.DB
	fake  *stripetest.Server
	clock *clock
	set   billing.Settings
}

func newRig(t *testing.T, mutate ...func(*billing.Settings)) *rig {
	t.Helper()
	db := statedbtest.Open(t)
	for _, c := range []statedb.CustomerRow{
		{ID: "c-acme", Slug: "acme", Name: "Acme Corp", BillingContact: "ap@acme.example"},
		{ID: "c-globex", Slug: "globex", Name: "Globex"},
	} {
		if _, err := db.CreateCustomer(c, nil); err != nil {
			t.Fatal(err)
		}
	}
	fake := stripetest.New(t)
	fake.SetMeters("cloop_model_spend", "cloop_executor_hours")
	c := &clock{t: t0}
	fake.SetNow(c.Now)
	set := billing.Settings{
		Meters: []billing.Meter{
			{Kind: metering.KindModelCostUSD, Name: "cloop_model_spend"},
			{Kind: metering.KindExecutorSeconds, Name: "cloop_executor_hours", DivideBy: 3600},
		},
		PassThrough: true, CloudProvider: "azure", Holder: "member-a", Now: c.Now,
	}
	for _, m := range mutate {
		m(&set)
	}
	return &rig{t: t, db: db, fake: fake, clock: c, set: set}
}

// provider is a Stripe provider talking to the fake over connections it
// does not reuse. Go's transport sends a request that carries an
// Idempotency-Key again by itself when a reused connection closes before the
// answer — harmless against Stripe, which answers the key from memory, but it
// would hide the lost answers these tests are about.
func (r *rig) provider() *stripe.Provider {
	r.t.Helper()
	client := r.fake.Client()
	tr := client.Transport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	p, err := stripe.New(stripe.Config{
		SecretKey:      func() ([]byte, error) { return []byte(r.fake.SecretKey), nil },
		WebhookSecret:  func() ([]byte, error) { return r.fake.WebhookSecret, nil },
		APIBase:        r.fake.URL(),
		HTTPClient:     &http.Client{Transport: tr, Timeout: 30 * time.Second},
		CheckoutPrices: []stripe.CheckoutPrice{{Price: "price_cloop"}},
		Now:            r.clock.Now,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return p
}

// engine is the engine of the hub process holder.
func (r *rig) engine(holder string) *billing.Engine {
	r.t.Helper()
	set := r.set
	set.Holder = holder
	e, err := billing.NewEngine(r.db, r.provider(), set)
	if err != nil {
		r.t.Fatal(err)
	}
	return e
}

func (r *rig) link(customer string) statedb.BillingAccount {
	r.t.Helper()
	a, err := r.engine("member-a").Link(context.Background(), billing.LinkRequest{CustomerID: customer, By: "admin",
		Via: "test"})
	if err != nil || !a.Linked() {
		r.t.Fatalf("link %s: %v %+v", customer, err, a)
	}
	return a
}

// use records usage of kind at at, and rolls it up.
func (r *rig) use(id, customer, kind string, q float64, at time.Time) {
	r.t.Helper()
	l := metering.New(r.db, "test").WithClock(r.clock.Now)
	src, price := metering.SourceRunMeter, 0.0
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

func (r *rig) pass(e *billing.Engine) billing.PassResult {
	r.t.Helper()
	res, err := e.Pass(context.Background())
	if err != nil {
		r.t.Fatalf("pass: %v (%+v)", err, res)
	}
	return res
}

func (r *rig) rows(kind, state string) []statedb.BillingSyncRow {
	r.t.Helper()
	rows, err := r.db.ListBillingSync(statedb.BillingSyncFilter{Kind: kind, State: state})
	if err != nil {
		r.t.Fatal(err)
	}
	return rows
}

func (r *rig) audits(action string) []statedb.AuditEvent {
	r.t.Helper()
	evs, _, err := r.db.ListAuditEvents(statedb.AuditFilter{EventType: action, Limit: 1000})
	if err != nil {
		r.t.Fatal(err)
	}
	return evs
}

// ── linking ─────────────────────────────────────────────────────────────────

// TestLinkSurvivesALostAnswer: the answer to the request creating the
// customer is lost after Stripe created it; the link stays pending, and the
// next pass sends the same request, which Stripe answers from the key's
// memory — one customer at Stripe, linked once.
func TestLinkSurvivesALostAnswer(t *testing.T) {
	r := newRig(t)
	r.fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/customers", After: true, Drop: true})
	e := r.engine("member-a")
	a, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", By: "admin", Via: "test"})
	if err != nil || a.State != statedb.BillingAccountPending {
		t.Fatalf("link: %v %+v", err, a)
	}
	rows := r.rows(statedb.BillingSyncCustomer, statedb.BillingSyncPending)
	if len(rows) != 1 || rows[0].UncertainSince.IsZero() || rows[0].Attempts != 1 {
		t.Fatalf("customer row %+v", rows)
	}
	// Not due yet: nothing is sent.
	r.pass(e)
	if len(r.fake.Customers()) != 1 || len(r.fake.Requests()) != 1 {
		t.Fatalf("sent before its retry: %d requests", len(r.fake.Requests()))
	}
	r.clock.Advance(2 * time.Minute)
	r.pass(e)
	a, _, _ = r.db.GetBillingAccount("c-acme")
	cs := r.fake.Customers()
	if !a.Linked() || len(cs) != 1 || a.ProviderCustomerID != cs[0].ID || r.fake.Replays() != 1 {
		t.Fatalf("account %+v, customers %+v, replays %d", a, cs, r.fake.Replays())
	}
	if n := len(r.audits("billing.account.link")); n != 2 {
		t.Fatalf("%d link audit rows, want requested and linked", n)
	}
	// Linking again changes nothing and creates nothing.
	if b, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", By: "admin"}); err != nil ||
		b.ProviderCustomerID != a.ProviderCustomerID || len(r.fake.Customers()) != 1 {
		t.Fatalf("relink: %v %+v", err, b)
	}
}

func TestLinkAdoptsAnExistingStripeCustomer(t *testing.T) {
	r := newRig(t)
	existing := r.fake.AddCustomer("Acme in Stripe", nil)
	r.fake.SetSubscription(existing, "active", "price_cloop")
	e := r.engine("member-a")
	a, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", ExistingRef: existing, By: "admin"})
	if err != nil || !a.Linked() || a.ProviderCustomerID != existing {
		t.Fatalf("adopt: %v %+v", err, a)
	}
	// Its standing is read at once, and the customer's billing follows it.
	if a.Status != string(billing.StatusActive) {
		t.Fatalf("status %q", a.Status)
	}
	if _, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", ExistingRef: "cus_other",
		By: "admin"}); !errors.Is(err, billing.ErrLinkedElsewhere) {
		t.Fatalf("relink elsewhere: %v", err)
	}
	if len(r.fake.Customers()) != 1 {
		t.Fatalf("a customer was created: %+v", r.fake.Customers())
	}
}

// ── usage ───────────────────────────────────────────────────────────────────

// TestUsageIsReportedOnceAndLateUsageAsARevision: an hour's usage is one meter
// event per meter once the hour has settled; usage the ledger records for the
// hour later is another event with the difference, and passes in between
// report nothing.
func TestUsageIsReportedOnceAndLateUsageAsARevision(t *testing.T) {
	r := newRig(t)
	a := r.link("c-acme")
	hour := t0.Truncate(time.Hour) // 10:00, the hour the account was linked
	r.use("before-link", "c-acme", metering.KindModelCostUSD, 50, hour.Add(-time.Hour))
	r.use("m1", "c-acme", metering.KindModelCostUSD, 1.25, hour.Add(25*time.Minute))
	r.use("m2", "c-acme", metering.KindModelCostUSD, 0.5, hour.Add(40*time.Minute))
	r.use("x1", "c-acme", metering.KindExecutorSeconds, 5400, hour.Add(30*time.Minute))
	r.use("other", "c-globex", metering.KindModelCostUSD, 99, hour.Add(time.Minute))
	r.use("unmetered", "c-acme", metering.KindEgressBytes, 1e9, hour.Add(time.Minute))
	e := r.engine("member-a")

	// The hour has not settled yet.
	r.clock.Advance(45 * time.Minute) // 11:05
	if res := r.pass(e); res.Planned != 0 || len(r.fake.MeterEvents()) != 0 {
		t.Fatalf("reported an hour still open: %+v", res)
	}
	r.clock.Advance(10 * time.Minute) // 11:15
	if res := r.pass(e); res.Planned != 2 || res.Sent != 2 {
		t.Fatalf("pass: %+v", res)
	}
	evs := r.fake.MeterEvents()
	if len(evs) != 2 {
		t.Fatalf("events %+v", evs)
	}
	byName := map[string]stripetest.MeterEvent{}
	for _, ev := range evs {
		byName[ev.EventName] = ev
		if ev.Payload["stripe_customer_id"] != a.ProviderCustomerID || ev.Timestamp != hour.Add(time.Hour-time.Second).Unix() {
			t.Fatalf("event %+v", ev)
		}
	}
	if byName["cloop_model_spend"].Payload["value"] != "1.75" || byName["cloop_executor_hours"].Payload["value"] != "1.5" {
		t.Fatalf("values %+v", byName)
	}
	// Again: nothing new.
	r.clock.Advance(5 * time.Minute)
	if res := r.pass(e); res.Planned != 0 || len(r.fake.MeterEvents()) != 2 {
		t.Fatalf("second pass: %+v", res)
	}
	// Usage of the hour the ledger records late: the difference, as revision 2.
	r.use("m3", "c-acme", metering.KindModelCostUSD, 0.25, hour.Add(55*time.Minute))
	if res := r.pass(e); res.Planned != 1 || res.Sent != 1 {
		t.Fatalf("late usage: %+v", res)
	}
	evs = r.fake.MeterEvents()
	last := evs[len(evs)-1]
	if len(evs) != 3 || last.Payload["value"] != "0.25" || last.Identifier == byName["cloop_model_spend"].Identifier {
		t.Fatalf("revision event %+v", evs)
	}
	sent := r.rows(statedb.BillingSyncUsage, statedb.BillingSyncSent)
	if len(sent) != 3 {
		t.Fatalf("journal %+v", sent)
	}
	for _, row := range sent {
		if row.Subject == metering.KindModelCostUSD && row.Revision == 2 && row.Quantity != 0.25 {
			t.Fatalf("revision row %+v", row)
		}
	}
	if rows := r.audits("billing.usage.report"); len(rows) != 2 {
		t.Fatalf("%d usage audit rows, want one per pass that reported", len(rows))
	}
}

// TestRetriesAreIdempotent: meter events whose answers are lost are sent
// again under the same keys, and Stripe takes each once.
func TestRetriesAreIdempotent(t *testing.T) {
	r := newRig(t)
	r.link("c-acme")
	hour := t0.Truncate(time.Hour)
	r.use("m1", "c-acme", metering.KindModelCostUSD, 2, hour.Add(10*time.Minute))
	r.use("x1", "c-acme", metering.KindExecutorSeconds, 3600, hour.Add(10*time.Minute))
	r.clock.Advance(time.Hour)
	// Both events are applied; both answers are lost.
	r.fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/billing/meter_events", After: true, Drop: true,
		Times: 2})
	e := r.engine("member-a")
	if res := r.pass(e); res.Retried != 2 || res.Sent != 0 {
		t.Fatalf("lost answers: %+v", res)
	}
	pending := r.rows(statedb.BillingSyncUsage, statedb.BillingSyncPending)
	if len(pending) != 2 || pending[0].UncertainSince.IsZero() {
		t.Fatalf("pending %+v", pending)
	}
	// And a server error that applied nothing, for the next try.
	r.fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/billing/meter_events", Status: 503})
	r.clock.Advance(2 * time.Minute)
	if res := r.pass(e); res.Sent != 1 || res.Retried != 1 {
		t.Fatalf("second try: %+v", res)
	}
	r.clock.Advance(5 * time.Minute)
	if res := r.pass(e); res.Sent != 1 {
		t.Fatalf("third try: %+v", res)
	}
	if n := len(r.fake.MeterEvents()); n != 2 {
		t.Fatalf("%d meter events for two rows", n)
	}
	if r.fake.Replays() != 2 {
		t.Fatalf("%d replays", r.fake.Replays())
	}
	if n := len(r.rows(statedb.BillingSyncUsage, statedb.BillingSyncSent)); n != 2 {
		t.Fatalf("%d rows sent", n)
	}
}

// TestLeaderFailoverDuringAReport: the leader dies after Stripe took its
// report and before it recorded the answers. The next leader waits out the
// claim, sends the same rows under the same keys, and records them: one event
// and one invoice item per row.
func TestLeaderFailoverDuringAReport(t *testing.T) {
	r := newRig(t)
	r.link("c-acme")
	hour := t0.Truncate(time.Hour)
	r.use("m1", "c-acme", metering.KindModelCostUSD, 4, hour.Add(10*time.Minute))
	day := t0.Truncate(24 * time.Hour)
	r.postDay(day, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 12.34, 1))
	r.clock.Advance(time.Hour)

	a := r.engine("leader-a")
	billing.SetBeforeRecord(a, func() bool { return true }) // dies here
	if _, err := a.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.fake.MeterEvents()) != 1 || len(r.fake.InvoiceItems()) != 1 {
		t.Fatalf("the dying leader sent %d events, %d items", len(r.fake.MeterEvents()), len(r.fake.InvoiceItems()))
	}
	held := r.rows("", statedb.BillingSyncPending)
	if len(held) != 2 {
		t.Fatalf("pending %+v", held)
	}
	for _, row := range held {
		if row.ClaimedBy != "leader-a" || row.Attempts != 1 {
			t.Fatalf("row %+v", row)
		}
	}
	// The new leader at once: the claims hold, nothing is sent twice.
	b := r.engine("leader-b")
	if res := r.pass(b); res.Sent != 0 {
		t.Fatalf("sent under another's claim: %+v", res)
	}
	// The claims lapse: b sends the same requests, answered from memory.
	r.clock.Advance(billing.DefaultLease + time.Second)
	if res := r.pass(b); res.Sent != 2 {
		t.Fatalf("takeover: %+v", res)
	}
	if len(r.fake.MeterEvents()) != 1 || len(r.fake.InvoiceItems()) != 1 || r.fake.Replays() != 2 {
		t.Fatalf("after takeover: %d events, %d items, %d replays", len(r.fake.MeterEvents()),
			len(r.fake.InvoiceItems()), r.fake.Replays())
	}
	for _, row := range r.rows("", statedb.BillingSyncSent) {
		if row.Kind == statedb.BillingSyncCustomer {
			continue
		}
		if row.Attempts != 2 || row.ProviderRef == "" {
			t.Fatalf("row %+v", row)
		}
	}
	// The leader that died cannot record over the one that finished.
	if done, err := r.db.FinishBillingSync(held[0].Key, "leader-a", statedb.BillingSyncOutcome{Sent: true}, nil); err != nil || done {
		t.Fatalf("stale leader recorded: %v %v", done, err)
	}
}

// ── pass-through ────────────────────────────────────────────────────────────

const azureScope = "/subscriptions/00000000-0000-0000-0000-0000000000aa"

func posting(customer, pool, currency, kind string, amount float64, rev int) statedb.CloudPosting {
	p := statedb.CloudPosting{Provider: "azure", Scope: azureScope, CustomerID: customer, PoolID: pool,
		Currency: currency, Kind: kind, Revision: rev, Amount: amount, USDRate: 1, EventID: "ue_x"}
	if currency == "eur" {
		p.USDRate = 1.1
	}
	if kind == metering.KindCloudCostMarkup {
		p.MarkupPercent = 10
	}
	return p
}

// postDay records the cloud's figures for day, final or not.
func (r *rig) postDay(day time.Time, final bool, postings ...statedb.CloudPosting) {
	r.t.Helper()
	now := r.clock.Now()
	_, err := r.db.ApplyCloudDay("azure", azureScope, day, func(st statedb.CloudDayState) (statedb.CloudDayWrite, bool) {
		d := statedb.CloudCostDay{Provider: "azure", Scope: azureScope, Day: day, CoveredAt: now, SyncedAt: now,
			Revision: st.Day.Revision + 1}
		if final {
			d.FinalAt = now
		}
		for i := range postings {
			postings[i].Day, postings[i].PostedAt = day, now
		}
		return statedb.CloudDayWrite{Day: d, Postings: postings}, true
	})
	if err != nil {
		r.t.Fatal(err)
	}
}

func TestPassThroughInvoicesFinalDaysAtCostAndMarkupApart(t *testing.T) {
	r := newRig(t)
	r.link("c-acme")
	e := r.engine("member-a")
	d1 := t0.Truncate(24 * time.Hour)
	d2 := d1.Add(24 * time.Hour)
	r.clock.Advance(48 * time.Hour)
	r.postDay(d1, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 12.34, 1),
		posting("c-acme", "gpu", "usd", metering.KindCloudCostMarkup, 1.234, 1),
		posting("c-globex", "cpu", "usd", metering.KindCloudCostActual, 50, 1))
	r.postDay(d2, false, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 7, 1))
	r.pass(e)
	items := r.fake.InvoiceItems()
	if len(items) != 2 {
		t.Fatalf("items %+v", items)
	}
	actual, markup := items[0], items[1]
	if actual.Metadata["cloop_kind"] != metering.KindCloudCostActual {
		actual, markup = markup, actual
	}
	if actual.Amount != 1234 || markup.Amount != 123 || actual.Discountable || markup.Discountable {
		t.Fatalf("amounts %+v / %+v", actual, markup)
	}
	for _, want := range []string{"Azure compute for pool gpu", "2026-11-20", "at cost", azureScope,
		"tag cloop-pool=gpu"} {
		if !strings.Contains(actual.Description, want) {
			t.Fatalf("description %q lacks %q", actual.Description, want)
		}
	}
	if !strings.Contains(markup.Description, "Markup of 10% on Azure compute for pool gpu") {
		t.Fatalf("markup description %q", markup.Description)
	}
	if actual.Period["start"] != d1.Unix() || actual.Period["end"] != d2.Unix()-1 {
		t.Fatalf("period %+v", actual.Period)
	}
	// The second day once it is final; the first again revised by the cloud.
	r.postDay(d2, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 7, 1))
	r.postDay(d1, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 13, 2),
		posting("c-acme", "gpu", "usd", metering.KindCloudCostMarkup, 1.3, 2))
	r.pass(e)
	items = r.fake.InvoiceItems()
	if len(items) != 5 {
		t.Fatalf("items %+v", items)
	}
	var corrections []stripetest.InvoiceItem
	for _, it := range items[2:] {
		if strings.HasPrefix(it.Description, "Correction") {
			corrections = append(corrections, it)
		}
	}
	if len(corrections) != 2 || corrections[0].Amount+corrections[1].Amount != 66+7 {
		t.Fatalf("corrections %+v", corrections)
	}
	// Revised down to nothing: a credit for what was invoiced.
	r.postDay(d2, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 0, 2))
	r.pass(e)
	items = r.fake.InvoiceItems()
	if credit := items[len(items)-1]; credit.Amount != -700 {
		t.Fatalf("credit %+v", credit)
	}
	if n := len(r.audits("billing.pass_through.invoice")); n != 6 {
		t.Fatalf("%d pass-through audit rows", n)
	}
	// Passes with nothing new invoice nothing.
	r.pass(e)
	if n := len(r.fake.InvoiceItems()); n != 6 {
		t.Fatalf("%d items after an idle pass", n)
	}
}

func TestPassThroughConvertsIntoTheBillingCurrency(t *testing.T) {
	r := newRig(t, func(s *billing.Settings) { s.Currency, s.RateFromUSD = "eur", 0.9 })
	r.link("c-acme")
	day := t0.Truncate(24 * time.Hour)
	r.clock.Advance(48 * time.Hour)
	gbp := posting("c-acme", "gpu", "gbp", metering.KindCloudCostActual, 10, 1)
	gbp.USDRate = 0 // the cloud gave no conversion
	r.postDay(day, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 100, 1),
		posting("c-acme", "gpu", "eur", metering.KindCloudCostMarkup, 5, 1), gbp)
	res := r.pass(r.engine("member-a"))
	items := r.fake.InvoiceItems()
	if len(items) != 2 {
		t.Fatalf("items %+v", items)
	}
	var usd, eur stripetest.InvoiceItem
	for _, it := range items {
		if it.Metadata["source_currency"] == "usd" {
			usd = it
		} else {
			eur = it
		}
	}
	if usd.Currency != "eur" || usd.Amount != 9000 || !strings.Contains(usd.Description, "100.00 USD, converted at 0.9 EUR per USD") {
		t.Fatalf("converted %+v", usd)
	}
	if eur.Currency != "eur" || eur.Amount != 500 {
		t.Fatalf("in the billing currency %+v", eur)
	}
	if len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "GBP") {
		t.Fatalf("problems %v", res.Problems)
	}
}

// ── notifications ───────────────────────────────────────────────────────────

// deliver hands ev to the engine as the webhook receives it.
func (r *rig) deliver(e *billing.Engine, ev stripetest.Event) (billing.WebhookOutcome, error) {
	body := ev.Body()
	h := http.Header{}
	h.Set(stripe.SignatureHeader, r.fake.Signature(body, r.clock.Now()))
	return e.HandleWebhook(context.Background(), h, body)
}

func (r *rig) costControl(customer string) statedb.CustomerBillingRow {
	r.t.Helper()
	b, _, err := r.db.GetCustomerBilling(customer)
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

func TestWebhookRefusesWhatStripeDidNotSign(t *testing.T) {
	r := newRig(t)
	a := r.link("c-acme")
	sub := r.fake.SetSubscription(a.ProviderCustomerID, "canceled", "price_cloop")
	ev := r.fake.SubscriptionEvent("customer.subscription.deleted", sub)
	e := r.engine("member-a")
	body := ev.Body()
	for name, sig := range map[string]string{
		"unsigned":    "",
		"forged":      stripe.Sign([]byte("whsec_attacker"), r.clock.Now(), body),
		"stale":       r.fake.Signature(body, r.clock.Now().Add(-10*time.Minute)),
		"other body":  r.fake.Signature([]byte(`{}`), r.clock.Now()),
		"from future": r.fake.Signature(body, r.clock.Now().Add(time.Hour)),
	} {
		h := http.Header{}
		if sig != "" {
			h.Set(stripe.SignatureHeader, sig)
		}
		if _, err := e.HandleWebhook(context.Background(), h, body); !errors.Is(err, billing.ErrWebhookRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if evs, _ := r.db.ListBillingWebhookEvents("stripe", 10); len(evs) != 0 {
		t.Fatalf("a refused delivery was recorded: %+v", evs)
	}
	if b := r.costControl("c-acme"); b.Status != statedb.CustomerBillingActive || b.Source != "" {
		t.Fatalf("billing moved: %+v", b)
	}
}

func TestWebhookReplayIsNotActedOnTwice(t *testing.T) {
	r := newRig(t)
	a := r.link("c-acme")
	sub := r.fake.SetSubscription(a.ProviderCustomerID, "past_due", "price_cloop")
	ev := r.fake.SubscriptionEvent("customer.subscription.updated", sub)
	e := r.engine("member-a")
	out, err := r.deliver(e, ev)
	if err != nil || out.Outcome != "applied" || out.CustomerID != "c-acme" {
		t.Fatalf("first: %v %+v", err, out)
	}
	if b := r.costControl("c-acme"); b.Status != statedb.CustomerBillingPastDue || b.Source != "stripe" {
		t.Fatalf("billing %+v", b)
	}
	reads := len(r.fake.Requests())
	// The same event again — Stripe's retry, or a replay within the
	// signature's tolerance: answered, not acted on.
	r.clock.Advance(time.Minute)
	out, err = r.deliver(e, ev)
	if err != nil || out.Outcome != "replay" {
		t.Fatalf("replay: %v %+v", err, out)
	}
	if len(r.fake.Requests()) != reads {
		t.Fatal("a replay read the account again")
	}
	if n := len(r.audits("billing.status.change")); n != 1 {
		t.Fatalf("%d status audit rows", n)
	}
	if n := len(r.audits("customer.billing.set")); n != 1 {
		t.Fatalf("%d billing audit rows", n)
	}
}

// TestWebhookOutOfOrderEventsLeaveTheLatestStanding: notifications arrive in
// any order; the hub reads the account back each time, so an old event that
// arrives last does not undo what a newer one brought.
func TestWebhookOutOfOrderEventsLeaveTheLatestStanding(t *testing.T) {
	r := newRig(t)
	a := r.link("c-acme")
	e := r.engine("member-a")
	sub := r.fake.SetSubscription(a.ProviderCustomerID, "active", "price_cloop")
	created := r.fake.SubscriptionEvent("customer.subscription.created", sub)
	r.clock.Advance(time.Minute)
	r.fake.SetSubscription(a.ProviderCustomerID, "past_due")
	failed := r.fake.Event("invoice.payment_failed", map[string]any{"id": "in_1", "object": "invoice",
		"customer": a.ProviderCustomerID, "status": "open"})
	updated := r.fake.SubscriptionEvent("customer.subscription.updated", sub)

	// Newest first.
	if out, err := r.deliver(e, updated); err != nil || out.Applied.Next.Status != "past_due" {
		t.Fatalf("updated: %v %+v", err, out)
	}
	// The creation, which said active, arrives late: Stripe still says
	// past_due.
	if out, err := r.deliver(e, created); err != nil || out.Outcome != "unchanged" || out.Applied.Next.Status != "past_due" {
		t.Fatalf("created, late: %v %+v", err, out)
	}
	if out, err := r.deliver(e, failed); err != nil || out.Outcome != "unchanged" {
		t.Fatalf("failed payment: %v %+v", err, out)
	}
	if b := r.costControl("c-acme"); b.Status != statedb.CustomerBillingPastDue {
		t.Fatalf("billing %+v", b)
	}
	// Paid: active again, and the customer's runs are released.
	r.fake.SetSubscription(a.ProviderCustomerID, "active")
	paid := r.fake.Event("invoice.paid", map[string]any{"id": "in_1", "object": "invoice",
		"customer": a.ProviderCustomerID, "status": "paid"})
	if out, err := r.deliver(e, paid); err != nil || out.Outcome != "applied" {
		t.Fatalf("paid: %v %+v", err, out)
	}
	if b := r.costControl("c-acme"); b.Status != statedb.CustomerBillingActive {
		t.Fatalf("billing %+v", b)
	}
	// Canceled, then the customer deleted: suspended.
	r.fake.SetSubscription(a.ProviderCustomerID, "canceled")
	if out, err := r.deliver(e, r.fake.SubscriptionEvent("customer.subscription.deleted", sub)); err != nil ||
		out.Applied.Next.Status != "canceled" {
		t.Fatalf("canceled: %v %+v", err, out)
	}
	if b := r.costControl("c-acme"); b.Status != statedb.CustomerBillingSuspended || !strings.Contains(b.Reason, sub) {
		t.Fatalf("billing %+v", b)
	}
	r.fake.DeleteCustomer(a.ProviderCustomerID)
	out, err := r.deliver(e, r.fake.Event("customer.deleted", map[string]any{"id": a.ProviderCustomerID,
		"object": "customer", "deleted": true}))
	if err != nil || out.Applied.Next.Status != "canceled" || !strings.Contains(out.Applied.Next.StatusDetail, "deleted") {
		t.Fatalf("deleted: %v %+v", err, out)
	}
}

func TestWebhookIgnoresWhatItDoesNotBill(t *testing.T) {
	r := newRig(t)
	r.link("c-acme")
	e := r.engine("member-a")
	stranger := r.fake.AddCustomer("not ours", nil)
	sub := r.fake.SetSubscription(stranger, "past_due")
	for _, ev := range []stripetest.Event{
		r.fake.SubscriptionEvent("customer.subscription.updated", sub),
		r.fake.Event("payment_intent.succeeded", map[string]any{"id": "pi_1", "object": "payment_intent"}),
		r.fake.Event("customer.subscription.updated", map[string]any{"id": "sub_x", "object": "subscription"}),
	} {
		out, err := r.deliver(e, ev)
		if err != nil || out.Outcome != "ignored" {
			t.Fatalf("%s: %v %+v", ev.Type, err, out)
		}
	}
	evs, _ := r.db.ListBillingWebhookEvents("stripe", 10)
	if len(evs) != 3 || evs[0].State != statedb.BillingEventIgnored {
		t.Fatalf("events %+v", evs)
	}
}

// TestWebhookThatCannotReadTheAccountIsRetried: reading the standing back
// fails; the event is left to Stripe's retry, which acts on it.
func TestWebhookThatCannotReadTheAccountIsRetried(t *testing.T) {
	r := newRig(t)
	a := r.link("c-acme")
	e := r.engine("member-a")
	sub := r.fake.SetSubscription(a.ProviderCustomerID, "unpaid", "price_cloop")
	ev := r.fake.SubscriptionEvent("customer.subscription.updated", sub)
	r.fake.Inject(stripetest.Fault{Method: http.MethodGet, Path: "/v1/subscriptions", Status: 500})
	if _, err := r.deliver(e, ev); err == nil || errors.Is(err, billing.ErrWebhookRefused) {
		t.Fatalf("failed read: %v", err)
	}
	stored, _ := r.db.ListBillingWebhookEvents("stripe", 1)
	if len(stored) != 1 || stored[0].State != statedb.BillingEventReceived || stored[0].LastError == "" {
		t.Fatalf("stored %+v", stored)
	}
	out, err := r.deliver(e, ev)
	if err != nil || out.Outcome != "applied" || out.Applied.Next.Status != "unpaid" {
		t.Fatalf("retry: %v %+v", err, out)
	}
	if b := r.costControl("c-acme"); b.Status != statedb.CustomerBillingSuspended {
		t.Fatalf("billing %+v", b)
	}
}

// ── what the journal cannot settle ──────────────────────────────────────────

// TestUnansweredUsageBecomesUnconfirmed: a meter event Stripe never answered
// is not sent again once Stripe may have forgotten its key; a person settles
// it.
func TestUnansweredUsageBecomesUnconfirmed(t *testing.T) {
	r := newRig(t)
	r.link("c-acme")
	r.use("m1", "c-acme", metering.KindModelCostUSD, 3, t0.Truncate(time.Hour).Add(time.Minute))
	r.clock.Advance(time.Hour)
	r.fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/billing/meter_events", Drop: true, Times: 1000})
	e := r.engine("member-a")
	for i := 0; i < 40 && len(r.rows(statedb.BillingSyncUsage, statedb.BillingSyncUnconfirmed)) == 0; i++ {
		r.pass(e)
		r.clock.Advance(time.Hour)
	}
	rows := r.rows(statedb.BillingSyncUsage, statedb.BillingSyncUnconfirmed)
	if len(rows) != 1 {
		t.Fatalf("unconfirmed %+v", r.rows(statedb.BillingSyncUsage, ""))
	}
	first := rows[0]
	if first.UncertainSince.Add(billing.DefaultKeyWindow).After(r.clock.Now()) {
		t.Fatalf("unconfirmed before the key window passed: %+v", first)
	}
	attempts := first.Attempts
	r.pass(e)
	if row, _, _ := r.db.GetBillingSync(first.Key); row.Attempts != attempts {
		t.Fatal("an unconfirmed row was sent again")
	}
	if n := len(r.audits("billing.journal.unconfirmed")); n != 1 {
		t.Fatalf("%d unconfirmed audit rows", n)
	}
	// The person checked Stripe: not there. Sent again, as a new request.
	if _, err := e.Resolve(first.Key, billing.ResolveResend, "", "admin", "test"); err != nil {
		t.Fatal(err)
	}
	r.fake.ClearFaults()
	r.pass(e)
	if row, _, _ := r.db.GetBillingSync(first.Key); row.State != statedb.BillingSyncSent {
		t.Fatalf("resent row %+v", row)
	}
	if n := len(r.fake.MeterEvents()); n != 1 {
		t.Fatalf("%d events", n)
	}
	if n := len(r.audits("billing.journal.resolve")); n != 1 {
		t.Fatalf("%d resolve audit rows", n)
	}
}

// TestUnansweredInvoiceItemIsFoundAtStripe: an invoice item Stripe created
// while answering with an error it then remembered under the key is found by
// its journal key once the key window has passed — invoiced once.
func TestUnansweredInvoiceItemIsFoundAtStripe(t *testing.T) {
	r := newRig(t)
	r.link("c-acme")
	day := t0.Truncate(24 * time.Hour)
	r.clock.Advance(48 * time.Hour)
	r.postDay(day, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 20, 1))
	r.fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/invoiceitems", After: true, Status: 500,
		Save: true})
	e := r.engine("member-a")
	for i := 0; i < 40; i++ {
		r.pass(e)
		if len(r.rows(statedb.BillingSyncPassThrough, statedb.BillingSyncSent)) == 1 {
			break
		}
		r.clock.Advance(time.Hour)
	}
	sent := r.rows(statedb.BillingSyncPassThrough, statedb.BillingSyncSent)
	items := r.fake.InvoiceItems()
	if len(sent) != 1 || len(items) != 1 || sent[0].ProviderRef != items[0].ID {
		t.Fatalf("sent %+v, items %+v", sent, items)
	}
}

// TestUnappliedInvoiceItemIsSentAgain: one that Stripe refused with an error
// it remembered, having created nothing, is not found and is sent again once
// Stripe has forgotten the key.
func TestUnappliedInvoiceItemIsSentAgain(t *testing.T) {
	r := newRig(t)
	r.link("c-acme")
	day := t0.Truncate(24 * time.Hour)
	r.clock.Advance(48 * time.Hour)
	r.postDay(day, true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 20, 1))
	r.fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/invoiceitems", Status: 500, Save: true})
	e := r.engine("member-a")
	for i := 0; i < 80; i++ {
		r.pass(e)
		if len(r.rows(statedb.BillingSyncPassThrough, statedb.BillingSyncSent)) == 1 {
			break
		}
		r.clock.Advance(time.Hour)
	}
	if items := r.fake.InvoiceItems(); len(items) != 1 {
		t.Fatalf("items %+v (rows %+v)", items, r.rows(statedb.BillingSyncPassThrough, ""))
	}
	if n := len(r.rows(statedb.BillingSyncPassThrough, statedb.BillingSyncUnconfirmed)); n != 0 {
		t.Fatalf("%d unconfirmed", n)
	}
}

// ── hosted pages and invoices ───────────────────────────────────────────────

func TestCheckoutPortalAndInvoices(t *testing.T) {
	r := newRig(t)
	e := r.engine("member-a")
	ctx := context.Background()
	if _, err := e.Checkout(ctx, "c-acme", "https://hub/ok", "https://hub/no"); !errors.Is(err, billing.ErrNotLinked) {
		t.Fatalf("unlinked: %v", err)
	}
	a := r.link("c-acme")
	s, err := e.Checkout(ctx, "c-acme", "https://hub/ok", "https://hub/no")
	if err != nil || s.URL == "" {
		t.Fatalf("checkout: %v %+v", err, s)
	}
	r.fake.SetSubscription(a.ProviderCustomerID, "active", "price_cloop")
	if _, err := e.RefreshStatus(ctx, "c-acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Checkout(ctx, "c-acme", "https://hub/ok", "https://hub/no"); !errors.Is(err, billing.ErrAlreadySubscribed) {
		t.Fatalf("subscribed: %v", err)
	}
	if p, err := e.Portal(ctx, "c-acme", "https://hub/"); err != nil || p.URL == "" {
		t.Fatalf("portal: %v %+v", err, p)
	}
	r.fake.AddInvoice(a.ProviderCustomerID, "open", 999)
	invs, err := e.Invoices(ctx, "c-acme", 10)
	if err != nil || len(invs) != 1 || invs[0].AmountDue != 999 {
		t.Fatalf("invoices: %v %+v", err, invs)
	}
	if _, err := e.Invoices(ctx, "c-globex", 10); !errors.Is(err, billing.ErrNotLinked) {
		t.Fatalf("unlinked invoices: %v", err)
	}
	// Unlinked: nothing more is reported, and pages are refused.
	if removed, err := e.Unlink("c-acme", "admin", "test"); err != nil || !removed {
		t.Fatalf("unlink: %v %v", removed, err)
	}
	if _, err := e.Portal(ctx, "c-acme", "https://hub/"); !errors.Is(err, billing.ErrNotLinked) {
		t.Fatalf("portal after unlink: %v", err)
	}
	if n := len(r.audits("billing.account.unlink")); n != 1 {
		t.Fatalf("%d unlink rows", n)
	}
}

func TestEngineRefusesAMeterOfTheCloudsBill(t *testing.T) {
	db := statedbtest.Open(t)
	fake := stripetest.New(t)
	p, err := stripe.New(stripe.Config{SecretKey: func() ([]byte, error) { return []byte(fake.SecretKey), nil },
		APIBase: fake.URL(), HTTPClient: fake.Client()})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range [][]billing.Meter{
		{{Kind: metering.KindCloudCostActual, Name: "x"}},
		{{Kind: metering.KindModelCostUSD, Name: "a"}, {Kind: metering.KindModelCostUSD, Name: "b"}},
		{{Kind: metering.KindModelCostUSD}},
		{{Kind: metering.KindModelCostUSD, Name: "a", DivideBy: -1}},
	} {
		if _, err := billing.NewEngine(db, p, billing.Settings{Meters: m}); err == nil {
			t.Errorf("meters %+v were taken", m)
		}
	}
}

// ── what the review found ───────────────────────────────────────────────────

// TestALeaderDeadForADayIsNotResentBlind: the leader dies after Stripe took
// its report, and no pass runs for longer than Stripe keeps idempotency keys.
// The next leader must not send the report again under a key Stripe may have
// forgotten: the invoice item is looked for and found, and the meter event —
// which cannot be looked for — waits for a person.
func TestALeaderDeadForADayIsNotResentBlind(t *testing.T) {
	r := newRig(t)
	r.link("c-acme")
	hour := t0.Truncate(time.Hour)
	r.use("m1", "c-acme", metering.KindModelCostUSD, 4, hour.Add(10*time.Minute))
	r.postDay(t0.Truncate(24*time.Hour), true, posting("c-acme", "gpu", "usd", metering.KindCloudCostActual, 12.34, 1))
	r.clock.Advance(time.Hour)
	a := r.engine("leader-a")
	billing.SetBeforeRecord(a, func() bool { return true })
	if _, err := a.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.clock.Advance(30 * time.Hour)
	b := r.engine("leader-b")
	r.pass(b)
	if n, m := len(r.fake.MeterEvents()), len(r.fake.InvoiceItems()); n != 1 || m != 1 {
		t.Fatalf("after the gap: %d meter events, %d invoice items", n, m)
	}
	if rows := r.rows(statedb.BillingSyncUsage, statedb.BillingSyncUnconfirmed); len(rows) != 1 {
		t.Fatalf("the meter event is not held for a person: %+v", r.rows(statedb.BillingSyncUsage, ""))
	}
	sent := r.rows(statedb.BillingSyncPassThrough, statedb.BillingSyncSent)
	if len(sent) != 1 || sent[0].ProviderRef != r.fake.InvoiceItems()[0].ID {
		t.Fatalf("the invoice item was not found: %+v", r.rows(statedb.BillingSyncPassThrough, ""))
	}
}

// TestACreationStripeAppliedIsFoundAndLinked: Stripe created the customer and
// answered with an error it then remembered under the key. Once the key
// window has passed the customer is found by the hub's marks on it — and
// linked, not only recorded.
func TestACreationStripeAppliedIsFoundAndLinked(t *testing.T) {
	r := newRig(t)
	r.fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/customers", After: true, Status: 500, Save: true})
	e := r.engine("member-a")
	a, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", By: "admin"})
	if err != nil || a.Linked() {
		t.Fatalf("link: %v %+v", err, a)
	}
	for i := 0; i < 40; i++ {
		r.clock.Advance(time.Hour)
		r.pass(e)
		if a, _, _ = r.db.GetBillingAccount("c-acme"); a.Linked() {
			break
		}
	}
	cs := r.fake.Customers()
	if !a.Linked() || len(cs) != 1 || a.ProviderCustomerID != cs[0].ID {
		t.Fatalf("account %+v, customers %+v", a, cs)
	}
	if row, _, _ := r.db.GetBillingSync(billing.CustomerKey("stripe", "c-acme", 1)); row.State != statedb.BillingSyncSent {
		t.Fatalf("creation row %+v", row)
	}
	// A second link request finds it linked; Stripe has one customer still.
	if b, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", By: "admin"}); err != nil ||
		b.ProviderCustomerID != a.ProviderCustomerID || len(r.fake.Customers()) != 1 {
		t.Fatalf("relink: %v %+v", err, b)
	}
}

// TestAPersonSettlingACreationLinksTheCustomer: a creation a person settles as
// delivered — they found the customer at Stripe — links the customer to it,
// and the leader then reports its usage.
func TestAPersonSettlingACreationLinksTheCustomer(t *testing.T) {
	r := newRig(t)
	r.fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/customers", Status: 503, Times: 1000})
	e := r.engine("member-a")
	if _, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	r.fake.ClearFaults()
	existing := r.fake.AddCustomer("made by hand", nil)
	key := billing.CustomerKey("stripe", "c-acme", 1)
	if _, err := e.Resolve(key, billing.ResolveDelivered, "", "admin", "test"); err == nil {
		t.Fatal("delivered without naming the customer")
	}
	if _, err := e.Resolve(key, billing.ResolveDelivered, existing, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	a, _, _ := r.db.GetBillingAccount("c-acme")
	if !a.Linked() || a.ProviderCustomerID != existing {
		t.Fatalf("account %+v", a)
	}
	r.use("m1", "c-acme", metering.KindModelCostUSD, 1, t0.Truncate(time.Hour).Add(time.Minute))
	r.clock.Advance(time.Hour)
	r.pass(e)
	if evs := r.fake.MeterEvents(); len(evs) != 1 || evs[0].Payload["stripe_customer_id"] != existing {
		t.Fatalf("events %+v", evs)
	}
}

// TestAMissedStatusReadIsMadeAgain: the first read of an adopted account
// fails; the leader's passes read it again until it succeeds.
func TestAMissedStatusReadIsMadeAgain(t *testing.T) {
	r := newRig(t)
	existing := r.fake.AddCustomer("already unpaid", nil)
	r.fake.SetSubscription(existing, "unpaid", "price_cloop")
	r.fake.Inject(stripetest.Fault{Method: http.MethodGet, Path: "/v1/subscriptions", Status: 500})
	e := r.engine("member-a")
	a, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", ExistingRef: existing, By: "admin"})
	if err != nil || !a.Linked() || a.Status != "" {
		t.Fatalf("link: %v %+v", err, a)
	}
	r.pass(e)
	if a, _, _ = r.db.GetBillingAccount("c-acme"); a.Status != string(billing.StatusUnpaid) {
		t.Fatalf("status after a pass %q", a.Status)
	}
	if b, _, _ := r.db.GetCustomerBilling("c-acme"); b.Status != statedb.CustomerBillingSuspended {
		t.Fatalf("billing %+v", b)
	}
	// Fresh: not read again until it is stale.
	reads := len(r.fake.Requests())
	r.pass(e)
	if len(r.fake.Requests()) != reads {
		t.Fatal("a fresh status was read again")
	}
	r.clock.Advance(billing.StatusMaxAge + time.Minute)
	r.pass(e)
	if len(r.fake.Requests()) == reads {
		t.Fatal("a stale status was not read again")
	}
}

// TestALinkInProgressIsNotRedirectedInSilence: asking to link another account
// while a link is pending is refused, not dropped.
func TestALinkInProgressIsNotRedirectedInSilence(t *testing.T) {
	r := newRig(t)
	r.fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/customers", Status: 503})
	e := r.engine("member-a")
	if _, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	other := r.fake.AddCustomer("elsewhere", nil)
	if _, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", ExistingRef: other,
		By: "admin"}); !errors.Is(err, billing.ErrLinkPending) {
		t.Fatalf("redirected link: %v", err)
	}
}

// TestALinkRequestMadeADayLaterIsNotSentBlind: the immediate send of a link
// request honours the key window as the leader does.
func TestALinkRequestMadeADayLaterIsNotSentBlind(t *testing.T) {
	r := newRig(t)
	r.fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/customers", After: true, Drop: true})
	e := r.engine("member-a")
	if _, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	r.clock.Advance(30 * time.Hour)
	a, err := e.Link(context.Background(), billing.LinkRequest{CustomerID: "c-acme", By: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if cs := r.fake.Customers(); len(cs) != 1 || !a.Linked() || a.ProviderCustomerID != cs[0].ID {
		t.Fatalf("account %+v, customers %+v", a, cs)
	}
}
