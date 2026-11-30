package paypal_test

// The PayPal provider against the fake PayPal server: tokens, invoices made
// once, notifications verified, and an account's standing read back.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/billing/paypal"
	"github.com/blechschmidt/cloop/pkg/billing/paypal/paypaltest"
	"github.com/blechschmidt/cloop/pkg/config"
)

var t0 = time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)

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

const planID = "P-0ABCDEFGHJKMNPQRSTVWXYZ1"

func rig(t *testing.T, mutate ...func(*paypal.Config)) (*paypal.Provider, *paypaltest.Server, *clock) {
	t.Helper()
	fake := paypaltest.New(t)
	c := &clock{t: t0}
	fake.SetNow(c.Now)
	fake.AddPlan(planID)
	cfg := paypal.Config{
		ClientID:     func() ([]byte, error) { return []byte(fake.ClientID), nil },
		ClientSecret: func() ([]byte, error) { return []byte(fake.ClientSecret), nil },
		WebhookID:    fake.WebhookID,
		APIBase:      fake.URL(),
		HTTPClient:   noKeepAlive(fake.Client()),
		CertHosts:    []string{fake.Host()},
		CertRoots:    fake.CertRoots(),
		CertName:     paypaltest.CertName,
		Now:          c.Now,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	p, err := paypal.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p, fake, c
}

// noKeepAlive is client on connections it does not reuse: Go's transport
// would otherwise send a request again by itself when a reused connection
// closes before the answer, hiding the lost answers these tests are about.
func noKeepAlive(client *http.Client) *http.Client {
	tr := client.Transport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// spec is an invoice of acme's under number, its journal key derived from
// the number so two specs are two rows.
func spec(number string) billing.InvoiceSpec {
	key := "invoice/paypal/cus_acme/" + number + "/1"
	return billing.InvoiceSpec{Key: key, IdempotencyKey: billing.IdempotencyKey(key), Number: number,
		CustomerRef: paypal.CustomerRef("cus_acme"), CustomerID: "cus_acme", Slug: "acme", Name: "Acme Corp",
		Email: "ap@acme.example", Currency: "usd",
		Period: billing.Period{Start: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
			End: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}, Date: t0.Truncate(24 * time.Hour),
		Lines: []billing.InvoiceLine{
			{Kind: "model_cost_usd", Name: "Model usage, November 2026", Description: "Model API usage.", AmountMinor: 12345},
			{Kind: "executor_seconds", Name: "Executor runtime, November 2026", Description: "3.50 executor-hours.",
				AmountMinor: 700},
		}}
}

func TestNewRefusesWhatItCannotUse(t *testing.T) {
	open := func() ([]byte, error) { return []byte("x"), nil }
	for name, cfg := range map[string]paypal.Config{
		"no credentials":   {},
		"http api":         {ClientID: open, ClientSecret: open, APIBase: "http://api-m.paypal.com"},
		"payment term":     {ClientID: open, ClientSecret: open, PaymentTerm: "NET_7"},
		"verification":     {ClientID: open, ClientSecret: open, Verification: "trust"},
		"plan":             {ClientID: open, ClientSecret: open, PlanID: "P-short"},
		"credentials in a": {ClientID: open, ClientSecret: open, APIBase: "https://user:pass@api-m.paypal.com"},
	} {
		if _, err := paypal.New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ── tokens ──────────────────────────────────────────────────────────────────

// TestTokenIsKeptAndFetchedAgainBeforeItExpires: one token serves every
// request until shortly before PayPal says it expires; then a new one is
// fetched, before PayPal would refuse the old one.
func TestTokenIsKeptAndFetchedAgainBeforeItExpires(t *testing.T) {
	p, fake, c := rig(t)
	fake.SetTokenTTL(time.Hour)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := p.ListInvoices(ctx, "cloop-cus_acme", 10); err != nil {
			t.Fatal(err)
		}
	}
	if n := fake.TokenRequests(); n != 1 {
		t.Fatalf("%d tokens for three requests", n)
	}
	c.Advance(56 * time.Minute) // inside the five-minute margin
	if _, err := p.ListInvoices(ctx, "cloop-cus_acme", 10); err != nil {
		t.Fatal(err)
	}
	if n := fake.TokenRequests(); n != 2 {
		t.Fatalf("%d tokens after the first neared its expiry", n)
	}
	for _, r := range fake.Requests() {
		if r.Status == http.StatusUnauthorized {
			t.Fatalf("a request was refused for its token: %+v", r)
		}
	}
}

// TestAnExpiredTokenIsReplacedAndTheRequestAskedAgain: PayPal refuses a token
// before its time — it expired early, or was revoked — and the provider
// fetches a new one and asks again, once: the invoice is made once.
func TestAnExpiredTokenIsReplacedAndTheRequestAskedAgain(t *testing.T) {
	p, fake, _ := rig(t)
	ctx := context.Background()
	if _, err := p.ListInvoices(ctx, "cloop-cus_acme", 10); err != nil {
		t.Fatal(err)
	}
	fake.ExpireTokens()
	id, err := p.CreateInvoice(ctx, spec("CLOOP-2611-AAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	invs := fake.Invoices()
	if len(invs) != 1 || invs[0].ID != id || invs[0].Status != "SENT" {
		t.Fatalf("invoices %+v", invs)
	}
	if n := fake.TokenRequests(); n != 2 {
		t.Fatalf("%d tokens, want the first and its replacement", n)
	}
	refused := 0
	for _, r := range fake.Requests() {
		if r.Status == http.StatusUnauthorized {
			refused++
		}
	}
	if refused != 1 {
		t.Fatalf("%d requests refused for their token, want the one that found it expired", refused)
	}
	// Credentials PayPal refuses: an auth failure, which names no secret.
	bad, _, _ := rig(t, func(c *paypal.Config) {
		c.ClientSecret = func() ([]byte, error) { return []byte("ESECRETTHATISWRONG123"), nil }
	})
	_, err = bad.ListInvoices(ctx, "cloop-cus_acme", 10)
	be, ok := billing.AsError(err)
	if !ok || !be.Auth || be.Retry || strings.Contains(err.Error(), "ESECRETTHATISWRONG123") {
		t.Fatalf("bad credentials: %v (%+v)", err, be)
	}
}

// TestConcurrentRequestsShareOneToken: requests made at once wait for the one
// token being fetched rather than fetching their own.
func TestConcurrentRequestsShareOneToken(t *testing.T) {
	p, fake, _ := rig(t)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.ListInvoices(context.Background(), "cloop-cus_acme", 10)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := fake.TokenRequests(); n != 1 {
		t.Fatalf("%d tokens for eight concurrent requests", n)
	}
}

// ── invoices ────────────────────────────────────────────────────────────────

func TestCreateInvoiceMakesAndSendsIt(t *testing.T) {
	p, fake, _ := rig(t)
	s := spec("CLOOP-2611-BBBBBBBBBB")
	s.CreditMinor, s.CreditNote = 45, "Credit for cloud cost revised down."
	id, err := p.CreateInvoice(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	inv, ok := fake.Invoice(id)
	if !ok || inv.Status != "SENT" || inv.SentTimes != 1 {
		t.Fatalf("invoice %+v", inv)
	}
	d := inv.Detail
	if d.InvoiceNumber != s.Number || d.Reference != "cloop-cus_acme" || d.CurrencyCode != "USD" ||
		d.InvoiceDate != "2026-12-02" || d.PaymentTerm.TermType != "NET_30" || d.PaymentTerm.DueDate != "2027-01-01" {
		t.Fatalf("detail %+v", d)
	}
	if len(inv.Items) != 2 || inv.Items[0].UnitAmount.Value != "123.45" || inv.Items[0].Quantity != "1" ||
		inv.Items[0].UnitOfMeasure != "AMOUNT" || inv.Items[1].UnitAmount.Value != "7.00" {
		t.Fatalf("items %+v", inv.Items)
	}
	if inv.Amount.Value != "130.00" || inv.Discount != 45 {
		t.Fatalf("total %+v, discount %d", inv.Amount, inv.Discount)
	}
	if !strings.Contains(d.Note, "November 2026") || !strings.Contains(d.Note, "revised down") ||
		!strings.Contains(d.Memo, s.Key) {
		t.Fatalf("note %q memo %q", d.Note, d.Memo)
	}
	if inv.PrimaryRecipients[0].BillingInfo.EmailAddress != "ap@acme.example" {
		t.Fatalf("recipient %+v", inv.PrimaryRecipients)
	}
	for _, r := range fake.Requests() {
		if r.Method == http.MethodPost && strings.HasPrefix(r.Path, "/v2/invoicing/invoices") && r.RequestID == "" {
			t.Fatalf("%s %s carried no PayPal-Request-Id", r.Method, r.Path)
		}
	}
	// Sent again, as a retry would: found by its number, nothing new.
	again, err := p.CreateInvoice(context.Background(), s)
	if err != nil || again != id || len(fake.Invoices()) != 1 || fake.Count(http.MethodPost, "/v2/invoicing/invoices/") != 1 {
		t.Fatalf("retry: %v %s, %d invoices", err, again, len(fake.Invoices()))
	}
}

// TestACrashBetweenCreateAndSendMakesOneInvoice: the process makes the draft
// and dies before sending it — its send never answered. Sent again, the row
// finds the draft by its number and sends it: one invoice, sent once.
func TestACrashBetweenCreateAndSendMakesOneInvoice(t *testing.T) {
	p, fake, c := rig(t)
	fake.Inject(paypaltest.Fault{Method: http.MethodPost, Path: "/v2/invoicing/invoices/", Drop: true})
	s := spec("CLOOP-2611-CCCCCCCCCC")
	_, err := p.CreateInvoice(context.Background(), s)
	be, ok := billing.AsError(err)
	if !ok || !be.Retry || !be.Uncertain {
		t.Fatalf("lost send: %v %+v", err, be)
	}
	invs := fake.Invoices()
	if len(invs) != 1 || invs[0].Status != "DRAFT" {
		t.Fatalf("after the crash: %+v", invs)
	}
	c.Advance(10 * time.Minute)
	id, err := p.CreateInvoice(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	invs = fake.Invoices()
	if len(invs) != 1 || invs[0].ID != id || invs[0].Status != "SENT" || invs[0].SentTimes != 1 {
		t.Fatalf("after the retry: %+v", invs)
	}
	if n := fake.Count(http.MethodPost, "/v2/invoicing/invoices"); n != 3 {
		t.Fatalf("%d POSTs to invoices: want one creation and two sends", n)
	}
}

// TestALostCreationIsFoundNotMadeAgain: PayPal made the draft and the answer
// was lost. Sent again at once, while search has not indexed it, the same
// PayPal-Request-Id is answered from memory; later, with the request ID
// forgotten, the number PayPal refuses a second invoice under finds it.
func TestALostCreationIsFoundNotMadeAgain(t *testing.T) {
	p, fake, c := rig(t)
	fake.SetSearchLag(time.Hour)
	fake.Inject(paypaltest.Fault{Method: http.MethodPost, Path: "/v2/invoicing/invoices", After: true, Drop: true})
	s := spec("CLOOP-2611-DDDDDDDDDD")
	if _, err := p.CreateInvoice(context.Background(), s); err == nil {
		t.Fatal("a lost answer succeeded")
	}
	id, err := p.CreateInvoice(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if invs := fake.Invoices(); len(invs) != 1 || invs[0].ID != id || invs[0].Status != "SENT" || fake.Replays() != 1 {
		t.Fatalf("invoices %+v, replays %d", invs, fake.Replays())
	}

	// Another invoice whose answer is lost, retried after PayPal forgot the
	// request ID and before search finds the invoice: PayPal refuses the
	// number, and the provider waits rather than guess.
	s2 := spec("CLOOP-2611-EEEEEEEEEE")
	fake.Inject(paypaltest.Fault{Method: http.MethodPost, Path: "/v2/invoicing/invoices", After: true, Drop: true})
	if _, err := p.CreateInvoice(context.Background(), s2); err == nil {
		t.Fatal("a lost answer succeeded")
	}
	c.Advance(73 * time.Hour) // the request ID is forgotten
	fake.SetSearchLag(100 * time.Hour)
	_, err = p.CreateInvoice(context.Background(), s2)
	be, ok := billing.AsError(err)
	if !ok || !be.Retry || be.Uncertain || len(fake.Invoices()) != 2 {
		t.Fatalf("duplicate number before search has it: %v %+v, %d invoices", err, be, len(fake.Invoices()))
	}
	fake.SetSearchLag(0)
	id2, err := p.CreateInvoice(context.Background(), s2)
	if err != nil {
		t.Fatal(err)
	}
	if inv, _ := fake.Invoice(id2); inv.Status != "SENT" || len(fake.Invoices()) != 2 {
		t.Fatalf("found: %+v, %d invoices", inv, len(fake.Invoices()))
	}
}

// TestAnotherInvoiceUnderTheNumberIsAConflict: an invoice someone made under
// the hub's number for another customer is not taken for this one.
func TestAnotherInvoiceUnderTheNumberIsAConflict(t *testing.T) {
	p, fake, _ := rig(t)
	fake.AddInvoice("CLOOP-2611-FFFFFFFFFF", "someone-else", "usd", "SENT", 100, t0, t0.AddDate(0, 0, 30))
	_, err := p.CreateInvoice(context.Background(), spec("CLOOP-2611-FFFFFFFFFF"))
	be, ok := billing.AsError(err)
	if !ok || !be.KeyConflict {
		t.Fatalf("conflict: %v %+v", err, be)
	}
	if len(fake.Invoices()) != 1 {
		t.Fatalf("an invoice was made: %+v", fake.Invoices())
	}
}

func TestCreateInvoiceRefusesWhatPayPalWould(t *testing.T) {
	p, fake, _ := rig(t)
	for name, mutate := range map[string]func(*billing.InvoiceSpec){
		"long number": func(s *billing.InvoiceSpec) { s.Number = strings.Repeat("X", 26) },
		"currency":    func(s *billing.InvoiceSpec) { s.Currency = "huf" },
		"no lines":    func(s *billing.InvoiceSpec) { s.Lines = nil },
		"no email":    func(s *billing.InvoiceSpec) { s.Email = "" },
		"zero line":   func(s *billing.InvoiceSpec) { s.Lines[0].AmountMinor = 0 },
		"credit":      func(s *billing.InvoiceSpec) { s.CreditMinor = 99999 },
	} {
		s := spec("CLOOP-2611-GGGGGGGGGG")
		mutate(&s)
		_, err := p.CreateInvoice(context.Background(), s)
		if be, ok := billing.AsError(err); !ok || be.Retry || be.Uncertain {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(fake.Requests()) != 0 {
		t.Fatalf("refused invoices reached PayPal: %+v", fake.Requests())
	}
}

func TestErrorsSayWhetherARequestMayHaveApplied(t *testing.T) {
	p, fake, _ := rig(t)
	ctx := context.Background()
	fake.Inject(paypaltest.Fault{Method: http.MethodPost, Path: "/v2/invoicing/invoices", Status: 503})
	_, err := p.CreateInvoice(ctx, spec("CLOOP-2611-HHHHHHHHHH"))
	if be, ok := billing.AsError(err); !ok || !be.Retry || !be.Uncertain || be.RequestID == "" {
		t.Fatalf("503: %v %+v", err, be)
	}
	fake.Inject(paypaltest.Fault{Method: http.MethodPost, Path: "/v2/invoicing/invoices", Status: 429,
		Name: "RATE_LIMIT_REACHED", RetryAfter: 30})
	_, err = p.CreateInvoice(ctx, spec("CLOOP-2611-HHHHHHHHHH"))
	if be, ok := billing.AsError(err); !ok || !be.Retry || be.Uncertain || be.RetryAfter != 30*time.Second {
		t.Fatalf("429: %v %+v", err, be)
	}
	// A search that is not answered is no uncertainty: it changes nothing.
	fake.Inject(paypaltest.Fault{Method: http.MethodPost, Path: "/v2/invoicing/search-invoices", Drop: true})
	_, err = p.ListInvoices(ctx, "cloop-cus_acme", 5)
	if be, ok := billing.AsError(err); !ok || !be.Retry || be.Uncertain {
		t.Fatalf("lost search: %v %+v", err, be)
	}
	if len(fake.Invoices()) != 0 {
		t.Fatalf("%d invoices", len(fake.Invoices()))
	}
}

func TestReconcileFindsASentInvoiceAndNotADraft(t *testing.T) {
	p, fake, _ := rig(t)
	ctx := context.Background()
	s := spec("CLOOP-2611-JJJJJJJJJJ")
	req := mustJSON(t, s)
	if _, found, err := p.Reconcile(ctx, "invoice", req, t0); err != nil || found {
		t.Fatalf("before: %v %v", found, err)
	}
	fake.Inject(paypaltest.Fault{Method: http.MethodPost, Path: "/v2/invoicing/invoices/", Drop: true})
	_, _ = p.CreateInvoice(ctx, s)
	if _, found, err := p.Reconcile(ctx, "invoice", req, t0); err != nil || found {
		t.Fatalf("a draft was found as sent: %v %v", found, err)
	}
	id, err := p.CreateInvoice(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if ref, found, err := p.Reconcile(ctx, "invoice", req, t0); err != nil || !found || ref != id {
		t.Fatalf("sent: %s %v %v", ref, found, err)
	}
	if _, _, err := p.Reconcile(ctx, "usage", "{}", t0); !errors.Is(err, billing.ErrCannotReconcile) {
		t.Fatalf("usage: %v", err)
	}
}

func TestListInvoicesNewestFirst(t *testing.T) {
	p, fake, c := rig(t)
	ctx := context.Background()
	first, err := p.CreateInvoice(ctx, spec("CLOOP-2610-KKKKKKKKKK"))
	if err != nil {
		t.Fatal(err)
	}
	c.Advance(time.Hour)
	second, err := p.CreateInvoice(ctx, spec("CLOOP-2611-KKKKKKKKKK"))
	if err != nil {
		t.Fatal(err)
	}
	fake.AddInvoice("OTHER-1", "cloop-cus_globex", "usd", "SENT", 5, t0, t0)
	fake.PayInvoice(first)
	invs, err := p.ListInvoices(ctx, "cloop-cus_acme", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(invs) != 2 || invs[0].ID != second || invs[1].ID != first {
		t.Fatalf("invoices %+v", invs)
	}
	if invs[1].Status != "paid" || invs[1].AmountPaid != 13045 || invs[1].AmountRemaining != 0 ||
		invs[0].Status != "sent" || invs[0].AmountRemaining != 13045 || invs[0].HostedURL == "" ||
		invs[0].DueDate.Format("2006-01-02") != "2027-01-01" || invs[0].Number != "CLOOP-2611-KKKKKKKKKK" {
		t.Fatalf("fields %+v", invs)
	}
}

// ── customers and standing ──────────────────────────────────────────────────

func TestCustomersNeedAnAddressAndAskPayPalNothing(t *testing.T) {
	p, fake, _ := rig(t)
	if err := p.CheckCustomer(billing.CustomerSpec{CustomerID: "cus_x", Slug: "x"}); err == nil {
		t.Fatal("a customer without a billing contact was taken")
	}
	if err := p.CheckCustomer(billing.CustomerSpec{CustomerID: "cus_x", Email: "ap@x.example",
		ExistingRef: "has space"}); err == nil {
		t.Fatal("a reference with a space was taken")
	}
	ref, err := p.EnsureCustomer(context.Background(), billing.CustomerSpec{CustomerID: "cus_x", Email: "ap@x.example"})
	if err != nil || ref != "cloop-cus_x" {
		t.Fatalf("ref %q %v", ref, err)
	}
	ref, err = p.EnsureCustomer(context.Background(), billing.CustomerSpec{CustomerID: "cus_x", ExistingRef: "ACME-7"})
	if err != nil || ref != "ACME-7" {
		t.Fatalf("existing %q %v", ref, err)
	}
	if len(fake.Requests()) != 0 {
		t.Fatalf("PayPal was asked: %+v", fake.Requests())
	}
}

// TestStandingFollowsTheInvoices: nothing overdue is active; an invoice
// unpaid past its due date is past due, and unpaid once it has been for the
// suspension period; paid or cancelled, it no longer counts.
func TestStandingFollowsTheInvoices(t *testing.T) {
	p, fake, c := rig(t, func(cfg *paypal.Config) { cfg.SuspendAfter = 10 * 24 * time.Hour })
	ctx := context.Background()
	q := billing.AccountQuery{CustomerRef: "cloop-cus_acme"}
	status := func() billing.AccountState {
		t.Helper()
		st, err := p.AccountStatus(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := status(); st.Status != billing.StatusActive {
		t.Fatalf("no invoices: %+v", st)
	}
	id, err := p.CreateInvoice(ctx, spec("CLOOP-2611-LLLLLLLLLL"))
	if err != nil {
		t.Fatal(err)
	}
	fake.AddInvoice("OTHER-2", "cloop-cus_globex", "usd", "SENT", 5, t0.AddDate(0, 0, -90), t0.AddDate(0, 0, -60))
	if st := status(); st.Status != billing.StatusActive {
		t.Fatalf("sent, not due: %+v", st)
	}
	c.Advance(32 * 24 * time.Hour) // due 2027-01-01, now 2027-01-03
	st := status()
	if st.Status != billing.StatusPastDue || !strings.Contains(st.Detail, "CLOOP-2611-LLLLLLLLLL") ||
		!strings.Contains(st.Detail, "130.45 USD owed") {
		t.Fatalf("overdue: %+v", st)
	}
	c.Advance(9 * 24 * time.Hour)
	if st := status(); st.Status != billing.StatusUnpaid {
		t.Fatalf("overdue for the suspension period: %+v", st)
	}
	fake.PayInvoice(id)
	if st := status(); st.Status != billing.StatusActive {
		t.Fatalf("paid: %+v", st)
	}
	late := fake.AddInvoice("CLOOP-2612-MMMMMMMMMM", "cloop-cus_acme", "usd", "SENT", 900, c.Now().AddDate(0, 0, -40),
		c.Now().AddDate(0, 0, -20))
	if st := status(); st.Status != billing.StatusUnpaid {
		t.Fatalf("another overdue: %+v", st)
	}
	fake.CancelInvoice(late)
	if st := status(); st.Status != billing.StatusActive {
		t.Fatalf("cancelled: %+v", st)
	}
}

// TestStandingWithABasePlan: the subscription counts once a plan is
// configured, and the worse of it and the invoices stands; a subscription
// that is another customer's does not count, whoever names it.
func TestStandingWithABasePlan(t *testing.T) {
	p, fake, _ := rig(t, func(cfg *paypal.Config) { cfg.PlanID = planID })
	ctx := context.Background()
	sub := fake.AddSubscription(planID, "cloop-cus_acme", "ACTIVE")
	other := fake.AddSubscription(planID, "cloop-cus_globex", "CANCELLED")
	read := func(stored, hint string) billing.AccountState {
		t.Helper()
		st, err := p.AccountStatus(ctx, billing.AccountQuery{CustomerRef: "cloop-cus_acme", SubscriptionID: stored,
			Hint: hint})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := read("", sub); st.Status != billing.StatusActive || st.SubscriptionID != sub {
		t.Fatalf("active: %+v", st)
	}
	if st := read(sub, other); st.Status != billing.StatusActive || st.SubscriptionID != sub {
		t.Fatalf("another's subscription counted: %+v", st)
	}
	fake.FailPayments(sub, 2, 4900)
	if st := read(sub, ""); st.Status != billing.StatusPastDue || !strings.Contains(st.Detail, "failed payments") {
		t.Fatalf("failing payments: %+v", st)
	}
	fake.SetSubscriptionStatus(sub, "SUSPENDED")
	if st := read(sub, ""); st.Status != billing.StatusUnpaid {
		t.Fatalf("suspended: %+v", st)
	}
	fake.SetSubscriptionStatus(sub, "CANCELLED")
	if st := read(sub, ""); st.Status != billing.StatusCanceled {
		t.Fatalf("cancelled: %+v", st)
	}
	if st := read("I-NOSUCHSUBSCRIPTION", ""); st.Status != billing.StatusActive || st.SubscriptionID != "" {
		t.Fatalf("a subscription PayPal does not have: %+v", st)
	}
	// Without a plan, subscriptions are not read at all.
	noPlan, _, _ := rig(t)
	if st, err := noPlan.AccountStatus(ctx, billing.AccountQuery{CustomerRef: "cloop-cus_acme",
		SubscriptionID: sub}); err != nil || st.Status != billing.StatusActive {
		t.Fatalf("no plan: %+v %v", st, err)
	}
}

func TestCheckoutOpensPayPalsSubscriptionPage(t *testing.T) {
	p, fake, _ := rig(t, func(cfg *paypal.Config) { cfg.PlanID, cfg.BrandName = planID, "Example Cloud" })
	sess, err := p.Checkout(context.Background(), billing.CheckoutSpec{CustomerRef: "cloop-cus_acme", CustomerID: "cus_acme",
		SuccessURL: "https://hub.example/?billing=checkout_done", CancelURL: "https://hub.example/?billing=canceled"})
	if err != nil {
		t.Fatal(err)
	}
	sub, ok := fake.Subscription(sess.ID)
	if !ok || sess.SubscriptionID != sess.ID || !strings.HasPrefix(sess.URL, "https://") ||
		!strings.Contains(sess.URL, "ba_token=") || sub.CustomID != "cloop-cus_acme" || sub.Status != "APPROVAL_PENDING" ||
		sub.Context["brand_name"] != "Example Cloud" || sub.ReturnURL != "https://hub.example/?billing=checkout_done" {
		t.Fatalf("session %+v, subscription %+v", sess, sub)
	}
	// Opened again while it awaits approval: the same page, no second
	// subscription; approved, the customer is subscribed.
	again, err := p.Checkout(context.Background(), billing.CheckoutSpec{CustomerRef: "cloop-cus_acme",
		SubscriptionID: sess.ID, SuccessURL: "https://hub.example/", CancelURL: "https://hub.example/"})
	if err != nil || again.ID != sess.ID || again.URL != sess.URL {
		t.Fatalf("again: %+v %v", again, err)
	}
	fake.SetSubscriptionStatus(sess.ID, "ACTIVE")
	if _, err := p.Checkout(context.Background(), billing.CheckoutSpec{CustomerRef: "cloop-cus_acme",
		SubscriptionID: sess.ID, SuccessURL: "https://hub.example/", CancelURL: "https://hub.example/"}); !errors.Is(err,
		billing.ErrAlreadySubscribed) {
		t.Fatalf("subscribed: %v", err)
	}
	fake.SetSubscriptionStatus(sess.ID, "CANCELLED")
	if fresh, err := p.Checkout(context.Background(), billing.CheckoutSpec{CustomerRef: "cloop-cus_acme",
		SubscriptionID: sess.ID, SuccessURL: "https://hub.example/", CancelURL: "https://hub.example/"}); err != nil ||
		fresh.ID == sess.ID {
		t.Fatalf("after a cancellation: %+v %v", fresh, err)
	}
	if _, err := p.Portal(context.Background(), billing.PortalSpec{CustomerRef: "cloop-cus_acme"}); !errors.Is(err,
		billing.ErrNoHostedPages) {
		t.Fatalf("portal: %v", err)
	}
	noPlan, _, _ := rig(t)
	if _, err := noPlan.Checkout(context.Background(), billing.CheckoutSpec{CustomerRef: "cloop-cus_acme"}); !errors.Is(err,
		billing.ErrNoHostedPages) {
		t.Fatalf("checkout without a plan: %v", err)
	}
}

// ── notifications ───────────────────────────────────────────────────────────

func headerOf(h http.Header, mutate func(http.Header)) http.Header {
	c := h.Clone()
	if mutate != nil {
		mutate(c)
	}
	return c
}

// TestWebhookVerifiedByPayPalsAPI: a delivery PayPal signed for the hub's
// webhook is read; one tampered with, signed for another webhook, stale, from
// the future, or naming a certificate off PayPal's host is refused — the
// last three before PayPal is asked.
func TestWebhookVerifiedByPayPalsAPI(t *testing.T) {
	p, fake, c := rig(t)
	ctx := context.Background()
	id, err := p.CreateInvoice(ctx, spec("CLOOP-2611-NNNNNNNNNN"))
	if err != nil {
		t.Fatal(err)
	}
	fake.PayInvoice(id)
	body, h := fake.Delivery(fake.InvoiceEvent("INVOICING.INVOICE.PAID", id, true))
	ev, err := p.HandleWebhook(ctx, h, body, c.Now())
	if err != nil {
		t.Fatal(err)
	}
	if ev.Type != "INVOICING.INVOICE.PAID" || ev.CustomerRef != "cloop-cus_acme" || !ev.AffectsStatus || ev.ID == "" ||
		ev.Created.IsZero() {
		t.Fatalf("event %+v", ev)
	}
	if n := fake.VerifyCalls(); n != 1 {
		t.Fatalf("%d verifications", n)
	}
	refuse := func(name string, body []byte, h http.Header, asks bool) {
		t.Helper()
		before := fake.VerifyCalls()
		if _, err := p.HandleWebhook(ctx, h, body, c.Now()); !errors.Is(err, billing.ErrWebhookRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if asked := fake.VerifyCalls() > before; asked != asks {
			t.Errorf("%s: PayPal asked %v, want %v", name, asked, asks)
		}
	}
	tampered := []byte(strings.Replace(string(body), "PAID", "PAYD", 1))
	refuse("tampered", tampered, h, true)
	refuse("another webhook", body, fake.Sign(body, "OTHERWEBHOOK1", c.Now()), true)
	refuse("stale", body, fake.Sign(body, fake.WebhookID, c.Now().Add(-5*24*time.Hour)), false)
	refuse("future", body, fake.Sign(body, fake.WebhookID, c.Now().Add(time.Hour)), false)
	refuse("off-host certificate", body, headerOf(h, func(h http.Header) {
		h.Set(paypal.HeaderCertURL, "https://evil.example"+paypal.CertPath+"CERT-1")
	}), false)
	refuse("no signature", body, headerOf(h, func(h http.Header) { h.Del(paypal.HeaderTransmissionSig) }), false)
	refuse("another algorithm", body, headerOf(h, func(h http.Header) { h.Set(paypal.HeaderAuthAlgo, "SHA1withRSA") }),
		false)
	refuse("not an event", []byte(`{"hello":"world"}`), fake.Sign([]byte(`{"hello":"world"}`), fake.WebhookID, c.Now()),
		false)

	// PayPal cannot be asked: no refusal — PayPal delivers it again.
	fake.Inject(paypaltest.Fault{Method: http.MethodPost, Path: "/v1/notifications/verify-webhook-signature",
		Status: 503})
	if _, err := p.HandleWebhook(ctx, h, body, c.Now()); err == nil || errors.Is(err, billing.ErrWebhookRefused) {
		t.Fatalf("verification unavailable: %v", err)
	}
	// No webhook ID configured: nothing can be verified, and nothing is
	// refused as forged.
	none, _, _ := rig(t, func(cfg *paypal.Config) { cfg.WebhookID = "" })
	if _, err := none.HandleWebhook(ctx, h, body, c.Now()); err == nil || errors.Is(err, billing.ErrWebhookRefused) {
		t.Fatalf("no webhook ID: %v", err)
	}
}

// TestWebhookVerifiedLocally: the signature checked against PayPal's
// certificate, fetched once from PayPal's host, its chain and its name
// checked; nothing is asked of the verify API.
func TestWebhookVerifiedLocally(t *testing.T) {
	p, fake, c := rig(t, func(cfg *paypal.Config) { cfg.Verification = paypal.VerifyLocal })
	ctx := context.Background()
	sub := fake.AddSubscription(planID, "cloop-cus_acme", "SUSPENDED")
	body, h := fake.Delivery(fake.SubscriptionEvent("BILLING.SUBSCRIPTION.SUSPENDED", sub))
	ev, err := p.HandleWebhook(ctx, h, body, c.Now())
	if err != nil {
		t.Fatal(err)
	}
	if ev.CustomerRef != "cloop-cus_acme" || ev.SubscriptionRef != sub || !ev.AffectsStatus {
		t.Fatalf("event %+v", ev)
	}
	body2, h2 := fake.Delivery(fake.SubscriptionEvent("BILLING.SUBSCRIPTION.UPDATED", sub))
	if _, err := p.HandleWebhook(ctx, h2, body2, c.Now()); err != nil {
		t.Fatal(err)
	}
	if fake.VerifyCalls() != 0 || fake.CertFetches() != 1 {
		t.Fatalf("%d verify calls, %d certificate fetches", fake.VerifyCalls(), fake.CertFetches())
	}
	for name, hh := range map[string]http.Header{
		"another webhook": fake.Sign(body, "OTHERWEBHOOK1", c.Now()),
		"bad signature":   headerOf(h, func(h http.Header) { h.Set(paypal.HeaderTransmissionSig, "bm90IGEgc2lnbmF0dXJl") }),
		"another certificate path": headerOf(h, func(h http.Header) {
			h.Set(paypal.HeaderCertURL, fake.URL()+paypal.CertPath+"CERT-NOSUCH")
		}),
	} {
		if _, err := p.HandleWebhook(ctx, hh, body, c.Now()); !errors.Is(err, billing.ErrWebhookRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := p.HandleWebhook(ctx, h, []byte(strings.Replace(string(body), "SUSPENDED", "ACTIVE", 1)),
		c.Now()); !errors.Is(err, billing.ErrWebhookRefused) {
		t.Errorf("tampered body: %v", err)
	}
	// A certificate issued to another name, or chaining to no root the hub
	// trusts, is refused.
	wrongName, _, _ := rig(t, func(cfg *paypal.Config) {
		cfg.Verification, cfg.CertName = paypal.VerifyLocal, "messageverificationcerts.paypal.com"
	})
	if _, err := wrongName.HandleWebhook(ctx, h, body, c.Now()); !errors.Is(err, billing.ErrWebhookRefused) {
		t.Errorf("wrong name: %v", err)
	}
	untrusted, _, _ := rig(t, func(cfg *paypal.Config) {
		cfg.Verification, cfg.CertRoots = paypal.VerifyLocal, paypaltest.New(t).CertRoots()
	})
	if _, err := untrusted.HandleWebhook(ctx, h, body, c.Now()); !errors.Is(err, billing.ErrWebhookRefused) {
		t.Errorf("untrusted chain: %v", err)
	}
}

func TestInvoiceEventsNameTheCustomerWrappedOrNot(t *testing.T) {
	p, fake, c := rig(t)
	ctx := context.Background()
	id, err := p.CreateInvoice(ctx, spec("CLOOP-2611-PPPPPPPPPP"))
	if err != nil {
		t.Fatal(err)
	}
	for _, wrap := range []bool{true, false} {
		body, h := fake.Delivery(fake.InvoiceEvent("INVOICING.INVOICE.CANCELLED", id, wrap))
		ev, err := p.HandleWebhook(ctx, h, body, c.Now())
		if err != nil || ev.CustomerRef != "cloop-cus_acme" || !ev.AffectsStatus {
			t.Fatalf("wrap %v: %+v %v", wrap, ev, err)
		}
	}
	body, h := fake.Delivery(fake.InvoiceEvent("INVOICING.INVOICE.CREATED", id, true))
	if ev, err := p.HandleWebhook(ctx, h, body, c.Now()); err != nil || ev.AffectsStatus {
		t.Fatalf("created: %+v %v", ev, err)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestTheConfigurationKnowsPayPalsCurrencies: pkg/config refuses a billing
// currency PayPal would refuse an invoice in, from a list of its own.
func TestTheConfigurationKnowsPayPalsCurrencies(t *testing.T) {
	if len(config.PayPalCurrencies) != len(paypal.Currencies) {
		t.Fatalf("config lists %d currencies, the provider %d", len(config.PayPalCurrencies), len(paypal.Currencies))
	}
	for _, c := range config.PayPalCurrencies {
		if !paypal.Currencies[c] {
			t.Errorf("config lists %s, which the provider refuses", c)
		}
	}
}

// TestLocalVerificationIsOverTheBodyAsSent: PayPal's CRC32 is of the body's
// bytes, a trailing newline among them; a certificate address that held no
// certificate is not fetched again for every delivery naming it.
func TestLocalVerificationIsOverTheBodyAsSent(t *testing.T) {
	p, fake, c := rig(t, func(cfg *paypal.Config) { cfg.Verification = paypal.VerifyLocal })
	ctx := context.Background()
	sub := fake.AddSubscription(planID, "cloop-cus_acme", "ACTIVE")
	body := append(fake.SubscriptionEvent("BILLING.SUBSCRIPTION.UPDATED", sub).Body(), '\n')
	if _, err := p.HandleWebhook(ctx, fake.Sign(body, fake.WebhookID, c.Now()), body, c.Now()); err != nil {
		t.Fatalf("a body ending in a newline: %v", err)
	}
	// The API is given the event without it, and verifies it as sent.
	api, fake2, c2 := rig(t)
	body2 := append(fake2.SubscriptionEvent("BILLING.SUBSCRIPTION.UPDATED", sub).Body(), '\n')
	signed := fake2.Sign(body2[:len(body2)-1], fake2.WebhookID, c2.Now())
	if _, err := api.HandleWebhook(ctx, signed, body2, c2.Now()); err != nil {
		t.Fatalf("api: %v", err)
	}
	bogus := fake.Sign(body, fake.WebhookID, c.Now())
	bogus.Set(paypal.HeaderCertURL, fake.URL()+paypal.CertPath+"CERT-BOGUS")
	before := fake.CertFetches()
	for i := 0; i < 3; i++ {
		if _, err := p.HandleWebhook(ctx, bogus, body, c.Now()); !errors.Is(err, billing.ErrWebhookRefused) {
			t.Fatalf("bogus certificate: %v", err)
		}
	}
	if n := fake.CertFetches() - before; n != 1 {
		t.Fatalf("a bogus certificate address was fetched %d times", n)
	}
}

// TestATokenIsTheCredentialsItWasIssuedFor: credentials changed in the
// secret store under the same name get a token of their own at once, not the
// one the old ones were issued.
func TestATokenIsTheCredentialsItWasIssuedFor(t *testing.T) {
	var mu sync.Mutex
	secret := ""
	p, fake, clk := rig(t, func(cfg *paypal.Config) {
		cfg.SecretTTL = time.Second
		cfg.ClientSecret = func() ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			return []byte(secret), nil
		}
	})
	mu.Lock()
	secret = fake.ClientSecret
	mu.Unlock()
	ctx := context.Background()
	if _, err := p.ListInvoices(ctx, "cloop-cus_acme", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ListInvoices(ctx, "cloop-cus_acme", 1); err != nil || fake.TokenRequests() != 1 {
		t.Fatalf("same credentials: %v, %d tokens", err, fake.TokenRequests())
	}
	rotated := "ROTATED" + fake.ClientSecret
	mu.Lock()
	secret = rotated
	mu.Unlock()
	fake.SetClientSecret(rotated)
	clk.Advance(2 * time.Second) // the secret is opened again
	if _, err := p.ListInvoices(ctx, "cloop-cus_acme", 1); err != nil || fake.TokenRequests() != 2 {
		t.Fatalf("rotated credentials: %v, %d tokens", err, fake.TokenRequests())
	}
}
