package stripe_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/billing/stripe"
	"github.com/blechschmidt/cloop/pkg/billing/stripe/stripetest"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// provider is a Stripe provider talking to fake.
func provider(t *testing.T, fake *stripetest.Server, mutate ...func(*stripe.Config)) *stripe.Provider {
	t.Helper()
	cfg := stripe.Config{
		SecretKey:     func() ([]byte, error) { return []byte(fake.SecretKey), nil },
		WebhookSecret: func() ([]byte, error) { return fake.WebhookSecret, nil },
		APIBase:       fake.URL(),
		HTTPClient:    fake.Client(),
	}
	for _, m := range mutate {
		m(&cfg)
	}
	p, err := stripe.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNewRefusesAnAPIBaseThatIsNotHTTPS(t *testing.T) {
	for _, base := range []string{"http://api.stripe.com", "ftp://x", "https://", "not a url"} {
		if _, err := stripe.New(stripe.Config{SecretKey: func() ([]byte, error) { return nil, nil }, APIBase: base}); err == nil {
			t.Errorf("%q was taken", base)
		}
	}
	if _, err := stripe.New(stripe.Config{SecretKey: func() ([]byte, error) { return nil, nil },
		APIBase: "http://127.0.0.1:1234"}); err != nil {
		t.Errorf("loopback http refused: %v", err)
	}
	if _, err := stripe.New(stripe.Config{}); err == nil {
		t.Error("a provider without a secret key was made")
	}
}

// ── signatures ──────────────────────────────────────────────────────────────

func TestSignatureVerification(t *testing.T) {
	secret := []byte("whsec_test_secret")
	other := []byte("whsec_other")
	body := []byte(`{"id":"evt_1","object":"event"}`)
	now := time.Unix(1_800_000_000, 0)
	good := stripe.Sign(secret, now, body)
	cases := []struct {
		name   string
		header string
		body   []byte
		at     time.Time
		want   error
	}{
		{"valid", good, body, now, nil},
		{"valid a little later", good, body, now.Add(4 * time.Minute), nil},
		{"no header", "", body, now, stripe.ErrNoSignature},
		{"wrong secret", stripe.Sign(other, now, body), body, now, stripe.ErrSignatureMismatch},
		{"body changed", good, []byte(`{"id":"evt_2","object":"event"}`), now, stripe.ErrSignatureMismatch},
		{"too old", good, body, now.Add(6 * time.Minute), stripe.ErrSignatureTooOld},
		{"from the future", stripe.Sign(secret, now.Add(10*time.Minute), body), body, now, stripe.ErrSignatureFromFuture},
		{"no timestamp", strings.TrimPrefix(good, "t=1800000000,"), body, now, stripe.ErrMalformedHeader},
		{"two timestamps", "t=1,t=2," + strings.SplitN(good, ",", 2)[1], body, now, stripe.ErrMalformedHeader},
		{"v0 only", strings.Replace(good, "v1=", "v0=", 1), body, now, stripe.ErrNoV1Signature},
		{"not hex", "t=1800000000,v1=zz", body, now, stripe.ErrNoV1Signature},
		{"rolled secret", good + ",v1=" + strings.Repeat("0", 64), body, now, nil},
		{"rolled the other way", "t=1800000000,v1=" + strings.Repeat("0", 64) + "," + strings.SplitN(good, ",", 2)[1],
			body, now, nil},
		{"huge header", good + "," + strings.Repeat("x=y,", 2000), body, now, stripe.ErrMalformedHeader},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := stripe.VerifySignature(c.header, c.body, [][]byte{secret}, c.at, 5*time.Minute)
			if c.want == nil && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	// Either of two secrets the hub holds verifies.
	if _, err := stripe.VerifySignature(stripe.Sign(other, now, body), body, [][]byte{secret, other}, now, 0); err != nil {
		t.Fatalf("second secret: %v", err)
	}
}

// ── requests ────────────────────────────────────────────────────────────────

func spec(customer string) billing.CustomerSpec {
	key := billing.CustomerKey("stripe", customer, 1)
	return billing.CustomerSpec{CustomerID: customer, Slug: "acme", Name: "Acme Corp", Email: "ap@acme.example",
		LinkGen: 1, IdempotencyKey: billing.IdempotencyKey(key)}
}

// TestEnsureCustomerRetriesUnderOneKey: an answer lost after Stripe created
// the customer is uncertain, and the same request again is answered from the
// key's memory with the same customer — one customer at Stripe.
func TestEnsureCustomerRetriesUnderOneKey(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake)
	fake.Inject(stripetest.Fault{Method: http.MethodPost, Path: "/v1/customers", After: true, Drop: true})
	_, err := p.EnsureCustomer(context.Background(), spec("c-acme"))
	be, ok := billing.AsError(err)
	if !ok || !be.Uncertain || !be.Retry {
		t.Fatalf("lost answer: %v", err)
	}
	ref, err := p.EnsureCustomer(context.Background(), spec("c-acme"))
	if err != nil || ref == "" {
		t.Fatalf("retry: %v %q", err, ref)
	}
	cs := fake.Customers()
	if len(cs) != 1 || cs[0].ID != ref || fake.Replays() != 1 {
		t.Fatalf("customers %+v, replays %d", cs, fake.Replays())
	}
	if cs[0].Metadata["cloop_customer_id"] != "c-acme" || cs[0].Metadata["cloop_link"] != "1" ||
		cs[0].Email != "ap@acme.example" || cs[0].Name != "Acme Corp" {
		t.Fatalf("customer %+v", cs[0])
	}
	for _, r := range fake.Requests() {
		if r.StripeVersion != stripe.DefaultAPIVersion || r.IdempotencyKey == "" {
			t.Fatalf("request %+v", r)
		}
	}
}

func TestEnsureCustomerAdoptsAnExistingAccount(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake)
	existing := fake.AddCustomer("Acme from the dashboard", nil)
	s := spec("c-acme")
	s.ExistingRef = existing
	ref, err := p.EnsureCustomer(context.Background(), s)
	if err != nil || ref != existing {
		t.Fatalf("adopt: %v %q", err, ref)
	}
	if got := fake.Customers()[0].Metadata["cloop_customer_id"]; got != "c-acme" {
		t.Fatalf("not marked: %q", got)
	}
	// Another hub customer cannot take it.
	s2 := spec("c-globex")
	s2.ExistingRef = existing
	if _, err := p.EnsureCustomer(context.Background(), s2); err == nil || !strings.Contains(err.Error(), "c-acme") {
		t.Fatalf("taken: %v", err)
	}
	// Nor a deleted one.
	gone := fake.AddCustomer("gone", nil)
	fake.DeleteCustomer(gone)
	s3 := spec("c-initech")
	s3.ExistingRef = gone
	if _, err := p.EnsureCustomer(context.Background(), s3); err == nil || !strings.Contains(err.Error(), "deleted") {
		t.Fatalf("deleted: %v", err)
	}
}

func TestErrorsSayWhetherARequestMayHaveApplied(t *testing.T) {
	cases := []struct {
		name  string
		fault stripetest.Fault
		check func(*billing.Error) bool
	}{
		{"rate limited", stripetest.Fault{Status: http.StatusTooManyRequests, Type: "invalid_request_error",
			Code: "rate_limit"}, func(e *billing.Error) bool { return e.Retry && !e.Uncertain }},
		{"server error", stripetest.Fault{Status: http.StatusInternalServerError},
			func(e *billing.Error) bool { return e.Retry && e.Uncertain }},
		{"refused", stripetest.Fault{Status: http.StatusBadRequest, Type: "invalid_request_error",
			Message: "No such customer"}, func(e *billing.Error) bool { return !e.Retry && !e.Uncertain }},
		{"unauthorised", stripetest.Fault{Status: http.StatusUnauthorized, Type: "invalid_request_error"},
			func(e *billing.Error) bool { return e.Auth && !e.Retry }},
		{"concurrent", stripetest.Fault{Status: http.StatusConflict, Type: "idempotency_error"},
			func(e *billing.Error) bool { return e.Retry && e.Uncertain && !e.KeyConflict }},
		{"no answer", stripetest.Fault{Drop: true}, func(e *billing.Error) bool { return e.Retry && e.Uncertain }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := stripetest.New(t)
			p := provider(t, fake)
			c.fault.Method, c.fault.Path = http.MethodPost, "/v1/customers"
			fake.Inject(c.fault)
			_, err := p.EnsureCustomer(context.Background(), spec("c-acme"))
			be, ok := billing.AsError(err)
			if !ok || !c.check(be) {
				t.Fatalf("got %+v (%v)", be, err)
			}
			if be.RequestID == "" && !c.fault.Drop {
				t.Fatalf("no request ID: %+v", be)
			}
		})
	}
	// A key reused for another request.
	fake := stripetest.New(t)
	p := provider(t, fake)
	if _, err := p.EnsureCustomer(context.Background(), spec("c-acme")); err != nil {
		t.Fatal(err)
	}
	changed := spec("c-acme")
	changed.Name = "Renamed"
	_, err := p.EnsureCustomer(context.Background(), changed)
	if be, ok := billing.AsError(err); !ok || !be.KeyConflict {
		t.Fatalf("reused key: %v", err)
	}
	// A wrong key is an auth failure, and says nothing of the key.
	bad := provider(t, fake, func(c *stripe.Config) {
		c.SecretKey = func() ([]byte, error) { return []byte("sk_test_" + strings.Repeat("Z", 30)), nil }
	})
	_, err = bad.EnsureCustomer(context.Background(), spec("c-globex"))
	if be, ok := billing.AsError(err); !ok || !be.Auth || strings.Contains(err.Error(), "ZZZZ") {
		t.Fatalf("bad key: %v", err)
	}
}

func usageLine(customer, key string) billing.UsageLine {
	return billing.UsageLine{Key: key, IdempotencyKey: billing.IdempotencyKey(key), CustomerRef: customer,
		Meter: "cloop_model_spend", Kind: "model_cost_usd", Value: "1.25",
		Timestamp: time.Now().Add(-time.Hour).Truncate(time.Hour).Add(time.Hour - time.Second)}
}

func TestReportUsageSendsOneMeterEventPerLine(t *testing.T) {
	fake := stripetest.New(t)
	fake.SetMeters("cloop_model_spend")
	now := time.Now()
	fake.SetNow(func() time.Time { return now })
	p := provider(t, fake)
	cus := fake.AddCustomer("acme", nil)
	lines := []billing.UsageLine{usageLine(cus, "u/1"), usageLine(cus, "u/2")}
	lines[1].Meter = "nope"
	res := p.ReportUsage(context.Background(), billing.Period{}, lines)
	if res[0].Err != nil || res[0].Ref != lines[0].IdempotencyKey {
		t.Fatalf("line 0: %+v", res[0])
	}
	if be, ok := billing.AsError(res[1].Err); !ok || be.Retry || be.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown meter: %+v", res[1])
	}
	evs := fake.MeterEvents()
	if len(evs) != 1 || evs[0].EventName != "cloop_model_spend" || evs[0].Payload["stripe_customer_id"] != cus ||
		evs[0].Payload["value"] != "1.25" || evs[0].Identifier != lines[0].IdempotencyKey ||
		evs[0].Timestamp != lines[0].Timestamp.Unix() {
		t.Fatalf("events %+v", evs)
	}

	// Under the same key with other parameters: refused, never applied.
	changed := lines[0]
	changed.Value = "9"
	res = p.ReportUsage(context.Background(), billing.Period{}, []billing.UsageLine{changed})
	if be, ok := billing.AsError(res[0].Err); !ok || !be.KeyConflict {
		t.Fatalf("changed request under a used key: %+v", res[0])
	}

	// A day later Stripe has forgotten the key but not the identifier: the
	// same line again is refused as a duplicate, which says it was
	// delivered — not a second event.
	now = now.Add(25 * time.Hour)
	again := lines[0]
	again.Timestamp = now.Add(-time.Hour)
	res = p.ReportUsage(context.Background(), billing.Period{}, []billing.UsageLine{again})
	if res[0].Err != nil || res[0].Ref != again.IdempotencyKey {
		t.Fatalf("duplicate identifier: %+v", res[0])
	}
	if len(fake.MeterEvents()) != 1 {
		t.Fatalf("%d events", len(fake.MeterEvents()))
	}
}

func TestReportUsageStopsAfterAnAuthFailure(t *testing.T) {
	fake := stripetest.New(t)
	cus := fake.AddCustomer("acme", nil)
	p := provider(t, fake, func(c *stripe.Config) {
		c.SecretKey = func() ([]byte, error) { return []byte("sk_test_" + strings.Repeat("wrong", 5)), nil }
	})
	res := p.ReportUsage(context.Background(), billing.Period{}, []billing.UsageLine{usageLine(cus, "u/1"),
		usageLine(cus, "u/2"), usageLine(cus, "u/3")})
	if len(fake.Requests()) != 1 {
		t.Fatalf("%d requests after a refused key", len(fake.Requests()))
	}
	for i, r := range res[1:] {
		be, ok := billing.AsError(r.Err)
		if !ok || be.Uncertain || !strings.Contains(be.Message, "not sent") {
			t.Fatalf("line %d: %+v", i+1, r)
		}
	}
}

func TestCreatePassThroughItems(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake)
	cus := fake.AddCustomer("acme", nil)
	day := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	items := []billing.PassThroughItem{
		{Key: "pt/1", IdempotencyKey: billing.IdempotencyKey("pt/1"), CustomerRef: cus, Currency: "usd",
			AmountMinor: 1234, Description: "Azure compute for pool gpu, 2026-11-20 (UTC), at cost.",
			Period:   billing.Period{Start: day, End: day.Add(24 * time.Hour)},
			Metadata: map[string]string{"cloop_pool": "gpu", "cloop_kind": "cloud_cost_actual"}},
		{Key: "pt/2", IdempotencyKey: billing.IdempotencyKey("pt/2"), CustomerRef: cus, Currency: "usd",
			AmountMinor: -300, Description: "Correction", Period: billing.Period{Start: day, End: day.Add(24 * time.Hour)}},
	}
	res := p.CreatePassThroughItems(context.Background(), items)
	if res[0].Err != nil || res[1].Err != nil || !strings.HasPrefix(res[0].Ref, "ii_") {
		t.Fatalf("results %+v", res)
	}
	got := fake.InvoiceItems()
	if len(got) != 2 {
		t.Fatalf("items %+v", got)
	}
	it := got[0]
	if it.Amount != 1234 || it.Currency != "usd" || it.Discountable || it.Period["start"] != day.Unix() ||
		it.Period["end"] != day.Add(24*time.Hour).Unix()-1 || it.Metadata["cloop_sync_key"] != "pt/1" ||
		it.Metadata["cloop_pool"] != "gpu" {
		t.Fatalf("item %+v", it)
	}
	if got[1].Amount != -300 {
		t.Fatalf("credit %+v", got[1])
	}
}

func TestAccountStatusReadsTheBestSubscriptionToWhatTheHubBills(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake, func(c *stripe.Config) {
		c.CheckoutPrices = []stripe.CheckoutPrice{{Price: "price_cloop"}}
		c.Prices = []string{"price_cloop_seats"}
	})
	ctx := context.Background()
	cus := fake.AddCustomer("acme", nil)
	if st, err := p.AccountStatus(ctx, billing.AccountQuery{CustomerRef: cus}); err != nil || st.Status != "" {
		t.Fatalf("no subscription: %+v %v", st, err)
	}
	// A subscription to something else the provider sells does not count.
	fake.AddSubscription(cus, "active", "price_other_product")
	if st, err := p.AccountStatus(ctx, billing.AccountQuery{CustomerRef: cus}); err != nil || st.Status != "" {
		t.Fatalf("another product: %+v %v", st, err)
	}
	sub := fake.AddSubscription(cus, "past_due", "price_cloop")
	st, err := p.AccountStatus(ctx, billing.AccountQuery{CustomerRef: cus})
	if err != nil || st.Status != billing.StatusPastDue || st.SubscriptionID != sub {
		t.Fatalf("past due: %+v %v", st, err)
	}
	fake.AddSubscription(cus, "canceled", "price_cloop_seats")
	if st, _ = p.AccountStatus(ctx, billing.AccountQuery{CustomerRef: cus}); st.Status != billing.StatusPastDue {
		t.Fatalf("a canceled one beside: %+v", st)
	}
	fake.AddSubscription(cus, "trialing", "price_cloop_seats")
	if st, _ = p.AccountStatus(ctx, billing.AccountQuery{CustomerRef: cus}); st.Status != billing.StatusTrialing {
		t.Fatalf("a trial beside: %+v", st)
	}
	for stripeStatus, want := range map[string]billing.Status{"incomplete": billing.StatusPastDue,
		"paused": billing.StatusUnpaid, "unpaid": billing.StatusUnpaid, "incomplete_expired": billing.StatusCanceled,
		"active": billing.StatusActive} {
		c := fake.AddCustomer(stripeStatus, nil)
		fake.SetSubscription(c, stripeStatus, "price_cloop")
		if st, err := p.AccountStatus(ctx, billing.AccountQuery{CustomerRef: c}); err != nil || st.Status != want {
			t.Errorf("%s: %+v %v, want %s", stripeStatus, st, err, want)
		}
	}
	fake.DeleteCustomer(cus)
	if st, err = p.AccountStatus(ctx, billing.AccountQuery{CustomerRef: cus}); err != nil || !st.CustomerDeleted || st.Status != billing.StatusCanceled {
		t.Fatalf("deleted: %+v %v", st, err)
	}
}

func TestHandleWebhookAuthenticatesAndReadsTheEvent(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake)
	now := time.Now()
	fake.SetNow(func() time.Time { return now })
	cus := fake.AddCustomer("acme", nil)
	sub := fake.SetSubscription(cus, "active", "price_cloop")
	ev := fake.SubscriptionEvent("customer.subscription.updated", sub)
	body := ev.Body()
	h := http.Header{}
	h.Set(stripe.SignatureHeader, fake.Signature(body, now))
	got, err := p.HandleWebhook(context.Background(), h, body, now)
	if err != nil || got.ID != ev.ID || got.CustomerRef != cus || !got.AffectsStatus || got.WrongMode {
		t.Fatalf("event %+v %v", got, err)
	}
	// A customer event names the customer by its own ID.
	cev := fake.Event("customer.deleted", map[string]any{"id": cus, "object": "customer", "deleted": true})
	h.Set(stripe.SignatureHeader, fake.Signature(cev.Body(), now))
	if got, err = p.HandleWebhook(context.Background(), h, cev.Body(), now); err != nil || got.CustomerRef != cus || !got.AffectsStatus {
		t.Fatalf("customer event %+v %v", got, err)
	}
	// An event the hub does not act on.
	other := fake.Event("payment_intent.created", map[string]any{"id": "pi_1", "object": "payment_intent",
		"customer": cus})
	h.Set(stripe.SignatureHeader, fake.Signature(other.Body(), now))
	if got, err = p.HandleWebhook(context.Background(), h, other.Body(), now); err != nil || got.AffectsStatus {
		t.Fatalf("other event %+v %v", got, err)
	}
	// Refused: unsigned, signed with another secret, signed body that is no event.
	h.Del(stripe.SignatureHeader)
	if _, err := p.HandleWebhook(context.Background(), h, body, now); !errors.Is(err, billing.ErrWebhookRefused) {
		t.Fatalf("unsigned: %v", err)
	}
	h.Set(stripe.SignatureHeader, stripe.Sign([]byte("whsec_attacker"), now, body))
	if _, err := p.HandleWebhook(context.Background(), h, body, now); !errors.Is(err, billing.ErrWebhookRefused) {
		t.Fatalf("forged: %v", err)
	}
	notEvent := []byte(`{"object":"customer","id":"cus_x"}`)
	h.Set(stripe.SignatureHeader, fake.Signature(notEvent, now))
	if _, err := p.HandleWebhook(context.Background(), h, notEvent, now); !errors.Is(err, billing.ErrWebhookRefused) {
		t.Fatalf("not an event: %v", err)
	}
	// A live-mode event at a test-mode hub is from the other mode.
	live := fake.Event("customer.subscription.updated", map[string]any{"id": sub, "object": "subscription",
		"customer": cus})
	live.Livemode = true
	h.Set(stripe.SignatureHeader, fake.Signature(live.Body(), now))
	if got, err = p.HandleWebhook(context.Background(), h, live.Body(), now); err != nil || !got.WrongMode {
		t.Fatalf("live event at a test hub: %+v %v", got, err)
	}
	// No signing secret configured: an error, but not a refusal of the
	// delivery — the billing system retries once one is set.
	none := provider(t, fake, func(c *stripe.Config) {
		c.WebhookSecret = func() ([]byte, error) { return nil, errors.New("secret not found") }
	})
	if _, err := none.HandleWebhook(context.Background(), h, live.Body(), now); err == nil || errors.Is(err, billing.ErrWebhookRefused) {
		t.Fatalf("no secret: %v", err)
	}
}

func TestCheckoutAndPortalOpenStripesPages(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake, func(c *stripe.Config) {
		c.CheckoutPrices = []stripe.CheckoutPrice{{Price: "price_metered"}, {Price: "price_seat", Quantity: 3}}
		c.PortalConfiguration = "bpc_123"
	})
	cus := fake.AddCustomer("acme", nil)
	s, err := p.Checkout(context.Background(), billing.CheckoutSpec{CustomerRef: cus, CustomerID: "c-acme",
		SuccessURL: "https://hub.example/?billing=done", CancelURL: "https://hub.example/?billing=canceled"})
	if err != nil || !strings.HasPrefix(s.URL, "https://checkout.stripe.test/") || s.ExpiresAt.IsZero() {
		t.Fatalf("checkout %+v %v", s, err)
	}
	ps, err := p.Portal(context.Background(), billing.PortalSpec{CustomerRef: cus, ReturnURL: "https://hub.example/"})
	if err != nil || ps.URL == "" {
		t.Fatalf("portal %+v %v", ps, err)
	}
	sessions := fake.Sessions()
	cp := sessions[0].Params
	if cp.Get("mode") != "subscription" || cp.Get("customer") != cus || cp.Get("line_items[0][price]") != "price_metered" ||
		cp.Has("line_items[0][quantity]") || cp.Get("line_items[1][quantity]") != "3" ||
		cp.Get("client_reference_id") != "c-acme" || cp.Get("subscription_data[metadata][cloop_customer_id]") != "c-acme" ||
		cp.Get("cancel_url") != "https://hub.example/?billing=canceled" {
		t.Fatalf("checkout params %v", cp)
	}
	if pp := sessions[1].Params; pp.Get("configuration") != "bpc_123" || pp.Get("return_url") != "https://hub.example/" {
		t.Fatalf("portal params %v", pp)
	}
	noPrices := provider(t, fake)
	if _, err := noPrices.Checkout(context.Background(), billing.CheckoutSpec{CustomerRef: cus}); err == nil {
		t.Fatal("a checkout with no price opened")
	}
}

func TestReconcileLooksForWhatWasSent(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake)
	ctx := context.Background()
	since := time.Now().Add(-time.Hour)

	// A customer the lost answer created is found by the hub's marks.
	s := spec("c-acme")
	ref, err := p.EnsureCustomer(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	req := mustJSON(t, s)
	if got, found, err := p.Reconcile(ctx, statedb.BillingSyncCustomer, req, since); err != nil || !found || got != ref {
		t.Fatalf("customer: %v %v %q", err, found, got)
	}
	if _, found, err := p.Reconcile(ctx, statedb.BillingSyncCustomer, mustJSON(t, spec("c-globex")), since); err != nil || found {
		t.Fatalf("absent customer: %v %v", err, found)
	}
	fake.DisableSearch()
	if _, _, err := p.Reconcile(ctx, statedb.BillingSyncCustomer, req, since); !errors.Is(err, billing.ErrCannotReconcile) {
		t.Fatalf("no search: %v", err)
	}

	// An invoice item is found by its journal key.
	item := billing.PassThroughItem{Key: "pt/9", IdempotencyKey: billing.IdempotencyKey("pt/9"), CustomerRef: ref,
		Currency: "usd", AmountMinor: 500, Description: "x"}
	res := p.CreatePassThroughItems(ctx, []billing.PassThroughItem{item})
	if res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	if got, found, err := p.Reconcile(ctx, statedb.BillingSyncPassThrough, mustJSON(t, item), since); err != nil || !found || got != res[0].Ref {
		t.Fatalf("item: %v %v %q", err, found, got)
	}
	other := item
	other.Key = "pt/10"
	if _, found, err := p.Reconcile(ctx, statedb.BillingSyncPassThrough, mustJSON(t, other), since); err != nil || found {
		t.Fatalf("absent item: %v %v", err, found)
	}
	// Meter events cannot be looked for.
	if _, _, err := p.Reconcile(ctx, statedb.BillingSyncUsage, "{}", since); !errors.Is(err, billing.ErrCannotReconcile) {
		t.Fatalf("usage: %v", err)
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

func TestListInvoices(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake)
	cus := fake.AddCustomer("acme", nil)
	fake.AddInvoice(cus, "paid", 4200)
	open := fake.AddInvoice(cus, "open", 1300)
	fake.AddInvoice(fake.AddCustomer("other", nil), "open", 99)
	invs, err := p.ListInvoices(context.Background(), cus, 10)
	if err != nil || len(invs) != 2 || invs[0].ID != open || invs[0].AmountRemaining != 1300 ||
		invs[0].HostedURL == "" || invs[1].AmountPaid != 4200 {
		t.Fatalf("invoices %+v %v", invs, err)
	}
}

// TestCheckoutPricesAloneNarrowTheStanding: with only checkout prices
// configured, a subscription to something else does not make the account
// stand well.
func TestCheckoutPricesAloneNarrowTheStanding(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake, func(c *stripe.Config) { c.CheckoutPrices = []stripe.CheckoutPrice{{Price: "price_cloop"}} })
	cus := fake.AddCustomer("acme", nil)
	fake.AddSubscription(cus, "active", "price_other_product")
	fake.AddSubscription(cus, "canceled", "price_cloop")
	st, err := p.AccountStatus(context.Background(), billing.AccountQuery{CustomerRef: cus})
	if err != nil || st.Status != billing.StatusCanceled {
		t.Fatalf("status %+v %v", st, err)
	}
}

// TestAccountStatusOfADeletedCustomerWithNoSubscriptions: Stripe lists no
// subscription for a deleted customer; the customer itself says it is gone.
func TestAccountStatusOfADeletedCustomerWithNoSubscriptions(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake)
	cus := fake.AddCustomer("acme", nil)
	if st, err := p.AccountStatus(context.Background(), billing.AccountQuery{CustomerRef: cus}); err != nil || st.Status != "" || st.CustomerDeleted {
		t.Fatalf("live customer with none: %+v %v", st, err)
	}
	fake.DeleteCustomer(cus)
	if st, err := p.AccountStatus(context.Background(), billing.AccountQuery{CustomerRef: cus}); err != nil || !st.CustomerDeleted ||
		st.Status != billing.StatusCanceled {
		t.Fatalf("deleted: %+v %v", st, err)
	}
}

// TestCredentialsAreCopiedForEachRequest: requests verifying while the cache
// opens the credential again each hold a copy of their own — the cache clears
// the one it replaces, which must not reach a request still using it.
func TestCredentialsAreCopiedForEachRequest(t *testing.T) {
	fake := stripetest.New(t)
	p := provider(t, fake, func(c *stripe.Config) { c.SecretTTL = time.Nanosecond })
	now := time.Now()
	ev := fake.Event("payment_intent.created", map[string]any{"id": "pi_1", "object": "payment_intent"})
	body := ev.Body()
	h := http.Header{}
	h.Set(stripe.SignatureHeader, fake.Signature(body, now))
	var wg sync.WaitGroup
	var refused atomic.Int64
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if _, err := p.HandleWebhook(context.Background(), h, body, now.Add(time.Duration(i))); err != nil {
					refused.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if n := refused.Load(); n != 0 {
		t.Fatalf("%d of 3200 correctly signed deliveries were refused", n)
	}
}
