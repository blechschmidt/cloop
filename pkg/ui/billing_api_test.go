package ui

// Billing through a billing system at the hub (Task 20528): the webhook as
// Stripe reaches it — through the whole handler chain, with no session — the
// settings that put Stripe's credentials in the secret store and nowhere
// else, who may link a customer and open Stripe's pages, and the leader's pass
// reporting the ledger.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/billing/stripe"
	"github.com/blechschmidt/cloop/pkg/billing/stripe/stripetest"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

type billingClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *billingClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *billingClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// billingFixture is the customer fixture with Stripe set up against a fake.
type billingFixture struct {
	*customerFixture
	fake  *stripetest.Server
	clock *billingClock
}

// writeBilling sets the hub's billing section.
func writeBilling(t *testing.T, dir string, mutate func(*config.BillingConfig)) {
	t.Helper()
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	mutate(&cfg.Billing)
	if err := config.Save(dir, cfg); err != nil {
		t.Fatal(err)
	}
}

func newBillingFixture(t *testing.T) *billingFixture {
	t.Helper()
	f := newCustomerFixture(t, true)
	useControlPlaneDir(t, f.srv.WorkDir)
	fake := stripetest.New(t)
	fake.SetMeters("cloop_model_spend")
	clk := &billingClock{t: time.Now().UTC().Truncate(time.Second)}
	fake.SetNow(clk.now)
	writeBilling(t, f.srv.WorkDir, func(b *config.BillingConfig) {
		b.Provider = config.BillingStripe
		b.Stripe = config.StripeBillingConfig{SecretKeyRef: "billing-stripe-test#STRIPE_SECRET_KEY",
			WebhookSecretRef: "billing-stripe-test#STRIPE_WEBHOOK_SECRET",
			Meters:           []config.StripeMeterConfig{{Kind: metering.KindModelCostUSD, EventName: "cloop_model_spend"}},
			CheckoutPrices:   []config.StripeCheckoutPrice{{Price: "price_cloop"}}}
	})
	f.srv.SetBillingProvider(func(_ string, b config.BillingConfig) (billing.Provider, error) {
		return stripe.New(stripe.Config{
			SecretKey:      func() ([]byte, error) { return []byte(fake.SecretKey), nil },
			WebhookSecret:  func() ([]byte, error) { return fake.WebhookSecret, nil },
			APIBase:        fake.URL(),
			HTTPClient:     fake.Client(),
			Tolerance:      b.Stripe.EffectiveWebhookTolerance(),
			CheckoutPrices: []stripe.CheckoutPrice{{Price: "price_cloop"}},
			Now:            clk.now,
		})
	}, clk.now)
	return &billingFixture{customerFixture: f, fake: fake, clock: clk}
}

// deliver posts body to the webhook as Stripe does: no session, no cookie.
func (f *billingFixture) deliver(t *testing.T, body []byte, signature string, contentType string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.ts.URL+billingWebhookPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType == "" {
		contentType = "application/json; charset=utf-8"
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "Stripe/1.0 (+https://stripe.com/docs/webhooks)")
	if signature != "" {
		req.Header.Set(stripe.SignatureHeader, signature)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func (f *billingFixture) deliverEvent(t *testing.T, ev stripetest.Event) (int, map[string]any) {
	t.Helper()
	body := ev.Body()
	return f.deliver(t, body, f.fake.Signature(body, f.clock.now()), "")
}

// link links acme as the hub administrator, and returns its Stripe customer.
func (f *billingFixture) link(t *testing.T) string {
	t.Helper()
	code, body := f.call(t, rootEmail, http.MethodPost, "/api/customers/acme/billing/account", nil)
	acct, _ := body["account"].(map[string]any)
	if code != http.StatusOK || acct["state"] != statedb.BillingAccountLinked {
		t.Fatalf("link acme: %d %v", code, body)
	}
	return fmt.Sprint(acct["provider_customer_id"])
}

func (f *billingFixture) billingStatus(t *testing.T) statedb.CustomerBillingRow {
	t.Helper()
	db, err := f.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b, _, err := db.GetCustomerBilling(f.acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestStripeWebhookTakesSignedNotificationsOnly: Stripe reaches the webhook
// with no session through the whole handler chain; a delivery is acted on
// only with a valid signature, once, and moves acme's billing status — which
// holds its runs.
func TestStripeWebhookTakesSignedNotificationsOnly(t *testing.T) {
	f := newBillingFixture(t)
	cus := f.link(t)
	sub := f.fake.SetSubscription(cus, "past_due", "price_cloop")
	ev := f.fake.SubscriptionEvent("customer.subscription.updated", sub)
	body := ev.Body()

	for name, sig := range map[string]string{
		"unsigned": "",
		"forged":   stripe.Sign([]byte("whsec_not_the_endpoints"), f.clock.now(), body),
		"stale":    f.fake.Signature(body, f.clock.now().Add(-10*time.Minute)),
	} {
		if code, out := f.deliver(t, body, sig, ""); code != http.StatusUnauthorized {
			t.Fatalf("%s: %d %v", name, code, out)
		}
	}
	if b := f.billingStatus(t); b.Status != statedb.CustomerBillingActive {
		t.Fatalf("a refused delivery moved the billing status: %+v", b)
	}
	if n := budgetAuditCount(t, f.srv.WorkDir, auditaction.ActionBillingWebhookRefuse, ""); n != 3 {
		t.Fatalf("%d refusals audited, want 3", n)
	}

	code, out := f.deliverEvent(t, ev)
	if code != http.StatusOK || out["outcome"] != "applied" {
		t.Fatalf("signed delivery: %d %v", code, out)
	}
	if b := f.billingStatus(t); b.Status != statedb.CustomerBillingPastDue || b.Source != "stripe" {
		t.Fatalf("billing %+v", b)
	}
	// The same event again: answered, not acted on twice.
	if code, out := f.deliverEvent(t, ev); code != http.StatusOK || out["outcome"] != "replay" {
		t.Fatalf("replay: %d %v", code, out)
	}
	if n := budgetAuditCount(t, f.srv.WorkDir, auditaction.ActionBillingStatusChange, f.acme.ID); n != 1 {
		t.Fatalf("%d status changes audited", n)
	}
	// The budget watch holds acme.
	f.srv.BudgetPass(context.Background())
	db, err := f.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	hold, held, err := db.GetCustomerBudgetHold(f.acme.ID)
	db.Close()
	if err != nil || !held || hold.Code != "billing_past_due" {
		t.Fatalf("hold %v %v %+v", err, held, hold)
	}

	// Not JSON, too large.
	if code, _ := f.deliver(t, body, f.fake.Signature(body, f.clock.now()), "text/plain"); code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: %d", code)
	}
	// The origin guard lets a page elsewhere through to the webhook, which
	// refuses it for what it cannot make: the signature.
	req, err := http.NewRequest(http.MethodPost, f.ts.URL+billingWebhookPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a page elsewhere: %d", resp.StatusCode)
	}
	big := append([]byte(`{"pad":"`), bytes.Repeat([]byte("x"), billingWebhookBodyLimit)...)
	big = append(big, `"}`...)
	if code, _ := f.deliver(t, big, f.fake.Signature(big, f.clock.now()), ""); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body past the limit: %d", code)
	}
	metrics := f.srv.gatherMetrics()
	for _, want := range []string{`outcome="refused"`, `outcome="applied"`, `outcome="replay"`, `outcome="too_large"`} {
		if !strings.Contains(grepLines(metrics, "cloop_billing_webhook_events_total"), want) {
			t.Fatalf("metrics lack %s:\n%s", want, grepLines(metrics, "cloop_billing_webhook"))
		}
	}
}

func TestStripeWebhookIsRateLimitedAndOffWithoutBilling(t *testing.T) {
	f := newBillingFixture(t)
	writeBilling(t, f.srv.WorkDir, func(b *config.BillingConfig) { b.WebhookRatePerMinute = 10 })
	// Forgeries are refused for their signature, and spend none of the rate.
	for i := 0; i < 25; i++ {
		if code, _ := f.deliver(t, []byte(`{"id":"evt_forged"}`), "t=1,v1=00", ""); code != http.StatusUnauthorized {
			t.Fatalf("forgery %d: %d", i, code)
		}
	}
	// Signed deliveries past the webhook's rate: turned away, for Stripe to
	// deliver again later.
	taken, limited := 0, 0
	for i := 0; i < 15; i++ {
		ev := f.fake.Event("payment_intent.created", map[string]any{"id": fmt.Sprintf("pi_%d", i),
			"object": "payment_intent"})
		switch code, out := f.deliverEvent(t, ev); code {
		case http.StatusOK:
			if out["outcome"] != "ignored" {
				t.Fatalf("an event the hub does not act on: %v", out)
			}
			taken++
		case http.StatusTooManyRequests:
			limited++
		default:
			t.Fatalf("delivery %d: %d %v", i, code, out)
		}
	}
	if taken < 10 || limited == 0 {
		t.Fatalf("15 signed deliveries at 10 a minute after 25 forgeries: %d taken, %d limited", taken, limited)
	}

	writeBilling(t, f.srv.WorkDir, func(b *config.BillingConfig) { b.Provider = "" })
	if code, _ := f.deliver(t, []byte(`{}`), "", ""); code != http.StatusNotFound {
		t.Fatalf("a hub without billing answered %d", code)
	}
}

// TestBillingSettingsKeepStripesCredentialsInTheSecretStore: the keys go into
// a shared secret, the configuration names it, and no answer, file or audit
// row carries them.
func TestBillingSettingsKeepStripesCredentialsInTheSecretStore(t *testing.T) {
	f := newCustomerFixture(t, true)
	useControlPlaneDir(t, f.srv.WorkDir)
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOOP_SECRET_KEY", base64.StdEncoding.EncodeToString(raw[:]))
	key := "sk_test_" + strings.Repeat("Ab1", 10)
	hook := "whsec_" + strings.Repeat("Zy9", 10)

	if code, _ := f.call(t, acmeAdminEmail, http.MethodPut, "/api/billing/stripe", map[string]any{"secret_key": key}); code != http.StatusForbidden {
		t.Fatalf("a customer's administrator set up billing: %d", code)
	}
	for name, body := range map[string]map[string]any{
		"publishable": {"secret_key": "pk_live_" + strings.Repeat("a", 30)},
		"not a key":   {"secret_key": "hello world"},
		"bad hook":    {"secret_key": key, "webhook_secret": "secret"},
		"none":        {"meters": []any{}},
		"cloud meter": {"secret_key": key, "meters": []any{map[string]any{"kind": "cloud_cost_actual", "event_name": "x"}}},
	} {
		code, out := f.call(t, rootEmail, http.MethodPut, "/api/billing/stripe", body)
		if code != http.StatusBadRequest || strings.Contains(fmt.Sprint(out), key) {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	code, out := f.call(t, rootEmail, http.MethodPut, "/api/billing/stripe", map[string]any{
		"secret_key": key, "webhook_secret": hook,
		"meters":          []any{map[string]any{"kind": "executor_seconds", "event_name": "cloop_executor_hours", "divide_by": 3600}},
		"checkout_prices": []any{map[string]any{"price": "price_cloop"}}})
	if code != http.StatusOK {
		t.Fatalf("save: %d %v", code, out)
	}
	st, _ := out["stripe"].(map[string]any)
	if out["provider"] != "stripe" || st["secret_key_stored"] != true || st["webhook_secret_stored"] != true ||
		st["mode"] != "test" || !strings.HasSuffix(fmt.Sprint(out["webhook_url"]), billingWebhookPath) {
		t.Fatalf("settings %v", out)
	}
	ref := fmt.Sprint(st["secret_key_ref"])
	if !strings.HasPrefix(ref, billingSecretPrefix) {
		t.Fatalf("ref %q", ref)
	}
	assertNoCredential := func(where string, text string) {
		t.Helper()
		if strings.Contains(text, key) || strings.Contains(text, hook) {
			t.Fatalf("%s carries a credential", where)
		}
	}
	answer, _ := json.Marshal(out)
	assertNoCredential("the answer", string(answer))
	cfgRaw, err := os.ReadFile(filepath.Join(f.srv.WorkDir, ".cloop", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	assertNoCredential("config.yaml", string(cfgRaw))
	got, err := f.srv.hubCredential(ref)
	if err != nil || string(got) != key {
		t.Fatalf("the stored key: %v", err)
	}
	for _, e := range auditRowsOf(t, f.srv.WorkDir, auditaction.ActionBillingConfigure) {
		assertNoCredential("the audit row", e.Payload)
	}

	// Another member's overlay still names the secret: a rotation keeps it.
	otherOverlay := config.UIInstanceConfigPath(f.srv.WorkDir, 18431)
	if err := os.WriteFile(otherOverlay, []byte("billing:\n  stripe:\n    secret_key_ref: "+ref+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = f.call(t, rootEmail, http.MethodPut, "/api/billing/stripe", map[string]any{"secret_key": key,
		"webhook_secret": hook, "checkout_prices": []any{map[string]any{"price": "price_cloop"}}})
	if code != http.StatusOK {
		t.Fatalf("rotate beside another member: %d %v", code, out)
	}
	if _, err := f.srv.hubCredential(ref); err != nil {
		t.Fatalf("a secret another member's overlay names was deleted: %v", err)
	}
	if err := os.Remove(otherOverlay); err != nil {
		t.Fatal(err)
	}
	st, _ = out["stripe"].(map[string]any)
	ref = fmt.Sprint(st["secret_key_ref"])

	// Only the signing secret, rotated: the key is carried into a new secret,
	// and the old one is gone.
	hook2 := "whsec_" + strings.Repeat("Qw7", 10)
	code, out = f.call(t, rootEmail, http.MethodPut, "/api/billing/stripe", map[string]any{"webhook_secret": hook2,
		"checkout_prices": []any{map[string]any{"price": "price_cloop"}}})
	st, _ = out["stripe"].(map[string]any)
	if code != http.StatusOK || st["secret_key_ref"] == ref {
		t.Fatalf("rotate: %d %v", code, out)
	}
	if got, err := f.srv.hubCredential(fmt.Sprint(st["secret_key_ref"])); err != nil || string(got) != key {
		t.Fatalf("the key was not carried over: %v", err)
	}
	if got, err := f.srv.hubCredential(fmt.Sprint(st["webhook_secret_ref"])); err != nil || string(got) != hook2 {
		t.Fatalf("the new signing secret: %v", err)
	}
	if _, err := f.srv.hubCredential(ref); err == nil {
		t.Fatal("the replaced secret is still there")
	}

	code, out = f.call(t, rootEmail, http.MethodDelete, "/api/billing/stripe", nil)
	if code != http.StatusOK || out["provider"] != "" {
		t.Fatalf("clear: %d %v", code, out)
	}
	if _, err := f.srv.hubCredential(fmt.Sprint(st["secret_key_ref"])); err == nil {
		t.Fatal("clearing left the credentials in the secret store")
	}
	if n := budgetAuditCount(t, f.srv.WorkDir, auditaction.ActionBillingConfigure, ""); n != 3 {
		t.Fatalf("%d configure rows", n)
	}
	if n := budgetAuditCount(t, f.srv.WorkDir, auditaction.ActionBillingClear, ""); n != 1 {
		t.Fatalf("%d clear rows", n)
	}
}

// TestCustomerBillingRoutes: a hub administrator links a customer; its own
// administrator sees the account and invoices and opens Stripe's pages; nobody
// else learns the customer is billed.
func TestCustomerBillingRoutes(t *testing.T) {
	f := newBillingFixture(t)
	if code, _ := f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/acme/billing/account", nil); code != http.StatusForbidden {
		t.Fatalf("acme's admin linked itself: %d", code)
	}
	cus := f.link(t)
	if len(f.fake.Customers()) != 1 || f.fake.Customers()[0].Metadata["cloop_customer_id"] != f.acme.ID {
		t.Fatalf("customers %+v", f.fake.Customers())
	}
	code, body := f.call(t, acmeAdminEmail, http.MethodGet, "/api/customers/acme/billing/account", nil)
	acct, _ := body["account"].(map[string]any)
	if code != http.StatusOK || acct["provider_customer_id"] != cus || body["manager"] != "customer" ||
		body["may_link"] != false || body["journal"] != nil {
		t.Fatalf("acme's admin reads its account: %d %v", code, body)
	}
	for _, who := range []string{boltEmail, staffEmail} {
		if code, _ := f.call(t, who, http.MethodGet, "/api/customers/acme/billing/account", nil); code != http.StatusNotFound {
			t.Fatalf("%s reads acme's billing: %d", who, code)
		}
		if code, _ := f.call(t, who, http.MethodPost, "/api/customers/acme/billing/portal", nil); code != http.StatusNotFound {
			t.Fatalf("%s opens acme's portal: %d", who, code)
		}
	}

	code, body = f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/acme/billing/checkout",
		map[string]any{"return_path": "/?tab=customers"})
	if code != http.StatusOK || !strings.HasPrefix(fmt.Sprint(body["url"]), "https://checkout.stripe.test/") {
		t.Fatalf("checkout: %d %v", code, body)
	}
	sessions := f.fake.Sessions()
	success := sessions[0].Params.Get("success_url")
	if !strings.HasPrefix(success, f.ts.URL+"/?") || !strings.Contains(success, "billing=checkout_done") ||
		!strings.Contains(success, "tab=customers") {
		t.Fatalf("success_url %q", success)
	}
	for _, bad := range []string{"//evil.example/x", "https://evil.example/", "/\\evil.example"} {
		if code, _ := f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/acme/billing/portal",
			map[string]any{"return_path": bad}); code != http.StatusBadRequest {
			t.Fatalf("return_path %q: %d", bad, code)
		}
	}
	code, body = f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/acme/billing/portal", nil)
	if code != http.StatusOK || body["url"] == "" {
		t.Fatalf("portal: %d %v", code, body)
	}
	opened := auditRowsOf(t, f.srv.WorkDir, auditaction.ActionBillingSessionOpen)
	if len(opened) != 2 {
		t.Fatalf("%d sessions audited", len(opened))
	}
	for _, e := range opened {
		if strings.Contains(e.Payload, "stripe.test") {
			t.Fatalf("a page's address was audited: %s", e.Payload)
		}
	}
	// Subscribed: no second checkout.
	f.fake.SetSubscription(cus, "active", "price_cloop")
	sub := f.fake.SetSubscription(cus, "active")
	if code, _ := f.deliverEvent(t, f.fake.SubscriptionEvent("customer.subscription.created", sub)); code != http.StatusOK {
		t.Fatalf("delivery: %d", code)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/acme/billing/checkout", nil); code != http.StatusConflict {
		t.Fatalf("a second checkout: %d %v", code, body)
	}

	f.fake.AddInvoice(cus, "open", 4200)
	code, body = f.call(t, acmeAdminEmail, http.MethodGet, "/api/customers/acme/billing/invoices", nil)
	invs, _ := body["invoices"].([]any)
	if code != http.StatusOK || len(invs) != 1 {
		t.Fatalf("invoices: %d %v", code, body)
	}

	code, body = f.call(t, rootEmail, http.MethodGet, "/api/customers/acme/billing/account", nil)
	if code != http.StatusOK || body["manager"] != "hub" || body["journal"] == nil {
		t.Fatalf("the hub administrator reads acme's account: %d %v", code, body)
	}

	// Bolt linked to acme's Stripe customer: refused, and why is for the
	// hub's administrators — bolt's own sees that its link is pending only.
	code, body = f.call(t, rootEmail, http.MethodPost, "/api/customers/bolt/billing/account",
		map[string]any{"provider_customer_id": cus})
	acct, _ = body["account"].(map[string]any)
	if code != http.StatusOK || acct["state"] != statedb.BillingAccountPending ||
		!strings.Contains(fmt.Sprint(acct["link_error"]), f.acme.ID) {
		t.Fatalf("bolt linked to acme's account: %d %v", code, body)
	}
	code, body = f.call(t, boltEmail, http.MethodGet, "/api/customers/bolt/billing/account", nil)
	acct, _ = body["account"].(map[string]any)
	if code != http.StatusOK || acct["link_error"] != nil || strings.Contains(fmt.Sprint(body), f.acme.ID) {
		t.Fatalf("bolt's administrator learns acme's id: %d %v", code, body)
	}
	if code, _ := f.call(t, rootEmail, http.MethodDelete, "/api/customers/acme/billing/account", nil); code != http.StatusOK {
		t.Fatalf("unlink: %d", code)
	}
	if code, _ := f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/acme/billing/portal", nil); code != http.StatusConflict {
		t.Fatalf("portal after unlink: %d", code)
	}
}

// TestBillingPassReportsTheLedger: the leader's pass reports acme's usage to
// its meter, and the journal's gauges follow.
func TestBillingPassReportsTheLedger(t *testing.T) {
	f := newBillingFixture(t)
	cus := f.link(t)
	hour := f.clock.now().Truncate(time.Hour)
	recordSpend(t, f.srv.WorkDir, f.acme.ID, "spend-1", 2.5, hour.Add(time.Second))
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metering.New(db, "test").WithClock(f.clock.now).RollUp(); err != nil {
		t.Fatal(err)
	}
	db.Close()
	f.clock.add(time.Hour + 15*time.Minute)
	res, err := f.srv.BillingPass(context.Background())
	if err != nil || res.Sent != 1 {
		t.Fatalf("pass: %v %+v", err, res)
	}
	evs := f.fake.MeterEvents()
	if len(evs) != 1 || evs[0].Payload["stripe_customer_id"] != cus || evs[0].Payload["value"] != "2.5" {
		t.Fatalf("events %+v", evs)
	}
	if res, err := f.srv.BillingPass(context.Background()); err != nil || res.Sent != 0 {
		t.Fatalf("second pass: %v %+v", err, res)
	}
	metrics := f.srv.gatherMetrics()
	// The customer's creation and the usage.
	if !strings.Contains(metrics, `cloop_billing_journal_rows{processor="stripe",state="sent"} 2`) {
		t.Fatalf("journal gauge:\n%s", grepLines(metrics, "cloop_billing_"))
	}
	if !strings.Contains(metrics, `cloop_billing_reports_total{processor="stripe",kind="usage",outcome="sent"}`) {
		t.Fatalf("reports counter:\n%s", grepLines(metrics, "cloop_billing_"))
	}
	code, body := f.call(t, rootEmail, http.MethodGet, "/api/billing/journal?state=sent", nil)
	rows, _ := body["rows"].([]any)
	if code != http.StatusOK || len(rows) != 2 { // the customer's creation and the usage
		t.Fatalf("journal: %d %v", code, body)
	}
}
