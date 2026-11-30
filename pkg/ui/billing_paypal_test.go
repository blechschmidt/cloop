package ui

// Billing through PayPal at the hub (Task 20529): the webhook as PayPal
// reaches it — through the whole handler chain, with no session — the
// settings that keep PayPal's credentials in the secret store and nowhere
// else, a hub administrator choosing the billing system per customer, and the
// leader's pass invoicing a month.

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
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/billing/paypal"
	"github.com/blechschmidt/cloop/pkg/billing/paypal/paypaltest"
	"github.com/blechschmidt/cloop/pkg/billing/stripe"
	"github.com/blechschmidt/cloop/pkg/billing/stripe/stripetest"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const payPalTestPlan = "P-0ABCDEFGHJKMNPQRSTVWXYZ1"

// payPalFixture is the customer fixture billing through PayPal against a
// fake, and through Stripe too when both is set.
type payPalFixture struct {
	*customerFixture
	pp     *paypaltest.Server
	stripe *stripetest.Server
	clock  *billingClock
}

func newPayPalFixture(t *testing.T, both bool) *payPalFixture {
	t.Helper()
	f := newCustomerFixture(t, true)
	useControlPlaneDir(t, f.srv.WorkDir)
	pp := paypaltest.New(t)
	pp.AddPlan(payPalTestPlan)
	clk := &billingClock{t: time.Date(2026, 11, 20, 10, 20, 0, 0, time.UTC)}
	pp.SetNow(clk.now)
	st := stripetest.New(t)
	st.SetMeters("cloop_model_spend")
	st.SetNow(clk.now)
	writeBilling(t, f.srv.WorkDir, func(b *config.BillingConfig) {
		b.Provider, b.Providers = config.BillingPayPal, []string{config.BillingPayPal}
		b.PayPal = config.PayPalBillingConfig{ClientIDRef: "billing-paypal-test#PAYPAL_CLIENT_ID",
			ClientSecretRef: "billing-paypal-test#PAYPAL_CLIENT_SECRET", WebhookID: pp.WebhookID, PlanID: payPalTestPlan}
		if both {
			b.Provider, b.Providers = config.BillingStripe, []string{config.BillingStripe, config.BillingPayPal}
			b.Stripe = config.StripeBillingConfig{SecretKeyRef: "billing-stripe-test#STRIPE_SECRET_KEY",
				Meters: []config.StripeMeterConfig{{Kind: metering.KindModelCostUSD, EventName: "cloop_model_spend"}}}
		}
	})
	f.srv.SetBillingProvider(func(name string, b config.BillingConfig) (billing.Provider, error) {
		switch name {
		case config.BillingPayPal:
			return paypal.New(paypal.Config{
				ClientID:     func() ([]byte, error) { return []byte(pp.ClientID), nil },
				ClientSecret: func() ([]byte, error) { return []byte(pp.ClientSecret), nil },
				WebhookID:    b.PayPal.WebhookID, APIBase: pp.URL(), HTTPClient: pp.Client(), CertHosts: []string{pp.Host()},
				PlanID: b.PayPal.PlanID, Now: clk.now,
			})
		case config.BillingStripe:
			return stripe.New(stripe.Config{
				SecretKey: func() ([]byte, error) { return []byte(st.SecretKey), nil },
				APIBase:   st.URL(), HTTPClient: st.Client(), Now: clk.now,
			})
		}
		return nil, fmt.Errorf("no fake for %s", name)
	}, clk.now)
	// PayPal sends invoices to a billing contact.
	store := f.srv.customerStore()
	acme, _ := store.Get(f.acme.ID)
	acme.BillingContact = "ap@acme.example"
	var err error
	if f.acme, _, err = store.Update(acme, nil); err != nil {
		t.Fatal(err)
	}
	return &payPalFixture{customerFixture: f, pp: pp, stripe: st, clock: clk}
}

// deliver posts body to PayPal's webhook with header, as PayPal does: no
// session, no cookie.
func (f *payPalFixture) deliver(t *testing.T, body []byte, header http.Header, contentType string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.ts.URL+payPalWebhookPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if contentType == "" {
		contentType = "application/json"
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "PayPal/AUHD-214.0-58307478")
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

func (f *payPalFixture) deliverEvent(t *testing.T, ev paypaltest.Event) (int, map[string]any) {
	t.Helper()
	body, h := f.pp.Delivery(ev)
	return f.deliver(t, body, h, "")
}

func (f *payPalFixture) billingStatus(t *testing.T, customerID string) statedb.CustomerBillingRow {
	t.Helper()
	db, err := f.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b, _, err := db.GetCustomerBilling(customerID)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// linkTo links slug to provider as the hub administrator, and returns the
// account.
func (f *payPalFixture) linkTo(t *testing.T, slug, provider string) map[string]any {
	t.Helper()
	body := map[string]any{}
	if provider != "" {
		body["provider"] = provider
	}
	code, out := f.call(t, rootEmail, http.MethodPost, "/api/customers/"+slug+"/billing/account", body)
	acct, _ := out["account"].(map[string]any)
	if code != http.StatusOK || acct["state"] != statedb.BillingAccountLinked {
		t.Fatalf("link %s to %q: %d %v", slug, provider, code, out)
	}
	return acct
}

// TestPayPalWebhookTakesVerifiedNotificationsOnly: PayPal reaches the webhook
// with no session through the whole handler chain; a delivery is acted on
// only once PayPal verified it, once, and moves acme's billing status — an
// overdue invoice holds its runs, the invoice paid releases them.
func TestPayPalWebhookTakesVerifiedNotificationsOnly(t *testing.T) {
	f := newPayPalFixture(t, false)
	acct := f.linkTo(t, "acme", "")
	ref := fmt.Sprint(acct["provider_customer_id"])
	if acct["provider"] != config.BillingPayPal || ref != paypal.CustomerRef(f.acme.ID) || acct["status"] != "active" {
		t.Fatalf("account %v", acct)
	}
	now := f.clock.now()
	inv := f.pp.AddInvoice("ACME-2610", ref, "usd", "SENT", 4200, now.AddDate(0, 0, -40), now.AddDate(0, 0, -10))
	ev := f.pp.InvoiceEvent("INVOICING.INVOICE.UPDATED", inv, true)
	body, h := f.pp.Delivery(ev)

	verifies := f.pp.VerifyCalls()
	for name, hh := range map[string]http.Header{
		"unsigned":       {},
		"stale":          f.pp.Sign(body, f.pp.WebhookID, now.Add(-5*24*time.Hour)),
		"other webhook":  f.pp.Sign(body, "OTHERWEBHOOK1", now),
		"off-host certs": func() http.Header { c := h.Clone(); c.Set(paypal.HeaderCertURL, "https://evil.example/x"); return c }(),
	} {
		if code, out := f.deliver(t, body, hh, ""); code != http.StatusUnauthorized {
			t.Fatalf("%s: %d %v", name, code, out)
		}
	}
	if n := f.pp.VerifyCalls() - verifies; n != 1 {
		t.Fatalf("PayPal was asked about %d refused deliveries, want only the one that could be its own", n)
	}
	tampered := bytes.Replace(body, []byte("UPDATED"), []byte("UPDATEX"), 1)
	if code, _ := f.deliver(t, tampered, h, ""); code != http.StatusUnauthorized {
		t.Fatalf("tampered: %d", code)
	}
	if b := f.billingStatus(t, f.acme.ID); b.Status != statedb.CustomerBillingActive {
		t.Fatalf("a refused delivery moved the billing status: %+v", b)
	}
	refusals := auditRowsOf(t, f.srv.WorkDir, auditaction.ActionBillingWebhookRefuse)
	if len(refusals) != 5 || !strings.Contains(refusals[0].Payload, `"provider":"paypal"`) {
		t.Fatalf("refusals audited: %+v", refusals)
	}

	code, out := f.deliver(t, body, h, "")
	if code != http.StatusOK || out["outcome"] != "applied" {
		t.Fatalf("verified delivery: %d %v", code, out)
	}
	if b := f.billingStatus(t, f.acme.ID); b.Status != statedb.CustomerBillingPastDue || b.Source != "paypal" {
		t.Fatalf("billing %+v", b)
	}
	if code, out := f.deliver(t, body, h, ""); code != http.StatusOK || out["outcome"] != "replay" {
		t.Fatalf("replay: %d %v", code, out)
	}
	f.pp.PayInvoice(inv)
	if code, out := f.deliverEvent(t, f.pp.InvoiceEvent("INVOICING.INVOICE.PAID", inv, true)); code != http.StatusOK ||
		out["outcome"] != "applied" {
		t.Fatalf("paid: %d %v", code, out)
	}
	if b := f.billingStatus(t, f.acme.ID); b.Status != statedb.CustomerBillingActive {
		t.Fatalf("billing after the payment %+v", b)
	}

	if code, _ := f.deliver(t, body, h, "text/plain"); code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: %d", code)
	}
	big := append([]byte(`{"pad":"`), bytes.Repeat([]byte("x"), billingWebhookBodyLimit)...)
	big = append(big, `"}`...)
	if code, _ := f.deliver(t, big, f.pp.Sign(big, f.pp.WebhookID, now), ""); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body past the limit: %d", code)
	}
	// A page elsewhere is let through to the webhook, which refuses it for
	// what no page can make: PayPal's signature.
	req, err := http.NewRequest(http.MethodPost, f.ts.URL+payPalWebhookPath, bytes.NewReader(body))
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
	metrics := grepLines(f.srv.gatherMetrics(), "cloop_billing_webhook_events_total")
	for _, want := range []string{`processor="paypal",outcome="refused"`, `processor="paypal",outcome="applied"`,
		`processor="paypal",outcome="replay"`, `processor="paypal",outcome="too_large"`} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("metrics lack %s:\n%s", want, metrics)
		}
	}

	// Stripe's webhook is off on a hub that bills through PayPal alone, and
	// PayPal's is once PayPal is off.
	if code, _ := f.call(t, rootEmail, http.MethodPost, billingWebhookPath, map[string]any{}); code != http.StatusNotFound {
		t.Fatalf("Stripe's webhook on a PayPal hub: %d", code)
	}
	writeBilling(t, f.srv.WorkDir, func(b *config.BillingConfig) { b.Provider, b.Providers = "", nil })
	if code, _ := f.deliver(t, body, h, ""); code != http.StatusNotFound {
		t.Fatalf("a hub without billing answered %d", code)
	}
}

// TestPayPalWebhookVerificationIsRateLimited: deliveries that would cost a
// verification at PayPal are bounded, past the checks that cost nothing.
func TestPayPalWebhookVerificationIsRateLimited(t *testing.T) {
	f := newPayPalFixture(t, false)
	writeBilling(t, f.srv.WorkDir, func(b *config.BillingConfig) { b.WebhookRatePerMinute = 10 })
	// Junk refused for what costs nothing spends none of it.
	for i := 0; i < 30; i++ {
		if code, _ := f.deliver(t, []byte(`{"id":"WH-1"}`), http.Header{}, ""); code != http.StatusUnauthorized {
			t.Fatalf("junk %d: %d", i, code)
		}
	}
	taken, limited := 0, 0
	for i := 0; i < 26; i++ {
		ev := f.pp.InvoiceEvent("INVOICING.INVOICE.CREATED", "INV2-NONE", false)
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
	if taken < 10 || limited == 0 || f.pp.VerifyCalls() > 21 {
		t.Fatalf("26 signed deliveries at 10 a minute: %d taken, %d limited, %d verifications", taken, limited,
			f.pp.VerifyCalls())
	}
}

// TestBillingSettingsKeepPayPalsCredentialsInTheSecretStore: the client ID
// and secret go into a shared secret, the configuration names it, and no
// answer, file or audit row carries them; turning PayPal off removes it.
func TestBillingSettingsKeepPayPalsCredentialsInTheSecretStore(t *testing.T) {
	f := newCustomerFixture(t, true)
	useControlPlaneDir(t, f.srv.WorkDir)
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOOP_SECRET_KEY", base64.StdEncoding.EncodeToString(raw[:]))
	id := "AYSq3RDGsmBLJE-otTkBtM-" + strings.Repeat("q", 20)
	secret := "EGnHDxD_qRPdaLdZz8iCr8N7_" + strings.Repeat("Z", 20)
	body := map[string]any{"client_id": id, "client_secret": secret, "environment": "sandbox",
		"webhook_id": "8PT597110X687430LKGECATA", "payment_term": "net_15", "invoice_kinds": []string{"model_cost_usd"},
		"plan_id": payPalTestPlan}

	if code, _ := f.call(t, acmeAdminEmail, http.MethodPut, "/api/billing/paypal", body); code != http.StatusForbidden {
		t.Fatalf("a customer's administrator set up billing: %d", code)
	}
	for name, b := range map[string]map[string]any{
		"spaces":       {"client_id": "has spaces in it", "client_secret": secret},
		"short":        {"client_id": id, "client_secret": "short"},
		"one only":     {"client_id": id},
		"none at all":  {"webhook_id": "8PT597110X687430LKGECATA"},
		"bad term":     {"client_id": id, "client_secret": secret, "payment_term": "NET_7"},
		"unknown key":  {"client_id": id, "client_secret": secret, "api_key": "x"},
		"secret inner": {"client_id": id, "client_secret": secret, "plan_id": "P-1"},
	} {
		if code, out := f.call(t, rootEmail, http.MethodPut, "/api/billing/paypal", b); code != http.StatusBadRequest {
			t.Fatalf("%s: %d %v", name, code, out)
		}
	}
	code, out := f.call(t, rootEmail, http.MethodPut, "/api/billing/paypal", body)
	if code != http.StatusOK {
		t.Fatalf("set up: %d %v", code, out)
	}
	pv, _ := out["paypal"].(map[string]any)
	ref := fmt.Sprint(pv["client_secret_ref"])
	if out["provider"] != "paypal" || pv["client_secret_stored"] != true || pv["client_id_stored"] != true ||
		!strings.HasPrefix(ref, payPalSecretPrefix) || pv["environment"] != "sandbox" || pv["payment_term"] != "NET_15" ||
		!strings.HasSuffix(fmt.Sprint(pv["webhook_url"]), payPalWebhookPath) {
		t.Fatalf("settings %v", out)
	}
	answer, _ := json.Marshal(out)
	if strings.Contains(string(answer), secret) || strings.Contains(string(answer), id) {
		t.Fatalf("the answer carries a credential: %s", answer)
	}
	files, _ := filepath.Glob(filepath.Join(f.srv.WorkDir, ".cloop", "config*.yaml"))
	for _, p := range files {
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), secret) || strings.Contains(string(b), id) {
			t.Fatalf("%s carries a credential", p)
		}
	}
	for _, e := range auditRowsOf(t, f.srv.WorkDir, auditaction.ActionBillingConfigure) {
		if strings.Contains(e.Payload, secret) || strings.Contains(e.Payload, id) {
			t.Fatalf("an audit row carries a credential: %s", e.Payload)
		}
	}
	got, err := f.srv.hubCredential(ref)
	if err != nil || string(got) != secret {
		t.Fatalf("the stored secret: %v", err)
	}
	cfg, err := f.srv.loadHubConfig()
	if err != nil || !cfg.Billing.HasProvider("paypal") || cfg.Billing.PayPal.PlanID != payPalTestPlan {
		t.Fatalf("configuration %v %+v", err, cfg.Billing)
	}

	// Saved again without credentials: the stored ones stay.
	delete(body, "client_id")
	delete(body, "client_secret")
	body["note"] = "Thank you for your business."
	if code, out := f.call(t, rootEmail, http.MethodPut, "/api/billing/paypal", body); code != http.StatusOK ||
		out["paypal"].(map[string]any)["client_secret_ref"] != ref {
		t.Fatalf("saved again: %d %v", code, out)
	}
	// A new secret: a new shared secret, the old one gone.
	body["client_secret"] = "ENEWSECRET_" + strings.Repeat("x", 20)
	code, out = f.call(t, rootEmail, http.MethodPut, "/api/billing/paypal", body)
	newRef := fmt.Sprint(out["paypal"].(map[string]any)["client_secret_ref"])
	if code != http.StatusOK || newRef == ref {
		t.Fatalf("rotated: %d %v", code, out)
	}
	if got, err := f.srv.hubCredential(newRef); err != nil || !strings.HasPrefix(string(got), "ENEWSECRET_") {
		t.Fatalf("the new secret: %v", err)
	}
	if gotID, err := f.srv.hubCredential(fmt.Sprint(out["paypal"].(map[string]any)["client_id_ref"])); err != nil ||
		string(gotID) != id {
		t.Fatalf("the kept client ID: %v", err)
	}
	if _, err := f.srv.hubCredential(ref); err == nil {
		t.Fatal("the replaced secret is still stored")
	}
	if code, out := f.call(t, rootEmail, http.MethodDelete, "/api/billing/paypal", nil); code != http.StatusOK ||
		out["paypal"] != nil || out["provider"] != "" {
		t.Fatalf("off: %d %v", code, out)
	}
	if _, err := f.srv.hubCredential(newRef); err == nil {
		t.Fatal("the secret outlived the provider")
	}
}

// TestEachCustomerIsBilledThroughItsOwnBillingSystem: on a hub billing
// through Stripe and PayPal, a hub administrator links acme to PayPal and bolt
// to the default, Stripe; the leader's pass reports bolt's usage to Stripe's
// meter and invoices acme's month through PayPal, and each customer's routes
// reach its own billing system.
func TestEachCustomerIsBilledThroughItsOwnBillingSystem(t *testing.T) {
	f := newPayPalFixture(t, true)
	if code, out := f.call(t, rootEmail, http.MethodPost, "/api/customers/acme/billing/account",
		map[string]any{"provider": "adyen"}); code != http.StatusBadRequest {
		t.Fatalf("an unknown billing system: %d %v", code, out)
	}
	if code, out := f.call(t, rootEmail, http.MethodPost, "/api/customers/bolt/billing/account",
		map[string]any{"provider": "paypal"}); code != http.StatusConflict ||
		!strings.Contains(fmt.Sprint(out["error"]), "billing contact") {
		t.Fatalf("bolt has no billing contact for PayPal: %d %v", code, out)
	}
	acme := f.linkTo(t, "acme", "paypal")
	bolt := f.linkTo(t, "bolt", "")
	if acme["provider"] != "paypal" || bolt["provider"] != "stripe" {
		t.Fatalf("accounts %v %v", acme, bolt)
	}
	code, view := f.call(t, rootEmail, http.MethodGet, "/api/customers/acme/billing/account", nil)
	if code != http.StatusOK || view["provider"] != "stripe" || fmt.Sprint(view["providers"]) != "[stripe paypal]" {
		t.Fatalf("view %d %v", code, view)
	}
	hour := f.clock.now().Truncate(time.Hour)
	recordSpend(t, f.srv.WorkDir, f.acme.ID, "acme-1", 12.5, hour.Add(time.Minute))
	recordSpend(t, f.srv.WorkDir, f.bolt.ID, "bolt-1", 3, hour.Add(time.Minute))
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metering.New(db, "test").WithClock(f.clock.now).RollUp(); err != nil {
		t.Fatal(err)
	}
	db.Close()

	f.clock.add(time.Hour)
	if res, err := f.srv.BillingPass(context.Background()); err != nil || res.Sent != 1 {
		t.Fatalf("pass: %v %+v", err, res)
	}
	if evs := f.stripe.MeterEvents(); len(evs) != 1 || evs[0].Payload["value"] != "3" {
		t.Fatalf("Stripe's meter events %+v", evs)
	}
	if len(f.pp.Invoices()) != 0 {
		t.Fatal("PayPal invoiced a month that has not ended")
	}
	// A day after November ends: November's invoice, acme's alone.
	f.clock.add(time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC).Sub(f.clock.now()))
	res, err := f.srv.BillingPass(context.Background())
	if err != nil || res.Sent != 1 {
		t.Fatalf("December's pass: %v %+v", err, res)
	}
	invs := f.pp.Invoices()
	if len(invs) != 1 || invs[0].Status != "SENT" || invs[0].Detail.Reference != paypal.CustomerRef(f.acme.ID) ||
		invs[0].Amount.Value != "12.50" || invs[0].PrimaryRecipients[0].BillingInfo.EmailAddress != "ap@acme.example" {
		t.Fatalf("PayPal's invoices %+v", invs)
	}
	if len(f.stripe.MeterEvents()) != 1 {
		t.Fatalf("Stripe was sent acme's usage too: %+v", f.stripe.MeterEvents())
	}
	metrics := f.srv.gatherMetrics()
	if !strings.Contains(metrics, `cloop_billing_reports_total{processor="paypal",kind="invoice",outcome="sent"}`) ||
		!strings.Contains(metrics, `cloop_billing_journal_rows{processor="paypal",state="sent"}`) {
		t.Fatalf("metrics:\n%s", grepLines(metrics, "cloop_billing_"))
	}

	// Each customer's invoices are its own billing system's.
	code, out := f.call(t, acmeAdminEmail, http.MethodGet, "/api/customers/acme/billing/invoices", nil)
	list, _ := out["invoices"].([]any)
	if code != http.StatusOK || len(list) != 1 || !strings.HasPrefix(fmt.Sprint(list[0].(map[string]any)["number"]),
		"CLOOP-2611-") {
		t.Fatalf("acme's invoices: %d %v", code, out)
	}
	// Checkout opens PayPal's subscription page for acme; PayPal has no
	// portal.
	code, out = f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/acme/billing/checkout", nil)
	if code != http.StatusOK || !strings.Contains(fmt.Sprint(out["url"]), "ba_token=") {
		t.Fatalf("checkout: %d %v", code, out)
	}
	if code, _ := f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/acme/billing/portal", nil); code != http.StatusConflict {
		t.Fatalf("PayPal's portal: %d", code)
	}
	// The subscription the checkout opened is the account's from now on.
	db, err = statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	a, _, _ := db.GetBillingAccount(f.acme.ID)
	db.Close()
	if a.SubscriptionID != fmt.Sprint(out["id"]) {
		t.Fatalf("account %+v, checkout %v", a, out)
	}

	// PayPal turned off: acme is billed by nothing, and can still be
	// unlinked.
	writeBilling(t, f.srv.WorkDir, func(b *config.BillingConfig) { b.Providers = []string{config.BillingStripe} })
	if code, out := f.call(t, acmeAdminEmail, http.MethodGet, "/api/customers/acme/billing/invoices", nil); code != http.StatusConflict ||
		!strings.Contains(fmt.Sprint(out), "PayPal") {
		t.Fatalf("invoices with PayPal off: %d %v", code, out)
	}
	if code, out := f.call(t, rootEmail, http.MethodDelete, "/api/customers/acme/billing/account", nil); code != http.StatusOK {
		t.Fatalf("unlink: %d %v", code, out)
	}
	unlinks := auditRowsOf(t, f.srv.WorkDir, auditaction.ActionBillingAccountUnlink)
	if len(unlinks) != 1 || !strings.Contains(unlinks[0].Payload, `"provider":"paypal"`) {
		t.Fatalf("unlink audit %+v", unlinks)
	}
}

// TestSwitchingAPayPalCustomerToStripeClosesItsInvoice: a hub administrator
// moves acme from PayPal to Stripe mid-month; PayPal is left a closing
// invoice for the month so far, sent by the next pass, and Stripe bills from
// the move on.
func TestSwitchingAPayPalCustomerToStripeClosesItsInvoice(t *testing.T) {
	f := newPayPalFixture(t, true)
	f.linkTo(t, "acme", "paypal")
	recordSpend(t, f.srv.WorkDir, f.acme.ID, "acme-1", 7.25, f.clock.now().Add(time.Minute))
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metering.New(db, "test").WithClock(f.clock.now).RollUp(); err != nil {
		t.Fatal(err)
	}
	db.Close()
	f.clock.add(5 * 24 * time.Hour)
	acct := f.linkTo(t, "acme", "stripe")
	if acct["provider"] != "stripe" || len(f.stripe.Customers()) != 1 {
		t.Fatalf("moved: %v, Stripe's customers %+v", acct, f.stripe.Customers())
	}
	code, body := f.call(t, rootEmail, http.MethodGet, "/api/billing/journal?kind=invoice&state=pending", nil)
	rows, _ := body["rows"].([]any)
	if code != http.StatusOK || len(rows) != 1 {
		t.Fatalf("closing invoice: %d %v", code, body)
	}
	if res, err := f.srv.BillingPass(context.Background()); err != nil || res.Sent != 1 {
		t.Fatalf("pass: %v %+v", err, res)
	}
	invs := f.pp.Invoices()
	if len(invs) != 1 || invs[0].Status != "SENT" || invs[0].Amount.Value != "7.25" ||
		!strings.Contains(invs[0].Detail.Note, "stopped being billed through PayPal") {
		t.Fatalf("PayPal's invoices %+v", invs)
	}
}
