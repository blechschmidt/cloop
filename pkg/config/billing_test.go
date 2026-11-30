package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBillingCurrency (Task 20527): USD by default, another ISO currency only
// with a rate from USD; a broken section falls back to USD at load.
func TestBillingCurrency(t *testing.T) {
	if b := (BillingConfig{}); b.CurrencyCode() != "usd" || b.RateFromUSD() != 1 || ValidateBilling(b) != nil {
		t.Fatalf("default: %q %v %v", b.CurrencyCode(), b.RateFromUSD(), ValidateBilling(b))
	}
	eur := BillingConfig{Currency: "EUR", USDRate: 0.92}
	if eur.CurrencyCode() != "eur" || eur.RateFromUSD() != 0.92 || ValidateBilling(eur) != nil {
		t.Fatalf("eur: %q %v %v", eur.CurrencyCode(), eur.RateFromUSD(), ValidateBilling(eur))
	}
	for _, bad := range []BillingConfig{{Currency: "euro", USDRate: 1}, {Currency: "eur"}, {USDRate: -1},
		{Currency: "gbp", USDRate: 2e6}} {
		if ValidateBilling(bad) == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte("billing:\n  currency: chf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Billing.CurrencyCode() != "usd" {
		t.Fatalf("a currency with no rate was kept: %+v", cfg.Billing)
	}
}

// TestAWebhookOfCustomers: customers makes a webhook a channel of those
// customers', by slug or ID; a malformed or repeated entry is refused.
func TestAWebhookOfCustomers(t *testing.T) {
	w := NotificationWebhook{Name: "acme", Type: NotifyJSON, URL: "https://hooks.example.com/x",
		Customers: []string{"acme", "cus_aaaaaaaaaaaaaaaaaaaaaaaa"}}
	if err := ValidateNotificationWebhook(w); err != nil {
		t.Fatal(err)
	}
	if !w.ForCustomers() || !w.NamesCustomer("cus_x", "ACME") || !w.NamesCustomer("cus_aaaaaaaaaaaaaaaaaaaaaaaa", "") ||
		w.NamesCustomer("cus_b", "bolt") {
		t.Fatal("NamesCustomer")
	}
	for _, bad := range [][]string{{"acme", "acme"}, {"a b"}, {""}, {strings.Repeat("x", 65)}} {
		w.Customers = bad
		if err := ValidateNotificationWebhook(w); err == nil {
			t.Errorf("customers %q accepted", bad)
		}
	}
	if !IsNotificationEvent(NotifyEventBudgetThreshold) || !(NotificationWebhook{}).Wants(NotifyEventBudgetThreshold) {
		t.Fatal("budget.threshold is not an event every webhook hears")
	}
}

// TestBillingProvider (Task 20528): stripe with its credentials in the secret
// store, meters of the ledger's own kinds, prices of Stripe's shape; a
// provider section that fails — a credential written into it above all — is
// switched off at load, the currency kept.
func TestBillingProvider(t *testing.T) {
	ok := BillingConfig{Provider: "Stripe", Stripe: StripeBillingConfig{
		SecretKeyRef: "billing-stripe#STRIPE_SECRET_KEY", WebhookSecretRef: "billing-stripe#STRIPE_WEBHOOK_SECRET",
		Meters: []StripeMeterConfig{{Kind: "model_cost_usd", EventName: "cloop_model_spend"},
			{Kind: "executor_seconds", EventName: "cloop.executor-hours", DivideBy: 3600}},
		CheckoutPrices: []StripeCheckoutPrice{{Price: "price_1QxYzAbc"}, {Price: "price_seat", Quantity: 3}},
		APIVersion:     "2026-11-18.endive", PortalConfiguration: "bpc_123"}}
	if err := ValidateBilling(ok); err != nil {
		t.Fatal(err)
	}
	if !ok.ProviderEnabled() || ok.ProviderName() != BillingStripe || !ok.PassThroughOn() ||
		ok.EffectiveReportInterval().Minutes() != 5 || ok.EffectiveUsageLookback().Hours() != 72 ||
		ok.EffectiveWebhookRate() != 600 || ok.Stripe.EffectiveWebhookTolerance().Seconds() != 300 {
		t.Fatalf("defaults %+v", ok)
	}
	bad := map[string]func(*BillingConfig){
		"paypal":            func(b *BillingConfig) { b.Provider = "paypal" },
		"inline key":        func(b *BillingConfig) { b.Stripe.SecretKey = "sk_live_" + strings.Repeat("a", 24) },
		"inline hook":       func(b *BillingConfig) { b.Stripe.WebhookSecret = "whsec_abc" },
		"no key ref":        func(b *BillingConfig) { b.Stripe.SecretKeyRef = "" },
		"key as ref":        func(b *BillingConfig) { b.Stripe.SecretKeyRef = "sk_live_" + strings.Repeat("a", 24) + "!" },
		"cloud metered":     func(b *BillingConfig) { b.Stripe.Meters[0].Kind = "cloud_cost_actual" },
		"metered twice":     func(b *BillingConfig) { b.Stripe.Meters[1].Kind = "model_cost_usd" },
		"no event name":     func(b *BillingConfig) { b.Stripe.Meters[0].EventName = "" },
		"negative divisor":  func(b *BillingConfig) { b.Stripe.Meters[1].DivideBy = -1 },
		"not a price":       func(b *BillingConfig) { b.Stripe.CheckoutPrices[0].Price = "prod_1" },
		"negative quantity": func(b *BillingConfig) { b.Stripe.CheckoutPrices[1].Quantity = -1 },
		"http api":          func(b *BillingConfig) { b.Stripe.APIBase = "http://api.stripe.com" },
		"metadata api":      func(b *BillingConfig) { b.Stripe.APIBase = "https://169.254.169.254" },
		"version":           func(b *BillingConfig) { b.Stripe.APIVersion = "latest" },
		"portal":            func(b *BillingConfig) { b.Stripe.PortalConfiguration = "x" },
		"tolerance":         func(b *BillingConfig) { b.Stripe.WebhookToleranceSeconds = 5 },
		"interval":          func(b *BillingConfig) { b.ReportIntervalMinutes = 61 },
		"rate":              func(b *BillingConfig) { b.WebhookRatePerMinute = 1 },
	}
	for name, mutate := range bad {
		b := ok
		b.Stripe.Meters = append([]StripeMeterConfig(nil), ok.Stripe.Meters...)
		b.Stripe.CheckoutPrices = append([]StripeCheckoutPrice(nil), ok.Stripe.CheckoutPrices...)
		mutate(&b)
		if err := ValidateBilling(b); err == nil {
			t.Errorf("%s accepted", name)
		} else if name == "key as ref" && strings.Contains(err.Error(), "sk_live_") {
			t.Errorf("the error repeats what may be the key: %v", err)
		}
	}
	// A credential in the file is refused even with the provider off.
	if ValidateBilling(BillingConfig{Stripe: StripeBillingConfig{WebhookSecret: "whsec_x"}}) == nil {
		t.Error("an inline secret with the provider off was accepted")
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "billing:\n  currency: eur\n  usd_rate: 0.9\n  provider: stripe\n  stripe:\n" +
		"    secret_key: sk_live_" + strings.Repeat("b", 24) + "\n    secret_key_ref: billing-stripe#K\n"
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Billing.ProviderEnabled() || cfg.Billing.Stripe.SecretKey != "" || cfg.Billing.CurrencyCode() != "eur" {
		t.Fatalf("a provider with an inline key was kept: %+v", cfg.Billing)
	}
	repaired := false
	for _, r := range cfg.LoadRepairs() {
		if r.SwitchedOff == "billing" && !strings.Contains(r.Detail, "sk_live_") {
			repaired = true
		}
	}
	if !repaired {
		t.Fatalf("no load repair recorded: %+v", cfg.LoadRepairs())
	}
}

// TestSaveUIInstanceBilling: the provider half is written into the overlay,
// the currency and the rest of the file left alone, and no credential.
func TestSaveUIInstanceBilling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.ui-8888.yaml")
	if err := os.WriteFile(path, []byte("# my overlay\nbilling:\n  currency: eur\n  usd_rate: 0.9\nui:\n  external_url: https://hub.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	off := false
	b := BillingConfig{Provider: "stripe", PassThrough: &off, Stripe: StripeBillingConfig{
		SecretKeyRef: "billing-stripe-1#STRIPE_SECRET_KEY", SecretKey: "sk_live_never",
		Meters: []StripeMeterConfig{{Kind: "model_cost_usd", EventName: "m"}}}}
	if err := SaveUIInstanceBilling(path, b); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{"# my overlay", "currency: eur", "usd_rate: 0.9", "external_url: https://hub.example",
		"provider: stripe", "pass_through: false", "secret_key_ref: billing-stripe-1#STRIPE_SECRET_KEY",
		"event_name: m"} {
		if !strings.Contains(text, want) {
			t.Errorf("overlay lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "sk_live_never") {
		t.Fatalf("a credential reached the overlay:\n%s", text)
	}

	// Cleared keys are written empty, so config.yaml's do not show through.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	base := "billing:\n  provider: stripe\n  pass_through: false\n  stripe:\n    secret_key_ref: base#K\n" +
		"    portal_configuration: bpc_base\n    meters:\n      - kind: model_tokens\n        event_name: base\n"
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay := UIInstanceConfigPath(dir, 8888)
	if err := SaveUIInstanceBilling(overlay, BillingConfig{Provider: "stripe",
		Stripe: StripeBillingConfig{SecretKeyRef: "new#K"}}); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := LoadUIInstance(dir, 8888)
	if err != nil {
		t.Fatal(err)
	}
	st := cfg.Billing.Stripe
	if !cfg.Billing.PassThroughOn() || st.SecretKeyRef != "new#K" || st.PortalConfiguration != "" || len(st.Meters) != 0 {
		t.Fatalf("config.yaml shows through the overlay: %+v pass_through=%v", st, cfg.Billing.PassThroughOn())
	}
}

// TestBillingPayPal (Task 20529): paypal with its client credentials in the
// secret store, beside stripe or alone, the default the first named; a
// section that fails — a credential in it above all — switches billing off.
func TestBillingPayPal(t *testing.T) {
	ok := BillingConfig{Provider: "stripe", Providers: []string{"Stripe", "PayPal"},
		Stripe: StripeBillingConfig{SecretKeyRef: "billing-stripe#STRIPE_SECRET_KEY"},
		PayPal: PayPalBillingConfig{Environment: "sandbox", ClientIDRef: "billing-paypal#PAYPAL_CLIENT_ID",
			ClientSecretRef: "billing-paypal#PAYPAL_CLIENT_SECRET", WebhookID: "8PT597110X687430LKGECATA",
			PaymentTerm: "net_15", InvoiceKinds: []string{"model_cost_usd", "executor_seconds"},
			PlanID: "P-5ML4271244454362WXNWU5NQ", InvoicePrefix: "ACME"}}
	if err := ValidateBilling(ok); err != nil {
		t.Fatal(err)
	}
	if got := ok.ProviderNames(); len(got) != 2 || got[0] != BillingStripe || got[1] != BillingPayPal ||
		!ok.HasProvider("PAYPAL") || ok.ProviderName() != BillingStripe || !ok.PayPal.Sandbox() ||
		ok.PayPal.EffectiveInvoiceDelay().Hours() != 24 || ok.PayPal.EffectiveSuspendAfter().Hours() != 30*24 {
		t.Fatalf("providers %v, defaults %+v", got, ok.PayPal)
	}
	alone := BillingConfig{Providers: []string{"paypal"}, PayPal: ok.PayPal}
	if err := ValidateBilling(alone); err != nil || alone.ProviderName() != BillingPayPal || alone.HasProvider("stripe") {
		t.Fatalf("paypal alone: %v %v", err, alone.ProviderNames())
	}
	bad := map[string]func(*BillingConfig){
		"inline secret":     func(b *BillingConfig) { b.PayPal.ClientSecret = "EGnHDxD_qRPdaLdZz8iCr8N7_MzF" },
		"inline id":         func(b *BillingConfig) { b.PayPal.ClientID = "AYSq3RDGsmBLJE" },
		"no secret ref":     func(b *BillingConfig) { b.PayPal.ClientSecretRef = "" },
		"secret as ref":     func(b *BillingConfig) { b.PayPal.ClientSecretRef = "EGnHDxD qRPdaLdZz8iCr8N7!" },
		"environment":       func(b *BillingConfig) { b.PayPal.Environment = "staging" },
		"http api":          func(b *BillingConfig) { b.PayPal.APIBase = "http://api-m.paypal.com" },
		"webhook id":        func(b *BillingConfig) { b.PayPal.WebhookID = "wh-lower" },
		"verification":      func(b *BillingConfig) { b.PayPal.WebhookVerification = "none" },
		"term":              func(b *BillingConfig) { b.PayPal.PaymentTerm = "NET_7" },
		"delay":             func(b *BillingConfig) { b.PayPal.InvoiceDelayHours = 200 },
		"suspend":           func(b *BillingConfig) { b.PayPal.SuspendAfterDays = 400 },
		"prefix":            func(b *BillingConfig) { b.PayPal.InvoicePrefix = "acme-1" },
		"tokens":            func(b *BillingConfig) { b.PayPal.InvoiceKinds = []string{"model_tokens"} },
		"kind twice":        func(b *BillingConfig) { b.PayPal.InvoiceKinds = []string{"egress_bytes", "egress_bytes"} },
		"plan":              func(b *BillingConfig) { b.PayPal.PlanID = "P-1" },
		"currency":          func(b *BillingConfig) { b.Currency, b.USDRate = "huf", 350 },
		"unknown provider":  func(b *BillingConfig) { b.Providers = append(b.Providers, "adyen") },
		"default not named": func(b *BillingConfig) { b.Provider = "paypal"; b.Providers = []string{"stripe"} },
		"stripe broken":     func(b *BillingConfig) { b.Stripe.SecretKeyRef = "" },
	}
	for name, mutate := range bad {
		b := ok
		b.Providers = append([]string(nil), ok.Providers...)
		b.PayPal.InvoiceKinds = append([]string(nil), ok.PayPal.InvoiceKinds...)
		mutate(&b)
		err := ValidateBilling(b)
		if err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), "EGnHDxD") {
			t.Errorf("%s: the error repeats what may be the secret: %v", name, err)
		}
	}
	// A secret in the paypal section is refused with billing off, and
	// switched off at load with the rest.
	if ValidateBilling(BillingConfig{PayPal: PayPalBillingConfig{ClientSecret: "x"}}) == nil {
		t.Error("an inline secret with billing off was accepted")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "billing:\n  providers: [paypal]\n  paypal:\n    client_id_ref: p#ID\n    client_secret_ref: p#S\n" +
		"    client_secret: EGnHDxD_qRPdaLdZz8iCr8N7\n"
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Billing.ProviderEnabled() || cfg.Billing.PayPal.ClientSecret != "" {
		t.Fatalf("a provider with an inline secret was kept: %+v", cfg.Billing)
	}

	// The overlay takes both providers and the paypal block, and no secret.
	overlay := UIInstanceConfigPath(dir, 8889)
	b := ok
	b.PayPal.ClientSecret = "EGnHDxD_never"
	if err := SaveUIInstanceBilling(overlay, b); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(overlay)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "EGnHDxD_never") {
		t.Fatalf("a secret reached the overlay:\n%s", raw)
	}
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte("billing:\n  provider: stripe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, _, err := LoadUIInstance(dir, 8889)
	if err != nil {
		t.Fatal(err)
	}
	pp := got.Billing.PayPal
	if !got.Billing.HasProvider("paypal") || pp.ClientSecretRef != ok.PayPal.ClientSecretRef || pp.PlanID != ok.PayPal.PlanID ||
		len(pp.InvoiceKinds) != 2 || pp.WebhookID != ok.PayPal.WebhookID || pp.InvoicePrefix != "ACME" {
		t.Fatalf("overlay read back %+v (providers %v)", pp, got.Billing.ProviderNames())
	}
}

// TestABillingSystemThatFailsIsSwitchedOffAlone: a PayPal section the
// billing currency does not suit switches PayPal off at load and leaves
// Stripe billing; a fault that is no one billing system's switches billing
// off.
func TestABillingSystemThatFailsIsSwitchedOffAlone(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "billing:\n  currency: huf\n  usd_rate: 350\n  provider: paypal\n  providers: [stripe, paypal]\n" +
		"  stripe:\n    secret_key_ref: s#K\n  paypal:\n    client_id_ref: p#ID\n    client_secret_ref: p#S\n"
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Billing.ProviderNames(); len(got) != 1 || got[0] != BillingStripe {
		t.Fatalf("providers %v", got)
	}
	repaired := false
	for _, r := range cfg.LoadRepairs() {
		repaired = repaired || (r.SwitchedOff == "billing.paypal" && strings.Contains(r.Detail, "HUF"))
	}
	if !repaired {
		t.Fatalf("repairs %+v", cfg.LoadRepairs())
	}
	body = strings.Replace(body, "  currency: huf\n  usd_rate: 350\n", "  report_interval_minutes: 99\n", 1)
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err = Load(dir); err != nil {
		t.Fatal(err)
	}
	if cfg.Billing.ProviderEnabled() {
		t.Fatalf("a fault of the whole section left %v billing", cfg.Billing.ProviderNames())
	}
}
