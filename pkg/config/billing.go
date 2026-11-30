package config

// billing: the currency a hub bills its customers in (Task 20527).
//
// Customer budgets and prepaid credit (pkg/customerbudget) are amounts in one
// currency, the hub's billing currency. The usage ledger prices what the hub
// meters itself — model spend, executor time, storage, egress and the cloud's
// estimates — in USD, and records what a cloud billed in the currency it
// billed in. So a hub that bills in another currency says how many units of it
// a US dollar buys:
//
//	billing:
//	  currency: eur
//	  usd_rate: 0.92
//
// A cloud's billed figure in the billing currency counts at the amount the
// cloud billed; everything priced in USD counts at the rate. A hub that bills
// in USD needs no section at all.
//
// With a provider the hub also bills its customers through a billing system
// (Task 20528, pkg/billing): their usage reported to its meters, the cloud
// cost passed through to them invoiced at cost, and their account standing
// taken back from its webhook:
//
//	billing:
//	  currency: usd
//	  provider: stripe
//	  stripe:
//	    secret_key_ref: billing-stripe#STRIPE_SECRET_KEY
//	    webhook_secret_ref: billing-stripe#STRIPE_WEBHOOK_SECRET
//	    meters:
//	      - kind: model_cost_usd
//	        event_name: cloop_model_spend
//	      - kind: executor_seconds
//	        event_name: cloop_executor_hours
//	        divide_by: 3600
//	    checkout_prices:
//	      - price: price_1QxYz
//
// No credential in the file: Stripe's secret key and the webhook's signing
// secret live in the hub's secret store as a shared env secret, named by the
// _ref keys, and a key written here is refused with the provider section.
// Settings → Billing writes both, under sudo.
//
// PayPal bills by invoice (Task 20529): one per customer and month, made by
// the hub from the ledger and sent by PayPal to the customer's billing
// contact. A hub may bill through both, each customer through the one a hub
// administrator links it to; provider is the one a link names by default:
//
//	billing:
//	  provider: stripe
//	  providers: [stripe, paypal]
//	  paypal:
//	    environment: live
//	    client_id_ref: billing-paypal#PAYPAL_CLIENT_ID
//	    client_secret_ref: billing-paypal#PAYPAL_CLIENT_SECRET
//	    webhook_id: 8PT597110X687430LKGECATA
//	    payment_term: NET_30
//	    plan_id: P-5ML4271244454362WXNWU5NQ
//
// Hub-scope: read by `cloop ui` with its per-instance overlay merged in.

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Bounds for billing.
const (
	// BillingCurrencyDefault is the billing currency of a hub that names
	// none: the currency the usage ledger prices in.
	BillingCurrencyDefault = "usd"

	// BillingUSDRateUpper bounds usd_rate: above any real exchange rate's
	// units of a currency per dollar (the largest are in the tens of
	// thousands), low enough to catch a misplaced decimal point.
	BillingUSDRateUpper = 1_000_000
)

// billingCurrencyRE is an ISO 4217 code.
var billingCurrencyRE = regexp.MustCompile(`^[a-z]{3}$`)

// BillingConfig is the billing section.
type BillingConfig struct {
	// Currency is the ISO 4217 code of the currency the hub bills its
	// customers in, and keeps every customer budget and credit in. Empty is
	// usd.
	Currency string `yaml:"currency,omitempty"`

	// USDRate is how many units of Currency one US dollar buys: what turns
	// the usage the ledger prices in USD into Currency. Required when
	// Currency is not usd; ignored when it is.
	USDRate float64 `yaml:"usd_rate,omitempty"`

	// Provider names the billing system the hub reports usage to and takes
	// its customers' account standing from — stripe or paypal — and with
	// Providers, the one a customer is linked to unless the link names
	// another. Empty is none, or the first of Providers.
	Provider string `yaml:"provider,omitempty"`

	// Providers are every billing system the hub bills through, each
	// customer through the one it is linked to. Empty is Provider alone.
	Providers []string `yaml:"providers,omitempty"`

	// PassThrough invoices the cloud cost passed through to customers
	// (cloud_cost) at cost, with any markup as an item of its own. On unless
	// set to false.
	PassThrough *bool `yaml:"pass_through,omitempty"`

	// ReportIntervalMinutes is how often the cluster leader reports, 1 to
	// 60; 0 is 5.
	ReportIntervalMinutes int `yaml:"report_interval_minutes,omitempty"`

	// UsageLookbackHours is how far back hours are looked at again for usage
	// the ledger recorded late, 1 to 720; 0 is 72.
	UsageLookbackHours int `yaml:"usage_lookback_hours,omitempty"`

	// WebhookRatePerMinute bounds the notifications the billing webhook takes
	// a minute, 10 to 100000; 0 is 600.
	WebhookRatePerMinute int `yaml:"webhook_rate_per_minute,omitempty"`

	// Stripe is the stripe provider's account.
	Stripe StripeBillingConfig `yaml:"stripe,omitempty"`

	// PayPal is the paypal provider's account.
	PayPal PayPalBillingConfig `yaml:"paypal,omitempty"`
}

// Billing providers.
const (
	// BillingStripe bills through Stripe: Billing Meters, invoice items,
	// Checkout and the customer portal.
	BillingStripe = "stripe"
	// BillingPayPal bills through PayPal: an invoice per customer and month,
	// and optionally a subscription to a base plan.
	BillingPayPal = "paypal"
)

// BillingProviders lists the billing systems cloop bills through.
func BillingProviders() []string { return []string{BillingStripe, BillingPayPal} }

// Defaults and bounds of the provider settings.
const (
	BillingReportIntervalDefault = 5
	BillingReportIntervalUpper   = 60
	BillingUsageLookbackDefault  = 72
	BillingUsageLookbackUpper    = 720
	BillingWebhookRateDefault    = 600
	BillingWebhookRateLower      = 10
	BillingWebhookRateUpper      = 100000

	StripeWebhookToleranceDefault = 300
	StripeWebhookToleranceLower   = 30
	StripeWebhookToleranceUpper   = 3600

	// StripeMaxMeters, StripeMaxPrices bound the lists.
	StripeMaxMeters = 16
	StripeMaxPrices = 20

	PayPalInvoiceDelayDefault = 24
	PayPalInvoiceDelayUpper   = 168
	PayPalSuspendAfterDefault = 30
	PayPalSuspendAfterUpper   = 365
	PayPalNoteMax             = 2000
)

// PayPalBillingConfig is billing.paypal.
type PayPalBillingConfig struct {
	// Environment is live (empty) or sandbox: which of PayPal's APIs, and
	// whose signing certificate.
	Environment string `yaml:"environment,omitempty"`

	// APIBase is PayPal's API; empty is the environment's
	// (https://api-m.paypal.com, https://api-m.sandbox.paypal.com).
	APIBase string `yaml:"api_base,omitempty"`

	// ClientIDRef and ClientSecretRef name the shared env secret holding the
	// REST app's client ID and secret: "name#KEY".
	ClientIDRef     string `yaml:"client_id_ref,omitempty"`
	ClientSecretRef string `yaml:"client_secret_ref,omitempty"`

	// WebhookID is the ID PayPal gave the hub's webhook. Without it every
	// notification is refused, and account standing is read only by the
	// leader's pass every few hours.
	WebhookID string `yaml:"webhook_id,omitempty"`

	// WebhookVerification is how a notification is verified: api (empty;
	// PayPal's verify-webhook-signature API) or local (PayPal's certificate,
	// fetched from its host and checked against the system's roots).
	WebhookVerification string `yaml:"webhook_verification,omitempty"`

	// PaymentTerm is an invoice's payment term: DUE_ON_RECEIPT, NET_10,
	// NET_15, NET_30 (empty), NET_45, NET_60 or NET_90.
	PaymentTerm string `yaml:"payment_term,omitempty"`

	// InvoiceDelayHours is how long after a month ends its invoice is made,
	// 1 to 168; 0 is 24.
	InvoiceDelayHours int `yaml:"invoice_delay_hours,omitempty"`

	// InvoicePrefix begins every invoice number: up to eight capitals and
	// digits; empty is CLOOP.
	InvoicePrefix string `yaml:"invoice_prefix,omitempty"`

	// InvoiceKinds are the kinds of usage invoiced, a line each:
	// model_cost_usd, executor_seconds, storage_gb_hours, egress_bytes. Empty
	// is all four. The cloud's bill has lines of its own with pass_through.
	InvoiceKinds []string `yaml:"invoice_kinds,omitempty"`

	// SuspendAfterDays is how long an invoice may be unpaid past its due
	// date before the customer counts as suspended rather than past due, 1
	// to 365; 0 is 30. Either holds the customer's runs.
	SuspendAfterDays int `yaml:"suspend_after_days,omitempty"`

	// PlanID is a base plan (P-…) a customer subscribes to on PayPal's page;
	// its subscription then counts for the customer's standing. Empty offers
	// none.
	PlanID string `yaml:"plan_id,omitempty"`

	// BrandName is shown on PayPal's subscription page.
	BrandName string `yaml:"brand_name,omitempty"`

	// Note is printed on every invoice.
	Note string `yaml:"note,omitempty"`

	// ClientID and ClientSecret are never read: a credential in the
	// configuration is refused, and the provider with it.
	ClientID     string `yaml:"client_id,omitempty" json:"-"`
	ClientSecret string `yaml:"client_secret,omitempty" json:"-"`
}

// Sandbox reports whether the hub bills through PayPal's sandbox.
func (p PayPalBillingConfig) Sandbox() bool {
	return strings.EqualFold(strings.TrimSpace(p.Environment), "sandbox")
}

// EffectiveInvoiceDelay is how long after a month ends its invoice is made.
func (p PayPalBillingConfig) EffectiveInvoiceDelay() time.Duration {
	if p.InvoiceDelayHours < 1 || p.InvoiceDelayHours > PayPalInvoiceDelayUpper {
		return PayPalInvoiceDelayDefault * time.Hour
	}
	return time.Duration(p.InvoiceDelayHours) * time.Hour
}

// EffectiveSuspendAfter is how long an invoice may be overdue before the
// customer's runs are suspended.
func (p PayPalBillingConfig) EffectiveSuspendAfter() time.Duration {
	if p.SuspendAfterDays < 1 || p.SuspendAfterDays > PayPalSuspendAfterUpper {
		return PayPalSuspendAfterDefault * 24 * time.Hour
	}
	return time.Duration(p.SuspendAfterDays) * 24 * time.Hour
}

// PayPalCurrencies are the billing currencies PayPal invoices in: its
// currencies but HUF and TWD, which it takes in whole units only.
var PayPalCurrencies = []string{"aud", "brl", "cad", "chf", "cny", "czk", "dkk", "eur", "gbp", "hkd", "ils", "jpy",
	"mxn", "myr", "nok", "nzd", "php", "pln", "sek", "sgd", "thb", "usd"}

// payPalTerms are the payment terms an invoice may have.
var payPalTerms = map[string]bool{"DUE_ON_RECEIPT": true, "NET_10": true, "NET_15": true, "NET_30": true,
	"NET_45": true, "NET_60": true, "NET_90": true}

// payPalInvoiceKinds are the kinds of usage an invoice may bill.
var payPalInvoiceKinds = map[string]bool{"model_cost_usd": true, "executor_seconds": true, "storage_gb_hours": true,
	"egress_bytes": true}

var (
	payPalWebhookIDRE = regexp.MustCompile(`^[A-Z0-9]{1,50}$`)
	payPalPlanRE      = regexp.MustCompile(`^P-[A-Z0-9]{24}$`)
	payPalPrefixRE    = regexp.MustCompile(`^[A-Z0-9]{1,8}$`)
)

// StripeBillingConfig is billing.stripe.
type StripeBillingConfig struct {
	// SecretKeyRef names the shared env secret holding Stripe's secret key
	// (sk_live_…, or a restricted rk_live_… key): "name#KEY".
	SecretKeyRef string `yaml:"secret_key_ref,omitempty"`

	// WebhookSecretRef names the shared env secret holding the webhook
	// endpoint's signing secret (whsec_…). Without it the webhook refuses
	// every notification, and account standing is not taken from Stripe.
	WebhookSecretRef string `yaml:"webhook_secret_ref,omitempty"`

	// APIBase is Stripe's API; empty is https://api.stripe.com.
	APIBase string `yaml:"api_base,omitempty"`

	// APIVersion is the Stripe-Version the hub sends; empty is the version
	// it was written for.
	APIVersion string `yaml:"api_version,omitempty"`

	// Meters map the ledger's kinds of usage to Stripe's meters.
	Meters []StripeMeterConfig `yaml:"meters,omitempty"`

	// CheckoutPrices are what Checkout subscribes a customer to.
	CheckoutPrices []StripeCheckoutPrice `yaml:"checkout_prices,omitempty"`

	// Prices are further prices whose subscriptions count for an account's
	// standing; with none here and no checkout prices, every subscription of
	// the customer counts.
	Prices []string `yaml:"prices,omitempty"`

	// PortalConfiguration is the customer portal's configuration (bpc_…);
	// empty is the account's default.
	PortalConfiguration string `yaml:"portal_configuration,omitempty"`

	// WebhookToleranceSeconds is how far a webhook signature's time may be
	// from the hub's clock, 30 to 3600; 0 is 300.
	WebhookToleranceSeconds int `yaml:"webhook_tolerance_seconds,omitempty"`

	// SecretKey and WebhookSecret are never read: a credential in the
	// configuration is refused, and the provider with it. They exist so that
	// one written here is a load error naming the _ref keys rather than a
	// field the loader drops in silence.
	SecretKey     string `yaml:"secret_key,omitempty" json:"-"`
	WebhookSecret string `yaml:"webhook_secret,omitempty" json:"-"`
}

// StripeMeterConfig maps one kind of usage to a meter.
type StripeMeterConfig struct {
	// Kind is the ledger's kind: model_cost_usd, model_tokens,
	// executor_seconds, storage_gb_hours or egress_bytes.
	Kind string `yaml:"kind"`
	// EventName is the meter's event name at Stripe.
	EventName string `yaml:"event_name"`
	// DivideBy converts the ledger's unit to the meter's (3600 reports
	// executor seconds as hours); 0 is 1.
	DivideBy float64 `yaml:"divide_by,omitempty"`
}

// StripeCheckoutPrice is a price Checkout subscribes a customer to.
type StripeCheckoutPrice struct {
	// Price is Stripe's price ID (price_…).
	Price string `yaml:"price"`
	// Quantity is a licensed price's quantity; 0 for a metered price.
	Quantity int64 `yaml:"quantity,omitempty"`
}

// ProviderName is the billing provider a customer is linked to by default,
// lower-cased: Provider, or the first of Providers; "" for none.
func (b BillingConfig) ProviderName() string {
	if p := strings.ToLower(strings.TrimSpace(b.Provider)); p != "" {
		return p
	}
	for _, p := range b.Providers {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			return p
		}
	}
	return ""
}

// ProviderNames are the billing systems the hub bills through, lower-cased,
// the default first: Providers, or Provider alone.
func (b BillingConfig) ProviderNames() []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	add(b.ProviderName())
	for _, p := range b.Providers {
		add(p)
	}
	return out
}

// HasProvider reports whether the hub bills through name.
func (b BillingConfig) HasProvider(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, p := range b.ProviderNames() {
		if p == name {
			return true
		}
	}
	return false
}

// ProviderEnabled reports whether the hub bills through a billing system.
func (b BillingConfig) ProviderEnabled() bool { return b.ProviderName() != "" }

// PassThroughOn reports whether passed-through cloud cost is invoiced.
func (b BillingConfig) PassThroughOn() bool { return b.PassThrough == nil || *b.PassThrough }

// EffectiveReportInterval is how often the leader reports.
func (b BillingConfig) EffectiveReportInterval() time.Duration {
	if b.ReportIntervalMinutes < 1 || b.ReportIntervalMinutes > BillingReportIntervalUpper {
		return BillingReportIntervalDefault * time.Minute
	}
	return time.Duration(b.ReportIntervalMinutes) * time.Minute
}

// EffectiveUsageLookback is how far back hours are looked at again.
func (b BillingConfig) EffectiveUsageLookback() time.Duration {
	if b.UsageLookbackHours < 1 || b.UsageLookbackHours > BillingUsageLookbackUpper {
		return BillingUsageLookbackDefault * time.Hour
	}
	return time.Duration(b.UsageLookbackHours) * time.Hour
}

// EffectiveWebhookRate is the notifications the webhook takes a minute.
func (b BillingConfig) EffectiveWebhookRate() int {
	if b.WebhookRatePerMinute < BillingWebhookRateLower || b.WebhookRatePerMinute > BillingWebhookRateUpper {
		return BillingWebhookRateDefault
	}
	return b.WebhookRatePerMinute
}

// EffectiveWebhookTolerance is how old a webhook signature may be.
func (s StripeBillingConfig) EffectiveWebhookTolerance() time.Duration {
	if s.WebhookToleranceSeconds < StripeWebhookToleranceLower || s.WebhookToleranceSeconds > StripeWebhookToleranceUpper {
		return StripeWebhookToleranceDefault * time.Second
	}
	return time.Duration(s.WebhookToleranceSeconds) * time.Second
}

// stripeMeterKinds are the kinds a meter may report: the cloud's bill is
// passed through as invoice items, never metered.
var stripeMeterKinds = map[string]bool{
	"model_cost_usd": true, "model_tokens": true, "executor_seconds": true, "storage_gb_hours": true,
	"egress_bytes": true,
}

var (
	stripeEventNameRE  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,100}$`)
	stripePriceRE      = regexp.MustCompile(`^price_[A-Za-z0-9]{1,100}$`)
	stripePortalConfRE = regexp.MustCompile(`^bpc_[A-Za-z0-9]{1,100}$`)
	stripeAPIVersionRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}(\.[a-z]{1,32})?$`)
)

// validateBillingProvider checks the provider half of billing. A provider
// that is off is checked for nothing but a credential written into it.
func validateBillingProvider(b BillingConfig) error {
	st := b.Stripe
	if strings.TrimSpace(st.SecretKey) != "" || strings.TrimSpace(st.WebhookSecret) != "" {
		return fmt.Errorf("billing.stripe holds a credential (secret_key or webhook_secret), which never belongs in the " +
			"configuration: store it in the hub's secret store — Settings → Billing does — and name it in " +
			"secret_key_ref or webhook_secret_ref")
	}
	if strings.TrimSpace(b.PayPal.ClientID) != "" || strings.TrimSpace(b.PayPal.ClientSecret) != "" {
		return fmt.Errorf("billing.paypal holds a credential (client_id or client_secret), which never belongs in the " +
			"configuration: store it in the hub's secret store — Settings → Billing does — and name it in " +
			"client_id_ref and client_secret_ref")
	}
	if !b.ProviderEnabled() {
		return nil
	}
	if len(b.Providers) > 8 {
		return fmt.Errorf("billing.providers lists %d billing systems", len(b.Providers))
	}
	for _, name := range b.ProviderNames() {
		if name != BillingStripe && name != BillingPayPal {
			return fmt.Errorf("billing.provider %q is neither stripe nor paypal, the billing systems cloop bills through",
				name)
		}
	}
	if def := strings.ToLower(strings.TrimSpace(b.Provider)); def != "" && len(b.Providers) > 0 {
		listed := false
		for _, p := range b.Providers {
			listed = listed || strings.EqualFold(strings.TrimSpace(p), def)
		}
		if !listed {
			return fmt.Errorf("billing.provider %q is not among billing.providers", b.Provider)
		}
	}
	for _, f := range []struct {
		key    string
		n      int
		lo, hi int
	}{
		{"report_interval_minutes", b.ReportIntervalMinutes, 1, BillingReportIntervalUpper},
		{"usage_lookback_hours", b.UsageLookbackHours, 1, BillingUsageLookbackUpper},
		{"webhook_rate_per_minute", b.WebhookRatePerMinute, BillingWebhookRateLower, BillingWebhookRateUpper},
	} {
		if f.n != 0 && (f.n < f.lo || f.n > f.hi) {
			return fmt.Errorf("billing.%s %d is outside %d-%d (or 0 for the default)", f.key, f.n, f.lo, f.hi)
		}
	}
	if b.HasProvider(BillingPayPal) {
		if err := validatePayPal(b); err != nil {
			return err
		}
	}
	if !b.HasProvider(BillingStripe) {
		return nil
	}
	return validateStripe(st)
}

// validatePayPal checks billing.paypal, for a hub that bills through it.
func validatePayPal(b BillingConfig) error {
	pp := b.PayPal
	if env := strings.ToLower(strings.TrimSpace(pp.Environment)); env != "" && env != "live" && env != "sandbox" {
		return fmt.Errorf("billing.paypal.environment %q is neither live nor sandbox", pp.Environment)
	}
	for _, r := range []struct{ key, ref string }{{"client_id_ref", pp.ClientIDRef}, {"client_secret_ref", pp.ClientSecretRef}} {
		ref := strings.TrimSpace(r.ref)
		if ref == "" {
			return fmt.Errorf("billing.paypal.%s is required: the shared env secret holding the REST app's client ID "+
				"and secret (Settings → Billing stores them)", r.key)
		}
		if err := validateSecretRef(ref); err != nil {
			return fmt.Errorf("billing.paypal.%s is not a secret's name (letters, digits, '-', '_', '.', optionally "+
				"#KEY); the value is not shown, in case it is the credential itself", r.key)
		}
	}
	if v := strings.TrimSpace(pp.APIBase); v != "" {
		if err := validateCloudCostEndpoint(v); err != nil {
			return fmt.Errorf("billing.paypal.api_base: %w", err)
		}
	}
	if v := strings.TrimSpace(pp.WebhookID); v != "" && !payPalWebhookIDRE.MatchString(v) {
		return fmt.Errorf("billing.paypal.webhook_id %q is not a PayPal webhook ID (capitals and digits)", v)
	}
	if v := strings.ToLower(strings.TrimSpace(pp.WebhookVerification)); v != "" && v != "api" && v != "local" {
		return fmt.Errorf("billing.paypal.webhook_verification %q is neither api nor local", pp.WebhookVerification)
	}
	if v := strings.ToUpper(strings.TrimSpace(pp.PaymentTerm)); v != "" && !payPalTerms[v] {
		return fmt.Errorf("billing.paypal.payment_term %q is not DUE_ON_RECEIPT, NET_10, NET_15, NET_30, NET_45, NET_60 "+
			"or NET_90", pp.PaymentTerm)
	}
	for _, f := range []struct {
		key    string
		n      int
		lo, hi int
	}{
		{"invoice_delay_hours", pp.InvoiceDelayHours, 1, PayPalInvoiceDelayUpper},
		{"suspend_after_days", pp.SuspendAfterDays, 1, PayPalSuspendAfterUpper},
	} {
		if f.n != 0 && (f.n < f.lo || f.n > f.hi) {
			return fmt.Errorf("billing.paypal.%s %d is outside %d-%d (or 0 for the default)", f.key, f.n, f.lo, f.hi)
		}
	}
	if v := strings.TrimSpace(pp.InvoicePrefix); v != "" && !payPalPrefixRE.MatchString(v) {
		return fmt.Errorf("billing.paypal.invoice_prefix %q is not one to eight capitals and digits", v)
	}
	seen := map[string]bool{}
	for i, k := range pp.InvoiceKinds {
		k = strings.TrimSpace(k)
		if !payPalInvoiceKinds[k] {
			return fmt.Errorf("billing.paypal.invoice_kinds[%d] %q is not model_cost_usd, executor_seconds, "+
				"storage_gb_hours or egress_bytes (model tokens carry no price, and the cloud's bill has lines of its "+
				"own)", i, k)
		}
		if seen[k] {
			return fmt.Errorf("billing.paypal.invoice_kinds names %s twice", k)
		}
		seen[k] = true
	}
	if v := strings.TrimSpace(pp.PlanID); v != "" && !payPalPlanRE.MatchString(v) {
		return fmt.Errorf("billing.paypal.plan_id %q is not a PayPal plan ID (P- and 24 capitals and digits)", v)
	}
	if len(pp.BrandName) > 127 || strings.IndexFunc(pp.BrandName, func(r rune) bool { return r < 0x20 }) >= 0 {
		return fmt.Errorf("billing.paypal.brand_name is longer than 127 characters, or holds a control character")
	}
	if len(pp.Note) > PayPalNoteMax {
		return fmt.Errorf("billing.paypal.note is longer than %d characters", PayPalNoteMax)
	}
	cur := b.CurrencyCode()
	for _, c := range PayPalCurrencies {
		if c == cur {
			return nil
		}
	}
	return fmt.Errorf("billing.currency %s is not one PayPal invoices in", strings.ToUpper(cur))
}

// validateStripe checks billing.stripe, for a hub that bills through it.
func validateStripe(st StripeBillingConfig) error {
	ref := strings.TrimSpace(st.SecretKeyRef)
	if ref == "" {
		return fmt.Errorf("billing.stripe.secret_key_ref is required: the shared env secret holding Stripe's secret " +
			"key (Settings → Billing stores it)")
	}
	for key, r := range map[string]string{"secret_key_ref": ref, "webhook_secret_ref": strings.TrimSpace(st.WebhookSecretRef)} {
		if r == "" {
			continue
		}
		if err := validateSecretRef(r); err != nil {
			// The value is not quoted: one that is no secret's name may be
			// the credential itself, pasted into the wrong field.
			return fmt.Errorf("billing.stripe.%s is not a secret's name (letters, digits, '-', '_', '.', optionally "+
				"#KEY); the value is not shown, in case it is the credential itself", key)
		}
	}
	if v := strings.TrimSpace(st.APIBase); v != "" {
		if err := validateCloudCostEndpoint(v); err != nil {
			return fmt.Errorf("billing.stripe.api_base: %w", err)
		}
	}
	if v := strings.TrimSpace(st.APIVersion); v != "" && !stripeAPIVersionRE.MatchString(v) {
		return fmt.Errorf("billing.stripe.api_version %q is not a Stripe API version such as 2026-11-18.endive", v)
	}
	if len(st.Meters) > StripeMaxMeters {
		return fmt.Errorf("billing.stripe.meters lists %d meters, at most %d", len(st.Meters), StripeMaxMeters)
	}
	seen := map[string]bool{}
	for i, m := range st.Meters {
		kind := strings.TrimSpace(m.Kind)
		if !stripeMeterKinds[kind] {
			return fmt.Errorf("billing.stripe.meters[%d].kind %q is not model_cost_usd, model_tokens, "+
				"executor_seconds, storage_gb_hours or egress_bytes (the cloud's bill is passed through as invoice "+
				"items, not metered)", i, m.Kind)
		}
		if seen[kind] {
			return fmt.Errorf("billing.stripe.meters names %s twice", kind)
		}
		seen[kind] = true
		if !stripeEventNameRE.MatchString(strings.TrimSpace(m.EventName)) {
			return fmt.Errorf("billing.stripe.meters[%d].event_name %q is not a meter's event name", i, m.EventName)
		}
		if math.IsNaN(m.DivideBy) || math.IsInf(m.DivideBy, 0) || m.DivideBy < 0 || m.DivideBy > 1e15 {
			return fmt.Errorf("billing.stripe.meters[%d].divide_by must be a positive number (got %v)", i, m.DivideBy)
		}
	}
	if len(st.CheckoutPrices) > StripeMaxPrices || len(st.Prices) > StripeMaxPrices {
		return fmt.Errorf("billing.stripe lists more than %d prices", StripeMaxPrices)
	}
	for i, p := range st.CheckoutPrices {
		if !stripePriceRE.MatchString(strings.TrimSpace(p.Price)) {
			return fmt.Errorf("billing.stripe.checkout_prices[%d].price %q is not a Stripe price ID (price_…)", i, p.Price)
		}
		if p.Quantity < 0 || p.Quantity > 100000 {
			return fmt.Errorf("billing.stripe.checkout_prices[%d].quantity %d is outside 0-100000", i, p.Quantity)
		}
	}
	for i, p := range st.Prices {
		if !stripePriceRE.MatchString(strings.TrimSpace(p)) {
			return fmt.Errorf("billing.stripe.prices[%d] %q is not a Stripe price ID (price_…)", i, p)
		}
	}
	if v := strings.TrimSpace(st.PortalConfiguration); v != "" && !stripePortalConfRE.MatchString(v) {
		return fmt.Errorf("billing.stripe.portal_configuration %q is not a portal configuration ID (bpc_…)", v)
	}
	if n := st.WebhookToleranceSeconds; n != 0 && (n < StripeWebhookToleranceLower || n > StripeWebhookToleranceUpper) {
		return fmt.Errorf("billing.stripe.webhook_tolerance_seconds %d is outside %d-%d (or 0 for %d)", n,
			StripeWebhookToleranceLower, StripeWebhookToleranceUpper, StripeWebhookToleranceDefault)
	}
	return nil
}

// CurrencyCode returns the billing currency, lower case: BillingCurrencyDefault
// when none is set.
func (b BillingConfig) CurrencyCode() string {
	c := strings.ToLower(strings.TrimSpace(b.Currency))
	if c == "" {
		return BillingCurrencyDefault
	}
	return c
}

// RateFromUSD returns how many units of the billing currency one US dollar
// buys: 1 when the billing currency is USD, USDRate otherwise (0 when it is
// unset, which converts nothing).
func (b BillingConfig) RateFromUSD() float64 {
	if b.CurrencyCode() == BillingCurrencyDefault {
		return 1
	}
	return b.USDRate
}

// ValidateBilling is the strict check of billing, shared by Load's repair and
// ValidateNumeric.
func ValidateBilling(b BillingConfig) error {
	code := b.CurrencyCode()
	if !billingCurrencyRE.MatchString(code) {
		return fmt.Errorf("billing.currency must be an ISO 4217 code such as usd or eur (got %q)", b.Currency)
	}
	if math.IsNaN(b.USDRate) || math.IsInf(b.USDRate, 0) || b.USDRate < 0 || b.USDRate > BillingUSDRateUpper {
		return fmt.Errorf("billing.usd_rate must be between 0 and %d (got %v)", BillingUSDRateUpper, b.USDRate)
	}
	if code != BillingCurrencyDefault && b.USDRate <= 0 {
		return fmt.Errorf("billing.usd_rate is required when billing.currency is %s: how many %s one US dollar buys, "+
			"which converts the usage the ledger prices in USD", code, strings.ToUpper(code))
	}
	return validateBillingProvider(b)
}

// clampBilling repairs billing at load: a currency that is no ISO code, or a
// non-USD currency with no usable rate, falls back to USD, said in a warning.
// Budgets set in another currency are then evaluated as they were set and say
// that the hub's currency changed (pkg/customerbudget), rather than being
// read in a currency nobody chose.
//
// A provider section that fails validation is switched off and recorded,
// never repaired into an account nobody configured; a credential written into
// it is dropped with it.
func (c *Config) clampBilling(path string, warn func(field, msg string)) {
	if err := validateBillingProvider(c.Billing); err != nil {
		// A billing system whose own section fails is switched off alone:
		// the others bill on. Billing as a whole is switched off when what
		// fails is not one billing system's.
		kept, dropped := dropFailingBillingProviders(c.Billing)
		if len(dropped) > 0 && len(kept.ProviderNames()) > 0 && validateBillingProvider(kept) == nil {
			for name, why := range dropped {
				key := "billing." + name
				detail := "refused at load: " + why.Error() + "; billing through " + name + " is off, the hub's other " +
					"billing systems bill on"
				warn(key, detail)
				c.loadRepairs = append(c.loadRepairs, LoadRepair{File: path, Field: key, SwitchedOff: key, Detail: detail})
			}
			c.Billing = kept
		} else {
			const key = "billing.provider"
			detail := "refused at load: " + err.Error() + "; billing through a billing system is off"
			warn(key, detail)
			c.loadRepairs = append(c.loadRepairs, LoadRepair{File: path, Field: key, SwitchedOff: "billing", Detail: detail})
			c.Billing.Provider, c.Billing.Providers = "", nil
		}
		c.Billing.Stripe.SecretKey, c.Billing.Stripe.WebhookSecret = "", ""
		c.Billing.PayPal.ClientID, c.Billing.PayPal.ClientSecret = "", ""
	}
	b := &c.Billing
	if math.IsNaN(b.USDRate) || math.IsInf(b.USDRate, 0) || b.USDRate < 0 || b.USDRate > BillingUSDRateUpper {
		warn("billing.usd_rate", fmt.Sprintf("value %v outside [0, %d]", b.USDRate, BillingUSDRateUpper))
		b.USDRate = 0
	}
	code := b.CurrencyCode()
	switch {
	case !billingCurrencyRE.MatchString(code):
		warn("billing.currency", fmt.Sprintf("%q is not an ISO 4217 code; billing in %s", b.Currency,
			strings.ToUpper(BillingCurrencyDefault)))
		b.Currency, b.USDRate = "", 0
	case code != BillingCurrencyDefault && b.USDRate <= 0:
		warn("billing.currency", fmt.Sprintf("%s needs billing.usd_rate; billing in %s", strings.ToUpper(code),
			strings.ToUpper(BillingCurrencyDefault)))
		b.Currency, b.USDRate = "", 0
	}
}

// dropFailingBillingProviders returns b billing through only the billing
// systems whose sections pass on their own, and why each other one fails —
// a credential written into its section among it.
func dropFailingBillingProviders(b BillingConfig) (BillingConfig, map[string]error) {
	dropped := map[string]error{}
	var kept []string
	for _, name := range b.ProviderNames() {
		alone := b
		alone.Provider, alone.Providers = name, nil
		if name != BillingStripe {
			alone.Stripe = StripeBillingConfig{}
		}
		if name != BillingPayPal {
			alone.PayPal = PayPalBillingConfig{}
		}
		if err := validateBillingProvider(alone); err != nil {
			dropped[name] = err
			continue
		}
		kept = append(kept, name)
	}
	out := b
	out.Provider, out.Providers = "", nil
	if len(kept) > 0 {
		out.Provider = kept[0]
		for _, name := range kept {
			if name == b.ProviderName() {
				out.Provider = name
			}
		}
		if len(kept) > 1 {
			out.Providers = kept
		}
	}
	for name := range dropped {
		switch name {
		case BillingStripe:
			out.Stripe.SecretKey, out.Stripe.WebhookSecret = "", ""
		case BillingPayPal:
			out.PayPal.ClientID, out.PayPal.ClientSecret = "", ""
		}
	}
	return out, dropped
}

// SaveUIInstanceBilling writes the provider half of billing — provider,
// providers, pass_through, the reporting settings and the whole stripe and
// paypal blocks — into an overlay file, leaving every other key in it untouched (currency and usd_rate
// among them). Every key is written, at its zero value too: the overlay is
// merged over config.yaml key by key, so a key left out would let
// config.yaml's value show through a save that cleared it. No credential is
// ever written: only the names of the secrets holding them.
func SaveUIInstanceBilling(path string, b BillingConfig) error {
	st := b.Stripe
	block := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	set := func(m *yaml.Node, k string, v *yaml.Node) { m.Content = append(m.Content, yamlScalar("!!str", k), v) }
	set(block, "secret_key_ref", yamlScalar("!!str", st.SecretKeyRef))
	set(block, "webhook_secret_ref", yamlScalar("!!str", st.WebhookSecretRef))
	set(block, "api_base", yamlScalar("!!str", st.APIBase))
	set(block, "api_version", yamlScalar("!!str", st.APIVersion))
	meters := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, m := range st.Meters {
		item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		set(item, "kind", yamlScalar("!!str", m.Kind))
		set(item, "event_name", yamlScalar("!!str", m.EventName))
		set(item, "divide_by", yamlScalar("!!float", strconv.FormatFloat(m.DivideBy, 'g', -1, 64)))
		meters.Content = append(meters.Content, item)
	}
	set(block, "meters", meters)
	prices := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, p := range st.CheckoutPrices {
		item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		set(item, "price", yamlScalar("!!str", p.Price))
		set(item, "quantity", yamlScalar("!!int", strconv.FormatInt(p.Quantity, 10)))
		prices.Content = append(prices.Content, item)
	}
	set(block, "checkout_prices", prices)
	extra := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
	for _, p := range st.Prices {
		extra.Content = append(extra.Content, yamlScalar("!!str", p))
	}
	set(block, "prices", extra)
	set(block, "portal_configuration", yamlScalar("!!str", st.PortalConfiguration))
	set(block, "webhook_tolerance_seconds", yamlScalar("!!int", strconv.Itoa(st.WebhookToleranceSeconds)))
	pp := b.PayPal
	ppBlock := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, kv := range []struct{ k, v string }{{"environment", pp.Environment}, {"api_base", pp.APIBase},
		{"client_id_ref", pp.ClientIDRef}, {"client_secret_ref", pp.ClientSecretRef}, {"webhook_id", pp.WebhookID},
		{"webhook_verification", pp.WebhookVerification}, {"payment_term", pp.PaymentTerm},
		{"invoice_prefix", pp.InvoicePrefix}, {"plan_id", pp.PlanID}, {"brand_name", pp.BrandName}, {"note", pp.Note}} {
		set(ppBlock, kv.k, yamlScalar("!!str", kv.v))
	}
	set(ppBlock, "invoice_delay_hours", yamlScalar("!!int", strconv.Itoa(pp.InvoiceDelayHours)))
	set(ppBlock, "suspend_after_days", yamlScalar("!!int", strconv.Itoa(pp.SuspendAfterDays)))
	kinds := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
	for _, k := range pp.InvoiceKinds {
		kinds.Content = append(kinds.Content, yamlScalar("!!str", k))
	}
	set(ppBlock, "invoice_kinds", kinds)
	providers := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
	for _, p := range b.Providers {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			providers.Content = append(providers.Content, yamlScalar("!!str", p))
		}
	}
	return saveUIInstanceKeys(path, []string{"billing"}, []overlayKey{
		{"provider", yamlScalar("!!str", strings.ToLower(strings.TrimSpace(b.Provider)))},
		{"providers", providers},
		{"pass_through", yamlScalar("!!bool", strconv.FormatBool(b.PassThroughOn()))},
		{"report_interval_minutes", yamlScalar("!!int", strconv.Itoa(b.ReportIntervalMinutes))},
		{"usage_lookback_hours", yamlScalar("!!int", strconv.Itoa(b.UsageLookbackHours))},
		{"webhook_rate_per_minute", yamlScalar("!!int", strconv.Itoa(b.WebhookRatePerMinute))},
		{"stripe", block},
		{"paypal", ppBlock},
	})
}
