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
	// its customers' account standing from: stripe. Empty is none.
	Provider string `yaml:"provider,omitempty"`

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
}

// Billing providers.
const (
	// BillingStripe bills through Stripe: Billing Meters, invoice items,
	// Checkout and the customer portal.
	BillingStripe = "stripe"
)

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

// ProviderName is the billing provider, lower-cased; "" for none.
func (b BillingConfig) ProviderName() string { return strings.ToLower(strings.TrimSpace(b.Provider)) }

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
	if !b.ProviderEnabled() {
		return nil
	}
	if b.ProviderName() != BillingStripe {
		return fmt.Errorf("billing.provider %q is not stripe, the one billing system cloop reports to", b.Provider)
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
		const key = "billing.provider"
		detail := "refused at load: " + err.Error() + "; billing through a billing system is off"
		warn(key, detail)
		c.loadRepairs = append(c.loadRepairs, LoadRepair{File: path, Field: key, SwitchedOff: "billing", Detail: detail})
		c.Billing.Provider = ""
		c.Billing.Stripe.SecretKey, c.Billing.Stripe.WebhookSecret = "", ""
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

// SaveUIInstanceBilling writes the provider half of billing — provider,
// pass_through, the reporting settings and the whole stripe block — into an
// overlay file, leaving every other key in it untouched (currency and usd_rate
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
	return saveUIInstanceKeys(path, []string{"billing"}, []overlayKey{
		{"provider", yamlScalar("!!str", b.ProviderName())},
		{"pass_through", yamlScalar("!!bool", strconv.FormatBool(b.PassThroughOn()))},
		{"report_interval_minutes", yamlScalar("!!int", strconv.Itoa(b.ReportIntervalMinutes))},
		{"usage_lookback_hours", yamlScalar("!!int", strconv.Itoa(b.UsageLookbackHours))},
		{"webhook_rate_per_minute", yamlScalar("!!int", strconv.Itoa(b.WebhookRatePerMinute))},
		{"stripe", block},
	})
}
