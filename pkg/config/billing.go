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
// Hub-scope: read by `cloop ui` with its per-instance overlay merged in.

import (
	"fmt"
	"math"
	"regexp"
	"strings"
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
	return nil
}

// clampBilling repairs billing at load: a currency that is no ISO code, or a
// non-USD currency with no usable rate, falls back to USD, said in a warning.
// Budgets set in another currency are then evaluated as they were set and say
// that the hub's currency changed (pkg/customerbudget), rather than being
// read in a currency nobody chose.
func (c *Config) clampBilling(warn func(field, msg string)) {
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
