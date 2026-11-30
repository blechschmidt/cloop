// Package customerbudget keeps a customer's spending within what its provider
// and its own administrators set (Task 20527).
//
// A hub a provider runs for several customers records what each of them uses
// in its usage ledger (pkg/metering): model spend, executor time, storage,
// egress, and the cloud's bill for the customer's dedicated nodes (pkg/
// cloudcost). This package says how much of that a customer may spend, and
// what follows when it has:
//
//   - A budget is a set of monthly caps in the hub's billing currency, one per
//     scope — model spend, compute (the hub's own metered resources), cloud
//     pass-through, and the total of everything — set by a hub administrator.
//     Its mode is hard_stop, where a reached cap holds the customer's runs, or
//     allow_overage, where the caps only alert.
//   - The customer's own administrators may set caps of their own at or below
//     the provider's: internal caps, which always hold.
//   - Alert thresholds (50, 80 and 100 per cent by default) are announced once
//     per threshold, cap and period through the hub's notifier.
//   - Prepaid credit is a balance granted in advance and drawn down by every
//     spend from the first grant on. Used up, it holds the customer's runs
//     whatever the mode: that is what prepaid means.
//   - The billing account's status, past_due or suspended, holds them too.
//
// Periods are calendar months in UTC. Spend is read from the ledger as it
// stands: the cloud's estimate of each node-hour until its billing reports the
// day, and the billed figure after. Cloud billing arrives about a day late, so
// a decision taken on an estimate can be off by up to a day of cloud spend —
// the cap is approximate by that much (ApproximationNote).
//
// Evaluate is pure: given a budget, its customer's usage and the time, it says
// how much was spent, which caps and thresholds were reached, and whether the
// customer is held (pkg/quota.DecideCustomerHold). Read gathers the input from
// the control plane.
package customerbudget

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Scope is what a cap counts. The string values are stored and are part of
// the API: never rename one.
type Scope string

const (
	// ScopeTotal is every spend.
	ScopeTotal Scope = "total"
	// ScopeModel is model spend: what models cost, as the relay and the runs'
	// cost ledgers price it.
	ScopeModel Scope = "model"
	// ScopeCompute is the hub's own metered resources: executor time,
	// runner storage and egress, at the hub's metering prices.
	ScopeCompute Scope = "compute"
	// ScopeCloud is the cloud's bill for the customer's dedicated nodes,
	// passed through: estimated until billed, plus any markup.
	ScopeCloud Scope = "cloud"
)

// Scopes lists every scope, in the order budgets show them.
func Scopes() []Scope { return []Scope{ScopeTotal, ScopeModel, ScopeCompute, ScopeCloud} }

// ParseScope reads a scope's name.
func ParseScope(s string) (Scope, error) {
	sc := Scope(strings.ToLower(strings.TrimSpace(s)))
	for _, known := range Scopes() {
		if sc == known {
			return sc, nil
		}
	}
	return "", fmt.Errorf("customerbudget: unknown scope %q (one of total, model, compute, cloud)", s)
}

// Mode is what a reached cap of the provider's does.
type Mode string

const (
	// ModeHardStop holds the customer's runs once a cap is reached.
	ModeHardStop Mode = "hard_stop"
	// ModeAllowOverage lets them run past it: the caps only alert.
	ModeAllowOverage Mode = "allow_overage"
)

// ParseMode reads a mode's name; empty is ModeHardStop.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s, "-", "_")))); m {
	case "":
		return ModeHardStop, nil
	case ModeHardStop, ModeAllowOverage:
		return m, nil
	}
	return "", fmt.Errorf("customerbudget: unknown mode %q (hard_stop or allow_overage)", s)
}

// Caps are monthly caps by scope, in the budget's currency. A scope absent
// has no cap; a cap of 0 allows no spend at all.
type Caps map[Scope]float64

// Clone returns a copy.
func (c Caps) Clone() Caps {
	out := make(Caps, len(c))
	for k, v := range c {
		out[k] = v
	}
	return out
}

// Get returns the cap on scope and whether there is one.
func (c Caps) Get(s Scope) (float64, bool) {
	v, ok := c[s]
	return v, ok
}

// Bounds.
const (
	// MaxAmount bounds every cap and grant.
	MaxAmount = 1e12
	// MaxThresholds bounds a budget's alert thresholds.
	MaxThresholds = 10
	// MaxThreshold bounds one threshold, in per cent: a budget that allows
	// overage may want to hear at 150 or 200.
	MaxThreshold = 1000
)

// DefaultThresholds are a budget's alert thresholds when none are set.
var DefaultThresholds = []int{50, 80, 100}

// ApproximationNote says how far from the truth a decision can be, for the
// API and the CLI to show beside the figures.
const ApproximationNote = "Cloud spend is the cloud's estimate of each node-hour until its billing reports the day, " +
	"usually a day later, so the spend shown, and the moment a cap is reached, can be off by up to a day of cloud " +
	"spend. A run that is going when a cap is reached stops at its next task boundary, so a task in flight can " +
	"spend past it."

// Sources of a cap.
const (
	// SourceProvider is a cap a hub administrator set.
	SourceProvider = "provider"
	// SourceInternal is a cap the customer's administrators set for
	// themselves.
	SourceInternal = "internal"
	// SourceCredit is the customer's prepaid credit, for its thresholds.
	SourceCredit = "credit"
)

// Budget is one customer's budget.
type Budget struct {
	CustomerID string `json:"customer_id"`
	// Currency is the ISO 4217 code, lower case, every amount is in.
	Currency string `json:"currency"`
	Mode     Mode   `json:"mode"`
	// Caps are the provider's; InternalCaps the customer's own.
	Caps         Caps `json:"caps"`
	InternalCaps Caps `json:"internal_caps"`
	// Thresholds are the alert thresholds, ascending; empty means none.
	Thresholds []int `json:"thresholds"`

	CreatedAt         time.Time `json:"created_at,omitzero"`
	CreatedBy         string    `json:"created_by,omitempty"`
	UpdatedAt         time.Time `json:"updated_at,omitzero"`
	UpdatedBy         string    `json:"updated_by,omitempty"`
	InternalUpdatedAt time.Time `json:"internal_updated_at,omitzero"`
	InternalUpdatedBy string    `json:"internal_updated_by,omitempty"`
}

// currencyRE is an ISO 4217 code, lower case.
var currencyRE = regexp.MustCompile(`^[a-z]{3}$`)

// NormalizeCurrency returns an ISO 4217 code in lower case, or an error.
func NormalizeCurrency(s string) (string, error) {
	c := strings.ToLower(strings.TrimSpace(s))
	if !currencyRE.MatchString(c) {
		return "", fmt.Errorf("customerbudget: %q is not an ISO 4217 currency code such as usd or eur", s)
	}
	return c, nil
}

// ValidateCaps checks caps: known scopes, finite amounts from 0 to MaxAmount.
func ValidateCaps(caps Caps) error {
	for s, v := range caps {
		if _, err := ParseScope(string(s)); err != nil {
			return err
		}
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > MaxAmount {
			return fmt.Errorf("customerbudget: the %s cap must be between 0 and %.0f (got %v)", s, MaxAmount, v)
		}
	}
	return nil
}

// NormalizeThresholds returns thresholds sorted and checked: whole per cents
// from 1 to MaxThreshold, none twice, at most MaxThresholds.
func NormalizeThresholds(in []int) ([]int, error) {
	if len(in) > MaxThresholds {
		return nil, fmt.Errorf("customerbudget: %d alert thresholds, at most %d", len(in), MaxThresholds)
	}
	out := append([]int(nil), in...)
	sort.Ints(out)
	for i, t := range out {
		if t < 1 || t > MaxThreshold {
			return nil, fmt.Errorf("customerbudget: an alert threshold must be between 1 and %d per cent (got %d)",
				MaxThreshold, t)
		}
		if i > 0 && out[i-1] == t {
			return nil, fmt.Errorf("customerbudget: the alert threshold %d%% is listed twice", t)
		}
	}
	if out == nil {
		out = []int{}
	}
	return out, nil
}

// Validate checks the provider's half of b.
func (b Budget) Validate() error {
	if _, err := NormalizeCurrency(b.Currency); err != nil {
		return err
	}
	if _, err := ParseMode(string(b.Mode)); err != nil {
		return err
	}
	if err := ValidateCaps(b.Caps); err != nil {
		return err
	}
	if _, err := NormalizeThresholds(b.Thresholds); err != nil {
		return err
	}
	return nil
}

// ErrAboveProvider is returned for an internal cap above the provider's.
var ErrAboveProvider = errors.New("customerbudget: a customer's own cap may not be above the provider's")

// CheckInternal checks caps a customer's administrators set against the
// provider's: each at or below the provider's cap on the same scope, and on
// the total. A scope the provider caps nowhere may be capped at any amount.
func CheckInternal(provider, internal Caps) error {
	if err := ValidateCaps(internal); err != nil {
		return err
	}
	total, hasTotal := provider.Get(ScopeTotal)
	for s, v := range internal {
		if p, ok := provider.Get(s); ok && v > p {
			return fmt.Errorf("%w: the %s cap of %s is above the provider's %s", ErrAboveProvider, s, Amount(v), Amount(p))
		}
		if hasTotal && v > total {
			return fmt.Errorf("%w: the %s cap of %s is above the provider's total cap of %s", ErrAboveProvider, s,
				Amount(v), Amount(total))
		}
	}
	return nil
}

// Amount renders an amount with two decimals.
func Amount(v float64) string { return fmt.Sprintf("%.2f", v) }

// Money renders an amount in a currency: "512.30 USD".
func Money(v float64, currency string) string {
	return Amount(v) + " " + strings.ToUpper(currency)
}

// Period is one budget period: a calendar month in UTC, [Start, End).
type Period struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// PeriodAt returns the period t falls in.
func PeriodAt(t time.Time) Period {
	t = t.UTC()
	start := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	return Period{Start: start, End: start.AddDate(0, 1, 0)}
}

// Key names the period: "2006-01".
func (p Period) Key() string { return p.Start.UTC().Format("2006-01") }

// Next is the period after p.
func (p Period) Next() Period { return PeriodAt(p.End) }

// CreditGrant is one grant of prepaid credit; a negative amount corrects an
// earlier one.
type CreditGrant struct {
	ID        int64     `json:"id"`
	Amount    float64   `json:"amount"`
	Currency  string    `json:"currency"`
	Note      string    `json:"note,omitempty"`
	GrantedAt time.Time `json:"granted_at"`
	GrantedBy string    `json:"granted_by,omitempty"`
}

// Billing is the customer's billing account as the hub knows it.
type Billing struct {
	// Status is pkg/quota's BillingActive, BillingPastDue or
	// BillingSuspended.
	Status    string    `json:"status"`
	Reason    string    `json:"reason,omitempty"`
	Source    string    `json:"source,omitempty"`
	ChangedAt time.Time `json:"changed_at,omitzero"`
	ChangedBy string    `json:"changed_by,omitempty"`
}
