package customerbudget

// evaluate.go: what a customer spent, and what follows from it.

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/quota"
)

// ScopeOf returns the scope a ledger kind's spend counts towards besides the
// total, "" for a kind that counts towards the total alone.
func ScopeOf(kind string) Scope {
	switch kind {
	case metering.KindModelCostUSD, metering.KindModelTokens:
		return ScopeModel
	case metering.KindExecutorSeconds, metering.KindStorageGBHours, metering.KindEgressBytes:
		return ScopeCompute
	case metering.KindCloudComputeEstimate, metering.KindCloudCostActual, metering.KindCloudCostMarkup:
		return ScopeCloud
	}
	return ""
}

// Input is what Evaluate decides from.
type Input struct {
	CustomerID string
	// Label names the customer in messages: its slug.
	Label string
	// Budget is the customer's budget, nil for none.
	Budget *Budget
	// Billing is its billing account; a zero Status is active.
	Billing Billing
	// Credit is its credit grants, oldest first.
	Credit []CreditGrant
	// PeriodUsage is its usage this period up to Now, by kind and unit, and
	// CreditUsage its usage since its first credit grant.
	PeriodUsage []metering.KindUsage
	CreditUsage []metering.KindUsage
	// USDRate is how many units of the budget's currency one US dollar buys:
	// 1 for a budget in USD, 0 when the hub knows no rate into it.
	USDRate float64
	// HubCurrency is the hub's billing currency, what a customer with no
	// budget is shown its spend in, at USDRate; HubRate is how many units of
	// it a US dollar buys, 1 for USD and 0 for unknown.
	HubCurrency string
	HubRate     float64
	Now         time.Time
}

// CapStatus is one cap against this period's spend.
type CapStatus struct {
	Scope  Scope  `json:"scope"`
	Source string `json:"source"`
	// Cap is the cap; Spent this period's spend in its scope.
	Cap   float64 `json:"cap"`
	Spent float64 `json:"spent"`
	// Percent is Spent as a share of Cap; 0 for a cap of 0.
	Percent float64 `json:"percent"`
	// Stops says reaching it holds the customer's runs: every internal cap,
	// and the provider's in hard_stop mode.
	Stops bool `json:"stops"`
	// Reached says this period's spend is at or over it.
	Reached bool `json:"reached"`
}

// Crossing is a threshold this period's spend has crossed.
type Crossing struct {
	Scope     Scope  `json:"scope"`
	Source    string `json:"source"`
	Threshold int    `json:"threshold"`
	// Cap is the cap it is a share of; for SourceCredit, the credit granted.
	Cap   float64 `json:"cap"`
	Spent float64 `json:"spent"`
}

// Key is the crossing's notification key: once per customer, period, cap and
// threshold. A cap changed in the period is a new cap, whose thresholds are
// announced again; the credit's thresholds are once per amount granted.
func (c Crossing) Key(customerID, period string) string {
	if c.Source == SourceCredit {
		period = "credit"
	}
	return fmt.Sprintf("%s:%s:%s:%s:%d@%s", customerID, period, c.Source, c.Scope, c.Threshold,
		strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.4f", c.Cap), "0"), "."))
}

// CreditStatus is the customer's prepaid credit.
type CreditStatus struct {
	Granted   float64   `json:"granted"`
	Used      float64   `json:"used"`
	Remaining float64   `json:"remaining"`
	Since     time.Time `json:"since"`
	Grants    int       `json:"grants"`
	Exhausted bool      `json:"exhausted"`
}

// Unconverted is spend billed in a currency the hub could not convert into
// the budget's, which the figures leave out.
type Unconverted struct {
	Currency string  `json:"currency"`
	Amount   float64 `json:"amount"`
	// CreditOnly says it was billed before this period, so only the credit's
	// draw-down leaves it out.
	CreditOnly bool `json:"credit_only,omitempty"`
}

// Status is one customer's budget, evaluated.
type Status struct {
	CustomerID string `json:"customer_id"`
	Customer   string `json:"customer"`
	// Period is "2006-01"; PeriodStart and PeriodEnd bound it.
	Period      string    `json:"period"`
	PeriodStart time.Time `json:"period_start"`
	PeriodEnd   time.Time `json:"period_end"`
	// Currency is the budget's, or the hub's billing currency for a
	// customer with no budget.
	Currency   string `json:"currency"`
	Mode       Mode   `json:"mode,omitempty"`
	HasBudget  bool   `json:"has_budget"`
	Thresholds []int  `json:"thresholds"`
	// Spend is this period's spend by scope, in Currency.
	Spend map[Scope]float64 `json:"spend"`
	// Caps are the budget's caps against Spend, the provider's first.
	Caps []CapStatus `json:"caps"`
	// Crossed are the thresholds Spend has crossed.
	Crossed []Crossing    `json:"crossed"`
	Credit  *CreditStatus `json:"credit,omitempty"`
	Billing Billing       `json:"billing"`
	// Unconverted is spend left out of the figures; Problem what keeps the
	// budget from being evaluated at all, which holds the customer.
	Unconverted []Unconverted `json:"unconverted,omitempty"`
	Problem     string        `json:"problem,omitempty"`
	// Hold is the hold on the customer's runs, nil for none.
	Hold *quota.CustomerHold `json:"hold,omitempty"`
	// Note is ApproximationNote.
	Note        string    `json:"note"`
	EvaluatedAt time.Time `json:"evaluated_at"`
}

// Held reports whether the customer's runs are held.
func (s Status) Held() bool { return s.Hold != nil }

// converter turns ledger totals into the budget's currency.
type converter struct {
	currency string
	// rate is how many units of currency a US dollar buys, 0 for unknown.
	rate float64
	// hubCurrency and hubRate are the hub's billing currency and its rate:
	// what turns a figure billed in the hub's currency into USD when the
	// budget is in another one.
	hubCurrency string
	hubRate     float64
	// noRate is set when USD-priced usage had to be left out.
	noRate      bool
	unconverted map[string]float64
}

// amount is k in the converter's currency. A cloud's figure billed in the
// currency itself counts as billed; everything else at its USD amount, times
// the rate. A figure billed in the hub's own currency with no USD amount goes
// to USD at the hub's rate first. One billed in a third currency the cloud
// gave no USD amount for cannot be counted, and is set aside.
func (c *converter) amount(k metering.KindUsage) float64 {
	usd := k.AmountUSD
	if metering.IsCurrencyUnit(k.Unit) {
		if k.Unit == c.currency {
			return k.Quantity
		}
		if usd == 0 && k.Quantity != 0 {
			if k.Unit != c.hubCurrency || c.hubRate <= 0 {
				c.unconverted[k.Unit] += k.Quantity
				return 0
			}
			usd = k.Quantity / c.hubRate
		}
	}
	if usd == 0 {
		return 0
	}
	if c.rate <= 0 {
		c.noRate = true
		return 0
	}
	return usd * c.rate
}

// spend sums usage by scope.
func (c *converter) spend(usage []metering.KindUsage) map[Scope]float64 {
	out := map[Scope]float64{ScopeTotal: 0, ScopeModel: 0, ScopeCompute: 0, ScopeCloud: 0}
	for _, k := range usage {
		v := c.amount(k)
		out[ScopeTotal] += v
		if s := ScopeOf(k.Kind); s != "" {
			out[s] += v
		}
	}
	for s, v := range out {
		out[s] = roundCents(v)
	}
	return out
}

// roundCents rounds to a hundredth of a cent, which is what figures are
// compared at: float sums of many small events drift below that.
func roundCents(v float64) float64 { return math.Round(v*10000) / 10000 }

// Evaluate decides a customer's budget.
func Evaluate(in Input) Status {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	period := PeriodAt(now)
	label := strings.TrimSpace(in.Label)
	if label == "" {
		label = in.CustomerID
	}
	st := Status{CustomerID: in.CustomerID, Customer: label, Period: period.Key(), PeriodStart: period.Start,
		PeriodEnd: period.End, Billing: in.Billing, Note: ApproximationNote, EvaluatedAt: now,
		Caps: []CapStatus{}, Crossed: []Crossing{}, Thresholds: []int{}}
	if st.Billing.Status == "" {
		st.Billing.Status = quota.BillingActive
	}
	currency := strings.TrimSpace(in.HubCurrency)
	if in.Budget != nil {
		currency = in.Budget.Currency
	}
	if currency == "" {
		currency = "usd"
	}
	hubCurrency := strings.TrimSpace(in.HubCurrency)
	if hubCurrency == "" {
		hubCurrency = "usd"
	}
	hubRate := in.HubRate
	if hubCurrency == "usd" {
		hubRate = 1
	}
	conv := &converter{currency: currency, rate: in.USDRate, hubCurrency: hubCurrency, hubRate: hubRate,
		unconverted: map[string]float64{}}
	creditUnconverted := map[string]float64{}
	st.Currency = currency
	st.Spend = conv.spend(in.PeriodUsage)

	standing := quota.CustomerStanding{BillingStatus: st.Billing.Status, Period: period.Key(), PeriodEnd: period.End}
	if b := in.Budget; b != nil {
		st.HasBudget = true
		st.Mode = b.Mode
		thresholds, err := NormalizeThresholds(b.Thresholds)
		if err != nil {
			thresholds = []int{}
		}
		st.Thresholds = thresholds
		add := func(source string, caps Caps, stops bool) {
			for _, s := range Scopes() {
				cap, ok := caps.Get(s)
				if !ok {
					continue
				}
				spent := st.Spend[s]
				cs := CapStatus{Scope: s, Source: source, Cap: cap, Spent: spent, Stops: stops,
					Reached: spent >= cap}
				if cap > 0 {
					cs.Percent = math.Round(spent/cap*1000) / 10
				}
				st.Caps = append(st.Caps, cs)
				if cs.Reached && stops {
					whose := "its monthly"
					if source == SourceInternal {
						whose = "its own monthly"
					}
					standing.CapsReached = append(standing.CapsReached, fmt.Sprintf("%s %s budget", whose, s))
				}
				if cap <= 0 {
					// A cap of nothing holds at once; there is no share of it
					// to announce.
					continue
				}
				for _, t := range thresholds {
					if spent*100 >= float64(t)*cap {
						st.Crossed = append(st.Crossed, Crossing{Scope: s, Source: source, Threshold: t, Cap: cap,
							Spent: spent})
					}
				}
			}
		}
		add(SourceProvider, b.Caps, b.Mode != ModeAllowOverage)
		add(SourceInternal, b.InternalCaps, true)

		if len(in.Credit) > 0 {
			cs := &CreditStatus{Grants: len(in.Credit), Since: in.Credit[0].GrantedAt.UTC()}
			for _, g := range in.Credit {
				cs.Granted += g.Amount
			}
			cs.Granted = roundCents(cs.Granted)
			// The credit's window reaches back to its first grant: a figure
			// it cannot convert is said (Unconverted) but holds nothing, or
			// one unconvertible bill would hold a prepaid customer for good.
			// This month's figures decide whether the budget can be checked.
			credit := &converter{currency: conv.currency, rate: conv.rate, hubCurrency: conv.hubCurrency,
				hubRate: conv.hubRate, unconverted: map[string]float64{}}
			cs.Used = credit.spend(in.CreditUsage)[ScopeTotal]
			for cur, v := range credit.unconverted {
				creditUnconverted[cur] += v
			}
			// No rate into the budget's currency is the hub's configuration,
			// and holds for as long as it lasts.
			if credit.noRate {
				conv.noRate = true
			}
			cs.Remaining = roundCents(cs.Granted - cs.Used)
			cs.Exhausted = cs.Remaining <= 0
			st.Credit = cs
			if cs.Exhausted {
				standing.CreditExhausted = true
			}
			if cs.Granted > 0 {
				for _, t := range thresholds {
					if cs.Used*100 >= float64(t)*cs.Granted {
						st.Crossed = append(st.Crossed, Crossing{Scope: ScopeTotal, Source: SourceCredit, Threshold: t,
							Cap: cs.Granted, Spent: cs.Used})
					}
				}
			}
		}
		switch {
		case conv.noRate:
			st.Problem = fmt.Sprintf("the hub has no rate from USD into %s, the currency %s's budget is in: set "+
				"billing.currency %s with billing.usd_rate, or set the budget again in the hub's billing currency",
				strings.ToUpper(currency), label, currency)
		case len(conv.unconverted) > 0:
			var codes []string
			for cur := range conv.unconverted {
				codes = append(codes, strings.ToUpper(cur))
			}
			sort.Strings(codes)
			st.Problem = fmt.Sprintf("spend billed in %s cannot be converted into %s, the currency %s's budget is "+
				"in: the cloud gave no USD figure for it, and the hub's billing currency is not it",
				strings.Join(codes, ", "), strings.ToUpper(currency), label)
		}
		// Spend the hub cannot count would read as no spend at all, which
		// would never reach a cap or draw credit down: a budget that could
		// stop runs holds them instead, until the figures can be read.
		if st.Problem != "" && (budgetStops(b) || len(in.Credit) > 0) {
			standing.Unevaluable = st.Problem
		}
	}
	for cur, v := range conv.unconverted {
		st.Unconverted = append(st.Unconverted, Unconverted{Currency: cur, Amount: roundCents(v)})
	}
	for cur, v := range creditUnconverted {
		if _, seen := conv.unconverted[cur]; !seen {
			st.Unconverted = append(st.Unconverted, Unconverted{Currency: cur, Amount: roundCents(v), CreditOnly: true})
		}
	}
	sort.Slice(st.Unconverted, func(i, j int) bool { return st.Unconverted[i].Currency < st.Unconverted[j].Currency })
	st.Hold = quota.DecideCustomerHold(in.CustomerID, label, standing)
	return st
}

// budgetStops reports whether b has a cap that stops runs.
func budgetStops(b *Budget) bool {
	if b == nil {
		return false
	}
	return len(b.InternalCaps) > 0 || (b.Mode != ModeAllowOverage && len(b.Caps) > 0)
}
