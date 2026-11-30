package customerbudget

import (
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/quota"
)

var evalNow = time.Date(2026, 11, 20, 15, 30, 0, 0, time.UTC)

func usd(kind string, amount float64) metering.KindUsage {
	unit := metering.UnitOf(kind)
	if unit == "" {
		unit = "usd"
	}
	return metering.KindUsage{Kind: kind, Unit: unit, Quantity: amount, AmountUSD: amount}
}

func budget(mode Mode, caps Caps) *Budget {
	return &Budget{CustomerID: "cus_a", Currency: "usd", Mode: mode, Caps: caps, InternalCaps: Caps{},
		Thresholds: append([]int(nil), DefaultThresholds...)}
}

func eval(b *Budget, usage ...metering.KindUsage) Status {
	return Evaluate(Input{CustomerID: "cus_a", Label: "acme", Budget: b, PeriodUsage: usage, USDRate: 1, Now: evalNow})
}

// TestHardStopHoldsAtTheCapUntilThePeriodEnds: in hard_stop mode a cap
// reached holds the customer's runs, and the hold lifts by itself when the
// month ends — the instant a usage cap's resume works from.
func TestHardStopHoldsAtTheCapUntilThePeriodEnds(t *testing.T) {
	b := budget(ModeHardStop, Caps{ScopeTotal: 100})
	if st := eval(b, usd(metering.KindModelCostUSD, 99.99)); st.Held() {
		t.Fatalf("held below the cap: %+v", st.Hold)
	}
	st := eval(b, usd(metering.KindModelCostUSD, 60), usd(metering.KindExecutorSeconds, 40))
	if !st.Held() || st.Hold.Code != quota.HoldBudgetCap {
		t.Fatalf("not held at the cap: %+v", st)
	}
	want := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if !st.Hold.ResumesAt.Equal(want) || !st.Hold.LiftsAtPeriodEnd() {
		t.Fatalf("resumes at %v, want %v", st.Hold.ResumesAt, want)
	}
	if st.Hold.Period != "2026-11" || !strings.Contains(st.Hold.Detail, "acme") ||
		!strings.Contains(st.Hold.Detail, "monthly total budget") {
		t.Fatalf("detail %q, period %q", st.Hold.Detail, st.Hold.Period)
	}
	// The detail goes wherever the project's pause goes, to everybody who
	// may read the project: it names the cap, never its amounts.
	if strings.Contains(st.Hold.Detail, "100") || strings.Contains(st.Hold.Detail, "USD") {
		t.Fatalf("the detail gives the budget's figures away: %q", st.Hold.Detail)
	}
	if st.Spend[ScopeTotal] != 100 || st.Spend[ScopeModel] != 60 || st.Spend[ScopeCompute] != 40 {
		t.Fatalf("spend %+v", st.Spend)
	}
}

// TestAllowOverageOnlyAlerts: the provider's caps in allow_overage mode hold
// nothing, however far past them the customer is; their thresholds are still
// crossed, so the alerts go out.
func TestAllowOverageOnlyAlerts(t *testing.T) {
	st := eval(budget(ModeAllowOverage, Caps{ScopeModel: 100}), usd(metering.KindModelCostUSD, 150))
	if st.Held() {
		t.Fatalf("held in allow_overage mode: %+v", st.Hold)
	}
	if len(st.Caps) != 1 || !st.Caps[0].Reached || st.Caps[0].Stops || st.Caps[0].Percent != 150 {
		t.Fatalf("caps %+v", st.Caps)
	}
	got := map[int]bool{}
	for _, c := range st.Crossed {
		got[c.Threshold] = true
	}
	if !got[50] || !got[80] || !got[100] || len(st.Crossed) != 3 {
		t.Fatalf("crossed %+v", st.Crossed)
	}
}

// TestTheCustomersOwnCapAlwaysStops: a cap the customer's administrators set
// holds its runs even under a provider budget that allows overage.
func TestTheCustomersOwnCapAlwaysStops(t *testing.T) {
	b := budget(ModeAllowOverage, Caps{ScopeTotal: 1000})
	b.InternalCaps = Caps{ScopeModel: 50}
	st := eval(b, usd(metering.KindModelCostUSD, 60))
	if !st.Held() || st.Hold.Code != quota.HoldBudgetCap || !strings.Contains(st.Hold.Detail, "its own monthly model budget") {
		t.Fatalf("not held by the internal cap: %+v", st.Hold)
	}
}

// TestScopesSplitTheLedgerKinds: model spend, the hub's own resources and the
// cloud's bill each count towards their scope, and all towards the total.
func TestScopesSplitTheLedgerKinds(t *testing.T) {
	st := eval(budget(ModeHardStop, Caps{ScopeCloud: 1000}),
		usd(metering.KindModelCostUSD, 1), metering.KindUsage{Kind: metering.KindModelTokens, Unit: "tokens", Quantity: 5000},
		usd(metering.KindExecutorSeconds, 2), usd(metering.KindStorageGBHours, 3), usd(metering.KindEgressBytes, 4),
		usd(metering.KindCloudComputeEstimate, 5), usd(metering.KindCloudCostActual, 6), usd(metering.KindCloudCostMarkup, 7),
		usd("some_future_kind", 8))
	want := map[Scope]float64{ScopeModel: 1, ScopeCompute: 9, ScopeCloud: 18, ScopeTotal: 36}
	for s, v := range want {
		if st.Spend[s] != v {
			t.Errorf("%s = %v, want %v", s, st.Spend[s], v)
		}
	}
}

// TestAReversedEstimateNetsOut: the cloud's estimate reversed by its billed
// figure counts once — the ledger's own reversal is what the budget reads.
func TestAReversedEstimateNetsOut(t *testing.T) {
	st := eval(budget(ModeHardStop, Caps{ScopeCloud: 10}),
		usd(metering.KindCloudComputeEstimate, 12), usd(metering.KindCloudComputeEstimate, -12),
		usd(metering.KindCloudCostActual, 9))
	if st.Held() || st.Spend[ScopeCloud] != 9 {
		t.Fatalf("spend %v held %v", st.Spend[ScopeCloud], st.Hold)
	}
}

// TestCreditUsedUpHoldsWhateverTheMode: prepaid credit drawn down to nothing
// holds the customer's runs even when its caps allow overage, and the hold
// does not lift at the month's end — with a reached cap beside it neither.
func TestCreditUsedUpHoldsWhateverTheMode(t *testing.T) {
	b := budget(ModeAllowOverage, Caps{})
	in := Input{CustomerID: "cus_a", Label: "acme", Budget: b, USDRate: 1, Now: evalNow,
		Credit:      []CreditGrant{{Amount: 70, Currency: "usd", GrantedAt: evalNow.Add(-40 * 24 * time.Hour)}, {Amount: 30, Currency: "usd"}},
		CreditUsage: []metering.KindUsage{usd(metering.KindModelCostUSD, 100)}}
	st := Evaluate(in)
	if !st.Held() || st.Hold.Code != quota.HoldCreditExhausted || st.Hold.LiftsAtPeriodEnd() {
		t.Fatalf("hold %+v", st.Hold)
	}
	if st.Credit == nil || st.Credit.Granted != 100 || st.Credit.Remaining != 0 || !st.Credit.Exhausted {
		t.Fatalf("credit %+v", st.Credit)
	}
	in.CreditUsage = []metering.KindUsage{usd(metering.KindModelCostUSD, 99)}
	if st := Evaluate(in); st.Held() {
		t.Fatalf("held with credit left: %+v", st.Hold)
	}
	in.CreditUsage = []metering.KindUsage{usd(metering.KindModelCostUSD, 120)}
	b.Mode, b.Caps = ModeHardStop, Caps{ScopeTotal: 10}
	in.PeriodUsage = []metering.KindUsage{usd(metering.KindModelCostUSD, 20)}
	st = Evaluate(in)
	if !st.Held() || st.Hold.Code != quota.HoldCreditExhausted || len(st.Hold.Reasons) != 2 || st.Hold.LiftsAtPeriodEnd() {
		t.Fatalf("credit and cap: %+v", st.Hold)
	}
}

// TestBillingStatusHolds: a past-due or suspended account holds the
// customer's runs with no budget at all, and lifts with no date.
func TestBillingStatusHolds(t *testing.T) {
	for status, code := range map[string]quota.CustomerHoldCode{
		quota.BillingPastDue:   quota.HoldBillingPastDue,
		quota.BillingSuspended: quota.HoldBillingSuspended,
	} {
		st := Evaluate(Input{CustomerID: "cus_a", Label: "acme", Billing: Billing{Status: status, Reason: "invoice 42"},
			USDRate: 1, Now: evalNow})
		if !st.Held() || st.Hold.Code != code || st.Hold.LiftsAtPeriodEnd() || strings.Contains(st.Hold.Detail, "invoice 42") {
			t.Errorf("%s: hold %+v", status, st.Hold)
		}
	}
	if st := Evaluate(Input{CustomerID: "cus_a", Billing: Billing{Status: quota.BillingActive}, Now: evalNow}); st.Held() {
		t.Fatalf("an active account is held: %+v", st.Hold)
	}
	// The worst reason names the hold; every reason is kept.
	st := Evaluate(Input{CustomerID: "cus_a", Billing: Billing{Status: quota.BillingSuspended},
		Budget: budget(ModeHardStop, Caps{ScopeTotal: 1}), PeriodUsage: []metering.KindUsage{usd(metering.KindModelCostUSD, 5)},
		USDRate: 1, Now: evalNow})
	if st.Hold.Code != quota.HoldBillingSuspended || len(st.Hold.Reasons) != 2 || st.Hold.Reasons[1] != quota.HoldBudgetCap {
		t.Fatalf("hold %+v", st.Hold)
	}
}

// TestCurrencies: a cloud's figure billed in the budget's currency counts as
// billed; USD-priced usage at the hub's rate; a figure billed in the hub's own
// currency with no USD amount goes through the hub's rate; one billed in a
// third currency the hub cannot convert, like a budget the hub has no rate
// into, holds a customer whose budget stops runs rather than read as nothing.
func TestCurrencies(t *testing.T) {
	b := budget(ModeHardStop, Caps{ScopeTotal: 100})
	b.Currency = "eur"
	usage := []metering.KindUsage{
		{Kind: metering.KindCloudCostActual, Unit: "eur", Quantity: 40, AmountUSD: 44},
		usd(metering.KindModelCostUSD, 50),
	}
	st := Evaluate(Input{CustomerID: "cus_a", Budget: b, PeriodUsage: usage, USDRate: 0.9, HubCurrency: "eur",
		HubRate: 0.9, Now: evalNow})
	if st.Spend[ScopeTotal] != 85 || st.Spend[ScopeCloud] != 40 || st.Held() || st.Problem != "" {
		t.Fatalf("spend %+v held %v problem %q", st.Spend, st.Hold, st.Problem)
	}
	gbp := append(append([]metering.KindUsage(nil), usage...),
		metering.KindUsage{Kind: metering.KindCloudCostActual, Unit: "gbp", Quantity: 7, AmountUSD: 0})
	st = Evaluate(Input{CustomerID: "cus_a", Budget: b, PeriodUsage: gbp, USDRate: 0.9, HubCurrency: "eur", HubRate: 0.9,
		Now: evalNow})
	if len(st.Unconverted) != 1 || st.Unconverted[0].Currency != "gbp" || st.Unconverted[0].Amount != 7 {
		t.Fatalf("unconverted %+v", st.Unconverted)
	}
	if st.Problem == "" || !st.Held() || st.Hold.Code != quota.HoldBudgetCap || st.Hold.LiftsAtPeriodEnd() {
		t.Fatalf("an unconvertible figure: problem %q hold %+v", st.Problem, st.Hold)
	}
	// A USD budget on a hub billing in EUR: an EUR figure with no USD amount
	// goes through the hub's rate.
	ub := budget(ModeHardStop, Caps{ScopeCloud: 100})
	st = Evaluate(Input{CustomerID: "cus_a", Budget: ub, USDRate: 1, HubCurrency: "eur", HubRate: 0.5, Now: evalNow,
		PeriodUsage: []metering.KindUsage{{Kind: metering.KindCloudCostActual, Unit: "eur", Quantity: 30}}})
	if st.Spend[ScopeCloud] != 60 || st.Problem != "" {
		t.Fatalf("an EUR figure in a USD budget: %+v problem %q", st.Spend, st.Problem)
	}
	st = Evaluate(Input{CustomerID: "cus_a", Budget: b, PeriodUsage: usage, USDRate: 0, Now: evalNow})
	if st.Problem == "" || !st.Held() || st.Hold.Code != quota.HoldBudgetCap || st.Hold.LiftsAtPeriodEnd() {
		t.Fatalf("no rate: problem %q hold %+v", st.Problem, st.Hold)
	}
	// A budget that only alerts is not held for want of a rate.
	b.Mode = ModeAllowOverage
	if st := Evaluate(Input{CustomerID: "cus_a", Budget: b, PeriodUsage: usage, Now: evalNow}); st.Held() || st.Problem == "" {
		t.Fatalf("allow_overage without a rate: hold %+v problem %q", st.Hold, st.Problem)
	}
}

// TestAZeroCapHoldsAtOnceAndAnnouncesNothing: a cap of nothing allows nothing.
func TestAZeroCapHoldsAtOnceAndAnnouncesNothing(t *testing.T) {
	st := eval(budget(ModeHardStop, Caps{ScopeCloud: 0}))
	if !st.Held() || len(st.Crossed) != 0 {
		t.Fatalf("hold %+v crossed %+v", st.Hold, st.Crossed)
	}
}

// TestCrossingKeys: one key per customer, period, cap and threshold; the
// credit's per amount granted, whatever the month.
func TestCrossingKeys(t *testing.T) {
	c := Crossing{Scope: ScopeModel, Source: SourceProvider, Threshold: 80, Cap: 100}
	if c.Key("cus_a", "2026-11") == c.Key("cus_a", "2026-12") {
		t.Error("a new period does not get new keys")
	}
	raised := c
	raised.Cap = 250.5
	if c.Key("cus_a", "2026-11") == raised.Key("cus_a", "2026-11") {
		t.Error("a changed cap does not get new keys")
	}
	if got := raised.Key("cus_a", "2026-11"); got != "cus_a:2026-11:provider:model:80@250.5" {
		t.Errorf("key %q", got)
	}
	credit := Crossing{Scope: ScopeTotal, Source: SourceCredit, Threshold: 80, Cap: 500}
	if credit.Key("cus_a", "2026-11") != credit.Key("cus_a", "2026-12") {
		t.Error("the credit's thresholds are announced again every month")
	}
}

// TestPeriods: calendar months in UTC.
func TestPeriods(t *testing.T) {
	p := PeriodAt(time.Date(2026, 12, 31, 23, 59, 0, 0, time.FixedZone("x", -5*3600)))
	if p.Key() != "2027-01" {
		t.Fatalf("an instant in 2027 UTC is in %s", p.Key())
	}
	p = PeriodAt(time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC))
	if !p.End.Equal(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) || p.Next().Key() != "2026-03" {
		t.Fatalf("period %+v", p)
	}
}

// TestInternalCapsStayAtOrBelowTheProviders.
func TestInternalCapsStayAtOrBelowTheProviders(t *testing.T) {
	provider := Caps{ScopeModel: 100, ScopeTotal: 300}
	if err := CheckInternal(provider, Caps{ScopeModel: 100, ScopeCompute: 50}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Caps{{ScopeModel: 101}, {ScopeCompute: 301}, {ScopeModel: -1}} {
		if err := CheckInternal(provider, bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if err := CheckInternal(Caps{}, Caps{ScopeCloud: 1e9}); err != nil {
		t.Fatalf("a scope the provider does not cap: %v", err)
	}
}

// TestValidation of the provider's half.
func TestValidation(t *testing.T) {
	ok := Budget{Currency: "usd", Mode: ModeHardStop, Caps: Caps{ScopeTotal: 10}, Thresholds: []int{100, 50}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]Budget{
		"currency":   {Currency: "dollars", Mode: ModeHardStop},
		"mode":       {Currency: "usd", Mode: "maybe"},
		"scope":      {Currency: "usd", Mode: ModeHardStop, Caps: Caps{"gpu": 1}},
		"negative":   {Currency: "usd", Mode: ModeHardStop, Caps: Caps{ScopeTotal: -1}},
		"threshold":  {Currency: "usd", Mode: ModeHardStop, Thresholds: []int{0}},
		"duplicated": {Currency: "usd", Mode: ModeHardStop, Thresholds: []int{50, 50}},
	} {
		if err := b.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if th, _ := NormalizeThresholds([]int{100, 50, 80}); th[0] != 50 || th[2] != 100 {
		t.Errorf("thresholds not sorted: %v", th)
	}
}

// TestAnOldUnconvertibleBillDoesNotHoldCreditForGood: a figure billed months
// ago in a currency the hub cannot convert is set aside from the credit's
// draw-down and said so, but holds nothing; the same figure this month would.
func TestAnOldUnconvertibleBillDoesNotHoldCreditForGood(t *testing.T) {
	b := budget(ModeHardStop, Caps{})
	in := Input{CustomerID: "cus_a", Budget: b, USDRate: 1, Now: evalNow,
		Credit: []CreditGrant{{Amount: 100, Currency: "usd", GrantedAt: evalNow.AddDate(0, -3, 0)}},
		CreditUsage: []metering.KindUsage{usd(metering.KindModelCostUSD, 20),
			{Kind: metering.KindCloudCostActual, Unit: "gbp", Quantity: 9}}}
	st := Evaluate(in)
	if st.Held() || st.Problem != "" || st.Credit.Used != 20 {
		t.Fatalf("an old GBP bill: held %+v problem %q credit %+v", st.Hold, st.Problem, st.Credit)
	}
	if len(st.Unconverted) != 1 || !st.Unconverted[0].CreditOnly {
		t.Fatalf("unconverted %+v", st.Unconverted)
	}
	in.PeriodUsage = []metering.KindUsage{{Kind: metering.KindCloudCostActual, Unit: "gbp", Quantity: 9}}
	if st := Evaluate(in); !st.Held() || st.Problem == "" {
		t.Fatalf("this month's GBP bill: held %+v problem %q", st.Hold, st.Problem)
	}
}
