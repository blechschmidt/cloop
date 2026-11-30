package customerbudget

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func openDB(t *testing.T) *statedb.DB {
	t.Helper()
	db, err := statedb.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func createCustomer(t *testing.T, db *statedb.DB, id, slug string) {
	t.Helper()
	if _, err := db.CreateCustomer(statedb.CustomerRow{ID: id, Slug: slug, Name: slug}, nil); err != nil {
		t.Fatal(err)
	}
}

// record writes one model-spend event of amount USD for the customer at at.
func record(t *testing.T, db *statedb.DB, id, customer string, amount float64, at time.Time) {
	t.Helper()
	l := metering.New(db, "test").WithClock(func() time.Time { return at.Add(time.Minute) })
	if _, err := l.Record(metering.Event{ID: id, CustomerID: customer, Kind: metering.KindModelCostUSD,
		Quantity: amount, Unit: metering.UnitUSD, UnitPrice: 1, Source: metering.SourceModelRelay, OccurredAt: at}); err != nil {
		t.Fatal(err)
	}
}

// TestReadDecidesFromTheLedger: the period's spend is read from the usage
// ledger — rolled up or not — and the month before does not count.
func TestReadDecidesFromTheLedger(t *testing.T) {
	db := openDB(t)
	createCustomer(t, db, "cus_aaaaaaaaaaaaaaaaaaaaaaaa", "acme")
	id := "cus_aaaaaaaaaaaaaaaaaaaaaaaa"
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	if _, _, err := db.PutCustomerBudget(RowFromBudget(Budget{CustomerID: id, Currency: "usd", Mode: ModeHardStop,
		Caps: Caps{ScopeModel: 100}, Thresholds: DefaultThresholds, UpdatedBy: "admin"}), now, nil); err != nil {
		t.Fatal(err)
	}
	record(t, db, "last-month", id, 500, time.Date(2026, 10, 31, 23, 0, 0, 0, time.UTC))
	record(t, db, "a", id, 60, now.Add(-48*time.Hour))
	if _, err := metering.New(db, "test").WithClock(func() time.Time { return now }).RollUp(); err != nil {
		t.Fatal(err)
	}
	record(t, db, "b", id, 30, now.Add(-time.Hour)) // not rolled up yet
	st, err := Read(db, id, "", Rates{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if st.Customer != "acme" || st.Spend[ScopeModel] != 90 || st.Held() {
		t.Fatalf("status %+v", st)
	}
	record(t, db, "c", id, 10, now.Add(-time.Minute))
	if st, err = Read(db, id, "", Rates{}, now); err != nil || !st.Held() || st.Hold.Code != quota.HoldBudgetCap {
		t.Fatalf("at the cap: %v %+v", err, st.Hold)
	}
	// The next month starts from nothing.
	next := time.Date(2026, 12, 1, 0, 5, 0, 0, time.UTC)
	if st, err = Read(db, id, "", Rates{}, next); err != nil || st.Held() || st.Spend[ScopeModel] != 0 {
		t.Fatalf("next month: %v %+v", err, st)
	}
}

// TestReadDrawsCreditDownAcrossMonths: credit is drawn down by every spend
// since the first grant, not only this month's.
func TestReadDrawsCreditDownAcrossMonths(t *testing.T) {
	db := openDB(t)
	id := "cus_bbbbbbbbbbbbbbbbbbbbbbbb"
	createCustomer(t, db, id, "beta")
	granted := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	if _, err := db.AddCustomerCredit(statedb.CustomerCreditGrantRow{CustomerID: id, Amount: 100, Currency: "usd",
		GrantedAt: granted, GrantedBy: "admin"}, nil); err != nil {
		t.Fatal(err)
	}
	record(t, db, "before", id, 1000, granted.Add(-24*time.Hour)) // before the credit: not drawn from it
	record(t, db, "oct", id, 70, granted.Add(24*time.Hour))
	now := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	st, err := Read(db, id, "", Rates{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if st.Credit == nil || st.Credit.Used != 70 || st.Credit.Remaining != 30 || st.Held() {
		t.Fatalf("credit %+v hold %+v", st.Credit, st.Hold)
	}
	record(t, db, "nov", id, 30, now.Add(-time.Hour))
	if st, err = Read(db, id, "", Rates{}, now); err != nil || !st.Held() || st.Hold.Code != quota.HoldCreditExhausted {
		t.Fatalf("used up: %v %+v", err, st.Hold)
	}
	// A top-up lifts it.
	if _, err := db.AddCustomerCredit(statedb.CustomerCreditGrantRow{CustomerID: id, Amount: 50, Currency: "usd",
		GrantedBy: "admin"}, nil); err != nil {
		t.Fatal(err)
	}
	if st, err = Read(db, id, "", Rates{}, now); err != nil || st.Held() || st.Credit.Remaining != 50 {
		t.Fatalf("after a top-up: %v %+v", err, st.Credit)
	}
	// A correction may not leave less than none in total.
	if _, err := db.AddCustomerCredit(statedb.CustomerCreditGrantRow{CustomerID: id, Amount: -151, Currency: "usd"}, nil); err == nil {
		t.Fatal("a correction below zero was accepted")
	}
	// Credit in another currency is refused.
	if _, err := db.AddCustomerCredit(statedb.CustomerCreditGrantRow{CustomerID: id, Amount: 5, Currency: "eur"}, nil); !errors.Is(err, statedb.ErrCustomerBudgetCurrency) {
		t.Fatalf("credit in another currency: %v", err)
	}
}

// TestHoldTransitionsAreRecordedOnce: two members deciding the same hold from
// the same state record it once; a member whose view is stale moves nothing.
func TestHoldTransitionsAreRecordedOnce(t *testing.T) {
	db := openDB(t)
	id := "cus_cccccccccccccccccccccccc"
	createCustomer(t, db, id, "gamma")
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	hold := &statedb.CustomerBudgetHoldRow{Code: string(quota.HoldBudgetCap), Reasons: []string{"budget_cap"},
		Period: "2026-11", ResumesAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), UpdatedAt: now, Detail: "d1"}
	audits := 0
	audit := func(statedb.CustomerBudgetChange) ([]*statedb.AuditEvent, error) { audits++; return nil, nil }
	moved, err := db.TransitionCustomerBudgetHold(id, nil, hold, audit)
	if err != nil || !moved {
		t.Fatalf("first: %v %v", moved, err)
	}
	// The second member read "no hold" too: its view is stale.
	if moved, err = db.TransitionCustomerBudgetHold(id, nil, hold, audit); err != nil || moved {
		t.Fatalf("second: %v %v", moved, err)
	}
	// The same hold with a newer detail is no transition.
	newer := *hold
	newer.Detail = "d2"
	if moved, err = db.TransitionCustomerBudgetHold(id, hold, &newer, audit); err != nil || moved {
		t.Fatalf("detail: %v %v", moved, err)
	}
	stored, ok, err := db.GetCustomerBudgetHold(id)
	if err != nil || !ok || stored.Detail != "d2" || !stored.Since.Equal(now) {
		t.Fatalf("stored %+v %v %v", stored, ok, err)
	}
	if moved, err = db.TransitionCustomerBudgetHold(id, &stored, nil, audit); err != nil || !moved {
		t.Fatalf("lift: %v %v", moved, err)
	}
	if moved, err = db.TransitionCustomerBudgetHold(id, &stored, nil, audit); err != nil || moved {
		t.Fatalf("lift twice: %v %v", moved, err)
	}
	if audits != 2 {
		t.Fatalf("%d audit calls, want 2 (the hold and its lifting)", audits)
	}
}

// TestBudgetWritesKeepTheirHalves: the provider's write keeps the customer's
// own caps and the customer's keeps the provider's; a currency change is
// refused while either holds amounts in the old one.
func TestBudgetWritesKeepTheirHalves(t *testing.T) {
	db := openDB(t)
	id := "cus_dddddddddddddddddddddddd"
	createCustomer(t, db, id, "delta")
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	if _, _, err := db.PutCustomerInternalCaps(id, "usd", map[string]float64{"model": 40}, "ca@delta", now, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.PutCustomerBudget(statedb.CustomerBudgetRow{CustomerID: id, Currency: "usd", Mode: "hard_stop",
		Caps: map[string]float64{"model": 50}, Thresholds: []int{80}, UpdatedBy: "admin"}, now, nil); err != nil {
		t.Fatal(err)
	}
	row, ok, err := db.GetCustomerBudget(id)
	if err != nil || !ok || row.InternalCaps["model"] != 40 || row.Caps["model"] != 50 || row.InternalUpdatedBy != "ca@delta" {
		t.Fatalf("row %+v", row)
	}
	if _, _, err := db.PutCustomerBudget(statedb.CustomerBudgetRow{CustomerID: id, Currency: "eur", Mode: "hard_stop"},
		now, nil); !errors.Is(err, statedb.ErrCustomerBudgetCurrency) {
		t.Fatalf("currency change under internal caps: %v", err)
	}
	if _, _, err := db.PutCustomerInternalCaps(id, "usd", map[string]float64{}, "ca@delta", now, nil); err != nil {
		t.Fatal(err)
	}
	if row, ok, _ = db.GetCustomerBudget(id); !ok || row.Caps["model"] != 50 || len(row.InternalCaps) != 0 {
		t.Fatalf("after clearing the internal caps: %+v", row)
	}
	if _, _, err := db.PutCustomerBudget(statedb.CustomerBudgetRow{CustomerID: id, Currency: "eur", Mode: "hard_stop"},
		now, nil); err != nil {
		t.Fatalf("currency change with nothing in the old one: %v", err)
	}
	if _, _, err := db.PutCustomerBudget(statedb.CustomerBudgetRow{CustomerID: "cus_nobody", Currency: "usd",
		Mode: "hard_stop"}, now, nil); !errors.Is(err, statedb.ErrCustomerNotFound) {
		t.Fatalf("a customer that does not exist: %v", err)
	}
}

// TestBillingStatusRoundTrips.
func TestBillingStatusRoundTrips(t *testing.T) {
	db := openDB(t)
	id := "cus_eeeeeeeeeeeeeeeeeeeeeeee"
	createCustomer(t, db, id, "eps")
	b, found, err := db.GetCustomerBilling(id)
	if err != nil || found || b.Status != statedb.CustomerBillingActive {
		t.Fatalf("default: %+v %v %v", b, found, err)
	}
	row, prev, changed, err := db.SetCustomerBilling(statedb.CustomerBillingRow{CustomerID: id, Status: "past_due",
		Reason: "invoice 7", Source: "cli", ChangedBy: "ops"}, nil)
	if err != nil || !changed || prev.Status != "active" || row.Status != "past_due" {
		t.Fatalf("set: %+v %+v %v %v", row, prev, changed, err)
	}
	if _, _, changed, err = db.SetCustomerBilling(statedb.CustomerBillingRow{CustomerID: id, Status: "past_due",
		Reason: "invoice 7"}, nil); err != nil || changed {
		t.Fatalf("the same status again: %v %v", changed, err)
	}
	if _, _, _, err := db.SetCustomerBilling(statedb.CustomerBillingRow{CustomerID: id, Status: "late"}, nil); err == nil {
		t.Fatal("an unknown status was accepted")
	}
	for _, s := range quota.BillingStatuses() {
		switch s {
		case statedb.CustomerBillingActive, statedb.CustomerBillingPastDue, statedb.CustomerBillingSuspended:
		default:
			t.Errorf("pkg/quota's billing status %q is not one statedb stores", s)
		}
	}
	ids, err := Customers(db)
	if err != nil || len(ids) != 1 || ids[0] != id {
		t.Fatalf("customers to evaluate: %v %v", ids, err)
	}
}

// TestABudgetMadeForCreditAlertsByDefault: a budget row created by a credit
// grant or the customer's own caps carries the default thresholds, so a
// prepaid customer hears of its credit running out.
func TestABudgetMadeForCreditAlertsByDefault(t *testing.T) {
	if fmt.Sprint(statedb.DefaultBudgetThresholds) != fmt.Sprint(DefaultThresholds) {
		t.Fatalf("statedb's default thresholds %v are not customerbudget's %v", statedb.DefaultBudgetThresholds,
			DefaultThresholds)
	}
	db := openDB(t)
	id := "cus_ffffffffffffffffffffffff"
	createCustomer(t, db, id, "phi")
	if _, err := db.AddCustomerCredit(statedb.CustomerCreditGrantRow{CustomerID: id, Amount: 100, Currency: "usd",
		GrantedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}, nil); err != nil {
		t.Fatal(err)
	}
	record(t, db, "spend", id, 85, time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC))
	st, err := Read(db, id, "", Rates{}, time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	crossed := map[int]bool{}
	for _, c := range st.Crossed {
		if c.Source == SourceCredit {
			crossed[c.Threshold] = true
		}
	}
	if !crossed[50] || !crossed[80] || crossed[100] {
		t.Fatalf("the credit's thresholds: %+v", st.Crossed)
	}
}

// TestAStoppedRunIsTakenOnce: whoever takes a stopped run's record resumes
// it; a second take finds nothing.
func TestAStoppedRunIsTakenOnce(t *testing.T) {
	db := openDB(t)
	id := "cus_gggggggggggggggggggggggg"
	createCustomer(t, db, id, "gamma")
	for i := 0; i < 2; i++ {
		if err := db.RecordCustomerBudgetStopped(statedb.CustomerBudgetStoppedRow{Project: "/srv/a", CustomerID: id}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.ListCustomerBudgetStopped(id)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %+v %v", rows, err)
	}
	if ids, err := Customers(db); err != nil || len(ids) != 1 || ids[0] != id {
		t.Fatalf("a customer with a stopped run is not evaluated: %v %v", ids, err)
	}
	if taken, err := db.TakeCustomerBudgetStopped("/srv/a"); err != nil || !taken {
		t.Fatalf("first take: %v %v", taken, err)
	}
	if taken, err := db.TakeCustomerBudgetStopped("/srv/a"); err != nil || taken {
		t.Fatalf("second take: %v %v", taken, err)
	}
}

// TestAHoldKeepsTheTimeItStarted: a customer held for other reasons than
// before has been held all along — the grace a run is given to stop is not
// started over.
func TestAHoldKeepsTheTimeItStarted(t *testing.T) {
	db := openDB(t)
	id := "cus_hhhhhhhhhhhhhhhhhhhhhhhh"
	createCustomer(t, db, id, "eta")
	start := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	first := &statedb.CustomerBudgetHoldRow{Code: "budget_cap", Reasons: []string{"budget_cap"},
		ResumesAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), UpdatedAt: start}
	if _, err := db.TransitionCustomerBudgetHold(id, nil, first, nil); err != nil {
		t.Fatal(err)
	}
	stored, _, _ := db.GetCustomerBudgetHold(id)
	worse := &statedb.CustomerBudgetHoldRow{Code: "billing_past_due", Reasons: []string{"billing_past_due", "budget_cap"},
		UpdatedAt: start.Add(time.Hour), Since: start.Add(time.Hour)}
	if moved, err := db.TransitionCustomerBudgetHold(id, &stored, worse, nil); err != nil || !moved {
		t.Fatalf("the change: %v %v", moved, err)
	}
	if got, _, _ := db.GetCustomerBudgetHold(id); !got.Since.Equal(start) || got.Code != "billing_past_due" {
		t.Fatalf("the hold after its reasons changed: %+v", got)
	}
}
