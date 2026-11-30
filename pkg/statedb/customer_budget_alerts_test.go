package statedb

// The alerts the Billing tab lists (Task 20530).

import (
	"testing"
	"time"
)

func TestListCustomerBudgetAlertsKeepsToTheCustomerAndPeriod(t *testing.T) {
	db := openFresh(t)
	acme := newCustomer(t, db, "cus_aaaaaaaaaaaaaaaaaaaaaaaa", "acme")
	globex := newCustomer(t, db, "cus_bbbbbbbbbbbbbbbbbbbbbbbb", "globex")
	base := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	record := func(c CustomerRow, key, period string, at time.Time) {
		t.Helper()
		if _, err := db.RecordCustomerBudgetAlert(CustomerBudgetAlertRow{Key: key, CustomerID: c.ID, Period: period,
			RecordedAt: at, RecordedBy: "test"}, "notice:"+key, "budget.threshold", "{}", nil); err != nil {
			t.Fatalf("record %s: %v", key, err)
		}
	}
	// As RFC 3339 text "…10:00:00Z" sorts after "…10:00:00.9Z", which is
	// later: the list must order by time, not by the stored text.
	record(acme, "a:2026-11:provider:total:50@100", "2026-11", base)
	record(acme, "a:2026-11:provider:total:80@100", "2026-11", base.Add(900*time.Millisecond))
	record(acme, "a:credit:credit:total:50@500", "credit", base.Add(2*time.Second))
	record(acme, "a:2026-10:provider:total:50@100", "2026-10", base.AddDate(0, -1, 0))
	record(globex, "g:2026-11:provider:total:50@100", "2026-11", base.Add(time.Hour))

	got, err := db.ListCustomerBudgetAlerts(acme.ID, "2026-11", 0)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, a := range got {
		keys = append(keys, a.Key)
		if a.CustomerID != acme.ID || a.RecordedBy != "test" || a.RecordedAt.IsZero() {
			t.Errorf("a row: %+v", a)
		}
	}
	want := []string{"a:credit:credit:total:50@500", "a:2026-11:provider:total:80@100", "a:2026-11:provider:total:50@100"}
	if len(keys) != len(want) {
		t.Fatalf("listed %v, want %v", keys, want)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("listed %v, want %v (newest first, this period and the credit only)", keys, want)
		}
	}
	if got, err := db.ListCustomerBudgetAlerts(acme.ID, "2026-11", 1); err != nil || len(got) != 1 ||
		got[0].Key != want[0] {
		t.Fatalf("limit 1: %+v %v", got, err)
	}
	if got, err := db.ListCustomerBudgetAlerts("cus_cccccccccccccccccccccccc", "2026-11", 0); err != nil || len(got) != 0 {
		t.Fatalf("a customer with none: %+v %v", got, err)
	}
}
