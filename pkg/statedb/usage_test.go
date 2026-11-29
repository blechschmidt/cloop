package statedb

// The usage ledger's storage (Task 20524, migration 0108).

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUsageLedgerMigrationIsAdditive(t *testing.T) {
	m := embeddedMigration(t, 108)
	if got := classifyMigration(m.SQL); got != CompatAdditive {
		t.Fatalf("0108 classifies as %q, want additive: every older build sharing this control plane must keep opening it", got)
	}
	for table := range rewrittenTables {
		if strings.Contains(m.SQL, table) {
			t.Fatalf("0108 touches %s, a table older builds rewrite", table)
		}
	}
}

func usageEvent(id, customer string, at time.Time, qty, price float64) UsageEvent {
	return UsageEvent{ID: id, CustomerID: customer, Project: "/p", Kind: "executor_seconds", Quantity: qty,
		Unit: "seconds", UnitPrice: price, Source: "run_meter", OccurredAt: at, RecordedAt: at, RecordedBy: "m1"}
}

func TestUsageEventsAreWrittenOncePerID(t *testing.T) {
	db := openFresh(t)
	at := time.Date(2026, 11, 29, 10, 15, 0, 0, time.UTC)
	got, err := db.InsertUsageEvents([]UsageEvent{usageEvent("ue_a", "cus_1", at, 60, 0), usageEvent("ue_b", "cus_1", at, 30, 0)})
	if err != nil || len(got) != 2 || !got[0] || !got[1] {
		t.Fatalf("first insert = %v, %v; want both written", got, err)
	}
	got, err = db.InsertUsageEvents([]UsageEvent{usageEvent("ue_a", "cus_1", at, 999, 0), usageEvent("ue_c", "cus_1", at, 1, 0)})
	if err != nil || got[0] || !got[1] {
		t.Fatalf("second insert = %v, %v; want ue_a ignored and ue_c written", got, err)
	}
	evs, err := db.ListUsageEvents(UsageEventsFilter{})
	if err != nil || len(evs) != 3 {
		t.Fatalf("ledger holds %d events (%v), want 3", len(evs), err)
	}
	if evs[0].Quantity != 60 {
		t.Fatalf("ue_a's quantity = %v: a second write of the same id replaced the first", evs[0].Quantity)
	}
}

func TestUsageRollupsAddEachEventOnceAndSurviveRetention(t *testing.T) {
	db := openFresh(t)
	h := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	var evs []UsageEvent
	for i := 0; i < 7; i++ {
		evs = append(evs, usageEvent(fmt.Sprintf("ue_%d", i), "cus_1", h.Add(time.Duration(i)*20*time.Minute), 10, 0.5))
	}
	if _, err := db.InsertUsageEvents(evs); err != nil {
		t.Fatal(err)
	}
	// In batches of three: 3 + 3 + 1, then nothing.
	for _, want := range []int{3, 3, 1, 0} {
		n, err := db.RollUpUsage(3, h, "m1")
		if err != nil || n != want {
			t.Fatalf("RollUpUsage folded %d (%v), want %d", n, err, want)
		}
	}
	tot, err := db.UsageTotals("cus_1", h, h.Add(3*time.Hour))
	if err != nil || len(tot) != 1 || tot[0].Quantity != 70 || tot[0].Events != 7 || tot[0].AmountUSD != 35 {
		t.Fatalf("totals = %+v (%v), want 70 seconds, $35 over 7 events", tot, err)
	}
	// A late event lands in its own hour, and is read before it is folded.
	late := usageEvent("ue_late", "cus_1", h.Add(5*time.Minute), 5, 0.5)
	if _, err := db.InsertUsageEvents([]UsageEvent{late}); err != nil {
		t.Fatal(err)
	}
	tot, _ = db.UsageTotals("cus_1", h, h.Add(time.Hour))
	if len(tot) != 1 || tot[0].Quantity != 35 {
		t.Fatalf("first hour = %+v, want 30 rolled up + 5 not yet", tot)
	}
	if n, err := db.RollUpUsage(100, h, "m1"); err != nil || n != 1 {
		t.Fatalf("folding the late event = %d, %v", n, err)
	}
	tot, _ = db.UsageTotals("cus_1", h, h.Add(time.Hour))
	if len(tot) != 1 || tot[0].Quantity != 35 {
		t.Fatalf("first hour after folding = %+v, want 35, counted once", tot)
	}
	// Retention deletes the raw events, the rollups keep them.
	n, err := db.PruneUsageEvents(h.Add(24*time.Hour), false)
	if err != nil || n != 8 {
		t.Fatalf("pruned %d (%v), want all 8 folded events", n, err)
	}
	tot, _ = db.UsageTotals("", h.Add(-time.Hour), h.Add(48*time.Hour))
	if len(tot) != 1 || tot[0].Quantity != 75 || tot[0].Events != 8 {
		t.Fatalf("totals after retention = %+v, want 75 over 8 events", tot)
	}
	// An event not folded yet is kept, however old.
	if _, err := db.InsertUsageEvents([]UsageEvent{usageEvent("ue_old", "cus_1", h.Add(-48*time.Hour), 1, 0)}); err != nil {
		t.Fatal(err)
	}
	if n, err := db.PruneUsageEvents(h.Add(24*time.Hour), false); err != nil || n != 0 {
		t.Fatalf("pruned %d (%v) before the event was folded", n, err)
	}
}

func TestUsageTotalsReadDaysHoursAndUnfoldedEventsOnce(t *testing.T) {
	db := openFresh(t)
	day := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var evs []UsageEvent
	// One event at 22:30 the day before, one each day for three days at
	// 12:00, one at 01:30 on the fourth.
	evs = append(evs, usageEvent("ue_before", "cus_1", day.Add(-90*time.Minute), 1, 0))
	for i := 0; i < 3; i++ {
		evs = append(evs, usageEvent(fmt.Sprintf("ue_day%d", i), "cus_1", day.Add(time.Duration(i)*24*time.Hour+12*time.Hour), 10, 0))
	}
	evs = append(evs, usageEvent("ue_after", "cus_1", day.Add(3*24*time.Hour+90*time.Minute), 100, 0))
	if _, err := db.InsertUsageEvents(evs[:3]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RollUpUsage(100, day, "m1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.InsertUsageEvents(evs[3:]); err != nil {
		t.Fatal(err)
	}
	// 22:00 the day before to 02:00 on the fourth: an hour edge on each
	// side, three whole days, and two events not folded yet.
	tot, err := db.UsageTotals("cus_1", day.Add(-2*time.Hour), day.Add(3*24*time.Hour+2*time.Hour))
	if err != nil || len(tot) != 1 || tot[0].Quantity != 131 || tot[0].Events != 5 {
		t.Fatalf("totals = %+v (%v), want 131 over 5 events", tot, err)
	}
	// The second day alone.
	tot, _ = db.UsageTotals("cus_1", day.Add(24*time.Hour), day.Add(48*time.Hour))
	if len(tot) != 1 || tot[0].Quantity != 10 {
		t.Fatalf("second day = %+v, want 10", tot)
	}
}

func TestUsageCostCursorBooksEachRowOnce(t *testing.T) {
	db := openFresh(t)
	if err := db.AttributeUsageCostCursor(UsageCostCursor{ProjectPath: "/p", RunID: "run-1", CustomerID: "cus_1"}, 5); err != nil {
		t.Fatal(err)
	}
	// A second attribution names the next run and keeps the position.
	if err := db.AttributeUsageCostCursor(UsageCostCursor{ProjectPath: "/p", RunID: "run-2", CustomerID: "cus_1"}, 50); err != nil {
		t.Fatal(err)
	}
	c, ok, err := db.LoadUsageCostCursor("/p")
	if err != nil || !ok || c.LastCostRow != 5 || c.RunID != "run-2" {
		t.Fatalf("cursor = %+v, %v, %v; want run-2 at row 5", c, ok, err)
	}
	at := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	won, ins, err := db.BookUsageCostRows("/p", 5, 9, []UsageEvent{usageEvent("ue_r1", "cus_1", at, 1, 0)})
	if err != nil || !won || !ins[0] {
		t.Fatalf("booking = %v %v %v", won, ins, err)
	}
	// Somebody else holding a stale position books nothing.
	won, _, err = db.BookUsageCostRows("/p", 5, 9, []UsageEvent{usageEvent("ue_r2", "cus_1", at, 1, 0)})
	if err != nil || won {
		t.Fatalf("a stale booking won (%v, %v)", won, err)
	}
	if evs, _ := db.ListUsageEvents(UsageEventsFilter{}); len(evs) != 1 {
		t.Fatalf("ledger holds %d events after a lost booking, want 1", len(evs))
	}
	// The project's ledger is made anew at the same path and its row ids
	// start again: the next run's attribution moves the cursor back to where
	// the new ledger ends, or its rows would never be booked.
	if err := db.AttributeUsageCostCursor(UsageCostCursor{ProjectPath: "/p", RunID: "run-3", Relayed: true,
		Payer: "ada@acme.test"}, 2); err != nil {
		t.Fatal(err)
	}
	c, _, _ = db.LoadUsageCostCursor("/p")
	if c.LastCostRow != 2 || c.RunID != "run-3" || !c.Relayed || c.Payer != "ada@acme.test" {
		t.Fatalf("cursor after a new ledger = %+v, want run-3 at row 2, relayed, paid by ada", c)
	}
}

func TestUsageMeterAdvancesAreSerialised(t *testing.T) {
	db := openFresh(t)
	start := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	if ok, err := db.OpenUsageMeter(UsageMeter{RunID: "run-1", Kind: "executor_seconds", Source: "run_meter",
		CustomerID: "cus_1", StartedAt: start, SliceSeconds: 60}); err != nil || !ok {
		t.Fatalf("open = %v, %v", ok, err)
	}
	if ok, _ := db.OpenUsageMeter(UsageMeter{RunID: "run-1", StartedAt: start.Add(time.Hour)}); ok {
		t.Fatal("a second open of the same run replaced its meter")
	}
	// Twenty advances race, each moving the meter on by one minute from
	// wherever it stands: exactly twenty minutes are recorded, once each.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, err := db.AdvanceUsageMeter("run-1", func(m UsageMeter) (UsageMeterStep, bool) {
				to := m.MeteredTo.Add(time.Minute)
				return UsageMeterStep{MeteredTo: to, Events: []UsageEvent{usageEvent("ue_"+m.MeteredTo.Format("1504"),
					"cus_1", m.MeteredTo, 60, 0)}}, true
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	m, ok, err := db.GetUsageMeter("run-1")
	if err != nil || !ok || !m.MeteredTo.Equal(start.Add(20*time.Minute)) {
		t.Fatalf("meter = %+v (%v), want metered to 10:20", m, err)
	}
	evs, _ := db.ListUsageEvents(UsageEventsFilter{RunID: ""})
	if len(evs) != 20 {
		t.Fatalf("%d events for 20 minutes", len(evs))
	}
}
