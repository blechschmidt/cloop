package statedb

// The cloud cost record's storage (Task 20526, migration 0110).

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCloudCostMigrationIsAdditive(t *testing.T) {
	m := embeddedMigration(t, 110)
	if got := classifyMigration(m.SQL); got != CompatAdditive {
		t.Fatalf("0110 classifies as %q, want additive: every older build sharing this control plane must keep opening it", got)
	}
	for table := range rewrittenTables {
		if strings.Contains(m.SQL, table) {
			t.Fatalf("0110 touches %s, a table older builds rewrite", table)
		}
	}
}

func openCloudDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// TestAnEstimateNeverMovesBack checks the node cursor: it starts, moves on,
// refuses to go back, and its events are written with it or not at all.
func TestAnEstimateNeverMovesBack(t *testing.T) {
	db := openCloudDB(t)
	day := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	ev := func(id string, at time.Time) UsageEvent {
		return UsageEvent{ID: id, CustomerID: "provider", Kind: "cloud_compute_estimate", Quantity: 1, Unit: "node_hours",
			Source: "cloud_estimate", OccurredAt: at, RecordedAt: at}
	}
	step := func(to time.Time, id string) func(CloudNodeState) (CloudNodeWrite, bool) {
		return func(st CloudNodeState) (CloudNodeWrite, bool) {
			from := st.EstimatedTo
			if from.IsZero() {
				from = day
			}
			return CloudNodeWrite{EstimatedTo: to, Estimates: []CloudEstimate{{EventID: id, From: from, To: to, Hours: 1}},
				Events: []UsageEvent{ev(id, from)}}, true
		}
	}
	if _, err := db.AdvanceCloudEstimate("azure", "p", "n", step(day.Add(time.Hour), "ue_1")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AdvanceCloudEstimate("azure", "p", "n", step(day.Add(2*time.Hour), "ue_2")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AdvanceCloudEstimate("azure", "p", "n", step(day.Add(30*time.Minute), "ue_3")); err == nil {
		t.Fatal("the cursor moved back")
	}
	ests, err := db.ListCloudEstimates(CloudEstimateFilter{Provider: "azure"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ests) != 2 {
		t.Fatalf("estimates = %d, want the two that moved the cursor on", len(ests))
	}
	evs, err := db.ListUsageEvents(UsageEventsFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("events = %d: the refused step's event was written", len(evs))
	}
}

// TestADaysLinesAreReplacedAndItsEstimatesReversedOnce checks ApplyCloudDay:
// the lines a sync no longer finds are dropped, and an estimate reversed once
// is never reversed again.
func TestADaysLinesAreReplacedAndItsEstimatesReversedOnce(t *testing.T) {
	db := openCloudDB(t)
	day := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	at := day.Add(30 * time.Hour)
	if _, err := db.AdvanceCloudEstimate("azure", "p", "n", func(CloudNodeState) (CloudNodeWrite, bool) {
		return CloudNodeWrite{EstimatedTo: day.Add(time.Hour), Estimates: []CloudEstimate{{EventID: "ue_est", CustomerID: "c",
			From: day, To: day.Add(time.Hour), Hours: 1}}}, true
	}); err != nil {
		t.Fatal(err)
	}
	line := func(res string) CloudCostLine {
		return CloudCostLine{ResourceID: res, Currency: "eur", Cost: 1, CustomerID: "c", Attribution: "pool"}
	}
	plan := func(lines ...CloudCostLine) func(CloudDayState) (CloudDayWrite, bool) {
		return func(st CloudDayState) (CloudDayWrite, bool) {
			w := CloudDayWrite{Day: CloudCostDay{CoveredAt: at, SyncedAt: at, Lines: len(lines)}, Lines: lines,
				ReplaceLines: len(lines) > 0}
			for _, e := range st.Estimates {
				w.Reversed = append(w.Reversed, CloudEstimateReversal{EventID: e.EventID, ReversalID: "ue_rev_" + e.EventID, At: at, Scope: "s"})
			}
			return w, true
		}
	}
	if _, err := db.ApplyCloudDay("azure", "s", day, plan(line("/a"), line("/b"))); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyCloudDay("azure", "s", day, plan(line("/b"))); err != nil {
		t.Fatal(err)
	}
	lines, err := db.ListCloudCostLines(CloudPostingFilter{Provider: "azure"})
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || lines[0].ResourceID != "/b" {
		t.Fatalf("lines = %+v, want /a dropped", lines)
	}
	// A sync that found nothing for the day keeps what the last one found.
	if _, err := db.ApplyCloudDay("azure", "s", day, plan()); err != nil {
		t.Fatal(err)
	}
	if lines, err = db.ListCloudCostLines(CloudPostingFilter{Provider: "azure"}); err != nil || len(lines) != 1 {
		t.Fatalf("an empty answer left lines %+v (%v), want /b kept", lines, err)
	}
	ests, err := db.ListCloudEstimates(CloudEstimateFilter{Provider: "azure"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ests) != 1 || ests[0].ReversalID != "ue_rev_ue_est" || ests[0].Standing() {
		t.Fatalf("estimates = %+v, want reversed once", ests)
	}
	days, err := db.ListCloudCostDays("azure", "s", day, day.Add(24*time.Hour))
	if err != nil || len(days) != 1 || !days[0].Covered() {
		t.Fatalf("days = %+v (%v)", days, err)
	}
	// A cutoff after the day takes its whole record, and the cursor of the
	// node estimated no further.
	n, err := db.PruneCloudCost(day.Add(24*time.Hour), false)
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 { // the estimate, the line, the day, the cursor
		t.Errorf("pruned %d rows, want 4", n)
	}
}

// TestEveryNodeIsPagedThrough checks EachNodeLifecycle reads a window whole,
// past one page.
func TestEveryNodeIsPagedThrough(t *testing.T) {
	db := openCloudDB(t)
	if err := db.CreateExecutorPool(ExecutorPoolRow{ID: "p", Name: "p", MaxRunners: 5}); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var nodes []PoolNodeRow
	for i := 0; i < 2500; i++ {
		nodes = append(nodes, PoolNodeRow{NodeUID: fmt.Sprintf("n%05d", i), CreatedAt: start.Add(time.Duration(i%7) * time.Hour)})
	}
	if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "p", CredentialID: "c", Nodes: nodes, At: start.Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	if err := db.EachNodeLifecycle(start, start.Add(48*time.Hour), func(n PoolNodeRow) error {
		if seen[n.NodeUID] {
			t.Fatalf("%s seen twice", n.NodeUID)
		}
		seen[n.NodeUID] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2500 {
		t.Fatalf("saw %d of 2500 nodes", len(seen))
	}
}
