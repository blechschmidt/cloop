package ui

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/cloudcost"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const cloudCostUIScope = "/subscriptions/00000000-0000-0000-0000-0000000000aa"

// cloudCostServer is a hub with cloud_cost on, signing in with workload
// identity, and its control plane open.
func cloudCostServer(t *testing.T) (*Server, *statedb.DB) {
	t.Helper()
	srv := telemetrySettingsServer(t)
	path := filepath.Join(srv.WorkDir, ".cloop", "config.yaml")
	prev, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	section := "\ncloud_cost:\n  provider: azure\n  azure:\n    scope: " + cloudCostUIScope + "\n    auth: workload-identity\n"
	if err := os.WriteFile(path, append(prev, []byte(section)...), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := statedb.Open(state.DBPath(srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return srv, db
}

// cloudCostSeries reads one series from a scrape, and whether it is there.
func cloudCostSeries(out, series string) (float64, bool) {
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, series+" "); ok {
			v, err := strconv.ParseFloat(strings.TrimSpace(rest), 64)
			return v, err == nil
		}
	}
	return 0, false
}

// TestCloudCostGauges checks the leader's two gauges: how stale the
// configured scope's sync is, and this month's cost attributed to nobody.
func TestCloudCostGauges(t *testing.T) {
	srv, db := cloudCostServer(t)
	now := time.Now().UTC()
	attempt := now.Add(-3 * time.Hour)
	if err := db.RecordCloudCostAttempt("azure", cloudCostUIScope, attempt, "m"); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordCloudCostOutcome("azure", cloudCostUIScope, attempt, attempt.Add(time.Minute), nil,
		attempt.AddDate(0, 0, -3), attempt.Truncate(24*time.Hour), 4, 0, time.Time{}); err != nil {
		t.Fatal(err)
	}
	day := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	if _, err := db.ApplyCloudDay("azure", cloudCostUIScope, day, func(statedb.CloudDayState) (statedb.CloudDayWrite, bool) {
		return statedb.CloudDayWrite{Day: statedb.CloudCostDay{SyncedAt: now, CoveredAt: now},
			Postings: []statedb.CloudPosting{{CustomerID: metering.OverheadBucket, Currency: "eur",
				Kind: metering.KindCloudCostActual, Revision: 1, Amount: 2.5, EventID: "ue_x", PostedAt: now}}}, true
	}); err != nil {
		t.Fatal(err)
	}
	out := srv.gatherMetrics()
	age, ok := cloudCostSeries(out, `cloop_cloud_cost_sync_age_seconds{cloud="azure"}`)
	if !ok || age < 3*3600-120 || age > 3*3600+120 {
		t.Fatalf("sync age = %v (present %v), want about three hours", age, ok)
	}
	if v, ok := cloudCostSeries(out, `cloop_cloud_cost_unattributed{cloud="azure",currency="eur"}`); !ok || v != 2.5 {
		t.Fatalf("unattributed = %v (present %v), want 2.5", v, ok)
	}
}

// TestCloudCostSyncIsDueOnItsInterval checks the leader's schedule.
func TestCloudCostSyncIsDueOnItsInterval(t *testing.T) {
	_, db := cloudCostServer(t)
	p, err := cloudcost.NewAzure(cloudcost.AzureConfig{Scope: cloudCostUIScope})
	if err != nil {
		t.Fatal(err)
	}
	cc := config.CloudCostConfig{Provider: "azure"}
	now := time.Now().UTC()
	if due, err := cloudCostSyncDue(db, p, cc, now); err != nil || !due {
		t.Fatalf("never synced: due %v (%v)", due, err)
	}
	attempt := now.Add(-2 * time.Hour)
	if err := db.RecordCloudCostAttempt("azure", cloudCostUIScope, attempt, "m"); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordCloudCostOutcome("azure", cloudCostUIScope, attempt, attempt, nil, now, now, 0, 0, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if due, _ := cloudCostSyncDue(db, p, cc, now); due {
		t.Fatal("due two hours after a success, with a day's interval")
	}
	if due, _ := cloudCostSyncDue(db, p, cc, now.Add(23*time.Hour)); !due {
		t.Fatal("not due a day after a success")
	}
	// A failed attempt is tried again an hour later, not a day.
	failed := now.Add(-90 * time.Minute)
	if err := db.RecordCloudCostAttempt("azure", cloudCostUIScope, failed, "m"); err != nil {
		t.Fatal(err)
	}
	if due, _ := cloudCostSyncDue(db, p, cc, now); !due {
		t.Fatal("not due an hour and a half after a failed attempt")
	}
	if due, _ := cloudCostSyncDue(db, p, cc, failed.Add(30*time.Minute)); due {
		t.Fatal("due half an hour after a failed attempt")
	}
	// After a sync the cloud asked to wait, the next is due when it said.
	throttled := now.Add(-10 * time.Minute)
	if err := db.RecordCloudCostAttempt("azure", cloudCostUIScope, throttled, "m"); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordCloudCostOutcome("azure", cloudCostUIScope, throttled, throttled, errors.New("throttled"),
		time.Time{}, time.Time{}, 0, 1, throttled.Add(20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if due, _ := cloudCostSyncDue(db, p, cc, throttled.Add(19*time.Minute)); due {
		t.Fatal("due before the cloud's wait was over")
	}
	if due, _ := cloudCostSyncDue(db, p, cc, throttled.Add(21*time.Minute)); !due {
		t.Fatal("not due once the cloud's wait was over")
	}
}
