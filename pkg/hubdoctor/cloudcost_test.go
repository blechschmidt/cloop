package hubdoctor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const cloudCostTestScope = "/subscriptions/00000000-0000-0000-0000-0000000000aa"

// cloudCostConfig is a hub configuration with the pass-through on, signing in
// with workload identity so no secret store is needed.
func cloudCostConfig() *config.Config {
	return &config.Config{CloudCost: config.CloudCostConfig{Provider: "azure",
		Azure: config.AzureCostConfig{Scope: cloudCostTestScope, Auth: config.CloudCostAuthWorkloadIdentity}}}
}

// cloudCostDir is a hub directory whose last sync started at attempt and, if
// ok, succeeded at success; failed records an error for it instead.
func cloudCostDir(t *testing.T, attempt, success time.Time, failed error) string {
	t.Helper()
	dir := statedbtest.Dir(t)
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if attempt.IsZero() {
		return dir
	}
	if !success.IsZero() {
		if err := db.RecordCloudCostAttempt("azure", cloudCostTestScope, success.Add(-time.Minute), "m"); err != nil {
			t.Fatal(err)
		}
		if err := db.RecordCloudCostOutcome("azure", cloudCostTestScope, success.Add(-time.Minute), success, nil,
			success.Add(-72*time.Hour), success.Truncate(24*time.Hour), 12, 0, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.RecordCloudCostAttempt("azure", cloudCostTestScope, attempt, "m"); err != nil {
		t.Fatal(err)
	}
	if failed != nil {
		if err := db.RecordCloudCostOutcome("azure", cloudCostTestScope, attempt, attempt.Add(time.Minute), failed,
			time.Time{}, time.Time{}, 0, 0, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func cloudCostFindings(t *testing.T, dir string, cfg *config.Config) []Finding {
	t.Helper()
	var out []Finding
	checkCloudCost(dir, cfg, func(f Finding) { out = append(out, f) })
	return out
}

// TestACloudCostSyncStaleBeyond48HoursFails checks the doctor's verdict on the
// daily sync of the billed cost.
func TestACloudCostSyncStaleBeyond48HoursFails(t *testing.T) {
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	prev := cloudCostNow
	cloudCostNow = func() time.Time { return now }
	t.Cleanup(func() { cloudCostNow = prev })
	cases := []struct {
		name     string
		dir      string
		severity Severity
		contains string
	}{
		{"fresh", cloudCostDir(t, now.Add(-3*time.Hour), now.Add(-3*time.Hour), nil), SeverityPass, "synced 3 hour(s) ago"},
		{"failing, recent success", cloudCostDir(t, now.Add(-time.Hour), now.Add(-20*time.Hour), errors.New("Entra ID answered 401")),
			SeverityWarn, "Entra ID answered 401"},
		{"stale", cloudCostDir(t, now.Add(-time.Hour), now.Add(-50*time.Hour), errors.New("throttled")), SeverityFail, "stale"},
		{"never succeeded", cloudCostDir(t, now.Add(-49*time.Hour), time.Time{}, errors.New("403 AuthorizationFailed")),
			SeverityFail, "no sync has succeeded"},
		{"never run", cloudCostDir(t, time.Time{}, time.Time{}, nil), SeverityWarn, "no sync of the billed cost has run yet"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := cloudCostFindings(t, c.dir, cloudCostConfig())
			var sync *Finding
			for i := range fs {
				if fs[i].Check == "cloudcost.sync" {
					sync = &fs[i]
				}
			}
			if sync == nil {
				t.Fatalf("no cloudcost.sync finding in %+v", fs)
			}
			if sync.Severity != c.severity || !strings.Contains(sync.Message, c.contains) {
				t.Fatalf("finding = %s %q, want %s containing %q", sync.Severity, sync.Message, c.severity, c.contains)
			}
		})
	}
}

func TestCloudCostOffAndRefused(t *testing.T) {
	dir := cloudCostDir(t, time.Time{}, time.Time{}, nil)
	fs := cloudCostFindings(t, dir, &config.Config{})
	if len(fs) != 1 || fs[0].Severity != SeverityPass || fs[0].Check != "cloudcost.config" {
		t.Fatalf("off: %+v", fs)
	}
	// A section refused at load fails, naming the file.
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte("cloud_cost:\n  provider: azure\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	fs = cloudCostFindings(t, dir, cfg)
	if len(fs) != 1 || fs[0].Severity != SeverityFail || !strings.Contains(fs[0].Message, "scope is required") {
		t.Fatalf("refused: %+v", fs)
	}
}
