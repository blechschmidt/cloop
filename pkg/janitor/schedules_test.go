package janitor

// The schedule history step (Task 20545): a pass deletes the record of
// schedule firings due longer ago than retention.schedule_firing_days, never
// a claim the dispatcher still has to finish, and the rows of schedules
// deleted that long ago once no firing names them.

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// seedScheduleHistory gives the control plane in workDir a schedule with four
// firings — two skipped and one pending claim due 120 days ago, one 2 days
// ago — and a schedule deleted 120 days ago with one firing as old.
func seedScheduleHistory(t *testing.T, workDir string) (live, gone string) {
	t.Helper()
	dbPath := filepath.Join(workDir, ".cloop", "state.db")
	statedbtest.Seed(t, dbPath)
	db, err := statedb.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck
	cp := db.AsControlPlane()
	long := time.Now().UTC().Add(-120 * 24 * time.Hour).Truncate(time.Hour)
	spec := func(name string) schedule.Spec {
		return schedule.Spec{Name: name, Cron: "0 * * * *", TZ: "UTC", Enabled: true,
			Template: schedule.Template{Title: name}}
	}
	fire := func(id string, n int) {
		for i := 0; i < n; i++ {
			sc, err := cp.Schedule("/srv/p", id)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cp.ClaimFiring("/srv/p", id, sc.NextRunAt, schedule.Instances{Active: 1},
				statedb.ClaimOptions{Now: sc.NextRunAt}); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, err := cp.CreateSchedule("/srv/p", "alice@example.com", spec("Kept"), statedb.ScheduleChange{Now: long})
	if err != nil {
		t.Fatal(err)
	}
	fire(a.ID, 2)
	// And a claim as old that was to create a task and never did: pending,
	// for the dispatcher to finish, so never pruned.
	if sc, err := cp.Schedule("/srv/p", a.ID); err != nil {
		t.Fatal(err)
	} else if _, err := cp.ClaimFiring("/srv/p", a.ID, sc.NextRunAt, schedule.Instances{},
		statedb.ClaimOptions{Now: sc.NextRunAt}); err != nil {
		t.Fatal(err)
	}
	b, err := cp.CreateSchedule("/srv/p", "alice@example.com", spec("Gone"), statedb.ScheduleChange{Now: long})
	if err != nil {
		t.Fatal(err)
	}
	fire(b.ID, 1)
	if _, err := cp.DeleteSchedule("/srv/p", b.ID, statedb.ScheduleChange{Now: long.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// A recent firing of the first: its schedule restarted two days ago.
	recent := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Hour)
	if _, err := cp.SetScheduleEnabled("/srv/p", a.ID, false, statedb.ScheduleChange{Now: recent}); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.SetScheduleEnabled("/srv/p", a.ID, true, statedb.ScheduleChange{Now: recent.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	fire(a.ID, 1)
	return a.ID, b.ID
}

func TestRunOnce_PrunesOldScheduleHistory(t *testing.T) {
	dir := newProject(t)
	live, gone := seedScheduleHistory(t, dir)
	pol := rowPolicy(0, 0)

	dry, err := RunOnce(Options{WorkDir: dir, Policy: pol, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if !dry.Schedules.Ran || dry.Schedules.Deleted != 3+1 ||
		!strings.Contains(dry.Schedules.Reason, "would delete 3 schedule firing(s) and 1 deleted schedule(s)") {
		t.Fatalf("dry run = %+v; want the three old firings and the deleted schedule", dry.Schedules)
	}
	rep, err := RunOnce(Options{WorkDir: dir, Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rep.Errs() {
		t.Fatalf("step error: %v", e)
	}
	if rep.Schedules.Deleted != 4 || rep.RowsDeleted() < 4 {
		t.Fatalf("the pass = %+v", rep.Schedules)
	}
	db, err := statedb.Open(filepath.Join(dir, ".cloop", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck
	left, err := db.ScheduleFirings("/srv/p", live, 0)
	if err != nil || len(left) != 2 || left[1].Outcome != statedb.FiringPending {
		t.Fatalf("the kept schedule's firings = %+v, %v; want the recent one and the old pending claim", left, err)
	}
	if _, err := db.Schedule("/srv/p", gone); err == nil {
		t.Fatal("the schedule deleted 120 days ago is still there")
	}

	// schedule_firing_days: -1 keeps it all; the default is 90 days.
	cfg := &config.Config{}
	cfg.Retention.ScheduleFiringDays = -1
	if got := PolicyFromConfig(cfg).normalise().ScheduleFiringMaxAge; got != 0 {
		t.Fatalf("schedule_firing_days -1 = %s, want kept", got)
	}
	off := pol
	off.ScheduleFiringMaxAge = -1
	rep, err = RunOnce(Options{WorkDir: dir, Policy: off})
	if err != nil || !strings.Contains(rep.Schedules.Reason, "disabled") {
		t.Fatalf("with the limit off = %+v, %v", rep.Schedules, err)
	}
	cfg.Retention.ScheduleFiringDays = 7
	if got := PolicyFromConfig(cfg).normalise().ScheduleFiringMaxAge; got != 7*24*time.Hour {
		t.Fatalf("schedule_firing_days 7 = %s", got)
	}
	if got := DefaultPolicy().ScheduleFiringMaxAge; got != 90*24*time.Hour {
		t.Fatalf("the default keeps firings %s, want 90 days", got)
	}
}
