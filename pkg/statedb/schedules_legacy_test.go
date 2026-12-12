package statedb_test

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/requirements"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// legacyFixture is a project whose tasks carry recurrences from before
// schedules, as pkg/pm's `cloop task recurring` left them.
func legacyFixture(t *testing.T) (schedFixture, time.Time) {
	t.Helper()
	f := newSchedFixture(t)
	if _, err := f.pdb.AddRequirement(requirements.Requirement{Title: "Backups restore"}, "alice"); err != nil {
		t.Fatal(err)
	}
	due := at("2026-12-07T09:00:00Z")
	for _, task := range []*pm.Task{
		{ID: 1, Title: "Weekly backup check", Description: "Restore last night's backup.", Priority: 2,
			Status: pm.TaskDone, Recurrence: "0 9 * * 1", NextRunAt: &due, Tags: []string{"ops"},
			Requirements: []int{1, 9}, MaxMinutes: 45},
		{ID: 2, Title: "Every minute", Status: pm.TaskDone, Recurrence: "*/1 * * * *"},
		{ID: 3, Title: "Odd step", Status: pm.TaskPending, Recurrence: "5/10 * * * *"},
		{ID: 4, Title: "Plain", Status: pm.TaskPending},
	} {
		if err := f.pdb.UpsertTask(task); err != nil {
			t.Fatal(err)
		}
	}
	return f, at("2026-12-12T10:00:00Z")
}

func migrate(t *testing.T, cp, pdb *statedb.DB, now time.Time) []statedb.Schedule {
	t.Helper()
	made, err := statedb.MigrateLegacyRecurrence(cp, pdb, projA, statedb.LegacyRecurrenceOptions{
		Owner: "owner@example.com", TZ: "Europe/Berlin", Now: now})
	if err != nil {
		t.Fatalf("MigrateLegacyRecurrence: %v", err)
	}
	return made
}

func TestMigrateLegacyRecurrence(t *testing.T) {
	f, now := legacyFixture(t)
	made := migrate(t, f.cp, f.pdb, now)
	if len(made) != 3 {
		t.Fatalf("made %d schedules, want one per recurring task: %+v", len(made), made)
	}
	byTask := map[int]statedb.Schedule{}
	for _, s := range made {
		byTask[s.LegacyTaskID] = s
	}

	weekly := byTask[1]
	if !weekly.Enabled || weekly.Cron != "0 9 * * 1" || weekly.TZ != "Europe/Berlin" || weekly.Owner != "owner@example.com" ||
		weekly.Overlap != schedule.OverlapSkip || weekly.Missed != schedule.MissedRunOnce ||
		weekly.Name != "Task 1: Weekly backup check" || weekly.LastInstanceTaskID != 0 || weekly.Note != "" {
		t.Errorf("task 1's schedule = %+v", weekly)
	}
	// The trigger the old reset was waiting for, so a missed one fires once.
	if !weekly.NextRunAt.Equal(at("2026-12-07T09:00:00Z")) {
		t.Errorf("NextRunAt = %s, want the task's own next trigger", weekly.NextRunAt)
	}
	tmpl := weekly.Template
	if tmpl.Title != "Weekly backup check" || tmpl.Description != "Restore last night's backup." || tmpl.Priority != 2 ||
		len(tmpl.Tags) != 1 || len(tmpl.Requirements) != 1 || tmpl.Requirements[0] != 1 || tmpl.MaxMinutes != 45 {
		t.Errorf("template = %+v (R-9 does not exist and should be left out)", tmpl)
	}
	for _, id := range []int{2, 3} {
		s := byTask[id]
		if s.Enabled || !s.NextRunAt.IsZero() || !strings.Contains(s.Note, "disabled") || s.Cron == "" {
			t.Errorf("task %d's schedule should be kept disabled with a note: %+v", id, s)
		}
	}
	if !strings.Contains(byTask[2].Note, "more often than the floor") || !strings.Contains(byTask[3].Note, "a step follows a range") {
		t.Errorf("notes: %q / %q", byTask[2].Note, byTask[3].Note)
	}

	// Every task's recurrence is cleared, and each is its schedule's first task.
	for id, s := range byTask {
		task, err := f.pdb.LoadTask(id)
		if err != nil {
			t.Fatal(err)
		}
		if task.Recurrence != "" || task.NextRunAt != nil || task.ScheduleID != s.ID || task.FireAt != nil {
			t.Errorf("task %d after the migration: recurrence %q, next %v, schedule %q", id, task.Recurrence, task.NextRunAt, task.ScheduleID)
		}
	}
	if plain, _ := f.pdb.LoadTask(4); plain.ScheduleID != "" {
		t.Errorf("a task with no recurrence was given a schedule: %q", plain.ScheduleID)
	}
	if rows := auditRows(t, f.cp, auditaction.ActionScheduleCreate); len(rows) != 3 || rows[0]["legacy_task_id"] == nil {
		t.Errorf("schedule.create rows = %v", rows)
	}

	// Once: a second pass makes nothing.
	if again := migrate(t, f.cp, f.pdb, now); len(again) != 0 {
		t.Errorf("a second pass made %d schedules", len(again))
	}
}

// TestALegacyRecurrenceWrittenBackIsClearedNotMigratedTwice: an older build
// holding the plan writes the recurrence back after the migration. The next
// pass finds the task's schedule and only clears it again.
func TestALegacyRecurrenceWrittenBackIsClearedNotMigratedTwice(t *testing.T) {
	f, now := legacyFixture(t)
	first := migrate(t, f.cp, f.pdb, now)
	task, _ := f.pdb.LoadTask(1)
	task.Recurrence = "0 9 * * 1"
	if err := f.pdb.UpsertTask(task); err != nil {
		t.Fatal(err)
	}
	if again := migrate(t, f.cp, f.pdb, now); len(again) != 0 {
		t.Fatalf("migrating a written-back recurrence made %v", again)
	}
	if task, _ = f.pdb.LoadTask(1); task.Recurrence != "" {
		t.Errorf("the written-back recurrence is still there: %q", task.Recurrence)
	}
	if all, _ := f.cp.Schedules(projA); len(all) != len(first) {
		t.Errorf("%d schedules, want %d", len(all), len(first))
	}
	// Deleting the migrated schedule is a person's decision the next pass
	// keeps: the recurrence written back after it makes no new schedule.
	for _, s := range first {
		if s.LegacyTaskID == 1 {
			if _, err := f.cp.DeleteSchedule(projA, s.ID, statedb.ScheduleChange{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	task.Recurrence = "0 9 * * 1"
	if err := f.pdb.UpsertTask(task); err != nil {
		t.Fatal(err)
	}
	if again := migrate(t, f.cp, f.pdb, now); len(again) != 0 {
		t.Errorf("a deleted migrated schedule came back: %v", again)
	}
}

// TestTwoMembersMigratingAtOnceMakeOneSchedulePerTask: the leader changed
// hands mid-pass, or the CLI ran beside the hub.
func TestTwoMembersMigratingAtOnceMakeOneSchedulePerTask(t *testing.T) {
	f, now := legacyFixture(t)
	var (
		wg    sync.WaitGroup
		start = make(chan struct{})
		mu    sync.Mutex
		made  int
	)
	for i := 0; i < 4; i++ {
		cp, pdb := openAs(t, f.cpPath).AsControlPlane(), openAs(t, f.pdbPath).AsProject()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out, err := statedb.MigrateLegacyRecurrence(cp, pdb, projA, statedb.LegacyRecurrenceOptions{TZ: "UTC", Now: now})
			if err != nil {
				t.Errorf("MigrateLegacyRecurrence: %v", err)
			}
			mu.Lock()
			made += len(out)
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()
	all, _ := f.cp.Schedules(projA)
	if made != 3 || len(all) != 3 {
		t.Fatalf("racing migrations made %d schedules (%d stored), want 3", made, len(all))
	}
	if all[0].Owner != schedule.LocalOwner {
		t.Errorf("a project with no owner's schedules belong to %q, want %q", all[0].Owner, schedule.LocalOwner)
	}
}

func TestAMigratedScheduleFiresOnceForTheMissedTrigger(t *testing.T) {
	f, now := legacyFixture(t)
	migrate(t, f.cp, f.pdb, now)
	due, err := f.cp.DueSchedules(now, 0)
	if err != nil || len(due) != 1 || due[0].LegacyTaskID != 1 {
		t.Fatalf("due after the migration: %+v, %v", due, err)
	}
	fire, err := statedb.CreateInstance(f.cp, f.pdb, projA, due[0].ID, due[0].NextRunAt, statedb.ClaimOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	// Task 1 is done, so the missed trigger runs once, as the old reset would
	// have, as a task of its own.
	if fire.Outcome != "created" || !fire.Late || fire.Task == nil || fire.Task.ID != 5 || fire.Task.Priority != 2 {
		t.Fatalf("the missed firing = %+v", fire)
	}
	if !fire.NextRunAt.Equal(at("2026-12-14T08:00:00Z")) {
		t.Errorf("then next on Monday at 09:00 in Berlin: %s", fire.NextRunAt)
	}
}

func TestAScheduleCanBeMadeFromATask(t *testing.T) {
	f := newSchedFixture(t)
	task := &pm.Task{ID: 3, Title: "Patch\x1b[31m the hosts", Description: "apt upgrade\n\tthen reboot\x00",
		Priority: -4, MaxMinutes: 99999, Tags: []string{"ops", "ops", strings.Repeat("t", 80)}, Kind: pm.KindHumanGate}
	spec := statedb.ScheduleSpecFromTask(task, []int{1})
	spec.Cron, spec.TZ = "0 3 * * *", "UTC"
	c, err := spec.Compile(schedule.Limits{})
	if err != nil {
		t.Fatalf("a spec made from a task the old code accepted does not compile: %v (%+v)", err, spec)
	}
	got := c.Spec
	if got.Name != "Task 3: Patch [31m the hosts" || got.Template.Priority != 0 || got.Template.MaxMinutes != 0 ||
		!got.Template.HumanGate || len(got.Template.Requirements) != 0 || len(got.Template.Tags) != 2 ||
		strings.ContainsRune(got.Template.Description, 0) {
		t.Errorf("spec from the task = %+v", got)
	}
	s, err := f.cp.CreateSchedule(projA, "local", spec, statedb.ScheduleChange{ProjectDB: f.pdb})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.pdb.UpsertTask(&pm.Task{ID: 3, Title: "x", Status: pm.TaskDone, Recurrence: "0 3 * * *"}); err != nil {
		t.Fatal(err)
	}
	if changed, err := f.pdb.LinkTaskToSchedule(3, s.ID, "cli"); err != nil || !changed {
		t.Fatalf("LinkTaskToSchedule = %v, %v", changed, err)
	}
	linked, _ := f.pdb.LoadTask(3)
	if linked.ScheduleID != s.ID || linked.Recurrence != "" {
		t.Errorf("linked task: %+v", linked)
	}
	// A firing's task keeps the schedule that fired it.
	fire, err := statedb.CreateInstance(f.cp, f.pdb, projA, s.ID, s.NextRunAt, statedb.ClaimOptions{Now: s.NextRunAt.Add(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.cp.CreateSchedule(projA, "local", scheduleSpec("Other", "0 4 * * *"), statedb.ScheduleChange{ProjectDB: f.pdb})
	if err != nil {
		t.Fatal(err)
	}
	if fire.Task != nil {
		if changed, err := f.pdb.LinkTaskToSchedule(fire.Task.ID, other.ID, "cli"); err != nil || changed {
			t.Errorf("relinking a firing's task = %v, %v", changed, err)
		}
	}
}
