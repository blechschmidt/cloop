package ui

import (
	"context"
	"testing"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// TestTheHubMovesRecurringTasksIntoSchedules: the leader's pass over the
// registered projects turns a task's legacy recurrence into a schedule in the
// hub's control plane — not in the project's own database, which a run of it
// can write — and clears the task, once (Task 20544).
func TestTheHubMovesRecurringTasksIntoSchedules(t *testing.T) {
	hubDir := statedbtest.Dir(t)
	proj := setupProjectDir(t, "keep the backups honest", []*pm.Task{
		{ID: 1, Title: "Restore last night's backup", Status: pm.TaskDone, Priority: 1, Recurrence: "0 9 * * 1"},
		{ID: 2, Title: "Unrelated", Status: pm.TaskPending, Priority: 2},
	})
	srv := New(hubDir, 0, "")
	srv.Projects = []string{proj}

	srv.migrateLegacyRecurrence(context.Background())

	cp, err := statedb.Open(state.DBPath(hubDir))
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	scheds, err := cp.Schedules(proj)
	if err != nil {
		t.Fatal(err)
	}
	if len(scheds) != 1 {
		t.Fatalf("the control plane holds %d schedules of the project, want 1: %+v", len(scheds), scheds)
	}
	s := scheds[0]
	if s.LegacyTaskID != 1 || !s.Enabled || s.Cron != "0 9 * * 1" || s.Owner != schedule.LocalOwner ||
		s.Template.Title != "Restore last night's backup" || s.NextRunAt.IsZero() {
		t.Errorf("schedule = %+v", s)
	}

	pdb, err := statedb.Open(state.DBPath(proj))
	if err != nil {
		t.Fatal(err)
	}
	defer pdb.Close()
	task, err := pdb.LoadTask(1)
	if err != nil {
		t.Fatal(err)
	}
	if task.Recurrence != "" || task.ScheduleID != s.ID {
		t.Errorf("task 1 after the pass: recurrence %q, schedule %q", task.Recurrence, task.ScheduleID)
	}
	// The project's own database holds no schedule.
	if own, err := pdb.Schedules(proj); err != nil || len(own) != 0 {
		t.Errorf("the project's database holds schedules: %v, %v", own, err)
	}

	srv.migrateLegacyRecurrence(context.Background())
	if again, _ := cp.Schedules(proj); len(again) != 1 {
		t.Errorf("a second pass left %d schedules", len(again))
	}
}
