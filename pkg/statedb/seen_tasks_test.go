package statedb_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// A task another process stores after a writer last read the plan is one the
// writer never saw, and its save leaves the task as it is — its row, its audit
// trail, its lifecycle cursor and its attachments — instead of deleting it as
// a task the plan dropped (Task 20556). A run holding a plan of one task
// saved over the task a schedule's firing had just created, and nothing ever
// ran it.
func TestSaveLeavesATaskItsWriterNeverSaw(t *testing.T) {
	db, _ := tempDB(t)
	run := baseState()
	run.Plan = &pm.Plan{Goal: "g", Tasks: []*pm.Task{{ID: 1, Title: "Refresh the build cache", Status: pm.TaskPending}}}
	if err := db.SaveState(run); err != nil {
		t.Fatal(err)
	}

	// Another process stores task 2, already started under a run of its own,
	// with a file attached, while the run above still holds its plan of one.
	other := baseState()
	other.Plan = &pm.Plan{Goal: "g", Tasks: []*pm.Task{
		{ID: 1, Title: "Refresh the build cache", Status: pm.TaskPending},
		{ID: 2, Title: "Sync the package mirror", Status: pm.TaskInProgress, RunID: "run-other"},
	}}
	if err := db.SaveState(other); err != nil {
		t.Fatal(err)
	}
	file := statedb.AttachmentRow{ID: strings.Repeat("a", 32), TaskID: 2, Name: "mirror.list",
		MediaType: "text/plain", Size: 4}
	if err := db.AddTaskAttachment(file); err != nil {
		t.Fatal(err)
	}

	// The run finishes task 1 and saves the plan it holds, having seen task 1
	// and nothing else.
	run.Plan.Tasks[0].Status = pm.TaskDone
	run.SeenTasks = map[int]bool{1: true}
	if err := db.SaveState(run); err != nil {
		t.Fatal(err)
	}
	if got, err := db.LoadTask(1); err != nil || got.Status != pm.TaskDone {
		t.Fatalf("task 1 = %+v, %v; want the run's save in", got, err)
	}
	got, err := db.LoadTask(2)
	if err != nil || got.Title != "Sync the package mirror" || got.Status != pm.TaskInProgress {
		t.Fatalf("task 2 after a save by a writer that never saw it = %+v, %v; want it as it was", got, err)
	}
	if rows, err := db.TaskAttachments(2); err != nil || len(rows) != 1 || rows[0].ID != file.ID {
		t.Fatalf("task 2's attachments = %+v, %v; want its file kept", rows, err)
	}
	if runID, ok, err := db.TaskRunID(2); err != nil || !ok || runID != "run-other" {
		t.Fatalf("task 2's run = %q, %v, %v; want its lifecycle cursor kept", runID, ok, err)
	}
	if n := taskDeletions(t, db, 2); n != 0 {
		t.Fatalf("the audit trail records task 2 deleted %d time(s); nothing deleted it", n)
	}

	// A writer that has seen task 2 and does not carry it dropped it: it is
	// deleted, its file with it, and the trail says so.
	run.SeenTasks = map[int]bool{1: true, 2: true}
	if err := db.SaveState(run); err != nil {
		t.Fatal(err)
	}
	if _, err := db.LoadTask(2); !errors.Is(err, statedb.ErrTaskNotFound) {
		t.Fatalf("task 2 after a save that dropped it: %v; want it deleted", err)
	}
	if rows, err := db.TaskAttachments(2); err != nil || len(rows) != 0 {
		t.Fatalf("task 2's attachments after it was deleted = %+v, %v; want none", rows, err)
	}
	if n := taskDeletions(t, db, 2); n != 1 {
		t.Fatalf("the audit trail records task 2 deleted %d time(s), want once", n)
	}
}

// A writer that never read the plan — SeenTasks nil, as a state made from
// nothing — replaces the stored plan, as every save did before: a stored task
// it does not carry is deleted.
func TestSaveWithoutSeenTasksReplacesThePlan(t *testing.T) {
	db, _ := tempDB(t)
	s := baseState()
	s.Plan = &pm.Plan{Goal: "g", Tasks: []*pm.Task{{ID: 1, Title: "one", Status: pm.TaskPending}}}
	if err := db.SaveState(s); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertTask(&pm.Task{ID: 3, Title: "three", Status: pm.TaskPending}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveState(s); err != nil {
		t.Fatal(err)
	}
	if _, err := db.LoadTask(3); !errors.Is(err, statedb.ErrTaskNotFound) {
		t.Fatalf("task 3 after a save that carries no SeenTasks: %v; want it deleted", err)
	}
}

// taskDeletions counts the task.delete rows of the audit trail for task id.
func taskDeletions(t *testing.T, db *statedb.DB, id int) int {
	t.Helper()
	rows, _, err := db.ListAuditEvents(statedb.AuditFilter{EntityType: "task", EntityID: strconv.Itoa(id),
		EventType: "task.delete"})
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}
