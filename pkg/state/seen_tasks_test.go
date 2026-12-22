package state

import (
	"testing"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/pm"
)

// A save deletes only the tasks its process has seen (Task 20556). A run's
// plan is the one it read; a task another process stored since — a
// schedule's firing as the run started, a task added on the dashboard — is
// not one the run dropped, and its save must leave it. Save merges what it
// reads first, but a task stored between that read and the write was deleted
// by the write; SaveDirect, the orchestrator's replacePlan path, never read
// it at all. Through SaveDirect here, the path with no merge to hide it.
func TestRegression_Task20556_ASaveLeavesATaskItsProcessNeverSaw(t *testing.T) {
	dir := statedbtest.Dir(t)
	run, err := Init(dir, "goal", 0)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	run.Plan = &pm.Plan{Goal: "goal", Tasks: []*pm.Task{
		{ID: 1, Title: "Refresh the build cache", Status: pm.TaskInProgress},
	}}
	if err := run.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}

	// Another process adds task 2 while the run holds its plan of one.
	hub, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	hub.Plan.Tasks = append(hub.Plan.Tasks, &pm.Task{ID: 2, Title: "Sync the package mirror", Status: pm.TaskPending})
	if err := hub.SaveDirect(); err != nil {
		t.Fatalf("add task 2: %v", err)
	}

	// The run finishes task 1 and writes its plan without reading the store.
	run.Plan.Tasks[0].Status = pm.TaskDone
	if err := run.SaveDirect(); err != nil {
		t.Fatalf("run's save: %v", err)
	}
	after, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := after.Plan.TaskByID(2); got == nil || got.Status != pm.TaskPending {
		t.Fatalf("task 2 after the run's save = %+v; want it kept, still pending", got)
	}
	if got := after.Plan.TaskByID(1); got == nil || got.Status != pm.TaskDone {
		t.Fatalf("task 1 after the run's save = %+v; want it done", got)
	}

	// A process that has seen task 2, and removes it, still deletes it.
	after.Plan.Tasks = []*pm.Task{after.Plan.TaskByID(1)}
	if err := after.SaveDirect(); err != nil {
		t.Fatalf("remove task 2: %v", err)
	}
	final, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := final.Plan.TaskByID(2); got != nil {
		t.Fatalf("task 2 after a save that removed it = %+v; want it gone", got)
	}
}
