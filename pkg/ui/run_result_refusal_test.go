package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/projectseed"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
)

// TestRunEndedReopensATaskAnOlderExecutorRecordedDoneOnALimit is Task 20555 as
// the hub met it: a device's sandbox ran a cloop that did not know Claude
// Code's Fable-limit message, recorded the task as done on it and the plan as
// complete. The hub settles the run with the refusals it knows: the task is
// pending again, the project is paused for the limit, and no run is started
// into it.
func TestRunEndedReopensATaskAnOlderExecutorRecordedDoneOnALimit(t *testing.T) {
	dir := remoteProject(t)
	title := "Create a file named hello which contains the string world"
	const fable = "You've reached your Fable limit. Switch to another model to continue."
	done := finishedTask(title, pm.TaskDone)
	done.After.Result = fable
	ex := &resultExecutor{
		stubExecutor: stubExecutor{status: executor.Status{State: executor.StateExited}},
		id:           "dev-7Hq2", returns: true,
		result: executor.ProjectResult{Data: gzResult(t, projectseed.Result{
			Format: 1, Status: "complete", Tasks: []projectseed.TaskChange{done},
			Events: []projectseed.Event{{Timestamp: time.Now().UTC(), Type: "task_done", TaskID: 1, Message: "Task #1 completed in 3s"}},
		})},
	}
	rememberSeededDispatch(ex, "h1", projectseed.Provenance{
		ExecutorID: ex.id, ExecutorKind: executor.KindRemoteAgent, Isolation: "remote", RunID: "run_f", Identity: "local",
	})

	(&Server{WorkDir: dir}).runEnded(dir, ex, "h1")

	st, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	task := st.Plan.TaskByID(1)
	if task.Status != pm.TaskPending {
		t.Fatalf("task 1 is %q after the executor recorded it done on the Fable limit", task.Status)
	}
	if task.Abort == nil || task.Abort.Class != string(pm.RefusalModelLimit) || task.CompletedAt != nil {
		t.Errorf("task 1 = record %+v, completed %v; want a model_limit record and no completion", task.Abort, task.CompletedAt)
	}
	if st.Status != "paused" || !st.PausedFor(pausereason.CodeUsageCap) ||
		!strings.Contains(st.PauseReason.Detail, "Fable limit reached") {
		t.Fatalf("project = %q (%+v), want paused for the Fable limit", st.Status, st.PauseReason)
	}
	if st.PauseReason.ResumedAtOnce() || st.PauseReason.AutoResumable(time.Now().Add(30*24*time.Hour)) {
		t.Errorf("pause %+v would start a run into the same limit", st.PauseReason)
	}

	rows := projectResultEvents(t, dir)
	if len(rows) != 1 || !strings.Contains(rows[0].Message, "so the hub reopened it") {
		t.Fatalf("journal = %+v, want the project_result row to say the task was reopened", rows)
	}
	all, _, err := state.ListEvents(dir, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var reopened bool
	for _, r := range all {
		if r.Type == state.EventTaskAborted && r.TaskID == 1 && strings.Contains(r.Details, `"source":"hub-merge"`) {
			reopened = true
		}
	}
	if !reopened {
		t.Errorf("no task_aborted row from the hub's merge in %+v", all)
	}
}
