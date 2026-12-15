package projectseed

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
)

// fableLimitSummary is what Claude Code answered seven tasks of one plan with,
// each of which the executor's cloop recorded as done (Task 20555).
const fableLimitSummary = "You've reached your Fable limit. Switch to another model to continue."

// reportedDone is a task the hub sent pending and the run reports done with
// summary.
func reportedDone(id int, title, summary string, started, finished time.Time, minutes int) TaskChange {
	return TaskChange{
		Before: &pm.Task{ID: id, Title: title, Status: pm.TaskPending},
		After: &pm.Task{ID: id, Title: title, Status: pm.TaskDone, Result: summary,
			StartedAt: ptrTime(started), CompletedAt: ptrTime(finished), ActualMinutes: minutes},
	}
}

// TestAMergeReopensTasksTheRunRecordedDoneOnARefusal replays the run behind
// Task 20555 as the hub receives it: one task finished for real, then one cut
// off after 22 minutes and two more answered in three seconds, all reported
// done on the Fable limit, and the plan reported complete. The hub must not
// take that at its word.
func TestAMergeReopensTasksTheRunRecordedDoneOnARefusal(t *testing.T) {
	now := time.Date(2026, time.December, 15, 11, 54, 41, 0, time.UTC)
	at := func(m, s int) time.Time { return time.Date(2026, time.December, 15, 11, m, s, 0, time.UTC) }
	st := &state.ProjectState{Status: "initialized", Plan: &pm.Plan{Tasks: []*pm.Task{
		{ID: 4, Title: "Write the tests", Status: pm.TaskPending},
		{ID: 8, Title: "Add the parser", Status: pm.TaskPending},
		{ID: 5, Title: "Validate the input", Status: pm.TaskPending},
		{ID: 9, Title: "Document the flags", Status: pm.TaskPending},
	}}}
	r := &Result{Format: 1, Status: "complete",
		Tasks: []TaskChange{
			reportedDone(4, "Write the tests", "Task 4 is done: the unit tests pass under the race detector.", at(8, 22), at(32, 23), 189),
			reportedDone(8, "Add the parser", fableLimitSummary, at(32, 23), at(54, 23), 22),
			reportedDone(5, "Validate the input", fableLimitSummary, at(54, 24), at(54, 26), 0),
			reportedDone(9, "Document the flags", fableLimitSummary, at(54, 26), at(54, 29), 0),
		},
		Events: []Event{
			{Timestamp: at(54, 23), Type: "task_done", TaskID: 8, Message: "Task #8 completed in 22m0s"},
			{Timestamp: at(54, 40), Type: "plan_complete", Message: "All 4 tasks complete"},
		},
	}
	rep, rec := Merge(st, r, Provenance{Sent: &SeedWork{Startable: StartableWork(st.Plan)}}, nil, now)

	if got := st.Plan.TaskByID(4); got.Status != pm.TaskDone || got.Abort != nil {
		t.Errorf("task #4 = %s with record %+v: work the run did is the run's to report", got.Status, got.Abort)
	}
	for _, id := range []int{8, 5, 9} {
		got := st.Plan.TaskByID(id)
		if got.Status != pm.TaskPending {
			t.Errorf("task #%d status = %q, want pending: the Fable limit is not the task done", id, got.Status)
		}
		if got.CompletedAt != nil || got.ActualMinutes != 0 {
			t.Errorf("task #%d still reads as finished: completed %v after %d min", id, got.CompletedAt, got.ActualMinutes)
		}
		if got.Abort == nil || got.Abort.Class != string(pm.RefusalModelLimit) || !got.Abort.Blocks() ||
			!pm.AbortAppliesTo(got.Abort, got.Result) {
			t.Errorf("task #%d record = %+v, want an uncleared model_limit bound to its summary", id, got.Abort)
		}
		if n := len(got.Annotations); n == 0 || !strings.Contains(got.Annotations[n-1].Text, "Reopened by the hub") {
			t.Errorf("task #%d carries no note saying the hub reopened it: %+v", id, got.Annotations)
		}
		if rep.Outcomes[id] != pm.TaskPending {
			t.Errorf("the report has task #%d as %q", id, rep.Outcomes[id])
		}
	}
	if want := []int{8, 5, 9}; !sameInts(rep.Reopened, want) {
		t.Errorf("reopened = %v, want %v", rep.Reopened, want)
	}

	// Not complete, and no run started into the same wall.
	if st.Status != "paused" || st.PauseReason == nil || st.PauseReason.Code != pausereason.CodeUsageCap {
		t.Fatalf("status %q (%+v), want paused for the usage cap", st.Status, st.PauseReason)
	}
	if st.PauseReason.ResumesAt != nil || st.PauseReason.AutoResumable(now.Add(7*24*time.Hour)) || rep.ResumesAtOnce {
		t.Errorf("pause %+v resumes by itself; the hub cannot see when the account is let back in", st.PauseReason)
	}
	for _, want := range []string{"Fable limit reached", "switch the project's model", "3 tasks #8, #5, #9"} {
		if !strings.Contains(st.PauseReason.Detail, want) {
			t.Errorf("pause detail %q does not say %q", st.PauseReason.Detail, want)
		}
	}
	if len(rep.NewWork) != 0 {
		t.Errorf("new work = %v: the reopened tasks are the run's, not work it never had", rep.NewWork)
	}

	// The journal keeps the run's account and adds the hub's, after it.
	if rep.Events != 2 || len(rec.Events) != 5 {
		t.Fatalf("report counts %d events, records hold %d; want the run's 2 and the hub's 3", rep.Events, len(rec.Events))
	}
	for i, id := range []int{8, 5, 9} {
		row := rec.Events[2+i]
		if row.Type != state.EventTaskAborted || row.TaskID != id || !row.Timestamp.Equal(now) {
			t.Errorf("row %d = %+v, want task #%d's task_aborted at the merge", 2+i, row, id)
		}
		var d map[string]any
		if err := json.Unmarshal([]byte(row.Details), &d); err != nil || d["abort_class"] != "model_limit" ||
			d["source"] != "hub-merge" || d["evidence"] != fableLimitSummary {
			t.Errorf("row %d details = %s (%v)", 2+i, row.Details, err)
		}
	}
	sum := rep.Summary()
	if !strings.Contains(sum, "3 tasks (#8, #5, #9) were recorded as done on a model_limit") ||
		!strings.Contains(sum, "so the hub reopened them") {
		t.Errorf("the journal row does not say which tasks were reopened and why: %s", sum)
	}
}

// TestAMergeKeepsWhatAPersonClearedOnTheHub: a record a person cleared for the
// very same summary — the work exists anyway — is the hub's verdict, and a run
// reporting the task done again does not undo it.
func TestAMergeKeepsWhatAPersonClearedOnTheHub(t *testing.T) {
	now := time.Now().UTC()
	cleared := &pm.TaskAbort{Class: "model_limit", Reason: "Fable limit reached",
		SummaryFingerprint: pm.FingerprintSummary(fableLimitSummary)}
	cleared.Clear("triage", "the work landed with the next task")
	st := &state.ProjectState{Plan: &pm.Plan{Tasks: []*pm.Task{
		{ID: 1, Title: "a", Status: pm.TaskPending, Abort: cleared},
	}}}
	before := &pm.Task{ID: 1, Title: "a", Status: pm.TaskPending, Abort: cleared}
	after := &pm.Task{ID: 1, Title: "a", Status: pm.TaskDone, Result: fableLimitSummary, Abort: cleared}
	rep, _ := Merge(st, &Result{Format: 1, Status: "complete", Tasks: []TaskChange{{Before: before, After: after}}},
		Provenance{}, nil, now)
	if got := st.Plan.Tasks[0]; got.Status != pm.TaskDone || got.Abort == nil || !got.Abort.Cleared {
		t.Errorf("task = %s with %+v, want it done with the clearance standing", got.Status, got.Abort)
	}
	if len(rep.Reopened) != 0 || st.Status != "complete" {
		t.Errorf("reopened %v, status %q; want nothing reopened and the plan complete", rep.Reopened, st.Status)
	}
}

// TestAMergeJudgesTasksTheRunCreated: a task an evolve round on the executor
// created and then ran into the wall is not done either.
func TestAMergeJudgesTasksTheRunCreated(t *testing.T) {
	now := time.Now().UTC()
	st := &state.ProjectState{Plan: &pm.Plan{Tasks: []*pm.Task{{ID: 1, Title: "a", Status: pm.TaskDone, Result: "did a"}}}}
	createdDone := &pm.Task{ID: 2, Title: "follow-up", Status: pm.TaskDone, Result: fableLimitSummary,
		StartedAt: ptrTime(now.Add(-3 * time.Second)), CompletedAt: ptrTime(now)}
	rep, _ := Merge(st, &Result{Format: 1, Status: "complete", Tasks: []TaskChange{{After: createdDone}}}, Provenance{}, nil, now)
	got := st.Plan.TaskByID(2)
	if got == nil || got.Status != pm.TaskPending || got.Abort == nil {
		t.Fatalf("created task = %+v, want it added pending with a record", got)
	}
	if !sameInts(rep.Reopened, []int{2}) || !sameInts(rep.Added, []int{2}) {
		t.Errorf("reopened %v, added %v; want [2] and [2]", rep.Reopened, rep.Added)
	}
}

// TestAMergePausesForTheWallAPersonMustClear: a wall that does not lift by
// itself outranks one that does, and is no usage cap.
func TestAMergePausesForTheWallAPersonMustClear(t *testing.T) {
	now := time.Now().UTC()
	st := &state.ProjectState{Plan: &pm.Plan{Tasks: []*pm.Task{
		{ID: 1, Title: "a", Status: pm.TaskPending},
		{ID: 2, Title: "b", Status: pm.TaskPending},
	}}}
	rep, _ := Merge(st, &Result{Format: 1, Status: "complete", Tasks: []TaskChange{
		reportedDone(1, "a", fableLimitSummary, now.Add(-time.Minute), now, 1),
		reportedDone(2, "b", "You're out of usage credits. Switch to another model to continue.", now, now, 0),
	}}, Provenance{}, nil, now)
	if len(rep.Reopened) != 2 {
		t.Fatalf("reopened %v, want both", rep.Reopened)
	}
	if st.PauseReason == nil || st.PauseReason.Code != pausereason.CodeAbort ||
		!strings.Contains(st.PauseReason.Detail, "usage credits are used up") {
		t.Errorf("pause %+v, want an abort naming the spent credits", st.PauseReason)
	}
}

// TestAMergeLeavesAStoppedRunStopped: the hub was asked to stop the run, a
// person's decision, and the reopened tasks do not turn that into a cap.
func TestAMergeLeavesAStoppedRunStopped(t *testing.T) {
	now := time.Now().UTC()
	st := &state.ProjectState{Plan: &pm.Plan{Tasks: []*pm.Task{{ID: 1, Title: "a", Status: pm.TaskPending}}}}
	r := &Result{Format: 1, Status: "complete", Tasks: []TaskChange{reportedDone(1, "a", fableLimitSummary, now, now, 0)}}
	rep, _ := merge(st, r, Provenance{}, nil, now, mergeOptions{stopRequested: true})
	if !sameInts(rep.Reopened, []int{1}) || st.Plan.Tasks[0].Status != pm.TaskPending {
		t.Fatalf("reopened %v, task %s; want #1 reopened", rep.Reopened, st.Plan.Tasks[0].Status)
	}
	if st.PauseReason != nil && st.PauseReason.Code == pausereason.CodeUsageCap {
		t.Errorf("pause %+v: a stopped run stays the person's stop", st.PauseReason)
	}
}

// TestAProgressReportReopensButDecidesNoStatus: a report from a live run is
// rendered with the same judgement, and says nothing about how the run ends.
func TestAProgressReportReopensButDecidesNoStatus(t *testing.T) {
	now := time.Now().UTC()
	st := &state.ProjectState{Status: "running", Plan: &pm.Plan{Tasks: []*pm.Task{{ID: 1, Title: "a", Status: pm.TaskPending}}}}
	rep, _ := Merge(st, &Result{Format: 1, Interim: true, Tasks: []TaskChange{reportedDone(1, "a", fableLimitSummary, now, now, 0)}},
		Provenance{}, nil, now)
	if !sameInts(rep.Reopened, []int{1}) || st.Plan.Tasks[0].Status != pm.TaskPending {
		t.Errorf("reopened %v, task %s; want #1 shown pending", rep.Reopened, st.Plan.Tasks[0].Status)
	}
	if st.Status != "running" {
		t.Errorf("status %q: a progress report decides no status", st.Status)
	}
}

func sameInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
