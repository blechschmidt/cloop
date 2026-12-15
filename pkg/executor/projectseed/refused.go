package projectseed

// refused.go: a task the run came back with as done whose summary is a
// provider or harness refusal (Task 20555).
//
// The run decides a task's outcome with the cloop its executor runs, which is
// often older than the hub: an enrolled device's sandbox runs the image it
// pulled, and a release image moves only on a release. A refusal worded in a
// way that build does not know passes its classifier as an answer like any
// other, and the task is recorded as done. That is how seven tasks of one plan
// were recorded as done on "You've reached your Fable limit. Switch to another
// model to continue." — six of them three seconds apart — and the plan as
// complete, with none of their work done.
//
// The hub reads the outcome with the classifier its own build carries, the one
// the orchestrator uses (pm.ClassifyRefusal), and what it recognises it treats
// as the orchestrator's ledger sweep would on the next run: the task goes back
// to pending, carrying the record of what its summary is. Only a done task is
// judged, only on a recognised refusal, and a record a person cleared for the
// same summary on the hub stands, as the sweep's does.
//
// The project then pauses for the wall itself rather than settling as complete
// or starting a run for work added while this one was out: a run started now
// would meet the same wall. The pause carries no resume time — the hub cannot
// read the usage of the account the run used — so a person resumes it,
// typically after switching the project's model.

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// reopenRefused returns t to pending when it is recorded as done on a refusal,
// and returns the record of what its summary is. It returns nil, and leaves t
// as it is, for any other task.
func reopenRefused(t *pm.Task, now time.Time) *pm.TaskAbort {
	rec, _ := pm.StoredRefusal(t, now)
	if !rec.Blocks() {
		// Work, or a refusal a person cleared on the hub for this very
		// summary: the work exists anyway.
		return nil
	}
	t.Abort = rec
	t.Status = pm.TaskPending
	// A run that produced nothing has no completion instant and no elapsed
	// work; leaving these set would render the task as a finished one.
	t.CompletedAt = nil
	t.ActualMinutes = 0
	pm.AddAnnotation(t, "cloop", fmt.Sprintf(
		"Reopened by the hub: the run on the executor recorded this task as done, but its summary is a %s (%s), "+
			"not a description of work. The executor's cloop does not recognise that message. Reset to pending.",
		rec.Class, rec.Reason))
	return rec
}

// noteReopened records a task the merge reopened.
func (m *MergeReport) noteReopened(id int, rec *pm.TaskAbort) {
	m.Reopened = append(m.Reopened, id)
	m.refused = append(m.refused, rec)
}

// reopenedEvent is the journal row for a task the hub reopened, beside the
// run's own row saying it completed.
func reopenedEvent(t *pm.Task, rec *pm.TaskAbort, now time.Time) statedb.EventRow {
	details, _ := json.Marshal(map[string]any{
		"abort_class": rec.Class,
		"reason":      rec.Reason,
		"evidence":    rec.Evidence,
		"source":      "hub-merge",
	})
	return statedb.EventRow{
		Timestamp: now,
		Type:      state.EventTaskAborted,
		TaskID:    t.ID,
		TaskTitle: truncate(t.Title, maxTitleBytes),
		Step:      statedb.NoStep,
		Message: truncate(fmt.Sprintf("Task #%d reopened by the hub (%s): %s — the executor recorded it as done on that message",
			t.ID, rec.Class, rec.Reason), maxEventMessageBytes),
		Details: string(details),
	}
}

// reopenedSentence says, in the merge's journal row, which tasks were reopened
// and why.
func reopenedSentence(ids []int, first *pm.TaskAbort) string {
	were := "was"
	if len(ids) > 1 {
		were = "were"
	}
	return fmt.Sprintf("%s (%s) %s recorded as done on a %s (%s), not on work, so the hub reopened %s: "+
		"the executor's cloop does not recognise that message.",
		plural(len(ids), "task", "tasks"), taskRefs(ids, len(ids)), were, first.Class, first.Reason, them(len(ids)))
}

// them is "it" for one and "them" for any other count.
func them(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// refusalPause is the pause a merge that reopened tasks leaves the project in:
// the wall the run hit, which a run started now would hit again. A wall that
// needs a person — a quota, a credential, a harness that would not start —
// outranks one that lifts by itself, whichever task met it first. Neither
// carries a resume time: the hub cannot see when the account the run used is
// let back in.
func (m *MergeReport) refusalPause() (pausereason.Reason, bool) {
	if len(m.refused) == 0 {
		return pausereason.Reason{}, false
	}
	pick := m.refused[0]
	for _, r := range m.refused {
		if !liftsByItself(r.Class) {
			pick = r
			break
		}
	}
	code := pausereason.CodeAbort
	if liftsByItself(pick.Class) {
		code = pausereason.CodeUsageCap
	}
	they := "it is"
	if len(m.Reopened) > 1 {
		they = "they are"
	}
	detail := fmt.Sprintf("%s. The run on the executor recorded %s %s as done on it; %s pending again.",
		pick.Reason, plural(len(m.Reopened), "task", "tasks"), taskRefs(m.Reopened, maxRefsInDetail), they)
	return pausereason.New(code, clip(detail, maxPauseDetailBytes)), true
}

// liftsByItself reports whether a refusal class is a window that reopens on
// its own: a usage limit, or a model's own limit.
func liftsByItself(class string) bool {
	return class == string(pm.RefusalUsageLimit) || class == string(pm.RefusalModelLimit)
}
