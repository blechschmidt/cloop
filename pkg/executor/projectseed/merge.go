package projectseed

// merge.go is the hub's half of the return (Task 20339): folding what a run on
// another machine changed into the copy of the project the dashboard renders.
//
// The same merge serves a run's progress reports (Task 50), which carry the
// plan and nothing else and are marked Interim: rendered over the hub's copy
// while the run is live, merged for real only when a run ends without ever
// reporting its outcome. Such a document says nothing about how the run ended,
// and mergeStatus ignores the status in it for that reason.
//
// The hub's copy is the authority. A Result is a report, from the least trusted
// party in the system, about work done out of the hub's sight — and the hub's
// copy may have moved on while the run was out: an operator can reset a task,
// delete one, or add new work at any time. So a merge takes the run's word only
// where the run is the one that knows, and only where the hub has not since
// said otherwise:
//
//   - A task's *outcome* — status, summary, timings, counters, the notes the
//     orchestrator attached — is the run's to report, because the run produced
//     it. It is taken as a unit, and only while the hub's outcome for that task
//     is still the one it sent. A task the operator reset, skipped or finished
//     by hand in the meantime keeps the operator's outcome; the later human
//     decision wins, and the report says so.
//   - Everything else about a task the hub already has — its title,
//     description, priority, dependencies, condition, schedule, approval — is
//     the hub's, and is never read from a result.
//   - A task deleted on the hub while the run was out stays deleted. One whose
//     ID now names a different task is left alone: the hub reuses IDs, so an ID
//     alone does not say "the same task", and applying a finished outcome to a
//     task that never ran is the worst mistake available here.
//   - A task the run created is added — renumbered if the hub has since given
//     its ID to a task of its own — carrying only what a plan entry needs.
//     Nothing that executes (a condition is a shell command), schedules
//     (recurrence), authorises (approval) or links out survives the trip.
//   - Where the run executed is the hub's to say. Tasks the run started are
//     stamped with the executor the hub dispatched to; the device's own record
//     is not consulted.
//   - Spend is billed to whoever the hub billed the dispatch to, and priced
//     from the hub's own table where it knows the model.
//   - A run that reached the end of the plan it was sent says nothing about
//     work the hub's plan gained while it was out. That work is carried on
//     with: the project is paused work_added, and the hub starts a run for it
//     (newwork.go).
//   - A task the run reports done whose summary is a provider or harness
//     refusal — a usage limit, a model's limit, a quota — is not done, whatever
//     the run's cloop concluded (refused.go). An executor runs the build it
//     has, which may not know a wording the hub does: one recorded seven tasks
//     done on "You've reached your Fable limit" (Task 20555). The hub reopens
//     such a task and pauses the project for the wall it hit.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/attachments"
	"github.com/blechschmidt/cloop/pkg/cost"
	"github.com/blechschmidt/cloop/pkg/knowledgerun"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/requirements"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Field ceilings applied on the hub, whatever the device claims to have
// applied on its side.
const (
	maxTitleBytes       = 1 << 10
	maxDescriptionBytes = 64 << 10
	maxResultTextBytes  = 64 << 10
	maxDiagnosisBytes   = 16 << 10
	maxAnnotationBytes  = 4 << 10
	// maxAnnotationsAdded bounds how many notes one run may attach to one task.
	maxAnnotationsAdded = 50
	maxTags             = 20
	maxTagBytes         = 64
	maxCommandBytes     = 512
	maxCommands         = 20
	maxPauseDetailBytes = 1 << 10
	// maxTokenDelta bounds what one run may add to a project's token totals.
	// Far beyond any real run; there so a hostile report cannot overflow them.
	//
	// No larger than math.MaxInt, so that it is an int on every platform the
	// release builds for. 1<<40 alone is not one on 32-bit linux/arm, and the
	// v0.0.3 release build failed there on exactly this constant: CI compiles
	// only for 64-bit targets, so nothing had caught it (Task 20344).
	maxTokenDelta = min(1<<40, math.MaxInt)
)

// eventTypePattern is what a journal event type looks like. Anything else is
// dropped rather than written: the dashboard switches on these.
var eventTypePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Provenance is what the hub knows about a dispatch and the device does not get
// a say in.
type Provenance struct {
	// ExecutorID, ExecutorKind and Isolation are where the hub sent the run.
	ExecutorID   string
	ExecutorKind string
	Isolation    string
	// RunID is the execution id the hub minted for the dispatch; it joins the
	// tasks to the lease rows the broker wrote.
	RunID string
	// Identity is who the run's spend is billed to.
	Identity string

	// The image the run's sandbox ran, as the hub dispatched it (Task 20457):
	// RequestedImage what the project's sandbox spec named, PinnedImage the
	// reference the executor started — the digest a tag resolved to —
	// ImageProvenance and VerifiedDigest the check of one of cloop's own
	// images. With SpecHash, SetupHash and LeaseIDs they are what the hub
	// writes on the task.dispatch row of every task the run dispatched: the
	// executor's own row is written into its copy of the project, which never
	// comes back.
	RequestedImage  string   `json:",omitempty"`
	PinnedImage     string   `json:",omitempty"`
	ImageProvenance string   `json:",omitempty"`
	VerifiedDigest  string   `json:",omitempty"`
	SpecHash        string   `json:",omitempty"`
	SetupHash       string   `json:",omitempty"`
	LeaseIDs        []string `json:",omitempty"`
	// ReadOnlyProjects are the other projects the run was given to read
	// (Task 20501), written on each task.dispatch row with the rest.
	ReadOnlyProjects []string `json:",omitempty"`

	// Sent is what the plan the run was sent held for it to start (Task
	// 20516), recorded as the hub built the seed. When the run comes back at
	// the end of that plan, a task the hub's plan holds for a run to start
	// that is not among these is work the run could not have started — added
	// or reset on the hub while it was out — and the hub starts a run for it.
	// Nil for a dispatch recorded by a build that predates it.
	Sent *SeedWork `json:",omitempty"`
	// Pooled says the run was given to an executor pool's runner (Task
	// 20482). Such a project's runs are queued for a runner only when a
	// person starts them, so work found when the run comes back waits for
	// that person (Task 20516).
	Pooled bool `json:",omitempty"`
	// ExecutorPool and ExecutorRunner name that pool and that runner, whose
	// ExecutorID says nothing to a person (Task 20486). The hub's own tasks
	// have the names joined in as they are read; a task merged into a view of
	// the run while it is going is not read again, and has them from here.
	// Empty for a run on no pool, and in a dispatch recorded by a build that
	// predates them.
	ExecutorPool   string `json:",omitempty"`
	ExecutorRunner string `json:",omitempty"`
	// Restarts is how many times in a row the hub has started the run again
	// because its agent was restarted under it, without a task being finished
	// in between (Task 57): 0 for a run a person started. It is what stops the
	// hub from restarting a run that takes its agent down every time.
	Restarts int `json:",omitempty"`
	// Pushes reports that the run's device pushes the run's commits when it
	// ends (executors.write_back: push, Task 20390). A run that ends with its
	// agent does not get to that, and its commits are on the device only (Task
	// 57).
	Pushes bool `json:",omitempty"`
}

// MergeReport says what folding a Result into the hub's project did.
type MergeReport struct {
	// Updated are the tasks whose outcome was taken from the run, and
	// Outcomes their status afterwards, by ID.
	Updated  []int
	Outcomes map[int]pm.TaskStatus
	// Added are the tasks the run created, as numbered on the hub.
	Added []int
	// Finished counts the tasks, sent or created, that came back with an
	// outcome they did not have when they went out: what the run got done. A
	// run that ended with its agent is started again as long as there was some
	// (Task 57).
	Finished int
	// Ended reports that the run's own account of the project says it had come
	// to an end by itself: complete, failed, or paused for a reason of its own.
	// A run that says it was going, or that it was interrupted, was cut off, and
	// so was one that left only a progress report (Task 57).
	Ended bool
	// Renumbered maps a created task's ID on the device to the one it was
	// given here, for the tasks whose ID the hub had already used.
	Renumbered map[int]int
	// Kept are changes the hub declined, one sentence each.
	Kept []string
	// StatusFrom and StatusTo record the project status change, if any.
	StatusFrom, StatusTo string
	// Steps, Events and Costs count what was recorded.
	Steps, Events, Costs int
	// Omitted is what the device said it left out.
	Omitted []string
	// Interim records that what was merged was a progress report rather than
	// the run's outcome (Task 50): the plan as the run last reported it,
	// merged because the run ended without ever reporting an outcome.
	Interim bool
	// Unreviewed are tasks that came back done without a review although the
	// project's review gate is on (Task 20357): the device's cloop predates
	// the gate, so it ran them — and published their work — unreviewed.
	Unreviewed []int
	// Reopened are the tasks the run reported done whose summary is a
	// provider or harness refusal (Task 20555), by the hub's numbering: they
	// are pending again, each with the record of what its summary is, and
	// refused holds those records in the same order.
	Reopened []int
	refused  []*pm.TaskAbort
	// Attached counts the run's files stored on the hub (Task 20428),
	// LeftBehind names, one sentence each, the ones recorded without their
	// bytes — left in the executor's workspace, or refused here — and
	// NotRecorded the ones the hub has no task for.
	Attached    int
	LeftBehind  []string
	NotRecorded []string
	// Delivered counts the run's files the hub had already attached while
	// the run went on (Task 20513): sent over the run's session as each
	// attempt ended, and found here under the id the run gave them.
	Delivered int

	// Dispatched are the tasks the run started, by the hub's numbering: the
	// ones it took out of the state the seed sent them in, and those it
	// created and began. The hub records a task.dispatch row for each (Task
	// 20457).
	Dispatched []int

	// runTasks are the hub's ids of the tasks the run worked on: those it
	// changed that the hub still holds under the title they were sent with,
	// and those it created. Only they take the run's attachments.
	runTasks map[int]bool

	// RequirementChecks counts the requirement checks the hub recorded from
	// the requirements gate's verdicts the run brought back (Task 20461).
	RequirementChecks int
	// gateChecks are those verdicts, by the hub's task id, for Apply to
	// record as the project's requirement checks.
	gateChecks []gateCheck

	// NewWork are the tasks the hub's plan holds for a run to start that the
	// run could not have started — added or reset on the hub while it was out
	// — when it came back at the end of the plan it was sent (Task 20516).
	// The project is paused work_added, and the hub starts a run for them,
	// unless HeldBy names why it does not.
	NewWork []int
	// HeldBy is why the hub does not start a run for NewWork: the run was
	// asked to stop, or the project runs on an executor pool. Empty when it
	// does.
	HeldBy HeldBy
	// ResumesAtOnce says the merge left the project paused for a reason the
	// hub restarts at once (pausereason.Reason.ResumedAtOnce): work added while
	// the run was out, or a readers change the run stopped for. It is this
	// run's account, which is what decides whether the run that ended is
	// followed by another; the pause stored before the run says nothing about
	// how the run ended.
	ResumesAtOnce bool
	// reported are the hub's ids of the tasks the run reported on as tasks it
	// was sent, whatever became of the report: none of them is work the run
	// could not have seen.
	reported map[int]bool
	// PauseChanged records that the project's pause reason changed while its
	// status did not: paused before the merge and paused after it, for
	// another reason. The status alone would not say the project changed.
	PauseChanged bool
	// PausedFor is the reason the merge left the project paused for, when it
	// paused it or changed why it is paused, as the journal row names it.
	// Empty when NewWork says why.
	PausedFor string
}

// gateCheck is one requirements gate verdict a run reached on a task.
type gateCheck struct {
	taskID int
	check  *pm.TaskRequirementsCheck
}

// Changed reports whether the merge altered the hub's project at all.
func (m MergeReport) Changed() bool {
	return len(m.Updated) > 0 || len(m.Added) > 0 || m.StatusTo != "" || m.PauseChanged ||
		m.Steps > 0 || m.Events > 0 || m.Costs > 0 || m.Attached > 0 || len(m.LeftBehind) > 0
}

// markRunTask records that the hub task id is one the run worked on.
func (m *MergeReport) markRunTask(id int) {
	if m.runTasks == nil {
		m.runTasks = map[int]bool{}
	}
	m.runTasks[id] = true
}

// Summary renders the report as one journal message.
func (m MergeReport) Summary() string {
	var parts []string
	if len(m.Updated) > 0 {
		ids := append([]int(nil), m.Updated...)
		sort.Ints(ids)
		var each []string
		for _, id := range ids {
			each = append(each, fmt.Sprintf("#%d %s", id, m.Outcomes[id]))
		}
		parts = append(parts, fmt.Sprintf("updated %s", plural(len(ids), "task", "tasks")+" ("+strings.Join(each, ", ")+")"))
	}
	if len(m.Added) > 0 {
		var each []string
		for _, id := range m.Added {
			each = append(each, fmt.Sprintf("#%d", id))
		}
		parts = append(parts, fmt.Sprintf("added %s (%s)", plural(len(m.Added), "task", "tasks"), strings.Join(each, ", ")))
	}
	var recorded []string
	if m.Steps > 0 {
		recorded = append(recorded, plural(m.Steps, "step", "steps"))
	}
	if m.Events > 0 {
		recorded = append(recorded, plural(m.Events, "journal event", "journal events"))
	}
	if m.Costs > 0 {
		recorded = append(recorded, plural(m.Costs, "cost row", "cost rows"))
	}
	if m.Attached > 0 {
		recorded = append(recorded, plural(m.Attached, "attached file", "attached files"))
	}
	if m.Delivered > 0 {
		recorded = append(recorded, plural(m.Delivered, "file", "files")+" it had already sent while it ran")
	}
	if m.RequirementChecks > 0 {
		recorded = append(recorded, plural(m.RequirementChecks, "requirement check", "requirement checks"))
	}
	if len(recorded) > 0 {
		parts = append(parts, "recorded "+strings.Join(recorded, ", "))
	}
	if m.StatusTo != "" {
		from := m.StatusFrom
		if from == "" {
			from = "unset"
		}
		change := fmt.Sprintf("project status %s → %s", from, m.StatusTo)
		if m.PausedFor != "" {
			change += " (" + m.PausedFor + ")"
		}
		parts = append(parts, change)
	} else if m.PauseChanged && m.PausedFor != "" {
		parts = append(parts, "project paused: "+m.PausedFor)
	}
	if len(m.NewWork) > 0 {
		// Every task, not the badge's first few: this row is where a person
		// looks for which ones (Task 20516).
		them := "it"
		if len(m.NewWork) > 1 {
			them = "them"
		}
		added := fmt.Sprintf("%s added or reset here while the run was out (%s)",
			plural(len(m.NewWork), "task was", "tasks were"), taskRefs(m.NewWork, len(m.NewWork)))
		switch m.HeldBy {
		case HeldByStop:
			added += ", and the run was asked to stop, so the hub does not start another for " + them
		case HeldByPool:
			added += "; the project runs on an executor pool, so press Run to queue a run for " + them
		default:
			added += ", so the hub starts another run for " + them
		}
		parts = append(parts, added)
	}
	msg := "The run's results came back from the executor"
	if m.Interim {
		// A progress report, merged because the run ended without ever
		// reporting an outcome (Task 50).
		msg = "The run's plan came back as it last reported it while running"
	}
	switch {
	case len(parts) > 0:
		msg += ": " + strings.Join(parts, "; ")
	case m.Interim:
		msg = "The run's last report of its plan while running changed nothing here"
	default:
		msg = "The run came back from the executor without changing the project"
	}
	msg += "."
	if len(m.Kept) > 0 {
		msg += " Kept the hub's version where it had changed while the run was out: " + strings.Join(m.Kept, " ")
	}
	if len(m.Omitted) > 0 {
		msg += " The executor left out: " + strings.Join(m.Omitted, "; ") + "."
	}
	if len(m.LeftBehind) > 0 {
		msg += " Attachments recorded without their file: " + strings.Join(m.LeftBehind, "; ") + "."
	}
	if len(m.NotRecorded) > 0 {
		msg += " Attachments not recorded: " + strings.Join(m.NotRecorded, "; ") + "."
	}
	if len(m.Reopened) > 0 {
		msg += " " + reopenedSentence(m.Reopened, m.refused[0])
	}
	if len(m.Unreviewed) > 0 {
		var each []string
		for _, id := range m.Unreviewed {
			each = append(each, fmt.Sprintf("#%d", id))
		}
		msg += " The review gate is on, but " + plural(len(each), "task", "tasks") + " (" + strings.Join(each, ", ") +
			") came back done without a review: the executor's cloop predates the gate, so their work was not reviewed " +
			"before it was pushed. Upgrade cloop on the executor."
	}
	return msg
}

// Records are what a merge produced for the tables beside the plan.
type Records struct {
	Steps  []state.StepResult
	Events []statedb.EventRow
	Costs  []cost.LedgerEntry
}

// Merge folds r into st, the hub's copy of the project, and returns what it did
// together with the steps, events and cost rows to record. It performs no I/O;
// Apply is the caller that loads, merges and saves.
//
// scrub, when non-nil, is applied to every free-text field taken from r — the
// hub redacts what it leased to the run rather than trusting the device to have
// done it.
func Merge(st *state.ProjectState, r *Result, prov Provenance, scrub func(string) string, now time.Time) (MergeReport, Records) {
	return merge(st, r, prov, scrub, now, mergeOptions{})
}

// mergeOptions are what the hub knows about how the run ended, beside the
// record of its dispatch.
type mergeOptions struct {
	// stopRequested: the hub was asked to stop the run. A run that finished
	// before the stop reached it is not followed by another (Task 20516).
	stopRequested bool
}

func merge(st *state.ProjectState, r *Result, prov Provenance, scrub func(string) string, now time.Time,
	opt mergeOptions) (MergeReport, Records) {
	if scrub == nil {
		scrub = func(s string) string { return s }
	}
	rep := MergeReport{
		Outcomes: map[int]pm.TaskStatus{},
		Omitted:  append([]string(nil), r.Omitted...),
		Interim:  r.Interim,
	}
	var rec Records
	if st.Plan == nil {
		st.Plan = &pm.Plan{Goal: st.Goal}
	}

	byID := make(map[int]*pm.Task, len(st.Plan.Tasks))
	maxID := 0
	for _, t := range st.Plan.Tasks {
		if t == nil {
			continue
		}
		byID[t.ID] = t
		if t.ID > maxID {
			maxID = t.ID
		}
	}

	// The hub's own journal rows for tasks it reopened, written after the
	// run's, whose account of the same tasks they correct.
	var reopenedRows []statedb.EventRow

	// Tasks the hub sent.
	for _, tc := range r.Tasks {
		if tc.Before == nil || tc.After == nil {
			continue
		}
		after := keepUnstoredVerdict(tc.Before, tc.After)
		id := after.ID
		if rep.reported == nil {
			rep.reported = map[int]bool{}
		}
		rep.reported[id] = true
		h := byID[id]
		switch {
		case h == nil:
			if outcomeChanged(tc.Before, after) {
				rep.Kept = append(rep.Kept, fmt.Sprintf("task #%d was deleted on the hub, so the run's outcome for it (%s) was not restored.",
					id, statusWord(after.Status)))
			}
			continue
		case h.Title != tc.Before.Title:
			if outcomeChanged(tc.Before, after) {
				rep.Kept = append(rep.Kept, fmt.Sprintf("task #%d is now %q on the hub, not the %q the run worked on, so the run's outcome (%s) was not applied to it.",
					id, clip(h.Title, 80), clip(tc.Before.Title, 80), statusWord(after.Status)))
			}
			continue
		}
		rep.markRunTask(id)
		if !outcomeChanged(tc.Before, after) {
			// The run touched the task without changing its outcome — a note
			// added, say. Notes are history, and history is kept.
			if appendAnnotations(h, tc.Before, after, scrub) {
				rep.Updated = append(rep.Updated, id)
				rep.Outcomes[id] = h.Status
			}
			continue
		}
		if !sameOutcome(h, tc.Before) {
			rep.Kept = append(rep.Kept, fmt.Sprintf("task #%d was set to %s on the hub while the run was out; the run reported %s.",
				id, statusWord(h.Status), statusWord(after.Status)))
			continue
		}
		if !validStatus(after.Status) {
			rep.Kept = append(rep.Kept, fmt.Sprintf("task #%d came back with an unknown status %q.", id, clip(string(after.Status), 32)))
			continue
		}
		// A human review gate is opened by a person, never by a run (Task
		// 20477). The one outcome a run may report for one is passing a gate
		// the hub's copy says was approved. Anything else is a device whose
		// cloop predates gates and ran this one as a task, or a device
		// reporting a review that never happened.
		if !h.IsWork() && !(h.Approved && after.Status == pm.TaskDone) {
			rep.Kept = append(rep.Kept, fmt.Sprintf("task #%d is a human review gate, which only a person opens: "+
				"the run reported it %s, and it was left %s.", id, statusWord(after.Status), statusWord(h.Status)))
			continue
		}
		startedByRun := !sameTime(tc.Before.StartedAt, after.StartedAt) || tc.Before.Status != after.Status
		// A requirements gate verdict the run reached is recorded as the
		// project's requirement checks too (Task 20461), once.
		if c := after.RequirementsCheck; c != nil && c.RunID != "" &&
			(tc.Before.RequirementsCheck == nil || tc.Before.RequirementsCheck.RunID != c.RunID) {
			rep.gateChecks = append(rep.gateChecks, gateCheck{taskID: id, check: sanitizeRequirementsCheck(c, scrub)})
		}
		applyOutcome(h, after, scrub)
		appendAnnotations(h, tc.Before, after, scrub)
		if ab := reopenRefused(h, now); ab != nil {
			rep.noteReopened(id, ab)
			reopenedRows = append(reopenedRows, reopenedEvent(h, ab, now))
		}
		if startedByRun {
			stamp(h, prov)
			rep.Dispatched = append(rep.Dispatched, id)
		}
		if hasOutcome(h.Status) && !hasOutcome(tc.Before.Status) {
			rep.Finished++
		}
		// A project with the review gate on expects every task that finished
		// to carry a verdict. A device whose cloop predates the gate ignores
		// the setting and runs the task unreviewed — its pushes included — so
		// the task says so rather than reading as if it had been reviewed.
		if st.ReviewGate.Active() && startedByRun && h.Status == pm.TaskDone && h.Review == nil {
			pm.AddAnnotation(h, "cloop", "Review gate: this task came back done from the executor without a review. "+
				"The executor's cloop predates the review gate, so the task's work was not reviewed before it was "+
				"pushed. Upgrade cloop on the executor.")
			rep.Unreviewed = append(rep.Unreviewed, id)
		}
		rep.Updated = append(rep.Updated, id)
		rep.Outcomes[id] = h.Status
	}

	// Tasks the run created. IDs are assigned for all of them before any is
	// built, so a created task that depends on another created task follows it
	// through a renumbering.
	//
	// Fresh IDs start above every ID either side is using, so a renumbered task
	// can never land on the ID a later created task still holds.
	for _, tc := range r.Tasks {
		if tc.Before == nil && tc.After != nil && tc.After.ID > maxID {
			maxID = tc.After.ID
		}
	}
	// assigned maps a created task's device ID to its ID here. A device ID
	// that appears twice is dropped after the first: a plan cannot hold two
	// tasks under one ID, and the device's could not have either.
	assigned := map[int]int{}
	var creations []TaskChange
	for _, tc := range r.Tasks {
		if tc.Before != nil || tc.After == nil {
			continue
		}
		id := tc.After.ID
		if _, dup := assigned[id]; dup {
			continue
		}
		if _, taken := byID[id]; taken {
			maxID++
			if rep.Renumbered == nil {
				rep.Renumbered = map[int]int{}
			}
			rep.Renumbered[id] = maxID
			assigned[id] = maxID
		} else {
			assigned[id] = id
		}
		creations = append(creations, tc)
	}
	for _, tc := range creations {
		newID := assigned[tc.After.ID]
		t := created(tc.After, newID, assigned, byID, scrub)
		if ab := reopenRefused(t, now); ab != nil {
			rep.noteReopened(newID, ab)
			reopenedRows = append(reopenedRows, reopenedEvent(t, ab, now))
		}
		if t.StartedAt != nil || t.Status != pm.TaskPending {
			stamp(t, prov)
			rep.Dispatched = append(rep.Dispatched, newID)
		}
		if hasOutcome(t.Status) {
			rep.Finished++
		}
		st.Plan.Tasks = append(st.Plan.Tasks, t)
		byID[newID] = t
		rep.Added = append(rep.Added, newID)
		rep.markRunTask(newID)
	}

	taskRef := func(id int) int {
		if n, ok := assigned[id]; ok {
			return n
		}
		return id
	}

	// Steps: renumbered to follow the hub's own history.
	next := st.CurrentStep
	if st.StepCount > next {
		next = st.StepCount
	}
	stepMap := map[int]int{}
	for _, s := range r.Steps {
		s.Task = scrub(s.Task)
		s.Output = tail(scrub(s.Output), maxStepOutputBytes)
		s.InputTokens, s.OutputTokens = nonNegative(s.InputTokens), nonNegative(s.OutputTokens)
		if s.Time.IsZero() {
			s.Time = now
		}
		stepMap[s.Step] = next
		s.Step = next
		next++
		rec.Steps = append(rec.Steps, s)
	}
	st.CurrentStep = next
	rep.Steps = len(rec.Steps)

	// Events.
	for _, e := range r.Events {
		if !eventTypePattern.MatchString(e.Type) {
			continue
		}
		row := statedb.EventRow{
			Timestamp: e.Timestamp,
			Type:      statedb.EventType(e.Type),
			TaskID:    taskRef(e.TaskID),
			TaskTitle: truncate(scrub(e.TaskTitle), maxTitleBytes),
			Step:      statedb.NoStep,
			Message:   truncate(scrub(e.Message), maxEventMessageBytes),
			Details:   validDetails(scrub(e.Details)),
		}
		if row.Timestamp.IsZero() {
			row.Timestamp = now
		}
		if n, ok := stepMap[e.Step]; ok {
			row.Step = n
		}
		rec.Events = append(rec.Events, row)
	}
	rep.Events = len(rec.Events)
	rec.Events = append(rec.Events, reopenedRows...)

	// Costs.
	for _, c := range r.Costs {
		in, out, think := nonNegative(c.InputTokens), nonNegative(c.OutputTokens), nonNegative(c.ThinkingTokens)
		usd := c.EstimatedUSD
		if est := cost.EstimateSessionCost(c.Provider, c.Model, in, out); est > 0 {
			usd = est
		}
		if math.IsNaN(usd) || math.IsInf(usd, 0) || usd < 0 {
			usd = 0
		}
		entry := cost.LedgerEntry{
			Timestamp:      c.Timestamp,
			TaskID:         taskRef(c.TaskID),
			TaskTitle:      truncate(scrub(c.TaskTitle), maxTitleBytes),
			Provider:       truncate(c.Provider, 64),
			Model:          truncate(c.Model, 128),
			InputTokens:    in,
			OutputTokens:   out,
			ThinkingTokens: think,
			EstimatedUSD:   usd,
			Identity:       prov.Identity,
		}
		if entry.Timestamp.IsZero() {
			entry.Timestamp = now
		}
		rec.Costs = append(rec.Costs, entry)
	}
	rep.Costs = len(rec.Costs)

	st.TotalInputTokens = addBounded(st.TotalInputTokens, boundedDelta(r.InputTokens))
	st.TotalOutputTokens = addBounded(st.TotalOutputTokens, boundedDelta(r.OutputTokens))
	st.EvolveStep = addBounded(st.EvolveStep, boundedDelta(r.EvolveSteps))

	mergeStatus(st, r, prov, scrub, &rep, now, opt)
	return rep, rec
}

// hasOutcome reports whether a task in status s is over, however it went.
func hasOutcome(s pm.TaskStatus) bool {
	switch s {
	case pm.TaskDone, pm.TaskFailed, pm.TaskSkipped, pm.TaskTimedOut:
		return true
	}
	return false
}

// Apply loads the hub's copy of the project at workDir, merges r into it, and
// records the steps, events and cost rows the run brought back.
//
// When the plan could not be saved the report is empty, because nothing was
// merged. An error after the plan was saved — recording the journal or the cost
// rows — comes with the report of what did land, so the caller can say both.
func Apply(workDir string, r *Result, prov Provenance, scrub func(string) string, opts ...ApplyOption) (MergeReport, error) {
	var o applyOptions
	for _, opt := range opts {
		opt(&o)
	}
	st, err := state.LoadLite(workDir)
	if err != nil {
		return MergeReport{}, fmt.Errorf("projectseed: load the hub's copy of %s: %w", workDir, err)
	}
	// The same refusal the hub's dead-run recovery makes: a project whose
	// state names another directory would have this merge saved into that
	// directory's plan instead of the one the run belonged to.
	if !sameDir(st.WorkDir, workDir) {
		return MergeReport{}, fmt.Errorf("projectseed: the state at %s belongs to %s; not merging a run into it",
			workDir, st.WorkDir)
	}
	rep, rec := merge(st, r, prov, scrub, time.Now(), mergeOptions{stopRequested: o.stopRequested})
	keepApprovedLinks(workDir, st.Plan, rep.Added)
	// Before the plan is saved, so the trail reads dispatch, then outcome:
	// the tasks were dispatched whatever becomes of the save.
	auditDispatches(workDir, st, rep.Dispatched, prov)
	// What the run sent while it ran and the hub holds for it (Task 20513):
	// files of tasks the hub could not tell apart until now.
	held := heldFiles(workDir, prov.RunID)
	if !rep.Changed() && len(r.Attachments) == 0 && len(held) == 0 {
		return rep, nil
	}
	if rep.Changed() {
		// LoadLite left Steps nil and SaveState upserts only the rows it is
		// given, so this writes the run's steps without rewriting the history.
		st.Steps = rec.Steps
		if err := st.SaveDirect(); err != nil {
			// Nothing was persisted, so there is nothing for a report to claim.
			return MergeReport{}, fmt.Errorf("projectseed: save the merged project at %s: %w", workDir, err)
		}
	}
	// What follows the plan is recorded in full even when one part fails: a
	// result is taken from the executor once, so whatever is not recorded now
	// is gone. The attachments come first, after the plan they attach to.
	var errs []error
	if len(r.Attachments) > 0 || len(held) > 0 {
		if err := applyAttachments(workDir, r.Attachments, held, rep.Renumbered, prov, scrub, o, &rep); err != nil {
			errs = append(errs, err)
		}
	}
	if len(rec.Events) > 0 {
		if err := recordEvents(workDir, rec.Events); err != nil {
			errs = append(errs, err)
		}
	}
	if len(rep.gateChecks) > 0 {
		n, err := recordGateChecks(workDir, st.RequirementsGate.AssessUntested(), rep.gateChecks, prov, scrub)
		rep.RequirementChecks = n
		if err != nil {
			errs = append(errs, err)
		}
	}
	for _, c := range rec.Costs {
		// Through the ledger rather than straight into the table, so the row
		// also reaches the JSONL mirror and the hub's global budget ledger —
		// exactly where a run on the hub itself would have put it.
		if err := cost.AppendLedger(workDir, c); err != nil {
			errs = append(errs, fmt.Errorf("projectseed: record the run's cost for task #%d: %w", c.TaskID, err))
			break
		}
	}
	return rep, errors.Join(errs...)
}

// ApplyOption adjusts how Apply merges a result.
type ApplyOption func(*applyOptions)

type applyOptions struct {
	// redaction is the set the hub scrubs the run's output with. Files the
	// hub holds for the run are scrubbed with it as they are copied into the
	// store, rather than read whole into memory to be scrubbed as a string.
	// hasRedaction says it was given: a nil set scrubs nothing.
	redaction    *redact.Set
	hasRedaction bool
	// stopRequested: the hub was asked to stop the run (WithStopRequested).
	stopRequested bool
}

// WithStopRequested tells Apply the hub was asked to stop the run (Task
// 20516): a run that finished the plan it was sent before the stop reached it
// is recorded as stopped, and no run is started for work the hub's plan gained
// while it was out.
func WithStopRequested(stopped bool) ApplyOption {
	return func(o *applyOptions) { o.stopRequested = stopped }
}

// WithRedaction gives Apply the redaction set the scrub function it is passed
// applies (Task 20513), so the files the hub holds for the run — up to
// attachments.MaxFileBytes each — are scrubbed as they are copied. Without it
// such a file is read into memory and scrubbed with the function.
func WithRedaction(set *redact.Set) ApplyOption {
	return func(o *applyOptions) { o.redaction, o.hasRedaction = set, true }
}

// heldFiles are the files the hub holds for run runID of the project at
// workDir: none for a dispatch with no run id, or when they cannot be read.
func heldFiles(workDir, runID string) []attachments.HeldFile {
	if strings.TrimSpace(runID) == "" {
		return nil
	}
	held, _ := attachments.Held(state.DBPath(workDir), runID)
	return held
}

// ClaimHeld attaches what the hub holds for a run whose result could not be
// merged — lost, refused or unreadable — to the hub's tasks the run sent them
// for, and lets go of the rest (Task 20513). With no result there is no plan to
// renumber by, so a file goes only to the hub's task of the id the run named
// whose title is the one the run had; a task the run created and the hub never
// heard of takes nothing, and the report names what was dropped.
func ClaimHeld(workDir string, prov Provenance, scrub func(string) string, opts ...ApplyOption) (MergeReport, error) {
	var o applyOptions
	for _, opt := range opts {
		opt(&o)
	}
	var rep MergeReport
	held := heldFiles(workDir, prov.RunID)
	if len(held) == 0 {
		attachments.RemoveHeldRun(state.DBPath(workDir), prov.RunID)
		return rep, nil
	}
	err := applyAttachments(workDir, nil, held, nil, prov, scrub, o, &rep)
	return rep, err
}

// applyAttachments stores the files a run brought back and records the ones
// it did not (Task 20428), and takes in what the run sent while it ran
// (Task 20513).
//
// Everything here came from the device and is checked as such: the task is
// the hub's numbering of it, the name is cleaned and scrubbed, the bytes must
// match the digest sent with them and are scrubbed again with the hub's own
// knowledge of what it leased, and the hub's limits apply as they would to a
// run on the hub. A file refused here is recorded without its bytes, saying
// why, so the task still shows it was made.
//
// A file the run sent while it ran is found by the id the run gave it: on the
// hub's task already, which is counted and left as it is, or among the files
// the hub holds for the run, which are attached now. Each is recorded once
// however many ways it arrived. What the hub holds for the run and the result
// does not describe — every file, when the result is a progress report from a
// run that was lost — is attached by its own description, to the task it
// names, under the same rule. Whatever is left is let go of at the end.
func applyAttachments(workDir string, in []Attachment, held []attachments.HeldFile, renumbered map[int]int,
	prov Provenance, scrub func(string) string, o applyOptions, rep *MergeReport) error {
	if scrub == nil {
		scrub = func(s string) string { return s }
	}
	dbPath := state.DBPath(workDir)
	db, err := statedb.Open(dbPath)
	if err != nil {
		// What the hub holds for the run stays, for a later claim or the
		// sweep: nothing of it was recorded.
		return fmt.Errorf("projectseed: open %s to store the run's attachments: %w", workDir, err)
	}
	defer db.Close()
	defer attachments.RemoveHeldRun(dbPath, prov.RunID)
	heldByID := make(map[string]attachments.HeldFile, len(held))
	for _, h := range held {
		heldByID[h.ID] = h
	}
	hubID := func(id int) int {
		if to, ok := renumbered[id]; ok {
			return to
		}
		return id
	}
	for _, a := range in {
		taskID := hubID(a.TaskID)
		name := attachments.CleanName(scrub(a.Name))
		validID := statedb.ValidAttachmentID(a.ID)
		// Attached while the run went on, by the hub itself, after its own
		// check of the task (Task 20513): counted, and left as it is.
		var collides bool
		if validID {
			if row, err := db.TaskAttachment(taskID, a.ID); err == nil {
				if delivered(row, prov) {
					rep.Delivered++
					delete(heldByID, a.ID)
					continue
				}
				// The id is the hub's for something else: the run's file
				// is recorded under a fresh one.
				collides = true
			}
		}
		// The task the run worked on, or none: an id the hub deleted and gave
		// to another task while the run was out must not inherit its files.
		if !rep.runTasks[taskID] {
			h, err := db.LoadTask(taskID)
			if err != nil || a.TaskTitle == "" || h.Title != scrub(a.TaskTitle) {
				rep.NotRecorded = append(rep.NotRecorded, fmt.Sprintf(
					"%s: the hub's task #%d is not the task the run attached it to; the file stayed in the executor's workspace",
					name, taskID))
				if validID {
					delete(heldByID, a.ID)
				}
				continue
			}
		}
		meta := attachments.Meta{
			Name: scrub(a.Name), Source: statedb.AttachmentSourceRun, RunID: prov.RunID,
			AddedBy: "agent", CreatedAt: a.CreatedAt,
		}
		if meta.CreatedAt.IsZero() || meta.CreatedAt.After(time.Now()) {
			meta.CreatedAt = time.Now()
		}
		if validID && !collides {
			meta.ID = a.ID
		}
		if h, ok := heldByID[a.ID]; ok && validID {
			delete(heldByID, a.ID)
			attachHeldFile(db, dbPath, h, taskID, name, meta, scrub, o, prov, rep)
			continue
		}
		if a.Sent {
			// The run says the hub has it, and the hub has no copy: a
			// person deleted it while the run went on, most likely, and it
			// is not put back.
			rep.NotRecorded = append(rep.NotRecorded, fmt.Sprintf(
				"%s (task #%d): the run sent it to the hub while it ran, and the hub no longer has it", name, taskID))
			continue
		}
		left := truncate(scrub(a.Left), 512)
		if len(a.Data) > 0 {
			sum := sha256.Sum256(a.Data)
			u, err := db.TaskAttachmentUsage(taskID)
			switch {
			case err != nil:
				left = "not stored on the hub: " + err.Error()
			case a.SHA256 != "" && !strings.EqualFold(a.SHA256, hex.EncodeToString(sum[:])):
				left = "not stored on the hub: its bytes did not match the digest the executor sent"
			case attachments.Room(u, int64(len(a.Data))) != "":
				left = "not stored on the hub: " + attachments.Room(u, int64(len(a.Data)))
			default:
				data := []byte(scrub(string(a.Data)))
				_, err := putFresh(meta, func(m attachments.Meta) (statedb.AttachmentRow, error) {
					return attachments.Put(db, dbPath, taskID, m, bytes.NewReader(data), attachments.MaxFileBytes, nil)
				})
				if err != nil {
					if errors.Is(err, statedb.ErrTaskNotFound) {
						rep.NotRecorded = append(rep.NotRecorded, fmt.Sprintf("%s: task #%d is not in the hub's plan", name, taskID))
						continue
					}
					left = "not stored on the hub: " + err.Error()
					break
				}
				rep.Attached++
				continue
			}
		}
		if left == "" {
			left = "left in the executor's workspace"
		}
		recordLeft(db, taskID, name, meta, a.Size, a.SHA256, left, rep)
	}
	// What the run sent that its result does not describe.
	rest := make([]attachments.HeldFile, 0, len(heldByID))
	for _, h := range held {
		if _, ok := heldByID[h.ID]; ok {
			rest = append(rest, h)
		}
	}
	for _, h := range rest {
		// The renumbering is of the tasks the run created: a file sent for a
		// task the run was given keeps that task's id, even when the run went
		// on to create another task that took the same number.
		taskID := h.Task
		if h.Created {
			taskID = hubID(h.Task)
		}
		name := attachments.CleanName(scrub(h.Name))
		if !rep.runTasks[taskID] {
			// By the hub's task of that id under the run's title — never for
			// a task the run said it created or retitled, which only its
			// result can place.
			t, err := db.LoadTask(taskID)
			if err != nil || h.Created || knowledgerun.TitleDigest(t.Title) != h.TitleSHA256 {
				rep.NotRecorded = append(rep.NotRecorded, fmt.Sprintf(
					"%s: the run sent it for its task #%d, which is not a task the hub has under the title the run gave it; "+
						"the hub let it go", name, h.Task))
				continue
			}
		}
		meta := attachments.Meta{
			ID: h.ID, Name: scrub(h.Name), Source: statedb.AttachmentSourceRun, RunID: prov.RunID,
			AddedBy: "agent", CreatedAt: h.CreatedAt,
		}
		if meta.CreatedAt.IsZero() || meta.CreatedAt.After(time.Now()) {
			meta.CreatedAt = time.Now()
		}
		if row, err := db.TaskAttachment(taskID, h.ID); err == nil {
			if delivered(row, prov) {
				rep.Delivered++
				continue
			}
			meta.ID = ""
		}
		attachHeldFile(db, dbPath, h, taskID, name, meta, scrub, o, prov, rep)
	}
	return nil
}

// delivered reports whether row is the run's own file, attached while it ran:
// a result of the run, under the id the run gave it.
func delivered(row statedb.AttachmentRow, prov Provenance) bool {
	return prov.RunID != "" && row.RunID == prov.RunID && row.Role == statedb.AttachmentRoleResult &&
		row.Source == statedb.AttachmentSourceRun
}

// putFresh runs put with meta, and once more under a fresh id when the one
// meta names turns out to be another attachment's: a run's id for a file is
// its own to choose, and a collision costs the file its id, not its place.
func putFresh(meta attachments.Meta, put func(attachments.Meta) (statedb.AttachmentRow, error)) (statedb.AttachmentRow, error) {
	row, err := put(meta)
	if errors.Is(err, attachments.ErrExists) && meta.ID != "" {
		meta.ID = ""
		row, err = put(meta)
	}
	return row, err
}

// attachHeldFile attaches a file the hub holds for the run to the hub's task
// taskID, scrubbed with what the hub leased the run, or records it without its
// bytes when the task has no room for it.
func attachHeldFile(db *statedb.DB, dbPath string, h attachments.HeldFile, taskID int, name string,
	meta attachments.Meta, scrub func(string) string, o applyOptions, prov Provenance, rep *MergeReport) {
	u, err := db.TaskAttachmentUsage(taskID)
	if err != nil {
		recordLeft(db, taskID, name, meta, h.Size, h.SHA256, "not stored on the hub: "+err.Error(), rep)
		return
	}
	if why := attachments.Room(u, h.Size); why != "" {
		recordLeft(db, taskID, name, meta, h.Size, h.SHA256, "not stored on the hub: "+why, rep)
		return
	}
	switch {
	case o.hasRedaction:
		_, err = putFresh(meta, func(m attachments.Meta) (statedb.AttachmentRow, error) {
			return attachHeldAs(db, dbPath, prov.RunID, h, taskID, m, o.redaction)
		})
	default:
		// No set to stream with: read whole, scrubbed with the function as a
		// carried file's bytes are.
		_, err = putFresh(meta, func(m attachments.Meta) (statedb.AttachmentRow, error) {
			f, err := attachments.OpenHeld(dbPath, prov.RunID, h)
			if err != nil {
				return statedb.AttachmentRow{}, err
			}
			data, err := io.ReadAll(io.LimitReader(f, h.Size+1))
			f.Close()
			if err != nil {
				return statedb.AttachmentRow{}, err
			}
			data = []byte(scrub(string(data)))
			return attachments.Put(db, dbPath, taskID, m, bytes.NewReader(data), attachments.MaxFileBytes, nil)
		})
	}
	switch {
	case err == nil:
		attachments.RemoveHeld(dbPath, prov.RunID, h.ID)
		rep.Attached++
	case errors.Is(err, statedb.ErrTaskNotFound):
		rep.NotRecorded = append(rep.NotRecorded, fmt.Sprintf("%s: task #%d is not in the hub's plan", name, taskID))
	default:
		recordLeft(db, taskID, name, meta, h.Size, h.SHA256, "not stored on the hub: "+err.Error(), rep)
	}
}

// attachHeldAs is attachments.AttachHeld under meta's id, which may be a
// fresh one rather than the held file's own.
func attachHeldAs(db *statedb.DB, dbPath, runID string, h attachments.HeldFile, taskID int, meta attachments.Meta,
	set *redact.Set) (statedb.AttachmentRow, error) {
	if meta.ID == h.ID {
		return attachments.AttachHeld(db, dbPath, runID, h, taskID, meta, set)
	}
	f, err := attachments.OpenHeld(dbPath, runID, h)
	if err != nil {
		return statedb.AttachmentRow{}, err
	}
	defer f.Close()
	return attachments.Put(db, dbPath, taskID, meta, io.NewSectionReader(f, 0, h.Size), attachments.MaxFileBytes, set)
}

// recordLeft records one of the run's files without its bytes, saying why, or
// names it as not recorded when even that is refused.
func recordLeft(db *statedb.DB, taskID int, name string, meta attachments.Meta, size int64, sum, left string,
	rep *MergeReport) {
	// A row without its file takes no room, but it is a row: the task's
	// file count still bounds how many a run may leave.
	if u, err := db.TaskAttachmentUsage(taskID); err != nil || u.TaskFiles+1 > attachments.MaxTaskFiles {
		rep.NotRecorded = append(rep.NotRecorded, fmt.Sprintf("%s: task #%d has no room for another attachment", name, taskID))
		return
	}
	_, err := putFresh(meta, func(m attachments.Meta) (statedb.AttachmentRow, error) {
		row, err := attachments.Record(db, taskID, m, size, sum, left)
		if errors.Is(err, statedb.ErrAttachmentExists) {
			return row, fmt.Errorf("%w: %v", attachments.ErrExists, err)
		}
		return row, err
	})
	if err != nil {
		rep.NotRecorded = append(rep.NotRecorded, fmt.Sprintf("%s: %v", name, err))
		return
	}
	rep.LeftBehind = append(rep.LeftBehind, fmt.Sprintf("%s (task #%d) — %s", name, taskID, left))
}

// auditDispatches records a task.dispatch row in the hub's copy of the project
// for every task a run carried out as a seed dispatched (Task 20457).
//
// The run's own orchestrator writes these rows as it starts each task — into the
// copy of the project the executor holds, which nothing brings back. Without
// these the hub's trail had a terminal row for every task a Pod or a device ran
// and no dispatch: nothing saying where it ran or which image it ran in. The
// facts are the hub's own, from its dispatch record, as the placement the merge
// stamps on the tasks is; the executor gets no say in them.
//
// Best-effort, as every audit emitter is: the merge is not failed for a trail
// that could not be written, and the chain's own checks find the gap.
func auditDispatches(workDir string, st *state.ProjectState, ids []int, prov Provenance) {
	if len(ids) == 0 {
		return
	}
	titles := map[int]string{}
	if st != nil && st.Plan != nil {
		for _, t := range st.Plan.Tasks {
			if t != nil {
				titles[t.ID] = t.Title
			}
		}
	}
	db, err := statedb.Open(state.DBPath(workDir))
	if err != nil {
		return
	}
	defer db.Close()
	for _, id := range ids {
		statedb.AuditTaskDispatch(db, statedb.TaskDispatchInput{
			TaskID:          id,
			TaskTitle:       titles[id],
			ProjectPath:     workDir,
			RunID:           prov.RunID,
			ExecutorID:      prov.ExecutorID,
			ExecutorKind:    prov.ExecutorKind,
			Isolation:       prov.Isolation,
			RequestedImage:  prov.RequestedImage,
			PinnedImage:     prov.PinnedImage,
			ImageProvenance: prov.ImageProvenance,
			VerifiedDigest:  prov.VerifiedDigest,
			SpecHash:        prov.SpecHash,
			SetupHash:       prov.SetupHash,
			LeaseIDs:        prov.LeaseIDs,
			Actor:           prov.Identity,
			RecordedBy:      "hub",
			// The hub dispatched it, so it knows what the run was given to
			// read, none included.
			ReadOnlyProjects: prov.ReadOnlyProjects,
			ReadOnlyKnown:    true,
		})
	}
}

// recordEvents writes the run's journal rows through one database handle.
func recordEvents(workDir string, rows []statedb.EventRow) error {
	db, err := statedb.Open(state.DBPath(workDir))
	if err != nil {
		return fmt.Errorf("projectseed: open the journal of %s: %w", workDir, err)
	}
	defer db.Close()
	for _, row := range rows {
		if err := db.RecordEvent(row); err != nil {
			return fmt.Errorf("projectseed: record a %s event: %w", row.Type, err)
		}
	}
	return nil
}

// sameDir reports whether two paths name the same directory. An empty stored
// path matches: state.Load fills it from the path it read.
func sameDir(stored, dir string) bool {
	if stored == "" {
		return true
	}
	resolve := func(p string) string {
		abs, err := filepath.Abs(p)
		if err != nil {
			return filepath.Clean(p)
		}
		if real, err := filepath.EvalSymlinks(abs); err == nil {
			return real
		}
		return abs
	}
	return resolve(stored) == resolve(dir)
}

// mergeStatus adopts the status the run ended with.
//
// "running" and "evolving" are adopted too, although neither is true any more:
// they are what a run that was killed leaves behind, and the hub's dead-run
// recovery (which runs right after a merge) is the thing that knows how to
// settle them — it resets the tasks the run stranded and pauses the project
// with the executor's account of how the run ended. Adopting them hands that
// machinery the case it was built for.
func mergeStatus(st *state.ProjectState, r *Result, prov Provenance, scrub func(string) string, rep *MergeReport,
	now time.Time, opt mergeOptions) {
	if r.Interim {
		// A progress report is not an account of how the run ended, because
		// it has not ended (Task 50). Whoever settles the run says what
		// became of it — and when one is merged at all, it is because the run
		// was lost, which is a verdict only the hub can reach.
		return
	}
	from, fromPause := st.Status, st.PauseReason
	rep.Ended = endedItself(r)
	switch r.Status {
	case "complete":
		// The run finished the plan it was sent. The hub's plan may have
		// grown since — tasks added or reset while the run was out — and a
		// run here would have carried on with them: so does the hub (Task
		// 20516). Calling the project complete would hide work nobody has
		// run, and pausing it left that work waiting for someone to press Run.
		finishPlan(st, nil, prov, rep, now, opt)
	case "paused":
		// The other ordinary ends of a run: nothing left it could start, or a
		// review gate it reached. Work added on the hub while it was out is
		// carried on with all the same.
		if ordinaryEnd(st, r.PauseReason) && finishPlan(st, r.PauseReason, prov, rep, now, opt) {
			break
		}
		// work_added is the hub's own conclusion about its own plan, never a
		// run's: a device reporting it would have the hub start runs on the
		// say of the least trusted party here.
		if r.PauseReason != nil && pausereason.Known(r.PauseReason.Code) && r.PauseReason.Code != pausereason.CodeWorkAdded {
			pr := *r.PauseReason
			pr.Detail = truncate(scrub(pr.Detail), maxPauseDetailBytes)
			st.SetPaused(pr)
		} else {
			// An older build on the device pauses without recording why, and a
			// code this hub does not know cannot be rendered. Either way the
			// operator is owed a reason rather than a bare "paused".
			st.SetPaused(pausereason.New(pausereason.CodeCancelled,
				"the run on the executor paused without recording a reason this hub understands"))
		}
	case "failed", "running", "evolving", "initialized":
		st.Status, st.PauseReason = r.Status, nil
	default:
		return
	}
	if st.Status != from {
		rep.StatusFrom, rep.StatusTo = from, st.Status
	} else if st.Status == "paused" && !samePause(fromPause, st.PauseReason) {
		rep.PauseChanged = true
	}
	if st.Status == "paused" && (rep.StatusTo != "" || rep.PauseChanged) && len(rep.NewWork) == 0 {
		rep.PausedFor = st.PauseReason.Label()
	}
	// Decided by this run's outcome, so the hub follows this run, and only
	// this one, with another.
	rep.ResumesAtOnce = st.Status == "paused" && st.PauseReason.ResumedAtOnce()
}

// endedItself reports whether a run's outcome says the run had ended before its
// workload did (MergeReport.Ended). "Interrupted" is what a run records when it
// is told to stop from outside, which an agent winding up its predecessor's
// workload does too; a pause the run waits out is a live run's.
func endedItself(r *Result) bool {
	switch r.Status {
	case "complete", "failed":
		return true
	case "paused":
		return r.PauseReason == nil || (r.PauseReason.Code != pausereason.CodeCancelled && !r.PauseReason.RunWaits())
	}
	return false
}

// samePause reports whether two pause reasons say the same thing.
func samePause(a, b *pausereason.Reason) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Code == b.Code && a.Detail == b.Detail && a.TaskID == b.TaskID && sameTime(a.ResumesAt, b.ResumesAt)
}

// keepUnstoredVerdict gives back a TDD verdict the device dropped because it
// could not store it (Task 20361).
//
// plan_tasks had no column for TDDStatus or TDDScore before migration 0054, so
// a device whose cloop predates it reads every task back without them — and
// both are outcome fields, which this merge takes from the run. Taken at its
// word, such a device would report a changed outcome for every verified task it
// was sent and wipe the hub's verdicts. A run never clears a verdict: `cloop
// task tdd --verify` is the only writer, and it records pass or fail. So a
// verdict that went from set to nothing was lost in storage, not decided, and
// the hub's stands. after is not modified; the copy carries the hub's verdict.
func keepUnstoredVerdict(before, after *pm.Task) *pm.Task {
	if after.TDDStatus != "" || after.TDDScore != 0 || (before.TDDStatus == "" && before.TDDScore == 0) {
		return after
	}
	c := *after
	c.TDDStatus, c.TDDScore = before.TDDStatus, before.TDDScore
	return &c
}

// outcomeChanged reports whether the run changed a task's outcome.
func outcomeChanged(before, after *pm.Task) bool {
	return !sameOutcome(after, before)
}

// sameOutcome compares the outcome fields of two tasks. It is the test for
// "the hub's outcome is still the one it sent" as well as for "the run changed
// nothing that matters".
func sameOutcome(a, b *pm.Task) bool {
	return a.Status == b.Status &&
		a.Result == b.Result &&
		sameTime(a.StartedAt, b.StartedAt) &&
		sameTime(a.CompletedAt, b.CompletedAt) &&
		a.ActualMinutes == b.ActualMinutes &&
		a.FailureDiagnosis == b.FailureDiagnosis &&
		a.FailCount == b.FailCount &&
		a.HealAttempts == b.HealAttempts &&
		a.VerifyRetries == b.VerifyRetries &&
		a.TDDStatus == b.TDDStatus &&
		a.TDDScore == b.TDDScore &&
		sameJSON(a.Background, b.Background) &&
		sameJSON(a.Abort, b.Abort) &&
		sameJSON(a.Review, b.Review) &&
		sameJSON(a.RequirementsCheck, b.RequirementsCheck) &&
		sameJSON(a.Citations, b.Citations)
}

// applyOutcome copies the outcome fields from the run's task onto the hub's.
func applyOutcome(h, after *pm.Task, scrub func(string) string) {
	h.Status = after.Status
	h.Result = truncate(scrub(after.Result), maxResultTextBytes)
	h.StartedAt = cloneTime(after.StartedAt)
	h.CompletedAt = cloneTime(after.CompletedAt)
	h.ActualMinutes = nonNegative(after.ActualMinutes)
	h.FailureDiagnosis = truncate(scrub(after.FailureDiagnosis), maxDiagnosisBytes)
	h.FailCount = nonNegative(after.FailCount)
	h.HealAttempts = nonNegative(after.HealAttempts)
	h.VerifyRetries = nonNegative(after.VerifyRetries)
	h.TDDStatus = truncate(after.TDDStatus, 32)
	h.TDDScore = clampInt(after.TDDScore, 0, 100)
	h.Background = sanitizeBackground(after.Background, scrub)
	h.Abort = sanitizeAbort(after.Abort, h.Abort, scrub)
	h.Review = sanitizeReview(after.Review, scrub)
	h.RequirementsCheck = sanitizeRequirementsCheck(after.RequirementsCheck, scrub)
	// The documents the run cited (Task 20472), held to the bounds a task
	// keeps and scrubbed like the rest of its outcome: a device's copy of the
	// row is the device's to write.
	h.Citations = pm.MergeCitations(nil, after.Citations, scrub)
}

// appendAnnotations adds the notes the run attached to a task. It reports
// whether any were added.
func appendAnnotations(h, before, after *pm.Task, scrub func(string) string) bool {
	seen := make(map[string]bool, len(before.Annotations)+len(h.Annotations))
	key := func(a pm.Annotation) string {
		return a.Timestamp.UTC().Format(time.RFC3339Nano) + "\x00" + a.Author + "\x00" + a.Text
	}
	for _, a := range before.Annotations {
		seen[key(a)] = true
	}
	for _, a := range h.Annotations {
		seen[key(a)] = true
	}
	added := 0
	for _, a := range after.Annotations {
		if seen[key(a)] || added >= maxAnnotationsAdded {
			continue
		}
		seen[key(a)] = true
		h.Annotations = append(h.Annotations, pm.Annotation{
			Timestamp: a.Timestamp,
			Author:    authorOf(a.Author),
			Text:      truncate(scrub(a.Text), maxAnnotationBytes),
		})
		added++
	}
	return added > 0
}

// keepApprovedLinks holds the links of the tasks a run created — added, as
// the hub numbers them — to the hub's approved requirements: a requirement the
// run linked that the hub has deleted, deprecated or made a draft since, or an
// id it never had, is not one a new task may implement here. A database that
// cannot be read keeps none: a link nobody could check is not stored.
func keepApprovedLinks(workDir string, plan *pm.Plan, added []int) {
	var tasks []*pm.Task
	for _, id := range added {
		if t := plan.TaskByID(id); t != nil && len(t.Requirements) > 0 {
			tasks = append(tasks, t)
		}
	}
	if len(tasks) == 0 {
		return
	}
	approved := map[int]bool{}
	if db, err := statedb.Open(state.DBPath(workDir)); err == nil {
		reqs, rerr := db.AsProject().Requirements()
		db.Close()
		if rerr == nil {
			for _, r := range reqs {
				approved[r.ID] = r.CurrentStatus() == requirements.StatusApproved
			}
		}
	}
	for _, t := range tasks {
		t.Requirements = slices.DeleteFunc(t.Requirements, func(id int) bool { return !approved[id] })
		if len(t.Requirements) == 0 {
			t.Requirements = nil
		}
	}
}

// created builds the hub's copy of a task the run created, from the fields a
// plan entry needs and nothing else.
func created(t *pm.Task, id int, assigned map[int]int, known map[int]*pm.Task, scrub func(string) string) *pm.Task {
	title := strings.TrimSpace(truncate(scrub(t.Title), maxTitleBytes))
	if title == "" {
		title = fmt.Sprintf("Task #%d (created by a run on an executor)", id)
	}
	c := &pm.Task{
		ID:               id,
		Title:            title,
		Description:      truncate(scrub(t.Description), maxDescriptionBytes),
		Priority:         clampInt(t.Priority, 0, 1_000_000),
		Role:             pm.AgentRole(truncate(string(t.Role), 32)),
		EstimatedMinutes: clampInt(t.EstimatedMinutes, 0, 100_000),
		Status:           pm.TaskPending,
	}
	for _, dep := range t.DependsOn {
		if n, ok := assigned[dep]; ok {
			dep = n
		} else if known[dep] == nil {
			continue
		}
		if dep != id {
			c.DependsOn = append(c.DependsOn, dep)
		}
	}
	for _, tag := range t.Tags {
		if len(c.Tags) >= maxTags {
			break
		}
		if tag = strings.TrimSpace(truncate(scrub(tag), maxTagBytes)); tag != "" {
			c.Tags = append(c.Tags, tag)
		}
	}
	// The requirements it implements — an auto-evolve round links what it
	// closes (Task 20463). Bounded here, and held to the hub's approved
	// requirements by Apply, which can read them.
	for _, id := range t.Requirements {
		if len(c.Requirements) >= requirements.MaxTaskLinks {
			break
		}
		if id > 0 && !slices.Contains(c.Requirements, id) {
			c.Requirements = append(c.Requirements, id)
		}
	}
	slices.Sort(c.Requirements)
	if validStatus(t.Status) {
		applyOutcome(c, t, scrub)
	}
	appendAnnotations(c, &pm.Task{}, t, scrub)
	return c
}

// stamp records where a task ran, from the hub's own dispatch record.
func stamp(t *pm.Task, prov Provenance) {
	if prov.ExecutorID == "" && prov.ExecutorKind == "" {
		return
	}
	t.ExecutorID, t.ExecutorKind, t.Isolation = prov.ExecutorID, prov.ExecutorKind, prov.Isolation
	t.ExecutorPool, t.ExecutorRunner = prov.ExecutorPool, prov.ExecutorRunner
	if prov.RunID != "" {
		t.RunID = prov.RunID
	}
}

// sanitizeBackground bounds a background-work record.
func sanitizeBackground(b *pm.BackgroundWork, scrub func(string) string) *pm.BackgroundWork {
	if b == nil {
		return nil
	}
	c := *b
	c.Commands = nil
	for _, cmd := range b.Commands {
		if len(c.Commands) >= maxCommands {
			break
		}
		c.Commands = append(c.Commands, truncate(scrub(cmd), maxCommandBytes))
	}
	switch c.State {
	case pm.BackgroundWaiting, pm.BackgroundDrained, pm.BackgroundAbandoned:
	default:
		c.State = pm.BackgroundAbandoned
	}
	c.Detected, c.WaitedSeconds, c.Terminated = nonNegative(c.Detected), nonNegative(c.WaitedSeconds), nonNegative(c.Terminated)
	return &c
}

// sanitizeAbort bounds an abort record and strips any clearance the run claims
// to have made. A clearance is an operator's verdict that the work exists
// despite a refusal; it is kept only if the hub's own record already carried it
// for the same summary.
func sanitizeAbort(a, hub *pm.TaskAbort, scrub func(string) string) *pm.TaskAbort {
	if a == nil {
		return nil
	}
	c := pm.TaskAbort{
		Class:              truncate(a.Class, 64),
		Reason:             truncate(scrub(a.Reason), maxDiagnosisBytes),
		Evidence:           truncate(scrub(a.Evidence), maxDiagnosisBytes),
		DetectedAt:         a.DetectedAt,
		SummaryFingerprint: truncate(a.SummaryFingerprint, 128),
	}
	if hub != nil && hub.Cleared && hub.SummaryFingerprint == c.SummaryFingerprint {
		c.Cleared, c.ClearedBy, c.ClearedNote, c.ClearedAt = hub.Cleared, hub.ClearedBy, hub.ClearedNote, cloneTime(hub.ClearedAt)
	}
	return &c
}

// sanitizeReview bounds a review-gate record from a run on a device (Task
// 20357). A verdict this build does not know is dropped with the record: the
// dashboard renders the verdict, and an unknown one is a claim it cannot show.
func sanitizeReview(r *pm.TaskReview, scrub func(string) string) *pm.TaskReview {
	if r == nil || !pm.ValidVerdict(r.Verdict) {
		return nil
	}
	c := r.Clone()
	c.Mode = truncate(c.Mode, 16)
	c.Provider = truncate(c.Provider, 64)
	c.Model = truncate(c.Model, 128)
	c.Rounds, c.FixRounds = clampInt(c.Rounds, 0, 100), clampInt(c.FixRounds, 0, 100)
	if len(c.Repos) > maxReviewRepos {
		c.Repos = c.Repos[:maxReviewRepos]
	}
	for i := range c.Repos {
		c.Repos[i].Path = truncate(scrub(c.Repos[i].Path), 300)
	}
	if len(c.Published) > maxReviewRepos {
		c.Published = c.Published[:maxReviewRepos]
	}
	for i := range c.Published {
		p := &c.Published[i]
		p.Repo, p.Remote, p.Ref = truncate(scrub(p.Repo), 300), truncate(scrub(p.Remote), 300), truncate(p.Ref, 300)
	}
	scrubReview(c, scrub)
	c.Bound()
	return c
}

// sanitizeRequirementsCheck bounds a requirements gate record from a run on a
// device (Task 20461) and scrubs its text: test output above all, which is
// what a test that printed a credential would carry. The record is the
// device's account and is kept as one; what the project's requirement checks
// hold of it is read again through requirements.Sanitize (recordGateChecks).
func sanitizeRequirementsCheck(c *pm.TaskRequirementsCheck, scrub func(string) string) *pm.TaskRequirementsCheck {
	if c == nil {
		return nil
	}
	out := c.Clone()
	out.Bound()
	out.Note = scrub(out.Note)
	for i := range out.Requirements {
		v := &out.Requirements[i]
		v.Title, v.Summary = scrub(v.Title), scrub(v.Summary)
		for j := range v.Evidence {
			v.Evidence[j] = scrub(v.Evidence[j])
		}
		for j := range v.Tests {
			t := &v.Tests[j]
			t.Name, t.Command, t.Error, t.Output = scrub(t.Name), scrub(t.Command), scrub(t.Error), scrub(t.Output)
		}
		if p := v.Proof; p != nil {
			p.Summary = scrub(p.Summary)
			for _, side := range []*requirements.ProofSide{&p.Before, &p.After} {
				side.Summary, side.Skipped = scrub(side.Summary), scrub(side.Skipped)
				for j := range side.Tests {
					t := &side.Tests[j]
					t.Name, t.Command, t.Error, t.Output = scrub(t.Name), scrub(t.Command), scrub(t.Error), scrub(t.Output)
				}
			}
			for j := range p.TestFiles {
				p.TestFiles[j].Path = scrub(p.TestFiles[j].Path)
			}
		}
	}
	return out
}

// maxReviewRepos bounds the per-repository lists of a returned review record.
const maxReviewRepos = 32

// validDetails keeps an event's details only if they are bounded, valid JSON.
func validDetails(d string) string {
	if d == "" || len(d) > maxEventDetailBytes || !json.Valid([]byte(d)) {
		return ""
	}
	return d
}

func validStatus(s pm.TaskStatus) bool {
	switch s {
	case pm.TaskPending, pm.TaskInProgress, pm.TaskDone, pm.TaskFailed, pm.TaskSkipped, pm.TaskTimedOut:
		return true
	}
	return false
}

// unfinished counts the tasks in p that still have work to do.
func unfinished(p *pm.Plan) int {
	if p == nil {
		return 0
	}
	n := 0
	for _, t := range p.Tasks {
		if t != nil && (t.Status == pm.TaskPending || t.Status == pm.TaskInProgress) {
			n++
		}
	}
	return n
}

func authorOf(a string) string {
	if a == "user" {
		return "user"
	}
	return "ai"
}

func statusWord(s pm.TaskStatus) string {
	if s == "" {
		return "no status"
	}
	return string(s)
}

func sameTime(a, b *time.Time) bool {
	switch {
	case a == nil || b == nil:
		return a == nil && b == nil
	default:
		return a.Equal(*b)
	}
}

func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

// sameJSON compares two values by their JSON encodings with every timestamp in
// UTC, which is how the same record read from two databases compares equal.
func sameJSON(a, b any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return normalizeTimes(string(ja)) == normalizeTimes(string(jb))
}

// rfc3339 matches an RFC 3339 timestamp inside JSON.
var rfc3339 = regexp.MustCompile(`"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})"`)

func normalizeTimes(s string) string {
	return rfc3339.ReplaceAllStringFunc(s, func(m string) string {
		t, err := time.Parse(time.RFC3339Nano, strings.Trim(m, `"`))
		if err != nil {
			return m
		}
		return `"` + t.UTC().Format(time.RFC3339Nano) + `"`
	})
}

func boundedDelta(n int) int {
	return clampInt(n, 0, maxTokenDelta)
}

// addBounded adds a delta from boundedDelta to a running total, saturating at
// math.MaxInt rather than wrapping negative.
//
// On a 64-bit hub no run gets near that: one delta is at most 1<<40. On a
// 32-bit one the per-run bound is math.MaxInt itself, so without this a single
// hostile report could wrap a total, which is the overflow maxTokenDelta
// exists to prevent.
func addBounded(total, delta int) int {
	if total > 0 && delta > math.MaxInt-total {
		return math.MaxInt
	}
	return total + delta
}

func clampInt(n, lo, hi int) int {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return truncate(s, n) + "…"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
