// Package pausereason gives a paused run a machine-readable explanation.
//
// Before this existed, every one of the ~26 sites that paused a run wrote the
// same opaque string into ProjectState.Status: "paused". An approval gate
// waiting on a human, a budget that had run out, an operator's Ctrl-C and an
// exhausted subscription window were indistinguishable in the API, in the
// dashboard and in the audit trail. An autonomous fleet could stall for a week
// and the only way to learn why was to read the terminal scrollback of a
// process that had already exited.
//
// The package is deliberately a leaf: pkg/state imports pkg/statedb, so the
// type cannot live in either of them if both are to name it. It depends on
// nothing but the standard library.
package pausereason

import (
	"fmt"
	"strings"
	"time"
)

// Code names why a run paused. It is the field a caller switches on, so the
// set is closed — an unrecognised code is a bug, not an extension point.
type Code string

const (
	// CodeUsageCap is a Claude Code subscription window whose configured
	// per-project cap has been reached, or that is exhausted outright while
	// budget.block_extra_usage keeps the run from spilling into extra usage
	// (Task 20440). This is the one pause that reliably ends on its own, which
	// is why it carries ResumesAt.
	CodeUsageCap Code = "usage_cap"
	// CodeBudget is a configured spend limit: the daily/global budget in
	// pkg/budget, or a per-task cost ceiling.
	CodeBudget Code = "budget"
	// CodeTokenBudget is the --token-budget cumulative token ceiling.
	CodeTokenBudget Code = "token_budget"
	// CodeStepLimit is the --steps or per-project max-steps ceiling.
	CodeStepLimit Code = "step_limit"
	// CodeApproval is a human-in-the-loop gate: a run that reached a human
	// review gate in its task list (Task 20477, TaskID names the gate), an
	// approval declined, or an interactive review the operator quit.
	CodeApproval Code = "approval"
	// CodeAbort is a provider or harness refusal that waiting will not fix —
	// a hard quota, a rejected credential, a harness that would not start.
	CodeAbort Code = "abort"
	// CodeCancelled is a context cancellation: Ctrl-C, a deadline, or the
	// hub stopping the run.
	CodeCancelled Code = "cancelled"
	// CodePlanOnly is --plan-only: the plan was decomposed and shown, and
	// execution was never intended.
	CodePlanOnly Code = "plan_only"
	// CodeIdle is the ordinary end of a run — every runnable task is done and
	// auto-evolve is off, so there is nothing left to do until someone adds
	// work. It is a pause rather than a completion because the plan may still
	// grow.
	CodeIdle Code = "idle"
	// CodeOperator is a stop the operator asked for through the hub or CLI.
	CodeOperator Code = "operator"
	// CodeStale is a run that died without saying so — the process vanished
	// and the hub reconciled its status on the way back up.
	CodeStale Code = "stale"
	// CodeStateNotPersisted is a run that stopped itself because the project
	// database refused a write it could not do without: a task's outcome, a
	// pause, a plan change. Carrying on would have reported work the database
	// does not hold. Like CodeAbort it needs a human — free the disk, fix the
	// permissions, repair the row — and the next run recovers the tasks this
	// one left in progress.
	CodeStateNotPersisted Code = "state_not_persisted"
	// CodeUncommittedWork is a run that stopped because its tasks kept ending
	// with their changes uncommitted — or committed but not pushed — under a
	// project's "done means committed" setting (Task 20370): each such attempt
	// goes back to pending with its work left in the tree, and after the run's
	// consecutive-abort ceiling it stops rather than loop. A human decides: the
	// work is there to finish, commit or revert.
	CodeUncommittedWork Code = "uncommitted_work"
	// CodeDiskLow is a run that stopped starting work because a volume it
	// writes to — the one holding the project's .cloop, or the working
	// tree's — has less free space than orchestrator.min_free_disk_mb
	// (Task 20381), or because a task's outcome only reached the disk by
	// spending the space .cloop/reserve held back for it. A write that fails
	// for want of space is how a run used to learn this, and the write that
	// fails first is often the one recording what a task did.
	//
	// It is the one pause the run waits out itself: the process stays up,
	// checks again every minute, and carries on once the volume is back above
	// the floor plus a tenth — see RunWaits.
	CodeDiskLow Code = "disk_low"
	// CodeExecutorLost is a run whose executor stopped answering mid-run and
	// that nothing carried on (Task 20396): the supervisor declared the node
	// lost and claimed its session, and either no executor could take the run,
	// executors.failover.max_attempts allowed no further re-dispatch, a task it
	// was running was quarantined as a suspected node killer, or the
	// replacement could not be started. The detail names the lost executor and
	// why the run stopped there. A human decides: bring the executor back or
	// bind the project to another, then press Run.
	//
	// It is also a run that ended with the agent running it (Task 57): the
	// device's agent was restarted by a system update, an upgrade or a crash, or
	// the device was rebooted, and is back. Nothing the run did is known to be
	// why, so the hub starts it again by itself: the pause carries ResumesAt, a
	// little after the agent came back, and Restarts. Past
	// executors.failover.max_attempts restarts in a row with no task finished
	// in between it carries neither, and waits for a human like any other.
	CodeExecutorLost Code = "executor_lost"
	// CodeDiskLimit is a run whose executor stopped it because its workspace
	// grew past its disk limit — .cloop/sandbox.yaml resources.disk, or an
	// operator's disk ceiling (Task 20405). The detail names both sizes. The
	// run is not retried: the task it was running goes back to pending, and a
	// human decides — free space in the workspace or raise the limit, then
	// press Run. A workspace still over the limit is refused at the next start.
	CodeDiskLimit Code = "disk_limit"
	// CodeStarterUnavailable is a run the hub would have carried on by itself
	// — an automatic resume after a usage cap, a failover's replacement — but
	// could not act for the person who started it (Task 20443): on a hub with
	// single sign-on their Claude Code home is gone (they were offboarded), they
	// are denied on the hub, or nobody can be named. Carrying on would have
	// spent the hub's shared login, or another person's. The detail names who
	// and why. A human decides: start the run as themselves, which acts on
	// their own account.
	CodeStarterUnavailable Code = "starter_unavailable"
	// CodePoolCapacity is a run waiting in an executor pool's queue for a
	// runner (Task 20482): the project is bound to a pool, none of whose
	// runners was free when the run was started, and its controller has been
	// asked for one. Not an error, and it ends on its own: the hub starts the
	// run on the first runner that can take it. The detail names the pool and
	// says why nothing runs yet. Stop takes the run out of the queue.
	CodePoolCapacity Code = "pool_capacity"
	// CodeReadersChanged is a run that stopped at a task boundary because a
	// project it had been given to read no longer lists its project as a
	// reader (Task 20501), or the hub could not confirm that it still does.
	// The project it read is mounted for the whole of a run, so the run ends
	// rather than start another task with it, and the hub starts it again at
	// once — that run is given only what the readers lists name now. Like a
	// usage cap it carries ResumesAt, set to the moment it stopped.
	CodeReadersChanged Code = "readers_changed"
	// CodeWorkAdded is a run that reached the end of its plan on an executor
	// that works from a copy of it — a device, a Pod, a feature's isolated
	// run — while tasks were added to the hub's plan, or reset there, after
	// the copy was made (Task 20516). The run could not have started them:
	// the copy it was sent is the only plan it had. A run on the hub's own
	// host reads the plan as it changes and would have carried on with them,
	// so the hub carries on for it, starting a run of the plan as it stands
	// now at once. The detail names the tasks. Like a readers change it
	// carries ResumesAt, set to the moment the run came back.
	CodeWorkAdded Code = "work_added"
	// CodeCustomerBudget is a run its customer's standing holds (Task 20527):
	// the customer reached a monthly budget cap that stops runs, its prepaid
	// credit is used up, or its billing account is past due or suspended. A
	// run that was going stops at its next task boundary rather than in the
	// middle of a task; a run that was about to start is refused. The detail
	// names the customer and every cause. A hold made of reached caps alone
	// lifts when the budget period ends, so its pause carries ResumesAt — the
	// period's end — and the hub resumes it then, as it does a usage cap; the
	// hub also resumes it as soon as the hold lifts earlier, when a cap is
	// raised, credit is added or the account is settled.
	CodeCustomerBudget Code = "customer_budget"
	// CodeExecutorUnreachable is a run on a device that is not answering, which
	// the run waits for (Task 57): the project's working copy is on that device
	// and nowhere else, so no other executor could go on with it. It is how the
	// hub shows the run while that lasts, and is never stored: the run ends, or
	// goes on, by what the device says when it is back, and may have been
	// working all along — see RunWaits. The detail names the device and since
	// when. Stop ends the wait, and so does a day of it, which makes the run one
	// whose executor was lost.
	CodeExecutorUnreachable Code = "executor_unreachable"
)

// ExitStateNotPersisted is the exit status of a `cloop run` that stopped for
// CodeStateNotPersisted: 74, sysexits' EX_IOERR. It is the account that
// survives when the database takes nothing at all — not even the run's own
// pause — so the hub, reading it from the finished workload, can still say
// why the run ended rather than only that it did. It lives here, beside the
// code it stands for, so the hub need not import the orchestrator to read it.
const ExitStateNotPersisted = 74

// codeLabels is the operator-facing noun for each code, used when a Reason
// carries no detail of its own.
var codeLabels = map[Code]string{
	CodeUsageCap:            "subscription usage cap reached",
	CodeBudget:              "budget limit reached",
	CodeTokenBudget:         "token budget reached",
	CodeStepLimit:           "step limit reached",
	CodeApproval:            "waiting for approval",
	CodeAbort:               "run aborted",
	CodeCancelled:           "run interrupted",
	CodePlanOnly:            "plan-only mode",
	CodeIdle:                "no runnable tasks",
	CodeOperator:            "stopped by operator",
	CodeStale:               "previous run ended unexpectedly",
	CodeStateNotPersisted:   "run progress could not be saved",
	CodeUncommittedWork:     "work left uncommitted",
	CodeDiskLow:             "disk space low",
	CodeExecutorLost:        "executor lost",
	CodeDiskLimit:           "workspace over its disk limit",
	CodeStarterUnavailable:  "starter's Claude account unavailable",
	CodePoolCapacity:        "waiting for pool capacity",
	CodeReadersChanged:      "a project it reads stopped listing it",
	CodeWorkAdded:           "work was added while it ran",
	CodeCustomerBudget:      "held by its customer's budget",
	CodeExecutorUnreachable: "waiting for its executor",
}

// Known reports whether c is a code this package defines. The persistence
// layer uses it to drop garbage rather than surface a code the UI cannot
// render.
func Known(c Code) bool {
	_, ok := codeLabels[c]
	return ok
}

// Codes returns every defined code. Order is stable so tests and generated
// documentation do not churn.
func Codes() []Code {
	return []Code{
		CodeUsageCap, CodeBudget, CodeTokenBudget, CodeStepLimit,
		CodeApproval, CodeAbort, CodeCancelled, CodePlanOnly,
		CodeIdle, CodeOperator, CodeStale, CodeStateNotPersisted,
		CodeUncommittedWork, CodeDiskLow, CodeExecutorLost, CodeDiskLimit,
		CodeStarterUnavailable, CodePoolCapacity, CodeReadersChanged,
		CodeWorkAdded, CodeCustomerBudget, CodeExecutorUnreachable,
	}
}

// Reason is the structured explanation persisted alongside Status.
type Reason struct {
	// Code is the machine-readable category. Always set.
	Code Code `json:"code"`
	// Detail is one operator-facing sentence fragment naming the specific
	// cause — "5-hour cap reached", "daily budget of $20 spent". It is
	// prose for a human; never switch on it.
	Detail string `json:"detail,omitempty"`
	// ResumesAt is when the condition lifts on its own, for the pauses where
	// that instant is actually known: CodeUsageCap, whose window's reset the
	// OAuth usage API reports, CodeReadersChanged and CodeWorkAdded, which
	// lift at once, CodeCustomerBudget, whose hold of reached caps lifts when
	// the budget period ends, and CodeExecutorLost for a run whose agent was
	// restarted and is back. The hub resumes each without a human. Nil means
	// "nobody knows; a human decides".
	ResumesAt *time.Time `json:"resumes_at,omitempty"`
	// Restarts is, for a CodeExecutorLost pause the hub resumes, how many times
	// in a row it will then have started the run again without a task being
	// finished in between. The run it starts carries the count on, which is
	// what bounds it.
	Restarts int `json:"restarts,omitempty"`
	// TaskID is the task the pause is about, when it is about one: the human
	// review gate the run stopped at (Task 20477), or the task whose
	// interactive approval was declined. It lets a reader go straight to the
	// decision the run is waiting on. Zero for a pause about the run as a
	// whole.
	TaskID int `json:"task_id,omitempty"`
}

// New builds a Reason with no known resume time.
func New(code Code, detail string) Reason {
	return Reason{Code: code, Detail: strings.TrimSpace(detail)}
}

// NewForTask builds a Reason about one task, with no known resume time.
func NewForTask(code Code, detail string, taskID int) Reason {
	r := New(code, detail)
	if taskID > 0 {
		r.TaskID = taskID
	}
	return r
}

// NewUntil builds a Reason that lifts by itself at resumesAt. A zero time is
// treated as unknown, so callers may pass a reset time straight through
// without first checking whether the provider supplied one.
func NewUntil(code Code, detail string, resumesAt time.Time) Reason {
	r := New(code, detail)
	if !resumesAt.IsZero() {
		t := resumesAt.UTC()
		r.ResumesAt = &t
	}
	return r
}

// Label is the human detail, falling back to the code's own noun when the
// caller supplied none.
func (r *Reason) Label() string {
	if r == nil {
		return ""
	}
	if d := strings.TrimSpace(r.Detail); d != "" {
		return d
	}
	if l, ok := codeLabels[r.Code]; ok {
		return l
	}
	return string(r.Code)
}

// Summary renders the one-line form the CLI and logs use:
//
//	5-hour cap reached, resumes 14:50
//
// The clock is rendered in loc so a terminal shows the operator's own wall
// time. The Web UI does its own formatting from ResumesAt instead, because
// only the browser knows the reader's timezone.
func (r *Reason) Summary(loc *time.Location) string {
	if r == nil {
		return ""
	}
	label := r.Label()
	if r.ResumesAt == nil {
		return label
	}
	if loc == nil {
		loc = time.UTC
	}
	return fmt.Sprintf("%s, resumes %s", label, r.ResumesAt.In(loc).Format("15:04"))
}

// AutoResumable reports whether this pause has cleared by now and can be
// restarted without asking a human.
//
// Only CodeUsageCap, CodeReadersChanged, CodeWorkAdded, CodeCustomerBudget and
// CodeExecutorLost qualify. Every other code either needs a decision (a
// declined approval, a raised budget) or describes a run that was not meant to
// continue at all (plan-only, operator stop) — resuming those on a timer would
// override the very intent that stopped them. A readers change stopped the run
// only so that the next task starts in a run given what the readers lists name
// now, work added while a run was out is work it would have carried on with had
// it seen it, and a customer budget pause carries ResumesAt only when its hold
// lifts by itself at the end of the budget period — the hub checks the hold
// again before it resumes one. A lost executor's pause carries ResumesAt only
// when the executor is back and the run ended for no reason of its own.
func (r *Reason) AutoResumable(now time.Time) bool {
	return r.ResumedByHub() && !now.Before(*r.ResumesAt)
}

// ResumedByHub reports whether the hub restarts this pause by itself once its
// ResumesAt has come: a usage cap, a readers change, work added while the run
// was out or a customer budget hold, that knows when it lifts, or a run whose
// agent was restarted under it.
func (r *Reason) ResumedByHub() bool {
	if r == nil || r.ResumesAt == nil {
		return false
	}
	switch r.Code {
	case CodeUsageCap, CodeReadersChanged, CodeWorkAdded, CodeCustomerBudget, CodeExecutorLost:
		return true
	}
	return false
}

// ResumedAtOnce reports whether the hub restarts this pause as soon as the run
// that recorded it has been settled, rather than at its next sweep: a readers
// change or work added while the run was out, which lift the moment they are
// recorded, and a run whose agent was restarted under it, moments later. None
// waits on anything the hub's auto-resume setting is about —
// ui.auto_resume_on_cap_reset governs restarts after a usage cap — so the hub
// restarts them whatever it says.
func (r *Reason) ResumedAtOnce() bool {
	if !r.ResumedByHub() {
		return false
	}
	switch r.Code {
	case CodeReadersChanged, CodeWorkAdded, CodeExecutorLost:
		return true
	}
	return false
}

// RunWaits reports whether the run that recorded this pause is still alive,
// waiting the condition out itself.
//
// Only CodeDiskLow (Task 20381) and CodeExecutorUnreachable (Task 57) qualify.
// Every other pause ends the run that wrote it, so "paused" means nothing is
// executing and a Start is in order. A disk_low pause does not: the run holds
// its place, checks free space every minute and carries on unprompted, and the
// operator's move is Stop. Nor does a run whose device cannot be reached: it is
// as alive as anybody knows, and a second one must not be started beside it.
// Whatever shows a project as running, or decides that a run claiming to be
// alive has died, has to count these as a live run — otherwise the dashboard
// offers Start on a project that is executing, and a run killed while it waited
// keeps saying it is waiting forever.
//
// Deliberately not AutoResumable: the hub restarting a run that is already
// waiting would put a second harness in the same working tree.
func (r *Reason) RunWaits() bool {
	return r != nil && (r.Code == CodeDiskLow || r.Code == CodeExecutorUnreachable)
}

// Normalize returns the reason that should be stored against a run in the
// given status, or nil when none should be.
//
// It enforces the invariant that a pause reason exists only for a paused run.
// Persisting it at exactly one funnel — rather than expecting ~26 call sites
// to clear the field on the way out of "paused" — is what keeps a resumed run
// from still claiming it is waiting on a cap that lifted hours ago.
func Normalize(status string, r *Reason) *Reason {
	if r == nil || status != "paused" || !Known(r.Code) {
		return nil
	}
	out := *r
	out.Detail = strings.TrimSpace(out.Detail)
	if out.ResumesAt != nil {
		t := out.ResumesAt.UTC()
		out.ResumesAt = &t
	}
	return &out
}
