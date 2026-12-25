// Package pm holds cloop's task plan: the Task and Plan types, and the prompts
// that decompose a project goal into concrete tasks, which are then executed
// and verified one at a time.
package pm

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/kb"
	"github.com/blechschmidt/cloop/pkg/promptstats"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/requirements"
	"github.com/blechschmidt/cloop/pkg/skill"
)

// TaskStatus represents the state of a task.
type TaskStatus string

const (
	TaskPending    TaskStatus = "pending"
	TaskInProgress TaskStatus = "in_progress"
	TaskDone       TaskStatus = "done"
	TaskFailed     TaskStatus = "failed"
	TaskSkipped    TaskStatus = "skipped"
	TaskTimedOut   TaskStatus = "timed_out"
)

// AgentRole defines specialized AI expertise for a task category.
// The role shapes the AI's perspective and focus during task execution.
type AgentRole string

const (
	RoleBackend  AgentRole = "backend"  // API, server, database, business logic
	RoleFrontend AgentRole = "frontend" // UI, UX, HTML, CSS, JavaScript/TypeScript
	RoleTesting  AgentRole = "testing"  // Unit, integration, e2e, and benchmark tests
	RoleSecurity AgentRole = "security" // Auth, permissions, hardening, threat modeling
	RoleDevOps   AgentRole = "devops"   // CI/CD, Docker, deployment, infrastructure
	RoleData     AgentRole = "data"     // Databases, migrations, data modeling, ETL
	RoleDocs     AgentRole = "docs"     // Documentation, README, API docs, comments
	RoleReview   AgentRole = "review"   // Code review, quality, refactoring
)

// RoleSystemPrompt returns a role-specific system context prepended to task execution prompts.
// Returns empty string for unknown roles or empty role (generic execution).
func RoleSystemPrompt(role AgentRole) string {
	switch role {
	case RoleBackend:
		return "You are a senior backend engineer. Focus on correctness, performance, and maintainability. " +
			"Apply best practices for API design, error handling, database interaction, and security. " +
			"Prefer explicit error handling and well-structured code over brevity.\n\n"
	case RoleFrontend:
		return "You are a senior frontend engineer. Focus on user experience, accessibility, and performance. " +
			"Apply best practices for component structure, state management, and responsive design. " +
			"Ensure cross-browser compatibility and follow the project's existing UI conventions.\n\n"
	case RoleTesting:
		return "You are a test engineering expert. Write comprehensive, maintainable tests that give real confidence. " +
			"Cover happy paths, edge cases, and error conditions. Avoid over-mocking — prefer integration tests " +
			"where feasible. Ensure tests are deterministic and fast.\n\n"
	case RoleSecurity:
		return "You are a security engineer. Think like an attacker, build like a defender. " +
			"Review for OWASP Top 10 vulnerabilities, injection flaws, broken auth, and data exposure. " +
			"Validate all inputs, enforce least-privilege, and document security decisions.\n\n"
	case RoleDevOps:
		return "You are a DevOps/platform engineer. Focus on reliability, repeatability, and observability. " +
			"Apply best practices for containerization, CI/CD pipelines, infrastructure-as-code, and monitoring. " +
			"Ensure configurations are idempotent and rollback-safe.\n\n"
	case RoleData:
		return "You are a data engineer. Focus on data integrity, query performance, and schema correctness. " +
			"Design schemas with normalization and indexing in mind. Write efficient queries and safe migrations " +
			"that can be rolled back. Document data models clearly.\n\n"
	case RoleDocs:
		return "You are a technical writer and documentation engineer. Write clear, accurate, and complete documentation. " +
			"Focus on the reader's perspective — explain the 'why' not just the 'what'. " +
			"Keep docs concise, well-organized, and always synchronized with the code.\n\n"
	case RoleReview:
		return "You are a code reviewer and refactoring expert. Focus on code quality, readability, and maintainability. " +
			"Identify code smells, unnecessary complexity, and opportunities for simplification. " +
			"Enforce consistency with project conventions and flag any correctness issues.\n\n"
	default:
		return ""
	}
}

// ValidRoles returns all known role names as strings (for help text and validation).
func ValidRoles() []string {
	return []string{
		string(RoleBackend),
		string(RoleFrontend),
		string(RoleTesting),
		string(RoleSecurity),
		string(RoleDevOps),
		string(RoleData),
		string(RoleDocs),
		string(RoleReview),
	}
}

// Annotation is a timestamped note attached to a task.
// Author is either "user" (from CLI) or "ai" (added by the orchestrator).
type Annotation struct {
	Timestamp time.Time `json:"timestamp"`
	Author    string    `json:"author"` // "user" or "ai"
	Text      string    `json:"text"`
}

// LinkKind classifies an external link attached to a task.
type LinkKind string

const (
	LinkKindTicket   LinkKind = "ticket"   // bug tracker issue (e.g. GitHub Issues, Jira)
	LinkKindPR       LinkKind = "pr"       // pull / merge request
	LinkKindDoc      LinkKind = "doc"      // documentation page
	LinkKindArtifact LinkKind = "artifact" // build artifact, download, or generic URL
)

// Link is an external URL associated with a task (ticket, PR, doc, artifact).
type Link struct {
	URL   string   `json:"url"`
	Label string   `json:"label,omitempty"`
	Kind  LinkKind `json:"kind"`
}

// DetectLinkKind infers a LinkKind from a URL string using simple pattern matching.
// Callers can override the detected kind with an explicit flag.
func DetectLinkKind(rawURL string) LinkKind {
	u := strings.ToLower(rawURL)
	switch {
	case strings.Contains(u, "github.com") && strings.Contains(u, "/issues/"):
		return LinkKindTicket
	case strings.Contains(u, "github.com") && strings.Contains(u, "/issues"):
		return LinkKindTicket
	case strings.Contains(u, "github.com") && strings.Contains(u, "/pull/"):
		return LinkKindPR
	case strings.Contains(u, "github.com") && strings.Contains(u, "/pull"):
		return LinkKindPR
	case strings.Contains(u, "jira.") || strings.Contains(u, "/jira/") || strings.Contains(u, "atlassian.net/browse/"):
		return LinkKindTicket
	case strings.Contains(u, "linear.app"):
		return LinkKindTicket
	case strings.HasPrefix(u, "https://docs.") || strings.HasPrefix(u, "http://docs.") ||
		strings.Contains(u, "/docs/") || strings.Contains(u, "readthedocs.") ||
		strings.Contains(u, "confluence."):
		return LinkKindDoc
	default:
		return LinkKindArtifact
	}
}

// AddAnnotation appends a new annotation to the task.
func AddAnnotation(task *Task, author, text string) {
	task.Annotations = append(task.Annotations, Annotation{
		Timestamp: time.Now(),
		Author:    author,
		Text:      text,
	})
}

// Task is a single unit of work derived from the project goal.
type Task struct {
	ID          int        `json:"id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Priority    int        `json:"priority"` // 1 = highest
	Status      TaskStatus `json:"status"`
	// Kind says what the entry is (Task 20477): work for an agent, the
	// default, or a human review gate that holds the queue until someone
	// approves it. See humangate.go. A definition field, set when the entry
	// is created.
	Kind             TaskKind     `json:"kind,omitempty"`
	Role             AgentRole    `json:"role,omitempty"`       // specialized agent role for this task
	DependsOn        []int        `json:"depends_on,omitempty"` // IDs of tasks that must complete before this one
	Result           string       `json:"result,omitempty"`
	StartedAt        *time.Time   `json:"started_at,omitempty"`
	CompletedAt      *time.Time   `json:"completed_at,omitempty"`
	Deadline         *time.Time   `json:"deadline,omitempty"`          // optional SLA deadline; overdue tasks are auto-boosted to P1
	VerifyRetries    int          `json:"verify_retries,omitempty"`    // number of times task was re-queued by verifier
	GitHubIssue      int          `json:"github_issue,omitempty"`      // linked GitHub issue number (0 = none)
	EstimatedMinutes int          `json:"estimated_minutes,omitempty"` // AI-predicted duration
	ActualMinutes    int          `json:"actual_minutes,omitempty"`    // measured duration (set on completion)
	ArtifactPath     string       `json:"artifact_path,omitempty"`     // path to the full AI response artifact file
	FailureDiagnosis string       `json:"failure_diagnosis,omitempty"` // AI diagnosis of what went wrong on failure
	Tags             []string     `json:"tags,omitempty"`              // user-defined labels for filtering
	FailCount        int          `json:"fail_count,omitempty"`        // number of times this task has been marked failed
	HealAttempts     int          `json:"heal_attempts,omitempty"`     // number of auto-heal re-attempts made for this task
	Annotations      []Annotation `json:"annotations,omitempty"`       // timestamped notes from user or AI
	Condition        string       `json:"condition,omitempty"`         // optional gate: "$cmd" = shell check, else AI yes/no prompt
	Recurrence       string       `json:"recurrence,omitempty"`        // legacy cron recurrence (Task 86): the hub moves it into a schedule once and clears it (Task 20544)
	NextRunAt        *time.Time   `json:"next_run_at,omitempty"`       // the legacy recurrence's next trigger, cleared with it
	RequiresApproval bool         `json:"requires_approval,omitempty"` // task must be interactively approved before execution
	Approved         bool         `json:"approved,omitempty"`          // pre-approved via 'cloop task approve'; bypasses interactive gate
	MaxMinutes       int          `json:"max_minutes,omitempty"`       // per-task execution time budget in minutes (0 = no limit)
	Assignee         string       `json:"assignee,omitempty"`          // team member assigned to this task
	ExternalURL      string       `json:"external_url,omitempty"`      // URL of the external resource (e.g. GitHub PR)
	Links            []Link       `json:"links,omitempty"`             // external URLs/tickets/docs associated with this task
	Pinned           bool         `json:"pinned,omitempty"`            // pinned tasks always appear at the top of task lists
	TDDStatus        string       `json:"tdd_status,omitempty"`        // TDD verification outcome: "pass", "fail", or "skipped"
	TDDScore         int          `json:"tdd_score,omitempty"`         // TDD score 0-100 (percentage of acceptance criteria met)
	SprintID         int          `json:"sprint_id,omitempty"`         // sprint this task belongs to (0 = unassigned)
	ComplexitySize   string       `json:"complexity_size,omitempty"`   // T-shirt size: XS/S/M/L/XL (set by ai-complexity)
	StoryPoints      int          `json:"story_points,omitempty"`      // Fibonacci story points: 1/2/3/5/8/13 (set by ai-complexity)
	// ChainInput holds the previous task's output when this task is part of a pipeline
	// chain (tagged "chain:<uuid>"). It is runtime-only and never persisted: it is a
	// copy of up to 16 MiB of transcript, so the orchestrator derives it again from
	// the stored predecessor when it dispatches the task (ensureChainInput) rather
	// than writing it into every save.
	ChainInput string `json:"-"`
	// OnSuccess lists task IDs to activate (keep pending) when this task succeeds.
	// Tasks in OnFailure are skipped when the success branch is taken.
	OnSuccess []string `json:"on_success,omitempty"`
	// OnFailure lists task IDs to activate (keep pending) when this task fails.
	// Tasks in OnSuccess are skipped when the failure branch is taken.
	OnFailure []string `json:"on_failure,omitempty"`
	// RiskScore is the cached AI likelihood/risk score 1-10 (set by ai-risk-matrix).
	RiskScore int `json:"risk_score,omitempty"`
	// ImpactScore is the cached AI strategic impact score 1-10 (set by ai-risk-matrix or ai-impact).
	ImpactScore int `json:"impact_score,omitempty"`
	// RetryBudget caps the total number of provider attempts this task is
	// allowed to consume across all DoWithRetry calls (Task 20114). Zero
	// or unset means use provider.DefaultRetryBudget. Tasks known to be
	// expensive or experimental can set a tighter cap to bound the blast
	// radius of repeated provider failures.
	RetryBudget int `json:"retry_budget,omitempty"`
	// Requirements are the ids of the project's requirements this task
	// implements, R-3 as 3 (Task 20460). The orchestrator hands the agent each
	// one's title, details and tests as the task's acceptance contract. A
	// definition field: set from the dashboard, `cloop task add/edit
	// --requirement` and a requirement's "Add a task" actions, each of which
	// checks the ids against the task's own project, and pruned when a
	// requirement is deleted.
	Requirements []int `json:"requirements,omitempty"`
	// ScheduleID and FireAt name the schedule firing that created the task
	// (Task 20544): the schedule's id in the hub's control plane, and the
	// firing, in UTC. Every firing creates a task of its own, so a schedule's
	// history is its tasks. Set when the task is created and never changed;
	// empty for a task no firing created. A recurring task moved into a
	// schedule carries the schedule's id and no firing.
	ScheduleID string     `json:"schedule_id,omitempty"`
	FireAt     *time.Time `json:"fire_at,omitempty"`
	// WriteBackBranch and WriteBackCommit record where an isolated executor
	// left this task's work (Task 20180). They are set only for a task that
	// ran somewhere the hub does not share a filesystem with: a local run's
	// changes are already in the working tree, so there is no branch to name
	// and nothing to point a reviewer at. When they are empty, the result was
	// produced in place; when they are set, the work is only reachable by
	// fetching the named branch.
	WriteBackBranch string `json:"write_back_branch,omitempty"`
	WriteBackCommit string `json:"write_back_commit,omitempty"`
	// ExecutorID, ExecutorKind and Isolation record *where* this task ran
	// (Task 20244). The hub's headline claim is that it never spawns a
	// harness on the host; without these the claim is unauditable after the
	// fact, because executor identity otherwise exists only in the
	// project_executors binding — which says where the project's *next* task
	// would go, not where this one went — and in audit payloads that are
	// scoped to a dispatch rather than to a task.
	//
	// They are stamped at task start, not at completion, so a task that is
	// still in flight is attributable too: "what is running on that edge
	// device right now" is the question an operator asks during an incident,
	// and a field that only appears at completion cannot answer it.
	//
	// Isolation is the boundary strength the executor advertised
	// ("none" | "container" | "vm" | "remote"), mirroring
	// executor.Capabilities.Isolation. Kind mirrors executor.Kind()
	// ("localprocess" | "container" | "remote" | "kubernetes"). Held as
	// strings rather than the executor package's named types to keep pm free
	// of a dependency on the execution layer — pm is the data model that the
	// CLI, the TUI and the exporters all load, and none of them place work.
	//
	// Isolation "none" or kind "localprocess" means the harness ran as a
	// child process of the hub with the host's filesystem and network. That
	// is the case the UI renders differently on purpose: it is legitimate for
	// a developer's own machine and is precisely what must never happen
	// silently on a shared hub.
	ExecutorID   string `json:"executor_id,omitempty"`
	ExecutorKind string `json:"executor_kind,omitempty"`
	Isolation    string `json:"isolation,omitempty"`
	// ExecutorPool and ExecutorRunner name the executor pool and the runner
	// behind ExecutorID when the task ran on a pool's runner (Task 20486): an
	// ephemeral agent whose id says nothing to a person and which the control
	// plane forgets once it is retired. Not stored with the task: the readers
	// join them in from the placement the hub records in the project's
	// database as it hands the run over.
	ExecutorPool   string `json:"executor_pool,omitempty"`
	ExecutorRunner string `json:"executor_runner,omitempty"`
	// RunID names the execution this task was dispatched into (Task 20282).
	//
	// It is the join key between this task's audit rows and the secret-lease
	// rows the hub wrote when it started the run — "which leases did task 63
	// hold" has as many answers as task 63 has attempts, and only a per-run
	// token makes the question answerable exactly.
	//
	// Stamped at start alongside the executor fields, and deliberately *not*
	// cleared when a task is reset: the run id belongs to the attempt that is
	// ending, and the terminal audit row is written after the reset. It is
	// overwritten by the next attempt's dispatch.
	RunID string `json:"run_id,omitempty"`
	// Background records work the agent harness left running after it claimed
	// to be finished (Task 20205), so the UI can show why a task waited, or
	// why it was not accepted as done.
	Background *BackgroundWork `json:"background,omitempty"`
	// Abort records that this task's stored summary is a provider or harness
	// refusal rather than work (Task 20224). It is set by the orchestrator's
	// pre-completion sweep and is what stops a plan full of usage-limit
	// messages counting as finished. See abort.go for the lifecycle.
	Abort *TaskAbort `json:"abort,omitempty"`
	// Review records what the project's review gate decided about this task's
	// changes, and which of the pushes it held were published (Task 20357).
	// Nil when the gate was off. See review.go.
	Review *TaskReview `json:"review,omitempty"`
	// RequirementsCheck records what the project's requirements gate found
	// when it last checked this task's work (Task 20461): each requirement's
	// verdict, which of them kept the task from being done, and which are
	// regressions. Nil when the gate was off or never reached the task. See
	// requirementsgate.go.
	RequirementsCheck *TaskRequirementsCheck `json:"requirements_check,omitempty"`
	// Citations are the knowledge-source documents the task's latest run was
	// given as reference material or read through the hub's knowledge search
	// (Task 20472): title, URL and source each. Written by the run, like its
	// outcome; see citation.go.
	Citations []Citation `json:"citations,omitempty"`
	// Quarantine marks a task the control plane suspects of taking down the
	// nodes that ran it (Task 20391): two or more distinct executors went
	// unreachable while it was running. It runs again only after an explicit
	// reset. See quarantine.go.
	//
	// Not a plan_tasks column: it lives in task_quarantine, written by the
	// failover that marks it and deleted by the reset that clears it, and by
	// nothing else. A run's save holds a copy of the plan loaded before the
	// mark existed, and must be able to neither write it back nor away.
	Quarantine *TaskQuarantine `json:"quarantine,omitempty"`
	// AttachmentCount is how many files are attached to the task (Task
	// 20428): reports, charts, screenshots and exports a run left in its
	// outbox, or files attached by hand.
	//
	// Derived, and not a plan_tasks column: the readers count the task's rows
	// in task_attachments, which only an attach and a delete write. A run's
	// save holds a copy of the plan loaded before its files were attached, and
	// must not be able to write a count back over them.
	AttachmentCount int `json:"attachment_count,omitempty"`
	// Stop says why this task's execution was ended from outside its run, set
	// by whoever settles the run for the one save that records the end — the
	// hub, for a workload its executor stopped at its disk limit (Task 20405).
	// It is what that save's task.finish row carries as structured fields.
	//
	// Never persisted, and not a plan_tasks column: the durable account is the
	// note written beside it, which the task keeps; this exists only so the
	// terminal audit row can say "disk_limit" and both sizes as fields an
	// auditor can query, rather than as prose.
	Stop *TaskStop `json:"-"`
}

// StopDiskLimit is TaskStop.Cause for an execution its executor stopped
// because the workspace grew past its disk limit.
const StopDiskLimit = "disk_limit"

// StopAgentRestarted is TaskStop.Cause for an execution that ended with the
// agent running it on its device: the agent was restarted, or the device was
// (Task 57).
const StopAgentRestarted = "agent_restarted"

// TaskStop is why an execution was ended from outside its run.
type TaskStop struct {
	// Cause is the machine-readable reason: StopDiskLimit or
	// StopAgentRestarted.
	Cause string
	// Detail is the sentence naming it, with its numbers.
	Detail string
	// DiskUsedMB and DiskLimitMB are the measured workspace and the limit it
	// was held to, for a disk-limit stop.
	DiskUsedMB  int64
	DiskLimitMB int
}

// BackgroundWork records processes an agent left running after it reported the
// task complete, and how that resolved.
//
// It is persisted on the task rather than only logged because it answers two
// questions an operator asks later: why did this task take twenty minutes, and
// why was this task not marked done when its own output said TASK_DONE.
type BackgroundWork struct {
	// State is "waiting" while cloop is blocked on the work, "drained" once it
	// finished, and "abandoned" when it outlived its budget.
	State BackgroundState `json:"state"`
	// Detected is how many processes were still running.
	Detected int `json:"detected"`
	// Commands names them, for diagnosis.
	Commands []string `json:"commands,omitempty"`
	// WaitedSeconds is how long cloop blocked on the work.
	WaitedSeconds int `json:"waited_seconds,omitempty"`
	// Terminated is how many processes were killed after outliving the budget.
	Terminated int `json:"terminated,omitempty"`
	// DetectedAt is when the work was first seen.
	DetectedAt time.Time `json:"detected_at"`
}

// BackgroundState is the lifecycle of background work left by an agent.
type BackgroundState string

const (
	// BackgroundWaiting means cloop is currently blocked on the work. A task
	// in this state is running, not finished, however complete its own output
	// claims to be.
	BackgroundWaiting BackgroundState = "waiting"
	// BackgroundDrained means the work finished on its own and the task's
	// result can be trusted.
	BackgroundDrained BackgroundState = "drained"
	// BackgroundAbandoned means the work outlived its budget. The task is not
	// complete: its output describes work that had not finished.
	BackgroundAbandoned BackgroundState = "abandoned"
)

// Pending reports whether the task is still blocked on background work.
func (b *BackgroundWork) Pending() bool {
	return b != nil && b.State == BackgroundWaiting
}

// Plan is the full task plan for a goal.
type Plan struct {
	Goal    string  `json:"goal"`
	Tasks   []*Task `json:"tasks"`
	Version int     `json:"version"`
}

// SortPinnedFirst returns a shallow copy of tasks sorted so that pinned tasks
// come first, preserving original order within each group. It does NOT mutate
// the input slice.
func SortPinnedFirst(tasks []*Task) []*Task {
	out := make([]*Task, 0, len(tasks))
	for _, t := range tasks {
		if t.Pinned {
			out = append(out, t)
		}
	}
	for _, t := range tasks {
		if !t.Pinned {
			out = append(out, t)
		}
	}
	return out
}

// LessByExecutionOrder reports whether a runs before b.
//
// This is the single definition of "the order tasks run in", and the dashboard's
// Tasks tab renders pending rows through the same three keys so that the list a
// user is looking at *is* the run queue. Before Task 20299 there was no such
// definition: the sequential path compared Priority, the parallel path compared
// nothing at all (it dispatched in plan order, which is ID order after a load),
// and the dashboard floated pinned rows to the top — so the same plan had three
// different answers and dragging a row changed only one of them.
//
// The keys, in order:
//
//  1. Pinned. `cloop task pin` documents itself as marking a high-priority task
//     to "always appear at top", and a queue whose top entry is not the next
//     thing to run is not a queue. Pinning is therefore a scheduling decision,
//     not a decoration.
//  2. Priority ascending — 1 is the most urgent. This is what the drag-to-reorder
//     endpoint rewrites, so a drag is expressed in the same units the scheduler
//     already reads.
//  3. ID ascending, to break ties by creation order. Without it the order of
//     equal-priority tasks would depend on slice order, which differs between a
//     freshly decomposed plan (append order) and one read back from SQLite
//     (ORDER BY id) — the same plan would run in two different orders depending
//     on whether the hub had restarted.
func LessByExecutionOrder(a, b *Task) bool {
	if a.Pinned != b.Pinned {
		return a.Pinned
	}
	if a.Priority != b.Priority {
		return a.Priority < b.Priority
	}
	return a.ID < b.ID
}

// SortByExecutionOrder returns a shallow copy of tasks in the order they run.
// It does NOT mutate the input slice — callers hold the plan's own backing
// array, and reordering it underneath them would change which task a pending
// index refers to.
func SortByExecutionOrder(tasks []*Task) []*Task {
	out := make([]*Task, len(tasks))
	copy(out, tasks)
	sort.SliceStable(out, func(i, j int) bool {
		return LessByExecutionOrder(out[i], out[j])
	})
	return out
}

// PinnedCount returns the number of pinned tasks in the slice.
func PinnedCount(tasks []*Task) int {
	n := 0
	for _, t := range tasks {
		if t.Pinned {
			n++
		}
	}
	return n
}

// TaskMatchesTags returns true when the task has at least one tag in filter,
// or when filter is empty (no filter active). Always returns true if the task
// has no tags and the filter is also empty.
func TaskMatchesTags(task *Task, filter []string) bool {
	if len(filter) == 0 {
		return true
	}
	for _, f := range filter {
		for _, t := range task.Tags {
			if t == f {
				return true
			}
		}
	}
	return false
}

// NewPlan creates an empty plan for a goal.
func NewPlan(goal string) *Plan {
	return &Plan{Goal: goal, Tasks: []*Task{}, Version: 1}
}

// TaskByID returns the task with the given ID, or nil if not found.
func (p *Plan) TaskByID(id int) *Task {
	for _, t := range p.Tasks {
		if t.ID == id {
			return t
		}
	}
	return nil
}

// DepsReady returns true when all of this task's dependencies are done or skipped.
func (p *Plan) DepsReady(t *Task) bool {
	for _, depID := range t.DependsOn {
		for _, dep := range p.Tasks {
			if dep.ID == depID {
				if dep.Status != TaskDone && dep.Status != TaskSkipped {
					return false
				}
				break
			}
		}
	}
	return true
}

// depIsTerminalFailure returns true when a dependency has failed or timed out (unrecoverable).
func depIsTerminalFailure(dep *Task) bool {
	return dep.Status == TaskFailed || dep.Status == TaskTimedOut
}

// NextTask returns the pending task that runs next: the first of ReadyTasks in
// execution order. It agrees with GateTasks by construction — both take the
// head of the same sorted candidate set — which is what stops the CLI's "next
// task" readouts (cloop task next, cloop context, cloop prioritize) from naming
// a different task than the orchestrator actually picks.
func (p *Plan) NextTask() *Task {
	ready := p.ReadyTasks()
	if len(ready) == 0 {
		return nil
	}
	return ready[0]
}

// ReadyTasks returns all pending tasks whose dependencies are satisfied, in the
// order they run. In parallel mode all of these can run concurrently, but the
// order still decides which ones start first when the worker pool is smaller
// than the queue — so it is sorted here rather than left in plan order, which
// would make a reorder in the UI invisible to every capped parallel run.
//
// Only work is ready: a human review gate is never handed to an agent, and the
// first closed one holds every task after it in execution order until it is
// approved (Task 20477), so those are not ready either.
func (p *Plan) ReadyTasks() []*Task {
	barrier := p.GateBarrier()
	var ready []*Task
	for _, t := range p.Tasks {
		if t.Status == TaskPending && t.IsWork() && p.DepsReady(t) && !HeldBy(barrier, t) {
			ready = append(ready, t)
		}
	}
	return SortByExecutionOrder(ready)
}

// StartableTasks returns the tasks a run starting now could start, in the
// order it would start them: what the orchestrator's gate finds eligible once
// the run has done what it does before it gates anything (Task 20516).
//
// That is ReadyTasks over the plan as such a run sees it. A task a run that
// died left in progress is pending again (stale-task recovery), and a review
// gate a person approved is passed, so the tasks behind it are not held by it
// any more. A quarantined task is not startable: the gate holds it until
// someone resets it.
//
// The plan is not modified. The tasks returned are the plan's own.
func (p *Plan) StartableTasks() []*Task {
	if p == nil {
		return nil
	}
	view := Plan{Tasks: make([]*Task, 0, len(p.Tasks))}
	own := make(map[*Task]*Task, len(p.Tasks))
	for _, t := range p.Tasks {
		if t == nil {
			continue
		}
		v := t
		switch {
		case t.IsWork() && t.Status == TaskInProgress:
			c := *t
			c.Status = TaskPending
			v = &c
		case !t.IsWork() && t.Approved && t.Status == TaskPending:
			c := *t
			c.Status = TaskDone
			v = &c
		}
		own[v] = t
		view.Tasks = append(view.Tasks, v)
	}
	var out []*Task
	for _, v := range view.ReadyTasks() {
		if t := own[v]; !t.Quarantined() {
			out = append(out, t)
		}
	}
	return out
}

// IsComplete returns true if all tasks are done or skipped, or if remaining
// pending tasks are permanently blocked (all their deps include a failed task).
//
// A task recorded as done whose stored summary is an uncleared provider or
// harness refusal does not count (Task 20224). It never ran, so a plan resting
// on it is not finished — and answering otherwise is what let auto-evolve plan
// new work on top of features that were never written. The orchestrator's sweep
// reopens such tasks, but the guard lives here so that every caller asking
// whether the plan is done gets the same truthful answer.
func (p *Plan) IsComplete() bool {
	if len(p.Tasks) == 0 {
		return false
	}
	for _, t := range p.Tasks {
		if t.Status == TaskInProgress {
			return false
		}
		// A closed human review gate is a person's decision still to be
		// made (Task 20477), even with nothing after it: a plan is not
		// finished — and auto-evolve does not plan past it — until it is.
		if t.GateClosed() {
			return false
		}
		if t.Status == TaskDone && t.Abort.Blocks() {
			return false
		}
		if t.Status == TaskPending {
			// Check if this task is permanently blocked
			if !p.PermanentlyBlocked(t) {
				return false
			}
		}
	}
	return true
}

// PermanentlyBlocked returns true if a task can never run because one of its
// dependencies has failed or timed out (and is not retried).
func (p *Plan) PermanentlyBlocked(t *Task) bool {
	for _, depID := range t.DependsOn {
		for _, dep := range p.Tasks {
			if dep.ID == depID && depIsTerminalFailure(dep) {
				return true
			}
		}
	}
	return false
}

// Summary returns a short summary of task completion.
func (p *Plan) Summary() string {
	done, total := 0, len(p.Tasks)
	for _, t := range p.Tasks {
		if t.Status == TaskDone || t.Status == TaskSkipped {
			done++
		}
	}
	return fmt.Sprintf("%d/%d tasks complete", done, total)
}

// CountByStatus returns the number of done (includes skipped) and failed tasks.
// Timed-out tasks are counted as failed.
func (p *Plan) CountByStatus() (done, failed int) {
	for _, t := range p.Tasks {
		switch t.Status {
		case TaskDone, TaskSkipped:
			done++
		case TaskFailed, TaskTimedOut:
			failed++
		}
	}
	return
}

// DecomposePrompt builds the prompt for decomposing a goal into tasks.
// clarifyContext is optional structured Q&A context from the goal clarification
// step; pass "" to omit it.
func DecomposePrompt(goal, instructions, clarifyContext string) string {
	var b strings.Builder
	b.WriteString("You are an AI product manager. Your job is to decompose a project goal into a prioritized list of concrete, executable tasks.\n\n")
	b.WriteString(fmt.Sprintf("## PROJECT GOAL\n%s\n\n", goal))
	if instructions != "" {
		b.WriteString(fmt.Sprintf("## CONSTRAINTS\n%s\n\n", instructions))
	}
	if clarifyContext != "" {
		b.WriteString(clarifyContext)
		b.WriteString("\n")
	}
	b.WriteString("## INSTRUCTIONS\n")
	b.WriteString("Analyze the goal and produce a JSON task plan. Each task must be:\n")
	b.WriteString("- Concrete and independently executable\n")
	b.WriteString("- Ordered by priority (1 = must do first, higher = can do later)\n")
	b.WriteString("- Specific enough that an AI agent can implement it without clarification\n")
	b.WriteString("- Linked to prerequisite tasks via depends_on (list of task IDs that must complete first)\n\n")
	b.WriteString("Output ONLY valid JSON in this exact format (no explanation, no markdown):\n")
	b.WriteString(`{"tasks":[{"id":1,"title":"short title","description":"detailed description of what to do","priority":1,"role":"backend","depends_on":[],"time_estimate_minutes":30},{"id":2,"title":"another task","description":"details","priority":2,"role":"testing","depends_on":[1],"time_estimate_minutes":15}]}`)
	b.WriteString("\n\nAim for 5-15 tasks. Break large tasks into smaller ones.")
	b.WriteString("\nUse depends_on to express real prerequisites. An empty depends_on array means no prerequisites.")
	b.WriteString("\nFor role, choose the best fit from: backend, frontend, testing, security, devops, data, docs, review. Use empty string if none applies.")
	b.WriteString("\nFor time_estimate_minutes, estimate how many minutes a skilled engineer would need. Use realistic estimates (e.g. 15, 30, 60, 120).")
	return b.String()
}

// ExecuteTaskPrompt builds the prompt for executing a specific task.
// workDir is the project root used to load prompt-stats, KB entries, and
// codebase context; pass "" to skip all workDir-based injections.
// noCodeInject disables the automatic codebase context snippet injection
// (equivalent to the --no-context-inject CLI flag).
// Pass a non-nil ProjectContext to include project state (git, file tree).
func ExecuteTaskPrompt(goal, instructions, workDir string, plan *Plan, task *Task, noCodeInject bool, ctx ...*ProjectContext) string {
	var b strings.Builder

	// Prepend adaptive hint derived from historical prompt outcomes when
	// a workDir is available and matching history exists.
	if workDir != "" {
		if records, err := promptstats.Load(workDir); err == nil {
			if hint := promptstats.AdaptiveHint(records, task.Title); hint != "" {
				b.WriteString(hint)
			}
		}
	}

	// Inject role-specific expertise if task has a role assigned.
	if rolePrompt := RoleSystemPrompt(task.Role); rolePrompt != "" {
		b.WriteString(rolePrompt)
	}

	b.WriteString("You are an AI agent executing a task as part of a larger project goal.\n")
	b.WriteString("You have full file system access and can run commands.\n")
	b.WriteString("IMPORTANT: Use your best judgment for all decisions. Do NOT ask for clarification or confirmation. Decide and execute autonomously.\n\n")

	b.WriteString(fmt.Sprintf("## PROJECT GOAL\n%s\n\n", goal))
	if instructions != "" {
		b.WriteString(fmt.Sprintf("## CONSTRAINTS\n%s\n\n", instructions))
	}

	b.WriteString("## CURRENT TASK\n")
	if task.Role != "" {
		b.WriteString(fmt.Sprintf("**Task %d: %s** [role: %s]\n", task.ID, task.Title, task.Role))
	} else {
		b.WriteString(fmt.Sprintf("**Task %d: %s**\n", task.ID, task.Title))
	}
	b.WriteString(fmt.Sprintf("%s\n", task.Description))
	if len(task.DependsOn) > 0 {
		depTitles := []string{}
		for _, depID := range task.DependsOn {
			for _, t := range plan.Tasks {
				if t.ID == depID {
					depTitles = append(depTitles, fmt.Sprintf("#%d %s", t.ID, t.Title))
					break
				}
			}
		}
		b.WriteString(fmt.Sprintf("*Depends on: %s*\n", strings.Join(depTitles, ", ")))
	}
	b.WriteString("\n")

	// Inject previous step output when this task is part of a pipeline chain.
	if task.ChainInput != "" {
		b.WriteString(BuildChainPrompt(task, task.ChainInput))
	}

	// Show completed tasks for context. Only work: a human review gate is a
	// person's decision, and listed here it would read as a task (Task 20477).
	done := []*Task{}
	for _, t := range WorkTasks(plan.Tasks) {
		if t.Status == TaskDone || t.Status == TaskSkipped {
			done = append(done, t)
		}
	}
	if len(done) > 0 {
		b.WriteString("## COMPLETED TASKS (for context)\n")
		for _, t := range done {
			marker := "[x]"
			if t.Status == TaskSkipped {
				marker = "[-]"
			}
			b.WriteString(fmt.Sprintf("- %s Task %d: %s\n", marker, t.ID, t.Title))
			if t.Result != "" {
				summary := t.Result
				if len(summary) > 200 {
					summary = summary[:200] + "..."
				}
				// Indent result lines for readability
				b.WriteString(fmt.Sprintf("  Summary: %s\n", strings.ReplaceAll(summary, "\n", " ")))
			}
		}
		b.WriteString("\n")
	}

	// Show remaining tasks
	pending := []*Task{}
	for _, t := range WorkTasks(plan.Tasks) {
		if t.Status == TaskPending && t.ID != task.ID {
			pending = append(pending, t)
		}
	}
	if len(pending) > 0 {
		b.WriteString("## UPCOMING TASKS (do not work on these now)\n")
		for _, t := range pending {
			b.WriteString(fmt.Sprintf("- [ ] Task %d: %s\n", t.ID, t.Title))
		}
		b.WriteString("\n")
	}

	// Which repositories this run may reach, when a grant gave it any. Read
	// from the lease's own announcement in the environment: a project whose
	// code lives only in granted repositories has none of it checked out, and
	// an agent that is not told they exist works on an empty directory
	// instead (Task 20337). See repoaccess.go.
	b.WriteString(RepositoryAccessSection(os.Getenv))

	// Inject project context if provided
	if len(ctx) > 0 && ctx[0] != nil {
		if formatted := ctx[0].Format(); formatted != "" {
			b.WriteString(formatted)
		}
	}

	// Inject relevant codebase context snippets (top-scored files by keyword
	// overlap with task title+description and recent git diff).
	if workDir != "" && !noCodeInject {
		if codeCtx := CollectRelevantContext(workDir, task, 2000); codeCtx != "" {
			b.WriteString(codeCtx)
		}
	}

	// Inject relevant KB entries (top-3 by keyword overlap with task title+description).
	if workDir != "" {
		query := task.Title + " " + task.Description
		if kbEntries, err := kb.TopRelevant(workDir, query, 3); err == nil && len(kbEntries) > 0 {
			b.WriteString(kb.FormatKBSection(kbEntries))
		}
	}

	// If this task previously failed and has a diagnosis, inject it as context
	// so the retry attempt benefits from the prior analysis.
	if task.FailureDiagnosis != "" {
		b.WriteString("## PREVIOUS ATTEMPT FAILED — DIAGNOSIS\n")
		b.WriteString("This task was attempted before and failed. Here is the diagnosis of what went wrong\n")
		b.WriteString("and what should be tried differently this time:\n\n")
		b.WriteString(task.FailureDiagnosis)
		b.WriteString("\n\n")
		b.WriteString("**Apply this diagnosis: address the root cause identified above before proceeding.**\n\n")
	}

	b.WriteString("## INSTRUCTIONS\n")
	b.WriteString("1. Focus ONLY on the current task\n")
	b.WriteString("2. Implement it fully and verify it works\n")
	b.WriteString("3. If the task is already done or not applicable, explain why\n")
	b.WriteString("4. Summarize what you did\n\n")
	// Prevention for the failure mode in Task 20205: an agent that starts a
	// long job in the background and signals TASK_DONE hands the next task a
	// half-written artifact. cloop now detects and waits for that work, but
	// the wait costs real time and can end in the task being rejected, so it
	// is far cheaper to ask the agent not to do it in the first place.
	b.WriteString("## BACKGROUND WORK\n")
	b.WriteString("Do NOT signal completion while work you started is still running. If you start\n")
	b.WriteString("anything in the background — a build, a test run, a training job, a `&` or\n")
	b.WriteString("`nohup` command, a background shell — you must wait for it to finish and check\n")
	b.WriteString("its result before you finish. Later tasks may depend on its output, and a task\n")
	b.WriteString("that reports success while its work is still running will hand them an\n")
	b.WriteString("incomplete artifact. If the work genuinely cannot finish within this task,\n")
	b.WriteString("end with TASK_FAILED and say what is still running rather than claiming success.\n\n")
	b.WriteString("When the task is successfully completed, end with: TASK_DONE\n")
	b.WriteString("If the task is not applicable or already done, end with: TASK_SKIPPED\n")
	b.WriteString("If you cannot complete the task, end with: TASK_FAILED\n")

	// Expand {{skill:name}} references in the fully assembled prompt.
	return skill.Expand(workDir, b.String())
}

// ParseTaskPlan extracts a Plan from the AI's JSON response.
func ParseTaskPlan(goal, output string) (*Plan, error) {
	return parseTaskPlan(goal, output, false)
}

// parseTaskPlan is ParseTaskPlan, keeping the requirements each task says it
// links when withLinks is set — an auto-evolve round's (Task 20463), which the
// caller holds to the project's requirements (LinkProposedTasks) before the
// tasks join the plan. Every other planner's tasks link nothing: a link no
// caller checked is not one to store.
func parseTaskPlan(goal, output string, withLinks bool) (*Plan, error) {
	// Find JSON in the output
	start := strings.Index(output, "{")
	end := strings.LastIndex(output, "}")
	if start == -1 || end == -1 || end <= start {
		return nil, fmt.Errorf("no JSON found in response")
	}
	jsonStr := output[start : end+1]

	var raw struct {
		Tasks []struct {
			ID                  int       `json:"id"`
			Title               string    `json:"title"`
			Description         string    `json:"description"`
			Priority            int       `json:"priority"`
			Role                AgentRole `json:"role"`
			DependsOn           []int     `json:"depends_on"`
			TimeEstimateMinutes int       `json:"time_estimate_minutes"`
			// Requirements are read leniently: an entry that names no
			// requirement is passed over, not a reason to drop the plan.
			Requirements requirements.LooseRefs `json:"requirements"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal([]byte(jsonStr), &raw); err != nil {
		return nil, fmt.Errorf("parsing task plan: %w", err)
	}

	plan := NewPlan(goal)
	for i, t := range raw.Tasks {
		priority := t.Priority
		if priority == 0 {
			priority = i + 1
		}
		id := t.ID
		if id == 0 {
			id = i + 1
		}
		task := &Task{
			ID:               id,
			Title:            t.Title,
			Description:      t.Description,
			Priority:         priority,
			Role:             t.Role,
			DependsOn:        t.DependsOn,
			Status:           TaskPending,
			EstimatedMinutes: t.TimeEstimateMinutes,
		}
		if withLinks && len(t.Requirements) > 0 {
			task.Requirements = []int(t.Requirements)
		}
		plan.Tasks = append(plan.Tasks, task)
	}

	return plan, nil
}

// CheckTaskSignal looks for TASK_DONE, TASK_SKIPPED, TASK_FAILED in output.
func CheckTaskSignal(output string) TaskStatus {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	// Check last 5 lines
	check := lines
	if len(check) > 5 {
		check = check[len(check)-5:]
	}
	for _, line := range check {
		line = strings.TrimSpace(line)
		switch line {
		case "TASK_DONE":
			return TaskDone
		case "TASK_SKIPPED":
			return TaskSkipped
		case "TASK_FAILED":
			return TaskFailed
		}
	}
	return TaskInProgress
}

// AdaptiveReplanPrompt builds a prompt to re-plan remaining tasks after failures.
func AdaptiveReplanPrompt(goal, instructions string, plan *Plan, failedTask *Task, failureReason string) string {
	var b strings.Builder
	b.WriteString("You are an AI product manager performing adaptive replanning.\n")
	b.WriteString("A task has failed and you need to re-think the remaining work.\n\n")
	b.WriteString(fmt.Sprintf("## PROJECT GOAL\n%s\n\n", goal))
	if instructions != "" {
		b.WriteString(fmt.Sprintf("## CONSTRAINTS\n%s\n\n", instructions))
	}

	// Report completed tasks: the work, without the human review gates
	// (Task 20477), which a replan neither revises nor removes.
	done := []*Task{}
	for _, t := range WorkTasks(plan.Tasks) {
		if t.Status == TaskDone || t.Status == TaskSkipped {
			done = append(done, t)
		}
	}
	if len(done) > 0 {
		b.WriteString("## COMPLETED TASKS\n")
		for _, t := range done {
			b.WriteString(fmt.Sprintf("- [x] Task %d: %s\n", t.ID, t.Title))
		}
		b.WriteString("\n")
	}

	b.WriteString("## FAILED TASK\n")
	b.WriteString(fmt.Sprintf("Task %d: %s\n", failedTask.ID, failedTask.Title))
	if failedTask.Description != "" {
		b.WriteString(fmt.Sprintf("Description: %s\n", failedTask.Description))
	}
	if failureReason != "" {
		b.WriteString(fmt.Sprintf("Failure context: %s\n", failureReason))
	}
	b.WriteString("\n")

	// Report remaining pending tasks
	pending := []*Task{}
	for _, t := range WorkTasks(plan.Tasks) {
		if t.Status == TaskPending {
			pending = append(pending, t)
		}
	}
	if len(pending) > 0 {
		b.WriteString("## REMAINING PENDING TASKS (before replanning)\n")
		for _, t := range pending {
			b.WriteString(fmt.Sprintf("- [ ] Task %d [P%d]: %s\n", t.ID, t.Priority, t.Title))
			if t.Description != "" {
				b.WriteString(fmt.Sprintf("  %s\n", t.Description))
			}
		}
		b.WriteString("\n")
	}

	// Find highest existing ID
	maxID := 0
	for _, t := range plan.Tasks {
		if t.ID > maxID {
			maxID = t.ID
		}
	}

	b.WriteString("## INSTRUCTIONS\n")
	b.WriteString("Given the failure above, produce a revised plan for the REMAINING work only.\n")
	b.WriteString("- You may modify, merge, split, or reorder tasks to work around the failure\n")
	b.WriteString("- Do not re-include already completed tasks\n")
	b.WriteString("- Assign new sequential IDs starting from " + fmt.Sprintf("%d", maxID+1) + "\n")
	b.WriteString("- Use depends_on to express prerequisites\n\n")
	b.WriteString("Output ONLY valid JSON (no explanation, no markdown):\n")
	b.WriteString(`{"tasks":[{"id":` + fmt.Sprintf("%d", maxID+1) + `,"title":"...","description":"...","priority":1,"depends_on":[]}]}`)
	b.WriteString("\n\nIf no replanning is needed (all remaining work is blocked or complete), output: {\"tasks\":[]}")
	return b.String()
}

// EvolveDiscoverPrompt builds a prompt asking the AI to discover new improvement tasks
// for auto-evolve mode after the current plan is complete. reqs is where the
// project's requirements stand (Task 20463): the round is shown the open gaps,
// asked to link what it closes and — with a must gap open — to close the gaps
// before it proposes anything new. An empty summary adds nothing.
func EvolveDiscoverPrompt(goal, instructions string, plan *Plan, evolveStep int, innovate bool, reqs requirements.StatusSummary) string {
	var b strings.Builder
	b.WriteString("You are an AI product manager in AUTO-EVOLVE mode.\n")
	b.WriteString("The current task plan is complete. Your job is to discover new improvement tasks\n")
	b.WriteString("to continuously evolve and improve the project.\n\n")

	b.WriteString(fmt.Sprintf("## PROJECT GOAL\n%s\n\n", goal))
	if instructions != "" {
		b.WriteString(fmt.Sprintf("## CONSTRAINTS\n%s\n\n", instructions))
	}

	b.WriteString(fmt.Sprintf("## EVOLVE ITERATION\n#%d\n\n", evolveStep))

	// Show completed tasks: the work, not the human review gates passed on
	// the way (Task 20477).
	done := []*Task{}
	for _, t := range WorkTasks(plan.Tasks) {
		if t.Status == TaskDone || t.Status == TaskSkipped {
			done = append(done, t)
		}
	}
	if len(done) > 0 {
		b.WriteString("## COMPLETED TASKS\n")
		for _, t := range done {
			b.WriteString(fmt.Sprintf("- [x] Task %d [P%d]: %s\n", t.ID, t.Priority, t.Title))
			if t.Result != "" {
				summary := t.Result
				if len(summary) > 150 {
					summary = summary[:150] + "..."
				}
				b.WriteString(fmt.Sprintf("  Summary: %s\n", strings.ReplaceAll(summary, "\n", " ")))
			}
		}
		b.WriteString("\n")
	}

	// Find highest existing ID
	maxID := 0
	for _, t := range plan.Tasks {
		if t.ID > maxID {
			maxID = t.ID
		}
	}

	b.WriteString(reqs.Section())

	if innovate {
		b.WriteString("## INNOVATION MODE\n")
		b.WriteString("Think creatively and unconventionally. Explore novel capabilities,\n")
		b.WriteString("cross-cutting improvements, or anything that would make this project stand out.\n\n")
	}

	b.WriteString(reqs.GapRules())

	b.WriteString("## INSTRUCTIONS\n")
	b.WriteString("Analyze the completed work and propose 1-5 NEW improvement tasks.\n")
	b.WriteString("Focus on: new features, tests, documentation, performance, security, UX improvements, refactoring.\n")
	b.WriteString("Each task must be concrete and independently executable.\n")
	b.WriteString(fmt.Sprintf("Assign IDs starting from %d.\n\n", maxID+1))
	b.WriteString("If the project is already excellent and needs no further improvement, output: {\"tasks\":[]}\n\n")
	b.WriteString("Output ONLY valid JSON (no explanation, no markdown):\n")
	example := fmt.Sprintf(`{"tasks":[{"id":%d,"title":"short title","description":"detailed description of what to implement","priority":1,"role":"backend","depends_on":[]}]}`, maxID+1)
	if !reqs.Empty() {
		example = fmt.Sprintf(`{"tasks":[{"id":%d,"title":"short title","description":"detailed description of what to implement","priority":1,"role":"backend","depends_on":[],"requirements":[]}]}`, maxID+1)
	}
	b.WriteString(example)
	b.WriteString("\n\nIf no new tasks: {\"tasks\":[]}")
	return b.String()
}

// ParseEvolveTasks parses newly discovered tasks from evolve mode output,
// ensuring IDs don't conflict with existing plan tasks.
func ParseEvolveTasks(goal, output string, existing *Plan) ([]*Task, error) {
	newPlan, err := parseTaskPlan(goal, output, true)
	if err != nil {
		return nil, err
	}
	if len(newPlan.Tasks) == 0 {
		return nil, nil
	}

	// Re-assign IDs to avoid collisions with existing tasks
	var existingTasks []*Task
	if existing != nil {
		existingTasks = existing.Tasks
	}
	resolveIDCollisions(newPlan.Tasks, existingTasks)

	return newPlan.Tasks, nil
}

// resolveIDCollisions re-assigns the IDs of newly parsed batch tasks that
// collide with an existing plan task's ID (or with an ID already claimed
// earlier in the same batch), giving each conflicting task the next unused ID.
// DependsOn references within the batch that pointed at a re-assigned ID are
// remapped so sibling dependencies survive the renumbering. Shared by
// ParseEvolveTasks and AdaptiveReplan.
func resolveIDCollisions(batch []*Task, existing []*Task) {
	used := make(map[int]bool, len(existing)+len(batch))
	maxID := 0
	for _, t := range existing {
		used[t.ID] = true
		if t.ID > maxID {
			maxID = t.ID
		}
	}

	next := maxID + 1
	remap := make(map[int]int)
	for _, t := range batch {
		if t.ID <= 0 || used[t.ID] {
			for used[next] {
				next++
			}
			remap[t.ID] = next
			t.ID = next
		}
		used[t.ID] = true
	}
	if len(remap) == 0 {
		return
	}
	for _, t := range batch {
		for i, dep := range t.DependsOn {
			if newID, ok := remap[dep]; ok {
				t.DependsOn[i] = newID
			}
		}
	}
}

// AdaptiveReplan calls the provider to re-plan remaining tasks after a failure.
// It returns a new set of tasks to append/replace the pending tasks in the plan.
//
// An empty/whitespace provider response is surfaced as an error rather than
// dropped into ParseTaskPlan, where it would produce an opaque
// "no JSON found in response" message that hid the real (transient) cause —
// matching the empty-output discipline applied across the orchestrator stack.
func AdaptiveReplan(ctx context.Context, p provider.Provider, goal, instructions, model string, timeout time.Duration, plan *Plan, failedTask *Task, failureReason string) ([]*Task, error) {
	prompt := AdaptiveReplanPrompt(goal, instructions, plan, failedTask, failureReason)
	result, err := p.Complete(ctx, prompt, provider.Options{
		Model:   model,
		Timeout: timeout,
	})
	if err != nil {
		return nil, fmt.Errorf("adaptive replan: %w", err)
	}
	if result == nil {
		return nil, fmt.Errorf("adaptive replan: provider returned nil result")
	}
	if strings.TrimSpace(result.Output) == "" {
		return nil, fmt.Errorf("adaptive replan: provider returned empty response")
	}

	newPlan, err := ParseTaskPlan(goal, result.Output)
	if err != nil {
		return nil, fmt.Errorf("parse replan: %w", err)
	}

	// Re-assign IDs to avoid collisions with existing tasks
	resolveIDCollisions(newPlan.Tasks, plan.Tasks)

	return newPlan.Tasks, nil
}

// ApplyCalibrationFactor scales the EstimatedMinutes of every task in the plan
// by factor. Values <= 0 or == 1.0 are no-ops. Values > 1 increase estimates
// (AI historically underestimates), values < 1 decrease them. Each task's
// estimate is rounded to the nearest whole minute and clamped to 1 minimum.
func ApplyCalibrationFactor(plan *Plan, factor float64) {
	if factor <= 0 || factor == 1.0 {
		return
	}
	for _, t := range plan.Tasks {
		if t.EstimatedMinutes <= 0 {
			continue
		}
		scaled := int(math.Round(float64(t.EstimatedMinutes) * factor))
		if scaled < 1 {
			scaled = 1
		}
		t.EstimatedMinutes = scaled
	}
}

// Decompose calls the provider to decompose a goal into a task plan.
// clarifyContext is optional structured Q&A context from the clarification step;
// pass "" to omit it.
//
// An empty/whitespace provider response is surfaced as an error rather than
// dropped into ParseTaskPlan, where it would produce an opaque
// "no JSON found in response" message that hid the real (transient) cause —
// matching the empty-output discipline applied across the orchestrator stack.
func Decompose(ctx context.Context, p provider.Provider, goal, instructions, model string, timeout time.Duration, clarifyContext string) (*Plan, error) {
	prompt := DecomposePrompt(goal, instructions, clarifyContext)
	result, err := p.Complete(ctx, prompt, provider.Options{
		Model:   model,
		Timeout: timeout,
	})
	if err != nil {
		return nil, fmt.Errorf("decompose: %w", err)
	}
	if result == nil {
		return nil, fmt.Errorf("decompose: provider returned nil result")
	}
	if strings.TrimSpace(result.Output) == "" {
		return nil, fmt.Errorf("decompose: provider returned empty response")
	}
	return ParseTaskPlan(goal, result.Output)
}

// VerifyTaskPrompt builds a prompt that asks the AI to verify whether a task was actually completed.
// The verifier reviews the task description and the executor's output and checks the real filesystem/code.
func VerifyTaskPrompt(goal, instructions string, task *Task, executorOutput string) string {
	var b strings.Builder
	b.WriteString("You are a strict code reviewer verifying whether a task was actually completed.\n")
	b.WriteString("You have full file system access and can run commands to inspect the results.\n\n")
	b.WriteString(fmt.Sprintf("## PROJECT GOAL\n%s\n\n", goal))
	if instructions != "" {
		b.WriteString(fmt.Sprintf("## CONSTRAINTS\n%s\n\n", instructions))
	}
	b.WriteString("## TASK THAT SHOULD HAVE BEEN COMPLETED\n")
	b.WriteString(fmt.Sprintf("**Task %d: %s**\n", task.ID, task.Title))
	b.WriteString(fmt.Sprintf("%s\n\n", task.Description))
	b.WriteString("## EXECUTOR'S REPORTED OUTPUT\n")
	if len(executorOutput) > 2000 {
		b.WriteString(executorOutput[:1000])
		b.WriteString("\n...(truncated)...\n")
		b.WriteString(executorOutput[len(executorOutput)-1000:])
	} else {
		b.WriteString(executorOutput)
	}
	b.WriteString("\n\n## VERIFICATION INSTRUCTIONS\n")
	b.WriteString("1. Critically evaluate whether the task was actually completed\n")
	b.WriteString("2. Check for concrete evidence: inspect files, run tests, verify commands work\n")
	b.WriteString("3. Do NOT accept vague claims — look for real artifacts (files, passing tests, working code)\n")
	b.WriteString("4. If the task created or modified files, verify they exist and contain the expected content\n")
	b.WriteString("5. Summarize your findings and your verdict\n\n")
	b.WriteString("End your response with exactly one of:\n")
	b.WriteString("VERIFY_PASS — the task is genuinely complete\n")
	b.WriteString("VERIFY_FAIL — the task was not actually completed or is incomplete\n")
	return b.String()
}

// VerifySignal parses the verifier's response and returns true if VERIFY_PASS was found.
func VerifySignal(output string) (pass bool, found bool) {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	check := lines
	if len(check) > 5 {
		check = check[len(check)-5:]
	}
	for _, line := range check {
		line = strings.TrimSpace(line)
		if line == "VERIFY_PASS" {
			return true, true
		}
		if line == "VERIFY_FAIL" {
			return false, true
		}
	}
	return false, false
}

// VerifyTask calls the provider to verify whether a task was genuinely completed.
// Returns (true, nil) for pass, (false, nil) for fail, (false, err) on provider error.
//
// An empty/whitespace verifier response is treated as a transient provider hiccup
// and surfaced as an error rather than silently passing. The orchestrator's
// verifyErr branch then logs the issue and falls back to "treat as pass" so a
// flaky verifier never blocks a real completion — but the empty response is no
// longer mis-attributed as a successful verification in the audit log.
func VerifyTask(ctx context.Context, p provider.Provider, goal, instructions, model string, timeout time.Duration, task *Task, executorOutput string) (bool, error) {
	prompt := VerifyTaskPrompt(goal, instructions, task, executorOutput)
	result, err := p.Complete(ctx, prompt, provider.Options{
		Model:   model,
		Timeout: timeout,
	})
	if err != nil {
		return false, fmt.Errorf("verify task: %w", err)
	}
	if result == nil {
		return false, fmt.Errorf("verify task: provider returned nil result")
	}
	if strings.TrimSpace(result.Output) == "" {
		return false, fmt.Errorf("verify task: provider returned empty response")
	}
	pass, found := VerifySignal(result.Output)
	if !found {
		// If no explicit signal, treat as pass to avoid blocking valid completions
		return true, nil
	}
	return pass, nil
}
