package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/boundedread"
	"github.com/blechschmidt/cloop/pkg/milestone"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/requirements"
	"github.com/blechschmidt/cloop/pkg/runbuild"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	stateFile       = ".cloop/state.json" // legacy path; kept for migration detection
	stateDBFile     = ".cloop/state.db"   // current SQLite store (default session)
	activeFile      = ".cloop/active_session"
	sessionMetaFile = "session.json" // sentinel: presence means dir is a session dir
)

// activeSessionFile holds a single session name (typically tens of bytes).
// 4 KiB is plenty even for unusually long names; anything larger is corruption
// or an attempt to make ActiveDir slurp a runaway file into memory.
var maxActiveSessionBytes int64 = 4 * 1024

// Legacy state.json files in long-running projects can grow large because each
// StepResult embeds the full provider output, but 64 MiB still bounds the
// migration path against torn writes, accidental log redirection into the
// state file, or corruption that would otherwise OOM the process.
var maxLegacyStateBytes int64 = 64 * 1024 * 1024

// ActiveDir resolves the effective working directory for state operations.
// If a session is active (recorded in .cloop/active_session), it returns
// the session's isolated directory; otherwise it returns workDir unchanged.
//
// The name is read from a file the project's own workload can write, and the
// hub reads and writes the directory it resolves to on that project's behalf
// (Task 20418). So a name is honoured only when it is one a session can have —
// `cloop session` allows letters, digits, hyphens and underscores — and the
// directory it names is a real one under .cloop/sessions, not a link. A name
// with a separator or "..", or a sessions directory that is a link, would
// point the hub at another project's database, or the control plane's; the
// project's own state is used instead.
func ActiveDir(workDir string) string {
	data, err := boundedread.ReadFile(filepath.Join(workDir, activeFile), maxActiveSessionBytes)
	if err != nil {
		return workDir
	}
	name := strings.TrimSpace(string(data))
	if name == "" || !validSessionName(name) {
		return workDir
	}
	sessions := filepath.Join(workDir, ".cloop", "sessions")
	dir := filepath.Join(sessions, name)
	for _, p := range []string{sessions, dir} {
		if info, err := os.Lstat(p); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return workDir
		}
	}
	return dir
}

// validSessionName reports whether name is one `cloop session new` would
// create: letters, digits, hyphens and underscores (pkg/session).
func validSessionName(name string) bool {
	for _, c := range name {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return name != ""
}

// DBPath returns the path to the state.db for the given workdir, accounting
// for active session directories. Other packages (e.g. pkg/eventlog) call
// this so they don't need to duplicate the active-session resolution logic.
func DBPath(workDir string) string {
	return effectiveDBPath(ActiveDir(workDir))
}

// effectiveDBPath returns the state.db path for the given directory.
// If dir is a session directory (contains session.json), the state.db lives
// directly inside it rather than in a .cloop/ subdirectory.
func effectiveDBPath(dir string) string {
	if _, err := os.Stat(filepath.Join(dir, sessionMetaFile)); err == nil {
		return filepath.Join(dir, "state.db")
	}
	return filepath.Join(dir, ".cloop", "state.db")
}

// effectiveLegacyPath mirrors effectiveDBPath but for the legacy state.json.
func effectiveLegacyPath(dir string) string {
	if _, err := os.Stat(filepath.Join(dir, sessionMetaFile)); err == nil {
		return filepath.Join(dir, "state.json")
	}
	return filepath.Join(dir, ".cloop", "state.json")
}

type StepResult struct {
	Step         int       `json:"step"`
	Task         string    `json:"task"`
	Output       string    `json:"output"`
	ExitCode     int       `json:"exit_code"`
	Duration     string    `json:"duration"`
	Time         time.Time `json:"time"`
	InputTokens  int       `json:"input_tokens,omitempty"`
	OutputTokens int       `json:"output_tokens,omitempty"`
}

type ProjectState struct {
	Goal        string `json:"goal"`
	WorkDir     string `json:"workdir"`
	MaxSteps    int    `json:"max_steps"`
	CurrentStep int    `json:"current_step"`
	Status      string `json:"status"` // running, complete, failed, paused, evolving
	// PauseReason explains a "paused" status: which of the ~26 conditions
	// stopped the run, and — for a subscription cap — when it lifts. Nil
	// for every other status; the invariant is enforced in toRaw/fromRaw
	// rather than at the call sites. Always set via SetPaused.
	PauseReason  *pausereason.Reason `json:"pause_reason,omitempty"`
	Steps        []StepResult        `json:"steps"`
	CreatedAt    time.Time           `json:"created_at"`
	UpdatedAt    time.Time           `json:"updated_at"`
	Model        string              `json:"model,omitempty"`
	Instructions string              `json:"instructions,omitempty"`
	AutoEvolve   bool                `json:"auto_evolve"`
	EvolveStep   int                 `json:"evolve_step"`

	// Provider settings
	Provider string `json:"provider,omitempty"`

	// Effort is the persisted model reasoning-effort level (low, medium,
	// high, xhigh, max; empty = provider default). Set at init time or from
	// the Web UI's Provider & Model picker; honored by providers that
	// support it (currently claudecode via the claude CLI --effort flag).
	Effort string `json:"effort,omitempty"`

	// PMMode is always true: every project plans its tasks from the goal.
	// The name and the pm_mode key stay for the databases that store them.
	PMMode     bool                   `json:"pm_mode,omitempty"`
	Plan       *pm.Plan               `json:"plan,omitempty"`
	Milestones []*milestone.Milestone `json:"milestones,omitempty"`

	// Cumulative token usage across all steps
	TotalInputTokens  int `json:"total_input_tokens,omitempty"`
	TotalOutputTokens int `json:"total_output_tokens,omitempty"`

	// DefaultMaxMinutes is the project-level per-task execution time budget.
	DefaultMaxMinutes int `json:"default_max_minutes,omitempty"`

	// SkipClarify persists the --skip-clarify flag.
	SkipClarify bool `json:"skip_clarify,omitempty"`

	// InnovateMode persists the --innovate flag from the most recent run.
	InnovateMode bool `json:"innovate_mode,omitempty"`

	// Parallel persists the --parallel flag (PM mode runs dependency-ready
	// tasks concurrently in each round). Read by cmd/run as a default.
	Parallel bool `json:"parallel,omitempty"`

	// MaxParallel caps the worker pool when Parallel is true. 0 = unlimited.
	MaxParallel int `json:"max_parallel,omitempty"`

	// WorktreeParallel persists the --worktree-parallel flag. When true and the
	// project is a git repo, parallel-mode tasks run inside dedicated git
	// worktrees at .cloop/worktrees/task-<id>/ and their branches are drained
	// back into the base branch through a serialized merge queue.
	WorktreeParallel bool `json:"worktree_parallel,omitempty"`

	// PlanOnly persists the --plan-only flag (PM mode: decompose goal into
	// tasks but do not execute them).
	PlanOnly bool `json:"plan_only,omitempty"`

	// RetryFailed persists the --retry-failed flag (reset failed tasks to
	// pending before running).
	RetryFailed bool `json:"retry_failed,omitempty"`

	// DryRun persists the --dry-run flag (show prompts without invoking the
	// provider).
	DryRun bool `json:"dry_run,omitempty"`

	// ReviewGate configures the optional reviewer that checks each task's
	// changes before cloop pushes or merges them (Task 20357). Nil or disabled
	// means no review. Set from the dashboard or `cloop review gate`; a
	// running orchestrator picks up changes at its next sync.
	ReviewGate *pm.ReviewGate `json:"review_gate,omitempty"`

	// CommitPolicy is the opt-in "done means committed" post-condition (Task
	// 20370): with it on, a task whose agent says it is done is accepted only
	// once the changes it made are committed — and, with Pushed, on their
	// branch's upstream. Nil or disabled means the agent's word stands. Set
	// from the dashboard, `cloop run --require-committed[=pushed]` or `cloop
	// require-committed`; a running orchestrator picks up changes at its next
	// sync.
	CommitPolicy *pm.CommitPolicy `json:"commit_policy,omitempty"`

	// RequirementsGate is the opt-in requirement-gated completion (Task
	// 20461): with it on, a task whose agent says it is done is checked — its
	// linked requirements, and in linked+must mode every approved must
	// requirement — on the project's executor, and is accepted only once they
	// pass. Nil or off means the agent's word stands. Set from the dashboard,
	// `cloop requirements gate`, `cloop run --requirements-gate` or
	// config.yaml's requirements.gate; a running orchestrator picks up changes
	// at its next sync.
	RequirementsGate *pm.RequirementsGate `json:"requirements_gate,omitempty"`

	// KnowledgeRetrieval is how the project's runs are given knowledge from
	// the sources bound to it (Task 20472): whether each task's prompt gets
	// reference material, how many passages and within what token budget.
	// Nil means on with the defaults. Set from the hub's API or `cloop
	// knowledge retrieval`; a running orchestrator picks up changes at its
	// next sync.
	KnowledgeRetrieval *pm.KnowledgeRetrieval `json:"knowledge_retrieval,omitempty"`

	// FollowBuilds is the "follow new builds" option (Task 20389): a run of
	// this project on this host adopts a newly deployed cloop build at its
	// next task boundary instead of running the build it started with until
	// it ends. Set from the dashboard or `cloop run --follow-builds`, stored
	// only by SetFollowBuilds; a running orchestrator picks it up at its next
	// sync. Off by default.
	FollowBuilds bool `json:"follow_builds,omitempty"`

	// ExposeThinking is the "expose thinking" option (Task 20559): while the
	// project's run works, its live output shows what the model thinks and
	// says, the tools it calls and the same of its sub-agents. Set from the
	// dashboard or `cloop run --expose-thinking`, stored only by
	// SetExposeThinking; a run asks for it at every call to a model. Off by
	// default: whoever may see the project then sees what its agent thinks.
	ExposeThinking bool `json:"expose_thinking,omitempty"`

	// RunOwner is the record the project's run keeps of its own process and
	// build (Task 20389), written only by the run; AdoptRequest a pending
	// "adopt the hub's build at the next task boundary", filed by
	// RequestAdoption and cleared by the run that acts on it.
	RunOwner     *runbuild.Owner   `json:"run_owner,omitempty"`
	AdoptRequest *runbuild.Request `json:"adopt_request,omitempty"`

	// RunBuild is RunOwner as the process reading it sees it — compared with
	// its own build and checked for liveness — so the dashboard and `cloop
	// status` can say "running build X, N builds behind". Computed when the
	// state is read, never stored.
	RunBuild *runbuild.Status `json:"run_build,omitempty"`

	// StepCount is the total number of step rows in the database. Always
	// populated: Load mirrors len(Steps); LoadLite fills it from a cheap
	// SELECT COUNT(*) while Steps is nil. Read it instead of len(Steps)
	// when working with lite-loaded state (Task 20125).
	StepCount int `json:"-"`

	// LastStepTime is the timestamp of the most recent step row. Same
	// semantics as StepCount: set by both Load (last element) and LoadLite
	// (cheap lookup of the newest step row), so it can be read without
	// scanning the Steps slice. It says when a task last ended, not whether a
	// run is alive: a run writes no step while a task is in progress, however
	// long that takes, so project health is decided by liveness (Task 20479).
	LastStepTime time.Time `json:"-"`

	// base is every task as this process last read or wrote it: what the
	// three-way merge of definition fields compares against, so an edit
	// another process made meanwhile survives this one's next Save (see
	// taskmerge.go).
	base map[int]*pm.Task
}

// liveMu serializes Save/SaveDirect/SyncFromDisk (whose merge step rewrites
// the live-toggle fields from disk) against the Live* accessors used by
// orchestrator goroutines that run concurrently with a save — the kill
// poller and parallel task workers both trigger saves while workers read
// Effort/DefaultMaxMinutes/MaxParallel. Package-level (not a struct field)
// so ProjectState stays freely copyable for the snapshot/clone patterns in
// pkg/ui; saves are seconds apart, so cross-instance serialization is cheap.
var liveMu sync.RWMutex

// LiveEffort returns Effort under the live-toggle lock. Use from goroutines
// that can run concurrently with Save/SyncFromDisk (parallel workers, pollers).
func (s *ProjectState) LiveEffort() string {
	liveMu.RLock()
	defer liveMu.RUnlock()
	return s.Effort
}

// LiveDefaultMaxMinutes returns DefaultMaxMinutes under the live-toggle lock.
func (s *ProjectState) LiveDefaultMaxMinutes() int {
	liveMu.RLock()
	defer liveMu.RUnlock()
	return s.DefaultMaxMinutes
}

// LiveMaxParallel returns MaxParallel under the live-toggle lock.
func (s *ProjectState) LiveMaxParallel() int {
	liveMu.RLock()
	defer liveMu.RUnlock()
	return s.MaxParallel
}

// StatePath returns the legacy JSON state file path (used for migration detection).
func StatePath(workdir string) string {
	return filepath.Join(workdir, stateFile)
}

// StateDBPath returns the SQLite database path for the given workdir.
// It does NOT resolve the active session; use Load for that.
func StateDBPath(workdir string) string {
	return filepath.Join(workdir, stateDBFile)
}

// Load reads project state, resolving the active session first.
// Auto-migrates from state.json on first run.
func Load(workdir string) (*ProjectState, error) {
	// Resolve the active session directory.
	dir := ActiveDir(workdir)

	dbPath := effectiveDBPath(dir)
	jsonPath := effectiveLegacyPath(dir)

	if err := migrateLegacyIfNeeded(dir, jsonPath, dbPath); err != nil {
		return nil, err
	}

	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		// UserErrorf, not fmt.Errorf("%w"): this message is the first thing a
		// new user sees, and %w would append the sentinel's own text to it.
		// errors.Is(err, statedb.ErrProjectNotFound) still holds.
		if dir != workdir {
			return nil, statedb.UserErrorf(statedb.ErrProjectNotFound,
				"active session has no state (run 'cloop init' in this session)")
		}
		return nil, statedb.UserErrorf(statedb.ErrProjectNotFound,
			"no cloop project found (run 'cloop init' first)")
	}

	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	raw, err := db.LoadState()
	if err != nil {
		return nil, err
	}
	s := fromRaw(raw)
	// Ensure WorkDir is set to the resolved session dir so Save() writes back
	// to the correct location.
	s.WorkDir = resolveWorkDir(s.WorkDir, dir)
	// Migrate older projects that ran before non-PM mode was removed in
	// Task 20067. All work now flows through the PM task pipeline, so the
	// flag must be true once a project is loaded by this binary.
	s.PMMode = true
	return s, nil
}

// resolveWorkDir reconciles the WorkDir persisted in the database with the
// directory the state was actually read from.
//
// The stored value is an absolute path recorded when the project was created,
// and it is not always meaningful to the process reading it. An isolating
// executor bind-mounts the project somewhere of its own choosing — the
// container driver uses /workspace — so a hub-side path like
// /var/lib/cloop/projects/api names nothing inside the sandbox. Honouring it
// there sends every subsequent Save, snapshot and event write to a path that
// does not exist, which on a read-only rootfs surfaces as
// "mkdir …/.cloop: read-only file system" from whichever subsystem happened to
// write first, several layers from the cause. A project directory that was
// moved on the host fails the same way.
//
// So the stored path is honoured only while it names the directory the
// database was read from — the same directory by another spelling, or the
// project a session directory belongs to. Anything else loses to the
// directory the database was just opened from, because that is demonstrably
// where this project lives from here. The stored column stays as it is: it is
// a record of where the project was created, and rewriting it from inside a
// sandbox would let the sandbox's view overwrite the hub's.
//
// "Anything else" includes a directory that exists. It used to be honoured
// whenever it did, which let a project's database relocate the project: a
// workload that wrote another project's path — or the hub's own — into its
// workdir column had every save the hub made on its behalf land in that
// directory's database (Task 20418). A copied or restored project likewise
// wrote back to its original. Neither is a place this project lives.
func resolveWorkDir(stored, dir string) string {
	if stored == "" {
		return dir
	}
	if filepath.Clean(stored) == filepath.Clean(dir) {
		return stored
	}
	info, err := os.Stat(stored)
	if err != nil || !info.IsDir() {
		return dir
	}
	if here, err := os.Stat(dir); err == nil && os.SameFile(info, here) {
		return stored
	}
	// A session's database is a copy of its project's and keeps the project's
	// directory, which is where its saves have always gone (ActiveDir).
	if sessions := filepath.Dir(filepath.Clean(dir)); filepath.Base(sessions) == "sessions" &&
		filepath.Dir(sessions) == filepath.Join(filepath.Clean(stored), ".cloop") {
		return stored
	}
	return dir
}

// LoadLite is like Load but skips reading the per-step rows. The returned
// ProjectState has Steps == nil while StepCount and LastStepTime are
// populated from cheap SQL aggregates (Task 20125). Use it from handlers
// that render counts or check last-activity but never touch step Output —
// for a 5k-step project this saves ~1.5 MiB of allocation per call.
func LoadLite(workdir string) (*ProjectState, error) {
	dir := ActiveDir(workdir)

	dbPath := effectiveDBPath(dir)
	jsonPath := effectiveLegacyPath(dir)

	// Mirror Load's migration triggers so a stale legacy file is upgraded
	// even on lite reads.
	if err := migrateLegacyIfNeeded(dir, jsonPath, dbPath); err != nil {
		return nil, err
	}

	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		// Same two audiences as Load above: prose for the reader, sentinel
		// for errors.Is.
		if dir != workdir {
			return nil, statedb.UserErrorf(statedb.ErrProjectNotFound,
				"active session has no state (run 'cloop init' in this session)")
		}
		return nil, statedb.UserErrorf(statedb.ErrProjectNotFound,
			"no cloop project found (run 'cloop init' first)")
	}

	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	raw, err := db.LoadStateLite()
	if err != nil {
		return nil, err
	}
	s := fromRaw(raw)
	s.WorkDir = resolveWorkDir(s.WorkDir, dir)
	s.PMMode = true
	return s, nil
}

// LoadFromDir loads state directly from a specific directory (e.g. a session
// directory) without going through the active-session resolution in Load.
// dir may be a session dir (state.db lives flat inside) or a regular workDir
// (.cloop/state.db). Returns nil, nil if no state exists.
func LoadFromDir(dir string) (*ProjectState, error) {
	dbPath := effectiveDBPath(dir)
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return nil, nil
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	raw, err := db.LoadState()
	if err != nil {
		return nil, err
	}
	s := fromRaw(raw)
	s.WorkDir = resolveWorkDir(s.WorkDir, dir)
	// See Load: every loaded project is PM-mode after Task 20067.
	s.PMMode = true
	return s, nil
}

// LoadDatabase reads the project state held in exactly the database file at
// dbPath, and nothing else.
//
// Load and LoadFromDir both decide *which* database to read from files in the
// project directory — an active_session pointer, a session.json marker, a
// legacy state.json that may be migrated over the database first. That is
// right for a project the caller owns. It is wrong for one a sandboxed
// workload has just finished writing to, which is the one caller this exists
// for (pkg/executor/projectseed's Harvest): every one of those files is the
// workload's to plant, and following them would let it choose what the device
// reports — or, through a legacy file newer than the database, overwrite the
// run's results with a stale plan before they were read.
//
// A missing file is reported as statedb.ErrProjectNotFound so callers can
// tell "the run left no database" from "the database is unreadable".
func LoadDatabase(dbPath string) (*ProjectState, error) {
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return nil, statedb.UserErrorf(statedb.ErrProjectNotFound, "no project database at %s", dbPath)
		}
		return nil, err
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	raw, err := db.LoadState()
	if err != nil {
		return nil, err
	}
	s := fromRaw(raw)
	s.PMMode = true
	return s, nil
}

// Save writes the project state to the SQLite store, first merging any tasks
// that were added externally while this state object was in memory. This is the
// standard save path used by the orchestrator.
// UI handlers that intentionally mutate (add/edit/delete) tasks should use
// SaveDirect to avoid the merge re-adding deleted tasks.
func (s *ProjectState) Save() error {
	// Serialize concurrent saves (main loop + kill poller) and make the
	// merge's live-toggle rewrites visible to Live* readers atomically.
	liveMu.Lock()
	defer liveMu.Unlock()

	s.UpdatedAt = time.Now()

	// Merge externally-added tasks before persisting. keepQueueOrder, because
	// this is the write side: whatever the caller has in memory is the change
	// being saved, and taking the order from disk here would make every writer
	// that goes through Save — `cloop task edit --priority`, `task pin`,
	// `task reorder` — silently discard its own edit.
	if err := s.mergeExternalTasks(keepQueueOrder); err != nil {
		return err
	}

	// Ensure the parent directory of state.db exists.
	dbPath := effectiveDBPath(s.WorkDir)
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return err
	}

	db, err := statedb.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := db.SaveState(toRaw(s)); err != nil {
		return err
	}
	// What is on disk now is exactly this process's view.
	s.base = snapshotDefinitions(s.Plan)

	// Append a plan history snapshot whenever the plan changes. Best-effort:
	// snapshot failures are reported to stderr but never fail the save.
	if s.PMMode && s.Plan != nil {
		if err := pm.SaveSnapshot(s.WorkDir, s.Plan); err != nil {
			fmt.Fprintf(os.Stderr, "[state] plan snapshot: %v\n", err)
		}
	}
	return nil
}

// SaveDirect writes the project state to the SQLite store WITHOUT merging
// externally-added tasks. Use this for intentional UI mutations (add, edit,
// delete tasks) where the caller has already loaded the latest state and
// does not want deleted tasks re-added from disk.
func (s *ProjectState) SaveDirect() error {
	liveMu.Lock()
	defer liveMu.Unlock()

	s.UpdatedAt = time.Now()

	dbPath := effectiveDBPath(s.WorkDir)
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return err
	}

	db, err := statedb.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := db.SaveState(toRaw(s)); err != nil {
		return err
	}
	s.base = snapshotDefinitions(s.Plan)

	// Best-effort snapshot; see Save.
	if s.PMMode && s.Plan != nil {
		if err := pm.SaveSnapshot(s.WorkDir, s.Plan); err != nil {
			fmt.Fprintf(os.Stderr, "[state] plan snapshot: %v\n", err)
		}
	}
	return nil
}

// SyncFromDisk re-reads the on-disk state and merges externally-added tasks.
//
// This is the read side of the merge, so it also adopts the queue order from
// disk: the caller is a running orchestrator about to decide what to execute
// next, and another process may have reordered the queue since it last looked.
func (s *ProjectState) SyncFromDisk() {
	liveMu.Lock()
	defer liveMu.Unlock()
	// A plan that cannot be read is left alone here: this side only reads, so
	// skipping the merge loses nothing, and the damaged row is reported by
	// every load — and refused by Save — until it is repaired.
	_ = s.mergeExternalTasks(adoptQueueOrder)
}

// RequireTask returns the task with the given ID, wrapping
// statedb.ErrTaskNotFound when the plan is missing or no task matches.
// HTTP handlers should use errors.Is(err, statedb.ErrTaskNotFound) and
// statedb.HTTPStatus(err) to map to the correct status code.
func (s *ProjectState) RequireTask(id int) (*pm.Task, error) {
	if s == nil || s.Plan == nil {
		return nil, fmt.Errorf("task %d: %w", id, statedb.ErrTaskNotFound)
	}
	t := s.Plan.TaskByID(id)
	if t == nil {
		return nil, fmt.Errorf("task %d: %w", id, statedb.ErrTaskNotFound)
	}
	return t, nil
}

// Whether a merge takes the queue order from disk or leaves the caller's own.
// Named rather than a bare bool because the two call sites are a reader and a
// writer, and getting them the wrong way round is silent in both directions:
// a reader that keeps its order ignores every reorder, a writer that adopts
// one discards the edit it was called to persist.
const (
	adoptQueueOrder = true
	keepQueueOrder  = false
)

// mergeExternalTasks reads the current state from disk and merges tasks added
// externally (e.g. via 'cloop task add' while running). Any task on disk whose
// ID is not present in the in-memory plan is appended, preserving its full
// content. This is an ID-set merge — it does NOT rely on maxInMemID comparisons,
// so externally-added tasks are never silently dropped due to ID ordering.
//
// The only error it returns is a stored task row too damaged to read
// (statedb.ErrCorruptTaskColumn, Task 20297). Save stops on it: it replaces
// the stored plan with the one in memory, which without the merge is missing
// whatever was added on disk — so going ahead would delete the very task the
// error names, or overwrite the value an operator needs to see to repair it.
// Any other read failure is ignored as it always was.
func (s *ProjectState) mergeExternalTasks(adoptOrder bool) error {
	// Read via LoadFromDir so the merge reads the exact same database Save
	// writes (effectiveDBPath(s.WorkDir)). Going through Load would resolve
	// .cloop/active_session, so a session activated mid-run would merge tasks
	// from a different project into this one.
	disk, err := LoadFromDir(s.WorkDir)
	if err != nil {
		if errors.Is(err, statedb.ErrCorruptTaskColumn) {
			return fmt.Errorf("state: not saving over a plan that cannot be read back: %w", err)
		}
		return nil
	}
	if disk == nil || disk.Plan == nil || len(disk.Plan.Tasks) == 0 {
		return nil
	}
	if s.Plan == nil {
		return nil
	}
	// Build set of in-memory task IDs.
	inMemIDs := make(map[int]struct{}, len(s.Plan.Tasks))
	for _, t := range s.Plan.Tasks {
		inMemIDs[t.ID] = struct{}{}
	}
	diskTasks := make(map[int]*pm.Task, len(disk.Plan.Tasks))
	for _, t := range disk.Plan.Tasks {
		diskTasks[t.ID] = t
	}
	// Edits another process made to the definition of a task this one already
	// holds (Task 20349): adopted field by field where this process left the
	// field alone, so neither the run's own changes nor the edit are lost.
	s.mergeDefinitions(diskTasks)
	// Pick up UI-driven reordering of tasks this run already knows about
	// (Task 20299). The merge below only ever *appends* unseen IDs, so without
	// this a drag in the dashboard was worse than ignored: the handler wrote
	// the new priorities to the database, the orchestrator kept running its own
	// stale copy, and its next Save — which upserts every task in the plan —
	// wrote the old order straight back over them. The row visibly moved and
	// then jumped back, and nothing ran in the requested order either way.
	//
	// Only the two ordering keys are adopted, and only for tasks that are still
	// pending. Everything else about a task belongs to whoever is executing it:
	// copying status or timestamps from disk would let a stale reader resurrect
	// a task a worker has just finished. A task that is already running cannot
	// be reordered anyway — it is not in the queue any more.
	if adoptOrder {
		for _, t := range s.Plan.Tasks {
			if t.Status != pm.TaskPending {
				continue
			}
			if d, ok := diskTasks[t.ID]; ok {
				t.Priority = d.Priority
				t.Pinned = d.Pinned
			}
		}
	}
	// A quarantine is the hub's failover's and the explicit reset's, never the
	// run's (Task 20391), so the disk's mark — or its absence — is the one in
	// force: a task marked while this run holds the plan is held from its next
	// sync, and one a person released runs again. No save writes the field, so
	// adopting it cannot undo anything this process did.
	for _, t := range s.Plan.Tasks {
		if d, ok := diskTasks[t.ID]; ok {
			t.Quarantine = d.Quarantine
		}
	}
	// Append every disk task whose ID is absent from memory (full content preserved).
	for _, t := range disk.Plan.Tasks {
		if _, exists := inMemIDs[t.ID]; !exists {
			s.Plan.Tasks = append(s.Plan.Tasks, t)
			// Its definition as read, so a later edit of it is recognised.
			if s.base != nil {
				s.base[t.ID] = definitionCopy(t)
			}
			// Record an event so the unified history shows externally-added
			// tasks (Task 20118). Best-effort — never block the merge on
			// observability failures.
			LogEvent(s.WorkDir, EventRow{
				Type:      EventTaskAddedExternal,
				TaskID:    t.ID,
				TaskTitle: t.Title,
				Step:      NoStep,
				Message:   fmt.Sprintf("Task #%d added externally: %s", t.ID, t.Title),
			})
		}
	}
	if len(disk.Instructions) > len(s.Instructions) {
		s.Instructions = disk.Instructions
	}
	// Pick up CLI-mode toggles (--pm, --auto-evolve, --innovate, --skip-clarify)
	// so the running orchestrator honors UI-driven toggles without a restart.
	s.PMMode = disk.PMMode
	s.AutoEvolve = disk.AutoEvolve
	s.InnovateMode = disk.InnovateMode
	s.SkipClarify = disk.SkipClarify
	s.Parallel = disk.Parallel
	s.MaxParallel = disk.MaxParallel
	s.WorktreeParallel = disk.WorktreeParallel
	s.PlanOnly = disk.PlanOnly
	s.RetryFailed = disk.RetryFailed
	s.DryRun = disk.DryRun
	// Task 20143: pick up UI-driven changes to the per-project default task
	// timeout so the orchestrator's live budget poller sees the new value
	// without a restart.
	s.DefaultMaxMinutes = disk.DefaultMaxMinutes
	// Task 20149: pick up UI-driven effort changes so subsequent provider
	// calls in a running session use the new level without a restart.
	s.Effort = disk.Effort
	// Task 20357: the review gate is switched and reconfigured from the
	// dashboard while a run is going; the next task's review uses the change.
	s.ReviewGate = disk.ReviewGate
	// Task 20370: so is "done means committed"; the next task's check uses it.
	s.CommitPolicy = disk.CommitPolicy
	// Task 20461: and the requirements gate.
	s.RequirementsGate = disk.RequirementsGate
	// Task 20472: and knowledge retrieval.
	s.KnowledgeRetrieval = disk.KnowledgeRetrieval
	// Task 20389: and "follow new builds", a pending request to adopt one, and
	// the run's own record, which only the run writes.
	s.FollowBuilds = disk.FollowBuilds
	// Task 20559: and "expose thinking".
	s.ExposeThinking = disk.ExposeThinking
	s.AdoptRequest = disk.AdoptRequest
	s.RunOwner = disk.RunOwner
	s.RunBuild = disk.RunBuild
	return nil
}

// SelfBuild is this binary's build, with the newest schema it embeds.
func SelfBuild() runbuild.Build {
	selfBuildOnce.Do(func() {
		schema, _ := statedb.LatestSchemaVersion()
		selfBuildValue = runbuild.Self(schema)
	})
	return selfBuildValue
}

var (
	selfBuildOnce  sync.Once
	selfBuildValue runbuild.Build
)

// SetFollowBuilds stores a project's "follow new builds" option (Task 20389)
// without rewriting anything else in its state. A run in progress picks the
// change up at its next sync, which is its next task boundary.
func SetFollowBuilds(workDir string, on bool) error {
	db, err := openExisting(workDir)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.SaveFollowBuilds(on)
}

// SetExposeThinking stores a project's "expose thinking" option (Task 20559)
// without rewriting anything else in its state. A run in progress on this host
// shows its next call to a model once it is on, and stops within seconds of its
// being switched off.
func SetExposeThinking(workDir string, on bool) error {
	db, err := openExisting(workDir)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.SaveExposeThinking(on)
}

// RequestAdoption files a one-shot request for the project's run to adopt a
// newer build at its next task boundary (Task 20389). The request names the
// run's process, so it is acted on by that run or by none.
func RequestAdoption(workDir string, r *runbuild.Request) error {
	db, err := openExisting(workDir)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.SaveAdoptRequest(r)
}

// openExisting opens a project's database without creating one: a setting
// stored for a directory that is not a project would only create one there.
func openExisting(workDir string) (*statedb.DB, error) {
	dbPath := effectiveDBPath(workDir)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("no cloop project in %s: %w", workDir, err)
	}
	return statedb.Open(dbPath)
}

// SetReviewGate stores a project's review gate settings (Task 20357) without
// rewriting anything else in its state. A run in progress picks the change up
// at its next sync.
func SetReviewGate(workDir string, g *pm.ReviewGate) error {
	if err := g.Validate(); err != nil {
		return err
	}
	dbPath := effectiveDBPath(workDir)
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("no cloop project in %s: %w", workDir, err)
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.SaveReviewGate(g)
}

// SetCommitPolicy stores a project's "done means committed" setting (Task
// 20370) without rewriting anything else in its state. A run in progress picks
// the change up at its next sync, and checks the next task it starts with it.
func SetCommitPolicy(workDir string, p *pm.CommitPolicy) error {
	if p == nil {
		return fmt.Errorf("state: no commit policy to store")
	}
	dbPath := effectiveDBPath(workDir)
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("no cloop project in %s: %w", workDir, err)
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.SaveCommitPolicy(p)
}

// SetRequirementsGate stores a project's requirements gate setting (Task
// 20461) without rewriting anything else in its state. A run in progress picks
// the change up at its next sync, and checks the next task that reports done
// with it.
func SetRequirementsGate(workDir string, g *pm.RequirementsGate) error {
	if g == nil {
		return fmt.Errorf("state: no requirements gate to store")
	}
	if err := g.Validate(); err != nil {
		return err
	}
	dbPath := effectiveDBPath(workDir)
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("no cloop project in %s: %w", workDir, err)
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.SaveRequirementsGate(g)
}

// SetKnowledgeRetrieval stores a project's knowledge retrieval setting (Task
// 20472) without rewriting anything else in its state. A run in progress picks
// the change up at its next sync, and builds the next task's prompt with it.
// Nil stores none: on, with the defaults.
func SetKnowledgeRetrieval(workDir string, r *pm.KnowledgeRetrieval) error {
	if err := r.Validate(); err != nil {
		return err
	}
	dbPath := effectiveDBPath(workDir)
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("no cloop project in %s: %w", workDir, err)
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.SaveKnowledgeRetrieval(r)
}

// SaveRunStatus writes the run's status and pause reason and nothing else —
// no tasks, no steps, no merge (Task 20362). It is the last write an
// orchestrator makes when it stops because a full Save failed, so it touches
// as little as it can: the plan on disk stays as the last successful save
// left it. It never creates a database; a project without one has nowhere to
// record a status.
func (s *ProjectState) SaveRunStatus() error {
	liveMu.Lock()
	defer liveMu.Unlock()

	s.UpdatedAt = time.Now()
	dbPath := effectiveDBPath(s.WorkDir)
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("no project database at %s: %w", dbPath, err)
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.SaveRunStatus(s.Status, s.PauseReason, s.UpdatedAt)
}

// SetPaused parks the run and records why.
//
// This is the only sanctioned way to reach the "paused" status: a direct
// `s.Status = "paused"` is rejected by TestPausedStatusAlwaysCarriesAReason in
// tests/arch, because a pause without a reason is exactly the silent stall
// this field exists to end. Callers that genuinely have nothing to say should
// still pick a code — pausereason.CodeIdle is the ordinary end of a run.
func (s *ProjectState) SetPaused(r pausereason.Reason) {
	s.Status = "paused"
	s.PauseReason = &r
}

// ClaimsLiveRun reports whether a stored status says a run is in flight:
// running, evolving, or paused for a reason the run waits out itself — a
// disk_low pause, whose process stays up and resumes on its own (Task 20381,
// pausereason.RunWaits).
//
// It is a claim, not a fact: the run writes the status, and a run killed
// before it could clear it leaves the claim behind. Comparing the claim with
// what is actually executing is how the hub finds such a run — which is why a
// waiting pause has to count here: one killed while it waited would otherwise
// say "waiting for disk space" forever.
func ClaimsLiveRun(status string, r *pausereason.Reason) bool {
	switch status {
	case "running", "evolving":
		return true
	case "paused":
		return r.RunWaits()
	}
	return false
}

// ClaimsLiveRun is the package function for this state.
func (s *ProjectState) ClaimsLiveRun() bool {
	return s != nil && ClaimsLiveRun(s.Status, s.PauseReason)
}

// PausedFor reports whether the run is paused for the given reason code.
func (s *ProjectState) PausedFor(code pausereason.Code) bool {
	return s.Status == "paused" && s.PauseReason != nil && s.PauseReason.Code == code
}

// Init creates a new project state and persists it.
func Init(workdir, goal string, maxSteps int) (*ProjectState, error) {
	s := &ProjectState{
		Goal:      goal,
		WorkDir:   workdir,
		MaxSteps:  maxSteps,
		Status:    "initialized",
		Steps:     []StepResult{},
		CreatedAt: time.Now(),
		// All work is tracked through the PM task pipeline; non-PM mode was
		// removed in Task 20067, so every new project starts in PM mode.
		PMMode: true,
	}
	if err := s.Save(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *ProjectState) AddStep(result StepResult) {
	result.Step = s.CurrentStep
	s.Steps = append(s.Steps, result)
	s.CurrentStep++
}

func (s *ProjectState) LastNSteps(n int) []StepResult {
	if len(s.Steps) <= n {
		return s.Steps
	}
	return s.Steps[len(s.Steps)-n:]
}

// ────────────────────────────────────────────────────────────
// Conversion: ProjectState ↔ statedb.State
// ────────────────────────────────────────────────────────────

func toRaw(s *ProjectState) *statedb.State {
	r := &statedb.State{
		Goal:               s.Goal,
		WorkDir:            s.WorkDir,
		MaxSteps:           s.MaxSteps,
		CurrentStep:        s.CurrentStep,
		Status:             s.Status,
		PauseReason:        pausereason.Normalize(s.Status, s.PauseReason),
		CreatedAt:          s.CreatedAt,
		UpdatedAt:          s.UpdatedAt,
		Model:              s.Model,
		Instructions:       s.Instructions,
		AutoEvolve:         s.AutoEvolve,
		EvolveStep:         s.EvolveStep,
		Provider:           s.Provider,
		Effort:             s.Effort,
		PMMode:             s.PMMode,
		Plan:               s.Plan,
		Milestones:         s.Milestones,
		TotalInputTokens:   s.TotalInputTokens,
		TotalOutputTokens:  s.TotalOutputTokens,
		DefaultMaxMinutes:  s.DefaultMaxMinutes,
		SkipClarify:        s.SkipClarify,
		InnovateMode:       s.InnovateMode,
		Parallel:           s.Parallel,
		MaxParallel:        s.MaxParallel,
		WorktreeParallel:   s.WorktreeParallel,
		PlanOnly:           s.PlanOnly,
		RetryFailed:        s.RetryFailed,
		DryRun:             s.DryRun,
		ReviewGate:         s.ReviewGate.Clone(),
		CommitPolicy:       s.CommitPolicy.Clone(),
		RequirementsGate:   s.RequirementsGate.Clone(),
		KnowledgeRetrieval: s.KnowledgeRetrieval.Clone(),
	}
	// Every task this process has read or written: a save deletes a stored
	// task its plan no longer carries only if it is one of them, so a task
	// another process stored since — after the merge in Save read the plan —
	// is not deleted as one this process dropped (Task 20556). A state that
	// never read a plan has no base, and replaces the stored one outright.
	if s.base != nil {
		r.SeenTasks = make(map[int]bool, len(s.base))
		for id := range s.base {
			r.SeenTasks[id] = true
		}
	}
	r.Steps = make([]statedb.StepRow, len(s.Steps))
	for i, sr := range s.Steps {
		r.Steps[i] = statedb.StepRow{
			Step:         sr.Step,
			Task:         sr.Task,
			Output:       sr.Output,
			ExitCode:     sr.ExitCode,
			Duration:     sr.Duration,
			Time:         sr.Time,
			InputTokens:  sr.InputTokens,
			OutputTokens: sr.OutputTokens,
		}
	}
	return r
}

func fromRaw(r *statedb.State) *ProjectState {
	s := &ProjectState{
		Goal:               r.Goal,
		WorkDir:            r.WorkDir,
		MaxSteps:           r.MaxSteps,
		CurrentStep:        r.CurrentStep,
		Status:             r.Status,
		PauseReason:        pausereason.Normalize(r.Status, r.PauseReason),
		CreatedAt:          r.CreatedAt,
		UpdatedAt:          r.UpdatedAt,
		Model:              r.Model,
		Instructions:       r.Instructions,
		AutoEvolve:         r.AutoEvolve,
		EvolveStep:         r.EvolveStep,
		Provider:           r.Provider,
		Effort:             r.Effort,
		PMMode:             r.PMMode,
		Plan:               r.Plan,
		Milestones:         r.Milestones,
		TotalInputTokens:   r.TotalInputTokens,
		TotalOutputTokens:  r.TotalOutputTokens,
		DefaultMaxMinutes:  r.DefaultMaxMinutes,
		SkipClarify:        r.SkipClarify,
		InnovateMode:       r.InnovateMode,
		Parallel:           r.Parallel,
		MaxParallel:        r.MaxParallel,
		WorktreeParallel:   r.WorktreeParallel,
		PlanOnly:           r.PlanOnly,
		RetryFailed:        r.RetryFailed,
		DryRun:             r.DryRun,
		ReviewGate:         r.ReviewGate,
		CommitPolicy:       r.CommitPolicy,
		RequirementsGate:   r.RequirementsGate,
		KnowledgeRetrieval: r.KnowledgeRetrieval,
		FollowBuilds:       r.FollowBuilds,
		ExposeThinking:     r.ExposeThinking,
		RunOwner:           r.RunOwner,
		AdoptRequest:       r.AdoptRequest,
		RunBuild:           runbuild.Assess(r.RunOwner, SelfBuild()),
		StepCount:          r.StepCount,
		LastStepTime:       r.LastStepTime,
	}
	// r.Steps is nil under LoadStateLite — keep s.Steps nil too so callers
	// can tell the difference between "no steps recorded" and "lite load,
	// did not read step rows" (the StepCount field carries the actual total).
	if r.Steps != nil {
		s.Steps = make([]StepResult, len(r.Steps))
		for i, row := range r.Steps {
			s.Steps[i] = StepResult{
				Step:         row.Step,
				Task:         row.Task,
				Output:       row.Output,
				ExitCode:     row.ExitCode,
				Duration:     row.Duration,
				Time:         row.Time,
				InputTokens:  row.InputTokens,
				OutputTokens: row.OutputTokens,
			}
		}
	}
	s.base = snapshotDefinitions(s.Plan)
	return s
}

// ────────────────────────────────────────────────────────────
// Migration: state.json → state.db
// ────────────────────────────────────────────────────────────

// migrateLegacyIfNeeded upgrades a legacy .cloop/state.json into state.db.
// Shared by Load and LoadLite so the two cannot drift apart. A project with no
// legacy file — every project created by a current binary — returns on the
// first stat.
//
// There are three triggers, and the third is the one that was missing:
//
//  1. No state.db at all: a project last written by a pre-SQLite binary.
//
//  2. state.json is newer than state.db: another process is still writing the
//     legacy file (an older cloop running beside this one).
//
//  3. state.db exists but holds no project state. Opening a database creates
//     the file and its schema, and several paths open a project's database
//     without ever writing state to it — executor reconciliation does it from
//     PersistentPreRunE, so *any* command, `cloop version` included, is enough.
//     Trigger 1 then never fires, because the file exists; trigger 2 never
//     fires, because the file it just created is newer than the state.json it
//     should have been migrated from. The upgrade was silently skipped and the
//     project came back empty — the user's goal, plan and history still on
//     disk in a file nothing would read again.
func migrateLegacyIfNeeded(dir, jsonPath, dbPath string) error {
	_, err := migrateLegacy(dir, jsonPath, dbPath)
	return err
}

// migrateLegacy is migrateLegacyIfNeeded, reporting whether it converted.
func migrateLegacy(dir, jsonPath, dbPath string) (bool, error) {
	jsonInfo, jsonErr := os.Stat(jsonPath)
	if jsonErr != nil {
		return false, nil // no legacy file: nothing to migrate, and nothing to check
	}

	dbInfo, dbErr := os.Stat(dbPath)
	if os.IsNotExist(dbErr) {
		if err := migrateFromJSON(dir, jsonPath, dbPath); err != nil {
			return false, fmt.Errorf("migrate state.json → state.db: %w", err)
		}
		return true, nil
	}
	if dbErr != nil {
		return false, nil // unreadable for some other reason; let the open below report it
	}

	if jsonInfo.ModTime().After(dbInfo.ModTime()) {
		if err := migrateFromJSON(dir, jsonPath, dbPath); err != nil {
			return false, fmt.Errorf("re-migrate state.json → state.db: %w", err)
		}
		return true, nil
	}

	// The extra open is paid only by projects that still have a state.json
	// beside a database that is not older than it — a legacy project, not the
	// common case, which returned at the first stat above.
	written, err := legacyDBHasState(dbPath)
	if err != nil || written {
		return false, nil // unreadable, or already holds a project: leave it alone
	}
	if err := migrateFromJSON(dir, jsonPath, dbPath); err != nil {
		return false, fmt.Errorf("migrate state.json into an empty state.db: %w", err)
	}
	return true, nil
}

// MigrateLegacy converts workDir's legacy state.json — the active session's,
// when one is active — into its database, under exactly the conditions Load
// converts on, and reports whether it did. It is how `cloop migrate` converts
// a legacy project: through statedb, like every other write of project state,
// rather than through a schema of its own (Task 20374).
func MigrateLegacy(workDir string) (bool, error) {
	dir := ActiveDir(workDir)
	return migrateLegacy(dir, effectiveLegacyPath(dir), effectiveDBPath(dir))
}

// LegacyPath returns where workDir's legacy state.json is — the active
// session's, when one is active: the file Load and MigrateLegacy convert.
func LegacyPath(workDir string) string {
	return effectiveLegacyPath(ActiveDir(workDir))
}

// legacyDBHasState reports whether dbPath already holds project state.
// An error is reported to the caller rather than swallowed as "no state":
// treating an unreadable database as empty would overwrite it from a stale
// legacy file.
func legacyDBHasState(dbPath string) (bool, error) {
	db, err := statedb.Open(dbPath)
	if err != nil {
		return false, err
	}
	defer db.Close()
	return db.HasProjectState()
}

// legacyState mirrors ProjectState for JSON decoding (avoids the import of
// newer packages that might not exist in old JSON files).
type legacyState struct {
	Goal         string       `json:"goal"`
	WorkDir      string       `json:"workdir"`
	MaxSteps     int          `json:"max_steps"`
	CurrentStep  int          `json:"current_step"`
	Status       string       `json:"status"`
	Steps        []StepResult `json:"steps"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
	Model        string       `json:"model,omitempty"`
	Instructions string       `json:"instructions,omitempty"`
	AutoEvolve   bool         `json:"auto_evolve"`
	EvolveStep   int          `json:"evolve_step"`
	Provider     string       `json:"provider,omitempty"`
	// Effort was missing from this mirror until Task 20316 and was therefore
	// dropped by every migration that ran: a project upgraded from state.json
	// silently lost its reasoning-effort setting and fell back to the
	// provider default. It matters twice now, because a dispatch to an
	// isolating executor seeds the sandbox through this same decoder
	// (pkg/executor/projectseed) — an omission here is a field the sandbox
	// runs without.
	Effort            string                 `json:"effort,omitempty"`
	PMMode            bool                   `json:"pm_mode,omitempty"`
	Plan              *pm.Plan               `json:"plan,omitempty"`
	Milestones        []*milestone.Milestone `json:"milestones,omitempty"`
	TotalInputTokens  int                    `json:"total_input_tokens,omitempty"`
	TotalOutputTokens int                    `json:"total_output_tokens,omitempty"`
	DefaultMaxMinutes int                    `json:"default_max_minutes,omitempty"`
	SkipClarify       bool                   `json:"skip_clarify,omitempty"`
	InnovateMode      bool                   `json:"innovate_mode,omitempty"`
	Parallel          bool                   `json:"parallel,omitempty"`
	MaxParallel       int                    `json:"max_parallel,omitempty"`
	WorktreeParallel  bool                   `json:"worktree_parallel,omitempty"`
	PlanOnly          bool                   `json:"plan_only,omitempty"`
	RetryFailed       bool                   `json:"retry_failed,omitempty"`
	DryRun            bool                   `json:"dry_run,omitempty"`
	// ReviewGate travels to isolating executors through this decoder
	// (pkg/executor/projectseed), so a run on a remote device reviews its
	// tasks exactly as a run on the hub would (Task 20357).
	ReviewGate *pm.ReviewGate `json:"review_gate,omitempty"`
	// CommitPolicy travels the same way, so a run on an isolating executor
	// holds its tasks to "done means committed" inside the sandbox, where the
	// work is (Task 20370).
	CommitPolicy *pm.CommitPolicy `json:"commit_policy,omitempty"`
	// RequirementsGate travels the same way, so a run on an isolating
	// executor checks its tasks' requirements inside the sandbox, beside the
	// work (Task 20461).
	RequirementsGate *pm.RequirementsGate `json:"requirements_gate,omitempty"`
	// KnowledgeRetrieval travels the same way, so a run on an isolating
	// executor builds its prompts as the project set it (Task 20472).
	KnowledgeRetrieval *pm.KnowledgeRetrieval `json:"knowledge_retrieval,omitempty"`
	// ExposeThinking travels the same way, so a run on an isolating executor
	// shows what its agent thinks when the project asked for that (Task 20559).
	ExposeThinking bool `json:"expose_thinking,omitempty"`
	// Requirements are not project state but its requirements table's rows
	// that the plan's unfinished tasks implement: a seed carries them
	// (projectseed.BuildWith) so the run on an isolating executor gives its
	// agent each task's contract, as a run on the hub does (Task 20460). A
	// state.json written by hand has none.
	Requirements []requirements.Requirement `json:"requirements,omitempty"`
	// RequirementStatus is what the hub knew of where every approved
	// requirement stood when it made the seed (Task 20463): the run's
	// auto-evolve plans from it, since this database holds neither the other
	// requirements nor any check of them.
	RequirementStatus json.RawMessage `json:"requirement_status,omitempty"`
}

func migrateFromJSON(dir, jsonPath, dbPath string) error {
	workdir := dir
	data, err := boundedread.ReadFile(jsonPath, maxLegacyStateBytes)
	if err != nil {
		return err
	}
	var legacy legacyState
	if err := json.Unmarshal(data, &legacy); err != nil {
		return fmt.Errorf("parse state.json: %w", err)
	}

	// Ensure workdir is set (older files may omit it).
	if legacy.WorkDir == "" {
		legacy.WorkDir = workdir
	}

	s := &ProjectState{
		Goal:               legacy.Goal,
		WorkDir:            legacy.WorkDir,
		MaxSteps:           legacy.MaxSteps,
		CurrentStep:        legacy.CurrentStep,
		Status:             legacy.Status,
		Steps:              legacy.Steps,
		CreatedAt:          legacy.CreatedAt,
		UpdatedAt:          legacy.UpdatedAt,
		Model:              legacy.Model,
		Instructions:       legacy.Instructions,
		AutoEvolve:         legacy.AutoEvolve,
		EvolveStep:         legacy.EvolveStep,
		Provider:           legacy.Provider,
		Effort:             legacy.Effort,
		PMMode:             legacy.PMMode,
		Plan:               legacy.Plan,
		Milestones:         legacy.Milestones,
		TotalInputTokens:   legacy.TotalInputTokens,
		TotalOutputTokens:  legacy.TotalOutputTokens,
		DefaultMaxMinutes:  legacy.DefaultMaxMinutes,
		SkipClarify:        legacy.SkipClarify,
		InnovateMode:       legacy.InnovateMode,
		Parallel:           legacy.Parallel,
		MaxParallel:        legacy.MaxParallel,
		WorktreeParallel:   legacy.WorktreeParallel,
		PlanOnly:           legacy.PlanOnly,
		RetryFailed:        legacy.RetryFailed,
		DryRun:             legacy.DryRun,
		ReviewGate:         legacy.ReviewGate,
		CommitPolicy:       legacy.CommitPolicy,
		RequirementsGate:   legacy.RequirementsGate,
		KnowledgeRetrieval: legacy.KnowledgeRetrieval,
	}

	db, err := statedb.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := db.SaveState(toRaw(s)); err != nil {
		return err
	}
	// Not one of the fields SaveState writes (statedb/exposethinking.go), and
	// stored when it is off as well: a workspace that served an earlier run
	// must not go on exposing what the project no longer does.
	if err := db.SaveExposeThinking(legacy.ExposeThinking); err != nil {
		return err
	}
	if err := db.SeedRequirements(legacy.Requirements); err != nil {
		return fmt.Errorf("store the requirements the seed carries: %w", err)
	}
	if len(legacy.RequirementStatus) > 0 {
		// A status that does not read is the hub's fault, and costs the run
		// only its planners' view of the requirements: said, not fatal.
		if status, err := requirements.ParseStatusSummary(legacy.RequirementStatus); err != nil {
			fmt.Fprintf(os.Stderr, "warning: the seed's requirement status is unreadable, planning goes without it: %v\n", err)
		} else if err := db.SeedRequirementStatus(status); err != nil {
			return fmt.Errorf("store the requirement status the seed carries: %w", err)
		}
	}
	return importQuarantines(db, s.Plan)
}

// importQuarantines writes the quarantine marks a state.json carries into the
// database it was migrated into (Task 20391).
//
// SaveState never writes a mark — a run's save must not be able to erase or
// resurrect one — so without this a project carried to a device as a seed
// would arrive with its suspected node killers unmarked, and a run there with
// retry-failed on would run one again on the very kind of node it takes down.
func importQuarantines(db *statedb.DB, plan *pm.Plan) error {
	if plan == nil {
		return nil
	}
	for _, t := range plan.Tasks {
		if t == nil || t.Quarantine == nil {
			continue
		}
		if err := db.PutTaskQuarantine(t.ID, *t.Quarantine); err != nil {
			return fmt.Errorf("import the quarantine of task %d: %w", t.ID, err)
		}
	}
	return nil
}
