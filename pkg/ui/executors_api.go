// Executors panel API (Task 20160).
//
// This file makes the execution model — which until now was config an operator
// could only inspect by reading YAML and grepping the state database — into
// something visible and manageable from the dashboard: what backends exist,
// which of them are alive, what they can do, how loaded they are, which
// project runs where, and (the point of the whole exercise) whether this
// control plane is still allowed to fork harnesses next to itself.
//
// Three sources are joined into one view:
//
//   - the live registry (pkg/executor), which knows capabilities, health, and
//     current handles but forgets everything on restart;
//   - the executors table in statedb, which knows enrollment, heartbeats, and
//     the rich agent-advertised capabilities, and survives restarts; and
//   - the project→executor bindings, also in statedb.
//
// The registry is the source of truth for "can this run work right now"; the
// table is the source of truth for "does this exist at all". An enrolled edge
// device that is currently offline appears in the table and (thanks to
// Hub.Restore) in the registry as an offline executor, which is exactly the
// distinction the status dot renders.

package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/reconcile"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/executorstore"
	"github.com/blechschmidt/cloop/pkg/imagepolicy"
	"github.com/blechschmidt/cloop/pkg/projectconfine"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/sandbox"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// executorHealthTimeout bounds a single driver's HealthCheck while rendering
// the panel. A container runtime with a wedged socket is a realistic failure,
// and it must degrade one card's status dot rather than hang the request that
// draws every card.
const executorHealthTimeout = 2 * time.Second

// enrollTTL bounds are the UI's mirror of remote.MaxEnrollTTL. The lower bound
// exists because a token that expires before the operator can paste it into a
// terminal is indistinguishable, from the device, from a token that never
// worked.
const (
	enrollTTLMinutesLower = 1
	enrollTTLMinutesUpper = int(remote.MaxEnrollTTL / time.Minute)
)

// executorView is one card in the Executors panel.
type executorView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Status   string `json:"status"`
	Endpoint string `json:"endpoint,omitempty"`

	// PoolRunner names the executor pool this executor is a runner of (Task
	// 20486): an ephemeral agent the pool's controller started, which takes
	// only the run its pool hands it. The panel draws it under its pool.
	PoolRunner *executorPoolRunnerView `json:"pool_runner,omitempty"`

	// ConnectedVia names the hub process holding this edge agent's socket,
	// when it is not the one answering (Task 20354). The device is online;
	// its live details — running handles, a health probe — are that
	// process's to report.
	ConnectedVia string `json:"connected_via,omitempty"`

	// Registered reports presence in the live registry. False means the
	// backend is recorded but this process cannot dispatch to it — a
	// container executor whose config section was removed, say.
	Registered bool `json:"registered"`
	// Enrolled reports presence in the executors table, which is what makes
	// an executor revocable through the API. Built-in drivers configured in
	// YAML are not.
	Enrolled bool `json:"enrolled"`
	// Default marks the registry's fallback for unbound projects.
	Default bool `json:"default"`

	Isolation    string                 `json:"isolation"`
	Capabilities *executor.Capabilities `json:"capabilities,omitempty"`
	// AgentCapabilities is the device's full advertisement as stored. Kept as
	// raw JSON deliberately: it is the forward-compatible copy, carrying
	// whatever a newer agent advertised even when this build has no field for
	// it. Inventory below is the typed, renderable projection — which is what
	// the panel actually needs, and what this field was never able to give it.
	AgentCapabilities json.RawMessage `json:"agent_capabilities,omitempty"`
	// Inventory is the device's build and hardware, parsed into named fields.
	// Nil for a backend that is not an enrolled device.
	Inventory *executorInventoryView `json:"inventory,omitempty"`
	// VersionSkew compares the device's build against the hub's. Nil for a
	// backend that is not an enrolled device; a Skew of "none" means compared
	// and uniform, which is distinct from never compared.
	VersionSkew *executorSkewView `json:"version_skew,omitempty"`
	// UpgradeTarget is the release the Upgrade dialog offers this device, and
	// UpgradeNote the sentence explaining it (Task 20371): the hub's own
	// release when the hub is one, else the newest published release that
	// would not lower the device's protocol, else none — and then the note
	// says what to do instead of offering a button that could only move the
	// device backwards. Both empty for anything but an enrolled device.
	UpgradeTarget string `json:"upgrade_target,omitempty"`
	UpgradeNote   string `json:"upgrade_note,omitempty"`
	// UpgradeLabel names UpgradeTarget for a person when it does not name
	// itself: "this hub's build (a0f3870)" for an edge build (Task 20376).
	UpgradeLabel string `json:"upgrade_label,omitempty"`
	// RollbackNote is the warning for a device whose build carries no
	// sequence, so its installer cannot refuse an older one, with the way to
	// cover it (Task 20421): executor.RollbackUnprotected, which the doctor's
	// executors.rollback_protection finding says too.
	RollbackNote string `json:"rollback_note,omitempty"`
	// UpdateChannel is the channel the connected device reports following:
	// "edge" or "stable"; empty when it is offline (Task 20376).
	UpdateChannel string `json:"update_channel,omitempty"`
	// Sandbox is the admin-configured answer to where this executor's payloads
	// run (Task 20307). Nil when nobody has configured it — which is not the
	// same as host mode, and the card renders the two differently: an unset
	// remote device is one whose containment nobody has decided.
	Sandbox *executorSandboxSummary `json:"sandbox,omitempty"`
	// SandboxPin is the limit the device's own operator put on where its
	// payloads run (Task 20553), as its live session reports it or, offline,
	// as its last hello did; SandboxPinLabel says it in words. Nil when the
	// device sets none and the hub's Sandbox settings decide.
	SandboxPin      *executor.SandboxPin `json:"sandbox_pin,omitempty"`
	SandboxPinLabel string               `json:"sandbox_pin_label,omitempty"`
	// EnrolledSandbox is the limit the device's enrollment asked for, nil
	// when it asked for none.
	EnrolledSandbox *executor.SandboxPin `json:"enrolled_sandbox,omitempty"`
	// SandboxPinIssue is the warning when the two disagree: the hub's
	// Sandbox settings contradict the device's limit, so nothing is
	// dispatched to it, or the device no longer reports the limit it was
	// enrolled with.
	SandboxPinIssue string `json:"sandbox_pin_issue,omitempty"`
	// IsolationEvidence is the executor's isolation claim against what the
	// isolation probe found under its runtime (Task 20439): "claims kata,
	// runs on the host kernel". Nil for an executor whose payloads run under
	// no runtime.
	IsolationEvidence *executorIsolationView `json:"isolation_evidence,omitempty"`
	// Restricted reports that this executor has a non-empty access list
	// (Task 20310). Admitted is whether the identity asking may use it.
	//
	// Both on the card rather than only in the Access dialog, for the reason
	// the sandbox mode is: an admin scanning the fleet for a machine to bind a
	// project to needs to see which ones are off limits before they choose one
	// and are refused. Admitted is always true when Restricted is false.
	Restricted bool `json:"restricted,omitempty"`
	Admitted   bool `json:"admitted"`
	// PipelinesOnly: the access list names CI/CD pipelines and nobody else,
	// so the executor runs what they start and nothing else (Task 20548).
	PipelinesOnly bool `json:"pipelines_only,omitempty"`
	// Labels are the labels the hub records for the executor — what a grant
	// to a label selector is matched against (Task 20432): a device's agent
	// credential's, a virtual executor's device's, a configured executor's
	// from the configuration. LabelSource names which. Not the registry
	// row's, whose only label on a virtual executor is the hub's bookkeeping
	// parent=<device>, which no grant is matched against.
	Labels      map[string]string `json:"labels,omitempty"`
	LabelSource string            `json:"label_source,omitempty"`

	// Virtual describes a virtual executor (Task 20345): its parent device, a
	// summary of its firewall and devices, and why the device cannot apply
	// them when it cannot. Nil for every other executor.
	Virtual *virtualExecutorSummary `json:"virtual,omitempty"`
	// VirtualCount is how many virtual executors a device carries, so its
	// card can say so without a second request.
	VirtualCount int `json:"virtual_count,omitempty"`

	LastHeartbeat *time.Time `json:"last_heartbeat,omitempty"`
	CreatedAt     *time.Time `json:"created_at,omitempty"`
	EnrolledBy    string     `json:"enrolled_by,omitempty"`

	// Running counts non-terminal handles. RunningKnown is false for drivers
	// that cannot enumerate; the panel then renders "—" rather than "0",
	// because claiming an executor is idle when it might be saturated is the
	// worse of the two wrong answers.
	Running      int  `json:"running"`
	RunningKnown bool `json:"running_known"`

	// Projects lists the project paths bound to this executor.
	Projects []string `json:"projects,omitempty"`

	// Health is the HealthCheck error, empty when healthy or unregistered.
	Health string `json:"health,omitempty"`

	// Blocked reports that strict no-host-execution mode forbids dispatching
	// here, with BlockedReason carrying the sentence to show the operator.
	Blocked       bool   `json:"blocked"`
	BlockedReason string `json:"blocked_reason,omitempty"`

	// ---- protocol capability (Task 20178) ----------------------------------
	//
	// ProtocolVersion is the version the live agent session negotiated, or 0
	// when the device is not connected. SupportsRevocation is whether it
	// honours the revoke frame — that is, whether a secret lease placed here
	// can be taken back mid-run.
	//
	// It is surfaced because the alternative is finding out at dispatch time.
	// The hub refuses to place a workload carrying revocable credentials on an
	// agent too old to give them back, so without this the first symptom of a
	// half-upgraded fleet is a run that will not start, and the operator has to
	// read an error to learn something the panel could simply have shown.
	ProtocolVersion    int    `json:"protocol_version,omitempty"`
	SupportsRevocation bool   `json:"supports_revocation"`
	RevocationNote     string `json:"revocation_note,omitempty"`

	// ConfinementNote says that this device cannot keep a host payload to its
	// own project, which is the same class of fact as RevocationNote and is
	// surfaced for the same reason (Task 49): the hub refuses every run of a
	// project that shares such a device, so without this the first symptom is
	// a Start button that fails — once per click — with a Landlock errno from
	// the far side of the link. Empty when the device can confine, when it
	// runs its payloads in containers, or when it is not a device at all.
	ConfinementNote string `json:"confinement_note,omitempty"`

	// ---- scheduling state (Task 20162) -------------------------------------
	//
	// Status above is about the *device* ("is it connected"); the fields below
	// are about the *scheduler* ("would we place work here"). They differ in
	// exactly the case that matters: a cordoned node is online, healthy, and
	// deliberately not taking work, and a panel that showed only a green dot
	// would make an operator's own decision look like a bug.

	// SchedState is the NodeState: ready|degraded|unreachable|cordoned|draining.
	SchedState string `json:"sched_state"`
	// SchedReason explains the state — the probe error for unreachable, the
	// operator's note for cordoned.
	SchedReason string `json:"sched_reason,omitempty"`
	// Schedulable is whether placement would consider this node right now.
	// Degraded is schedulable; cordoned and draining are not.
	Schedulable bool `json:"schedulable"`
	// AdminHeld marks a state an operator set, which no probe result can lift.
	// It is what decides whether the card offers Cordon or Uncordon.
	AdminHeld bool `json:"admin_held"`
	// ConsecutiveFailures counts probe failures since the last success.
	ConsecutiveFailures int `json:"consecutive_failures,omitempty"`
	// LastSeen is the most recent successful probe, nil when never observed.
	LastSeen *time.Time `json:"last_seen,omitempty"`
	// InFlight counts sessions the scheduler believes are running here, valid
	// only when InFlightKnown. As with RunningKnown, an unreadable count is
	// rendered "—" rather than "0".
	InFlight      int  `json:"in_flight"`
	InFlightKnown bool `json:"in_flight_known"`

	// ---- startup reconciliation (Task 20170) -------------------------------
	//
	// Health above is a live probe of a *registered* executor. These describe
	// what happened when this hub tried to bring the executor up from config
	// at all, which is the only thing there is to say about one that failed:
	// it has no registry entry to probe.

	// ReconcileStatus is ok|degraded|failed|skipped, empty when this executor
	// was not configured in this hub's config (an enrolled remote agent).
	ReconcileStatus string `json:"reconcile_status,omitempty"`
	// ReconcileMessage summarises the outcome.
	ReconcileMessage string `json:"reconcile_message,omitempty"`
	// ReconcileRemediation is the concrete fix for a non-OK status.
	ReconcileRemediation string `json:"reconcile_remediation,omitempty"`
	// PreflightFindings is the driver's startup checklist.
	PreflightFindings []reconcile.Finding `json:"preflight_findings,omitempty"`
}

// executorPolicyView is the banner state for the Executors tab.
type executorPolicyView struct {
	// AllowHostProcess is the effective policy.
	AllowHostProcess bool `json:"allow_host_process"`
	// Explicit distinguishes "an operator decided this" from "nobody has
	// set it and the back-compat default applies".
	Explicit bool `json:"explicit"`
	// StrictMode is the inverse of AllowHostProcess, named for the mode the
	// UI talks about rather than the flag it is derived from.
	StrictMode bool `json:"strict_mode"`
	// Alternatives are the isolated executors a blocked project can move to.
	Alternatives []string `json:"alternatives,omitempty"`
	// Warnings are advisory config problems (see config.ExecutorWarnings).
	Warnings []string `json:"warnings,omitempty"`
	// Banner is the one-sentence summary the tab renders.
	Banner string `json:"banner"`
	// Severity drives the banner colour: "ok", "warn", or "info".
	Severity string `json:"severity"`
}

// executorProjectView describes the requesting project's execution target.
type executorProjectView struct {
	Path string `json:"path"`
	// ExecutorID is the explicit binding, empty when the project inherits
	// the registry default.
	ExecutorID string `json:"executor_id,omitempty"`
	Bound      bool   `json:"bound"`
	// EffectiveID is what would actually run the next workload, binding or
	// default. Empty when nothing can.
	EffectiveID string `json:"effective_id,omitempty"`
	// Blocked reports that the effective executor is forbidden by policy.
	Blocked       bool   `json:"blocked"`
	BlockedReason string `json:"blocked_reason,omitempty"`
}

// executorsResponse is the GET /api/executors payload.
type executorsResponse struct {
	Executors []executorView       `json:"executors"`
	Policy    executorPolicyView   `json:"policy"`
	Project   *executorProjectView `json:"project,omitempty"`
	DefaultID string               `json:"default_id,omitempty"`

	// Reconciliation is the startup diagnostic for every executor this hub's
	// config asked for (Task 20170). It is the only place a *failed* driver
	// appears: one that could not be built has no registry entry and no
	// executors-table row, so without this the panel's answer to "why is my
	// container executor not here" was an empty list.
	Reconciliation *reconciliationView `json:"reconciliation,omitempty"`

	// Sweep is the last periodic orphan sweep: when it ran, and how much it
	// collected. Nil until one has completed, which on a freshly started hub
	// means "not for another interval" rather than "broken".
	//
	// It is on the fleet response rather than on a card because one pass covers
	// every driver and the number an operator wants is the aggregate. The
	// per-driver breakdown rides inside it for the case where one driver's
	// sweep is failing while the rest are fine — which is what a Role that lost
	// its list rule looks like from here (Task 20281).
	Sweep *sweepView `json:"sweep,omitempty"`

	// Ready mirrors what /readyz reports about the execution path, so the
	// panel can show the same verdict an orchestrator acts on rather than
	// leaving an operator to infer it from the card list.
	Ready bool `json:"ready"`
	// NotReadyReason and Remediation are set only when Ready is false.
	NotReadyReason string `json:"not_ready_reason,omitempty"`
	Remediation    string `json:"remediation,omitempty"`
}

// reconciliationView is the last startup reconciliation, rendered for the
// Executors tab.
type reconciliationView struct {
	Diagnostics  []reconcile.Diagnostic `json:"diagnostics"`
	ReconciledAt time.Time              `json:"reconciled_at"`
	// Problems counts diagnostics that are failed or degraded, so the tab can
	// badge the section without walking the list.
	Problems int `json:"problems"`
}

// sweepView is the last periodic orphan sweep, rendered for the Executors tab.
type sweepView struct {
	At      time.Time `json:"at"`
	Removed int       `json:"removed"`
	// Executors is the per-driver breakdown, including any driver whose pass
	// failed.
	Executors []reconcile.ExecutorSweep `json:"executors,omitempty"`
	// Failures counts drivers whose sweep could not complete, so the tab can
	// badge the row without walking the list — the same shape Problems has.
	Failures int `json:"failures"`
}

// controlPlaneDB opens the control plane's own state database.
//
// Every executor concern (enrollment, bindings, heartbeats) lives there rather
// than in a managed project's database, because an executor is not owned by a
// project: one device runs work for many, and a project pinned to a remote
// executor may have no readable local .cloop directory at all.
//
// The handle is marked as the control plane's, which is what lets the audit
// append path refuse to write a project-homed event through it. The mark
// matters most here because this database is also the hub's own project — the
// same file, reached two ways — so nothing about the path distinguishes them.
func (s *Server) controlPlaneDB() (*statedb.DB, error) {
	db, err := statedb.Open(state.DBPath(s.WorkDir))
	if err != nil {
		return nil, fmt.Errorf("open control-plane database: %w", err)
	}
	return db.AsControlPlane(), nil
}

// executorPolicy renders the current host-execution policy for the banner.
//
// The effective policy is read from the process-wide switch rather than
// re-read from disk: that switch is what Resolve actually consults, and a
// banner that disagreed with enforcement would be worse than no banner.
// Config is consulted only for the things the switch does not carry — whether
// the value was explicit, and the advisory warnings — and it is the hub's
// effective config, so a policy stated in the per-instance overlay is reported
// as the explicit choice it is (Task 20364).
func (s *Server) executorPolicy() executorPolicyView {
	allowed := executor.HostExecutionAllowed()
	view := executorPolicyView{
		AllowHostProcess: allowed,
		StrictMode:       !allowed,
		Alternatives:     executor.IsolatedIDs(),
	}
	if cfg, err := s.loadHubConfig(); err == nil && cfg != nil {
		view.Explicit = cfg.Executors.HostProcessExplicit()
		view.Warnings = config.ExecutorWarnings(cfg.Executors)
	}

	switch {
	case !allowed && len(view.Alternatives) > 0:
		view.Severity = "ok"
		view.Banner = "Strict mode: host execution is disabled. Workloads run only on " +
			strings.Join(view.Alternatives, ", ") + "."
	case !allowed:
		view.Severity = "warn"
		view.Banner = "Strict mode: host execution is disabled and no isolated executor is " +
			"available. Every run is refused until a container executor is enabled or a " +
			"remote agent enrolls."
	case view.Explicit:
		view.Severity = "warn"
		view.Banner = "Host execution is enabled (executors.allow_host_process: true). " +
			"Workloads run as child processes of this server with its user, filesystem, and network."
	default:
		view.Severity = "info"
		view.Banner = "Host execution is enabled by default. Hardened deployments set " +
			"executors.allow_host_process: false so the dashboard can never spawn a harness on this host."
	}
	return view
}

// blockedFor reports whether policy forbids dispatching to ex, and why.
func blockedFor(ex executor.Executor) (bool, string) {
	if ex == nil {
		return false, ""
	}
	// The build floor first: a device below it is refused whether or not it
	// isolates, and a remote agent always isolates, so checking host policy
	// first would return "not blocked" for exactly the executors this rule
	// governs. See executor.BlockedByBuildFloor.
	if blocked, reason := executor.BlockedByBuildFloor(ex); blocked {
		return true, reason
	}
	if executor.HostExecutionAllowed() {
		return false, ""
	}
	if ex.Capabilities().Isolation != executor.IsolationNone {
		return false, ""
	}
	denied := &executor.HostExecutionDeniedError{
		ExecutorID:   ex.ID(),
		Alternatives: executor.IsolatedIDs(),
	}
	return true, denied.Remediation()
}

// collectExecutorViews joins the registry, the executors table, and the
// bindings table into the panel's card list.
func (s *Server) collectExecutorViews(ctx context.Context, db *statedb.DB) []executorView {
	registered := map[string]executor.Executor{}
	for _, ex := range executor.List() {
		registered[ex.ID()] = ex
	}
	defaultID := executor.DefaultRegistry.DefaultID()

	rows := map[string]statedb.ExecutorRow{}
	if db != nil {
		if list, err := db.ListExecutors(); err == nil {
			for _, row := range list {
				rows[row.ID] = row
			}
		} else {
			fmt.Fprintf(os.Stderr, "ui: list executors: %v\n", err)
		}
	}

	bound := map[string][]string{}
	if db != nil {
		if bindings, err := db.ListProjectExecutorBindings(); err == nil {
			for _, b := range bindings {
				bound[b.ExecutorID] = append(bound[b.ExecutorID], b.ProjectPath)
			}
		}
	}

	ids := make([]string, 0, len(registered)+len(rows))
	seen := map[string]bool{}
	for id := range registered {
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	for id := range rows {
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	sort.Strings(ids)

	// One Scheduler over the database this request already opened, rather than
	// one handle per card: statedb.DB serialises internally, and N file opens
	// to answer one panel refresh is a cost with nothing to show for it.
	sched := schedulerFor(db)

	views := make([]executorView, len(ids))
	// Health checks fan out: a wedged container runtime must cost one
	// timeout, not one timeout per executor serialised behind it.
	var wg sync.WaitGroup
	for i, id := range ids {
		i, id := i, id
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer recoverGoroutine("executor view " + id)
			views[i] = s.buildExecutorView(ctx, id, registered[id], rows[id], bound[id], defaultID, sched)
		}()
	}
	wg.Wait()
	applyRecordedLabels(views, db)
	return views
}

// applyRecordedLabels sets each view's labels to the hub's record of them
// (Task 20432). A record that cannot be read leaves the view without labels
// rather than with the registry row's, which may not be the ones grants see.
func applyRecordedLabels(views []executorView, db *statedb.DB) {
	if db == nil {
		return
	}
	records := hubExecutorRecords(db)
	for i := range views {
		rec, err := secretbroker.LookupExecutor(records, views[i].ID)
		views[i].Labels, views[i].LabelSource = nil, ""
		if err == nil && rec.HasLabels() {
			views[i].Labels, views[i].LabelSource = rec.Labels, rec.Source
		}
	}
}

// schedulerFor adapts an already-open control-plane database to the scheduling
// store, or returns nil when there is no database to read.
//
// Nil is a legitimate value here and every caller treats it as "the in-flight
// count is unknown". The panel already renders without a database (the registry
// alone describes the built-in drivers), and losing a load number must not lose
// the card that carries it.
func schedulerFor(db *statedb.DB) *executorstore.Scheduler {
	if db == nil {
		return nil
	}
	sched, err := executorstore.NewScheduler(db)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ui: executor scheduler unavailable: %v\n", err)
		return nil
	}
	return sched
}

// countInFlight reports how many sessions are running on an executor, and
// whether the count could be determined at all.
//
// The two return values are not redundant: "no sessions running" and "we cannot
// tell" are different facts, and a UI that collapses them tells an operator a
// saturated node is idle.
func countInFlight(sched *executorstore.Scheduler, id string) (int, bool) {
	if sched == nil {
		return 0, false
	}
	n, err := sched.CountRunning(id)
	if err != nil {
		return 0, false
	}
	return n, true
}

// schedulingHealth returns the supervisor's view of one executor.
//
// A nil supervisor yields the normalized zero value, which is "ready". That is
// the same answer Supervisor.Health gives for a node it has never probed, and
// it is the right one: a control plane whose supervision failed to start must
// still be able to run work, so its panel must not paint the whole fleet as
// broken.
func schedulingHealth(id string) executor.Health {
	if sv := executorSupervisor(); sv != nil {
		return sv.Health(id)
	}
	return executor.Health{ExecutorID: id}.Normalize()
}

// applyScheduling copies the scheduling state onto a card.
func applyScheduling(view *executorView, h executor.Health, inFlight int, inFlightKnown bool) {
	view.SchedState = string(h.State)
	view.SchedReason = h.Reason
	view.Schedulable = h.State.Schedulable()
	view.AdminHeld = h.State.AdminHeld()
	view.ConsecutiveFailures = h.ConsecutiveFailures
	if !h.LastSeen.IsZero() {
		seen := h.LastSeen
		view.LastSeen = &seen
	}
	view.InFlight = inFlight
	view.InFlightKnown = inFlightKnown
}

// buildExecutorView assembles a single card. ex may be nil (recorded but not
// registered) and row may be the zero value (registered but not enrolled).
func (s *Server) buildExecutorView(
	ctx context.Context,
	id string,
	ex executor.Executor,
	row statedb.ExecutorRow,
	projects []string,
	defaultID string,
	sched *executorstore.Scheduler,
) executorView {
	view := executorView{
		ID:         id,
		Name:       row.Name,
		Kind:       row.Kind,
		Endpoint:   row.Endpoint,
		Registered: ex != nil,
		// Enrolled means "came through the enrollment flow", not merely "has
		// a row": syncRegistryToStore writes rows for the built-in drivers
		// too, and reporting those as enrolled would offer a Revoke button
		// that the delete handler is going to refuse.
		Enrolled:   row.Kind == executor.KindRemoteAgent,
		Default:    id == defaultID,
		Labels:     row.Labels,
		EnrolledBy: row.EnrolledBy,
		Projects:   projects,
		Status:     row.Status,
	}
	// Only a device advertises capabilities. For a local driver the stored
	// blob is just a copy of executor.Capabilities, and echoing it back under
	// a second name invites the panel to render the same chips twice.
	if row.Kind == executor.KindRemoteAgent {
		view.AgentCapabilities = row.Capabilities
	}
	// Build version and hardware inventory, preferring a live session's answer
	// over the stored row. Before the unregistered early-return below, like the
	// cordon state: a device that is offline is exactly the one whose
	// last-known build an operator cannot ask about directly.
	{
		liveRemote, _ := ex.(*remote.Executor)
		annotateInventory(ctx, &view, row, liveRemote)
	}
	sort.Strings(view.Projects)
	if view.Name == "" {
		view.Name = id
	}
	if !row.LastHeartbeat.IsZero() {
		hb := row.LastHeartbeat
		view.LastHeartbeat = &hb
	}
	if !row.CreatedAt.IsZero() {
		created := row.CreatedAt
		view.CreatedAt = &created
	}

	// Before the unregistered early-return on purpose: a cordon outlives the
	// config section that defined the executor, and hiding the cordon on the
	// one card that no longer has a driver is how an operator loses track of a
	// decision they made.
	inFlight, inFlightKnown := countInFlight(sched, id)
	applyScheduling(&view, schedulingHealth(id), inFlight, inFlightKnown)

	if ex == nil {
		// Recorded but not dispatchable in this process. Never report it as
		// online: the table's last-known status is about the device, and the
		// missing registration is about us.
		view.Status = statedb.ExecutorStatusUnknown
		view.Health = "not registered in this control plane — check that its config section still exists"
		return view
	}

	view.Kind = ex.Kind()
	caps := ex.Capabilities()
	view.Capabilities = &caps
	view.Isolation = string(caps.Isolation)
	view.IsolationEvidence = isolationViewFor(ex)

	// An edge agent connected to another hub member (Task 20354) has no
	// session here, and asking it for a health check would report a healthy
	// device offline on every member but one.
	if member, held := s.agentHeldByPeer(ex); held {
		view.Status = statedb.ExecutorStatusOnline
		view.ConnectedVia = member
		view.Blocked, view.BlockedReason = blockedFor(ex)
		s.annotateRevocation(&view, ex)
		return view
	}

	healthCtx, cancel := context.WithTimeout(ctx, executorHealthTimeout)
	defer cancel()
	if err := ex.HealthCheck(healthCtx); err != nil {
		view.Health = err.Error()
		// A remote agent that has cleanly disconnected is "offline", not
		// "degraded": the distinction is whether something is wrong or
		// whether the device is simply not here right now.
		if view.Status == "" || view.Status == statedb.ExecutorStatusOnline ||
			ex.Kind() == executor.KindVirtual {
			vx, isVirtual := ex.(*remote.Virtual)
			switch {
			case ex.Kind() == executor.KindRemoteAgent:
				view.Status = statedb.ExecutorStatusOffline
			case isVirtual && !vx.Parent().Connected():
				// A virtual executor is exactly as reachable as its device.
				view.Status = statedb.ExecutorStatusOffline
			default:
				view.Status = statedb.ExecutorStatusDegraded
			}
		}
	} else {
		view.Status = statedb.ExecutorStatusOnline
	}

	if live, ok := executor.LiveHandles(healthCtx, ex); ok {
		view.Running = len(live)
		view.RunningKnown = true
	}

	view.Blocked, view.BlockedReason = blockedFor(ex)
	s.annotateRevocation(&view, ex)
	annotateConfinement(&view, ex)
	return view
}

// annotateConfinement records that this device cannot keep a host payload to
// its own project, so the panel says so before anyone starts a run (Task 49).
//
// Only for a device that runs payloads on its own host: a container or virtual
// executor's sandbox sees nothing but its bind mount, and the hub asks nothing
// of the agent for it. Only where the agent reports the fact at all — below
// remote.MinHostSandboxReportVersion a false flag is silence, and the protocol
// note beside it already says the agent is behind.
func annotateConfinement(view *executorView, ex executor.Executor) {
	remoteEx, ok := ex.(*remote.Executor)
	if !ok || !deviceRunsHostProcesses(ex) {
		return
	}
	v := remoteEx.ProtocolVersion()
	if !remote.ReportsHostSandbox(v) || remoteEx.AgentCapabilities().HostSandbox {
		return
	}
	view.ConfinementNote = "This device cannot confine a run to its own project, so cloop refuses every " +
		"run of a project that shares it. Run `cloop executor agent install --upgrade` on the device: a " +
		"unit cloop generated before this release denies the agent the Landlock calls the confinement is " +
		"built from, and the upgrade grants them. A device whose kernel has no Landlock needs its payloads " +
		"in containers instead."
}

// annotateRevocation records whether secret leases placed on this executor can
// be taken back while a task is still running.
//
// It used to answer this with "is this driver remote?", and report every other
// driver as revocable on the theory that their material is a tmpfs directory
// this process owns. That was true of the directory and silent about whether
// any code wiped it — and for the container and Kubernetes backends, none did.
// The panel claimed a guarantee those backends did not deliver.
//
// The answer now comes from the driver itself: executor.SupportsRevocation is
// true only for a driver that implements executor.Revoker *and* says it can
// honour a revocation right now. A remote agent adds the second condition —
// it has to be asked, and one speaking a protocol older than v2 has no frame
// with which to answer — so its more specific note is kept below.
func (s *Server) annotateRevocation(view *executorView, ex executor.Executor) {
	view.SupportsRevocation = executor.SupportsRevocation(ex)

	remoteEx, ok := ex.(*remote.Executor)
	if !ok {
		if !view.SupportsRevocation {
			view.RevocationNote = fmt.Sprintf(
				"The %s driver cannot take a brokered credential back from a running workload. "+
					"cloop will refuse to place a workload carrying one here.", ex.Kind())
		}
		return
	}
	view.ProtocolVersion = remoteEx.ProtocolVersion()
	switch {
	case view.SupportsRevocation:
		return
	case view.ProtocolVersion == 0:
		view.RevocationNote = "Offline — a secret lease already on this device cannot be revoked until it reconnects."
	default:
		view.RevocationNote = executor.ProtocolShortfall("This device's agent", view.ProtocolVersion,
			remote.MinRevocationVersion, "to take a lease's material back from it mid-run") +
			" cloop will refuse to place a workload carrying brokered credentials here. " +
			executor.AgentUpgradePath(view.ProtocolVersion, remote.MinRevocationVersion)
	}
}

// projectExecutorView describes where workDir's next workload would run.
func (s *Server) projectExecutorView(workDir string, db *statedb.DB) *executorProjectView {
	if strings.TrimSpace(workDir) == "" {
		return nil
	}
	view := &executorProjectView{Path: workDir}
	if db != nil {
		if id, ok, err := db.ProjectExecutor(workDir); err == nil && ok {
			view.ExecutorID = id
			view.Bound = true
		}
	}
	// ResolveBinding rather than Resolve: the panel must be able to say
	// "this project points at the host executor, which is currently
	// forbidden" — Resolve would only say "denied" and lose the target.
	ex, err := executor.ResolveBinding(workDir)
	if err != nil {
		view.BlockedReason = err.Error()
		view.Blocked = true
		return view
	}
	view.EffectiveID = ex.ID()
	view.Blocked, view.BlockedReason = blockedFor(ex)
	return view
}

// applyDiagnostics folds the startup reconciliation into the cards, and adds
// a card for any configured executor that failed to register.
//
// The second half is the point. A driver that could not be built has no
// registry entry and no executors-table row, so it appeared in the panel as
// nothing at all — the operator saw an empty Executors tab and no indication
// that the container section they wrote had been read, tried, and rejected.
func applyDiagnostics(views []executorView, rec *reconciliationView) []executorView {
	if rec == nil {
		return views
	}
	byID := make(map[string]int, len(views))
	for i, v := range views {
		byID[v.ID] = i
	}
	for _, d := range rec.Diagnostics {
		i, ok := byID[d.ID]
		if !ok {
			continue
		}
		views[i].ReconcileStatus = string(d.Status)
		views[i].ReconcileMessage = d.Message
		views[i].ReconcileRemediation = d.Remediation
		views[i].PreflightFindings = d.Findings
	}
	return views
}

// missingExecutorViews builds cards for configured executors that never made
// it into the registry, so a failed driver is visible rather than absent.
func missingExecutorViews(views []executorView, rec *reconciliationView) []executorView {
	if rec == nil {
		return views
	}
	present := make(map[string]bool, len(views))
	for _, v := range views {
		present[v.ID] = true
	}
	for _, d := range rec.Diagnostics {
		if present[d.ID] {
			continue
		}
		views = append(views, executorView{
			ID:                   d.ID,
			Name:                 d.ID,
			Kind:                 d.Kind,
			Registered:           false,
			Status:               statedb.ExecutorStatusUnknown,
			Health:               d.Message,
			SchedState:           "unreachable",
			ReconcileStatus:      string(d.Status),
			ReconcileMessage:     d.Message,
			ReconcileRemediation: d.Remediation,
			PreflightFindings:    d.Findings,
		})
	}
	sort.Slice(views, func(i, j int) bool { return views[i].ID < views[j].ID })
	return views
}

// handleExecutorsList serves GET /api/executors.
func (s *Server) handleExecutorsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonErr(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	workDir := s.resolveWorkDir(r)

	// A missing or unopenable database is not fatal here: the registry alone
	// still describes the built-in drivers, and a panel that renders the
	// host executor beats a panel that renders an error.
	db, err := s.controlPlaneDB()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ui: executors: control-plane database unavailable: %v\n", err)
	} else {
		defer db.Close()
	}

	resp := executorsResponse{
		Executors: s.collectExecutorViews(r.Context(), db),
		Policy:    s.executorPolicy(),
		Project:   s.projectExecutorView(workDir, db),
		DefaultID: executor.DefaultRegistry.DefaultID(),
		Ready:     true,
	}
	if resp.Executors == nil {
		resp.Executors = []executorView{}
	}
	if report, ok := reconcile.LastReport(); ok {
		resp.Reconciliation = &reconciliationView{
			Diagnostics:  report.Diagnostics,
			ReconciledAt: report.ReconciledAt,
			Problems:     len(report.Problems()),
		}
		if resp.Reconciliation.Diagnostics == nil {
			resp.Reconciliation.Diagnostics = []reconcile.Diagnostic{}
		}
	}
	if sweep, ok := reconcile.LastSweep(); ok {
		view := &sweepView{At: sweep.At, Removed: sweep.Removed, Executors: sweep.Executors}
		for _, e := range sweep.Executors {
			if e.Error != "" {
				view.Failures++
			}
		}
		resp.Sweep = view
	}
	if err := reconcile.Ready(); err != nil {
		resp.Ready = false
		resp.NotReadyReason = err.Error()
		var notReady *reconcile.NotReadyError
		if errors.As(err, &notReady) {
			resp.NotReadyReason = notReady.Reason
			resp.Remediation = notReady.Remediation
		}
	}
	// Attach each driver's diagnostic to its own card, so an operator reading
	// a degraded executor sees why on the card rather than having to correlate
	// it with a separate list, then add cards for the ones that never
	// registered and would otherwise be invisible.
	resp.Executors = missingExecutorViews(applyDiagnostics(resp.Executors, resp.Reconciliation), resp.Reconciliation)
	// Where each executor's payloads run (Task 20307). After missingExecutorViews
	// so the cards it synthesises for never-registered drivers are annotated too:
	// an executor that failed to register is exactly the one whose configured
	// containment an operator is trying to account for.
	resp.Executors = applySandboxModes(resp.Executors, db)
	// And each device's own limit on it, after the hub's settings so the two
	// can be compared (Task 20553).
	resp.Executors = applySandboxPins(resp.Executors, db)
	resp.Executors = applyVirtualExecutors(resp.Executors, db)
	resp.Executors = s.applyAudience(r, resp.Executors, db)
	resp.Executors = s.applyPoolRunners(resp.Executors)
	// Another customer's executors are not listed, nor — for somebody inside
	// a customer — the ones the hub's operator keeps (Task 20522); a card
	// names only the bound projects the caller reaches, and the fleet's own
	// diagnostics are the hub administrators'.
	if t := s.requestTenancy(r); t.Active && !t.HubWide {
		resp.Executors = s.reachableExecutorViews(r, resp.Executors)
		resp.Reconciliation, resp.Sweep = nil, nil
		if !s.callerReachesProject(r, workDir) {
			resp.Project = nil
		}
	}
	jsonOK(w, resp)
}

// reachableExecutorViews drops the cards of the executors r's caller does not
// reach across the customer boundary.
func (s *Server) reachableExecutorViews(r *http.Request, views []executorView) []executorView {
	t := s.requestTenancy(r)
	if !t.Active || t.HubWide {
		return views
	}
	out := views[:0:0]
	for _, v := range views {
		if !authz.CustomerAllows(t, s.executorCustomer(v.ID)) {
			continue
		}
		projects := v.Projects[:0:0]
		for _, p := range v.Projects {
			if s.callerReachesProject(r, p) {
				projects = append(projects, p)
			}
		}
		v.Projects = projects
		out = append(out, v)
	}
	return out
}

// enrollRequest is the POST /api/executors/enroll body.
type enrollRequest struct {
	Name        string            `json:"name"`
	TTLMinutes  int               `json:"ttl_minutes"`
	WorkDirRoot string            `json:"workdir_root"`
	Labels      map[string]string `json:"labels"`
	// Sandbox asks the device to limit where it runs payloads (Task 20553):
	// mode host or container, and for container optionally the only engine
	// and runtime allowed. Omitted, or mode "" or "hub", asks for no limit.
	Sandbox *enrollSandboxRequest `json:"sandbox,omitempty"`
}

// enrollSandboxRequest is the limit an enrollment asks its device for.
type enrollSandboxRequest struct {
	Mode    string `json:"mode"`
	Engine  string `json:"engine,omitempty"`
	Runtime string `json:"runtime,omitempty"`
}

// enrollResponse carries the one and only sight of the token.
type enrollResponse struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Token       string            `json:"token"`
	Command     string            `json:"command"`
	ServerURL   string            `json:"server_url"`
	ExpiresAt   time.Time         `json:"expires_at"`
	WorkDirRoot string            `json:"workdir_root,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`

	// Bundle packs the server URL, the token and the pin into one blob, so
	// the three cannot be pasted out of step with each other.
	Bundle string `json:"bundle,omitempty"`
	// Pin is the hub's SPKI fingerprint, or "" when it has no certificate
	// configured. Surfaced separately from Bundle so the panel can say when
	// there is none rather than leaving the operator to notice its absence.
	Pin string `json:"pin,omitempty"`
	// InstallCommand is the one-command onboarding snippet: fetch
	// /install.sh and run it with the bundle in the environment. Empty when
	// the dashboard is being served over plaintext HTTP, since /install.sh
	// refuses to answer such a request and offering the command anyway would
	// send the operator to a device to watch it fail.
	InstallCommand string `json:"install_command,omitempty"`
	// InstallUnavailable explains an empty InstallCommand.
	InstallUnavailable string `json:"install_unavailable,omitempty"`
	// InstallChannel is the channel the command puts the device on: "edge"
	// when it installs this hub's own build (`install.sh --channel edge`),
	// "stable" when it installs the latest release (Task 20421).
	InstallChannel string `json:"install_channel,omitempty"`
	// InstallNote says why the command installs what it installs, and what
	// happens without --channel edge. InstallStopped marks a note the operator
	// must read first: no signed build this hub knows of speaks its protocol,
	// so the installer stops at its protocol check on a device without a newer
	// cloop, and the note says what to do instead.
	InstallNote    string `json:"install_note,omitempty"`
	InstallStopped bool   `json:"install_stopped,omitempty"`
	// Notice is shown next to the token. It is part of the payload rather
	// than hard-coded in the frontend so the CLI and the UI cannot drift on
	// what they promise about recoverability.
	Notice string `json:"notice"`
	// Sandbox is the limit the device is asked for (Task 20553), and
	// SandboxNote says in words what both commands set on the device and
	// what follows from it. Both absent for an enrollment without a limit.
	Sandbox     *executor.SandboxPin `json:"sandbox,omitempty"`
	SandboxNote string               `json:"sandbox_note,omitempty"`
}

// handleExecutorEnroll serves POST /api/executors/enroll.
//
// It mints a single-use, expiring token and returns the exact command to paste
// on the device. It never contacts anything: the device is assumed unreachable
// (that is the entire premise of the outbound-enrollment design in Task
// 20158), so the operator carries the token there.
//
// With OIDC enabled this is admin-only. Minting an enrollment token is
// attaching an arbitrary machine to the control plane and granting it the
// right to execute project workloads — a fleet-level action, not a
// project-level one.
func (s *Server) handleExecutorEnroll(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	if !s.requireExecutorAdmin(w, r) {
		return
	}

	var req enrollRequest
	// An empty body is legitimate: every field has a usable default, and
	// "enroll a device with default settings" should not require a payload.
	if !decodeOptionalJSON(w, r, &req) {
		return
	}

	ttl := remote.DefaultEnrollTTL
	if req.TTLMinutes != 0 {
		if req.TTLMinutes < enrollTTLMinutesLower || req.TTLMinutes > enrollTTLMinutesUpper {
			jsonErr(w, fmt.Sprintf("ttl_minutes must be between %d and %d (got %d)",
				enrollTTLMinutesLower, enrollTTLMinutesUpper, req.TTLMinutes), http.StatusBadRequest)
			return
		}
		ttl = time.Duration(req.TTLMinutes) * time.Minute
	}
	if root := strings.TrimSpace(req.WorkDirRoot); root != "" && !filepath.IsAbs(root) {
		jsonErr(w, "workdir_root must be an absolute path on the device", http.StatusBadRequest)
		return
	}
	// The labels become the device's record, what label grants are matched
	// against (Task 20432): one no selector could name is refused here.
	if err := executor.ValidateLabels(executor.NormalizeLabels(req.Labels)); err != nil {
		jsonErr(w, "labels: "+err.Error(), http.StatusBadRequest)
		return
	}
	// The limit to ask the device for (Task 20553), checked as the device's
	// own installer will check it, so the command never carries one it
	// refuses.
	var sandboxPin *executor.SandboxPin
	if req.Sandbox != nil {
		pin, err := executor.ParseSandboxPin(req.Sandbox.Mode, req.Sandbox.Engine, req.Sandbox.Runtime)
		if err != nil {
			jsonErr(w, "sandbox: "+err.Error(), http.StatusBadRequest)
			return
		}
		sandboxPin = pin
	}

	// Admission (Task 20182). Enrolling a device grants it the right to run
	// project workloads, so an unbounded tenant can grow the trusted compute
	// base without an admin ever looking. The reservation is taken here, at
	// the mint, rather than when the agent first connects: the token *is*
	// the enrolment, and counting only connected agents would let a tenant
	// stockpile credentials against a cap that never sees them.
	//
	// Not transient — a tenant at their executor cap revokes one or gets a
	// bigger cap — so this is a 403 with no Retry-After.
	quotaID := s.quotaIdentity(r)
	if !s.admitQuota(w, r, quota.ResExecutors, 1) {
		return
	}
	enrolAdmitted := true
	releaseEnrolment := func() {
		if enrolAdmitted {
			enrolAdmitted = false
			s.releaseQuota(quotaID, quota.ResExecutors, 1)
		}
	}

	db, err := s.controlPlaneDB()
	if err != nil {
		releaseEnrolment()
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer db.Close()
	store, err := executorstore.New(db)
	if err != nil {
		releaseEnrolment()
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	// MintBundle rather than Mint: the bundle carries the server URL and the
	// hub's certificate pin alongside the token, which is what lets the
	// panel offer a one-command install (Task 20172) and what stops a device
	// from trusting whichever server answers at that hostname.
	serverURL := s.agentConnectURL(r)
	pin := s.transportPin()
	bundle, rec, err := remote.MintBundle(store, remote.MintOptions{
		Name:        strings.TrimSpace(req.Name),
		TTL:         ttl,
		WorkDirRoot: strings.TrimSpace(req.WorkDirRoot),
		Labels:      req.Labels,
		Server:      serverURL,
		Pin:         pin,
		Sandbox:     sandboxPin,
		// The minting identity. MintOptions has always had the field and
		// this handler has never filled it, so every enrolment made from the
		// panel was attributed to nobody. The executor quota is accounted
		// against it, so without it a restart cannot tell whose enrolments
		// these are and every tenant comes back with a clean slate
		// (Task 20182).
		CreatedBy: firstNonEmpty(quotaID, s.auditActor(r)),
	})
	if err != nil {
		releaseEnrolment()
		jsonErr(w, "mint enrollment token: "+err.Error(), http.StatusInternalServerError)
		return
	}
	encoded, err := bundle.Encode()
	if err != nil {
		releaseEnrolment()
		jsonErr(w, "encode enrollment bundle: "+err.Error(), http.StatusInternalServerError)
		return
	}

	resp := enrollResponse{
		ID:          rec.ID,
		Name:        rec.Name,
		Token:       bundle.Token,
		ServerURL:   serverURL,
		Command:     bundle.Command(),
		ExpiresAt:   rec.ExpiresAt,
		WorkDirRoot: rec.WorkDirRoot,
		Labels:      rec.Labels,
		Bundle:      encoded,
		Pin:         pin,
		Notice: "This token is shown once and cannot be recovered — only its hash is stored. " +
			"It is single-use and expires at the time above. If it leaks, revoke it from this panel.",
	}
	if rec.Sandbox != nil {
		resp.Sandbox = rec.Sandbox
		resp.SandboxNote = "Both commands limit the device to running payloads only " +
			rec.Sandbox.Where() + ", with " + strings.Join(rec.Sandbox.Args(), " ") + ". The device " +
			"enforces the limit itself and refuses to enroll without it; once it is installed, only root " +
			"on the device can change it, and this hub refuses sandbox settings for it that contradict it."
	}
	if s.requestIsTLS(r) {
		src := bootstrapSource(r.Context())
		resp.InstallCommand = s.installCommandFor(r, encoded, rec.ID, src, rec.Sandbox)
		resp.InstallChannel = executor.ChannelStable
		if src.Edge {
			resp.InstallChannel = executor.ChannelEdge
		}
		resp.InstallNote, resp.InstallStopped = src.Note, src.Stopped
	} else {
		resp.InstallUnavailable = "The one-command installer is served only over HTTPS, because it is piped " +
			"into a root shell on a device that does not yet know which control plane to trust. " +
			"Use the command above, or serve this hub over TLS."
	}
	// The ID and name are logged; the token deliberately is not, not even at
	// debug level. A token in a log file is a token that outlives its single
	// use and its expiry.
	fmt.Fprintf(os.Stderr, "ui: minted executor enrollment token %s (%s)\n", rec.ID, rec.Name)
	// The token is deliberately absent from the audit row for the same
	// reason it is absent from the log line above: the trail outlives the
	// token's single use, and a credential in an append-only table cannot be
	// removed later without breaking the hash chain.
	statedb.AuditExecutorLifecycle(db, statedb.ExecutorAuditInput{
		Action:     "enroll",
		ExecutorID: rec.ID,
		Actor:      s.auditActor(r),
		Detail: map[string]any{
			"name":         rec.Name,
			"expires_at":   rec.ExpiresAt.UTC().Format(time.RFC3339),
			"workdir_root": rec.WorkDirRoot,
			"labels":       rec.Labels,
			"sandbox":      sandboxPinAudit(rec.Sandbox),
		},
	})
	s.broadcastAuditAppend("enroll")
	s.broadcastExecutorUpdate("enrolled", rec.ID)
	jsonOK(w, resp)
}

// agentConnectURL builds the wss:// URL an agent should dial, from the request
// the operator's browser made.
//
// Deriving it from the request rather than from config is what makes the
// pasted command correct behind a reverse proxy, which is where a hosted
// deployment always lives. The scheme and host are the ones a trusted proxy
// reports in X-Forwarded-Proto and X-Forwarded-Host — loopback or
// ui.trusted_proxies (Task 20394) — because the TLS terminates at the proxy,
// so r.TLS is nil on a connection the browser nonetheless made over HTTPS.
func (s *Server) agentConnectURL(r *http.Request) string {
	v := s.clientView(r)
	scheme := "ws"
	if v.TLS() {
		scheme = "wss"
	}
	host := v.Host
	if host == "" {
		host = "YOUR-CONTROL-PLANE"
	}
	return scheme + "://" + host + executorConnectPath
}

// handleExecutorDelete serves DELETE /api/executors/{id}: revoke an enrolled
// agent's credential, drop its session, and forget it.
//
// Only enrolled executors are deletable. A container executor comes from
// .cloop/config.yaml, so "deleting" it here would remove a row that the next
// startup recreates — an action that appears to work and silently does not.
// Saying so is better than pretending.
func (s *Server) handleExecutorDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireExecutorAdmin(w, r) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		jsonErr(w, "executor id is required", http.StatusBadRequest)
		return
	}

	db, err := s.controlPlaneDB()
	if err != nil {
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer db.Close()

	row, rowErr := db.GetExecutor(id)
	if errors.Is(rowErr, statedb.ErrExecutorNotFound) {
		if ex, regErr := executor.Get(id); regErr == nil {
			jsonErr(w, fmt.Sprintf("executor %q is not an enrolled agent — %s", id, configRemedyFor(ex.Kind())),
				http.StatusBadRequest)
			return
		}
		jsonErr(w, fmt.Sprintf("executor %q not found", id), http.StatusNotFound)
		return
	}
	if rowErr != nil {
		jsonErr(w, rowErr.Error(), http.StatusInternalServerError)
		return
	}
	if row.Kind != executor.KindRemoteAgent {
		jsonErr(w, fmt.Sprintf("executor %q is not an enrolled agent — %s", id, configRemedyFor(row.Kind)),
			http.StatusBadRequest)
		return
	}

	// Revoke the credential first. If the later steps fail, the device has
	// already lost its ability to authenticate, which is the half of this
	// operation that actually matters for security.
	store, storeErr := executorstore.New(db)
	if storeErr == nil {
		if _, err := remote.Revoke(store, id, time.Now()); err != nil && !errors.Is(err, remote.ErrAgentNotFound) {
			fmt.Fprintf(os.Stderr, "ui: revoke agent credential %s: %v\n", id, err)
		}
	}
	if hub, hubErr := s.remoteHub(); hubErr == nil && hub != nil {
		// The device's leases first, while this member can still reach it
		// (Task 20424): the goodbye below ends the only link a revocation
		// travels over, and a device dropped holding its lease files keeps
		// them. Only where its session is: the member holding it otherwise
		// does the same when the deletion reaches it.
		if acts, holds := s.actsForAgent(id); acts && holds {
			ctx, cancel := context.WithTimeout(r.Context(), revokeFanoutTimeout)
			s.takeBackDeviceLeases(ctx, id, id,
				executorRevocationReason(ExecutorOpRevoke, "the executor was deleted"), s.auditActor(r))
			cancel()
		}
		tearDownRevokedAgent(hub, id)
	}
	// DeleteExecutor also drops every project binding that pointed here, so
	// a project pinned to a revoked device fails Resolve with "no executor"
	// rather than silently falling back to host execution. For a device it
	// records each dropped binding first: the binding was the hub's only
	// record of where those projects' work is, since a device keeps their
	// working copies itself and sends the hub none of them.
	if err := db.DeleteExecutor(id); err != nil {
		jsonErr(w, "delete executor: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// What the deletion cost, named: the dashboard shows it, the audit entry
	// keeps it, and a later move of one of these projects refuses to capture
	// the hub's empty directory as if it were their work (pkg/projectmove).
	var orphaned []map[string]string
	if removals, err := db.ProjectExecutorRemovalsOf(id); err != nil {
		fmt.Fprintf(os.Stderr, "ui: read %s's dropped project bindings: %v\n", id, err)
	} else {
		for _, rec := range removals {
			orphaned = append(orphaned, map[string]string{"project": rec.ProjectPath, "work_dir": rec.WorkDir})
		}
	}
	executor.DefaultRegistry.Unregister(id)
	// Nothing verified about its runtimes outlives it (Task 20439).
	forgetIsolationEvidence(id)
	// Its virtual executors go with it (Task 20345): they dispatch through its
	// session, so none of them can run anything now, and the device's own card —
	// the only place they are managed — has just been removed.
	s.deleteVirtualExecutorsOf(r, db, id)
	// Credit the slot back to whoever enrolled the device, not to whoever
	// revoked it (Task 20182): an admin cleaning up a tenant's stale agent
	// must return the headroom to that tenant. ExecutorRow.EnrolledBy holds
	// the enrollment token's id, so the identity comes from the token record.
	if storeErr == nil {
		if enrol, e := store.GetEnrollment(row.EnrolledBy); e == nil {
			s.releaseQuota(enrol.CreatedBy, quota.ResExecutors, 1)
		}
	}

	fmt.Fprintf(os.Stderr, "ui: revoked executor %s (%s)\n", id, row.Name)
	detail := map[string]any{"name": row.Name, "kind": string(row.Kind)}
	if len(orphaned) > 0 {
		detail["projects_unbound"] = orphaned
	}
	statedb.AuditExecutorLifecycle(db, statedb.ExecutorAuditInput{
		Action:     "revoke",
		ExecutorID: id,
		Actor:      s.auditActor(r),
		Detail:     detail,
	})
	// The device may be connected to another hub member, and every member
	// has it in its registry (Task 20354).
	s.publishAgentChangeBy(id, agentEventDeleted, s.auditActor(r))
	s.broadcastAuditAppend("revoke")
	s.broadcastExecutorUpdate("revoked", id)
	out := map[string]any{"ok": true, "id": id, "revoked": true}
	if len(orphaned) > 0 {
		out["projects_unbound"] = orphaned
		out["warning"] = fmt.Sprintf("%d project(s) were bound to this executor and kept their working copies on it. "+
			"Their bindings are gone and their work is still there, not on the hub: %s",
			len(orphaned), strings.Join(orphanedPaths(orphaned), ", "))
	}
	jsonOK(w, out)
}

// orphanedPaths lists the project paths of the bindings a deletion dropped.
func orphanedPaths(orphaned []map[string]string) []string {
	out := make([]string, 0, len(orphaned))
	for _, o := range orphaned {
		out = append(out, o["project"])
	}
	return out
}

// agentTeardown is the part of the agent hub a dashboard revoke needs.
type agentTeardown interface {
	Revoke(agentID string) error
	Deregister(agentID string)
}

// tearDownRevokedAgent ends a revoked agent on the hub member serving the
// request: its session is dropped with a "do not reconnect" goodbye, its
// handles are failed, and its executor leaves this member's hub — with
// everything its handles were holding for collection (Task 20399).
//
// Every other member does the same from applyAgentInvalidation when the
// deletion reaches it over the cluster bus. The bus does not deliver a member's
// own events back to it, so this member has to do it here or nobody does —
// and before Task 20399 nobody did: the revoked executor stayed in the hub that
// revoked it, still holding whatever its device had sent.
func tearDownRevokedAgent(hub agentTeardown, id string) {
	if err := hub.Revoke(id); err != nil {
		fmt.Fprintf(os.Stderr, "ui: revoke agent session %s: %v\n", id, err)
	}
	hub.Deregister(id)
}

// -------------------------------------------------- scheduling state (20162)
//
// Cordon, uncordon, and drain are the Web UI half of `cloop executor cordon|
// uncordon|drain`. They write the same persisted health rows the CLI writes and
// the supervisor maintains, which is what makes a cordon set from the dashboard
// survive a restart and be honoured by a run started from a terminal.
//
// They exist as their own endpoints rather than as a mode of DELETE because the
// distinction is the entire point of the feature: revoking an executor kills
// what it is running, cordoning it does not.

// maxDrainWaitSeconds bounds how long a drain request may block.
//
// The drain itself is not bounded — the node stays draining regardless. This
// caps only how long one HTTP request sits open, because a browser fetch that
// hangs for an hour is indistinguishable from a broken dashboard, and the
// operator can simply ask again.
const maxDrainWaitSeconds = 300

// drainPollInterval is how often a waiting drain re-reads the in-flight count.
const drainPollInterval = 2 * time.Second

// executorReasonRequest is the optional body of the cordon endpoint.
type executorReasonRequest struct {
	Reason string `json:"reason"`
}

// executorDrainRequest is the POST /api/executors/{id}/drain body.
type executorDrainRequest struct {
	Reason string `json:"reason"`
	// TimeoutSeconds is how long to wait for in-flight work to finish. Zero —
	// the default — does not wait at all: the state change has already taken
	// effect, and blocking a dashboard request on a task that may run for an
	// hour is not a service to anyone.
	TimeoutSeconds int `json:"timeout_seconds"`
	// Force means "do not wait", equivalent to TimeoutSeconds 0. It is spelled
	// separately so the UI can offer the CLI's --force semantics verbatim.
	Force bool `json:"force"`
}

// executorSchedResponse is the body of the cordon and uncordon endpoints. The
// full Health rides along so the client never has to re-fetch the list to learn
// what its own action produced.
type executorSchedResponse struct {
	OK          bool            `json:"ok"`
	ExecutorID  string          `json:"executor_id"`
	Health      executor.Health `json:"health"`
	State       string          `json:"state"`
	Schedulable bool            `json:"schedulable"`
	AdminHeld   bool            `json:"admin_held"`
	Reason      string          `json:"reason,omitempty"`
}

// executorDrainResponse adds the drain-specific outcome. Drained false is not
// an error: the node is draining either way, and the flag reports only whether
// this request's wait saw it reach zero.
type executorDrainResponse struct {
	executorSchedResponse
	Drained       bool `json:"drained"`
	InFlight      int  `json:"in_flight"`
	InFlightKnown bool `json:"in_flight_known"`
}

func newExecutorSchedResponse(h executor.Health) executorSchedResponse {
	return executorSchedResponse{
		OK:          true,
		ExecutorID:  h.ExecutorID,
		Health:      h,
		State:       string(h.State),
		Schedulable: h.State.Schedulable(),
		AdminHeld:   h.State.AdminHeld(),
		Reason:      h.Reason,
	}
}

// executorSchedTarget runs the preamble shared by the three scheduling
// endpoints: the admin gate, a usable executor ID, and a live supervisor. It
// writes the error response itself and reports false when the caller must stop.
//
// The supervisor check is not defensive padding. executorSupervisor() returns
// nil whenever supervision failed to start — an unopenable control-plane
// database is the realistic case — and a handler that dereferenced it would
// turn "we cannot persist your cordon" into a panic and a 500. 503 says the
// truth: the capability is missing right now, and the request was not applied.
func (s *Server) executorSchedTarget(w http.ResponseWriter, r *http.Request) (*executor.Supervisor, string, bool) {
	if !s.requireExecutorAdmin(w, r) {
		return nil, "", false
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		jsonErr(w, "executor id is required", http.StatusBadRequest)
		return nil, "", false
	}
	sv := executorSupervisor()
	if sv == nil {
		jsonErr(w, "executor supervision is not running on this control plane, so scheduling "+
			"state cannot be changed and nothing was applied. It starts with the dashboard; "+
			"check the server log for \"executor supervisor disabled\".",
			http.StatusServiceUnavailable)
		return nil, "", false
	}
	return sv, id, true
}

// decodeExecutorBody decodes an all-optional JSON body, treating an empty one
// as "use the defaults".
func decodeExecutorBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	return decodeOptionalJSON(w, r, dst)
}

// writeExecutorSchedErr maps a supervisor admin error onto a status code.
//
// ErrExecutorNotFound is matched through the sentinel rather than by string:
// the registry wraps it with the ID, and a 500 for "you named a device that
// does not exist" would read as a server fault instead of as a typo.
func writeExecutorSchedErr(w http.ResponseWriter, id string, err error) {
	if errors.Is(err, executor.ErrExecutorNotFound) {
		jsonErr(w, fmt.Sprintf("executor %q is not registered on this control plane — "+
			"only a registered backend has a scheduling state to change", id), http.StatusNotFound)
		return
	}
	jsonErr(w, err.Error(), http.StatusInternalServerError)
}

// handleExecutorCordon serves POST /api/executors/{id}/cordon: stop placing new
// work here, without touching what is already running.
func (s *Server) handleExecutorCordon(w http.ResponseWriter, r *http.Request) {
	sv, id, ok := s.executorSchedTarget(w, r)
	if !ok {
		return
	}
	var req executorReasonRequest
	if !decodeExecutorBody(w, r, &req) {
		return
	}

	h, err := sv.Cordon(id, strings.TrimSpace(req.Reason))
	if err != nil {
		writeExecutorSchedErr(w, id, err)
		return
	}
	fmt.Fprintf(os.Stderr, "ui: cordoned executor %s (%s)\n", id, h.Reason)
	s.auditExecutorAction(r, "cordon", id, map[string]any{"reason": h.Reason, "state": string(h.State)})
	s.broadcastExecutorUpdate("cordoned", id)
	// Take back whatever credentials this device is still holding. Cordoning
	// is an operator saying they no longer want work here — most often
	// because the machine is being decommissioned or is under suspicion — and
	// leaving it holding live secrets until its in-flight tasks happen to
	// finish answers that with "in a few hours".
	s.revokeLeasesForExecutor(id, "executor cordoned: "+h.Reason, s.auditActor(r))
	jsonOK(w, newExecutorSchedResponse(h))
}

// handleExecutorUncordon serves POST /api/executors/{id}/uncordon.
//
// The resulting state is deliberately not always ready — Uncordon returns the
// node to what its probe history justifies — so the response carries the real
// state and the frontend reports it rather than assuming success means healthy.
func (s *Server) handleExecutorUncordon(w http.ResponseWriter, r *http.Request) {
	sv, id, ok := s.executorSchedTarget(w, r)
	if !ok {
		return
	}
	h, err := sv.Uncordon(id)
	if err != nil {
		writeExecutorSchedErr(w, id, err)
		return
	}
	fmt.Fprintf(os.Stderr, "ui: uncordoned executor %s (now %s)\n", id, h.State)
	s.auditExecutorAction(r, "uncordon", id, map[string]any{"state": string(h.State)})
	s.broadcastExecutorUpdate("uncordoned", id)
	jsonOK(w, newExecutorSchedResponse(h))
}

// handleExecutorDrain serves POST /api/executors/{id}/drain: refuse new work
// and optionally wait for the in-flight count to reach zero.
//
// The ordering matters. The state is set first and unconditionally, because
// that is the part the operator asked for and it takes effect immediately; the
// wait is a convenience of this particular HTTP call. A timeout therefore comes
// back 200 with drained:false rather than as an error — the drain worked, the
// waiting did not finish, and reporting that as a failure would invite an
// operator to "retry" something that is already in effect.
func (s *Server) handleExecutorDrain(w http.ResponseWriter, r *http.Request) {
	sv, id, ok := s.executorSchedTarget(w, r)
	if !ok {
		return
	}
	var req executorDrainRequest
	if !decodeExecutorBody(w, r, &req) {
		return
	}
	if req.TimeoutSeconds < 0 || req.TimeoutSeconds > maxDrainWaitSeconds {
		jsonErr(w, fmt.Sprintf("timeout_seconds must be between 0 and %d (got %d) — "+
			"the drain itself is not time-limited, only how long this request waits for it",
			maxDrainWaitSeconds, req.TimeoutSeconds), http.StatusBadRequest)
		return
	}

	h, err := sv.Drain(id, strings.TrimSpace(req.Reason))
	if err != nil {
		writeExecutorSchedErr(w, id, err)
		return
	}
	fmt.Fprintf(os.Stderr, "ui: draining executor %s (%s)\n", id, h.Reason)
	s.auditExecutorAction(r, "drain", id, map[string]any{"reason": h.Reason, "state": string(h.State)})
	s.broadcastExecutorUpdate("draining", id)
	s.revokeLeasesForExecutor(id, "executor draining: "+h.Reason, s.auditActor(r))

	resp := executorDrainResponse{executorSchedResponse: newExecutorSchedResponse(h)}

	if req.Force || req.TimeoutSeconds == 0 {
		// Do not block at all, but still report what is out there: "draining,
		// 3 still running" is the number the operator came for.
		db, dbErr := s.controlPlaneDB()
		if dbErr == nil {
			defer db.Close()
			resp.InFlight, resp.InFlightKnown = countInFlight(schedulerFor(db), id)
		}
		resp.Drained = resp.InFlightKnown && resp.InFlight == 0
		jsonOK(w, resp)
		return
	}

	// Bounded by the request context as well as by the timeout, so a browser
	// that navigates away releases the handler immediately instead of holding
	// a goroutine and a database handle for the rest of the budget.
	wait := time.Duration(req.TimeoutSeconds) * time.Second
	ctx, cancel := context.WithTimeout(r.Context(), wait)
	defer cancel()

	remaining, waitErr := sv.WaitForDrain(ctx, id, wait, drainPollInterval)
	switch {
	case waitErr == nil:
		resp.Drained, resp.InFlight, resp.InFlightKnown = true, 0, true
	case errors.Is(waitErr, executor.ErrDrainTimeout),
		errors.Is(waitErr, context.DeadlineExceeded),
		errors.Is(waitErr, context.Canceled):
		// Still draining, just not finished inside this request's budget.
		resp.Drained, resp.InFlight, resp.InFlightKnown = false, remaining, true
	default:
		// The count itself could not be read. Report "unknown" rather than
		// zero, and leave Reason carrying the node's state reason — the drain
		// is in force, and overwriting it with a database error would tell the
		// operator the wrong story about why their node is out of rotation.
		resp.Drained, resp.InFlightKnown = false, false
		fmt.Fprintf(os.Stderr, "ui: wait for drain of %s: %v\n", id, waitErr)
	}
	jsonOK(w, resp)
}

// configRemedyFor says how to remove a config-defined backend, per kind.
//
// A generic "remove its executors.<kind> section" would be wrong for the host
// driver in particular: there is no executors.localprocess section, and an
// operator who went looking for one would conclude the API was confused. The
// host driver is built in and turned off by policy, not by deletion.
func configRemedyFor(kind string) string {
	switch kind {
	case executor.KindLocalProcess:
		return "it is the built-in host driver and cannot be deleted. To stop this control " +
			"plane from executing on the host, set executors.allow_host_process: false in " +
			".cloop/config.yaml."
	case executor.KindContainer:
		return "it is configured in .cloop/config.yaml. Set executors.container.enabled: false " +
			"(or remove the section) and restart."
	case executor.KindKubernetes:
		return "it is configured in .cloop/config.yaml. Set executors.kubernetes.enabled: false " +
			"(or remove the section) and restart. To revoke its cluster access without touching " +
			"the config, revoke the kubeconfig grant instead: `cloop secret revoke <grant-id>`."
	default:
		return "it is defined by configuration rather than by enrollment. Remove its " +
			"executors.* section from .cloop/config.yaml and restart."
	}
}

// bindExecutorRequest is the POST /api/projects/{idx}/executor body.
type bindExecutorRequest struct {
	// ExecutorID pins the project. An empty value clears the binding so the
	// project falls back to the registry default.
	ExecutorID string `json:"executor_id"`
}

// handleProjectExecutorBind serves POST /api/projects/{idx}/executor: make a
// project's execution target a one-click setting.
func (s *Server) handleProjectExecutorBind(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	entry, ok := s.projectEntryFromPath(w, r)
	if !ok {
		return
	}
	if refuseFeatureConfig(w, entry, "executor") {
		return
	}

	var req bindExecutorRequest
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	id := strings.TrimSpace(req.ExecutorID)
	// A move owns the project's binding until it ends (Task 20494).
	if s.refuseWhileMoving(w, entry.Path) {
		return
	}

	db, err := s.controlPlaneDB()
	if err != nil {
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer db.Close()

	// A pool (Task 20482): "pool:<id>" binds the project to an executor pool,
	// whose runners take its queued runs.
	if poolID, isPool := executor.PoolOf(id); isPool {
		s.bindProjectToPool(w, r, db, entry, poolID)
		return
	}

	if id == "" {
		if err := db.UnbindProjectExecutor(entry.Path); err != nil {
			jsonErr(w, "unbind executor: "+err.Error(), http.StatusInternalServerError)
			return
		}
		executor.DefaultRegistry.Unbind(entry.Path)
		s.publishBindingChange(entry.Path)
		statedb.AuditExecutorLifecycle(db, statedb.ExecutorAuditInput{
			Action: "unbind",
			Actor:  s.auditActor(r),
			Detail: map[string]any{"project": entry.Name, "project_path": entry.Path},
		})
		s.broadcastAuditAppend("unbind")
		// Its runs now go to the default executor, whose firewall its rules
		// must fit as well (Task 20363).
		s.constrainProjectToExecutor(r, db, entry.Path)
		s.broadcastExecutorUpdate("unbound", "")
		jsonOK(w, map[string]any{"ok": true, "project": entry.Name, "executor_id": ""})
		return
	}

	ex, getErr := executor.Get(id)
	// Another customer's executor — or, for somebody inside a customer, one
	// the hub's operator keeps — is not there to bind to (Task 20522).
	if getErr == nil && !s.callerReachesExecutor(r, id) {
		getErr = fmt.Errorf("%w: %q", executor.ErrExecutorNotFound, id)
	}
	if getErr == nil && executor.IsEphemeral(ex) {
		// A pool's runner takes only the run its pool hands it (Task
		// 20482): bound by name, it would be a way round the pool's access
		// list and its queue.
		writeExecutorBlocked(w, "executor_is_pool_runner",
			fmt.Sprintf("executor %q is an executor pool's runner", id),
			"bind the project to the runner's pool, as pool:<id>, instead")
		return
	}
	if getErr != nil {
		// An enrolled-but-unregistered executor is still a legitimate
		// target: Hub.Restore re-registers agents at startup, so this only
		// happens for a backend whose config section was removed. Refusing
		// tells the operator something real; accepting would create a
		// binding that fails at the next run with a worse message.
		jsonErr(w, fmt.Sprintf("executor %q is not available on this control plane: %v", id, getErr),
			http.StatusBadRequest)
		return
	}
	// Checked before blockedFor's host-policy branch and reported under its own
	// code, because the two refusals have nothing in common but their status.
	// A build-floor block folded into host_execution_denied would tell an
	// operator that host execution is disabled — about a remote device, which
	// is not the host — and offer "bind to an isolated executor" as the fix,
	// which is advice they have already taken.
	if blocked, reason := executor.BlockedByBuildFloor(ex); blocked {
		writeExecutorBlocked(w, "agent_build_too_old",
			fmt.Sprintf("executor %q is below this fleet's minimum agent build", id), reason)
		return
	}
	if blocked, reason := blockedFor(ex); blocked {
		// 409 rather than 400: the request is well-formed and would have
		// been accepted under a different policy. This is the same status
		// the run paths return, so the frontend has one thing to handle.
		writeHostExecutionDenied(w, &executor.HostExecutionDeniedError{
			ExecutorID:   id,
			ProjectPath:  entry.Path,
			Alternatives: executor.IsolatedIDs(),
		}, reason)
		return
	}
	// The access list, last of the refusals because it is the only one about
	// *who is asking* rather than about the executor itself — an operator
	// should learn that a device is below the build floor whether or not they
	// personally may use it.
	//
	// Binding is gated as well as running so the refusal arrives when the
	// choice is made rather than at the next run, but it is the run-time gate
	// in handleRun that is load-bearing: an admin may narrow an audience after
	// a project was bound, and a binding made yesterday must not outlive the
	// access it was made under.
	// An executor reserved for CI/CD pipelines admits no person, yet a
	// pipeline's project has to be bound to it to run there (Task 20548). Its
	// managers may bind one: a binding runs nothing, and every dispatch there
	// is checked to be a pipeline's.
	if !(s.executorReservedForPipelines(id) && s.callerManagesExecutor(r, id)) && !s.admitExecutorAudience(w, r, id) {
		return
	}

	if err := db.BindProjectExecutor(entry.Path, id, s.sessionIdentity(r).OwnerKey()); err != nil {
		if writeCustomerBoundary(w, err) {
			return
		}
		if errors.Is(err, statedb.ErrExecutorNotFound) {
			jsonErr(w, fmt.Sprintf("executor %q has no record in the control-plane database", id),
				http.StatusBadRequest)
			return
		}
		jsonErr(w, "bind executor: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// Mirror into the in-memory registry so the very next run honours the
	// binding without waiting for the persistent lookup's next read.
	if err := executor.Bind(entry.Path, id); err != nil {
		fmt.Fprintf(os.Stderr, "ui: in-memory bind of %s to %s: %v\n", entry.Path, id, err)
	}
	// And out of the other members' mirrors, which would go on resolving the
	// old binding (Task 20396).
	s.publishBindingChange(entry.Path)

	fmt.Fprintf(os.Stderr, "ui: project %s bound to executor %s\n", entry.Path, id)
	// Where a project's code runs is the single most consequential setting
	// on this hub — it decides which machine sees the repository and which
	// credentials get brokered to it — so the binding is recorded with both
	// the project and the target.
	statedb.AuditExecutorLifecycle(db, statedb.ExecutorAuditInput{
		Action:     "bind",
		ExecutorID: id,
		Actor:      s.auditActor(r),
		Detail: map[string]any{
			"project":      entry.Name,
			"project_path": entry.Path,
			"kind":         string(ex.Kind()),
		},
	})
	s.broadcastAuditAppend("bind")
	// A project's firewall rule set always fits the executor its runs go to
	// (Task 20363): moved to a narrower one, it narrows with it.
	s.constrainProjectToExecutor(r, db, entry.Path)
	s.broadcastExecutorUpdate("bound", id)
	jsonOK(w, map[string]any{"ok": true, "project": entry.Name, "executor_id": id})
}

// projectEntryFromPath resolves the {idx} path wildcard shared by the project
// routes, writing the error response itself when it cannot.
func (s *Server) projectEntryFromPath(w http.ResponseWriter, r *http.Request) (projectEntry, bool) {
	// Resolved against the *visible* list so a user cannot repoint a project
	// they cannot see by guessing an index.
	e, ok := s.projectAtIdx(w, r)
	if !ok {
		return projectEntry{}, false
	}
	return projectEntry{Name: e.Name, Path: e.Path, Parent: e.Parent}, true
}

// projectEntry is the minimal shape the executor handlers need from the
// multi-project registry.
type projectEntry struct {
	Name string
	Path string
	// Parent is set when the project is a feature of another (Task 20341).
	Parent string
}

// refuseFeatureConfig answers a request to configure, on a feature, something
// a feature inherits from its parent — its executor, its repository grants —
// and reports whether it did. Configuring it on the feature would either do
// nothing (the parent's value wins) or split one project's policy in two.
func refuseFeatureConfig(w http.ResponseWriter, e projectEntry, what string) bool {
	if e.Parent == "" {
		return false
	}
	jsonErr(w, "a feature uses its project's "+what+" — change it on the project ("+
		filepath.Base(e.Parent)+") instead", http.StatusConflict)
	return true
}

// requireExecutorAdmin gates fleet-level mutations. With OIDC disabled the
// dashboard has a single trust level and the existing auth middleware has
// already vouched for the caller, so there is nothing further to check.
func (s *Server) requireExecutorAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !s.oidcEnabled() {
		return true
	}
	// With RBAC configured — or with an API token, which carries its own
	// roles — the route gate already required executor.manage: a richer
	// decision than the admin_emails list, and one an operator can grant by
	// group. Re-checking admin_emails here would silently override the
	// configured policy, and for a token there is no email to check at all.
	if s.authzActiveFor(r) {
		return true
	}
	id := s.sessionIdentity(r)
	if id == nil {
		// Authenticated via the static bearer token, which is an operator
		// credential by definition (it is the deployment's own secret).
		return true
	}
	if s.OIDC.IsAdmin(id) {
		return true
	}
	jsonErr(w, "managing executors requires an administrator account — "+
		"enrolling a device grants it the right to run project workloads",
		http.StatusForbidden)
	return false
}

// writeHostExecutionDenied writes the 409 that strict no-host-execution mode
// produces, with the remediation in a dedicated field so the frontend can
// render "what went wrong" and "what to do" as separate elements instead of
// regex-ing one sentence apart.
// writeExecutorBlocked writes a 409 for an executor that policy forbids, under
// a code naming the actual cause.
//
// The envelope is deliberately identical to writeHostExecutionDenied's — same
// status, same `error`/`code`/`remediation` keys — so a client that does not
// recognise a new code still renders the sentence rather than falling back to
// "something went wrong". Only the taxonomy is new, and only because the
// remediation differs: "bind this project to a sandbox" and "upgrade the device"
// send an operator to opposite places.
func writeExecutorBlocked(w http.ResponseWriter, code, message, remediation string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":       message,
		"code":        code,
		"remediation": remediation,
	})
}

func writeHostExecutionDenied(w http.ResponseWriter, denied *executor.HostExecutionDeniedError, remediation string) {
	if remediation == "" && denied != nil {
		remediation = denied.Remediation()
	}
	body := map[string]any{
		"error":       denied.Error(),
		"code":        "host_execution_denied",
		"remediation": remediation,
	}
	if len(denied.Alternatives) > 0 {
		body["alternatives"] = denied.Alternatives
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(body)
}

// jsonWorkloadErr writes the response for a failure to start or run a
// workload, mapping a policy refusal to 409 and everything else to 500.
//
// It exists so every UI code path that dispatches work reports a blocked host
// the same way. A handler that fell back to a bare 500 would tell the operator
// "something broke" about the one failure mode that is not a break at all.
func jsonWorkloadErr(w http.ResponseWriter, err error) {
	// The project's customer is suspended or closed (Task 20522).
	if writeCustomerHold(w, err) {
		return
	}
	// An executor reserved for CI/CD pipelines, or a pipeline's run where no
	// sandbox names it (Task 20548).
	if res, ok := asPipelineReservation(err); ok {
		writeJSONStatus(w, res.httpStatus(), map[string]any{
			"error": res.Error(), "code": res.Code(), "remediation": res.Remediation(), "executor_id": res.Executor,
		})
		return
	}
	// A project bound to an executor pool (Task 20482), asked for something
	// that is not a run: its pool's runners take queued runs only.
	var poolWait *executor.PoolCapacityError
	if errors.As(err, &poolWait) {
		writeJSONStatus(w, http.StatusConflict, poolCapacityBody(poolWait))
		return
	}
	var denied *executor.HostExecutionDeniedError
	if errors.As(err, &denied) {
		writeHostExecutionDenied(w, denied, "")
		return
	}
	if errors.Is(err, executor.ErrHostExecutionDenied) {
		writeHostExecutionDenied(w, &executor.HostExecutionDeniedError{
			Alternatives: executor.IsolatedIDs(),
		}, "")
		return
	}
	// An OpenRouter run in a sandbox the model relay cannot serve (Task
	// 20550): refused, never handed the key instead.
	if refused, ok := asOpenRouterRelayRefusal(err); ok {
		writeOpenRouterRelayRefusal(w, refused)
		return
	}
	// The sandbox would get no Claude login (Task 20379). A 409 with its own
	// code, so the dashboard opens the dialog that grants one rather than
	// showing a remediation the user would have to act on elsewhere.
	if refused, ok := asHarnessRefusal(err); ok {
		writeHarnessRefusal(w, refused)
		return
	}

	// A project's .cloop/sandbox.yaml asked for something the deployment does
	// not offer. These are 409s for the same reason the policy refusal is: the
	// request was well-formed, and what conflicts is the repo's spec with the
	// hub's configuration. A 500 would send the operator looking for a fault
	// where there is only a disagreement.
	var grantDenied *sandbox.GrantDeniedError
	if errors.As(err, &grantDenied) {
		writeSandboxDenied(w, "sandbox_grant_denied", grantDenied.Error(), grantDenied.Remediation(), nil)
		return
	}
	// A device forwarder bound to the project is offline, or the executor
	// cannot give its device to a sandbox (Task 20430). 409s: the binding and
	// the executor disagree, and the refusal names which forwarder or why.
	// A move is moving the project (Task 20494): no run starts until it ends.
	var moving *projectMovingError
	if errors.As(err, &moving) {
		writeJSONStatus(w, http.StatusConflict, map[string]any{
			"error": moving.Error(), "code": "project_moving", "remediation": moving.Remediation(),
			"move": moving.Move.ID, "phase": moving.Move.Phase,
		})
		return
	}
	var fwdOffline *forwarderOfflineError
	if errors.As(err, &fwdOffline) {
		writeSandboxDenied(w, "forwarder_offline", fwdOffline.Error(), fwdOffline.Remediation(), nil)
		return
	}
	var fwdRefused *forwardedDevicesRefusedError
	if errors.As(err, &fwdRefused) {
		writeSandboxDenied(w, "forwarded_device_unsupported", fwdRefused.Error(), fwdRefused.Remediation(), nil)
		return
	}
	// It holds the grant, and the hub cannot serve it to this run: no proxy,
	// or no route to it from where the run would go (Task 20378).
	var egressDenied *egressUnservableError
	if errors.As(err, &egressDenied) {
		writeSandboxDenied(w, "sandbox_egress_unavailable", egressDenied.Error(), egressDenied.Remediation(), nil)
		return
	}
	// Its project binds proxy-only credentials the hub cannot present to a
	// run where it would go (Task 20541): refused rather than run with the
	// bound hosts reached and nothing presented.
	var bindingsDenied *egressBindingsError
	if errors.As(err, &bindingsDenied) {
		writeSandboxDenied(w, "proxy_credentials_unavailable", bindingsDenied.Error(), bindingsDenied.Remediation(), nil)
		return
	}
	// The image the project named is not one this hub will run (Task 20177).
	// A 409 like the two above — the request is well-formed and what conflicts
	// is the repo's image with the hub's trust policy — carrying the rule that
	// decided, so the author can tell "publish it to an allowed registry" from
	// "pin it by digest" without being shown the hub's configuration.
	//
	// Malformed references are excluded here and fall through to the 400
	// below: "this is not an image reference" is a syntax error the author
	// fixes alone, and rendering it as a policy conflict would point them at an
	// operator who cannot help.
	var imageDenied *imagepolicy.DenyError
	if errors.As(err, &imageDenied) && !imageDenied.Malformed() {
		writeSandboxDenied(w, "sandbox_image_denied", imageDenied.Error(), imageDenied.Remediation, nil)
		return
	}
	// The image the run would start in says it does not carry the harness the
	// project's provider drives (Task 20450) — a copilot project in an image
	// labelled claude, cloop and git. A 409 like the policy refusal: nothing
	// is broken, the project and the image disagree, and the remedy names an
	// image that carries it.
	var lacksHarness *imagepolicy.MissingHarnessError
	if errors.As(err, &lacksHarness) {
		writeSandboxDenied(w, "sandbox_image_lacks_harness", lacksHarness.Error(), lacksHarness.Remediation, nil)
		return
	}

	// The executor cannot get at the project's source tree (Task 20179). Also
	// a 409, and for the strongest version of the same reason: the request is
	// well-formed and what conflicts is where the project's code lives with
	// where the operator asked it to run. Both errors carry a Remediation of
	// their own, and both are checked before the placement case below because
	// each names the specific repository and grant rather than the constraint
	// they would otherwise be flattened into.
	// The project's directory overlaps what the hub must never bind: its own
	// control plane, another hub, another project (Task 20418). A 409 like the
	// refusals above — the request is well formed, what conflicts is where the
	// project lives — and the remedy is an administrator's.
	var unconfined *confinementError
	if errors.As(err, &unconfined) {
		writeSandboxDenied(w, "project_unconfined", unconfined.Error(), unconfined.Remediation(), nil)
		return
	}
	// The same refusal from a driver's own backstop, for a dispatch that
	// reached it without the check above.
	if v, ok := projectconfine.IsViolation(err); ok {
		refused := &confinementError{Project: v.Path, V: v}
		writeSandboxDenied(w, "project_unconfined", refused.Error(), refused.Remediation(), nil)
		return
	}
	// A feature asked to run where its worktree cannot work (Task 20341).
	var featureEx *featureExecutorError
	if errors.As(err, &featureEx) {
		writeSandboxDenied(w, "feature_executor_unsupported", featureEx.Error(), featureEx.Remediation(), nil)
		return
	}

	// The workspace is already over its disk limit (Task 20405): a 409, for
	// the reason the policy refusals above are one — the request is well
	// formed, and what conflicts is the tree with the limit. Its remedy says
	// whether to free space or whom to ask for more.
	var overLimit *executor.DiskLimitError
	if errors.As(err, &overLimit) {
		writeSandboxDenied(w, "workspace_over_disk_limit", overLimit.Error(), overLimit.Breach.Remedy(), nil)
		return
	}

	var grantMissing *executor.WorkspaceGrantError
	if errors.As(err, &grantMissing) {
		writeSandboxDenied(w, "workspace_grant_missing", grantMissing.Error(),
			grantMissing.Remediation(), nil)
		return
	}
	var noTree *workspaceSourceError
	if errors.As(err, &noTree) {
		writeSandboxDenied(w, "workspace_unavailable", noTree.Error(),
			noTree.Remediation(), executor.IsolatedIDs())
		return
	}

	var placement *executor.PlacementError
	if errors.As(err, &placement) {
		remediation := fmt.Sprintf("Bind this project to an executor that supports %s, or remove the "+
			"requirement from %s.", placement.Constraint, sandbox.FileName)
		if placement.Constraint == executor.ConstraintWorkspace {
			// The sandbox file has nothing to do with this one: the workspace
			// is derived from the project's git remote, not from a spec anyone
			// wrote, so pointing at sandbox.yaml would send the reader to edit
			// a file that cannot fix it.
			remediation = "Bind this project to an executor that can fetch a git workspace, " +
				"or upgrade the agent on this device to a build that supports workspace provisioning. " +
				executor.AgentUpgradeAdvice()
		}
		if placement.Constraint == executor.ConstraintIsolationEvidence {
			// Nothing in the project is wrong, and "an executor that
			// supports it" is not a property executors have: the bound one
			// claims the isolation and its probe found less, or never ran
			// (Task 20439). The fix is on the executor's host or its card.
			remediation = "Press Re-probe on the executor's card in the Executors panel once its probe can run — " +
				"after making its runtime what its name says (the real runtime registered under that name, or " +
				"the name changed to the one it is) if the probe found less — or bind this project to an " +
				"executor whose isolation probe verifies its claim."
		}
		writeSandboxDenied(w, "sandbox_unsupported", placement.Error(), remediation,
			executor.IsolatedIDs())
		return
	}
	if errors.Is(err, sandbox.ErrInvalidSpec) || errors.Is(err, executor.ErrInvalidSpec) ||
		errors.Is(err, imagepolicy.ErrBadReference) {
		// The file itself is wrong. 400: the author can fix it by editing the
		// repo, without anything on the hub changing.
		jsonErr(w, err.Error(), http.StatusBadRequest)
		return
	}
	// The executor cannot do what this run needs: firewall rules no executor
	// here can enforce, or an agent too old for the rules, the workspace, the
	// credential files or the sandbox mode it was configured with. A 409 like
	// the refusals above — the request is well formed, what conflicts is the
	// run with where it would go — and the sentence already names the remedy
	// (pkg/executor/protocolneed.go). It used to fall through to the 500
	// below, which tells an operator the hub broke when it refused on purpose
	// (Task 20371: a v14 device under a device rule set).
	if isExecutorRefusal(err) {
		writeExecutorBlocked(w, "executor_unsupported", err.Error(), "")
		return
	}
	// The dispatch could not be recorded (Task 20419): the hub's storage
	// refused the write, and the run was refused — its workload stopped, its
	// lease released — rather than left unsupervised. 503: the request was
	// fine, and the same one succeeds once the control plane can be written.
	if errors.Is(err, errDispatchUnrecorded) {
		jsonErr(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	jsonErr(w, err.Error(), http.StatusInternalServerError)
}

// executorRefusals are the errors an executor returns when it refuses a run it
// cannot carry out as configured — as opposed to failing to try.
var executorRefusals = []error{
	executor.ErrUnsupported,
	// A device whose own operator limited where its payloads run, and an
	// executor whose settings here ask for something else (Task 20553).
	executor.ErrSandboxPinned,
	executor.ErrRevocationUnsupported,
	// A device that runs payloads on its own host without the project's
	// harness, which it could not or was not allowed to install (Task 20450:
	// with executors.auto_install_harness off, a copilot project on a device
	// with no copilot). The sentence names the device and every way out.
	remote.ErrHarnessUnavailable,
	remote.ErrWorkspaceUnsupported,
	remote.ErrSecretFilesUnsupported,
	remote.ErrProjectSeedUnsupported,
	remote.ErrSandboxModeUnsupported,
	remote.ErrProjectConfinementUnsupported,
	remote.ErrVirtualExecutorUnsupported,
	remote.ErrForwardedDevicesUnsupported,
}

// isExecutorRefusal reports whether err is one of executorRefusals.
func isExecutorRefusal(err error) bool {
	for _, target := range executorRefusals {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// writeSandboxDenied writes a 409 for a sandbox spec the deployment cannot
// honour, in the same envelope as writeHostExecutionDenied so the frontend has
// one shape to render rather than two.
func writeSandboxDenied(w http.ResponseWriter, code, message, remediation string, alternatives []string) {
	body := map[string]any{
		"error":       message,
		"code":        code,
		"remediation": remediation,
	}
	if len(alternatives) > 0 {
		body["alternatives"] = alternatives
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(body)
}

// broadcastExecutorUpdate pushes an executor_update event to every connected
// dashboard, over the same WebSocket the state diffs ride (Tasks 20126/20134).
//
// It is a global fan-out rather than a per-project broadcast because the
// executor fleet is global: a device enrolling is news for every open tab, not
// only for tabs viewing some particular project. The payload deliberately
// carries no executor detail — clients re-read GET /api/executors, which is
// the one place the registry/table/binding join lives.
//
// Scope: hub-global, deliberately (audited under Task 20189). Executors are
// fleet resources shared across projects, so unlike live log output there is
// no owning project to key the fan-out on. The envelope is an event verb and
// an opaque executor id for the same reason as broadcastAuditAppend.
func (s *Server) broadcastExecutorUpdate(event, executorID string) {
	payload, err := json.Marshal(map[string]any{
		"event":       event,
		"executor_id": executorID,
	})
	if err != nil {
		return
	}
	// Every hub member's clients, not only this one's (Task 20354): the
	// change is to a hub-wide resource another member's dashboard is showing.
	s.broadcastToAll(wsMessage{Type: "executor_update", Data: json.RawMessage(payload)})
	// And what this member's Hub health report finds of its executors
	// (Task 20446). The others hear it through the bus (onBusWS).
	s.hubHealthEvent()
	// An executor's firewall, binding or state moves the projects' egress
	// firewall check (Task 20542).
	s.egressRefreshAll()
}

// broadcastExecutorUpdateLocal is broadcastExecutorUpdate for this hub
// member's clients only — for a change another member already announced.
func (s *Server) broadcastExecutorUpdateLocal(event, executorID string) {
	payload, err := json.Marshal(map[string]any{
		"event":       event,
		"executor_id": executorID,
	})
	if err != nil {
		return
	}
	s.deliverToAll(wsMessage{Type: "executor_update", Data: json.RawMessage(payload)})
	s.hubHealthEvent()
	s.egressRefreshAll()
}

// makeExecutorStatusBroadcaster wraps a status mirror so a device going
// online or offline reaches open dashboards immediately.
//
// Without this the Executors panel would show a stale status dot until
// something else happened to trigger a refresh — the polling behaviour Tasks
// 20126 and 20134 removed everywhere else.
func (s *Server) makeExecutorStatusBroadcaster(inner func(string, string, time.Time)) func(string, string, time.Time) {
	return func(executorID, status string, at time.Time) {
		if inner != nil {
			inner(executorID, status, at)
		}
		s.broadcastExecutorUpdate("status:"+status, executorID)
		// And the projects running on it: a run waits for a device that is
		// not answering, and goes on when it is back (Task 57). Not in the
		// way of the device's handshake, which this is part of.
		go func() {
			defer recoverGoroutine("show a device's runs")
			s.showDeviceAgain(executorID)
		}()
	}
}

// makeExecutorEnrollBroadcaster wraps the enrollment recorder so a device that
// redeems its token appears on open dashboards immediately, rather than the
// next time somebody happens to reload the page.
func (s *Server) makeExecutorEnrollBroadcaster(
	inner func(remote.AgentRecord, remote.AgentCapabilities),
) func(remote.AgentRecord, remote.AgentCapabilities) {
	return func(agent remote.AgentRecord, caps remote.AgentCapabilities) {
		if inner != nil {
			inner(agent, caps)
		}
		// Other hub members restored their fleet before this device existed;
		// they register it now, so a project bound to it resolves there too
		// (Task 20354).
		s.publishAgentChange(agent.AgentID, agentEventEnrolled)
		s.broadcastExecutorUpdate("redeemed", agent.AgentID)
	}
}

// syncRegistryToStore records a row for every executor the registry knows
// about, so the executors table is a superset of what can run work.
//
// Two things depend on it. BindProjectExecutor enforces referential integrity
// against that table, so without a row for the host driver a project could
// not be pinned to it at all. And the Executors panel needs a stable
// created-at and name for backends that were configured rather than enrolled.
//
// Enrolled agents are skipped: their rows carry heartbeats and
// device-advertised capabilities that this function has no way to reproduce
// and would overwrite.
func syncRegistryToStore(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	dbPath := state.DBPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		// No control-plane database yet (a fresh directory, or a test that
		// never initialised one). Nothing to sync into; the panel falls back
		// to the registry alone.
		return
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ui: executor registry sync: %v\n", err)
		return
	}
	defer db.Close()

	now := time.Now()
	for _, ex := range executor.List() {
		// Virtual executors own their rows (statedb.CreateVirtualExecutor):
		// a sync here would overwrite the admin's label with the ID and drop
		// the parent link.
		if ex.Kind() == executor.KindRemoteAgent || ex.Kind() == executor.KindVirtual {
			continue
		}
		if existing, err := db.GetExecutor(ex.ID()); err == nil && existing.Kind == executor.KindRemoteAgent {
			continue
		}
		caps, _ := json.Marshal(ex.Capabilities())
		row := statedb.ExecutorRow{
			ID:            ex.ID(),
			Name:          ex.ID(),
			Kind:          ex.Kind(),
			Status:        statedb.ExecutorStatusOnline,
			Capabilities:  caps,
			LastHeartbeat: now,
			CreatedAt:     now,
		}
		if err := db.UpsertExecutor(row); err != nil {
			fmt.Fprintf(os.Stderr, "ui: record executor %s: %v\n", ex.ID(), err)
		}
	}
}
