// Executor plumbing for the Web UI (Task 20156).
//
// The UI used to fork harness processes itself with raw exec.Command. It no
// longer does — every workload the UI starts goes through
// executor.Resolve(projectPath).Start(...), so where that workload actually
// runs (this host, a container, a remote edge device) becomes a deployment
// decision instead of a hard-coded assumption. no_direct_exec_test.go
// enforces that no exec.Command creeps back into this package.
//
// This file holds the three things the UI needs from that abstraction:
//
//   - bootstrap: registering the built-in host driver and wiring the
//     persistent project→executor binding lookup to statedb;
//   - startWorkload / runWorkload: the two call shapes the handlers use
//     (detached-with-streaming, and synchronous-collect-output);
//   - drainToStderr: the "echo the child's output to the server log"
//     behavior the pre-abstraction handlers got for free by assigning
//     cmd.Stdout = os.Stderr.

package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/artifact"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/cost"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/localprocess"
	"github.com/blechschmidt/cloop/pkg/executor/projectseed"
	"github.com/blechschmidt/cloop/pkg/executor/reconcile"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

var builtinExecutorsOnce sync.Once

// controlPlaneDirMu guards controlPlaneDirValue, which bootstrapExecutors
// records so the package-level workload helpers can find the control plane's
// database. startWorkload and runWorkload have no Server receiver — they are
// called from handlers that only know a project path — and the alternative,
// re-deriving the control plane directory from each project, is exactly the
// confusion between "the tenant's database" and "the operator's database"
// that secret grants must not have.
var (
	controlPlaneDirMu    sync.RWMutex
	controlPlaneDirValue string
	// controlPlanePortValue is the listen port of the hub that bootstrapped
	// the control plane, which names its per-instance overlay (Task 20364).
	// Zero means none, so config.yaml alone applies. That is what an
	// embedder or a test building a Server on port 0 gets. Set together with
	// controlPlaneDirValue and read together through controlPlaneSource.
	controlPlanePortValue int
)

// controlPlaneDir returns the directory holding the control plane's own
// state database, or "" before bootstrap.
func controlPlaneDir() string {
	controlPlaneDirMu.RLock()
	defer controlPlaneDirMu.RUnlock()
	return controlPlaneDirValue
}

// registerBuiltinExecutors registers the drivers that ship in-process. It is
// idempotent and is called from both Server construction and every workload
// entry point, so a Server built as a struct literal (as several tests do)
// still has a usable registry.
//
// The host driver is registered unconditionally so a fresh single-machine
// install works with no configuration. Deployments that must never execute
// on the control-plane host unbind it and pin every project to an isolated
// executor; Resolve then fails closed rather than falling back here.
func registerBuiltinExecutors() {
	// A feature worktree resolves its executor and ceiling through its parent
	// (features.go). Installed here because this is the one function every
	// dispatch path calls first, including on Servers built as struct literals.
	installFeaturePolicy()
	// The stored firewall levels, for the same reason: every driver's own
	// check reads them too (firewall_dispatch.go).
	installFirewallSource()
	builtinExecutorsOnce.Do(func() {
		err := localprocess.Ensure(executor.DefaultRegistry)
		// Under strict mode this refusal is the designed outcome, not a
		// problem: the policy exists to keep the host driver out. Logging it
		// printed an alarming line on every hardened start — and, because the
		// isolating drivers are reconciled a moment later, one whose
		// "no isolated executor is configured" advice was usually false.
		if err == nil || errors.Is(err, executor.ErrHostExecutionDenied) {
			return
		}
		fmt.Fprintf(os.Stderr, "ui: register local executor: %v\n", err)
	})
}

// bootstrapExecutors registers the built-in drivers, reconciles the
// configured isolating ones, applies the host-execution policy, points the
// registry at this control plane's persisted project→executor bindings, and
// records a row for every backend that can run work.
//
// port is the hub's listen port, which names its per-instance overlay. The
// effective configuration (config.yaml with that overlay merged over it) is
// read once, here, and handed to every process singleton started below.
// Before Task 20364 each of them re-read the bare config.yaml, so an overlay
// that set allow_host_process: false, an image policy or a git proxy was
// merged for the startup banner and ignored by the code that enforces it.
func bootstrapExecutors(dir string, port int) {
	cfg := bootstrapHubConfig(dir, port)
	// The labels a label grant reaching a configured executor is matched
	// against (Task 20432): this configuration's, as for its drivers.
	setConfiguredExecutorLabels(cfg)
	// The git interception proxy before anything that could be handed a
	// credential source. Reconciliation below gives the Kubernetes driver its
	// source once and keeps it for the process's life, so a proxy started
	// after this point would route the edge devices that connect later and
	// silently miss every Pod. See gitproxy.go.
	ensureGitProxy(cfg, dir)
	// The Kubernetes access monitor, for the same reason and at the same
	// point: a broker built before it exists would deliver an unmonitored
	// kubeconfig. See kubeguard.go.
	ensureKubeGuard(cfg, dir)
	// The egress proxy (Task 20378), before anything can dispatch: a run that
	// starts before it is bound would be told the hub hosts none. Every
	// cluster member binds its own; see egressproxy.go.
	ensureEgressProxy(cfg, dir, port)
	// The model relay for sandboxed runs (Task 20435), before anything can
	// dispatch: a run that starts before it runs would be refused. It serves
	// on the git proxy's listener, started above, or on the hub's own.
	ensureModelRelay(cfg, dir)
	// Policy first. Registration of a non-isolating driver is refused under
	// strict mode, so reading the config after registering would let the host
	// driver in through the door the policy exists to close. (The eviction
	// sweep in ApplyHostExecutionPolicy covers the reverse order too, since
	// other entry points also register; doing it in the right order here
	// means the refusal is the normal path rather than the repair.)
	applyHostExecutionPolicy(cfg)
	// Host driver before the configured ones so it keeps being the registry
	// default on a permissive single-machine install — Register makes the
	// first executor the default, and an operator who enabled a container
	// sandbox without binding any project to it should not silently have
	// every project move into it. Under strict mode this registration is
	// refused and the first isolating driver below becomes the default,
	// which is exactly what that mode is asking for.
	registerBuiltinExecutors()
	// The isolation verifier before reconciliation, which hands it every
	// configured container and Kubernetes executor to probe (Task 20439), and
	// before anything can dispatch: placement reads its evidence.
	startIsolationVerifier(dir)
	// The runs an earlier hub process left on this host are followed by this one
	// from here on, their output included (Task 20559). Said before the host
	// driver is shown them, and by the hub alone: every other cloop command run
	// in this directory is shown them too.
	localprocess.Shared().FollowAdopted()
	reconcileConfiguredExecutors(dir, cfg)
	// The host driver's copy of the same backstop (Task 20418).
	localprocess.Shared().SetControlPlaneDir(dir)
	controlPlaneDirMu.Lock()
	controlPlaneDirValue = dir
	controlPlanePortValue = port
	controlPlaneDirMu.Unlock()
	executor.SetBindingLookup(func(projectPath string) (string, bool) {
		return lookupProjectExecutor(dir, projectPath)
	})
	// Workspace provisioning is audited by whoever dispatched it. pkg/executor
	// is a leaf package the edge agent also imports, so it cannot write to the
	// hub's journal itself; it exposes a process-wide sink instead and the
	// control plane installs it here. Anywhere else — a CLI command, an agent
	// — the events are dropped, which is correct: an agent's local provisioning
	// belongs in the trail of the hub that asked for it, not in a journal on
	// the device. Best-effort, like every other emitter.
	executor.SetWorkspaceAuditor(workspaceAuditSink(dir))
	syncRegistryToStore(dir)
	// Before the supervisor, which can dispatch and therefore mint new leases.
	// The sweep skips directories held by a live lease, so the order is not
	// load-bearing for correctness — but a sweep that runs while work is
	// starting has to reason about a moving set, and there is no reason to make
	// it. At this point every recorded directory is unambiguously an orphan of
	// a previous run.
	sweepOrphanedLeaseDirs(dir)
	startExecutorSupervisor(dir)
	// The scrape-time collectors for /metrics: fleet state, live leases, key
	// rotation, sessions, quotas. Once per process (see hubmetrics.go).
	registerHubCollectors()
}

// applyHostExecutionPolicy installs cfg's executors.allow_host_process on the
// process-wide switch that executor.Resolve and the localprocess driver both
// consult (Task 20160), along with the build floor and the resource ceiling.
//
// The `cloop ui` command reaches here through cmd/root.go's PersistentPreRunE,
// which has already applied the same setting. Doing it again is deliberate:
// pkg/ui is also constructed directly by tests and by embedders, and a
// hardened deployment must not depend on which entry point happened to build
// the Server.
//
// It goes through ApplyHostExecutionPolicy rather than the raw switch so the
// policy can only tighten. That matters most here: a Server is constructed per
// dashboard instance and the dir it reads is a *project* directory in
// single-project mode, so a symmetric apply would let a managed project's own
// config.yaml re-enable host execution for the whole control plane.
//
// cfg is the hub's effective configuration, overlay included (Task 20364).
// A config that cannot be read arrives as nil and leaves the switch untouched
// — the setting lives in that file, so an unreadable one means "no policy
// stated here", not "policy withdrawn".
func applyHostExecutionPolicy(cfg *config.Config) {
	if cfg == nil {
		return
	}
	// Host execution, the agent build floor and the resource ceiling, each
	// through its ratchet — the same three every command and `cloop hub
	// doctor` apply.
	cfg.Executors.ApplyRatchets()
	// How large a feature's branch, or the work its run returns, may be when
	// it travels to and from an isolating executor (Task 20367).
	installFeatureBundleCap(cfg)
}

// reconcileConfiguredExecutors brings up the container and Kubernetes drivers
// this control plane's config enables (Task 20170).
//
// Before it, only the localprocess driver was registered here and the
// isolating drivers came up from cmd/root.go's PersistentPreRunE — keyed off
// os.Getwd() rather than the directory this server was handed, and with any
// failure printed to stderr and forgotten. A hub deployed from the Helm chart
// with allow_host_process: false therefore had the host driver correctly
// refused and no isolating driver registered, and nothing anywhere said so.
//
// cfg is the hub's effective configuration, so the drivers take their copy of
// the image trust policy from the overlay too (Task 20364). A config that
// cannot be read arrives as nil and is not an error: single-project `cloop ui`
// runs in directories that have no executors section at all, and the host
// driver registered above is the whole configuration those deployments need.
func reconcileConfiguredExecutors(dir string, cfg *config.Config) {
	if strings.TrimSpace(dir) == "" || cfg == nil {
		return
	}
	node := currentCluster()
	reconcile.Bootstrap(dir, cfg, withPodWorkspaceSource(reconcile.Options{
		// This is a process a control plane restarts as, so it is worth
		// paying for the sweep that cleans up Pods a previous instance left
		// running when it died mid-run.
		ReconcileOrphans: true,
		// Scoped to this process when others serve the same control plane
		// (Task 20354): drivers adopt only the workloads of this process or
		// of one that died, and an orphan sweep still sees — and spares —
		// the rest. Nil (the default store) for a standalone hub.
		HandleStore: clusterScopedHandleStore(dir, node),
		// And only one process sweeps. See reconcile.Options.SweepGate.
		SweepGate: clusterSweepGate(node),
		// What the container driver must never bind over (Task 20418).
		ControlPlaneDir: dir,
		// And keeps paying for it: a hub that stays up for weeks loses Pods to
		// node evictions, which the startup sweep by definition never sees.
		SweepInterval: cfg.Executors.OrphanSweepInterval(),
		// Verify what each configured runtime claims (Task 20439), in the
		// background: a probe starts a sandbox.
		IsolationProbe: func(ex executor.IsolationProber) { probeIsolation(ex, executor.ProbePointReconcile) },
		Logf: func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "ui: "+format+"\n", args...)
		},
	}))
}

// withPodWorkspaceSource sets what the Kubernetes driver's workspace
// credential source is built with in this process.
//
// Its fetches and write-back pushes route through the git interception proxy
// when one is configured (nil-safe: with no proxy the source is returned
// unchanged). And its leases are recorded as held by this process, a proxied
// one kept alive and named in the run's owner row with its session (Task
// 20455): a Pod's init container fetches after the dispatch, so the process
// that adopts the Pod if this one stops first has to be able to take the lease
// over and restore the session, as it does a device's (keptWorkspaceSource).
func withPodWorkspaceSource(o reconcile.Options) reconcile.Options {
	o.WorkspaceBrokerOptions = leaseRecordOptions()
	o.WrapWorkspaceSource = func(execID string, src executor.WorkspaceCredentialSource) executor.WorkspaceCredentialSource {
		return activeGitProxy().Wrap(execID, keepWorkspaceLeases(src))
	}
	return o
}

// restoreEnrolledExecutors registers an offline executor for every agent that
// previously enrolled, before the listener opens.
//
// The agent hub is otherwise built lazily on the first request that touches
// it, and under strict mode that is a deadlock (Task 20170). A hub whose only
// isolating backends are edge devices starts with an empty registry, so
// /readyz reports not-ready, so Kubernetes drops it from the Service
// Endpoints, so no agent can reach /api/executors/connect to be restored — and
// the hub never becomes ready again. Since edge devices are a first-class
// fleet for cloop, not an edge case, the restore has to happen before anything
// can observe readiness.
//
// It runs from Run rather than from bootstrapExecutors because the hub
// captures ExternalURL and AllowedOrigins, which cmd/ui_cmd.go sets on the
// Server *after* New returns. Building it during New would freeze empty origin
// rules into a sync.Once for the process's lifetime.
//
// A failure is logged, not fatal: a control plane that cannot read its agent
// table should still serve the dashboard that lets someone fix it.
func (s *Server) restoreEnrolledExecutors() {
	if _, err := s.remoteHub(); err != nil {
		fmt.Fprintf(os.Stderr, "ui: restore enrolled executors: %v\n", err)
	}
}

// denyHostSideEffect refuses a handler that must run a program on the
// control-plane host itself, when policy forbids host execution.
//
// A handful of endpoints are not workload dispatch and so cannot be routed
// through an executor: `claude auth login` writes credentials into the control
// plane's own home directory, and inline task replay reads the project's git
// history in-process. They are host execution all the same — an HTTP request
// causes a program to run next to the control plane — so strict mode has to
// refuse them, or "the UI never executes on the host" is true only of the
// paths someone remembered to convert.
//
// projectPath may be empty, and is for endpoints whose side effect belongs to
// the control plane rather than to any one project — `claude auth login`
// writes credentials for the server's own identity, not a tenant's.
//
// It returns true when the request was refused and a response already written.
// The typed error carries the remediation, so the operator sees what to change
// rather than a bare 409. tests/security enumerates every handler that reaches
// this gate and asserts each one still refuses.
func denyHostSideEffect(w http.ResponseWriter, projectPath, what string) bool {
	if executor.HostExecutionAllowed() {
		return false
	}
	err := &executor.HostExecutionDeniedError{
		ExecutorID:   what,
		ProjectPath:  projectPath,
		Alternatives: executor.IsolatedIDs(),
	}
	jsonErr(w, err.Error(), http.StatusConflict)
	return true
}

// lookupProjectExecutor reads the persisted project→executor binding from
// the control plane's state database.
//
// Bindings live in the control plane's own DB rather than each project's,
// because a project pinned to a remote executor may not have a readable
// local .cloop directory at all. A missing database, an unmigrated one, or
// any read error yields "no binding" — the registry then falls back to its
// default, which is the same behavior as before bindings existed.
func lookupProjectExecutor(controlPlaneDir, projectPath string) (string, bool) {
	if controlPlaneDir == "" || projectPath == "" {
		return "", false
	}
	dbPath := state.DBPath(controlPlaneDir)
	if _, err := os.Stat(dbPath); err != nil {
		return "", false
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return "", false
	}
	defer db.Close()

	id, ok, err := db.ProjectExecutor(projectPath)
	if err != nil || !ok {
		return "", false
	}
	return id, true
}

// uiSpec builds an executor.Spec for a cloop subcommand run in workDir.
// Labels carry provenance so an executor (especially a remote one) can
// attribute a workload back to the project and handler that requested it.
func uiSpec(workDir string, argv []string, labels map[string]string) executor.Spec {
	spec := executor.Spec{
		WorkDir: workDir,
		Argv:    argv,
		Labels:  map[string]string{"component": "web-ui"},
	}
	if workDir != "" {
		spec.Labels["project"] = workDir
		// Set here rather than at the several call sites that build a workload,
		// so that every dispatch the dashboard makes for a project carries it
		// and none has to remember to. A workload with no project (there are a
		// few: version probes, the enrollment smoke run) names no harness, which
		// is the "no opinion" Spec.Harness documents.
		spec.Harness = projectHarness(workDir)
	}
	for k, v := range labels {
		spec.Labels[k] = v
	}
	return spec
}

// startWorkload resolves the executor bound to workDir and starts argv on
// it, detached: the workload outlives the HTTP request that started it.
//
// It returns the executor alongside the handle because the caller needs the
// same instance to Stream and Status the handle — re-resolving later could
// pick a different executor if bindings changed mid-run.
//
// It settles no harness preflight, so it is for tests and for workloads that
// run no harness; tests/arch keeps production dispatches off it.
func startWorkload(workDir string, argv []string, labels map[string]string) (executor.Executor, executor.Handle, error) {
	return startWorkloadAs(nil, nil, "", workDir, argv, labels)
}

// startWorkloadAs is startWorkload with the requesting identity attached, so
// the dispatched harness authenticates as that user's Claude account rather
// than the host's shared one (Task 20241).
//
// envFor is consulted after the executor is resolved because the answer
// depends on it: a per-user configuration directory is a path on the hub's
// filesystem and means nothing inside an isolating sandbox. A nil envFor —
// every non-HTTP caller — keeps the host credential, which is correct for a
// single-user install and for internal dispatches that belong to no user.
//
// identity is who to bill this run to (Task 20264): an oidcauth OwnerKey, the
// project's registry Owner, or "" for an internal dispatch with no initiator,
// which the orchestrator reads back as cost.IdentityLocal. It is recorded in
// the run's provenance file so the harness can stamp it onto every cost row.
// An explicit parameter rather than another label because it decides who pays,
// and that should be visible at each call site rather than buried in a map.
//
// Every dispatch is counted (cloop_executor_task_starts_total) once ex is
// resolved, and every way it can fail from there on — a grant the executor
// cannot receive, a sandbox it cannot honour, a driver that will not start it
// — is a failure at start. The named results are what let one deferred call
// see all of them: a return path added later is counted without anyone having
// to remember to.
//
// clear is the dispatch's harness-credential preflight (Task 20379), settled
// here against the executor actually resolved — the guarantee that no harness
// reaches a sandbox that would get no Claude login. A handler may have settled
// it earlier to answer before claiming anything; the answer is reused unless
// the binding moved in between. Nil only for workloads that run no harness.
//
// options adjust the dispatch; the one there is pins it to the executor a
// failover placed the run on (asReplacementFor, Task 20396), so that the
// replacement passes every gate a run started by a person does.
func startWorkloadAs(envFor func(executor.Executor) []string, clear *harnessClearance, identity, workDir string, argv []string, labels map[string]string, options ...dispatchOption) (_ executor.Executor, _ executor.Handle, err error) {
	registerBuiltinExecutors()
	// The project's directory is what every driver binds or forks in, so it
	// is re-checked against the confinement invariant first, before any
	// executor is chosen or anything is minted (Task 20418): a row created
	// before the rule existed, or named on `cloop ui`'s command line, is
	// listed and flagged but never run.
	if err := checkDispatchConfinement(workDir); err != nil {
		return nil, executor.Handle{}, err
	}
	// No run of a project starts while a move is moving it (Task 20494):
	// the move stopped its runs, and owns its binding until it ends.
	if err := checkNoOpenMove(workDir); err != nil {
		return nil, executor.Handle{}, err
	}
	var opts dispatchOptions
	for _, o := range options {
		if o != nil {
			o(&opts)
		}
	}
	ex, err := opts.resolve(workDir)
	if err != nil {
		return nil, executor.Handle{}, err
	}
	defer func() { countRunStart(ex, err) }()
	if err := checkFeatureExecutor(workDir, ex); err != nil {
		return nil, executor.Handle{}, err
	}
	// A customer's executor runs that customer's projects alone (Task 20522),
	// whatever placed the run there: a binding, the registry default, a
	// failover or a pool's runner.
	if err := checkCustomerExecutor(workDir, ex); err != nil {
		return nil, executor.Handle{}, err
	}
	// An executor reserved for CI/CD pipelines runs only what they start, and
	// what a pipeline starts runs only in a sandbox naming it (Task 20548).
	if err := checkPipelineReservation(ex, clear); err != nil {
		return nil, executor.Handle{}, err
	}
	// Before anything is minted or acquired: a refused run leaves no run id, no
	// lease row and no egress session behind.
	withhold, err := clear.settle(ex, workDir)
	if err != nil {
		return nil, executor.Handle{}, err
	}

	// Minted before anything is acquired, because the point of a run id is to
	// be on the *first* record this dispatch writes. The broker's lease rows
	// come before the workload exists, so a token derived from the handle — the
	// obvious alternative — would be too late to appear on them, and the leases
	// would again have nothing to join to (Task 20282).
	runID := artifact.NewRunID()

	base := uiSpec(workDir, argv, labels)
	// The run id rides the Spec as well as the lease rows, so an executor that
	// writes its own placement record beside a project seed stamps the run's
	// tasks with the id the hub's audit trail joins on (Task 20339).
	base.Labels[executor.LabelRunID] = runID
	// A run holds its project's directory on a device until it is settled:
	// the device starts no second run there and prepares nothing over it for
	// a helper (Task 20517).
	base.Labels[executor.LabelWorkload] = executor.WorkloadRun
	// argv[0] is this hub's own binary, by an absolute path only this host
	// has. Translated before anything else shapes the spec so that every step
	// below — the audit rows, the persisted handle, the labels a remote agent
	// echoes back — records the program that will actually run.
	executor.DeviceArgv(&base, ex)
	if envFor != nil {
		if extra := envFor(ex); len(extra) > 0 {
			// Inheriting the hub's environment first matches what the local
			// driver would have done anyway; the per-user assignments are
			// appended so they win, exec keeping the last occurrence of a key.
			base.Env = append(os.Environ(), extra...)
		}
	}
	// The Copilot CLI's account (Task 20449): on the hub's own host, on a hub
	// with single sign-on, the hub's own Copilot variables are blanked here,
	// before the lease, so that the Copilot credential left is what the lease
	// delivers for whom the run acts for; the pin naming their Copilot home
	// goes on last, below.
	copilotBlanks, copilotPin := clear.copilotEnv(ex)
	if len(copilotBlanks) > 0 {
		if base.Env == nil {
			base.Env = os.Environ()
		}
		base.Env = append(base.Env, copilotBlanks...)
	}
	// The hub's free-space floor, for a run of its own directory on this
	// filesystem (Task 20381): Settings may have written it to the overlay,
	// which `cloop run` does not read. Same inheritance as above, and only on
	// an executor that shares this host — hubFloorEnv says "" for any other,
	// so a sandbox's environment is not widened by it.
	if kv := hubFloorEnv(workDir, ex); kv != "" {
		if base.Env == nil {
			base.Env = os.Environ()
		}
		base.Env = append(base.Env, kv)
	}

	// The lease outlives this call because the workload does. Wiping it here
	// would pull the credential files out from under a process that has not
	// read them yet, so cleanup is deferred to a watcher that waits for the
	// handle to reach a terminal state.
	lease := acquireSecretLease(controlPlaneDir(), workDir, ex, runID, withhold, clear.actsFor())
	spec, err := applyLease(base, ex, lease)
	if err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}

	// Repositories the lease opened from the hub's own filesystem. Before the
	// sandbox check, so that a project whose executor cannot receive them is
	// refused for that reason — which names both the grant and the binding —
	// rather than for whatever the next check would have complained about.
	spec, err = applyRepoGrants(spec, ex, lease)
	if err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}
	// Nor may a person's lease open somebody else's directory as a local
	// repository, on any executor (Task 20480).
	if err := checkRepoGrants(lease, workDir, clear); err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}

	// Host devices the lease opened, for the same reason and in the same place:
	// an executor that cannot expose hardware should be refused naming the grant
	// that needs it.
	spec, err = applyDeviceGrants(spec, ex, lease)
	if err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}
	spec, err = applyInterfaceGrants(spec, ex, lease)
	if err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}

	// The project's .cloop/sandbox.yaml, if it has one. It is applied after
	// the lease so its env allowlist can narrow the leased secrets, and it is
	// refused rather than partially honoured when the bound executor cannot
	// provide what it asks for.
	spec, sandboxSpec, err := applySandbox(spec, ex, workDir)
	if err != nil {
		lease.Close()
		auditImageDenial(workDir, err)
		return nil, executor.Handle{}, err
	}

	// The firewall levels stored in the hub — a device's rule set, the
	// project's — after the sandbox, whose scope and DisableNetwork they fold
	// in, and before the workspace, whose capability gate then sees the
	// network the workload will really have (Task 20363).
	spec, fwRes, err := applyFirewall(spec, ex, workDir)
	if err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}

	// The devices a device forwarder carries, for a project bound to one
	// (Task 20430). After the sandbox and the firewall, which settle whether
	// the workload has a network a segment could join and which runtime its
	// sandbox runs under; refused here when a bound forwarder is offline or
	// the executor cannot give the device to a sandbox.
	spec, forwards, err := applyForwardedDevices(spec, ex, workDir, runID)
	if err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}
	forwardsHandedOff := false
	defer func() {
		if !forwardsHandedOff {
			forwards.close("the run did not start")
		}
	}()

	// The run's egress session on the hub's proxy, when its project holds a
	// grant (Task 20378). After the sandbox and the firewall, which decide
	// whether there is a network to reach the proxy over and what a route to
	// it has to get through; the driver opens the route in the very ruleset
	// the firewall step composed.
	spec, egress, err := applyEgressSession(spec, ex, workDir, sandboxSpec, egressRun{runID: runID, identity: identity})
	if err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}
	// Every return below that does not start the workload gives the session
	// back; one that does hands it to the watcher.
	egressHandedOff := false
	defer func() {
		if !egressHandedOff {
			egress.close("the run did not start")
		}
	}()

	// Then the source tree — after the sandbox, never before. The sandbox is
	// what sets Workspace.SizeLimitMB (from resources.disk) and what refuses a
	// spec the executor cannot honour; applyWorkspace fills in the rest and
	// carries that limit across. The reverse order would let the sandbox
	// overwrite a workspace decision that was made against the executor it had
	// already been checked on. Its own capability gate runs last, inside
	// applyWorkspace, because the requirement it checks does not exist until
	// the workspace is on the spec.
	//
	// It is before Start because a tree that cannot be materialised is a run
	// that must not begin: a workload starting cleanly on an empty directory is
	// the exact failure this subsystem exists to remove.
	spec, err = applyWorkspaceFor(spec, ex, workDir, true)
	if err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}
	// The hub's CA for its git proxy's URL, when the proxy serves a
	// certificate the hub issued (Task 20409): after the lease and the
	// workspace, the two things that point a sandbox's git at the proxy.
	spec = applyGitProxyTrust(spec)
	// The run's Claude credential stays on the hub when the model relay is
	// on (Task 20435): taken out of what the lease delivered, and spent by a
	// relay session standing on the lease — so every return below that
	// closes the lease ends the session too. After the git proxy's trust,
	// whose CA the relay on that listener is verified with.
	spec, relaySession, err := applyModelRelay(spec, ex, workDir, lease, relayDispatch{
		runID: runID, payer: identity, provider: clear.relayProviderFor(ex, workDir), run: true,
		harness: clear.runsHarness(),
	})
	if err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}
	// The credentials the project binds for the egress proxy to present
	// (Task 20541), against what the lease, the git proxy and the relay just
	// arranged: no bound host may be one of theirs.
	if spec, err = applyEgressCoexistence(spec, egress, ex, clear.relayProviderFor(ex, workDir),
		relaySession != ""); err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}
	// Which of the hub's CAs the run was handed, on its spec, so a rotation
	// of the CA can tell whether activating would break it (Task 20438) —
	// after the git proxy's trust, the relay's and the lease's kubeconfig.
	spec = labelHubCATrust(spec, ex)
	// The run's knowledge session (Task 20472): for a run of a project with
	// knowledge sources bound to it, the token and URL its orchestrator and
	// its agent search the project's knowledge with. Never a refusal — a run
	// that cannot have one runs without knowledge, and the journal says why —
	// and taken back if the run does not start.
	//
	// The other projects the run may read (Task 20501) are resolved here, once,
	// and given to the run with the same session, which records them: the run
	// asks with it at every task boundary whether each still lists its project,
	// and an executor that fetches snapshots fetches them with it.
	readOnly, readOnlyNotes := resolveReadOnly(workDir, argv)
	readOnly, readOnlyNotes = deliverableReadOnly(readOnly, spec, ex, readOnlyNotes)
	spec, knowledge := applyRunSession(spec, ex, workDir, runID, identity, argv, readOnly)
	spec = applyReadOnly(spec, ex, workDir, readOnly, readOnlyNotes, knowledge)
	defer func() {
		if err != nil {
			knowledge.abandon("the run did not start")
		}
	}()
	// The usage ledger (Task 20524): what the project's cost ledger holds for
	// its previous run is booked to that run first — before the mark below
	// says whether this one is relayed, since the previous run's rows are
	// booked or passed over by its own — and this run is metered from the
	// moment it is dispatched.
	costFrom := prepareRunUsage(workDir)
	// Whether the spend drain charges this run's ledger or the relay already
	// charged it (model_relay_spend.go) — recorded either way, so a mark an
	// earlier relayed run left is cleared — and taken back if the run does
	// not start.
	setRelayedRun(workDir, relaySession)
	if relaySession != "" {
		defer func() {
			if err != nil {
				setRelayedRun(workDir, "")
			}
		}()
	}
	// A feature's branch, bundled for the executor to build its tree from
	// (Task 20367). The driver has read it by the time Start returns.
	if f := spec.BranchBundleFile; f != "" {
		defer os.Remove(f)
	}

	// The operator's ceilings, last of the spec-shaping steps because they
	// bound what all of them produced — including the workspace size limit
	// applyWorkspace just carried across from the sandbox file. Everything
	// above this line is what the project asked for; this is what it may have.
	spec, clamps := applyResourceCeiling(spec, workDir, ex)
	logResourceClamps(workDir, clamps)
	logUnenforceableCeiling(ex, workDir, clamps)
	// The person's Copilot home, after every step that adds to the
	// environment: no grant may point a run at another person's.
	spec = pinCopilotHome(spec, copilotPin)
	// The host sandbox, for a person whose runs on this host must not reach
	// anyone else's files (Task 20480): after everything that shapes the
	// environment and the lease, which it starts from.
	if spec, err = applyHostSandbox(spec, ex, workDir, clear, lease); err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}
	// A run on the hub's host outside the host sandbox can write the projects
	// it was given to read like any file of the hub's user: said in the
	// journal, as for a read-only local repository there.
	readOnlyUnenforced(spec, ex, workDir)

	// Last gate before dispatch, and deliberately after every step that can add
	// a binding to the spec: the lease, the repository grants and the workspace
	// credential each contribute material, so a check placed earlier would be
	// asking about a spec that does not exist yet.
	//
	// This is where the guarantee is actually enforced for the hub's own
	// dispatch path. Placement's RequireRevocation covers the failover path,
	// which assembles candidates rather than starting one; a security control
	// with one enforcement point is a security control with a bypass.
	if err := executor.RequireRevocable(ex, spec); err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}

	// On record before the workload exists (Task 20419): a member that dies
	// between starting it and recording the run leaves an intent naming it,
	// and the member that would have adopted the run stops it instead of
	// leaving it unsupervised. A dispatch that cannot be recorded is refused
	// here, before there is anything to stop.
	intent, err := recordDispatchIntent(runID, ex, workDir, lease.LeaseIDs())
	if err != nil {
		lease.Close()
		return nil, executor.Handle{}, err
	}

	// What the run's pushes are scanned for, from now until the run and every
	// git proxy session naming it are over (Task 20436). A dispatch that does
	// not start takes it back.
	endPushScan := registerRunPushScan(runID, workDir, lease, spec)
	defer func() {
		if err != nil {
			endPushScan()
		}
	}()
	dispatchedAt := time.Now()
	handle, err := ex.Start(context.Background(), spec)
	if err != nil {
		lease.Close()
		intent.forget()
		// The executor enforces the image policy too, and it is the layer that
		// verifies signatures — so a denial can surface here and not above.
		auditImageDenial(workDir, err)
		// And a workspace already over its disk limit (Task 20405).
		journalDiskLimitRefusal(workDir, err)
		return nil, executor.Handle{}, err
	}
	egress.bindHandle(ex, handle.ID)
	egressHandedOff = true
	// Kept alive from here while the workload runs, and closed where every run
	// is settled (runEnded) — not by the watcher below, which returns at once
	// for a run that holds no lease.
	knowledge.bindHandle(ex, handle.ID)
	// What its firewall refuses is the run's (Task 20437), explained by the
	// levels just composed for it.
	bindDenialRoute(ex, handle.ID, runID, workDir, denialLevels(ex, fwRes, spec))
	forwards.bindHandle(ex, handle.ID)
	forwardsHandedOff = true
	// Bound before anything can read the run's owner row: the lease ids it
	// carries are how a process adopting the run takes the lease over
	// (Task 20382).
	lease.bindHandle(ex.ID(), handle.ID)
	// And the workspace lease a driver kept for the run's push write-back,
	// which the owner row names as the run's workspace (Task 20390).
	bindWorkspaceLease(ex, handle.ID)
	// The intent names the workload from here on (Task 20419) — completed
	// before anything can retire it, so a workload that ends at once is not
	// taken for one that could not be recorded.
	if err := intent.started(handle.ID, liveEgress.idsForHandle(handle.ID)); err != nil {
		return nil, executor.Handle{}, refuseUnrecordedDispatch(ex, handle.ID, lease, egress, "", err)
	}
	// Whom the run was started for, which its automatic resume acts for.
	clear.started(runID)
	go func() {
		wipeLeaseOnExit(ex, handle.ID, lease, egress)
		// The workload is over: nothing is left for the intent to name.
		intent.forget()
		endPushScan()
	}()

	if forwards != nil {
		// Forwarded devices go back with the workload (Task 20430): one this
		// process attached for a container on its host is detached here,
		// and an agent's device channel is closed if the driver has not.
		go func() {
			defer recoverGoroutine("forwarded devices: " + handle.ID)
			watchWorkloadExit(ex, handle.ID)
			closeRunForwards(handle.ID, "the run ended")
		}()
	}
	recordSandboxProvenance(workDir, sandboxSpec, ex, handle, identity, runID, lease.LeaseIDs(),
		readOnlyProjectsOf(spec)...)
	// One of cloop's own images that ran unverified, on the run's journal
	// (Task 20453).
	journalImageProvenance(workDir, ex, handle)
	if len(spec.ProjectSeed) > 0 {
		// The project went out as a copy, so its outcome has to come back:
		// remember what runEnded will need to merge it (run_result.go).
		payer := identity
		if payer == "" {
			payer = cost.IdentityLocal
		}
		prov := seededProvenance(ex, handle, sandboxSpec, runID, payer, lease.LeaseIDs(), readOnlyProjectsOf(spec)...)
		// What the seed held for the run to start (Task 20516): work the
		// hub's plan gains beyond it while the run is out is carried on with
		// when the run comes back.
		if spec.SeedStartable != nil {
			prov.Sent = &projectseed.SeedWork{Startable: spec.SeedStartable}
		}
		// A pool runner's run: what it leaves waiting is queued for a runner
		// only when someone starts it.
		prov.Pooled = opts.poolRun
		// How often in a row the hub has started this run again after its
		// agent was restarted under it (Task 57).
		prov.Restarts = opts.restarts
		prov.Pushes = spec.WriteBack.Mode == executor.WriteBackPush
		rememberSeededRun(ex, handle.ID, workDir, prov, spec.SeedTasks)
		// And for a feature, where its work is landed when it comes back.
		rememberFeatureReturn(ex, handle.ID, featureReturnFor(spec))
	}

	// The workload exists now, and it runs only if it is supervised (Task
	// 20419): its intent completed with the handle (above), its session
	// recorded so the supervisor can fail it over if this executor dies
	// holding it, and — for a project's run — the run on the hub's books, so a
	// member adopts it if this one dies. Any of them failing is a dispatch
	// nothing would supervise: the workload is stopped, its lease released,
	// and the run fails with the storage error.
	sessionID, err := opts.openSession(controlPlaneDir(), ex, handle, spec)
	if err != nil {
		return nil, executor.Handle{}, refuseUnrecordedDispatch(ex, handle.ID, lease, egress, "", err)
	}
	if sessionID != "" {
		go watchSessionExit(controlPlaneDir(), ex, handle.ID, sessionID)
	}
	if opts.record != nil {
		if err := opts.record(ex, handle.ID); err != nil {
			return nil, executor.Handle{}, refuseUnrecordedDispatch(ex, handle.ID, lease, egress, sessionID, err)
		}
	}
	// On the usage ledger from its dispatch (Task 20524): its runtime meter,
	// and its project's cost rows from here on — passed over when the relay
	// records its spend instead.
	openRunUsage(runID, ex, handle.ID, workDir, spec, dispatchedAt, costFrom, identity, relaySession != "")
	// A run of the project is going again (Task 20527): a stop its customer's
	// hold made is answered, whoever started it, and nothing resumes it later.
	if isRunArgv(argv) {
		clearBudgetStopped(workDir)
	}
	return ex, handle, nil
}

// dispatchOption adjusts one dispatch made through startWorkloadAs.
type dispatchOption func(*dispatchOptions)

// dispatchOptions is what the options of one dispatch set.
type dispatchOptions struct {
	// target, when set, is the executor the workload starts on instead of the
	// one the project resolves to: a failover's replacement, placed by the
	// supervisor (Task 20396).
	target executor.Executor
	// replaces is the claimed session a replacement continues. Its session is
	// recorded as the next attempt of that one's chain — what the failover cap
	// counts — instead of as a fresh first dispatch.
	replaces *executor.Session
	// record, when set, records the run on the hub's books once the workload
	// exists — the project's run owner row (recordingRun) — and a failure to
	// is a refusal like a session that cannot be written (Task 20419).
	record func(ex executor.Executor, handleID string) error
	// poolRun says target is the executor pool runner a queued run was
	// assigned (Task 20482): the one dispatch a runner takes.
	poolRun bool
	// restarts is how many times in a row, this one included, the hub has
	// started the run again because its agent was restarted under it, no task
	// finished in between (Task 57; agent_restart.go).
	restarts int
}

// afterAgentRestarts records that the dispatch is the hub's n-th in a row to
// start a run again after its agent was restarted.
func afterAgentRestarts(n int) dispatchOption {
	return func(o *dispatchOptions) { o.restarts = n }
}

// recordingRun has the dispatch record the project's run as handler started
// it, before the dispatch returns: a run its member could not record is one
// nothing would adopt, so it is refused rather than run.
func (s *Server) recordingRun(workDir, handler string) dispatchOption {
	return s.recordingRunHolding(workDir, handler, nil)
}

// recordingRunHolding is recordingRun for a run that holds its tenant's
// concurrency slot: the slot is the run's from the moment it is recorded, so
// the owner row names it for whichever member settles the run (Task 20452).
func (s *Server) recordingRunHolding(workDir, handler string, slot *heldSlot) dispatchOption {
	return func(o *dispatchOptions) {
		o.record = func(ex executor.Executor, handleID string) error {
			slot.bind(ex.ID(), handleID)
			if err := s.recordRunDispatch(workDir, handler, ex, handleID); err != nil {
				return err
			}
			s.retireDuePause(workDir, ex, handleID)
			return nil
		}
	}
}

// resolve picks the dispatch's executor: the pinned target, under the same
// host-execution policy executor.Resolve applies to a binding, or else the
// project's own.
func (o dispatchOptions) resolve(workDir string) (executor.Executor, error) {
	if o.target == nil {
		ex, err := executor.Resolve(workDir)
		if err != nil {
			return nil, fmt.Errorf("no executor available for %s: %w", workDir, err)
		}
		return ex, nil
	}
	// A runner is dispatched to only with the run its pool's queue assigned
	// it (Task 20482), never as anybody's chosen target.
	if executor.IsEphemeral(o.target) && !o.poolRun {
		return nil, fmt.Errorf("dispatch to %s: %w", o.target.ID(), executor.ErrEphemeralRunner)
	}
	// Placement already asks for isolation when the policy forbids the host;
	// this is the dispatch path's own copy of that rule, as Resolve is for a
	// binding, so a target chosen anywhere else is held to it too.
	if !executor.HostExecutionAllowed() && !executor.IsolatesFromHost(o.target) {
		return nil, &executor.HostExecutionDeniedError{
			ExecutorID:   o.target.ID(),
			ProjectPath:  workDir,
			Alternatives: executor.IsolatedIDs(),
		}
	}
	return o.target, nil
}

// openSession records the dispatch's session: a first dispatch's, or a
// replacement's as the next attempt of the session it continues.
func (o dispatchOptions) openSession(dir string, ex executor.Executor, handle executor.Handle, spec executor.Spec) (string, error) {
	if o.replaces != nil {
		return openReplacementSession(dir, ex, handle, spec, *o.replaces)
	}
	return openSessionFor(dir, ex, handle, spec)
}

// wipeLeaseOnExit closes a lease once its workload reaches a terminal state,
// and the run's egress session with it (Task 20378).
//
// Streaming is the signal rather than polling Status: the driver closes the
// output channel when the workload is finished and its output drained, which
// is precisely the moment the credentials stop being needed. A driver that
// cannot stream falls back to polling, and either way the driver is asked every
// workloadWatchLimit, so a workload it has lost cannot strand a credential
// directory for the lifetime of the server.
func wipeLeaseOnExit(ex executor.Executor, handleID string, lease *secretLease, egress *runEgress) {
	defer recoverGoroutine("secret lease wipe: " + handleID)
	if lease == nil && egress == nil {
		return
	}
	// The session goes with the workload, like the credentials: a run that
	// is over has no business reaching anything. Both are nil-safe.
	defer egress.close("the run ended")
	defer lease.Close()

	// The lease is kept alive while this goroutine watches the workload
	// (Task 20349), but only while the executor still has it running.
	lease.setLiveness(workloadAlive(ex, handleID))

	watchWorkloadExit(ex, handleID)
}

// workloadAlive asks ex whether the workload with handleID still runs: a
// workload the executor reports finished or no longer knows is not, and its
// credential should lapse on schedule rather than wait for a watch to notice.
// An executor that cannot be asked — a device between reconnects reports
// "unknown" — counts it as running; the supervisor's failover is what decides
// that device is gone.
func workloadAlive(ex executor.Executor, handleID string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		st, err := ex.Status(ctx, handleID)
		if err != nil {
			return !errors.Is(err, executor.ErrHandleNotFound)
		}
		return !st.State.Terminal()
	}
}

// watchWorkloadExit returns once the workload with handleID reaches a
// terminal state, or its driver knows nothing of it any more.
//
// It used to return after a day whatever the workload was doing, and what
// follows it takes the run's credentials and its way out of the sandbox away
// with "the run ended" (Task 57). A plan of a dozen tasks can take longer.
func watchWorkloadExit(ex executor.Executor, handleID string) {
	for !watchWorkload(ex, handleID) {
	}
}

// watchWorkload watches the workload for workloadWatchLimit at most, and reports
// whether it is over.
func watchWorkload(ex executor.Executor, handleID string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(workloadWatchLimit.Load()))
	defer cancel()

	if lines, err := ex.Stream(ctx, handleID); err == nil {
		for range lines {
			// Drain without buffering: another subscriber (drainToStderr,
			// the live log panel) is the one that cares about the content.
		}
		return ctx.Err() == nil || !stillThere(ex, handleID)
	}

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return !stillThere(ex, handleID)
		case <-ticker.C:
			st, err := ex.Status(ctx, handleID)
			if err != nil || st.State.Terminal() {
				return true
			}
		}
	}
}

// stillThere asks ex, after a watch has run its time, whether the workload is
// still running, by the rule its lease is extended by (workloadAlive).
func stillThere(ex executor.Executor, handleID string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), workloadStatusTimeout)
	defer cancel()
	return workloadAlive(ex, handleID)(ctx)
}

// runWorkload resolves the executor bound to workDir and runs argv to
// completion, returning combined output. ctx bounds the workload: when it is
// cancelled or times out the workload is killed, matching the
// exec.CommandContext semantics the UI relied on before.
func runWorkload(ctx context.Context, workDir string, argv []string, labels map[string]string) ([]byte, error) {
	return runWorkloadEnv(ctx, workDir, argv, nil, labels)
}

// runWorkloadEnv is runWorkload with extra environment variables for the
// workload. It exists so a caller can hand a credential to a subcommand
// without putting it on the argv, where /proc/<pid>/cmdline exposes it to
// every local user for the lifetime of the process (Task 20188).
//
// On the host driver, extraEnv entries are appended to the inherited
// environment rather than substituted for it: applyLease reads a nil Spec.Env
// as "inherit os.Environ()", so assigning a bare one-element slice would
// silently strip PATH and HOME from the child.
//
// On an isolating executor they are the whole environment. Inheriting there
// forwards the hub's own process environment into the sandbox, which is a
// credential leak rather than a convenience — see applyLease, which makes the
// same distinction for the leased material and explains it at length.
func runWorkloadEnv(ctx context.Context, workDir string, argv, extraEnv []string, labels map[string]string) ([]byte, error) {
	var envFor func(executor.Executor) []string
	if len(extraEnv) > 0 {
		envFor = func(executor.Executor) []string { return extraEnv }
	}
	return runWorkloadEnvFor(ctx, workDir, argv, envFor, nil, labels)
}

// runWorkloadEnvFor is runWorkloadEnv with the extra environment decided from
// the resolved executor rather than fixed up front. A per-user Claude config
// directory is a path on the hub's filesystem, so whether it may be passed at
// all depends on which backend the workload lands on (Task 20241).
//
// clear is settled here exactly as startWorkloadAs settles it: a helper
// subcommand that calls the provider (`cloop suggest`, `cloop do`) needs the
// harness credential as much as a run does. Nil for one that calls none.
//
// opts reach executor.Run: executor.WithOutput relays the output while the
// workload still runs (Task 20442). A workload that started and then failed is
// reported as a *workloadEndedError, so a caller can tell "it ran and failed"
// from "it was never started", which jsonWorkloadErr renders.
func runWorkloadEnvFor(ctx context.Context, workDir string, argv []string, envFor func(executor.Executor) []string, clear *harnessClearance, labels map[string]string, opts ...executor.RunOption) ([]byte, error) {
	registerBuiltinExecutors()
	// Same re-check as startWorkloadAs, for the same reason (Task 20418).
	if err := checkDispatchConfinement(workDir); err != nil {
		return nil, err
	}
	// And the same gate (Task 20494): a helper dispatched to the project's
	// executor mid-move would run in the working copy the move is seeding.
	if err := checkNoOpenMove(workDir); err != nil {
		return nil, err
	}
	ex, err := executor.Resolve(workDir)
	if err != nil {
		return nil, fmt.Errorf("no executor available for %s: %w", workDir, err)
	}
	if err := checkFeatureExecutor(workDir, ex); err != nil {
		return nil, err
	}
	// And the customer boundary, as startWorkloadAs applies it (Task 20522).
	if err := checkCustomerExecutor(workDir, ex); err != nil {
		return nil, err
	}
	// And an executor reserved for CI/CD pipelines (Task 20548): a dashboard
	// model call is a payload too.
	if err := checkPipelineReservation(ex, clear); err != nil {
		return nil, err
	}
	withhold, err := clear.settle(ex, workDir)
	if err != nil {
		return nil, err
	}
	var extraEnv []string
	if envFor != nil {
		extraEnv = envFor(ex)
	}
	// The Copilot CLI's account, as startWorkloadAs pins it (Task 20449): the
	// four dashboard model calls on a copilot project come through here.
	copilotBlanks, copilotPin := clear.copilotEnv(ex)
	// Run is synchronous, so the lease's lifetime is exactly this call's. The
	// run id still exists so the lease rows are attributable, even though no
	// task.dispatch will reference it: these are helper subcommands
	// (`cloop suggest`, `cloop do`), not task executions.
	runID := artifact.NewRunID()
	lease := acquireSecretLease(controlPlaneDir(), workDir, ex, runID, withhold, clear.actsFor())
	defer lease.Close()

	base := uiSpec(workDir, argv, labels)
	// The run id rides the Spec here too, so the workload can be found by it
	// should this process die while it runs (Task 20419).
	base.Labels[executor.LabelRunID] = runID
	// A helper: started beside a run of its project on a device, it takes the
	// run's directory as it is (Task 20517; see shareRunTree below).
	base.Labels[executor.LabelWorkload] = executor.WorkloadHelper
	// Same translation as startWorkloadAs, and for the same reason: a helper
	// subcommand is dispatched to the project's executor exactly like a
	// harness is, so `cloop suggest` on an edge device needs the device's
	// cloop, not this host's path to one.
	executor.DeviceArgv(&base, ex)
	if len(extraEnv) > 0 {
		if executor.IsolatesFromHost(ex) {
			base.Env = extraEnv
		} else {
			base.Env = append(os.Environ(), extraEnv...)
		}
	}
	if len(copilotBlanks) > 0 {
		if base.Env == nil {
			base.Env = os.Environ()
		}
		base.Env = append(base.Env, copilotBlanks...)
	}
	spec, err := applyLease(base, ex, lease)
	if err != nil {
		return nil, err
	}
	spec, err = applyRepoGrants(spec, ex, lease)
	if err != nil {
		return nil, err
	}
	if err := checkRepoGrants(lease, workDir, clear); err != nil {
		return nil, err
	}
	spec, err = applyDeviceGrants(spec, ex, lease)
	if err != nil {
		return nil, err
	}
	spec, err = applyInterfaceGrants(spec, ex, lease)
	if err != nil {
		return nil, err
	}
	spec, sandboxSpec, err := applySandbox(spec, ex, workDir)
	if err != nil {
		auditImageDenial(workDir, err)
		return nil, err
	}
	if spec, _, err = applyFirewall(spec, ex, workDir); err != nil {
		return nil, err
	}
	// The same egress session a run gets (Task 20378): a helper subcommand
	// on a sandbox whose only way out is the proxy needs it as much. The call
	// is synchronous, so the session's life is the call's.
	spec, egress, err := applyEgressSession(spec, ex, workDir, sandboxSpec, egressRun{runID: runID})
	if err != nil {
		return nil, err
	}
	defer egress.close("the subcommand finished")
	// Same order and the same reasons as startWorkload, and deliberately not
	// exempted for being a "short helper subcommand". Every caller of this
	// function reads or writes the project: `cloop do`, `cloop suggest`,
	// `cloop reset` and `cloop listen` come through runCloopSubcommand, and all
	// but the last operate on .cloop/ inside the tree. Running them against an
	// empty directory is the same bug as running a harness against one, only
	// quieter — `cloop suggest` would return suggestions for no code.
	//
	// The one caller that genuinely needs no tree is /api/projects/new's
	// `cloop init`, which creates a project from nothing. On an executor that
	// does not share this filesystem that call could never have worked: init
	// writes .cloop/ into a filesystem the hub will never read, while the hub
	// registers the local path it just created. It now fails with a named
	// error instead of appearing to succeed, which is the honest outcome.
	//
	// But not over a run working in that directory on a device (Task 20517):
	// the helper then takes the directory as the run has it, and nothing is
	// built for it — no seed, no fetch, no feature branch. See shared_tree.go.
	spec, sharedWith := shareRunTree(spec, ex, workDir)
	if sharedWith != "" {
		err = executor.CheckSandboxSupport(ex, spec.SandboxRequirements(), workDir)
	} else {
		spec, err = applyWorkspace(spec, ex, workDir)
	}
	if err != nil {
		return nil, err
	}
	if f := spec.BranchBundleFile; f != "" {
		defer os.Remove(f)
	}
	spec = applyGitProxyTrust(spec)
	// The subcommand's Claude credential stays on the hub too (Task 20435):
	// its relay session stands on the lease this call closes.
	var relayed string
	spec, relayed, err = applyModelRelay(spec, ex, workDir, lease, relayDispatch{
		runID: runID, payer: clear.relayPayerFor(), provider: clear.relayProviderFor(ex, workDir),
		harness: clear.runsHarness(),
	})
	if err != nil {
		return nil, err
	}
	// The project's bound credentials against the lease's, the git proxy's
	// and the relay's hosts (Task 20541).
	if spec, err = applyEgressCoexistence(spec, egress, ex, clear.relayProviderFor(ex, workDir),
		relayed != ""); err != nil {
		return nil, err
	}
	spec = labelHubCATrust(spec, ex)
	// The ceilings apply here too. A subcommand is a smaller workload than a
	// harness, not an exempt one — `cloop suggest` on a repository whose
	// sandbox.yaml asks for 900g would otherwise be the way around a cap that
	// the harness path enforces.
	spec, clamps := applyResourceCeiling(spec, workDir, ex)
	logResourceClamps(workDir, clamps)
	logUnenforceableCeiling(ex, workDir, clamps)
	spec = pinCopilotHome(spec, copilotPin)
	// The host sandbox, as startWorkloadAs applies it (Task 20480): a model
	// call runs the harness with its tools as much as a run does.
	if spec, err = applyHostSandbox(spec, ex, workDir, clear, lease); err != nil {
		return nil, err
	}

	// On record for as long as it runs (Task 20419): a member that dies in
	// the middle of a helper subcommand leaves its intent, and the member that
	// would adopt its work stops the workload by its run id and takes its
	// credentials back. The call is synchronous, so the intent's life is the
	// call's.
	intent, err := recordDispatchIntent(runID, ex, workDir, lease.LeaseIDs())
	if err != nil {
		return nil, err
	}
	defer intent.forget()
	// What its pushes are scanned for, for the length of the call (Task
	// 20436).
	defer registerRunPushScan(runID, workDir, lease, spec)()
	helperStart := time.Now()
	res, runErr := executor.Run(ctx, ex, spec, opts...)
	if res.Handle.ID != "" {
		// The time it held its executor, on the usage ledger (Task 20524).
		recordHelperUsage(runID, ex, workDir, helperStart, time.Now())
	}
	if runErr != nil {
		auditImageDenial(workDir, runErr)
		journalDiskLimitRefusal(workDir, runErr)
		if res.Handle.ID != "" {
			runErr = &workloadEndedError{err: runErr}
		}
	}
	if runErr == nil && res.Dropped {
		// Every caller parses what it gets — a JSON reply, a spec file, a
		// plan — and a reply missing a stretch parses as a shorter one: a
		// spec file recorded as read with its middle gone (Task 20481).
		// Part of it was lost, or it ran past what Run keeps, so the call
		// failed.
		runErr = fmt.Errorf("%w: `cloop %s` on executor %s lost part of its output on the way, or printed "+
			"more than the hub keeps of a reply, so what arrived cannot be trusted",
			errIncompleteOutput, subcommandName(argv), ex.ID())
	}
	if runErr != nil && sharedWith != "" {
		// What it failed on may be the run's copy of the project rather than
		// the hub's: readModelCall says so when that is why.
		runErr = &runTreeSharedError{err: runErr, executor: ex.ID()}
	}
	return res.Output, runErr
}

// errIncompleteOutput is a helper subcommand whose output the executor
// delivered with a stretch missing.
var errIncompleteOutput = errors.New("the command's output arrived incomplete")

// subcommandName is the subcommand argv runs — its words up to the first
// flag, at most two — for a message that must not quote its arguments.
func subcommandName(argv []string) string {
	var words []string
	for _, a := range argv[min(1, len(argv)):] {
		if strings.HasPrefix(a, "-") || len(words) == 2 {
			break
		}
		words = append(words, a)
	}
	return strings.Join(words, " ")
}

// workloadEndedError is a helper workload that was started and did not end
// well: it exited non-zero, was killed, or was stopped when its context ended.
// Everything else runWorkloadEnvFor returns refused to start it. It changes no
// message and hides nothing from errors.Is and errors.As.
type workloadEndedError struct{ err error }

func (e *workloadEndedError) Error() string { return e.err.Error() }
func (e *workloadEndedError) Unwrap() error { return e.err }

// drainToStderr copies a workload's output stream to the UI server's stderr,
// reproducing what `cmd.Stdout = os.Stderr` did before. Runs until the
// workload finishes and the driver closes the channel.
func drainToStderr(lines <-chan executor.LogLine, prefix string) {
	defer recoverGoroutine("executor stderr drain: " + prefix)
	for line := range lines {
		if line.Text == "" {
			continue
		}
		_, _ = io.WriteString(os.Stderr, line.Text)
	}
}
