// Package localprocess implements the executor.Executor interface by forking
// child processes on the control-plane host.
//
// This is the legacy execution path, extracted verbatim from the raw
// exec.Command calls that used to live in pkg/ui/server.go. It offers no
// isolation whatsoever: workloads inherit the control plane's user,
// filesystem, and network. It exists so the executor abstraction can be
// introduced without a behavior change, and so single-machine installs keep
// working with zero configuration — not because it is a good place to run
// untrusted agent workloads.
//
// Deployments that must not execute agents on the control-plane host should
// bind their projects to an isolated executor and refuse to fall back here.
//
// Behavior preserved from the pre-abstraction code:
//
//   - cmd.Dir is the project directory; an empty WorkDir inherits the
//     server's cwd (the voice handler relies on this).
//   - The environment is inherited unless the Spec overrides it.
//   - stdout and stderr are merged into one os.Pipe, exactly as the live-log
//     panel expects.
//   - No new process group: children stay in the control plane's group, so a
//     Ctrl-C on an interactively-run server still reaches them.
//   - The real OS PID is reported, which is what the /proc scan in
//     pkg/multiui (CloopRunPIDsInDir → the Stop button) matches against.
//   - Started workloads outlive the request that started them.
package localprocess

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hostsandbox"
	"github.com/blechschmidt/cloop/pkg/projectconfine"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// DefaultID is the executor ID used by the zero-config singleton.
const DefaultID = "local"

const (
	// readChunkSize matches the buffer the old handleRun output pump used.
	readChunkSize = 4096

	// subscriberBuffer is how many chunks a single Stream consumer may fall
	// behind before its chunks start being dropped. Dropping is mandatory:
	// blocking the pump would block the child process's writes once the
	// pipe fills, so a stalled log viewer would stall the agent. Consumers
	// detect drops via gaps in LogLine.Seq.
	subscriberBuffer = 512

	// replayBufferBytes bounds the output retained for consumers that
	// subscribe after Start. It only has to cover the gap between Start
	// returning and Stream being called, so it is deliberately small.
	replayBufferBytes = 64 << 10

	// maxRetainedHandles caps how many finished handles stay queryable via
	// Status. Without a cap a long-lived UI server accumulates one record
	// per run forever.
	maxRetainedHandles = 256
)

// Executor is the host-process driver. Use New or Shared to obtain one.
type Executor struct {
	id string

	mu      sync.Mutex
	handles map[string]*record
	// store persists handle identity so this executor can reattach to the
	// children it forked after the control plane restarts. Guarded by mu
	// because AttachHandleStore installs it long after New has returned, while
	// the output pumps that call ForgetHandle are already running; read it
	// through handleStore(). Nil when the embedder gave none, which degrades to
	// the pre-Task-20191 behaviour. See rehydrate.go.
	store executor.HandleStore

	// leases maps a secret lease to the processes started with its material,
	// so a revocation knows whose environment to scrub and which files to
	// wipe. Its own lock, not mu, because a revocation must not queue behind
	// a fork holding the executor lock. See revoke.go.
	leases *executor.LeaseIndex
	// revocations is the log of leases this executor has been told to give
	// back, for the Secrets panel.
	revocations *executor.RevocationLog

	// controlPlaneDir is the hub's own directory (Task 20418): a work
	// directory containing it, or inside its .cloop or another hub's, is
	// refused before anything is forked in it (projectconfine.Backstop).
	// Empty checks nothing. Guarded by mu, since the hub sets it on the
	// shared executor after other entry points may already have used it.
	controlPlaneDir string

	// restrictPayloads starts every process that is not in the host sandbox
	// through hostsandbox's restrict helper (Task 20554): an executor agent
	// whose unit gave up NoNewPrivileges and RestrictNamespaces=~user so that
	// rootless podman can run puts both back on what the hub runs. Guarded by
	// mu.
	restrictPayloads bool

	// followsAdopted makes the workloads this executor adopts heard again
	// (output.go). Guarded by mu.
	followsAdopted bool
}

// SetRestrictPayloads makes every process this executor starts outside the
// host sandbox run with no_new_privs and no way to create or join a user
// namespace (Task 20554), or stops it. A process in the host sandbox has
// no_new_privs either way, and the filter when its HostSandbox asks. A process
// the helper cannot be found for is refused rather than started without them.
func (e *Executor) SetRestrictPayloads(on bool) {
	e.mu.Lock()
	e.restrictPayloads = on
	e.mu.Unlock()
}

func (e *Executor) wantsRestrictedPayloads() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.restrictPayloads
}

// SetControlPlaneDir tells the executor which directory is the hub's own, so
// that it refuses to fork in one that contains it (Task 20418). The hub's
// bootstrap calls it on Shared(); empty switches the check off.
func (e *Executor) SetControlPlaneDir(dir string) {
	e.mu.Lock()
	e.controlPlaneDir = dir
	e.mu.Unlock()
}

// record is the driver's bookkeeping for one started process.
type record struct {
	id        string
	pid       int
	spec      executor.Spec
	startedAt time.Time

	cmd *exec.Cmd

	// adopted is non-nil exactly for records rebuilt from a persisted row by
	// rehydrate.go, and carries the identity token pid must still match.
	//
	// Its nil-ness is load-bearing, because it marks the one difference that
	// matters to Signal. A record this process forked holds an *exec.Cmd whose
	// child has not been reaped while the record is live, and an unreaped child
	// keeps its pid allocated as a zombie — so a forked record's pid provably
	// still names its own workload and can be signalled without a check. An
	// adopted record has no such claim on the number: its process was reaped by
	// init the moment it exited, and the pid became free for anyone. See
	// rehydrate.go's header.
	adopted *procIdentity
	// follow makes the first Stream call on an adopted record pick its output
	// up again, and output is what is then being read, guarded by mu.
	// unfollowed is why that must not happen: this process is not the one that
	// follows it, or what the output would have to be scrubbed of could not be
	// read. See output.go.
	follow     sync.Once
	output     *adoptedOutput
	unfollowed error

	// killTimer enforces Spec.TimeoutMinutes; nil when unbounded.
	killTimer *time.Timer

	// gitCADir is the private directory holding the hub CA this workload's
	// git trusts for the proxy's URL (Spec.GitCA, Task 20409), removed when
	// it finishes. Empty when the Spec carried none.
	gitCADir string
	// trustDir is the private directory holding the egress proxy's trust
	// (Spec.EgressTrust, Task 20541), removed when the workload ends.
	trustDir string
	// sandboxDir is the private directory of a sandboxed workload: its
	// temporary files, and its home when the hub gave it none of its own.
	// Removed when it ends.
	sandboxDir string

	// redactor removes this workload's own leased credentials from its
	// output. Nil when it holds none.
	//
	// A host process is the case where the hub materialised the lease on the
	// shared filesystem, so Spec.SecretFiles is empty here and this covers
	// the declared credential variables only. The file contents are caught
	// on the other side, by the workload reading its own lease directory —
	// see redact.FromEnviron. Neither half is sufficient alone.
	redactor *redact.Set
	// pending is the tail withheld by that redactor; see logbus, which
	// carries the same mechanism for every other driver.
	pending string

	mu          sync.Mutex
	state       executor.State
	exitCode    int
	finishedAt  time.Time
	errMsg      string
	seq         uint64
	replay      []executor.LogLine
	replayBytes int
	subscribers map[*subscriber]struct{}
	closed      bool
}

// subscriber is one live Stream consumer.
//
// The mutex guards the send/close pair. Without it, a consumer whose context
// is cancelled (browser tab closed) could close ch while the pump goroutine
// is mid-send on the very same channel — a "send on closed channel" panic in
// the middle of a run. A plain non-blocking select cannot avoid it: when both
// the send and the closed-signal are ready, Go picks at random. A send to an
// ordinary subscriber never blocks, so holding this mutex is O(1) and cannot
// deadlock; one to a lossless subscriber can wait, and leaving is what ends
// that wait before close takes the mutex.
type subscriber struct {
	mu     sync.Mutex
	ch     chan executor.LogLine
	done   chan struct{}
	closed bool

	// lossless marks the consumer StartCollected attached (Task 20481): a
	// send waits for it to make room rather than dropping the chunk, holding
	// the pump — and, once the pipe fills, the workload's writes — back until
	// it reads or leaves.
	lossless bool
	// leaving is closed as the subscriber goes, releasing a send waiting on
	// a lossless subscriber that will not read again.
	leaving     chan struct{}
	leavingOnce sync.Once
}

// newSubscriber returns a subscriber with its channels made.
func newSubscriber(lossless bool) *subscriber {
	return &subscriber{
		ch:       make(chan executor.LogLine, subscriberBuffer),
		done:     make(chan struct{}),
		lossless: lossless,
		leaving:  make(chan struct{}),
	}
}

// send delivers line unless the subscriber is gone or, for an ordinary one,
// its buffer is full. Dropping is deliberate: blocking here would
// back-pressure into the child process's writes, so one stalled log viewer
// would stall the agent. Consumers detect drops via gaps in LogLine.Seq. A
// lossless subscriber asked for exactly that back-pressure, and is waited for.
func (s *subscriber) send(line executor.LogLine) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if s.lossless {
		select {
		case s.ch <- line:
		case <-s.leaving:
		}
		return
	}
	select {
	case s.ch <- line:
	default:
	}
}

// close shuts the subscriber's channel down exactly once. Called both by the
// pump when the workload ends and by the per-subscriber context watcher.
func (s *subscriber) close() {
	// First, and without the mutex: a send waiting on this subscriber holds
	// it, and gives up only once leaving is closed.
	s.leavingOnce.Do(func() { close(s.leaving) })
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	close(s.done)
	close(s.ch)
}

// New returns a new host-process executor with the given ID. An empty id
// defaults to DefaultID.
func New(id string) *Executor {
	if strings.TrimSpace(id) == "" {
		id = DefaultID
	}
	return &Executor{
		id:          id,
		handles:     make(map[string]*record),
		leases:      executor.NewLeaseIndex(),
		revocations: executor.NewRevocationLog(),
	}
}

var (
	sharedOnce sync.Once
	shared     *Executor
)

// Shared returns the process-wide singleton host executor.
func Shared() *Executor {
	sharedOnce.Do(func() { shared = New(DefaultID) })
	return shared
}

// Ensure idempotently registers the singleton host executor into reg,
// which may be nil to mean executor.DefaultRegistry. Safe to call from
// several entry points (CLI bootstrap, UI server construction, tests).
func Ensure(reg *executor.Registry) error {
	if reg == nil {
		reg = executor.DefaultRegistry
	}
	return reg.Ensure(Shared())
}

// ID implements executor.Executor.
func (e *Executor) ID() string { return e.id }

// Kind implements executor.Executor.
func (e *Executor) Kind() string { return executor.KindLocalProcess }

// Capabilities implements executor.Executor. Note SupportsResourceLimits is
// false: this driver cannot enforce CPU/memory caps, and Start rejects Specs
// that request them rather than silently ignoring the request.
//
// SupportsWorkspaceProvisioning is false for a different reason, and it is an
// answer rather than a gap: this driver forks in the operator's own working
// directory, so the tree is already there. See Start.
func (e *Executor) Capabilities() executor.Capabilities {
	return executor.Capabilities{
		Isolation:              executor.IsolationNone,
		SupportsStream:         true,
		SupportsSignal:         true,
		SupportsResourceLimits: false,
		SharesHostFilesystem:   true,
		NetworkEgress:          true,
		// The other projects a run may read (Task 20501) are read where they
		// are. The host sandbox grants them read-only; a workload outside it
		// reaches every file the hub's user can, which the hub says.
		ReadOnlyProjects: executor.ReadOnlyInPlace,
		// Stated explicitly rather than left to the zero value: a driver that
		// runs in the host's filesystem has already answered the workspace
		// question, and a reader should not have to infer that from an absence.
		SupportsWorkspaceProvisioning: false,
		// False, and here that is a statement about enforcement rather than
		// about plumbing. The workload is a plain process in the hub's own
		// namespaces, so every device node the hub user can open is already
		// open to it: there is nothing to expose, and nothing that could be
		// withheld. A device grant on this driver would be recorded and
		// unenforced, so the grant path says so out loud rather than letting a
		// "granted" badge imply a boundary that does not exist.
		SupportsDevices: false,
		// False for the same shape of reason: the process shares the hub's
		// network namespace, so confining its egress would mean filtering the
		// control plane's own traffic. A project that needs bounded egress
		// needs a sandbox, and placement says that instead of pretending.
		SupportsEgressScope: false,
		// This is the one driver whose workload opens the control plane's own
		// files, so it is the one the hub may materialise a lease for: the
		// tmpfs directory the broker writes is the directory the process
		// reads. Every isolating driver reports SecretFilesFromHostPath false
		// and is handed the bytes instead, which is why a sandboxed run leaves
		// no plaintext on the hub at all.
		SupportsSecretFiles:     true,
		SecretFilesFromHostPath: true,
		Platform:                runtime.GOOS,
		Arch:                    runtime.GOARCH,
	}
}

// HealthCheck verifies the host can still hand out the file descriptors a
// Start needs. File-descriptor exhaustion is the realistic failure mode for
// a long-running control plane, and it manifests as os.Pipe failing.
func (e *Executor) HealthCheck(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("localprocess: host cannot allocate pipes: %w", err)
	}
	_ = r.Close()
	_ = w.Close()
	return nil
}

// Start forks the workload described by spec and returns its handle. The
// child outlives ctx: ctx only bounds the act of starting.
func (e *Executor) Start(ctx context.Context, spec executor.Spec) (executor.Handle, error) {
	return e.start(ctx, spec, nil)
}

// StartCollected implements executor.Collector: Start, with a lossless
// consumer subscribed before the workload's first byte is read, so neither a
// late subscription (the replay backlog keeps only its last
// replayBufferBytes) nor a consumer that falls behind costs it a chunk (Task
// 20481). It is unsubscribed when consumer is cancelled.
func (e *Executor) StartCollected(ctx context.Context, spec executor.Spec, consumer context.Context) (executor.Handle, <-chan executor.LogLine, error) {
	if consumer == nil {
		consumer = context.Background()
	}
	sub := newSubscriber(true)
	h, err := e.start(ctx, spec, sub)
	if err != nil {
		return h, nil, err
	}
	rec, err := e.lookup(h.ID)
	if err != nil {
		// Started, and pruned already: what the record held is gone with it.
		sub.close()
		return h, sub.ch, nil
	}
	go func() {
		select {
		case <-consumer.Done():
			rec.removeSubscriber(sub)
		case <-sub.done:
		}
	}()
	return h, sub.ch, nil
}

// start is Start, with collector subscribed before the output pump runs when
// it is not nil.
func (e *Executor) start(ctx context.Context, spec executor.Spec, collector *subscriber) (executor.Handle, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return executor.Handle{}, err
		}
	}
	// Strict no-host-execution mode (Task 20160). Registry.Resolve already
	// refuses to hand this driver out when the policy is off, and produces a
	// better message because it knows the project and the alternatives. This
	// check is the backstop for the other path: a caller holding a direct
	// *localprocess.Executor reference — Shared(), a test, a future
	// code path that skips Resolve — must not be able to fork on the host
	// just because it never asked the registry.
	if !executor.HostExecutionAllowed() {
		return executor.Handle{}, &executor.HostExecutionDeniedError{
			ExecutorID:   e.id,
			ProjectPath:  spec.WorkDir,
			Alternatives: executor.IsolatedIDs(),
		}
	}
	if err := spec.Validate(); err != nil {
		return executor.Handle{}, err
	}
	if spec.EgressRules != nil {
		// Fail closed, for the reason the resource limits below are refused: a
		// host process shares the host's network namespace, so there is no
		// bridge of its own to install firewall rules on, and starting it would
		// leave the dashboard showing a firewall the workload is not under
		// (Task 20363). The dispatch step refuses this first; this is the
		// backstop for a caller holding the driver directly.
		return executor.Handle{}, fmt.Errorf("%w: localprocess executor %q runs payloads in the host's own "+
			"network namespace and cannot confine one to firewall rules; bind the project to a container "+
			"executor, or clear the rules", executor.ErrUnsupported, e.id)
	}
	if !spec.ResourceLimits.IsZero() {
		// Fail closed. A caller that asked for a 512 MB cap and silently
		// received none would believe it had a guarantee it does not have.
		return executor.Handle{}, fmt.Errorf(
			"%w: the %s executor cannot enforce resource limits — bind this project to a container or remote executor",
			executor.ErrUnsupported, executor.KindLocalProcess)
	}
	// Bind semantics are this driver's answer to the workspace question, not a
	// missing feature.
	//
	// The child is forked with cmd.Dir = spec.WorkDir on the machine that holds
	// it, so the tree is present before the process exists — which is why
	// WorkspaceBind, WorkspaceNone and the unspecified zero value all pass
	// through untouched; none of them asks this driver for anything.
	//
	// WorkspaceGit is the one that cannot be honoured, and honouring it would be
	// worse than refusing: the clone target is the operator's own checkout, on
	// the machine they are sitting at, and `git init` plus a detached checkout
	// over it would discard uncommitted work that nothing in cloop can restore.
	if spec.Workspace.Kind == executor.WorkspaceGit {
		return executor.Handle{}, fmt.Errorf(
			"%w: the %s executor runs in the host's own filesystem, so the source tree is already "+
				"at %s and cloning into it would overwrite the operator's checkout; "+
				"use a bind workspace here, or dispatch a git workspace to a Kubernetes or remote "+
				"executor, which provision into a directory of their own",
			executor.ErrUnsupported, executor.KindLocalProcess, spec.WorkDir)
	}
	if spec.WorkDir != "" {
		info, err := os.Stat(spec.WorkDir)
		if err != nil {
			return executor.Handle{}, fmt.Errorf("%w: work_dir %q: %w", executor.ErrInvalidSpec, spec.WorkDir, err)
		}
		if !info.IsDir() {
			return executor.Handle{}, fmt.Errorf("%w: work_dir %q is not a directory", executor.ErrInvalidSpec, spec.WorkDir)
		}
		// Before the fork: a project directory that contains the control
		// plane is never a harness's working directory (Task 20418). A
		// feature is judged as its project.
		e.mu.Lock()
		cp := e.controlPlaneDir
		e.mu.Unlock()
		if err := projectconfine.Backstop(cp, executor.PolicyProjectPath(spec.WorkDir)); err != nil {
			return executor.Handle{}, fmt.Errorf("%w: %w", executor.ErrInvalidSpec, err)
		}
	}

	// Merge stdout and stderr into one pipe: the live-log panel renders a
	// single interleaved stream, and splitting them here would reorder
	// output relative to what a terminal user sees.
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		return executor.Handle{}, fmt.Errorf("localprocess: create output pipe: %w", err)
	}

	// The hub's CA for its git proxy's URL (Task 20409): a file in a private
	// directory of this run's own, named by http.<url>.sslCAInfo — never
	// GIT_SSL_CAINFO, which would replace the trust store every other host is
	// verified against.
	env, gitCADir, err := withGitCA(spec)
	if err != nil {
		_ = pipeR.Close()
		_ = pipeW.Close()
		return executor.Handle{}, err
	}
	// The egress proxy's trust (Task 20541), in a private directory of the
	// run's own as the CA above is; after it, since Node's bundle there
	// supersedes and includes the CA's NODE_EXTRA_CA_CERTS.
	env, egressTrustDir, err := withEgressTrust(spec, env)
	if err != nil {
		_ = pipeR.Close()
		_ = pipeW.Close()
		removeGitCA(gitCADir)
		return executor.Handle{}, err
	}

	cmd := exec.Command(spec.Argv[0], spec.Argv[1:]...) //nolint:gosec // argv is caller-supplied, never shell-interpreted
	cmd.Dir = spec.WorkDir
	if spec.Env != nil {
		cmd.Env = withRunnableEnv(env, spec.WorkDir)
	} else if env != nil {
		// Inherited plus the CA's configuration: no PATH or HOME floor, which
		// is for an explicit environment, not an inherited one.
		cmd.Env = env
	} else {
		cmd.Env = os.Environ()
	}
	// The hub's own credentials — the root key every stored secret is sealed
	// under, the static admin token — are in the environment it was started
	// with, and nothing a workload does needs them (Task 20480). Taken out of
	// every workload, sandboxed or not, unless a lease delivered a variable of
	// the same name, which is the workload's.
	cmd.Env = hostsandbox.WithoutHubCredentials(cmd.Env, leaseEnvKeys(spec))
	cmd.Stdout = pipeW
	cmd.Stderr = pipeW

	// The person's sandbox (Task 20480), last, because it starts from the
	// environment and the files everything above prepared.
	var sandboxDir string
	if spec.HostSandbox != nil {
		if sandboxDir, err = sandboxCommand(cmd, spec, gitCADir, egressTrustDir); err != nil {
			_ = pipeR.Close()
			_ = pipeW.Close()
			removeGitCA(gitCADir)
			removeEgressTrust(egressTrustDir)
			return executor.Handle{}, err
		}
	} else if e.wantsRestrictedPayloads() {
		// Outside the sandbox, no_new_privs and no user namespaces (Task
		// 20554). Refused rather than started without them: the agent asked
		// because its own unit no longer gives them.
		if err := hostsandbox.WithRestrictions(cmd); err != nil {
			_ = pipeR.Close()
			_ = pipeW.Close()
			removeGitCA(gitCADir)
			removeEgressTrust(egressTrustDir)
			return executor.Handle{}, fmt.Errorf("localprocess: start %q with no_new_privs and no user namespaces: %w",
				spec.Argv[0], err)
		}
	}

	if err := cmd.Start(); err != nil {
		_ = pipeR.Close()
		_ = pipeW.Close()
		removeGitCA(gitCADir)
		removeEgressTrust(egressTrustDir)
		removeSandboxDir(sandboxDir)
		if spec.HostSandbox != nil {
			if errors.Is(err, syscall.EPERM) && hostsandbox.UsesNamespaces() {
				// A hub running as root that may not create namespaces: in an
				// unprivileged container, most often.
				return executor.Handle{}, fmt.Errorf("%w: localprocess: this hub runs as root, and the host sandbox "+
					"needs private mount, PID and IPC namespaces it is not allowed to create (%v); run the hub "+
					"as a non-root user, or bind people's projects to container executors",
					executor.ErrUnsupported, err)
			}
			return executor.Handle{}, fmt.Errorf("localprocess: start %q in the host sandbox: %w", spec.Argv[0], err)
		}
		return executor.Handle{}, fmt.Errorf("localprocess: start %q: %w", spec.Argv[0], err)
	}
	// The parent never writes to the pipe; closing its end is what makes the
	// reader see EOF once the child (and anything that inherited the fd)
	// exits.
	_ = pipeW.Close()

	rec := &record{
		id:          newHandleID(),
		pid:         cmd.Process.Pid,
		spec:        spec,
		startedAt:   time.Now(),
		cmd:         cmd,
		state:       executor.StateRunning,
		subscribers: make(map[*subscriber]struct{}),
		redactor:    spec.Redactor(),
		gitCADir:    gitCADir,
		trustDir:    egressTrustDir,
		sandboxDir:  sandboxDir,
	}
	if collector != nil {
		// Before the pump exists, so it is handed the first chunk.
		rec.subscribers[collector] = struct{}{}
	}

	e.mu.Lock()
	e.handles[rec.id] = rec
	e.pruneLocked()
	store := e.store
	e.mu.Unlock()

	// Bound immediately after the handle is reachable, so the window in which
	// a revocation could miss this process is closed before anything slow
	// happens. The reverse order would leave a workload holding a credential
	// that HoldsLease reports as absent.
	e.leases.Bind(rec.id, spec.Secrets)

	// Capture the pid's identity *before* the pump goroutine exists, and this
	// ordering is the correctness argument for the whole rehydration path.
	//
	// The pump is what calls cmd.Wait(), and reaping is what releases the pid
	// back to the kernel's allocator. Until then the child is at worst a zombie
	// whose /proc entry — including the starttime we are reading — is fully
	// present and provably belongs to *this* workload. Reading it after the
	// pump had started would introduce a window in which a fast-exiting child
	// is reaped, its pid handed to something else, and this driver persists a
	// stranger's start time as the token that authorises signalling it.
	//
	// A failure here is not a failed start. It costs this handle the ability to
	// survive a restart, which is exactly the behaviour that existed before the
	// row did, and reporting a running workload as failed over an unreadable
	// procfs would be a far larger regression than the one it guards.
	ident, _, identErr := probeProcess(rec.pid)
	if identErr != nil {
		warnNoIdentityOnce.Do(func() {
			fmt.Fprintf(os.Stderr, "localprocess: a workload this process leaves running on this host cannot "+
				"be recognised by the one started after it, because its process identity cannot be read (first "+
				"seen on handle %s, pid %d): %v\n", rec.id, rec.pid, identErr)
		})
	}

	// Persist identity after the map insert, never before. The two orders differ
	// only in what a crash between them leaves behind, and the asymmetry is
	// decisive: this one can lose a row for a process that is running, which
	// degrades to the pre-Task-20191 behaviour. The other would leave a row for a
	// process that was never forked, whose pid the next boot would adopt, verify
	// against a stranger's start time, and — because the identity would not
	// match — report to a caller as a failed run that never ran.
	//
	// It happens here rather than in the pump because the caller holds a Handle
	// the moment Start returns and is entitled to assume that handle outlives
	// this process. RecordHandle never fails the start: see its doc for why a
	// locked database must not become a spurious task failure.
	// Armed before the row is written so the persisted deadline is the one
	// actually in force, and as an absolute instant so a restart resumes the
	// remaining time rather than restarting the clock.
	var deadline time.Time
	if d := spec.Timeout(); d > 0 {
		deadline = rec.startedAt.Add(d)
		e.armKillTimer(rec, d, fmt.Sprintf("timeout after %s", d))
	}

	executor.RecordHandle(store, executor.HandleRecord{
		HandleID:   rec.id,
		ExecutorID: e.id,
		Driver:     executor.KindLocalProcess,
		// The pid as decimal. It is the only handle the operating system will
		// answer for a process, and everything reattachment does is built on it —
		// which is also why it is never trusted on its own; see Meta.
		ExternalID:  strconv.Itoa(rec.pid),
		ProjectPath: spec.WorkDir,
		TaskID:      taskIDFromLabels(spec.Labels),
		PID:         rec.pid,
		StartedAt:   rec.startedAt,
		Deadline:    deadline,
		// The boot id and start time that turn the pid above from a recycled
		// integer into an identity. Nil when they could not be read, in which
		// case the row is still written — a sweep can still see that a workload
		// exists — but adoption will decline it rather than guess. And the run
		// id, so the workload is found by it if this process dies before the
		// hub records the run (Task 20419).
		Meta: withSandboxDir(executor.WithRunID(ident.meta(), spec), sandboxDir),
		// The lease attribution recorded above in e.leases.Bind, persisted so
		// a revocation arriving after a hub restart can rebuild that index and
		// still reach this process. Names and paths only — the credential
		// values are in Spec.Env, which is deliberately not stored.
		Secrets:         spec.Secrets,
		SecretsRecorded: true,
	})

	go e.pump(rec, pipeR)

	return executor.Handle{
		ID:         rec.id,
		ExecutorID: e.id,
		PID:        rec.pid,
		StartedAt:  rec.startedAt,
	}, nil
}

// pump drains the child's output pipe, fans chunks out to subscribers, reaps
// the process, and finally closes every subscriber channel.
//
// The close happens strictly *after* cmd.Wait() so that a consumer which
// observes the channel closing can immediately read a terminal Status —
// executor.Run depends on that ordering.
func (e *Executor) pump(rec *record, pipeR *os.File) {
	defer func() {
		if r := recover(); r != nil {
			// A panic here would silently strand the handle in "running"
			// forever and leak the subscriber channels.
			fmt.Fprintf(os.Stderr, "localprocess: output pump panic recovered (handle %s): %v\n", rec.id, r)
			e.finish(rec, executor.StateFailed, -1, fmt.Sprintf("output pump panic: %v", r))
		}
	}()

	buf := make([]byte, readChunkSize)
	for {
		n, readErr := pipeR.Read(buf)
		if n > 0 {
			rec.emit(string(buf[:n]))
		}
		if readErr != nil {
			break
		}
	}
	_ = pipeR.Close()

	waitErr := rec.cmd.Wait()

	exitCode := 0
	state := executor.StateExited
	errMsg := ""
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
			// ExitCode() is -1 when the process was terminated by a signal.
			if exitCode == -1 {
				state = executor.StateKilled
				// Record the kernel's account of the death — exec.ExitError
				// renders it as e.g. "signal: killed". For a kill cloop
				// requested this is redundant (finish prefers the reason the
				// requester gave), so what survives here is precisely the
				// case with no requester: something outside cloop terminated
				// the workload, which on a busy host is usually the OOM
				// killer. Callers reconciling a run that vanished have no
				// other evidence of that.
				errMsg = exitErr.Error()
			}
		} else {
			// Wait itself failed (I/O error, already reaped): we no longer
			// know what happened to the child.
			state = executor.StateFailed
			exitCode = -1
			errMsg = waitErr.Error()
		}
	}
	e.finish(rec, state, exitCode, errMsg)
}

// Signal implements executor.Executor. Signalling a finished handle is a
// no-op success: the caller wanted it stopped and it is stopped.
func (e *Executor) Signal(ctx context.Context, handleID string, sig executor.Signal) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if !sig.Valid() {
		return fmt.Errorf("%w: %q", executor.ErrInvalidSignal, sig)
	}
	rec, err := e.lookup(handleID)
	if err != nil {
		return err
	}
	rec.mu.Lock()
	running := rec.state == executor.StateRunning || rec.state == executor.StatePending
	pid := rec.pid
	adopted := rec.adopted
	rec.mu.Unlock()
	if !running {
		return nil
	}
	// Re-prove the pid before delivering anything to an adopted handle.
	//
	// Verifying once at adoption is not enough, and the gap is not theoretical:
	// an adopted process can exit at any moment, its pid can be reused
	// immediately, and the watcher only notices at its next poll. A Stop pressed
	// inside that window would deliver SIGKILL to whatever inherited the number
	// — a database, an ssh session, the operator's own shell. Checking here
	// narrows the exposure to the microseconds between this read and the
	// os.FindProcess below, and on Linux 5.3+ even that half is covered by the
	// kernel: os.FindProcess opens a pidfd, so the signal lands on the process
	// that held the pid when the descriptor was opened rather than on whoever
	// holds it when the signal is sent. Closing the remaining sliver entirely
	// needs a pidfd held from verification time, which needs a dependency this
	// module does not have — see rehydrate.go's adoptPollInterval.
	//
	// A failure is not reported as a signal error. The caller asked for the
	// workload to stop, and the workload is not running: that request is
	// satisfied. What it does mean is that the handle is finished and its row
	// dropped, so the next Status says why instead of claiming it is still up.
	if adopted != nil {
		if err := adopted.verify(pid); err != nil {
			rec.awaitOutput()
			msg := watchFailureMessage(pid, err)
			rec.emit("[cloop] " + msg + "\n")
			e.finish(rec, executor.StateFailed, -1, msg)
			return nil
		}
	}
	if sig == executor.SignalKill {
		// Record the intent before delivering it so a Status read that
		// races the reaper reports "killed" rather than a bare exit.
		rec.markKilled("killed by signal request")
	}
	if err := signalProcess(pid, sig); err != nil {
		return fmt.Errorf("localprocess: signal %s to pid %d: %w", sig, pid, err)
	}
	return nil
}

// Status implements executor.Executor.
func (e *Executor) Status(ctx context.Context, handleID string) (executor.Status, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return executor.Status{}, err
		}
	}
	rec, err := e.lookup(handleID)
	if err != nil {
		return executor.Status{}, err
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return executor.Status{
		HandleID:   rec.id,
		ExecutorID: e.id,
		State:      rec.state,
		PID:        rec.pid,
		ExitCode:   rec.exitCode,
		StartedAt:  rec.startedAt,
		FinishedAt: rec.finishedAt,
		Error:      rec.errMsg,
	}, nil
}

// HandleStatuses implements executor.Lister: a snapshot of every retained handle,
// running or recently finished. The Executors panel derives its "current
// load" column from this.
func (e *Executor) HandleStatuses(ctx context.Context) ([]executor.Status, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	e.mu.Lock()
	recs := make([]*record, 0, len(e.handles))
	for _, rec := range e.handles {
		recs = append(recs, rec)
	}
	e.mu.Unlock()

	// Per-record locks are taken outside e.mu: the pump goroutine holds a
	// record lock while it appends output, and grabbing e.mu underneath it
	// would invert the driver's lock order.
	out := make([]executor.Status, 0, len(recs))
	for _, rec := range recs {
		rec.mu.Lock()
		out = append(out, executor.Status{
			HandleID:   rec.id,
			ExecutorID: e.id,
			State:      rec.state,
			PID:        rec.pid,
			ExitCode:   rec.exitCode,
			StartedAt:  rec.startedAt,
			FinishedAt: rec.finishedAt,
			Error:      rec.errMsg,
		})
		rec.mu.Unlock()
	}
	return out, nil
}

// Stream implements executor.Executor. The returned channel first replays
// the bounded output backlog produced since Start, then delivers live
// chunks, then closes when the workload has finished and been reaped.
//
// Cancelling ctx unsubscribes this consumer only; the workload and any other
// consumers are unaffected.
func (e *Executor) Stream(ctx context.Context, handleID string) (<-chan executor.LogLine, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rec, err := e.lookup(handleID)
	if err != nil {
		return nil, err
	}

	if rec.adopted != nil {
		// Whoever asks for the stream of a workload an earlier control plane
		// started is the one that follows it from here on (output.go).
		e.followOutput(rec)
	}

	sub := newSubscriber(false)

	rec.mu.Lock()
	// Replay under the lock so a chunk emitted concurrently cannot slip
	// between the backlog copy and the subscription (which would deliver it
	// out of order or not at all).
	for _, line := range rec.replay {
		sub.send(line)
	}
	alreadyDone := rec.closed
	if !alreadyDone {
		rec.subscribers[sub] = struct{}{}
	}
	rec.mu.Unlock()

	if alreadyDone {
		// Workload already finished: deliver the backlog and close.
		sub.close()
		return sub.ch, nil
	}

	// Watch ctx so an abandoned consumer is unsubscribed. The goroutine is
	// bounded by whichever comes first: ctx cancellation or the workload
	// finishing (which closes sub.closed).
	go func() {
		select {
		case <-ctx.Done():
			rec.removeSubscriber(sub)
		case <-sub.done:
		}
	}()

	return sub.ch, nil
}

// Handles returns the IDs of every handle this executor still knows about,
// newest first. Used for diagnostics and by tests.
func (e *Executor) Handles() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	recs := make([]*record, 0, len(e.handles))
	for _, rec := range e.handles {
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].startedAt.After(recs[j].startedAt) })
	out := make([]string, 0, len(recs))
	for _, rec := range recs {
		out = append(out, rec.id)
	}
	return out
}

// lookup resolves a handle ID to its record.
func (e *Executor) lookup(handleID string) (*record, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, ok := e.handles[handleID]
	if !ok {
		return nil, fmt.Errorf("%w: %q", executor.ErrHandleNotFound, handleID)
	}
	return rec, nil
}

// pruneLocked drops the oldest finished handles once the retention cap is
// exceeded. Running handles are never pruned. Caller holds e.mu.
func (e *Executor) pruneLocked() {
	if len(e.handles) <= maxRetainedHandles {
		return
	}
	type aged struct {
		id string
		at time.Time
	}
	var finished []aged
	for id, rec := range e.handles {
		rec.mu.Lock()
		done := rec.state.Terminal()
		at := rec.finishedAt
		rec.mu.Unlock()
		if done {
			finished = append(finished, aged{id: id, at: at})
		}
	}
	sort.Slice(finished, func(i, j int) bool { return finished[i].at.Before(finished[j].at) })
	for _, f := range finished {
		if len(e.handles) <= maxRetainedHandles {
			return
		}
		delete(e.handles, f.id)
	}
}

// emit fans one output chunk out to every subscriber and appends it to the
// bounded replay backlog.
//
// It is also where this driver's leased credentials stop being reproducible.
// Every path the output takes — the live-log room, the replay backlog a late
// subscriber reads, the buffer executor.Run persists as an artifact — starts
// here, so filtering at any one of them would leave the others.
func (r *record) emit(text string) {
	if text == "" {
		return
	}
	r.mu.Lock()
	if r.redactor != nil {
		text = r.redactor.String(r.pending + text)
		// Withhold only a tail that could genuinely begin a known secret, so
		// a credential split across two pipe reads is still matched while
		// ordinary output keeps reaching the panel immediately.
		if hold := r.redactor.Holdback(text); hold > 0 {
			r.pending = text[len(text)-hold:]
			text = text[:len(text)-hold]
		} else {
			r.pending = ""
		}
		if text == "" {
			r.mu.Unlock()
			return
		}
	}
	r.publishLocked(text)
}

// addRedactions extends the record's redaction to values from the next chunk
// on, keeping what it already scrubs (Task 20375).
func (r *record) addRedactions(values ...string) {
	if r == nil || len(values) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.redactor = r.redactor.With(values...)
}

// emitRaw publishes text without passing it through the redactor, for the one
// caller that has already scrubbed it: finish, flushing the held-back tail.
// Routing that tail back through emit would re-run the holdback and withhold
// it again, which is to say drop it.
func (r *record) emitRaw(text string) {
	if text == "" {
		return
	}
	r.mu.Lock()
	r.publishLocked(text)
}

// publishLocked numbers text, appends it to the bounded replay backlog and
// hands it to every live subscriber. Called with r.mu held; returns with it
// released, because the sends must not happen under the record lock.
func (r *record) publishLocked(text string) {
	r.seq++
	line := executor.LogLine{
		HandleID: r.id,
		Stream:   executor.StreamCombined,
		Text:     text,
		Time:     time.Now(),
		Seq:      r.seq,
	}
	r.replay = append(r.replay, line)
	r.replayBytes += len(text)
	for r.replayBytes > replayBufferBytes && len(r.replay) > 1 {
		r.replayBytes -= len(r.replay[0].Text)
		r.replay = r.replay[1:]
	}
	subs := make([]*subscriber, 0, len(r.subscribers))
	for sub := range r.subscribers {
		subs = append(subs, sub)
	}
	r.mu.Unlock()

	// Sent outside r.mu so a slow consumer cannot serialize the pump against
	// Stream/Status; sub.send does its own locking against a concurrent
	// close.
	for _, sub := range subs {
		sub.send(line)
	}
}

// removeSubscriber unsubscribes and closes sub. Idempotent.
func (r *record) removeSubscriber(sub *subscriber) {
	r.mu.Lock()
	delete(r.subscribers, sub)
	r.mu.Unlock()
	sub.close()
}

// armKillTimer schedules a SIGKILL after d and records reason as the cause.
//
// Shared by Start and by adoption (see rehydrate.go) so a timeout resumed
// across a restart is enforced by exactly the same mechanism as the one it
// interrupted. A non-positive d fires immediately, which is what an adopted
// workload whose deadline passed while the control plane was down deserves:
// the timeout expired, and nobody having been there to enforce it is not a
// reprieve.
//
// It signals rec.pid rather than the *exec.Cmd because an adopted record has
// no Cmd. For an adopted record that pid is safe only because adopt verified
// the process's identity before arming this — see rehydrate.go, where the same
// reasoning keeps Signal from reaching a stranger that inherited the number.
func (e *Executor) armKillTimer(rec *record, d time.Duration, reason string) {
	if d < 0 {
		d = 0
	}
	timer := time.AfterFunc(d, func() {
		rec.markKilled(reason)
		_ = signalProcess(rec.pid, executor.SignalKill)
	})
	// Under rec.mu because finish reads the field to stop the timer, and it
	// can run concurrently once the pump or the adoption watcher is up.
	rec.mu.Lock()
	rec.killTimer = timer
	rec.mu.Unlock()
}

// markKilled records that termination was requested, so the final Status
// reports StateKilled instead of a plain non-zero exit. It does not itself
// deliver a signal.
func (r *record) markKilled(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Terminal() {
		return
	}
	r.state = executor.StateKilled
	if r.errMsg == "" {
		r.errMsg = reason
	}
}

// finished reports whether the record has already reached its terminal state.
// Used by the adopted-process watcher to stop polling a handle that Signal has
// already retired.
func (r *record) finished() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

// finish records the terminal state, drops the handle's durable row, and
// releases every subscriber. Called at most once per record — from the output
// pump for a forked workload, from the watcher or Signal for an adopted one.
//
// It hangs off the Executor rather than the record so it can reach the handle
// store, matching the container and Kubernetes drivers, where e.finish exists
// for the same reason.
func (e *Executor) finish(rec *record, state executor.State, exitCode int, errMsg string) {
	// Release whatever the redactor was still holding back, before the record
	// is marked closed and emit turns into a no-op. A workload whose final
	// bytes happened to look like the start of a credential must not lose
	// them: the tail of the output is where the error message is.
	rec.mu.Lock()
	set := rec.redactor
	tail := rec.pending
	rec.pending = ""
	alreadyClosed := rec.closed
	rec.mu.Unlock()
	if set != nil && tail != "" && !alreadyClosed {
		rec.emitRaw(set.String(tail))
	}

	rec.mu.Lock()
	if rec.closed {
		rec.mu.Unlock()
		return
	}
	rec.closed = true
	// A kill we requested wins over the exit status the kernel reports,
	// which would otherwise look like an ordinary signal death.
	if rec.state == executor.StateKilled {
		if state == executor.StateExited {
			state = executor.StateKilled
		}
		// ...and so does the reason we gave for it. "Stopped by request" and
		// "deadline exceeded" explain a death that "signal: killed" only
		// describes, and the difference is load-bearing downstream: a run
		// that reports the bare kernel account is one nothing in cloop asked
		// to die, which is how an OOM kill is told apart from a stop.
		if state == executor.StateKilled && rec.errMsg != "" {
			errMsg = rec.errMsg
		}
	}
	rec.state = state
	rec.exitCode = exitCode
	rec.finishedAt = time.Now()
	if errMsg != "" {
		rec.errMsg = errMsg
	}
	final := rec.state
	// Stopping the timeout timer belongs here rather than in the output pump,
	// and for an adopted record it is a safety requirement rather than tidiness.
	// An adopted record finishes through the watcher, which never touches the
	// pump — so a timer left armed would fire after the process had exited and
	// deliver SIGKILL to rec.pid, a number the kernel may by then have handed
	// to something else entirely. That is the recycled-pid kill that adopt's
	// whole identity check exists to make impossible, arriving by the back door.
	timer := rec.killTimer
	rec.killTimer = nil
	output := rec.output
	subs := make([]*subscriber, 0, len(rec.subscribers))
	for sub := range rec.subscribers {
		subs = append(subs, sub)
	}
	rec.subscribers = make(map[*subscriber]struct{})
	rec.mu.Unlock()

	if timer != nil {
		timer.Stop()
	}
	if output != nil {
		// Read to its end already, unless the watcher failed.
		_ = output.pipe.Close()
	}

	// The workload is over, so its durable identity has nobody left to serve —
	// nothing can reattach to a process that has exited. Dropping the row here
	// is also what stops a handle whose pid turned out to be recycled from
	// being re-adopted and re-failed on every subsequent boot.
	//
	// Gated on a terminal state, and the gate is the point rather than a
	// formality. Every call today passes a terminal state, but the moment this
	// driver grows a Close() that retires live handles as StateUnknown while
	// deliberately leaving their processes running — which is what a graceful
	// control-plane shutdown is — an ungated delete would erase the identity of
	// every workload in flight at precisely the moment rehydration exists to
	// serve, and the next boot would come up with an empty map and a host full
	// of orphaned children. The Kubernetes driver hit exactly that; the gate is
	// how it stopped hitting it.
	//
	// It sits after the rec.closed guard so a double finish writes once, and
	// outside rec.mu because handleStore() takes e.mu and the lock order in this
	// driver is e.mu before rec.mu (see pruneLocked).
	if final.Terminal() {
		removeGitCA(rec.gitCADir)
		removeEgressTrust(rec.trustDir)
		removeSandboxDir(rec.sandboxDir)
		executor.ForgetHandle(e.handleStore(), rec.id)
		// And the lease attribution with it: the process is gone, so this
		// handle must stop answering HoldsLease. Leaving it bound would make
		// the Secrets panel show a finished run as a live holder, and send
		// every later revocation chasing a pid that no longer exists.
		e.leases.Release(rec.id)
	}

	for _, sub := range subs {
		sub.close()
	}
}

// signalProcess maps a driver-independent signal onto a POSIX signal and
// delivers it to pid. Delivering to an already-exited process reports
// os.ErrProcessDone / ESRCH, which callers treat as success.
func signalProcess(pid int, sig executor.Signal) error {
	if pid <= 0 {
		return fmt.Errorf("localprocess: refusing to signal pid %d", pid)
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	var osSig os.Signal
	switch sig {
	case executor.SignalInterrupt:
		osSig = syscall.SIGINT
	case executor.SignalTerminate:
		osSig = syscall.SIGTERM
	case executor.SignalKill:
		osSig = syscall.SIGKILL
	default:
		return fmt.Errorf("%w: %q", executor.ErrInvalidSignal, sig)
	}
	if err := proc.Signal(osSig); err != nil {
		if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
	return nil
}

// newHandleID returns a collision-resistant handle ID. Random rather than
// sequential so IDs stay unique across control-plane restarts, which
// matters once handles are persisted alongside remote executors.
func newHandleID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is catastrophic and essentially impossible;
		// fall back to a time-derived ID rather than panicking a UI server.
		return fmt.Sprintf("h-%d", time.Now().UnixNano())
	}
	return "h-" + hex.EncodeToString(b[:])
}

// DefaultPath is the PATH a workload gets when its Spec named none. The
// entries are the ones a POSIX system puts there; nothing about this machine's
// own configuration is copied in, because the point is to name programs that
// exist rather than to share the parent's environment.
//
// Exported for the remote agent, which floors a host-mode payload's PATH itself
// (it has harness directories to add) and falls back to this same list.
const DefaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// withRunnableEnv returns env with the two variables a process needs in order
// to run anything at all, added only where env did not already say.
//
// # Why this is not the caller's job
//
// A nil Spec.Env means "inherit", and that case is untouched. This is about a
// Spec that carries an *explicit* environment, which on an isolating executor
// is exactly what a leased credential produces: pkg/ui's applyLease composes
// the leased variables over a nil base, deliberately, so that a sandbox is not
// handed the hub's whole environment — CLOOP_SECRET_KEY included.
//
// That reasoning is sound and its comment states the assumption it rests on:
// the leased material is "layered on the image's own environment". For a
// container that is true — `docker run --env NAME=v` adds to what the image
// declares. For this driver it is not, because cmd.Env *replaces*. So a remote
// agent told to run payloads on its host would start them with nothing but the
// lease's own variables: no PATH, and therefore no program resolvable by name.
//
// The symptom was a post-task hook failing with `exec: "sh": executable file
// not found in $PATH` on a device where /bin/sh plainly exists — and only for
// projects that held a grant, because a project without one has a nil Env and
// inherits. Anything the harness shells out to would have failed the same way.
//
// HOME is here for the same reason and one more: git refuses to write a commit
// without somewhere to look for a config, and the workload's own directory is
// the answer that needs no decision from an operator.
func withRunnableEnv(env []string, workDir string) []string {
	hasPath, hasHome := false, false
	for _, kv := range env {
		switch {
		case strings.HasPrefix(kv, "PATH="):
			hasPath = true
		case strings.HasPrefix(kv, "HOME="):
			hasHome = true
		}
	}
	if hasPath && (hasHome || workDir == "") {
		return env
	}
	// A fresh slice: env belongs to the Spec, which the caller may still hold
	// and which executorstore persists.
	out := make([]string, 0, len(env)+2)
	if !hasPath {
		out = append(out, "PATH="+DefaultPath)
	}
	if !hasHome && workDir != "" {
		out = append(out, "HOME="+workDir)
	}
	// The Spec's own values come last so that an explicit PATH or HOME in it
	// wins over these, which are only ever a floor.
	return append(out, env...)
}
