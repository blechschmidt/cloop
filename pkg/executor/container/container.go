// Package container implements the executor.Executor interface on top of the
// Docker/Podman command line, running each workload in a resource- and
// network-isolated sandbox.
//
// It exists because pkg/executor/localprocess — the driver cloop ships with
// by default — offers no isolation at all: a task runs as the control-plane
// user, sees the whole host filesystem, and can reach anything on the
// network. That is defensible on a laptop and indefensible for a hosted
// deployment where the agent executes model-authored code on someone else's
// behalf.
//
// # What the sandbox actually guarantees
//
// Every container is started with:
//
//   - only the project directory bind-mounted, at a fixed path
//     (ContainerWorkspace). Nothing else of the host is visible.
//   - a non-root UID derived from the project directory's owner, so files the
//     workload creates are owned correctly on the host and a container escape
//     lands on an unprivileged user. (Under rootless podman the same is
//     achieved with --userns=keep-id.)
//   - --network=none by default. Egress is opt-in per executor, and when it
//     is opted into it can be filtered at the IP layer — see Egress below.
//   - all Linux capabilities dropped and no-new-privileges set, so a setuid
//     binary inside the image cannot undo the UID choice.
//   - --cpus / --memory / --pids-limit from the Spec's ResourceLimits, with
//     swap pinned to the memory ceiling so paging cannot evade it.
//
// The exact command line is built by buildRunArgs in argv.go, which is pure
// and exhaustively unit-tested. That file is the security boundary; this one
// is lifecycle plumbing around it.
//
// # Egress
//
// It used to say here that this driver does not filter egress, and that
// per-destination policy belonged to somebody else. That was true and it was
// a hole: an operator who opted into a network got unrestricted outbound
// access, and the egress broker's allowlist bound only a workload that chose
// to honour $HTTP_PROXY. A harness opening a raw socket ignored all of it.
//
// firewall.go closes that. With executors.container.egress_filter enabled the
// executor provisions a network of its own and either makes it --internal —
// no route off the host, so the broker is the only way out — or installs an
// nftables ruleset on the sandbox bridge compiled by pkg/netfilter from the
// same authorisation the broker enforces. The filter is off by default,
// because switching it on under a running deployment would look like a
// network outage rather than a policy.
//
// What it still cannot do is enforce a hostname allowlist, because hostnames
// do not exist at layer 3; that compiles to "the public Internet on these
// ports" and the compiled policy carries a warning saying so. Preflight
// reports both the filter's presence and its scope.
//
// # What it deliberately does not do
//
// It does not pull images. Start passes --pull=never so a cold image cache
// fails immediately with an actionable error instead of turning a UI click
// into a multi-minute hang. Preflight tells the operator what to pull.
//
// # Secrets
//
// Provider API keys and brokered secrets arrive in Spec.Env and are forwarded
// with the bare `--env NAME` form, so the runtime reads each value from its
// own environment and no secret ever appears in the host process table.
// Nothing is baked into an image and nothing is written to the mounted
// workdir.
//
// One divergence from localprocess is deliberate: a nil Spec.Env means "no
// host environment at all" here, where os/exec semantics would mean "inherit
// everything". Forwarding the control plane's entire environment into a
// sandbox would hand the workload every credential the server holds, which
// is precisely what this driver exists to prevent. Callers pass what the
// workload needs, explicitly.
package container

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/internal/diskwatch"
	"github.com/blechschmidt/cloop/pkg/executor/internal/logbus"
	"github.com/blechschmidt/cloop/pkg/imagepolicy"
	"github.com/blechschmidt/cloop/pkg/netfilter"
	"github.com/blechschmidt/cloop/pkg/projectconfine"
)

// DefaultID is the executor ID used when none is configured.
const DefaultID = "container"

const (
	// readChunkSize matches the localprocess driver's pump buffer.
	readChunkSize = 4096

	// maxRetainedHandles caps how many finished handles stay queryable via
	// Status, so a long-lived control plane does not accumulate one record
	// per run forever.
	maxRetainedHandles = 256

	// shortCmdTimeout bounds the control-plane-side runtime calls (kill,
	// inspect, rm). These are local IPC; anything slower than this means the
	// runtime is wedged and waiting longer will not help.
	shortCmdTimeout = 30 * time.Second

	// defaultPIDsLimit bounds process creation when neither the Spec nor the
	// operator asked for a specific value. A fork bomb inside the sandbox
	// should exhaust its own PID budget, not the host's. 1024 is far above
	// what a build or test run needs.
	defaultPIDsLimit = 1024

	// DefaultOrphanGracePeriod protects a *running* container young enough
	// that it might belong to a dispatch still in flight. Only running
	// containers older than this are collected by ReapOrphans; exited ones are
	// collected immediately and ignore it entirely.
	//
	// The value is kubernetes.DefaultOrphanGracePeriod, deliberately: the
	// window it covers is the same window (a Start between creating the
	// workload and tracking it, or a peer control plane booting against the
	// same backend), and an operator who has reasoned about one driver's sweep
	// should not find the other one behaves differently. Ten minutes is far
	// wider than the millisecond-scale race it guards, which is the correct
	// direction to be wrong in: an orphan reaped ten minutes late costs CPU,
	// an orphan reaped ten milliseconds early costs somebody's run.
	DefaultOrphanGracePeriod = 10 * time.Minute
)

// Options configures a container executor instance.
//
// The zero value is usable: it auto-detects a runtime, uses DefaultImage,
// disables networking, and applies defaultPIDsLimit. Every field maps to an
// executors.container.* config key.
type Options struct {
	// ID is the executor's registry identifier. Empty means DefaultID.
	ID string
	// Runtime pins the container runtime ("podman" or "docker"). Empty
	// auto-detects, preferring rootless podman.
	Runtime string
	// OCIRuntime pins the low-level runtime that Runtime delegates to
	// ("kata", "kata-qemu", "crun", ...). Empty leaves the CLI's default,
	// which is what every deployment predating this field gets.
	//
	// A Kata name here is what makes this executor a VM sandbox rather than a
	// container one, and Capabilities says so. See ociruntime.go for why it
	// must be a registered name and never a path.
	OCIRuntime string
	// Image is the sandbox image reference. Empty means DefaultImage.
	Image string
	// CPUs is the default core allowance when a Spec requests none.
	CPUs float64
	// MemoryMB is the default memory ceiling when a Spec requests none.
	MemoryMB int
	// PIDsLimit is the default process cap. Zero means defaultPIDsLimit;
	// negative means explicitly unlimited.
	PIDsLimit int
	// Network is "none" (default), "bridge", or an operator-defined network.
	Network string
	// AllowHosts pins name resolution as "host:address" entries. Only
	// meaningful when Network is not "none".
	AllowHosts []string
	// ExtraArgs are additional runtime flags. Validated by ValidateExtraArgs.
	ExtraArgs []string
	// SELinuxLabel is "", "z", or "Z" — the relabel option applied to bind
	// mounts on SELinux hosts.
	SELinuxLabel string
	// AllowRootUser permits the workload to run as uid 0 inside the
	// container. Default false, and it should stay false.
	//
	// The UID is normally derived from the project directory's owner, so a
	// control plane running as root over a root-owned project silently
	// produces a root sandbox — capabilities dropped, but still uid 0 against
	// a bind mount from the host and the full kernel surface. That is a
	// decision an operator should make on purpose, which is what this flag
	// makes it: without it, such a configuration is refused with an error
	// that says how to fix it.
	AllowRootUser bool

	// EgressFilter is the IP-layer egress policy applied to every sandbox
	// this executor starts. The zero value filters nothing, which is what
	// every deployment predating it gets. See firewall.go.
	//
	// When it is enabled the executor stops using Network above and runs
	// sandboxes on a network of its own, because the filter and the network
	// are one decision: an operator-named network could be shared with
	// workloads this executor does not manage, and installing a default-deny
	// ruleset on their bridge would firewall them too.
	EgressFilter EgressFilter

	// StageDir is a directory, visible to the engine at the same path, where
	// the driver writes the small files it bind-mounts into every sandbox —
	// today the resolv.conf a filtered sandbox resolves through (Task 20345).
	// Empty uses the same tmpfs-preferring location secret files are staged
	// in, which is right for a driver sharing the engine's mount namespace.
	// A driver that does not — the remote agent, which runs with a private
	// /tmp and /dev — must name a directory the engine can see.
	StageDir string

	// GroupAdd are supplementary group IDs every sandbox's user is given
	// (--group-add), numeric and never 0 (Task 20345). They are how a device
	// node that a udev rule assigned to a dedicated group becomes openable by
	// an unprivileged sandbox without loosening the node's own mode; a
	// virtual executor sets them from its device list.
	GroupAdd []string

	// HandleStore persists handle identity so this executor can reattach to
	// its own containers after the control plane restarts (Task 20191). See
	// rehydrate.go for what reattachment can and cannot rebuild.
	//
	// Nil means no persistence, which is exactly the pre-Task-20191 behaviour
	// and remains a supported configuration: the driver starts, streams,
	// signals and reaps as it always did. What it loses is survival. A hub
	// killed mid-run comes back with an empty handle map, so Stream, Status
	// and Signal answer ErrHandleNotFound for containers that are still alive,
	// and the only thing that eventually reclaims them is the running half of
	// ReapOrphans — after OrphanGracePeriod, and by killing the work.
	//
	// It is a field rather than a constructor argument because a container
	// executor is routinely built before there is anything durable to give it:
	// `cloop executor test`, Preflight and the config validator all construct
	// a driver with no state database in sight. Those callers pass nil and get
	// a working executor; the control plane calls AttachHandleStore once the
	// database is open.
	HandleStore executor.HandleStore

	// OrphanGracePeriod protects a running container young enough that it
	// might belong to a Start still in flight, or to a second control plane
	// that has just booted against the same runtime. Zero means
	// DefaultOrphanGracePeriod; see shouldReapRunningOrphan for why the window
	// is a correctness condition rather than a courtesy.
	OrphanGracePeriod time.Duration

	// ControlPlaneDir is the hub's own directory (Task 20418). A work
	// directory that contains it, or sits inside its .cloop or inside another
	// hub's, is refused before anything is bound (projectconfine.Backstop):
	// a bind mount of an ancestor of the control plane hands the sandbox the
	// hub's secrets, its database and every project. The hub checks the whole
	// invariant before it dispatches; this is the half a driver can check by
	// itself, for any caller that reaches it another way. Empty checks
	// nothing, which is what a device's agent and the CLI pass.
	//
	// Nor is the directory itself ever bound (Task 20500): its .cloop is the
	// control plane, so a sandbox given it read-write could rewrite the hub's
	// own records. A feature of the hub's directory runs in a checkout this
	// driver stages, and is bound like any other.
	ControlPlaneDir string

	// ImagePolicy constrains the images a *project* may name in its
	// .cloop/sandbox.yaml (Task 20177). The zero value constrains nothing.
	//
	// It does not apply to Image above unless the policy says
	// govern_operator_images (Task 20453). That reference is the operator's
	// own choice, made in the same file as the policy; running it through an
	// allowlist the same person wrote is a lint rather than a control, and
	// with a safe chart default of "digests only" it would refuse the hub's
	// own tagged image at boot — so it is opt-in.
	ImagePolicy imagepolicy.Policy

	// VerifyOwnImages has every image from one of cloop's own repositories
	// — the default Image, one configured explicitly, or one a project names
	// — resolved to its digest in the local store, verified with cosign
	// against the workflow that publishes it, and run by that digest (Task
	// 20453). A signature that is present and wrong refuses the start; an
	// unsigned or unverifiable image runs with a warning, or is refused when
	// executor.ImageProvenanceRequired.
	//
	// The hub's drivers set it (pkg/executor/reconcile). A device's agent
	// leaves it off: the hub verified the digest it dispatched there, and a
	// device checking its own image would be a device deciding its own
	// containment.
	VerifyOwnImages bool
}

// Normalize fills in defaults and validates. It returns a copy so a caller's
// struct is never mutated behind its back, and is exported so pkg/config can
// validate an operator's YAML against exactly the rules New will apply.
func (o Options) Normalize() (Options, error) {
	if strings.TrimSpace(o.ID) == "" {
		o.ID = DefaultID
	}
	if strings.TrimSpace(o.Image) == "" {
		o.Image = DefaultImage
	}
	if strings.TrimSpace(o.Network) == "" {
		o.Network = NetworkNone
	}
	if o.PIDsLimit == 0 {
		o.PIDsLimit = defaultPIDsLimit
	}
	// A non-positive grace period becomes the default rather than an error,
	// matching the Kubernetes driver. Treating zero as "reap running orphans
	// on sight" would make the un-configured case the destructive one, and
	// treating a negative as an error would fail a config whose only sin is
	// leaving a field unset.
	if o.OrphanGracePeriod <= 0 {
		o.OrphanGracePeriod = DefaultOrphanGracePeriod
	}
	o.OCIRuntime = strings.TrimSpace(o.OCIRuntime)
	for _, g := range o.GroupAdd {
		if n, err := strconv.Atoi(strings.TrimSpace(g)); err != nil || n <= 0 {
			return o, fmt.Errorf("container: group_add %q must be a positive numeric group ID", g)
		}
	}
	if err := ValidateImageRef(o.Image); err != nil {
		return o, err
	}
	if err := ValidateNetwork(o.Network); err != nil {
		return o, err
	}
	if err := ValidateOCIRuntime(o.OCIRuntime); err != nil {
		return o, err
	}
	if o.CPUs < 0 {
		return o, fmt.Errorf("container: cpus must be >= 0, got %v", o.CPUs)
	}
	if o.MemoryMB < 0 {
		return o, fmt.Errorf("container: memory_mb must be >= 0, got %d", o.MemoryMB)
	}
	switch o.SELinuxLabel {
	case "", "z", "Z":
	default:
		return o, fmt.Errorf("container: selinux_label must be empty, \"z\", or \"Z\", got %q", o.SELinuxLabel)
	}
	if err := o.EgressFilter.Validate(); err != nil {
		return o, err
	}
	if o.EgressFilter.Enabled && o.Network == NetworkNone {
		return o, fmt.Errorf("container: egress filter is enabled but network is \"none\" — " +
			"a workload with no interfaces has nothing to filter; set network to \"bridge\" to " +
			"let the executor manage a filtered network of its own, or drop the filter")
	}
	if o.Network == NetworkNone && len(o.AllowHosts) > 0 {
		return o, fmt.Errorf("container: allow_hosts is set but network is \"none\" — " +
			"the workload has no interfaces to resolve names on")
	}
	for _, h := range o.AllowHosts {
		if err := validateAddHost(h); err != nil {
			return o, err
		}
	}
	if err := ValidateExtraArgs(o.ExtraArgs); err != nil {
		return o, err
	}
	// A policy that cannot be applied must be refused where it was written,
	// not silently reduced to one that allows everything.
	if err := o.ImagePolicy.Validate(); err != nil {
		return o, fmt.Errorf("container: image policy: %w", err)
	}
	o.ImagePolicy = o.ImagePolicy.Normalize()
	return o, nil
}

// Executor runs workloads in containers. Safe for concurrent use.
type Executor struct {
	id   string
	opts Options
	rt   Runtime
	// verifier checks image signatures when opts.ImagePolicy requires them.
	// Never nil for an executor built by New; a nil one fails closed, which
	// is what a struct-literal Executor in a test should do.
	verifier imagepolicy.Verifier
	// provenance verifies cloop's own images when opts.VerifyOwnImages. The
	// process's shared verifier for an executor built by New, so its cache
	// of verdicts is shared with every other driver in the hub. A nil one
	// verifies nothing: the image is unverifiable, warned or refused.
	provenance imagepolicy.ProvenanceVerifier

	mu      sync.Mutex
	handles map[string]*record
	// netUses counts the live workloads on each network this executor made
	// for a tenant (Task 20502; rule sets' networks since Task 20363), under
	// netMu, which is held across creating, joining and removing one so a
	// network is never removed between another workload finding it and
	// joining it. See tenantnet.go.
	netMu   sync.Mutex
	netUses map[string]*netUse
	// guardOnce settles, once, whether this process may install the inbound
	// guard on an unfiltered sandbox network; see nftForGuards.
	guardOnce sync.Once
	guardNft  *netfilter.Applier
	guardErr  error
	// store is the durable handle table, nil when the embedder has none. It
	// lives under mu rather than being set once at construction because
	// AttachHandleStore can install one long after New has returned, while the
	// log pumps that call ForgetHandle are already running.
	store executor.HandleStore

	// leases maps a secret lease to the containers started with its material,
	// so a revocation knows which sandboxes to reach into. It carries the
	// bindings, never the Spec: SecretBinding holds names and paths and no
	// values, which is what makes it safe to retain for a handle's lifetime.
	// Its own lock, not mu, because a revocation must not queue behind a
	// slow image pull holding the executor lock. See revoke.go.
	leases *executor.LeaseIndex
	// revocations is the log of leases this executor has been told to give
	// back, for the Secrets panel.
	revocations *executor.RevocationLog
	// diskPolicy is the disk watchdog's sampling schedule; the zero value is
	// diskwatch.DefaultPolicy. A field so a test can sample in milliseconds.
	diskPolicy diskwatch.Policy
}

// now is the driver's clock. A method rather than a direct time.Now() call so
// the revocation timestamps that bound "how long was the credential still
// live" come from one place.
func (e *Executor) now() time.Time { return time.Now() }

// record is the driver's bookkeeping for one container.
type record struct {
	id        string
	name      string
	startedAt time.Time

	bus *logbus.Bus

	// cancelPump stops the `logs -f` follower when the workload is reaped.
	cancelPump context.CancelFunc
	// killTimer enforces Spec.TimeoutMinutes; nil when unbounded.
	killTimer *time.Timer
	// secretStage holds the credential files bound into this container, so
	// they can be wiped when it is terminal. Nil for a workload with no
	// file-backed grants, which is the common case.
	secretStage *secretStage
	// gitCADir holds the hub CA bound into this container (Spec.GitCA, Task
	// 20409), removed when it is terminal. Empty when the Spec carried none.
	gitCADir string
	// egressTrustDir holds the egress proxy's trust bound into this
	// container (Spec.EgressTrust, Task 20541), removed by finish.
	egressTrustDir string
	// readOnlyDir holds the covers of the read-only projects' hidden entries
	// (Spec.ReadOnly, Task 20501), removed when it is terminal. Empty when
	// nothing needed covering.
	readOnlyDir string
	// interfaces are the host network interfaces moved into this container's
	// network namespace, kept so a graceful stop can return them to the host
	// before the kernel's own teardown rules apply — which destroy a veth
	// rather than returning it. Empty for every workload without an
	// interface grant, which is nearly all of them.
	interfaces []executor.HostInterface
	// tenantNetwork is the network of this container's tenant it joined
	// (Task 20502), empty for "none" and for an operator's own network. See
	// releaseTenantNetwork.
	tenantNetwork string
	// tenantTable is the nftables table on that network's bridge, "" when
	// none, recorded on the handle row so an adopter counts it again.
	tenantTable string
	// feature is the staged tree and output of a feature workload — one built
	// from a branch the hub shipped (Task 20367) — and nil for every other
	// workload. See feature.go.
	feature *featureRun

	mu         sync.Mutex
	state      executor.State
	exitCode   int
	finishedAt time.Time
	errMsg     string
	done       bool
	// killRequested records that this driver asked for the container's death
	// and why, without yet claiming it happened.
	//
	// It is separate from markKilled's state transition because a revocation
	// needs to state its cause *before* issuing `rm --force` — the reaper can
	// reach finish the instant the container disappears, and a cause recorded
	// after the removal would lose the race and report "could not be waited
	// on" instead of "the credential was revoked". Recording the state that
	// early would be the opposite error: a removal that fails would leave a
	// live container reported as killed. So intent and outcome are two fields.
	killRequested bool
	killReason    string
	// diskBreach is the measurement the disk watchdog stopped this workload
	// at (Task 20405), recorded with the kill intent and withdrawn with it.
	// Status reports it as OutcomeDiskLimit once the workload is killed.
	diskBreach *executor.DiskLimitBreach
	// denials is the sandbox's refusal attribution (Task 20437), nil when its
	// ruleset does not log to this process. Released by finish.
	denials *denialTrack
}

// New returns a container executor, detecting the runtime described by opts.
// It performs no network or filesystem I/O beyond resolving the runtime
// binary on PATH, so constructing an executor on a host without a runtime
// fails fast and legibly rather than at the first run.
func New(opts Options) (*Executor, error) {
	norm, err := opts.Normalize()
	if err != nil {
		return nil, err
	}
	rt, err := DetectRuntime(norm.Runtime)
	if err != nil {
		return nil, err
	}
	e := &Executor{
		id:   norm.ID,
		opts: norm,
		rt:   rt,
		// One verifier for the executor's lifetime, so its per-digest cache
		// actually caches: a fresh one per workload start would re-spawn
		// cosign — and re-contact the transparency log — for every task in a
		// project that runs the same image all day.
		verifier:    imagepolicy.NewCosignVerifier(),
		provenance:  imagepolicy.SharedProvenanceVerifier(),
		handles:     make(map[string]*record),
		store:       norm.HandleStore,
		leases:      executor.NewLeaseIndex(),
		revocations: executor.NewRevocationLog(),
	}
	// Reattach before returning, so a caller that lists handles immediately
	// sees the workloads the previous process left running rather than an
	// empty executor that fills in later. This keeps New's "no I/O beyond
	// resolving the binary" promise: adopt inserts records and spawns
	// goroutines, and every runtime call happens on those goroutines.
	e.rehydrate()
	return e, nil
}

// Ensure registers a container executor built from opts into reg (nil means
// executor.DefaultRegistry), unless one with the same ID is already present.
//
// It returns the executor so callers can preflight it. A missing runtime is
// reported as an error rather than swallowed: an operator who configured a
// container executor and silently got host execution would believe they had
// an isolation boundary they do not have.
func Ensure(reg *executor.Registry, opts Options) (*Executor, error) {
	if reg == nil {
		reg = executor.DefaultRegistry
	}
	ex, err := New(opts)
	if err != nil {
		return nil, err
	}
	if err := reg.Ensure(ex); err != nil {
		return nil, err
	}
	return ex, nil
}

// ID implements executor.Executor.
func (e *Executor) ID() string { return e.id }

// Kind implements executor.Executor.
func (e *Executor) Kind() string { return executor.KindContainer }

// Runtime reports the resolved container runtime, for diagnostics.
func (e *Executor) Runtime() Runtime { return e.rt }

// Image reports the sandbox image this executor runs.
func (e *Executor) Image() string { return e.opts.Image }

// OCIRuntime reports the configured low-level runtime, empty when the CLI's
// default is in use.
func (e *Executor) OCIRuntime() string { return e.opts.OCIRuntime }

// Virtualized reports whether workloads run behind a hypervisor.
func (e *Executor) Virtualized() bool { return IsVirtualizedOCIRuntime(e.opts.OCIRuntime) }

// KernelIsolated reports whether the workload's system calls are served by
// something other than the host kernel — a Kata guest kernel or gVisor's
// Sentry.
//
// Isolation stays IsolationContainer for gVisor even when this is true, and the
// two statements do not conflict. gVisor is a container by every structural
// measure the enum describes: namespaces, a cgroup, an image, no VM. What it
// changes is who executes the syscalls, which is a different axis and gets a
// different field rather than a fourth enum value that nothing else understands.
func (e *Executor) KernelIsolated() bool {
	return executor.IsKernelIsolatedRuntime(e.opts.OCIRuntime)
}

// Capabilities implements executor.Executor.
//
// SharesHostFilesystem is true because the project directory really is a bind
// mount of a host path — host-side tooling can read what the workload wrote.
// NetworkEgress reflects the configured network honestly: claiming isolation
// the configuration does not provide is the failure mode that matters.
//
// SupportsWorkspaceProvisioning is false, and that is the answer rather than a
// gap. See buildRequest: this driver's whole model is that WorkDir is the
// operator's own checkout, mounted in. There is no tree for it to fetch.
//
// Isolation is IsolationVM rather than IsolationContainer when the executor is
// configured with a Kata OCI runtime, because that is literally what the enum
// means: the workload runs in a VM with a kernel of its own. The claim is made
// from the configured runtime name and nothing else — whether kata can
// actually start is Preflight's question, and answering it here would mean
// probing the host on every call to a method callers treat as free.
func (e *Executor) Capabilities() executor.Capabilities {
	isolation := executor.IsolationContainer
	if e.Virtualized() {
		isolation = executor.IsolationVM
	}
	return executor.Capabilities{
		Isolation:   isolation,
		Virtualized: e.Virtualized(),
		// Kata *or* gVisor. Reading it from the same configured runtime name
		// keeps the two claims consistent by construction: a name cannot be
		// virtualized without also being kernel-isolated, because
		// IsKernelIsolatedRuntime is defined as the union.
		KernelIsolated:         e.KernelIsolated(),
		SupportsStream:         true,
		SupportsSignal:         true,
		SupportsResourceLimits: true,
		// The workspace's disk limit is held by measuring it while the
		// workload runs (disklimit.go): enforcement by sampling, with an
		// overshoot of up to the write rate times the interval.
		DiskEnforcement:      executor.DiskEnforcementSampled,
		SharesHostFilesystem: true,
		// NetworkEgress reports reachability, not permission: a filtered
		// sandbox still has an interface and still reaches whatever the
		// policy allows, so claiming false would misroute placement away
		// from an executor that can do the work. FilteredEgress below is
		// the field that says the reach is bounded.
		NetworkEgress: e.opts.Network != NetworkNone,
		//
		// Never under rootless podman, whose networks live in a network
		// namespace the invoking user owns: the host's packet filter cannot
		// see that bridge, so a ruleset installed for it filters nothing. See
		// installFirewall, which refuses rather than start such a sandbox.
		FilteredEgress: e.opts.EgressFilter.Enabled && !e.rootless(),
		// Stated explicitly rather than left to the zero value: a driver that
		// bind-mounts the host path has already answered the workspace
		// question, and a reader of this struct should not have to infer that
		// from an absence.
		SupportsWorkspaceProvisioning: false,
		// Except for a feature (Task 20367): there the tree is a branch the
		// hub ships, which this driver stages into a checkout of its own,
		// seeds, and returns as a bundle together with the run's project
		// state — so a feature's sandbox never sees the hub's worktree or its
		// parent repository. Each of the four is true only of a feature
		// workload; feature.go refuses the combinations it does not serve.
		SupportsBranchBundle: true,
		SupportsWriteBack:    true,
		SupportsProjectSeed:  true,
		ReturnsProjectState:  true,
		// A per-project sandbox spec can pick its own image and bake its own
		// setup: this driver has both a local image store to resolve against
		// and a builder to derive from.
		SupportsImageOverride: true,
		SupportsSandboxBuild:  true,
		SupportsSandboxMounts: true,
		// This driver runs on the control plane and builds its own mount
		// namespace, so a repository granted from the hub's filesystem is a
		// bind it can actually make. It is the executor a developer wanting
		// their local checkouts in a sandbox should be bound to.
		SupportsHostMounts: true,
		// The other projects a run may read are bound the same way, read-only
		// at /readonly/<slug> (Task 20501). The read-only flag is the
		// runtime's, which runc, Kata and gVisor alike enforce.
		ReadOnlyProjects: executor.ReadOnlyBind,
		// Host devices are the same story as host mounts with harder edges: the
		// driver runs on the machine that has the hardware, and the runtime
		// takes --device, so a granted device node is one it can genuinely
		// expose. Whether the *hardware* is present is a different question,
		// answered by Preflight rather than here — this field says the driver
		// honours the field, not that /dev/ttyUSB0 exists.
		//
		// Except under a runtime that serves /dev from a kernel of its own.
		// Measured on a gVisor host (Task 20345): the node is created in the
		// sandbox and every open of it fails with ENXIO, and Kata can only give
		// a guest a device through VFIO. Advertising the field there produced a
		// sandbox that started, looked configured, and could not touch the
		// hardware it existed for.
		SupportsDevices: !executor.IsKernelIsolatedRuntime(e.opts.OCIRuntime),
		// Interfaces are a narrower claim than devices and cannot be made
		// unconditionally: the move needs ip(8), CAP_NET_ADMIN on the host,
		// and a runtime whose kernel will observe a link that arrives after
		// the sandbox started. A Kata or gVisor executor on the very machine
		// with the wire reports false here, because there the move succeeds
		// and the workload still sees nothing — see netiface.go.
		SupportsInterfaces: canMoveInterfaces(e.opts.OCIRuntime),
		// A per-project egress scope needs a bridge of its own and an nftables
		// table of its own, both of which this driver provisions (see
		// firewall.go). Advertised unconditionally rather than gated on
		// EgressFilter.Enabled: the whole point of a scope is that a project can
		// ask to be confined on an executor whose default is unfiltered, and
		// gating it here would refuse exactly that case. A host without nft(8)
		// fails at install time with a message naming it, which is the right
		// place for a missing-tooling error.
		SupportsEgressScope: !e.rootless(),
		// A lease's credential files are staged into a directory this driver
		// creates and binds read-only at the path the workload's environment
		// names — see secrets.go. SecretFilesFromHostPath stays false, and the
		// pair is not a contradiction: the container runs on the hub and still
		// cannot open a path the hub wrote, because it has a mount namespace
		// of its own and runs as a different user.
		SupportsSecretFiles:     true,
		SecretFilesFromHostPath: false,
		Platform:                runtime.GOOS,
		Arch:                    runtime.GOARCH,
	}
}

// HealthCheck implements executor.Executor. It verifies the runtime binary
// still responds; a full environment audit is Preflight's job.
func (e *Executor) HealthCheck(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	res, err := runCLITimeout(ctx, e.rt, shortCmdTimeout, "version", "--format", "{{.Client.Version}}")
	if err != nil {
		return fmt.Errorf("container: %s is not usable: %w", e.rt.Name, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("container: %s version exited %d: %s", e.rt.Name, res.ExitCode, firstLine(res.Stderr))
	}
	return nil
}

// Start implements executor.Executor: it launches a detached container and
// returns its handle. The container outlives ctx, which bounds only the act
// of starting.
func (e *Executor) Start(ctx context.Context, spec executor.Spec) (executor.Handle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return executor.Handle{}, err
	}
	return e.start(ctx, spec, nil)
}

// start is Start with driver-internal extra mounts, used by SmokeTest.
func (e *Executor) start(ctx context.Context, spec executor.Spec, extraMounts []mount) (executor.Handle, error) {
	if err := spec.Validate(); err != nil {
		return executor.Handle{}, err
	}
	// The authoritative proof that the rules this workload carries fit inside
	// this executor's own firewall and the device's (Task 20363) — made here,
	// before anything is staged, because nothing below may run outside them.
	if err := e.checkRules(spec); err != nil {
		return executor.Handle{}, err
	}
	workDir, err := e.resolveWorkDir(spec.WorkDir)
	if err != nil {
		return executor.Handle{}, err
	}
	// Before the bind mount and before anything is staged for it: a project
	// directory that contains the control plane is never mounted (Task 20418).
	// A feature is judged as its project, whose tree it lives in.
	if err := projectconfine.Backstop(e.opts.ControlPlaneDir, executor.PolicyProjectPath(workDir)); err != nil {
		return executor.Handle{}, fmt.Errorf("%w: %w", executor.ErrInvalidSpec, err)
	}

	// Credentials before anything that can fail cheaply, and torn down on
	// every path that does not reach a running container. A staged credential
	// outliving a start that never happened is the leak this ordering exists
	// to prevent; the sandbox user is resolved the same way buildRequest does,
	// because files the workload cannot read are not a delivery.
	// A feature's sandbox runs as its project's owner: the feature's own
	// worktree may have been created by the hub's account (see feature.go),
	// and the uid a workload gets is the project's decision, not the hub's.
	owner := workDir
	if isFeatureSpec(spec) {
		owner = executor.PolicyProjectPath(workDir)
	}
	stage, err := stageSecretFiles(spec, e.sandboxUser(owner))
	if err != nil {
		return executor.Handle{}, err
	}
	started := false
	defer func() {
		if !started {
			stage.remove()
		}
	}()
	// The hub's CA for its git proxy's URL (Task 20409), bound read-only at
	// executor.SandboxGitCAFile and named by http.<url>.sslCAInfo in the
	// container's environment — so an image that carries no CA clones through
	// the proxy, and still verifies every other host against its own store.
	spec, caMount, caDir, err := e.stageGitCA(spec)
	if err != nil {
		return executor.Handle{}, err
	}
	defer func() {
		if !started {
			removeGitCA(caDir)
		}
	}()
	if caMount != nil {
		extraMounts = append(append([]mount(nil), extraMounts...), *caMount)
	}
	// The egress proxy's trust (Task 20541): the session's interception CA,
	// the SSH relay's known_hosts and the ssh_config using it, bound
	// read-only at executor.SandboxEgressDir. After the hub's CA, whose
	// NODE_EXTRA_CA_CERTS Node's bundle here supersedes and includes.
	spec, trustMount, trustDir, err := e.stageEgressTrust(spec)
	if err != nil {
		return executor.Handle{}, err
	}
	defer func() {
		if !started {
			removeEgressTrust(trustDir)
		}
	}()
	if trustMount != nil {
		extraMounts = append(append([]mount(nil), extraMounts...), *trustMount)
	}
	// The other projects the run may read (Task 20501), bound read-only at
	// /readonly/<slug> with their hidden entries covered; see readonly.go.
	roMounts, roDir, err := e.readOnlyMounts(spec)
	if err != nil {
		return executor.Handle{}, err
	}
	defer func() {
		if !started {
			removeReadOnlyStage(roDir)
		}
	}()
	if len(roMounts) > 0 {
		extraMounts = append(append([]mount(nil), extraMounts...), roMounts...)
	}

	// A feature workload runs in a standalone checkout of its branch, staged
	// here, rather than in the project directory; see feature.go.
	tree := workDir
	var feature *featureRun
	var prelude strings.Builder
	if isFeatureSpec(spec) {
		feature, err = e.stageFeature(ctx, spec, e.sandboxUser(owner), func(text string) { prelude.WriteString(text) })
		if err != nil {
			return executor.Handle{}, err
		}
		defer func() {
			if !started {
				feature.remove()
			}
		}()
		tree = feature.stage
	} else if spec.WriteBack.Enabled() {
		// Unreachable through Spec.Validate, which refuses a write-back on the
		// bind workspace every other workload here has. Refused anyway at the
		// one place that would otherwise silently drop it.
		return executor.Handle{}, fmt.Errorf("%w: the %s executor returns work only for a feature, "+
			"whose tree it stages itself; this workload's changes are already on the host",
			executor.ErrUnsupported, executor.KindContainer)
	}

	// The tree bound read-write at /workspace is never the hub's own
	// directory (Task 20500): see Options.ControlPlaneDir.
	if err := refuseControlPlaneTree(e.opts.ControlPlaneDir, tree, e.id); err != nil {
		return executor.Handle{}, err
	}
	req, err := e.buildRequestFor(spec, workDir, tree, append(append([]mount(nil), extraMounts...), stage.mountList()...))
	if err != nil {
		return executor.Handle{}, err
	}
	if feature != nil {
		req.ExtraMounts = append(req.ExtraMounts, feature.outMount(e.opts.SELinuxLabel))
		req.Argv = feature.wrap(spec)
	}

	// The disk limit (Task 20405), measured before anything is provisioned
	// for a workload that may not start: a tree already over it is refused
	// naming both sizes and how to raise the limit. See disklimit.go.
	disk := newDiskLimit(req, tree, feature)
	var diskStart *diskwatch.Sample
	if disk != nil {
		var line string
		diskStart, line, err = e.checkDiskAtStart(ctx, disk)
		if err != nil {
			return executor.Handle{}, err
		}
		prelude.WriteString(line)
	}

	// The network is decided first and made last.
	//
	// Decided first because the decision can refuse (a scope the executor
	// cannot honour, a rootless engine asked for a filter), and that refusal
	// belongs before a multi-minute image build, not after it. Made last —
	// created, filtered, and joined by the container — under the network's
	// host-wide lock, held until `run` returns: a network and its table are
	// shared by name with any other process driving this engine, and one
	// whose release ran between this start's table install and its container
	// joining would leave the sandbox on a bridge with no firewall (Task
	// 20502). The bridge exists from the moment the runtime creates the
	// network, which is strictly before a container can join, so there is no
	// window in which the sandbox is up and unfiltered — see firewall.go.
	//
	// A sandbox spec that took the network away is left alone: DisableNetwork
	// has already set req.Network to "none", which is narrower than anything
	// the filter would install, and provisioning a bridge for a workload
	// that will have no interfaces is pure cost.
	//
	// The project's own scope joins the executor's filter in deciding whether
	// there is anything to install, because a scope can call for a ruleset on an
	// executor that has none configured — that is the point of it. Both are
	// passed on so the network and the table are keyed by the pair; see
	// networkName.
	//
	// spec.EgressRules is in the disjunction for the same reason, and it is the
	// term that fails open if it is left out: rules on an executor with no
	// filter of its own are precisely the configuration in which nothing else
	// here is true, so omitting it would start the sandbox on an unfiltered
	// network while the dashboard showed a firewall. Rules that reach nothing
	// take the network away instead, which needs no filter at all.
	//
	// And the engine's default bridge is never joined (Task 20502): it is the
	// one network every container on the host shares, so an unfiltered
	// sandbox gets a network of its project's own instead — keyed by the
	// tenant like every bridge planNetwork names, filtered or not.
	if spec.EgressRules != nil && !spec.EgressRules.HasDestination() {
		req.Network = NetworkNone
	}
	var plan networkPlan
	planned := e.joinsSandboxNetwork(spec, req.Network)
	if planned {
		if plan, err = e.planNetwork(confineTo(spec), tenantTag(tenantOf(spec, req.Labels[LabelHandle]))); err != nil {
			return executor.Handle{}, err
		}
	}

	// Resolve the image next, because it is the only step that can be slow:
	// on a cache miss with setup commands this builds a derived image. Doing
	// it after the cheap validation means a malformed spec fails immediately
	// instead of after a multi-minute `pip install`.
	image, err := e.sandboxImage(ctx, spec)
	if err != nil {
		return executor.Handle{}, err
	}
	// The digest-pinned form, not the tag: between resolving and running, a
	// concurrent `podman pull` could repoint the tag, and the whole point of
	// pinning is that the artifact names what actually executed.
	req.Image = image.Pinned()

	var tenantNetwork, tenantTable string
	var gateway netip.Addr
	var denials *denialTrack
	unlockNetwork := func() {}
	if planned {
		sbxNet, unlock, ferr := e.joinTenantNetwork(ctx, plan)
		if ferr != nil {
			return executor.Handle{}, ferr
		}
		network, dns := sbxNet.name, sbxNet.dns
		gateway = sbxNet.gateway
		denials = sbxNet.denials
		if sbxNet.tenant {
			tenantNetwork, tenantTable = network, sbxNet.table
			// Registered before the unlock below, so it runs after it: the
			// release takes the same lock.
			defer func() {
				if !started {
					e.releaseTenantNetwork(tenantNetwork)
				}
			}()
		}
		unlockNetwork = unlock
		defer unlock()
		req.Network = network
		req.DNS = dns
		if len(dns) > 0 {
			// The engine's --dns alone is not enough. On a user-defined
			// network docker points the sandbox at its embedded resolver on
			// 127.0.0.11, which lives in the kernel's view of the namespace;
			// gVisor's netstack never reaches it (measured: "connection
			// refused" under runsc), and podman's resolver sits on the
			// bridge gateway, in the private space the filter drops. Naming
			// the allowed resolvers in the sandbox's own resolv.conf works
			// the same way under every runtime.
			conf, rerr := e.resolvConf(dns)
			if rerr != nil {
				return executor.Handle{}, rerr
			}
			req.ExtraMounts = append(req.ExtraMounts, mount{
				HostPath: conf, TargetPath: "/etc/resolv.conf", ReadOnly: true,
				SELinuxLabel: e.opts.SELinuxLabel,
			})
		} else if sbxNet.hostDNS && !hasDNSFlag(e.opts.ExtraArgs) {
			// An unfiltered sandbox resolved through the host's resolvers on
			// the default bridge, and keeps doing so on its own network:
			// docker's embedded resolver there is the one a gVisor or Kata
			// sandbox cannot reach (see above). An operator's own --dns in
			// extra_args is left to say where it resolves.
			conf, rerr := e.hostResolvConf()
			if rerr != nil {
				return executor.Handle{}, rerr
			}
			req.ExtraMounts = append(req.ExtraMounts, mount{
				HostPath: conf, TargetPath: "/etc/resolv.conf", ReadOnly: true,
				SELinuxLabel: e.opts.SELinuxLabel,
			})
		}
	}

	// The hub's egress proxy, when this workload was given a session for it
	// (Task 20378): its name pinned to the gateway of the bridge the sandbox
	// just joined, which is where the host answers. The ruleset, if one was
	// installed, already opens it.
	if spec.EgressProxy != nil {
		if err := e.routeEgressProxy(ctx, &req, *spec.EgressProxy, gateway); err != nil {
			return executor.Handle{}, err
		}
	}

	built, err := buildRunArgs(req)
	if err != nil {
		return executor.Handle{}, err
	}

	// The run itself is bounded: `run -d` returns as soon as the container
	// is created, so a call that takes longer than this means the runtime is
	// wedged, and a wedged Start would hold an HTTP handler open.
	startCtx, cancel := context.WithTimeout(ctx, shortCmdTimeout)
	defer cancel()

	res, err := runCLI(startCtx, e.rt, built.Env, built.Args...)
	// The container has joined the network or never will: another start or a
	// release may have it now.
	unlockNetwork()
	if err != nil {
		// The CLI could not be invoked, or the start timed out. Either way a
		// container may already have been created under our name; the name
		// embeds a fresh random run ID, so it can only be ours.
		e.removeContainer(context.WithoutCancel(ctx), req.Name)
		return executor.Handle{}, fmt.Errorf("container: start %s: %w", req.Name, err)
	}
	if res.ExitCode != 0 {
		// A failed `run -d` can still leave a created-but-not-started
		// container holding the name, which would make the next run fail for
		// an unrelated reason — so clean it up.
		//
		// Except when the failure *is* a name collision: then the container
		// wearing that name is by definition not the one we just tried to
		// create, and removing it would kill an unrelated workload. Refusing
		// to touch it also preserves the evidence, since a collision on a
		// randomly-derived name means something is genuinely wrong.
		if !isNameCollision(res.Stderr) {
			e.removeContainer(context.WithoutCancel(ctx), req.Name)
		}
		return executor.Handle{}, explainRunFailure(e.rt, req.Image, res)
	}

	// Interfaces last, and before the handle exists.
	//
	// Last because it is the only step that cannot be done earlier: the
	// namespace it moves into is created by the run above. Before the handle
	// because that is what bounds the window — the caller is not told the
	// workload is running until its segments are attached, so nothing
	// downstream can dispatch a task to a bench with no wire in it.
	//
	// Fail-closed, and the container is destroyed on the way out. The
	// alternative is a sandbox that runs without the hardware it exists to
	// talk to while the host has already given up the interface, which is
	// worse than a failed start in both directions at once.
	if len(spec.Interfaces) > 0 {
		if !e.Capabilities().SupportsInterfaces {
			e.removeContainer(context.WithoutCancel(ctx), req.Name)
			return executor.Handle{}, fmt.Errorf(
				"%w: executor %s was asked to move %d host interface(s) into the sandbox, "+
					"but cannot: %s", executor.ErrInvalidSpec, e.id, len(spec.Interfaces),
				interfaceSupportReason(e.opts.OCIRuntime))
		}
		pid, perr := e.awaitContainerPID(ctx, req.Name)
		if perr != nil || pid <= 0 {
			e.removeContainer(context.WithoutCancel(ctx), req.Name)
			if perr == nil {
				// The workload finished before the namespace could be reached
				// into. That is the one shape of the post-start window that
				// cannot be closed from this side, so the error says what the
				// workload has to do about it rather than reporting a fault.
				perr = fmt.Errorf("the sandbox exited before its interfaces could be " +
					"attached; a workload granted host interfaces must stay alive long " +
					"enough to receive them and wait for the links named by " +
					"$CLOOP_HOST_INTERFACES to come up")
			}
			return executor.Handle{}, fmt.Errorf("container: %s: %w", req.Name, perr)
		}
		if aerr := attachInterfaces(ctx, pid, spec.Interfaces); aerr != nil {
			e.removeContainer(context.WithoutCancel(ctx), req.Name)
			return executor.Handle{}, aerr
		}
	}

	// The address the engine gave the sandbox, which is what attributes its
	// refusals to this handle (Task 20437). Read before the handle exists so
	// it is on the handle's row; a container that sends before this returns
	// has its log lines held until it is claimed.
	if denials != nil {
		// A sandbox that has already exited has no address left to read: it
		// is tracked by its bridge alone, which attributes its refusals while
		// it is the only run there (pkg/denylog's Track).
		if addrs, aerr := e.containerAddrs(ctx, req.Name, req.Network); aerr == nil {
			denials.addrs = addrs
		}
	}

	// Deliberately not retaining spec: Spec.Env holds the caller's secret
	// values, and a finished handle stays queryable for a long time. Nothing
	// after Start needs them, so they are dropped as soon as the container
	// has them.
	rec := &record{
		id:        req.Labels[LabelHandle],
		name:      req.Name,
		startedAt: time.Now(),
		state:     executor.StateRunning,
		// The staged credentials belong to this container now: they are wiped
		// by finish, which every terminal path funnels through, rather than by
		// the deferred cleanup above.
		secretStage:    stage,
		gitCADir:       caDir,
		egressTrustDir: trustDir,
		readOnlyDir:    roDir,
		// Retained where Spec.Env is not: an interface list is a set of
		// handles and host device names with no credential in it, and
		// without it a graceful stop could not return the interfaces.
		interfaces: append([]executor.HostInterface(nil), spec.Interfaces...),
		// The tenant network this container joined, released by finish so
		// the bridge and its ruleset go once the last workload on them has.
		tenantNetwork: tenantNetwork,
		tenantTable:   tenantTable,
		feature:       feature,
	}
	started = true
	// The spec is dropped, but the *values* it carried have to outlive it here.
	// This container holds those credentials now, and everything it prints
	// crosses this bus on its way to the live-log room and the run's artifact,
	// so the bus is where they stop being reproducible. Only the derived match
	// set is retained — never the spec.
	rec.bus = logbus.New(rec.id, executor.StreamCombined, logbus.Options{Redact: spec.Redactor()})
	feature.followRedaction(rec.bus)
	if prelude.Len() > 0 {
		// How the feature's tree was built, at the top of its log, where an
		// operator looking for why a run started on the wrong code will look.
		rec.bus.Emit(prelude.String())
	}
	// One of cloop's own images that ran unverified says so at the top of
	// the run's log, beside the journal entry the hub writes (Task 20453).
	if w := provenanceWarning(image.Provenance); w != "" {
		rec.bus.Emit("[cloop] warning: " + w + "\n")
	}

	e.mu.Lock()
	e.handles[rec.id] = rec
	e.pruneLocked()
	store := e.store
	e.mu.Unlock()
	e.trackDenials(rec, denials)

	// Bound as soon as the handle exists, which is the earliest point at which
	// there is a handle to bind.
	//
	// It is not the earliest point at which the credential exists: the files
	// were staged near the top of this function, and sandboxImage above can
	// spend minutes building a derived image between the two. A revocation
	// landing in that window finds no holder and reports "not here" — which is
	// true of any running workload and false of the host. The narrower fix is
	// to bind against the staged material rather than the handle; recorded
	// here because the window is real and a reader deserves to know its shape
	// rather than be told it is closed.
	e.leases.Bind(rec.id, spec.Secrets)

	// Armed before the row is written so the persisted deadline is the one
	// actually in force, and as an absolute instant so a restart resumes the
	// remaining time rather than restarting the clock.
	var deadline time.Time
	if d := spec.Timeout(); d > 0 {
		deadline = rec.startedAt.Add(d)
		e.armKillTimer(rec, d, fmt.Sprintf("timeout after %s", d))
	}

	// Persist identity after the map insert, never before. The two orders
	// differ only in what a crash between them leaves behind, and the
	// asymmetry is decisive: this one can lose a row for a container that is
	// running, which degrades to the pre-Task-20191 behaviour the orphan sweep
	// already handles. The other would leave a row for a container that was
	// never started, which the next boot would adopt, fail to `wait` on, and
	// report to a caller as a failed run that never ran.
	//
	// It happens here rather than in the log pump because the caller holds a
	// Handle the moment Start returns and is entitled to assume that handle
	// outlives the process. RecordHandle never fails the start: see its doc
	// for why a locked database must not become a spurious task failure.
	executor.RecordHandle(store, executor.HandleRecord{
		HandleID:   rec.id,
		ExecutorID: e.id,
		Driver:     executor.KindContainer,
		// The container name, which is the only identifier the runtime will
		// answer `logs`, `wait` and `kill` for. Everything reattachment does
		// is built on it.
		ExternalID:  rec.name,
		ProjectPath: workDir,
		TaskID:      taskIDFromLabels(spec.Labels),
		// The digest-pinned reference that actually ran, not opts.Image: an
		// operator reading the table after a restart wants to know what is
		// executing, and the tag may have been repointed since.
		Image:     req.Image,
		StartedAt: rec.startedAt,
		Deadline:  deadline,
		// The disk limit rides with the handle, so a restarted hub resumes
		// sampling the workload it adopts — and so does where its credential
		// files are staged, so an adopter wipes, revokes and refreshes them
		// (Task 20419).
		Meta: withNetworkMeta(denialMeta(withStageMeta(executor.WithRunID(withDiskMeta(handleMeta(e.rt.Name, feature), disk), spec), stage), denials),
			tenantNetwork, tenantTable),
		// The lease attribution recorded above in e.leases.Bind, persisted so
		// a revocation arriving after a hub restart can rebuild that index and
		// still reach this sandbox. Names and paths only — the credential
		// values are in Spec.Env, which is deliberately not stored.
		Secrets:         spec.Secrets,
		SecretsRecorded: true,
	})

	// The pump is detached from ctx on purpose: it must outlive the request
	// that started the workload, and is stopped by cancelPump when the
	// container is reaped.
	pumpCtx, cancelPump := context.WithCancel(context.WithoutCancel(ctx))
	rec.cancelPump = cancelPump
	go e.pump(pumpCtx, rec)
	// The disk watchdog shares the pump's lifetime: finish cancels both.
	if disk != nil {
		go e.watchDisk(pumpCtx, rec, disk, diskStart)
	}

	return executor.Handle{
		ID:         rec.id,
		ExecutorID: e.id,
		// PID is deliberately 0. The container's main process does have a
		// host PID, but it lives in another namespace, and host-side tooling
		// that signals PIDs directly (the /proc scan behind the UI's Stop
		// button) must go through Signal instead so the runtime stays the
		// single point of control.
		StartedAt: rec.startedAt,
		Image:     req.Image,
		// What the image's check found, when it is one of cloop's own.
		ImageProvenance: image.Provenance,
	}, nil
}

// provenanceWarning is the run's warning for an unverified image of cloop's
// own, empty for a verified one or an image that is not cloop's.
func provenanceWarning(p *imagepolicy.Provenance) string {
	if p == nil {
		return ""
	}
	return p.Warning
}

// sandboxUser returns the "uid:gid" a rootful runtime should run the workload
// as, or "" when the project directory's owner cannot be read.
//
// It is a method rather than an inline block in buildRequest because the
// staging of credential files needs the same answer: files owned by the
// control-plane user are unreadable to the sandbox, so secrets.go has to chown
// to exactly this UID and must not re-derive it independently.
func (e *Executor) sandboxUser(workDir string) string {
	info, err := os.Stat(workDir)
	if err != nil {
		return ""
	}
	owner, ok := fileOwner(info)
	if !ok {
		return ""
	}
	return strconv.Itoa(owner.uid) + ":" + strconv.Itoa(owner.gid)
}

// resolveWorkDir validates and canonicalises the project directory. Unlike
// localprocess, an empty WorkDir is an error: a container must bind-mount
// something, and silently mounting the control plane's cwd would expose
// whatever happens to be there.
func (e *Executor) resolveWorkDir(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("%w: the %s executor requires work_dir — it is the only host path the sandbox can see",
			executor.ErrInvalidSpec, executor.KindContainer)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("%w: work_dir %q: %w", executor.ErrInvalidSpec, dir, err)
	}
	// Resolve symlinks so the bind mount source is the real directory. A
	// symlinked project would otherwise mount the link's target without the
	// operator's path appearing anywhere in the audit trail.
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("%w: work_dir %q: %w", executor.ErrInvalidSpec, dir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: work_dir %q is not a directory", executor.ErrInvalidSpec, dir)
	}
	return abs, nil
}

// refuseControlPlaneTree refuses to bind tree when it is the hub's own
// directory, controlPlane: its .cloop holds the control plane — every
// project's state, the sealed credentials, the role bindings, the audit
// trail — and a sandbox given it read-write could rewrite them (Task 20500).
// An empty controlPlane checks nothing.
func refuseControlPlaneTree(controlPlane, tree, executorID string) error {
	if strings.TrimSpace(controlPlane) == "" || strings.TrimSpace(tree) == "" {
		return nil
	}
	cp, err := projectconfine.Canonical(controlPlane)
	if err != nil {
		return nil // no control plane to protect: it does not exist
	}
	t, err := projectconfine.Canonical(tree)
	if err != nil {
		return fmt.Errorf("%w: work_dir %q: %w", executor.ErrInvalidSpec, tree, err)
	}
	if t != cp {
		return nil
	}
	return fmt.Errorf("%w: the %s executor will not bind %s into a sandbox: it is the hub's own directory, whose "+
		".cloop holds the control plane — every project's state, the sealed credentials and the audit trail — "+
		"which a sandbox given it could rewrite. Register the project from a directory of its own; on a hub "+
		"that allows host execution it can instead run on the hub's host, unconfined, once it is listed in "+
		"executors.host_sandbox.opt_out", executor.ErrUnsupported, executorID, t)
}

// sandboxMounts converts a Spec's workspace-relative mounts into binds.
//
// The source is resolved against the already-canonicalised workDir and then
// re-checked for containment. executor.SpecMount.Validate has already refused
// "..", but re-deriving the containment here is not redundant: workDir has been
// through EvalSymlinks and the join has not, so a symlink *inside* the project
// tree pointing at /etc is a path this check catches and the syntactic one
// cannot.
func sandboxMounts(spec executor.Spec, workDir, selinuxLabel string) ([]mount, error) {
	if len(spec.Mounts) == 0 {
		return nil, nil
	}
	out := make([]mount, 0, len(spec.Mounts))
	for i, m := range spec.Mounts {
		if err := m.Validate(); err != nil {
			return nil, fmt.Errorf("container: mount[%d]: %w", i, err)
		}
		host := filepath.Join(workDir, filepath.FromSlash(m.Source))
		if resolved, err := filepath.EvalSymlinks(host); err == nil {
			host = resolved
		}
		// filepath.Rel is the containment test rather than a string prefix
		// check, which would accept "/workspace-evil" as being inside
		// "/workspace".
		rel, err := filepath.Rel(workDir, host)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf(
				"%w: mount source %q resolves to %s, which is outside the project workspace",
				executor.ErrInvalidSpec, m.Source, host)
		}
		out = append(out, mount{
			HostPath:     host,
			TargetPath:   m.Target,
			ReadOnly:     m.ReadOnly,
			SELinuxLabel: selinuxLabel,
		})
	}
	return out, nil
}

// grantedRepoMounts renders Spec.HostMounts — the repositories a local_repo
// grant opened — as binds.
//
// It is separate from sandboxMounts because the two have opposite containment
// rules and merging them would mean one function with a flag deciding whether
// escaping the workspace is allowed. Here the source is *expected* to be
// outside the workspace: that is what the grant is for. What the driver
// re-checks instead is that the path is absolute, clean and free of the
// characters that would let it re-parse into something else at the -v flag —
// and that it exists, because a bind of a missing source is a directory the
// runtimes silently create as root-owned and empty.
func grantedRepoMounts(spec executor.Spec) ([]mount, error) {
	if len(spec.HostMounts) == 0 {
		return nil, nil
	}
	// The whole-list check catches duplicate targets, which no per-entry
	// validation can see.
	if err := executor.ValidateHostMounts(spec.HostMounts); err != nil {
		return nil, fmt.Errorf("container: %w", err)
	}
	out := make([]mount, 0, len(spec.HostMounts))
	for i, m := range spec.HostMounts {
		// buildCommand refuses this too, but generically ("extra mount may not
		// shadow /workspace"). Catching it here lets the message name the
		// grant, which is the only thing the operator can act on: the fix is
		// to change a constraint, not to change the spec.
		if m.Target == ContainerWorkspace {
			return nil, fmt.Errorf(
				"%w: host mount[%d] (%s) targets %s, which would replace the project's own source tree",
				executor.ErrInvalidSpec, i, m.Name, ContainerWorkspace)
		}
		// Stat, deliberately not EvalSymlinks. The broker already resolved
		// this path and checked it against the granted root, which is the only
		// place that root is known; re-resolving here would follow whatever
		// links exist *now* with nothing to check them against, so a component
		// swapped between the lease and this call would move the bind out of
		// the root. The only thing the driver needs to establish is that the
		// source exists, because both runtimes create a missing bind source as
		// an empty root-owned directory — which yields a sandbox whose
		// /repos/api is present and empty, the exact failure that looks like a
		// working run.
		if _, err := os.Stat(m.Source); err != nil {
			return nil, fmt.Errorf(
				"%w: host mount[%d] source %q is not readable on this executor: %v",
				executor.ErrInvalidSpec, i, m.Source, err)
		}
		out = append(out, mount{
			HostPath:   m.Source,
			TargetPath: m.Target,
			ReadOnly:   m.ReadOnly,
			// No SELinux label, unlike sandboxMounts. A label of "Z" makes the
			// runtime *recursively relabel the source*, and this source is the
			// developer's own checkout rather than a directory cloop owns —
			// relabelling it would break their editor and their shell on a
			// tree cloop was only lent. An operator on an enforcing host gets a
			// permission error they can fix per-directory; the alternative is
			// cloop silently rewriting labels outside its own state.
		})
	}
	return out, nil
}

// buildRequest turns a Spec plus this executor's options into a runRequest.
func (e *Executor) buildRequest(spec executor.Spec, workDir string, extraMounts []mount) (runRequest, error) {
	return e.buildRequestFor(spec, workDir, workDir, extraMounts)
}

// buildRequestFor is buildRequest with the tree mounted at /workspace named
// separately from the project directory: they differ for a feature workload,
// whose tree is the checkout stageFeature built (see feature.go).
func (e *Executor) buildRequestFor(spec executor.Spec, workDir, tree string, extraMounts []mount) (runRequest, error) {
	// Bind is this driver's answer to the workspace question, and it is a
	// deliberate one rather than a missing feature.
	//
	// The container's /workspace *is* the host's project directory: the same
	// inodes, mounted through. The tree is therefore already present before the
	// container exists, which is why Capabilities reports SharesHostFilesystem
	// and why WorkspaceBind, WorkspaceNone and the unspecified zero value all
	// pass through untouched — none of them asks this driver to do anything.
	//
	// WorkspaceGit is the one that cannot be honoured, and honouring it would be
	// worse than refusing. A clone into that path is a clone into the operator's
	// own checkout: `git init` over their .git, a fetch over their objects, and
	// a detached checkout over their uncommitted work, on the machine they are
	// sitting at. The tree they would lose is not reconstructible from anything
	// cloop holds.
	if spec.Workspace.Kind == executor.WorkspaceGit {
		return runRequest{}, fmt.Errorf(
			"%w: the %s executor bind-mounts the project directory, so the source tree is already "+
				"at %s and cloning into it would overwrite the operator's own checkout; "+
				"use a bind workspace here, or dispatch a git workspace to a Kubernetes or remote "+
				"executor, which provision into a volume of their own",
			executor.ErrUnsupported, executor.KindContainer, workDir)
	}
	handleID := newHandleID()
	name := ContainerName(workDir, handleID)

	req := runRequest{
		Runtime:    e.rt,
		OCIRuntime: e.opts.OCIRuntime,
		Image:      e.opts.Image,
		Name:       name,
		// The tree is the project directory, except for a feature workload,
		// whose tree is the standalone checkout stageFeature built.
		Workspace: mount{
			HostPath:     tree,
			TargetPath:   ContainerWorkspace,
			SELinuxLabel: e.opts.SELinuxLabel,
		},
		Network:   e.opts.Network,
		AddHosts:  e.opts.AllowHosts,
		ExtraArgs: e.opts.ExtraArgs,
		AllowRoot: e.opts.AllowRootUser,
		Argv:      spec.Argv,
		Detach:    true,
		Labels: map[string]string{
			LabelManaged:  "true",
			LabelExecutor: e.id,
			LabelHandle:   handleID,
			LabelProject:  workDir,
		},
	}
	for _, m := range extraMounts {
		if e.opts.SELinuxLabel != "" && m.SELinuxLabel == "" {
			m.SELinuxLabel = e.opts.SELinuxLabel
		}
		req.ExtraMounts = append(req.ExtraMounts, m)
	}
	specMounts, err := sandboxMounts(spec, tree, e.opts.SELinuxLabel)
	if err != nil {
		return runRequest{}, err
	}
	req.ExtraMounts = append(req.ExtraMounts, specMounts...)

	hostMounts, err := grantedRepoMounts(spec)
	if err != nil {
		return runRequest{}, err
	}
	req.ExtraMounts = append(req.ExtraMounts, hostMounts...)

	if len(spec.Devices) > 0 {
		if err := executor.ValidateDevices(spec.Devices); err != nil {
			return runRequest{}, err
		}
		// The same refusal Capabilities advertises, enforced where the flag is
		// rendered: a Spec reaches this driver through placement, persistence
		// and a remote agent, and not every path consults the capability.
		if executor.IsKernelIsolatedRuntime(e.opts.OCIRuntime) {
			return runRequest{}, fmt.Errorf("%w: the %s executor runs sandboxes under %q, which serves "+
				"device files from its own kernel, so the %s it was asked to pass through could not be "+
				"opened inside the sandbox; use the engine's default runtime for hardware access",
				executor.ErrUnsupported, e.id, e.opts.OCIRuntime,
				strings.Join(executor.DeviceNames(spec.Devices), ", "))
		}
		// Copied rather than aliased. The Spec outlives this request and is
		// persisted by executorstore, so a driver that mutated the slice would
		// be rewriting the record of what was dispatched.
		req.Devices = append([]executor.HostDevice(nil), spec.Devices...)
		req.Labels[LabelDevices] = strings.Join(executor.DeviceNames(spec.Devices), ",")
	}
	if len(spec.Interfaces) > 0 {
		if err := executor.ValidateInterfaces(spec.Interfaces); err != nil {
			return runRequest{}, err
		}
		// Recorded as a label rather than rendered into argv, because unlike
		// devices there is no flag to render: the move happens after the run.
		// The label is what lets `docker inspect` answer which segments a
		// running sandbox holds, which is the question an operator asks when
		// an interface is missing from the host.
		req.Labels[LabelInterfaces] = strings.Join(executor.InterfaceNames(spec.Interfaces), ",")
	}

	// A sandbox spec may take the network away and may never add one, so this
	// is an assignment in one direction only. See executor.Spec.DisableNetwork.
	//
	// EgressScopeNone joins it here rather than being handled with the other
	// scopes below, because taking the interfaces away is not a filter: it needs
	// no bridge, no nft and no privilege, so it must not depend on a filter
	// being installable.
	if spec.DisableNetwork || spec.EgressScope.RemovesNetwork() {
		req.Network = NetworkNone
		// --add-host entries are name pins for a network that no longer
		// exists; both runtimes reject them alongside --network=none.
		req.AddHosts = nil
	}
	if spec.EgressScope != "" {
		req.Labels[LabelEgressScope] = string(spec.EgressScope)
	}
	if spec.SandboxHash != "" {
		req.Labels[LabelSandboxHash] = spec.SandboxHash
	}

	// Spec limits override the executor's configured defaults: the per-run
	// request is more specific than the per-executor policy.
	req.CPUs = e.opts.CPUs
	if spec.ResourceLimits.CPUMillis > 0 {
		req.CPUs = float64(spec.ResourceLimits.CPUMillis) / 1000.0
	}
	req.MemoryMB = e.opts.MemoryMB
	if spec.ResourceLimits.MemoryMB > 0 {
		req.MemoryMB = spec.ResourceLimits.MemoryMB
	}
	req.PIDsLimit = e.opts.PIDsLimit
	if spec.ResourceLimits.PIDs > 0 {
		req.PIDsLimit = spec.ResourceLimits.PIDs
	}
	// The workspace's disk limit (Task 20405). There is no executor-level
	// default to resolve it against, so the request is the starting point.
	// It is held by sampling the workspace rather than by a runtime flag:
	// --storage-opt size= bounds the writable layer, which is read-only here
	// and is not where the work goes. See disklimit.go.
	req.DiskMB = spec.ResourceLimits.DiskMB

	// Then the operator's ceiling, which is not a default and so gets the last
	// word over both of the lines above (Task 20301).
	//
	// It has to be applied *here*, after the request has been resolved against
	// the configured default, rather than onto the Spec before dispatch. A
	// ceiling written onto the Spec would arrive as a stated request and win the
	// comparison above — so on a hub configured `memory: 4g` under an 8 GB
	// ceiling, a project that asked for nothing would be handed 8 GB and the
	// ceiling would have *raised* its allowance. Here, `min` is the only thing
	// it can do.
	//
	// A resolved value of zero is the case the ceiling exists for: no request
	// and no configured default is an unbounded container, which is precisely
	// what a fleet-wide cap is meant to stop. BoundLimit fills those in.
	ceiling := executor.CeilingFor(spec.WorkDir, e.id)
	if !ceiling.IsZero() {
		req.CPUs = executor.BoundCPUs(req.CPUs, ceiling.CPUMillis)
		req.MemoryMB = executor.BoundLimit(req.MemoryMB, ceiling.MemoryMB)
		// A negative PIDsLimit is the runtimes' "unlimited" sentinel, which an
		// operator may set on the executor and a ceiling must still override.
		// BoundLimit reads it as "nothing has bounded this yet" and returns the
		// cap, which is the intended reading.
		req.PIDsLimit = executor.BoundLimit(req.PIDsLimit, ceiling.PIDs)
		// Disk exactly as memory: a stated request is lowered to the cap and
		// an unstated one is given it. Before this, the Executors panel's Disk
		// field capped an executor at nothing, and said nothing.
		req.DiskMB = executor.BoundLimit(req.DiskMB, ceiling.DiskMB)
	}
	if req.DiskMB > 0 {
		req.DiskLimitSource = executor.DiskLimitSourceOf(spec, req.DiskMB, ceiling)
		req.Labels[LabelDiskLimit] = strconv.Itoa(req.DiskMB)
	}

	// User mapping. Rootless podman maps the invoking user with keep-id, so
	// bind-mounted files keep their ownership without a --user flag. Rootful
	// runtimes get an explicit UID taken from the project directory's owner,
	// which is both the least privilege available and the only choice that
	// leaves files readable on the host afterwards.
	if e.rt.Rootless {
		req.KeepID = true
	} else if tree != workDir {
		// A feature workload, whose tree was staged for its project's owner.
		req.User = e.sandboxUser(executor.PolicyProjectPath(workDir))
	} else {
		req.User = e.sandboxUser(workDir)
	}
	req.GroupAdd = append([]string(nil), e.opts.GroupAdd...)

	// Environment: names into argv, values into the runtime CLI's own
	// environment. A nil Spec.Env forwards nothing (see the package doc).
	for _, kv := range spec.Env {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			return runRequest{}, fmt.Errorf("%w: env %q is not in K=V form", executor.ErrInvalidSpec, kv)
		}
		req.EnvNames = append(req.EnvNames, kv[:i])
	}
	req.Env = runtimeCLIEnv(spec.Env)

	// Spec labels are observability metadata; namespace them so they cannot
	// collide with the driver's own reaping labels.
	for k, v := range spec.Labels {
		key := "cloop.spec." + sanitizeLabelKeySegment(k)
		if _, taken := req.Labels[key]; !taken {
			req.Labels[key] = v
		}
	}

	return req, nil
}

// runtimeCLIEnv builds the environment for the runtime CLI process.
//
// The CLI itself needs the host environment to work at all — PATH to find
// its helpers, HOME and XDG_RUNTIME_DIR for podman's storage, DOCKER_HOST to
// find the daemon. The workload's own variables are layered on top; only
// those named in EnvNames are forwarded into the container, so the rest of
// the host environment stays on the host side of the boundary.
func runtimeCLIEnv(specEnv []string) []string {
	if len(specEnv) == 0 {
		return nil
	}
	env := os.Environ()
	return append(env, specEnv...)
}

// pump follows the container's log stream, reaps it, and records the terminal
// status.
//
// Ordering matters: the bus is closed only after the status is final, because
// a consumer that sees its stream close is entitled to read a terminal Status
// immediately — executor.Run depends on it.
func (e *Executor) pump(ctx context.Context, rec *record) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "container: log pump panic recovered (handle %s): %v\n", rec.id, r)
			e.finish(rec, executor.StateFailed, -1, fmt.Sprintf("log pump panic: %v", r))
		}
	}()

	if err := e.followLogs(ctx, rec); err != nil {
		// Losing the log stream is not fatal to the workload — the container
		// keeps running — but it does mean the UI goes quiet. Surface it in
		// the stream itself so the gap is visible rather than mysterious.
		rec.bus.Emit(fmt.Sprintf("\n[cloop] log stream ended early: %v\n", err))
	}

	state, exitCode, errMsg := e.reap(ctx, rec)
	e.finish(rec, state, exitCode, errMsg)
}

// followLogs runs `<runtime> logs -f` and forwards every chunk to the bus.
// It returns when the container exits (the follower exits with it) or when
// ctx is cancelled.
func (e *Executor) followLogs(ctx context.Context, rec *record) error {
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create log pipe: %w", err)
	}

	cmd := commandContext(ctx, e.rt.Path, "logs", "--follow", rec.name)
	// Merge the runtime's stdout and stderr: the container's own streams are
	// already interleaved by the log driver, and the UI renders one stream.
	cmd.Stdout = pipeW
	cmd.Stderr = pipeW
	if err := cmd.Start(); err != nil {
		_ = pipeR.Close()
		_ = pipeW.Close()
		return fmt.Errorf("start log follower: %w", err)
	}
	// The parent never writes; closing its end is what turns the child's
	// exit into an EOF for the reader.
	_ = pipeW.Close()

	buf := make([]byte, readChunkSize)
	for {
		n, readErr := pipeR.Read(buf)
		if n > 0 {
			rec.bus.Emit(string(buf[:n]))
			if rec.feature != nil {
				// A feature's write-back reports through its output, the one
				// channel out of the sandbox; see feature.go.
				rec.feature.scanner.Observe(string(buf[:n]))
			}
		}
		if readErr != nil {
			break
		}
	}
	_ = pipeR.Close()
	_ = cmd.Wait()
	return nil
}

// reap waits for the container to exit and maps the outcome onto executor
// state. It is called after the log follower returns, at which point the
// container has normally already exited and `wait` returns immediately.
func (e *Executor) reap(ctx context.Context, rec *record) (executor.State, int, string) {
	// No timeout on `wait`: the container may legitimately still be running
	// if the log follower died early, and inventing a deadline here would
	// mark a live workload as failed.
	waitRes, err := runCLI(ctx, e.rt, nil, "wait", rec.name)
	if err != nil {
		if ctx.Err() != nil {
			return executor.StateUnknown, -1, "control plane stopped following this container"
		}
		return executor.StateFailed, -1, fmt.Sprintf("could not wait for container: %v", err)
	}
	if waitRes.ExitCode != 0 {
		// `wait` itself failing usually means the container vanished — it
		// was removed out from under us, which we cannot distinguish from a
		// clean exit we missed.
		return executor.StateFailed, -1, fmt.Sprintf("container %s could not be waited on: %s",
			rec.name, firstLine(waitRes.Stderr))
	}

	code, parseErr := strconv.Atoi(strings.TrimSpace(waitRes.Stdout))
	if parseErr != nil {
		return executor.StateFailed, -1, fmt.Sprintf("unparsable exit status %q from %s wait",
			strings.TrimSpace(waitRes.Stdout), e.rt.Name)
	}

	state, msg := classifyExit(code, e.inspectState(ctx, rec.name))
	e.removeContainer(ctx, rec.name)
	return state, code, msg
}

// inspectDetail is the subset of `inspect` output the driver interprets.
type inspectDetail struct {
	OOMKilled bool
	ExitCode  int
	Found     bool
}

// inspectState reads the container's final state. Failure is non-fatal: the
// exit code alone already classifies the outcome, and inspect is only needed
// to tell "killed" from "killed by the memory cap".
func (e *Executor) inspectState(ctx context.Context, name string) inspectDetail {
	res, err := runCLITimeout(ctx, e.rt, shortCmdTimeout, "inspect", "--format", "{{json .State}}", name)
	if err != nil || res.ExitCode != 0 {
		return inspectDetail{}
	}
	var st struct {
		OOMKilled bool `json:"OOMKilled"`
		ExitCode  int  `json:"ExitCode"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &st); err != nil {
		return inspectDetail{}
	}
	return inspectDetail{OOMKilled: st.OOMKilled, ExitCode: st.ExitCode, Found: true}
}

// oomKilledMessage is classifyExit's account of a container the kernel's OOM
// killer took, which a disk-limit stop racing it must not claim.
const oomKilledMessage = "the workload exceeded its memory limit and was killed by the kernel OOM killer"

// classifyExit maps a container exit code onto an executor state plus a
// human explanation.
//
// The 125/126/127 trio is the runtimes' shared convention for "the container
// never really ran", and conflating those with a workload that exited
// non-zero sends operators hunting for a bug in their task instead of a
// broken image. 128+N is death by signal N.
func classifyExit(code int, detail inspectDetail) (executor.State, string) {
	switch {
	case detail.OOMKilled:
		return executor.StateKilled, oomKilledMessage
	case code == 0:
		return executor.StateExited, ""
	case code == 125:
		return executor.StateFailed, "the container runtime itself failed to run the container (exit 125)"
	case code == 126:
		return executor.StateFailed, "the command could not be invoked — check that it is executable in the image (exit 126)"
	case code == 127:
		return executor.StateFailed, "the command was not found in the image (exit 127) — is the sandbox image missing the harness?"
	case code == 137:
		return executor.StateKilled, "the workload was killed (SIGKILL) — a timeout, a manual stop, or the memory cap"
	case code == 143:
		return executor.StateKilled, "the workload was terminated (SIGTERM)"
	case code > 128 && code < 165:
		return executor.StateKilled, fmt.Sprintf("the workload was killed by signal %d", code-128)
	default:
		return executor.StateExited, ""
	}
}

// isNameCollision reports whether a failed `run` was rejected because the
// container name is already taken. Both runtimes phrase this as some form of
// "name ... is already in use".
func isNameCollision(stderr string) bool {
	return strings.Contains(strings.ToLower(stderr), "already in use")
}

// explainRunFailure turns a failed `run` into an actionable error. The
// runtimes report these as plain stderr text, so matching on it is the only
// option — but the fallback always includes the raw message, so an
// unrecognised failure is still legible.
func explainRunFailure(rt Runtime, image string, res cliResult) error {
	stderr := failureLine(res.Stderr)
	lower := strings.ToLower(stderr)
	switch {
	case strings.Contains(lower, "no such image"),
		strings.Contains(lower, "image not known"),
		strings.Contains(lower, "unable to find image"),
		strings.Contains(lower, "manifest unknown"):
		return fmt.Errorf("container: image %s is not present locally and this driver never pulls implicitly — "+
			"run `%s pull %s` (runtime said: %s)", image, rt.Name, image, stderr)
	case strings.Contains(lower, "permission denied"), strings.Contains(lower, "connect: permission denied"):
		return fmt.Errorf("container: %s refused the request: %s — "+
			"the control-plane user may lack access to the runtime socket", rt.Name, stderr)
	case strings.Contains(lower, "cannot connect"), strings.Contains(lower, "is the docker daemon running"):
		return fmt.Errorf("container: cannot reach the %s daemon: %s — start it and retry", rt.Name, stderr)
	case strings.Contains(lower, "already in use"):
		return fmt.Errorf("container: name collision starting the sandbox: %s — "+
			"run `%s rm` on the stale container or `cloop executor reap`", stderr, rt.Name)
	case strings.Contains(lower, "invalid argument") && strings.Contains(lower, "cgroup"):
		return fmt.Errorf("container: the runtime could not apply resource limits: %s — "+
			"rootless podman needs cgroup v2 delegation for --cpus/--memory", stderr)
	default:
		if stderr == "" {
			stderr = firstLine(res.Stdout)
		}
		return fmt.Errorf("container: %s run failed (exit %d): %s", rt.Name, res.ExitCode, stderr)
	}
}

// Signal implements executor.Executor by asking the runtime to deliver the
// signal, rather than signalling a host PID: the container's PID namespace
// means the host PID and the in-container PID 1 are different numbers, and
// only the runtime knows the mapping.
func (e *Executor) Signal(ctx context.Context, handleID string, sig executor.Signal) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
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
	name := rec.name
	ifaces := rec.interfaces
	rec.mu.Unlock()
	if !running {
		// The caller wanted it stopped and it is stopped.
		return nil
	}

	// Return the host's interfaces before the signal, because this is the last
	// moment at which they can be returned at all.
	//
	// The namespace dies with the workload, and the kernel's teardown rules
	// then decide: a physical NIC is handed back to the initial namespace and a
	// veth is *deleted*, taking the peer on the host with it. So a bench built
	// out of veth pairs — the usual way to wire a sandbox onto a bridge —
	// survives a stop only if the move happens while the container is still up.
	//
	// Best-effort on purpose. Every failure here is a diagnostic about
	// interfaces that will be reclaimed by the kernel one way or another
	// moments later, and none of them is a reason to refuse to stop a
	// workload the caller asked to stop.
	if len(ifaces) > 0 {
		detachInterfaces(ctx, e.recordPID(ctx, name), ifaces)
	}

	if sig == executor.SignalKill {
		// Record intent before delivering, so a Status read racing the
		// reaper reports "killed" rather than a bare non-zero exit.
		rec.markKilled("killed by signal request")
	}

	res, err := runCLITimeout(ctx, e.rt, shortCmdTimeout, "kill", "--signal", osSignalName(sig), name)
	if err != nil {
		return fmt.Errorf("container: signal %s to %s: %w", sig, name, err)
	}
	if res.ExitCode != 0 {
		lower := strings.ToLower(res.Stderr)
		// Losing the race with a container that just exited is success:
		// the requested end state holds.
		if strings.Contains(lower, "not running") || strings.Contains(lower, "no such container") ||
			strings.Contains(lower, "is not running") {
			return nil
		}
		return fmt.Errorf("container: signal %s to %s failed: %s", sig, name, firstLine(res.Stderr))
	}
	return nil
}

// recordPID is containerPID for the paths that have no use for the error.
//
// A stop racing a container that has just exited is the expected case rather
// than a fault, and it reports 0 — which detachInterfaces reads as "nothing to
// do" without needing to distinguish it from a genuine failure.
func (e *Executor) recordPID(ctx context.Context, name string) int {
	pid, err := e.containerPID(ctx, name)
	if err != nil {
		return 0
	}
	return pid
}

// osSignalName maps the driver-independent signal onto the name both
// runtimes' `kill --signal` accepts.
func osSignalName(sig executor.Signal) string {
	switch sig {
	case executor.SignalInterrupt:
		return "SIGINT"
	case executor.SignalTerminate:
		return "SIGTERM"
	default:
		return "SIGKILL"
	}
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
	st := executor.Status{
		HandleID:   rec.id,
		ExecutorID: e.id,
		State:      rec.state,
		ExitCode:   rec.exitCode,
		StartedAt:  rec.startedAt,
		FinishedAt: rec.finishedAt,
		Error:      rec.errMsg,
	}
	if rec.feature != nil && rec.state.Terminal() {
		st.WriteBack = rec.feature.writeBack()
	}
	rec.applyDiskOutcome(&st)
	return st, nil
}

// HandleStatuses implements executor.Lister from the driver's own bookkeeping. It
// deliberately does not shell out to `podman ps`: the Executors panel reads
// this for every card it renders, and a wedged runtime socket would turn a
// status column into a page-load stall. Containers this process did not start
// are not ours to report on anyway.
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

	// Per-record locks are taken outside e.mu, matching the lock order the
	// log pump uses.
	out := make([]executor.Status, 0, len(recs))
	for _, rec := range recs {
		rec.mu.Lock()
		st := executor.Status{
			HandleID:   rec.id,
			ExecutorID: e.id,
			State:      rec.state,
			ExitCode:   rec.exitCode,
			StartedAt:  rec.startedAt,
			FinishedAt: rec.finishedAt,
			Error:      rec.errMsg,
		}
		rec.applyDiskOutcome(&st)
		out = append(out, st)
		rec.mu.Unlock()
	}
	return out, nil
}

// Stream implements executor.Executor.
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
	return rec.bus.Subscribe(ctx), nil
}

// ContainerName derives the deterministic container name for a run:
// cloop-<projectSlug>-<runID>.
//
// Deterministic naming is what makes orphans reapable. A control plane killed
// mid-run leaves containers behind with no in-memory record; `cloop executor
// reap` finds them by the cloop.managed label, and an operator reading
// `podman ps` can tell at a glance which project a container belongs to.
func ContainerName(workDir, runID string) string {
	slug := projectSlug(workDir)
	id := strings.TrimPrefix(runID, "c-")
	name := "cloop-" + slug + "-" + id
	if len(name) > 128 {
		name = name[:128]
	}
	return name
}

// projectSlug reduces a project path to a name-safe fragment.
func projectSlug(workDir string) string {
	base := filepath.Base(strings.TrimSpace(workDir))
	if base == "." || base == string(os.PathSeparator) || base == "" {
		base = "project"
	}
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(base) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
		if b.Len() >= 32 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "project"
	}
	return slug
}

// Handles returns the IDs of every handle this executor still knows about,
// newest first.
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

// ReapedRunningSuffix marks an entry in ReapOrphans' result as a container
// that was still running when it was collected, rather than one that had
// already exited.
//
// The distinction has to travel in the string because the result is a
// []string the caller renders more or less verbatim, and the two cases mean
// very different things to whoever reads that line: an exited orphan was
// costing disk, a running one was burning a core with nobody reading its
// output — and, unlike the exited case, collecting it destroyed work in
// progress. A caller that wants to say so can test for this suffix.
const ReapedRunningSuffix = " (running)"

// ReapOrphans removes containers this control plane created but no longer
// tracks — the residue of a control plane that was killed mid-run.
//
// It collects two populations, and they are deliberately not symmetric.
//
// Exited containers are removed across every executor id: an exited container
// holds a name and a writable layer and nothing else. This executor's own
// untracked ones go at once. Another executor's go only once they have been
// exited for OrphanGracePeriod, because a peer that is alive reaps its
// container moments after it exits — with a `wait` that fails once the
// container is gone, so removing it first turned the peer's clean exit into a
// failed run, "could not be waited on" (Task 20349). The old reading of the
// worst case, a peer losing some unread `docker logs`, was wrong.
//
// Running containers are the case that actually costs something — before Task
// 20191 they were never touched at all, so a hub killed mid-run left a sandbox
// burning CPU forever, with nobody reading its output and no handle able to
// stop it — and they are also the case where a wrong answer destroys work in
// progress. So a running container is collected only when all of the
// following hold: it carries this executor's own id (two container executors
// on one host must not reap each other's work), it carries a handle label (a
// hand-made container wearing cloop.managed=true is not ours to kill), this
// executor does not track it, and the *runtime* says it has been running for
// longer than OrphanGracePeriod. See shouldReapRunningOrphan.
//
// An executor with a HandleStore adopts its own containers at construction and
// therefore tracks them, so this sweep only ever sees containers left by a
// process that had no durable store or whose rows were lost. That is the
// intended relationship between the two halves of Task 20191: rehydration
// saves the run, and reaping is what happens when it could not be saved.
//
// It returns the names of the containers removed, the running ones carrying
// ReapedRunningSuffix.
func (e *Executor) ReapOrphans(ctx context.Context) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	exited, err := e.listExited(ctx)
	if err != nil {
		return nil, err
	}
	own, err := e.listExited(ctx, "label="+LabelExecutor+"="+e.id)
	if err != nil {
		return nil, err
	}
	ownNames := make(map[string]struct{}, len(own))
	for _, name := range own {
		ownNames[name] = struct{}{}
	}

	live := e.liveContainerNames()
	// And whatever another hub member sharing this runtime is running
	// (Task 20354): absent from this process's map by design, and not orphans.
	for _, rec := range executor.TrackedElsewhere(e.handleStore(), e.id) {
		if name := strings.TrimSpace(rec.ExternalID); name != "" {
			live[name] = struct{}{}
		}
	}
	now := time.Now()
	grace := e.orphanGracePeriod()
	var removed []string
	for _, name := range exited {
		if _, tracked := live[name]; tracked {
			continue
		}
		if _, mine := ownNames[name]; !mine {
			finished, ferr := e.exitedAt(ctx, name)
			if ferr != nil {
				// Skip, never guess — the same rule as the running sweep.
				fmt.Fprintf(os.Stderr, "container: not reaping %s: %v\n", name, ferr)
				continue
			}
			if !shouldReapPeersExited(now, finished, grace) {
				continue
			}
		}
		if e.removeContainer(ctx, name) {
			removed = append(removed, name)
		}
	}

	running, runErr := e.reapRunningOrphans(ctx, live)
	removed = append(removed, running...)
	sort.Strings(removed)
	// Then the networks the containers above held, and any a dead process
	// left (Task 20502). Reported here rather than returned: callers count
	// what this returns as containers.
	for _, n := range e.reapIdleNetworks(ctx) {
		fmt.Fprintf(os.Stderr, "container: removed idle sandbox network %s\n", n)
	}
	if runErr != nil {
		// The exited sweep already succeeded and its removals really happened.
		// Returning them alongside the error rather than discarding them keeps
		// the caller's report honest: "removed these, and then the running
		// sweep failed" is actionable, "nothing removed" would be a lie.
		return removed, runErr
	}
	return removed, nil
}

// reapRunningOrphans kills and removes running containers this executor owns
// but does not track, once the runtime says they are older than the grace
// period. live is the tracked-name set, passed in so both halves of the sweep
// reason about the same snapshot.
func (e *Executor) reapRunningOrphans(ctx context.Context, live map[string]struct{}) ([]string, error) {
	// Only `running`. `paused` and `created` are deliberately out of scope:
	// neither burns CPU, and a `created` container is nearly always the
	// half-second-old product of a `run -d` that start() is about to either
	// track or clean up itself.
	res, err := runCLITimeout(ctx, e.rt, shortCmdTimeout,
		"ps", "--all",
		"--filter", "label="+LabelManaged+"=true",
		// Scoped to this executor's id, which the exited sweep above does not
		// do. Killing a peer's live sandbox is unrecoverable; removing its
		// exited one is not.
		"--filter", "label="+LabelExecutor+"="+e.id,
		// Key-only filter: the container must carry a handle label at all.
		// Both runtimes support the bare-key form, and it is the same
		// belt-and-braces the Kubernetes driver's selector applies with
		// LabelTaskID — an operator's hand-labelled container is not ours.
		"--filter", "label="+LabelHandle,
		"--filter", "status=running",
		// Tab-separated because {{.CreatedAt}} contains spaces, so the field
		// splitting the exited sweep uses would tear the timestamp apart.
		"--format", "{{.Names}}\t{{.CreatedAt}}")
	if err != nil {
		return nil, fmt.Errorf("container: list running orphans: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("container: list running orphans failed: %s", firstLine(res.Stderr))
	}

	now := time.Now()
	grace := e.orphanGracePeriod()
	var removed []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		name, created, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok || name == "" {
			continue
		}
		startedAt, perr := parseRuntimeTime(created)
		if perr != nil {
			// Skip, never guess. A runtime whose `ps` timestamp we cannot read
			// is a reason to leave its containers alone; substituting the
			// local clock would date every container to "just listed", which
			// is either always young (nothing is ever reaped) or, if someone
			// later inverts the comparison, always old (everything is).
			fmt.Fprintf(os.Stderr, "container: not reaping %s: %v\n", name, perr)
			continue
		}
		_, tracked := live[name]
		if !shouldReapRunningOrphan(now, startedAt, grace, tracked) {
			continue
		}
		// `rm --force` is SIGKILL plus removal in one call, and that is the
		// right amount of ceremony here. The Kubernetes driver offers a
		// termination grace period because a Pod's results live inside it; a
		// sandbox container's workspace is a bind mount whose writes are
		// already on the host's disk, and this container has by definition
		// been running unobserved for longer than the grace period. A polite
		// SIGTERM would buy a chance of a clean shutdown in exchange for
		// doubling the sweep's latency per orphan and a second failure mode
		// when the workload ignores it.
		if e.removeContainer(ctx, name) {
			removed = append(removed, name+ReapedRunningSuffix)
		}
	}
	return removed, nil
}

// orphanGracePeriod is OrphanGracePeriod with the default applied.
//
// Normalize already does this for an executor built by New, but the tests and
// the audit seam construct Executor values directly, and the field's zero
// value is the one setting under which the running sweep would be actively
// destructive. Defaulting at the point of use means no path can reach the
// comparison with zero.
func (e *Executor) orphanGracePeriod() time.Duration {
	if e.opts.OrphanGracePeriod > 0 {
		return e.opts.OrphanGracePeriod
	}
	return DefaultOrphanGracePeriod
}

// shouldReapRunningOrphan is the entire decision the running sweep makes,
// extracted as a pure function so it can be tested without a runtime.
//
// The grace period is not a courtesy, it is the correctness condition. `ps`
// returns a snapshot, and between that snapshot and the moment
// liveContainerNames is consulted a container can legitimately be both running
// and untracked:
//
//   - our own start() has had `run -d` return but has not yet reached the
//     e.handles insert. The container exists; the record that would protect
//     it does not, and the run is microseconds old.
//   - a second control plane sharing this runtime — a rolling restart, or a
//     developer's hub running next to the systemd one — is inside the same
//     window, possibly configured with the same executor id.
//
// Both windows are microseconds to milliseconds wide. Anything older than the
// grace period is a container whose owner is demonstrably gone, which is the
// only case worth killing.
//
// containerStart must be the runtime's own timestamp for the container, not
// the local clock at listing time. The listing time records when *we* looked,
// which is the same instant for a container that started an hour ago and one
// that started while the `ps` was in flight — precisely the two cases this
// function has to tell apart.
//
// Every uncertain input resolves to false: a container we cannot confidently
// date is a container we do not touch.
func shouldReapRunningOrphan(now, containerStart time.Time, grace time.Duration, tracked bool) bool {
	if tracked {
		return false
	}
	if grace <= 0 {
		// Refuse rather than treat zero as "reap on sight". Zero is what an
		// un-normalised Options carries, so honouring it would make the
		// least-configured executor the most destructive one.
		return false
	}
	if containerStart.IsZero() {
		return false
	}
	if containerStart.After(now) {
		// A container that claims to have started in the future means the
		// runtime's clock and ours disagree — a VM resumed from a snapshot, a
		// container inherited across an NTP step. Ageing it against our clock
		// would produce an arbitrary answer, so decline to have one.
		return false
	}
	return now.Sub(containerStart) >= grace
}

// shouldReapPeersExited decides whether an exited container another executor
// created has been abandoned: exited for at least grace. Unknown and future
// exit times are refused for the reasons shouldReapRunningOrphan gives.
func shouldReapPeersExited(now, finishedAt time.Time, grace time.Duration) bool {
	if grace <= 0 || finishedAt.IsZero() || finishedAt.After(now) {
		return false
	}
	return now.Sub(finishedAt) >= grace
}

// listExited returns the names of the exited cloop-managed containers matching
// the extra filters.
func (e *Executor) listExited(ctx context.Context, filters ...string) ([]string, error) {
	args := []string{"ps", "--all", "--filter", "label=" + LabelManaged + "=true",
		"--filter", "status=exited"}
	for _, f := range filters {
		args = append(args, "--filter", f)
	}
	args = append(args, "--format", "{{.Names}}")
	res, err := runCLITimeout(ctx, e.rt, shortCmdTimeout, args...)
	if err != nil {
		return nil, fmt.Errorf("container: list orphans: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("container: list orphans failed: %s", firstLine(res.Stderr))
	}
	return strings.Fields(res.Stdout), nil
}

// exitedAt returns when a container exited, as its runtime recorded it.
func (e *Executor) exitedAt(ctx context.Context, name string) (time.Time, error) {
	res, err := runCLITimeout(ctx, e.rt, shortCmdTimeout,
		"inspect", "--format", "{{.State.FinishedAt}}", name)
	if err != nil {
		return time.Time{}, fmt.Errorf("inspect: %w", err)
	}
	if res.ExitCode != 0 {
		return time.Time{}, fmt.Errorf("inspect: %s", firstLine(res.Stderr))
	}
	return parseRuntimeTime(strings.TrimSpace(res.Stdout))
}

// runtimeTimeLayouts are the timestamp formats the runtime CLIs emit.
//
// Both render a Go time.Time with its default String() layout for
// `ps --format {{.CreatedAt}}`, but they truncate differently — docker to the
// second, podman to the nanosecond — so the fractional part has to be
// optional, which is what the .999999999 form means when parsing. RFC3339 is
// listed too because docker's `inspect --format {{.State.StartedAt}}` uses it
// (while podman's uses the Go layout), so a caller that reaches for inspect
// instead of ps does not have to rediscover the discrepancy.
var runtimeTimeLayouts = []string{
	"2006-01-02 15:04:05.999999999 -0700 MST",
	time.RFC3339Nano,
}

// parseRuntimeTime reads a timestamp out of runtime CLI output.
//
// The zone *name* in the layout is decorative. Both runtimes emit a numeric
// offset next to it and time.Parse prefers the offset, so a hub in CEST
// reading "+0200 CEST" gets the right instant rather than the fabricated
// zero-offset zone Parse invents for an abbreviation it cannot resolve.
func parseRuntimeTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("the runtime reported no start time")
	}
	for _, layout := range runtimeTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognised runtime timestamp %q", s)
}

// taskIDFromLabels extracts the cloop task ID a Spec was dispatched for.
//
// executor.Spec has no typed task field — task identity travels in Labels,
// which is what the callers already populate under "task_id" (see
// cmd/executor_cmd.go and the Kubernetes driver's taskIDFrom, whose key list
// this mirrors so one driver's records are not searchable by a key the other's
// are not). So this is a parse, not a field read.
//
// Zero means "not task-bound", which is the honest answer for a smoke test or
// a hand-driven run and is exactly what HandleRecord.TaskID documents zero to
// mean. A label that is present but unparsable also yields zero rather than an
// error: a record that identifies the container is worth storing even when the
// bookkeeping metadata on it is junk.
func taskIDFromLabels(labels map[string]string) int {
	for _, key := range []string{"task_id", "task", "taskid"} {
		if n, err := strconv.Atoi(strings.TrimSpace(labels[key])); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// liveContainerNames is the set of container names this executor is actively
// tracking, so reaping never removes a container a live run still needs.
func (e *Executor) liveContainerNames() map[string]struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	names := make(map[string]struct{}, len(e.handles))
	for _, rec := range e.handles {
		rec.mu.Lock()
		if !rec.done {
			names[rec.name] = struct{}{}
		}
		rec.mu.Unlock()
	}
	return names
}

// removeContainer deletes a container, reporting whether it is now gone.
// Failure is logged rather than propagated: a leaked container is a cleanup
// problem, not a reason to fail the run whose output we already collected.
func (e *Executor) removeContainer(ctx context.Context, name string) bool {
	res, err := runCLITimeout(ctx, e.rt, shortCmdTimeout, "rm", "--force", name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "container: could not remove %s: %v\n", name, err)
		return false
	}
	if res.ExitCode != 0 {
		if strings.Contains(strings.ToLower(res.Stderr), "no such container") {
			return true
		}
		fmt.Fprintf(os.Stderr, "container: could not remove %s: %s\n", name, firstLine(res.Stderr))
		return false
	}
	return true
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
		if rec := e.handles[f.id]; rec != nil && rec.feature != nil {
			// Nothing can ask for its output once the handle is gone.
			rec.feature.remove()
		}
		delete(e.handles, f.id)
	}
}

// finish records the terminal state and releases every stream subscriber.
func (e *Executor) finish(rec *record, state executor.State, exitCode int, errMsg string) {
	rec.mu.Lock()
	if rec.done {
		rec.mu.Unlock()
		return
	}
	rec.done = true
	// A kill we requested wins over whatever the runtime reports afterwards,
	// and "whatever" is the operative word. markKilled is only ever called by
	// this driver — the timeout timer, an explicit Signal, a lease revocation —
	// so once it has run the workload's death is ours and anything the reaper
	// subsequently observes is a consequence of it.
	//
	// StateFailed has to be covered, not just StateExited. Revocation removes
	// the container with `rm --force`, so the reaper's `wait` then fails with
	// "no such container" and arrives here as StateFailed carrying that as the
	// reason. Promoting only from StateExited would report a revoked sandbox as
	// "failed: container … could not be waited on", erasing the one fact the
	// transcript needed to record: that a withdrawn credential killed it.
	if rec.state == executor.StateKilled || rec.killRequested {
		state = executor.StateKilled
		switch {
		case rec.killReason != "":
			errMsg = rec.killReason
		case rec.errMsg != "":
			errMsg = rec.errMsg
		}
		// Another of this driver's stops — a timeout, a Stop, a revocation —
		// is the cause on record, whatever the disk watchdog also wanted.
		rec.diskBreach = nil
	} else if rec.diskBreach != nil {
		// The disk stop is credited only for the death it causes: a SIGKILL
		// (exit 137) the OOM killer did not claim. A workload that ended on
		// its own before the stop landed keeps its own outcome — a clean exit
		// must not read as stopped at its limit.
		if exitCode == 137 && errMsg != oomKilledMessage {
			state = executor.StateKilled
			errMsg = diskStopReason(*rec.diskBreach)
		} else {
			rec.diskBreach = nil
		}
	}
	rec.state = state
	rec.exitCode = exitCode
	rec.finishedAt = time.Now()
	if errMsg != "" {
		rec.errMsg = errMsg
	}
	timer := rec.killTimer
	cancel := rec.cancelPump
	rec.mu.Unlock()

	// The workload is terminal, so its durable identity has no one left to
	// serve: nothing can reattach to a container that has exited, and reap has
	// already removed it. Dropping the row here is also what stops a container
	// that vanished from the runtime — `wait` fails, pump finishes it failed —
	// from leaving a row that every subsequent boot re-adopts and re-fails.
	//
	// It sits after the rec.done guard on purpose. finish is idempotent by
	// design (the kill timer's SIGKILL and the reaper race each other on every
	// timed-out run), and a delete outside the guard would turn that race into
	// two database writes per handle for no gain. It sits outside rec.mu
	// because the store is guarded by e.mu, and the lock order in this file is
	// e.mu before rec.mu — see liveContainerNames.
	e.mu.Lock()
	store := e.store
	e.mu.Unlock()
	executor.ForgetHandle(store, rec.id)

	if timer != nil {
		timer.Stop()
	}
	// The workload is terminal, so the credentials bound into it have nobody
	// left to serve. Wiping here rather than at container removal is
	// deliberate: finish is the one funnel every terminal path goes through —
	// normal exit, timeout kill, reaper, lost container — and a credential
	// that survives one of those is a credential that survives on the host
	// until the next reboot.
	rec.secretStage.remove()
	removeGitCA(rec.gitCADir)
	removeEgressTrust(rec.egressTrustDir)
	removeReadOnlyStage(rec.readOnlyDir)
	// A feature workload's tree and output wait for the hub to collect them,
	// but not forever. See feature.go.
	if rec.feature != nil && state.Terminal() {
		rec.feature.expireAfter(featureRetention)
	}
	// And the lease attribution with it, but only for a workload that is
	// actually over — the same gate ForgetHandle above carries. A handle
	// retired while its container keeps running must stay bound, or it would
	// stop answering HoldsLease while still holding the credential.
	if state.Terminal() {
		e.leases.Release(rec.id)
		// Before the network goes: the monitor keeps the sandbox's address
		// attributed for the log lines the kernel still holds (Task 20437).
		releaseDenials(rec)
		e.releaseTenantNetwork(rec.tenantNetwork)
	}

	// Close the bus only after the status is final; see pump's doc comment.
	rec.bus.Close()
	if cancel != nil {
		cancel()
	}
}

// armKillTimer schedules a SIGKILL after d and records reason as the cause.
//
// Shared by Start and by adoption (see rehydrate.go) so the timeout a restart
// resumes is enforced by exactly the same mechanism as the one it interrupted.
// A non-positive d fires immediately, which is what an adopted workload whose
// deadline already passed while the control plane was down deserves: the
// timeout expired, and the fact that nobody was watching when it did does not
// entitle the workload to more time.
func (e *Executor) armKillTimer(rec *record, d time.Duration, reason string) {
	if d < 0 {
		d = 0
	}
	timer := time.AfterFunc(d, func() {
		rec.markKilled(reason)
		killCtx, killCancel := context.WithTimeout(context.Background(), shortCmdTimeout)
		defer killCancel()
		_, _ = runCLI(killCtx, e.rt, nil, "kill", "--signal", "SIGKILL", rec.name)
	})
	// Under rec.mu because finish reads the field to stop the timer, and it
	// can run concurrently once the pump is up.
	rec.mu.Lock()
	rec.killTimer = timer
	rec.mu.Unlock()
}

// markKilled records that termination was requested. It does not deliver a
// signal.
// requestKill records the driver's intent to destroy this container, and why,
// without asserting that it has happened yet. Paired with abandonKill on the
// path where the destruction fails.
func (r *record) requestKill(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Terminal() {
		return
	}
	r.killRequested = true
	r.killReason = reason
}

// abandonKill withdraws a requestKill whose destruction did not happen, so a
// container that is still running is not later attributed to a cause that never
// took effect.
func (r *record) abandonKill() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.killRequested = false
	r.killReason = ""
}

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

// sanitizeLabelKeySegment makes an arbitrary Spec label key safe to append to
// the driver's "cloop.spec." prefix.
func sanitizeLabelKeySegment(k string) string {
	if len(k) > 64 {
		k = k[:64]
	}
	out := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case r == '.' || r == '_' || r == '-':
			return r
		default:
			return '_'
		}
	}, k)
	if out == "" {
		return "unnamed"
	}
	return out
}

// newHandleID returns a collision-resistant handle ID. It doubles as the run
// ID embedded in the container name, so a container can always be traced back
// to its handle.
func newHandleID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is essentially impossible; fall back to a
		// time-derived ID rather than panicking a control plane.
		return fmt.Sprintf("c-%x", time.Now().UnixNano())
	}
	return "c-" + hex.EncodeToString(b[:])
}

// rootless reports whether this executor's engine runs containers in a user
// namespace — rootless podman — which puts every network it creates out of the
// host packet filter's sight.
func (e *Executor) rootless() bool { return e.rt.Rootless }

// resolvConf writes, once per resolver list, the resolv.conf a filtered sandbox
// is given, and returns its path.
//
// The file is not per run: it holds no secret, its content is a pure function
// of the resolver list, and the name is derived from that content — so two
// sandboxes on one executor share it, and a changed list gets a new file rather
// than rewriting one a running sandbox has mounted. World-readable, because the
// sandbox runs as an unprivileged user who must be able to read it.
func (e *Executor) resolvConf(dns []string) (string, error) {
	return e.writeResolvConf("# Written by cloop: the resolvers this sandbox's egress filter allows.\n",
		dns, nil, []string{"edns0"})
}

// writeResolvConf stages a resolv.conf with the given nameservers, search list
// and options, and returns its path. Nameservers must be address literals;
// search domains and options must be single tokens, so nothing passed here can
// add a line of its own to the file.
func (e *Executor) writeResolvConf(header string, dns, search, options []string) (string, error) {
	var b strings.Builder
	b.WriteString(header)
	for _, d := range dns {
		a, err := netip.ParseAddr(strings.TrimSpace(d))
		if err != nil {
			return "", fmt.Errorf("container: resolver %q is not an address literal", d)
		}
		b.WriteString("nameserver " + a.String() + "\n")
	}
	if len(search) > 0 {
		for _, d := range search {
			if !resolvToken(d) {
				return "", fmt.Errorf("container: search domain %q is not one token", d)
			}
		}
		b.WriteString("search " + strings.Join(search, " ") + "\n")
	}
	if len(options) > 0 {
		for _, o := range options {
			if !resolvToken(o) {
				return "", fmt.Errorf("container: resolver option %q is not one token", o)
			}
		}
		b.WriteString("options " + strings.Join(options, " ") + "\n")
	}
	content := b.String()
	sum := sha256.Sum256([]byte(content))

	base := strings.TrimSpace(e.opts.StageDir)
	if base == "" {
		base = secretStageBase()
	}
	dir, err := resolvStageDir(base)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, sanitizeNetworkPart(e.id)+"-"+hex.EncodeToString(sum[:6])+".conf")
	if cur, err := os.ReadFile(path); err == nil && string(cur) == content {
		return path, nil
	}
	tmp, err := os.CreateTemp(dir, ".resolv-")
	if err != nil {
		return "", fmt.Errorf("container: stage resolv.conf: %w", err)
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("container: stage resolv.conf: %w", err)
	}
	_ = tmp.Close()
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("container: stage resolv.conf: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("container: stage resolv.conf: %w", err)
	}
	return path, nil
}

// resolvDirPrefix names the directory the resolv.conf files are staged in. The
// uid of whoever stages them is appended: see resolvStageDir.
const resolvDirPrefix = "cloop-resolv-"

// resolvStageDir returns the directory under base that this process stages
// resolv.conf files in, making it when it is not there.
//
// The name ends in the staging process's uid because base is usually shared
// and world-writable: a driver with no StageDir of its own stages in /dev/shm,
// and on a machine that is both a hub and an enrolled device — the common way
// to try the remote executor out — the hub's root process and the agent's
// service user stage into that one tmpfs. A single fixed name there is
// first-come-first-served: whoever ran first owns a 0755 directory the other
// cannot write in, and every container start by the other fails with
//
//	container: stage resolv.conf: open /dev/shm/cloop-resolv/.resolv-…: permission denied
//
// until the tmpfs is cleared, which on /dev/shm means a reboot. A directory
// per uid is owned by the process that has to write in it, every time, and
// needs nothing done by hand on the device.
//
// The uid is not a privacy boundary — the file holds no secret and is
// deliberately world-readable — it is only what keeps two accounts out of each
// other's way.
func resolvStageDir(base string) (string, error) {
	uid := os.Geteuid()
	dir := filepath.Join(base, resolvDirPrefix+strconv.Itoa(uid))
	if err := os.Mkdir(dir, 0o755); err != nil && !os.IsExist(err) {
		return "", fmt.Errorf("container: create %s: %w", dir, err)
	}
	// Lstat, not Stat: the base is world-writable, so another account may have
	// taken the name with a symlink, and staging through it would write this
	// process's files — as this process's user — wherever that account chose.
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("container: examine %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("container: %s is not a directory (mode %s), so this executor will not stage "+
			"resolv.conf through it; remove it", dir, fi.Mode())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != uid {
		return "", fmt.Errorf("container: %s belongs to uid %d, not to this process (uid %d); remove it",
			dir, st.Uid, uid)
	}
	// Ours, so the mode is ours to correct: a umask may have left it unwritable
	// to its owner, and an older cloop made it before this process's umask was
	// anything in particular.
	if fi.Mode().Perm() != 0o755 {
		if err := os.Chmod(dir, 0o755); err != nil {
			return "", fmt.Errorf("container: set the mode of %s: %w", dir, err)
		}
	}
	return dir, nil
}
