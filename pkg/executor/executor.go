// Package executor defines cloop's pluggable execution backend abstraction.
//
// Historically the Web UI spawned harness processes directly on the host with
// raw exec.Command. That hard-wired three assumptions that no longer hold as
// cloop moves toward a hostable, multi-tenant product:
//
//  1. the machine running the control plane is also the machine running the
//     agent (no remote or edge executors),
//  2. an agent run has the same privileges, filesystem, and network as the UI
//     server itself (no isolation boundary), and
//  3. process lifecycle is expressible only as an *os.Process (no container,
//     no sandbox, no RPC to a remote agent).
//
// This package replaces those assumptions with a driver interface. A driver
// ("executor") knows how to start a process-shaped workload somewhere, stream
// its output back, signal it, and report its status. Where "somewhere" is —
// this host, a container on this host, a sandbox on a remote edge device — is
// the driver's business, not the caller's.
//
// Drivers live in sub-packages (pkg/executor/localprocess is the first) and
// register themselves into a Registry. Callers never construct a driver
// directly; they call Resolve(projectPath) and get whichever executor that
// project is bound to.
//
// Security model: Resolve deliberately fails closed. When a project is bound
// to an executor that is not currently registered, Resolve returns
// ErrExecutorNotFound rather than silently falling back to the local host.
// A project pinned to an isolated executor must never be downgraded to
// host execution because the isolated backend happened to be unreachable.
package executor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/imagepolicy"
)

// Well-known executor kinds. Kind identifies the *driver implementation*;
// ID identifies a particular configured instance of that driver.
const (
	// KindLocalProcess runs workloads as child processes of the cloop
	// control plane, on the same host, with the same privileges. This is
	// the legacy behavior and offers no isolation.
	KindLocalProcess = "localprocess"

	// KindContainer runs workloads in a container runtime (Docker/Podman)
	// on the control-plane host.
	KindContainer = "container"

	// KindRemoteAgent runs workloads on a remote cloop executor agent that
	// enrolled itself with this control plane over an outbound connection.
	KindRemoteAgent = "remote"

	// KindKubernetes runs each workload as an ephemeral Pod in a Kubernetes
	// cluster, using a kubeconfig brokered as a short-lived lease rather than
	// a file on the control-plane host.
	KindKubernetes = "kubernetes"
)

// Isolation describes how strongly a driver separates a workload from the
// control-plane host. It is advisory metadata used by the UI and by policy
// checks such as strict no-host-execution mode.
type Isolation string

const (
	// IsolationNone: the workload shares the host's filesystem, network,
	// and user with the control plane.
	IsolationNone Isolation = "none"
	// IsolationContainer: the workload runs in a container with its own
	// filesystem and (optionally) network namespace.
	IsolationContainer Isolation = "container"
	// IsolationVM: the workload runs in a virtual machine or microVM.
	IsolationVM Isolation = "vm"
	// IsolationRemote: the workload runs on a different machine entirely.
	IsolationRemote Isolation = "remote"
)

// Capabilities advertises what a driver can and cannot do. Callers use it to
// degrade gracefully (e.g. hide a "Stop" button for a driver that cannot
// signal) rather than to attempt an operation and handle the error.
type Capabilities struct {
	// Isolation is the strength of the boundary between workload and host.
	Isolation Isolation `json:"isolation"`
	// Virtualized reports whether the workload runs behind a hypervisor — a
	// VM or microVM with a kernel of its own — rather than sharing the
	// executing machine's kernel.
	//
	// It is a separate field rather than a reading of Isolation because the
	// two answer different questions and a driver can need both. A Kata pod
	// on a remote cluster is IsolationRemote (the machine is not ours) *and*
	// virtualized (the kernel is not the node's); collapsing that into one
	// enum value would force every such driver to drop one of the two facts,
	// and Isolation is explicitly not a total order (see placement.go).
	//
	// It stays false unless the driver is certain. A requirement to run
	// virtualized is checked against this field, so a false positive places a
	// workload that must be behind a hypervisor onto one that is not.
	Virtualized bool `json:"virtualized,omitempty"`
	// KernelIsolated reports whether the workload's system calls are served
	// by something other than the executing machine's kernel — a guest
	// kernel in a VM, or gVisor's Sentry.
	//
	// Every virtualized executor is also kernel-isolated; the reverse does
	// not hold, and the gap between them is exactly gVisor. Before this
	// field existed a gVisor sandbox advertised the same capabilities as a
	// runc one, so the stronger boundary an operator had paid for was
	// invisible to placement and a project could not ask for it without
	// demanding a hypervisor it did not need.
	//
	// Like Virtualized it stays false unless the driver is certain, and for
	// the same reason: RequireKernelIsolation is checked against it, so a
	// false positive runs a workload on the host kernel it was told to stay
	// off.
	KernelIsolated bool `json:"kernel_isolated,omitempty"`
	// SupportsStream reports whether Stream returns live output. Drivers
	// that only persist output post-hoc set this false.
	SupportsStream bool `json:"supports_stream"`
	// SupportsSignal reports whether Signal can deliver signals to a
	// running handle.
	SupportsSignal bool `json:"supports_signal"`
	// SupportsResourceLimits reports whether Spec.ResourceLimits is
	// enforced. When false, limits in a Spec are ignored, not an error.
	SupportsResourceLimits bool `json:"supports_resource_limits"`
	// DiskEnforcement says how ResourceLimits.DiskMB is held, and is empty
	// where it is not (Task 20405). It is separate from SupportsResourceLimits
	// because a driver can enforce the other three and not this one: a remote
	// agent older than protocol v20 runs a container that bounds CPU and
	// memory and refuses a disk limit outright.
	DiskEnforcement DiskEnforcement `json:"disk_enforcement,omitempty"`
	// SharesHostFilesystem reports whether Spec.WorkDir refers to a path on
	// the control-plane host. False for remote and for containers with a
	// copied (rather than bind-mounted) workspace.
	SharesHostFilesystem bool `json:"shares_host_filesystem"`
	// NetworkEgress reports whether workloads can reach the network.
	NetworkEgress bool `json:"network_egress"`
	// FilteredEgress reports whether that reach is bounded at the IP layer
	// by a policy cloop installs — an nftables ruleset on the sandbox
	// bridge, an --internal runtime network, or a Kubernetes NetworkPolicy.
	//
	// It is separate from NetworkEgress because the two answer different
	// questions, and conflating them loses both. NetworkEgress says whether
	// the workload has an interface at all, which is what placement needs;
	// this says whether what it reaches through that interface is
	// constrained, which is what an operator auditing the fleet needs.
	//
	// False does not mean "nothing filters this" — a cluster may run its own
	// NetworkPolicy, an operator may firewall the host — it means cloop is
	// not the thing doing it and will not claim credit for it.
	FilteredEgress bool `json:"filtered_egress"`
	// SupportsImageOverride reports whether Spec.Image is honoured. It is
	// false for drivers with no image concept at all (localprocess) and for
	// drivers whose image is fixed by the operator, and it is what lets a
	// project carrying a .cloop/sandbox.yaml be refused *before* it runs
	// with the wrong toolchain rather than after.
	SupportsImageOverride bool `json:"supports_image_override"`
	// SupportsSandboxBuild reports whether Spec.SetupCommands can be baked
	// into a derived image. Building needs a builder on the executor, which
	// a driver that only schedules pre-built images does not have.
	SupportsSandboxBuild bool `json:"supports_sandbox_build"`
	// SupportsWorkspaceProvisioning reports whether this driver can
	// materialise a source tree itself (Spec.Workspace.Kind == "git").
	//
	// It is what makes a non-local executor honest. A driver that ignored the
	// field would start the harness in an empty directory, and the run would
	// look like a working run producing inexplicable output — which is the
	// exact failure this capability exists to turn into a refusal at
	// placement time. Drivers that share the host filesystem report false and
	// are given Kind "bind" instead, because their tree is already there.
	SupportsWorkspaceProvisioning bool `json:"supports_workspace_provisioning"`
	// SupportsProjectSeed reports whether this driver places Spec.ProjectSeed
	// into the workspace before the harness starts.
	//
	// Separate from SupportsWorkspaceProvisioning, which it always accompanies,
	// because the two failures look nothing alike. A driver that cannot
	// provision leaves an empty directory, and the harness says so loudly. A
	// driver that provisions but drops the seed produces a tree that is
	// entirely correct and a `cloop run` that exits on its first line with
	// "no cloop project found" — pointing at the project, which is fine, rather
	// than at the dispatch, which is not. A capability makes that a refusal at
	// placement time instead.
	SupportsProjectSeed bool `json:"supports_project_seed"`
	// ReturnsProjectState reports whether this driver brings a seeded run's
	// changes back — the tasks it finished or created, the steps, events and
	// cost rows it recorded — for the hub to merge into its own copy of the
	// project (Task 20339). See ProjectResultFetcher.
	//
	// It is SupportsProjectSeed's other half, and separate from it because a
	// driver can have one without the other: a v10–v12 remote agent places the
	// seed and returns nothing, which is exactly the gap that let a run finish
	// its task on a device while the dashboard kept showing it pending. The
	// hub reads this to tell "the run came back with no changes" from "this
	// executor cannot report any", and to say which in the project's journal.
	ReturnsProjectState bool `json:"returns_project_state"`
	// SupportsWriteBack reports whether this driver can return the files a
	// workload changed (Spec.WriteBack).
	//
	// Separate from SupportsWorkspaceProvisioning even though the same drivers
	// implement both, because they are two different halves of the run and a
	// driver can genuinely have one without the other — an executor that
	// shares the host filesystem needs neither, and one whose transport cannot
	// carry bytes back can fetch but not return. Every field a driver can
	// quietly drop needs a flag that says so, and this is the one whose
	// omission costs work rather than confusion.
	SupportsWriteBack bool `json:"supports_write_back"`
	// SupportsBranchBundle reports whether this driver can receive a git
	// branch shipped beside the Spec (Workspace.Branch and
	// Spec.BranchBundleFile) and build the workload's tree from it, leaving
	// the checkout on that branch (Task 20367).
	//
	// It is what lets a feature — a branch of a repository on the hub — run
	// in a sandbox at all, and it is separate from the provisioning and
	// write-back flags because a driver can have those and still have no way
	// to carry the bytes in: the Kubernetes driver clones and pushes, but a Pod
	// has no channel from the hub to receive a bundle through. A driver that
	// ignored the field would start the harness on the base commit, without
	// any of the feature's work, which is the run-on-the-wrong-code failure
	// this whole contract exists to refuse.
	SupportsBranchBundle bool `json:"supports_branch_bundle"`
	// SupportsSandboxMounts reports whether Spec.Mounts is honoured.
	//
	// It is tracked separately from SupportsImageOverride even though the same
	// two drivers implement both, because the failure mode of getting it wrong
	// is silent: a driver that ignores Mounts produces a sandbox that starts,
	// runs, and cannot find the cache directory the project told it to expect.
	// Every field a driver can quietly drop needs a flag that says so.
	SupportsSandboxMounts bool `json:"supports_sandbox_mounts"`
	// SupportsHostMounts reports whether Spec.HostMounts is honoured — i.e.
	// whether this driver can bind a path from the control-plane host into
	// the sandbox.
	//
	// It is not implied by SharesHostFilesystem, and the two are genuinely
	// different answers. localprocess shares the filesystem and cannot bind
	// anything: a granted repository is simply already visible at its own
	// path there. A remote agent can bind, but not paths from *this* host,
	// which it has never seen. Only a driver that both runs here and has a
	// mount namespace to bind into can honour the field, and a driver that
	// ignored it would start a harness whose /repos is empty.
	SupportsHostMounts bool `json:"supports_host_mounts"`
	// ReadOnlyProjects says how this driver gives a run the other projects it
	// may read (Spec.ReadOnly, Task 20501), and is empty when it gives none.
	// The hub reads it to decide what a run is given and what it is told: a
	// project the driver cannot deliver is left out and named in the
	// project's journal, never promised to the run.
	ReadOnlyProjects ReadOnlyDelivery `json:"read_only_projects,omitempty"`
	// SupportsDevices reports whether Spec.Devices is honoured — i.e.
	// whether this driver can expose a host device node inside the sandbox.
	//
	// Distinct from SupportsHostMounts because a device is not a file the
	// driver can bind and be done with. A container runtime needs a cgroup
	// rule permitting the major:minor pair as well as the node itself, and
	// the Kubernetes driver needs the node to advertise the device at all.
	// A driver that quietly dropped the field would produce a sandbox whose
	// /dev is missing exactly the hardware the task exists to talk to, so
	// the honest outcome is a placement refusal naming the executor.
	SupportsDevices bool `json:"supports_devices"`
	// SupportsInterfaces reports whether Spec.Interfaces is honoured — i.e.
	// whether this driver can move a host network interface into the
	// sandbox's network namespace.
	//
	// Separate from SupportsDevices because a netdev is not a node under
	// /dev: there is nothing to bind and no cgroup rule to write, and the
	// runtimes have no flag for it. The operation is a namespace move, which
	// needs the driver to be co-resident with the interface, privileged
	// enough to perform it, and — decisively — to be handing the workload a
	// kernel that will observe the new device. A Kata guest and a gVisor
	// Sentry both build their view of the network when the sandbox starts
	// and never see an interface that arrives afterwards, so on those
	// runtimes this is false even though the move itself would succeed.
	//
	// That last case is why a driver must not treat the field as
	// best-effort. The move appears to work, the host loses the interface,
	// and the workload sees no new link at all: a bench with no wire in it,
	// reported as a success. The honest outcome is a placement refusal
	// naming the executor.
	SupportsInterfaces bool `json:"supports_interfaces"`
	// SupportsEgressScope reports whether Spec.EgressScope is honoured —
	// whether this driver can confine one workload's IP-layer egress
	// independently of the other workloads on the same executor.
	//
	// Its absence is the reason the field cannot simply be best-effort. An
	// executor that ignored a project's request to be cut off from private
	// address space would hand a harness the reach into the operator's
	// internal network that the project had explicitly renounced, and would
	// report success doing it.
	SupportsEgressScope bool `json:"supports_egress_scope"`
	// SupportsSecretFiles reports whether the credential *files* a secret
	// lease produces actually reach the workload.
	//
	// It is the flag whose absence was silent, and expensively so. A lease's
	// environment travelled everywhere; its files were written into the hub's
	// own /dev/shm and named in Spec.Env, which is a delivery only for a
	// workload running on the hub's filesystem. Every isolating driver
	// forwarded the variable and dropped the file. A repo-scoped github_pat
	// delivers its *whole enforcement* as files — a credential helper, a token
	// file, a gitconfig exported through GIT_CONFIG_GLOBAL — and deliberately
	// exports no bare token unless the grant is unrestricted, so what arrived
	// in the sandbox was a path that did not exist and no credential at all.
	//
	// False here refuses such a workload at placement time (see
	// Requirements.RequireSecretFiles) instead of starting a sandbox whose git
	// authentication will fail for a reason nothing names.
	SupportsSecretFiles bool `json:"supports_secret_files"`
	// SecretFilesFromHostPath reports whether the workload reads those files
	// straight off the control-plane host's filesystem, at the path the hub
	// wrote them to.
	//
	// It decides *who materialises*, which is a different question from
	// whether files are supported at all, and the two cannot be collapsed.
	// localprocess reads hub paths, so the hub writes the plaintext and the
	// process opens it. A container also runs on the hub — SharesHostFilesystem
	// is true for it — and still cannot read that directory: it has a mount
	// namespace of its own, and the lease directory is 0700 owned by the hub
	// user while the sandbox runs as an unprivileged UID. So the container
	// driver takes the bytes and stages its own copy, and the hub writes no
	// plaintext at all. Kubernetes and remote are further out again.
	//
	// The rule this field encodes: the hub materialises a credential only for
	// a backend that will genuinely read it from there. Anywhere else, writing
	// it would create a plaintext file on the control plane that nothing ever
	// opens.
	SecretFilesFromHostPath bool `json:"secret_files_from_host_path,omitempty"`
	// MaxConcurrent is the advertised ceiling on simultaneously running
	// handles; 0 means unbounded/unknown.
	MaxConcurrent int `json:"max_concurrent,omitempty"`
	// Platform and Arch describe the execution target (GOOS/GOARCH style).
	Platform string `json:"platform,omitempty"`
	Arch     string `json:"arch,omitempty"`
}

// ResourceLimits bounds a single workload. Zero means "no limit requested".
// Drivers that do not advertise SupportsResourceLimits ignore this struct
// entirely rather than failing the Start.
type ResourceLimits struct {
	// CPUMillis is the CPU allowance in thousandths of a core (1000 = 1 CPU).
	CPUMillis int `json:"cpu_millis,omitempty"`
	// MemoryMB is the resident memory ceiling in megabytes.
	MemoryMB int `json:"memory_mb,omitempty"`
	// DiskMB bounds the workspace — the tree the workload works in — in
	// megabytes. Held where Capabilities.DiskEnforcement says how (Task 20405).
	DiskMB int `json:"disk_mb,omitempty"`
	// PIDs is the maximum number of processes/threads.
	PIDs int `json:"pids,omitempty"`
}

// IsZero reports whether no limit at all was requested.
func (rl ResourceLimits) IsZero() bool {
	return rl.CPUMillis == 0 && rl.MemoryMB == 0 && rl.DiskMB == 0 && rl.PIDs == 0
}

// Validate rejects negative limits. Zero (unset) is always valid.
func (rl ResourceLimits) Validate() error {
	switch {
	case rl.CPUMillis < 0:
		return fmt.Errorf("%w: cpu_millis must be >= 0, got %d", ErrInvalidSpec, rl.CPUMillis)
	case rl.MemoryMB < 0:
		return fmt.Errorf("%w: memory_mb must be >= 0, got %d", ErrInvalidSpec, rl.MemoryMB)
	case rl.DiskMB < 0:
		return fmt.Errorf("%w: disk_mb must be >= 0, got %d", ErrInvalidSpec, rl.DiskMB)
	case rl.PIDs < 0:
		return fmt.Errorf("%w: pids must be >= 0, got %d", ErrInvalidSpec, rl.PIDs)
	}
	return nil
}

// Spec fully describes one workload to start. It is intentionally
// serializable: a remote driver marshals it and ships it to an agent.
type Spec struct {
	// WorkDir is the directory the workload runs in. For host-local drivers
	// this is a real path; for remote drivers it is the path *on the
	// executor*, which the driver is responsible for provisioning.
	WorkDir string `json:"work_dir"`
	// Argv is the command and its arguments. Argv[0] is the program. It is
	// never passed through a shell — no quoting or injection surface.
	Argv []string `json:"argv"`
	// Env is the environment in "K=V" form. A nil Env means "inherit the
	// control plane's environment", matching os/exec semantics; an empty
	// non-nil slice means "start with an empty environment".
	Env []string `json:"env,omitempty"`
	// Labels carry routing and bookkeeping metadata (project path, task ID,
	// requesting user). Drivers may surface them for observability; they
	// never affect execution. See LabelRunID for the one a driver reads,
	// LabelPoolTenant for the one a pool runner checks before it starts, and
	// LabelWorkload for the one a device reads to keep a run's directory
	// from being prepared over while the run works in it.
	Labels map[string]string `json:"labels,omitempty"`
	// ResourceLimits bounds the workload where the driver supports it.
	ResourceLimits ResourceLimits `json:"resource_limits,omitempty"`
	// TimeoutMinutes kills the workload after this long. 0 means no
	// timeout — cloop runs are long-lived by design (Task 20148 removed the
	// implicit task timeout), so this must stay opt-in.
	TimeoutMinutes int `json:"timeout_minutes,omitempty"`
	// Harness names the agent CLI this workload will invoke once it is running
	// — "claude" for the claudecode provider, and empty for a provider that
	// talks to an HTTP API and so needs no binary on the machine.
	//
	// Argv does not carry it: argv is `cloop run`, and which harness that
	// process goes on to exec is a property of the *project's* configuration,
	// resolved inside the workload long after placement is over. So the one
	// thing an executor must have for the run to get anywhere is the one thing
	// nothing downstream could see, and a device that advertised no `claude`
	// was dispatched to anyway — failing on the far side with
	//
	//	exec: "claude": executable file not found in $PATH
	//
	// after the hub had leased a credential, delivered it to the device and
	// provisioned a workspace. Every input to that refusal was on the hub
	// before any of it happened.
	//
	// It is a requirement, not an instruction: no driver execs this. It exists
	// so SandboxRequirements can state it and placement can refuse on it, which
	// is why an unset value is not "no harness" but "no opinion" — a caller
	// with no basis for the claim (`cloop executor test`, a smoke run) must not
	// be forced to invent one.
	Harness string `json:"harness,omitempty"`

	// --- per-project sandbox (Task 20173) --------------------------------
	//
	// These fields carry a project's .cloop/sandbox.yaml down to a driver.
	// They are primitives rather than a nested spec type on purpose: pkg/config
	// already imports the container and Kubernetes drivers, so the package that
	// parses the YAML (pkg/sandbox, which needs config's clamping bounds) can
	// never be imported *by* a driver without an import cycle. Keeping the wire
	// shape primitive means the drivers depend on the contract, not the parser —
	// which is also what lets a remote agent receive one over JSON.

	// Image overrides the executor's configured sandbox image for this run.
	// Empty means "use the executor's image". A driver that does not
	// advertise SupportsImageOverride must reject a non-empty value rather
	// than run the wrong toolchain silently.
	Image string `json:"image,omitempty"`
	// SetupCommands are shell commands baked into a derived image once per
	// unique (base image, command list) pair — not re-run per workload.
	// Requires SupportsSandboxBuild.
	SetupCommands []string `json:"setup_commands,omitempty"`
	// Mounts re-expose sub-paths of WorkDir elsewhere in the sandbox. See
	// SpecMount: sources are workspace-relative and cannot escape it.
	Mounts []SpecMount `json:"mounts,omitempty"`
	// HostMounts bind absolute paths on the executor's host into the
	// sandbox. Unlike Mounts they may point anywhere, which is why nothing
	// that parses a repo-committed file is allowed to set them: the only
	// writer is a secret lease (secretbroker.KindLocalRepo), where a human
	// named the path and the broker recorded who. See HostMount.
	HostMounts []HostMount `json:"host_mounts,omitempty"`
	// Devices expose host device nodes inside the sandbox. Like HostMounts
	// and for the same reason, nothing that parses a repo-committed file may
	// set them: the only writer is a secret lease
	// (secretbroker.KindHostDevice), where a human named the device and the
	// broker recorded who. A sandbox spec may select among what the project
	// was granted, never add to it. See HostDevice.
	Devices []HostDevice `json:"devices,omitempty"`
	// Interfaces move host network interfaces into the sandbox's network
	// namespace, giving the workload a seat on the segment they are attached
	// to rather than a route through the host.
	//
	// Same authority rule as Devices, and nothing that parses a
	// repo-committed file may set them: the only writer is a secret lease
	// (secretbroker.KindHostInterface). A sandbox spec may select among what
	// the project was granted, never add to it. See HostInterface.
	//
	// Unlike every other field here, honouring this one takes something away
	// from the host: an interface belongs to exactly one network namespace,
	// so for the life of the workload the executor cannot use it.
	Interfaces []HostInterface `json:"interfaces,omitempty"`
	// ForwardedDevices are on-prem devices a device forwarder carries, bound
	// to this run's project by an operator (Task 20430). Unlike Devices and
	// Interfaces they do not exist on the executor until its driver attaches
	// them, so they carry the way to reach the forwarder rather than a host
	// path; see forwarded.go. json:"-" because that way is a live stream,
	// which nothing may persist or replay.
	ForwardedDevices []ForwardedDevice `json:"-"`
	// EgressScope confines this workload's IP-layer network reach
	// independently of the other workloads on the same executor.
	//
	// One-directional like DisableNetwork: a scope can only take reach away.
	// A project that needs to reach private address space says so with an
	// egress grant, which an operator issues; see egressscope.go.
	EgressScope EgressScope `json:"egress_scope,omitempty"`
	// DisableNetwork forces this workload off the network regardless of how
	// the executor is configured.
	//
	// It is deliberately one-directional. A sandbox spec is repo-committed
	// input, so it may *narrow* what the operator granted and may never widen
	// it; there is no corresponding EnableNetwork field, and a spec that wants
	// egress gets it only by the executor already having it (see
	// Requirements.RequireNetworkEgress, which refuses placement instead of
	// quietly turning the network on).
	DisableNetwork bool `json:"disable_network,omitempty"`
	// EgressRules is the IP-layer firewall this workload runs under when a
	// rule set stored in the hub applies to it: a device's, a project's, or
	// both, composed with the executor's own by pkg/fwpolicy (Task 20363).
	//
	// It is the opposite kind of input from EgressScope. It can name
	// 10.0.0.0/8, so it is never read from the repository: it comes from rule
	// sets an admin or the project's maintainers saved through the hub, and it
	// has already been proven, at dispatch, to fit inside every level above it.
	// Drivers prove it again before installing it, because a guarantee only the
	// caller enforces holds until the second caller.
	//
	// nil means no stored rule set applies, and the executor's own
	// configuration decides exactly as before. A zero rule set means the
	// workload reaches nothing — the opposite of nil.
	EgressRules *FirewallRules `json:"egress_rules,omitempty"`
	// EgressBound is the device-level rule set EgressRules was proven against —
	// the admin's superset for the machine the workload lands on — carried so
	// that a driver on that machine can check the containment itself. nil when
	// the device has no rule set; never set without EgressRules.
	EgressBound *FirewallRules `json:"egress_bound,omitempty"`
	// EgressProxy is the route this workload takes to the hub's egress proxy,
	// when the hub redeemed it a proxy session (Task 20378). It carries no
	// credential — the session's URL travels in Env, declared sensitive — only
	// what a driver needs to make that URL work from inside its sandbox: a
	// name to pin to the sandbox network's gateway, and an address to open in
	// the sandbox's firewall. See EgressProxyRoute.
	//
	// nil means the workload was given no session, and no driver opens
	// anything for one.
	EgressProxy *EgressProxyRoute `json:"egress_proxy,omitempty"`
	// SandboxHash identifies the sandbox spec this workload was built from,
	// for the audit trail. Drivers surface it as a label; it never affects
	// execution.
	SandboxHash string `json:"sandbox_hash,omitempty"`

	// GitCA is the hub's own certificate authority, which this workload's git
	// — and cloop's provisioning and write-back git on its behalf — trusts
	// for the URLs it names and nothing else (Task 20409). The hub sets it
	// when its git proxy serves a certificate it issued itself
	// (executors.git_proxy.tls: auto); each driver writes the bundle where
	// the workload can read it and adds http.<url>.sslCAInfo to its
	// GIT_CONFIG_COUNT block. A CA certificate is public, so unlike
	// SecretFiles this travels in the Spec. nil delivers nothing. See
	// gitca.go.
	GitCA *GitCA `json:"git_ca,omitempty"`

	// EgressTrust is what this workload needs to use the credentials its
	// project bound for the hub's egress proxy to present (Task 20541): the
	// session's interception CA, constrained to the bound https hosts, and
	// the SSH relay's known_hosts line for the bound ssh hosts. Public, like
	// GitCA; the session credential stays in Env, declared sensitive, and
	// the bound credentials never leave the proxy. Each driver writes the
	// files (EgressTrust.Files) where the workload can read them and sets the
	// variables naming them (EgressTrust.Apply). nil when the session
	// presents nothing. Never set without EgressProxy. See egresstrust.go.
	EgressTrust *EgressTrust `json:"egress_trust,omitempty"`

	// Secrets attributes parts of Env and the filesystem to the secret
	// leases that produced them, so a driver can take an individual
	// credential back mid-run. See SecretBinding.
	Secrets []SecretBinding `json:"secrets,omitempty"`

	// SecretFiles carries the *contents* of those credential files, for a
	// driver that has to place them itself because the workload cannot read
	// the control plane's filesystem. Empty when the hub materialised them
	// (see Capabilities.SecretFilesFromHostPath) — then Secrets[].Files
	// already names paths the workload can open.
	//
	// json:"-" is a hard rule, not a default. This is the one field of a Spec
	// that holds plaintext, and a Spec is persisted by pkg/executorstore,
	// echoed into the audit trail, and re-read by reconcile after a restart.
	// A wire format that legitimately needs the bytes opts in with a type of
	// its own; see remote.StartPayload.SecretFiles.
	SecretFiles []SecretFile `json:"-"`

	// RedactValues are further credentials a driver scrubs from the
	// workload's output: the ones inside a delivered document that a workload
	// can print without the rest of it — a kubeconfig's token, a registry's
	// auth and the password inside it, a proxy URL's password, a git proxy
	// session's password (Task 20454). SecretFiles is scrubbed as whole
	// documents, which a token printed on its own does not match. The hub
	// fills it from the lease (Lease.CredentialValues), the same values its
	// push scan matches and a process adopting the run re-derives.
	//
	// json:"-" for the reason SecretFiles is: plaintext, never persisted,
	// never shipped. A device scrubs with its own lease.
	RedactValues []string `json:"-"`

	// ProjectSeed carries the hub's `.cloop/` project state — goal,
	// instructions, provider selection and plan — for a workload whose
	// workspace had to be fetched rather than shared. Empty for a bind
	// workspace, where the real `.cloop/` is already at WorkDir.
	//
	// json:"-" for size rather than for secrecy; see seed.go.
	ProjectSeed []byte `json:"-"`
	// HumanGates says the plan in ProjectSeed holds a pending human review
	// gate (Task 20477), which only a cloop that knows gates stops at: one
	// that predates them runs the gate as a task. The hub sets it when it
	// builds the seed, and a driver whose far side runs an older cloop it can
	// identify — a device agent below protocol 27 — refuses the dispatch.
	// json:"-" like ProjectSeed: it describes the seed, and goes nowhere
	// without it.
	HumanGates bool `json:"-"`
	// SeedStartable names the tasks of the plan in ProjectSeed that a run
	// could start as it began, by ID, each with a digest of its title (Task
	// 20516; projectseed.StartableWork). The hub keeps it with its record of
	// the dispatch, and when the run comes back at the end of that plan it
	// tells the work the run was given from work added or reset on the hub
	// while it was out. Set with ProjectSeed, json:"-" like it: it describes
	// the seed, and goes nowhere without it.
	SeedStartable map[int]string `json:"-"`
	// SeedTasks names every task of the plan in ProjectSeed by ID, each with
	// a digest of its title and description (Task 20517;
	// projectseed.SeedTasks). The hub keeps it with its record of a run's
	// dispatch, to tell whether a model call made on the run's copy of the
	// project while it works would read a task as the hub has it. Set with
	// ProjectSeed, json:"-" like it.
	SeedTasks map[int]string `json:"-"`

	// BranchBundleFile names the git bundle Workspace.Branch describes, as a
	// path on the control plane's host, for the driver to read while it
	// starts the workload: the container driver unpacks it into the tree it
	// stages, the remote driver streams it to the device ahead of the start
	// frame. Empty when the branch ships no bytes.
	//
	// json:"-" for the reason ProjectSeed is: a bundle is megabytes, and a
	// Spec is persisted, audited and re-read after a restart. The caller owns
	// the file and removes it once Start has returned.
	BranchBundleFile string `json:"-"`

	// Workspace says how the source tree gets into WorkDir. It carries no
	// credential — only the name of a grant — for the reasons set out in
	// workspace.go. The zero value is "unspecified", which leaves a driver's
	// pre-existing behaviour alone.
	Workspace Workspace `json:"workspace,omitempty"`

	// HostSandbox confines a workload a driver forks on its own host to the
	// files of the person it acts for (Task 20480). nil runs it as the host's
	// user with the user's whole filesystem, as before; a driver that cannot
	// honour a non-nil one refuses the workload. See HostSandbox.
	HostSandbox *HostSandbox `json:"-"`

	// ConfineToProject asks a remote device that runs the workload as a host
	// process to keep it to its own project's directories (Task 20500): the
	// hub sets it when the device serves more than one project and the
	// operator has not opted the project out (executors.host_sandbox.opt_out).
	// The device builds the confinement itself, from its own paths — its
	// layout means nothing on the hub — and refuses the workload when it
	// cannot give it. A container or virtual executor's workload on the device
	// is already confined to its bind mount, and the field changes nothing
	// there. Unlike HostSandbox it travels: it carries no path and no
	// credential, only the decision.
	ConfineToProject bool `json:"confine_to_project,omitempty"`

	// ReadOnly are the other projects this run may read, because their
	// readers lists name its project (Task 20501): resolved by the hub at
	// dispatch, and delivered by the driver read-only — bound, granted in
	// place or fetched as a snapshot, as Capabilities.ReadOnlyProjects says.
	// A driver that delivers none never receives any. See readonly.go.
	ReadOnly []ReadOnlyProject `json:"read_only,omitempty"`

	// WriteBack says how the file changes the workload produces get back to
	// the hub. It carries no credential either — a push reuses the grant
	// Workspace named — for the reasons set out in writeback.go. The zero
	// value means nothing is returned, which is correct for a driver that
	// shares the hub's filesystem and wrong for every other one; the caller
	// that builds the Spec is responsible for saying so.
	WriteBack WriteBack `json:"write_back,omitempty"`
}

// SecretBinding says which parts of a Spec came from one secret lease.
//
// It carries no credential material — only the *names* of the environment
// variables and the *paths* of the files a lease contributed. The material
// itself is already in Env and on disk; duplicating it here would put
// plaintext into a struct that gets persisted (executorstore records the
// dispatched spec) and logged.
//
// The binding exists because revocation needs attribution. Without it an
// executor holding GITHUB_TOKEN has no way to know that variable came from
// lease_abc rather than from the operator's own environment, so "revoke
// lease_abc" could only be honoured by killing the whole workload or by
// doing nothing. With it, a driver scrubs exactly what that lease delivered
// and leaves everything else alone.
type SecretBinding struct {
	// LeaseID is the broker lease this material was issued under.
	LeaseID string `json:"lease_id"`
	// GrantID is the specific grant within the lease, when the binding
	// describes one grant rather than every material in the lease.
	GrantID string `json:"grant_id,omitempty"`
	// SecretName is the operator-facing name, for diagnostics.
	SecretName string `json:"secret_name,omitempty"`
	// Kind is the credential kind ("github_pat", "kubeconfig", "egress", …).
	Kind string `json:"kind,omitempty"`
	// EnvKeys names the environment variables this lease contributed. Keys
	// only, never "K=V" — a value here would defeat the whole point.
	EnvKeys []string `json:"env_keys,omitempty"`
	// Files are the credential file paths as the *executor* sees them.
	Files []string `json:"files,omitempty"`
	// Dir is the lease directory holding Files.
	Dir string `json:"dir,omitempty"`
	// Egress marks a binding that also opened a network path (an egress
	// proxy session), so revoking it must drop the allowlist entry and not
	// only the credential.
	Egress bool `json:"egress,omitempty"`
	// ExpiresAt is the lease TTL, so a driver can expire material locally
	// even while it cannot reach the control plane.
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// Revocable reports whether this binding describes material that can
// meaningfully be taken back mid-run: it must name a lease and something
// that lease actually delivered.
func (b SecretBinding) Revocable() bool {
	return strings.TrimSpace(b.LeaseID) != "" &&
		(len(b.EnvKeys) > 0 || len(b.Files) > 0 || b.Egress)
}

// RevocableSecrets returns the bindings in this spec that carry revocable
// material. A driver that cannot honour revocation must refuse such a spec
// rather than run it and silently drop the guarantee.
func (s Spec) RevocableSecrets() []SecretBinding {
	var out []SecretBinding
	for _, b := range s.Secrets {
		if b.Revocable() {
			out = append(out, b)
		}
	}
	return out
}

// Timeout returns the spec's wall-clock ceiling as a duration, or 0 when
// unbounded.
func (s Spec) Timeout() time.Duration {
	if s.TimeoutMinutes <= 0 {
		return 0
	}
	return time.Duration(s.TimeoutMinutes) * time.Minute
}

// Validate checks the driver-independent invariants of a Spec. Drivers add
// their own checks on top (e.g. localprocess requires an existing WorkDir).
func (s Spec) Validate() error {
	if len(s.Argv) == 0 {
		return fmt.Errorf("%w: argv is empty", ErrInvalidSpec)
	}
	if strings.TrimSpace(s.Argv[0]) == "" {
		return fmt.Errorf("%w: argv[0] is blank", ErrInvalidSpec)
	}
	if s.TimeoutMinutes < 0 {
		return fmt.Errorf("%w: timeout_minutes must be >= 0, got %d", ErrInvalidSpec, s.TimeoutMinutes)
	}
	for i, kv := range s.Env {
		if !strings.Contains(kv, "=") {
			return fmt.Errorf("%w: env[%d] %q is not in K=V form", ErrInvalidSpec, i, kv)
		}
	}
	for i, cmd := range s.SetupCommands {
		// A newline would end the RUN instruction the command is rendered
		// into and start an attacker-chosen one.
		if strings.ContainsAny(cmd, "\n\r") {
			return fmt.Errorf("%w: setup_commands[%d] spans multiple lines", ErrInvalidSpec, i)
		}
		if strings.TrimSpace(cmd) == "" {
			return fmt.Errorf("%w: setup_commands[%d] is blank", ErrInvalidSpec, i)
		}
	}
	if err := ValidateSpecMounts(s.Mounts); err != nil {
		return err
	}
	if err := s.HostSandbox.Validate(); err != nil {
		return err
	}
	// Host mounts are checked here too, not only by the driver that honours
	// them. A Spec is persisted and re-hydrated (executorstore records the
	// dispatched spec), and the next driver to grow SupportsHostMounts would
	// otherwise inherit no enforcement at all.
	if err := ValidateHostMounts(s.HostMounts); err != nil {
		return err
	}
	// Another project's tree, for the same reason: a slug becomes a mount
	// target and a directory name on every driver that delivers one.
	if err := ValidateReadOnly(s.ReadOnly); err != nil {
		return err
	}
	// Devices, for the same reason and with one more: a device grant is the
	// widest thing in a Spec, so the check that a source is a /dev node and not
	// /dev/mem has to hold on the re-hydrated spec a driver actually starts
	// from, not only on the one the broker minted.
	if err := ValidateDevices(s.Devices); err != nil {
		return err
	}
	if err := ValidateForwardedDevices(s.ForwardedDevices, s.DisableNetwork); err != nil {
		return err
	}
	if err := ValidateInterfaces(s.Interfaces); err != nil {
		return err
	}
	// The hub CA a driver is about to write into a sandbox (Task 20409):
	// checked on the Spec every driver starts from, so a bundle holding
	// anything but CA certificates reaches no filesystem.
	if err := s.GitCA.Validate(); err != nil {
		return err
	}
	// An interface and DisableNetwork are a contradiction, and refusing is the
	// only reading that does not silently discard one of them.
	//
	// The two say opposite things about the same workload: the repo-committed
	// spec renounced the network, and an operator granted a seat on a segment.
	// Letting DisableNetwork win would move the host's interface away and hand
	// the workload a namespace it cannot see it in — the exact
	// looks-like-success-delivers-nothing failure SupportsInterfaces exists to
	// prevent. Letting the grant win would put a workload that declared it
	// wanted no network onto one.
	if s.DisableNetwork && len(s.Interfaces) > 0 {
		// The remedy names both spellings because the common case is the one
		// nobody typed: a .cloop/sandbox.yaml with no `network:` key at all
		// disables the network, so an author reading "drop network: none"
		// would go looking for a line that is not there.
		return fmt.Errorf("%w: the sandbox spec disables networking (capabilities.network is "+
			"unset or none) but %d host interface(s) (%s) were granted to this project; set "+
			"capabilities.network to the egress grant this project holds, or narrow the "+
			"capabilities.interfaces selector so no interface is claimed",
			ErrInvalidSpec, len(s.Interfaces), strings.Join(InterfaceNames(s.Interfaces), ", "))
	}
	if !s.EgressScope.Valid() {
		return fmt.Errorf("%w: egress_scope %q is not a known scope (want one of: %s)",
			ErrInvalidSpec, s.EgressScope, joinEgressScopes())
	}
	if err := s.validateEgressRules(); err != nil {
		return err
	}
	if s.EgressProxy != nil {
		if err := s.EgressProxy.Validate(); err != nil {
			return err
		}
	}
	// What a driver writes into a sandbox for the egress proxy's credential
	// presentation (Task 20541): checked where every driver starts from, so a
	// CA that is not a name-constrained CA certificate reaches no filesystem.
	if s.EgressTrust != nil {
		if s.EgressProxy == nil {
			return fmt.Errorf("%w: egress_trust is set without egress_proxy; it is the trust of a proxy "+
				"session, and the workload was given none", ErrInvalidSpec)
		}
		if err := s.EgressTrust.Validate(); err != nil {
			return err
		}
	}
	// Checked here as well as by the driver that writes them, and for the same
	// reason: a bare file name is what stops a crafted secret from becoming an
	// arbitrary-file-write on whichever host ends up materialising it, and the
	// Spec crosses a process boundary on the remote path.
	if err := ValidateSecretFiles(s.SecretFiles); err != nil {
		return err
	}
	if err := ValidateProjectSeed(s.ProjectSeed); err != nil {
		return err
	}
	if err := s.Workspace.Validate(); err != nil {
		return err
	}
	// A seed is the `.cloop/` for a tree the executor fetched. On a bind
	// workspace the hub's own `.cloop/` is already at WorkDir, so writing one
	// would overwrite the operator's live project state with a copy of itself
	// — the same class of mistake as cloning over a bind mount, which
	// workspace.go refuses one field up.
	if len(s.ProjectSeed) > 0 && s.Workspace.Kind == WorkspaceBind {
		return fmt.Errorf("%w: project_seed is set on a bind workspace, whose .cloop/ is "+
			"already the control plane's own", ErrInvalidSpec)
	}
	// A tree that must be fetched and a workload forbidden from reaching the
	// network is a contradiction, and the failure it produces otherwise —
	// "could not resolve host" from a step nobody knew ran — points nowhere
	// near the two settings that caused it.
	if s.Workspace.NeedsNetwork() && s.DisableNetwork {
		return fmt.Errorf("%w: workspace kind git needs to fetch %s, but this workload has "+
			"network egress disabled; either pre-populate the tree or grant egress "+
			"(.cloop/sandbox.yaml capabilities.network)", ErrInvalidSpec, s.Workspace.Host())
	}
	if err := s.WriteBack.Validate(); err != nil {
		return err
	}
	// The same contradiction as above, in the other direction, and it has to be
	// caught here because it is silent otherwise: a push that cannot reach the
	// network fails *after* the harness has run, so the work is already done
	// and about to be discarded. Mode bundle is the answer for an egress-less
	// sandbox and exists precisely so this is a choice rather than a loss.
	if s.WriteBack.Mode == WriteBackPush && s.DisableNetwork {
		return fmt.Errorf("%w: write_back mode push has to reach the origin, but this workload "+
			"has network egress disabled; use mode bundle for a sandbox with no egress",
			ErrInvalidSpec)
	}
	// A push has nowhere to go unless the tree came from somewhere. Bind
	// workspaces are exempt: they share the hub's filesystem, so their changes
	// are already where the hub can see them and a write-back is redundant
	// rather than impossible — but that redundancy is also a bug worth naming.
	if s.WriteBack.Enabled() {
		switch s.Workspace.Kind {
		case WorkspaceGit:
			// The tree has to be pinned to an exact commit, not to a branch.
			//
			// Everything downstream is measured against the commit the sandbox
			// started from: the range it bundles, the ancestry check, the set
			// of paths the hub inspects. A branch name does not identify one —
			// the remote tip can move between the hub deciding to dispatch and
			// the sandbox fetching — and a base the hub guessed wrong is not a
			// slightly-off range, it is a range the hub does not hold the other
			// end of. Pinning makes "what did this task change" answerable by
			// construction rather than by assumption.
			if err := ValidateCommitSHA(s.Workspace.Ref); err != nil {
				return fmt.Errorf("%w: write_back needs the workspace pinned to an exact "+
					"commit so the returned changes can be measured against it, but the ref is "+
					"%q: %v", ErrInvalidSpec, s.Workspace.Ref, err)
			}
		case WorkspaceBundle:
			// Built from the shipped branch, so the base is its head — pinned
			// by construction, which is the property the git case above has
			// to insist on.
		case WorkspaceBind:
			return fmt.Errorf("%w: write_back is set on a bind workspace, whose changes are "+
				"already on the control plane's filesystem", ErrInvalidSpec)
		default:
			return fmt.Errorf("%w: write_back mode %q needs a git workspace to have a branch "+
				"and an origin, but the workspace kind is %q", ErrInvalidSpec, s.WriteBack.Mode,
				s.Workspace.Kind)
		}
		// A shipped branch is the branch its work comes back on. Writing back
		// anywhere else would land a feature's commits on a branch the hub
		// never sent and never checks out — and a sandbox whose spec could
		// name one would be choosing which of the hub's branches to extend.
		if b := s.Workspace.Branch; b != nil && strings.TrimSpace(s.WriteBack.Branch) != strings.TrimSpace(b.Branch) {
			return fmt.Errorf("%w: the workspace ships branch %s, so its work must be written back to "+
				"it, not to %s", ErrInvalidSpec, b.Branch, s.WriteBack.Branch)
		}
	}
	return s.ResourceLimits.Validate()
}

// WriteBackBase returns the commit a write-back of this Spec is measured
// against: the head of a shipped branch, else the commit a git workspace is
// pinned to. Empty when the Spec has neither.
//
// It exists so the drivers that run the write-back inside the sandbox (the
// Kubernetes wrapper, the container driver's feature mode) cannot disagree with
// the ones that read the base off the provisioned tree.
func (s Spec) WriteBackBase() string {
	if b := s.Workspace.Branch; b != nil {
		return strings.TrimSpace(b.Head)
	}
	return strings.TrimSpace(s.Workspace.Ref)
}

// SandboxRequirements returns the placement constraints implied by the
// sandbox-shaped fields of this Spec.
//
// It exists so the one mapping from "what the spec asks for" to "what an
// executor must therefore support" lives beside the fields themselves, instead
// of being re-derived (and eventually re-derived differently) at each of the
// several call sites that place work.
func (s Spec) SandboxRequirements() Requirements {
	return Requirements{
		RequireImageOverride: strings.TrimSpace(s.Image) != "",
		RequireSandboxBuild:  len(s.SetupCommands) > 0,
		RequireSandboxMounts: len(s.Mounts) > 0,
		RequireHostMounts:    len(s.HostMounts) > 0,
		RequireDevices:       len(s.Devices) > 0,
		RequireInterfaces:    len(s.Interfaces) > 0,
		// Only a scope that needs a filter installed becomes a requirement.
		// EgressScopeNone is honourable by every driver that can take the
		// network away, which is every driver that has one, so requiring
		// SupportsEgressScope for it would refuse executors that can in fact
		// deliver exactly what was asked for.
		RequireEgressScope:    s.EgressScope.NeedsFilter(),
		RequireNetworkEgress:  s.EgressScope.NeedsFilter(),
		RequireResourceLimits: !s.ResourceLimits.IsZero(),
		// A disk limit is its own requirement because a driver can enforce
		// the other limits and not this one (see DiskEnforcement).
		RequireDiskLimit: s.ResourceLimits.DiskMB > 0,
		// Fetching is the capability a git workspace needs; a bundle
		// workspace is built from bytes the hub ships, which is
		// RequireBranchBundle's question, not this one's.
		RequireWorkspaceProvisioning:   s.Workspace.NeedsNetwork(),
		RequireHostFilesystemWorkspace: s.Workspace.Kind == WorkspaceBind,
		RequireWriteBack:               s.WriteBack.Enabled(),
		RequireBranchBundle:            s.Workspace.Branch != nil,
		// The kind matters as much as the payload. An executor-owned workspace
		// fetches nothing, so the seed is the *only* thing that can put a
		// project on the far side — a driver that cannot place one would start
		// the harness in a directory holding no plan. Deriving the requirement
		// from the field alone would miss that, because a spec refused a seed
		// for lack of support then carries no seed and so asks for nothing.
		RequireProjectSeed: len(s.ProjectSeed) > 0 ||
			s.Workspace.Kind == WorkspaceExecutor,
		RequireSecretFiles: s.NeedsSecretFiles(),
		// A spec carrying material that can be taken back must go somewhere
		// that can take it back. See RequireRevocable for the same rule applied
		// at the moment of dispatch.
		RequireRevocation: len(s.RevocableSecrets()) > 0,
		// Nil when Harness is unset rather than a slice holding "": the
		// constraint loop asks hasHarness for every entry, and an empty name
		// matches nothing, so a spec with no opinion would be refused by every
		// executor on earth.
		Harnesses: harnessRequirement(s.Harness),
	}
}

// harnessRequirement lifts Spec.Harness into the Requirements list form.
func harnessRequirement(name string) []string {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	return []string{strings.TrimSpace(name)}
}

// Handle identifies one started workload. It is the token every subsequent
// operation (Signal, Status, Stream) is keyed by.
type Handle struct {
	// ID is unique within the executor that produced it.
	ID string `json:"id"`
	// ExecutorID is the ID of the executor that owns this handle, so a
	// caller holding only a Handle can find its way back to the driver.
	ExecutorID string `json:"executor_id"`
	// PID is the operating-system process ID *on the executor*. It is 0
	// for drivers where a PID is meaningless or not reported. Host-local
	// tooling (the /proc scan in pkg/multiui that powers the Stop button)
	// relies on this being the real PID for KindLocalProcess.
	PID int `json:"pid,omitempty"`
	// StartedAt is when the workload began, in the control plane's clock.
	StartedAt time.Time `json:"started_at"`
	// Image is the fully-resolved image reference the workload actually ran
	// from — digest-pinned where the driver could resolve one, so the run
	// stays reproducible after the tag moves. Empty for drivers with no image.
	//
	// It is reported here rather than echoed from Spec.Image because the two
	// differ in exactly the case that matters: the spec asks for `python:3.12`
	// and the handle records `python@sha256:…`, which is the only one of the
	// two that will still mean the same thing next month.
	Image string `json:"image,omitempty"`
	// ImageProvenance is what the hub found when it checked one of cloop's
	// own images against the workflow that publishes them (Task 20453): the
	// digest that ran, and whether cosign verified it. Nil when the image is
	// not one of cloop's own, or the driver ran none.
	ImageProvenance *imagepolicy.Provenance `json:"image_provenance,omitempty"`
}

// State is the lifecycle phase of a handle.
type State string

const (
	// StatePending: accepted by the driver but not yet running (queued,
	// image pulling, remote agent dispatch in flight).
	StatePending State = "pending"
	// StateRunning: the workload is executing.
	StateRunning State = "running"
	// StateExited: the workload finished on its own; ExitCode is valid.
	StateExited State = "exited"
	// StateFailed: the workload could not be run, or the driver lost track
	// of it; Error explains why.
	StateFailed State = "failed"
	// StateKilled: the workload was terminated by a signal or by its
	// timeout rather than exiting on its own.
	StateKilled State = "killed"
	// StateUnknown: the driver cannot determine the state (e.g. a remote
	// executor is currently unreachable).
	StateUnknown State = "unknown"
)

// Terminal reports whether no further transitions are expected.
func (s State) Terminal() bool {
	return s == StateExited || s == StateFailed || s == StateKilled
}

// Status is a point-in-time snapshot of a handle.
type Status struct {
	HandleID   string    `json:"handle_id"`
	ExecutorID string    `json:"executor_id"`
	State      State     `json:"state"`
	PID        int       `json:"pid,omitempty"`
	ExitCode   int       `json:"exit_code"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
	// Error carries the driver-side failure detail for StateFailed. It is
	// a string rather than an error so Status stays serializable across
	// the remote-executor boundary.
	Error string `json:"error,omitempty"`
	// WriteBack reports what the driver recovered of the workload's file
	// changes, once the workload is terminal. Nil means the driver returned
	// nothing — either the Spec asked for no write-back, or the workload is
	// still running. It is metadata only; the bundle bytes, when there are
	// any, are collected through WriteBackFetcher.
	WriteBack *WriteBackResult `json:"write_back,omitempty"`
	// Outcome classifies an ending State alone does not: OutcomeDiskLimit for
	// a workload its driver stopped at its disk limit, with DiskLimit holding
	// the measurement (Task 20405), and OutcomeAgentRestarted for one that
	// ended with the agent that ran it (Task 57). They cross the remote
	// boundary in the status frame, so a device's stop reads the same on the
	// hub as one on the hub's own host.
	Outcome   Outcome          `json:"outcome,omitempty"`
	DiskLimit *DiskLimitBreach `json:"disk_limit,omitempty"`
}

// StreamName identifies which output stream a LogLine came from.
type StreamName string

const (
	StreamStdout   StreamName = "stdout"
	StreamStderr   StreamName = "stderr"
	StreamCombined StreamName = "combined"
)

// LogLine is one chunk of workload output.
//
// Despite the name, Text is *not* guaranteed to be exactly one line: drivers
// forward output as it arrives, so a chunk may span several lines or stop
// mid-line. This is deliberate — a harness that prints a progress line
// without a trailing newline must still reach the live log panel promptly,
// which line-buffering would prevent. Consumers needing whole lines should
// buffer on '\n' themselves.
type LogLine struct {
	HandleID string     `json:"handle_id"`
	Stream   StreamName `json:"stream"`
	Text     string     `json:"text"`
	Time     time.Time  `json:"time"`
	// Seq numbers chunks per handle starting at 1. Because drivers must
	// never block a workload's writes waiting for a slow consumer, a
	// subscriber that falls too far behind has chunks dropped. A gap in
	// Seq is how a consumer detects that; see Run, which reports it.
	Seq uint64 `json:"seq"`
}

// Signal is a driver-independent termination request. Concrete OS signal
// numbers are a host-execution detail that a container or remote driver may
// not be able to express, so the interface speaks in intent.
type Signal string

const (
	// SignalInterrupt asks the workload to stop gracefully (SIGINT).
	// cloop runs trap this and checkpoint before exiting.
	SignalInterrupt Signal = "interrupt"
	// SignalTerminate asks the workload to stop (SIGTERM).
	SignalTerminate Signal = "terminate"
	// SignalKill stops the workload immediately and unconditionally.
	SignalKill Signal = "kill"
)

// Valid reports whether sig is one of the known signals.
func (sig Signal) Valid() bool {
	switch sig {
	case SignalInterrupt, SignalTerminate, SignalKill:
		return true
	}
	return false
}

// LabelRunID is the Spec label carrying the execution id the hub minted for a
// dispatch (Task 20282). A remote agent copies it into the placement record it
// writes beside a project seed, so the run on the device stamps its tasks with
// the same id the hub's lease rows carry (Task 20339). Bookkeeping only, like
// every label: nothing about how the workload runs depends on it.
const LabelRunID = "run_id"

// LabelPoolTenant is the Spec label naming the tenant of an executor pool
// run's project (Task 20484) — a digest of the pool, the project and its
// owner, never a path. A runner whose persistent volume its controller
// started it holding one tenant's data refuses a start that names another,
// or none, before anything touches the volume: the hub's assignment already
// keeps the two apart, and this keeps them apart against a hub member that
// does not (an older build, or a fault). It decides only whether a start is
// accepted, never how a workload runs.
const LabelPoolTenant = "pool_tenant"

// LabelWorkload says what a dispatch is to its project (Task 20517):
// WorkloadRun for a run of it, which works in the project's directory until
// its outcome has been read back, or WorkloadHelper for one of the short
// commands the dashboard runs against the project — a spec file read, a
// model call, a requirement check.
//
// It matters on an executor that keeps one directory per project and runs
// every workload of the project there, which is what a remote agent does.
// Preparing that directory for a helper — placing the hub's copy of the
// project, fetching the tree — while a run works in it replaces the run's
// database and resets its checkout under it: on the sgx-rust-attestation
// project the run then took the hub's newer tasks for ones added on the
// device, ran them, and the hub merged them back as duplicates. So a device
// running a run in a directory starts a helper there on the directory as the
// run has it, and refuses a second run. A workload without the label is
// prepared as before.
const LabelWorkload = "workload"

// The values of LabelWorkload.
const (
	WorkloadRun    = "run"
	WorkloadHelper = "helper"
)

// LabelHubCATrust and LabelHubCAUses record which of the hub's own CAs a
// dispatch was told to trust, and on which paths (Task 20438): the serials,
// sorted and comma-separated, and a comma-separated subset of git_proxy,
// kube_guard and node. The hub sets both on every dispatch from a member that
// holds its CAs — an empty trust when it was given none — and reads them back
// from the dispatch's executor session when a CA rotation asks which running
// runs would stop verifying the credential monitors. Bookkeeping only.
const (
	LabelHubCATrust = "hub_ca_trust"
	LabelHubCAUses  = "hub_ca_uses"
)

// Executor is a pluggable execution backend.
//
// Implementations must be safe for concurrent use by multiple goroutines.
//
// Context handling: the ctx passed to each method governs *that call*, not
// the lifetime of the workload. Cancelling the ctx passed to Start does not
// kill the started workload — it only aborts the act of starting it. This
// matters because the Web UI starts long-lived runs from short-lived HTTP
// request handlers; tying workload lifetime to the request context would
// kill every run the moment its originating request returned. Callers that
// *do* want ctx-bound lifetime should use Run.
type Executor interface {
	// ID returns the stable, unique identifier of this executor instance.
	ID() string
	// Kind returns the driver implementation name (one of the Kind* consts).
	Kind() string
	// Capabilities describes what this executor supports.
	Capabilities() Capabilities
	// Start launches a workload and returns its handle. The workload
	// outlives ctx.
	Start(ctx context.Context, spec Spec) (Handle, error)
	// Signal delivers sig to a running handle. Signalling an
	// already-finished handle returns nil (the desired end state already
	// holds); an unknown handle returns ErrHandleNotFound.
	Signal(ctx context.Context, handleID string, sig Signal) error
	// Status reports the current state of a handle.
	Status(ctx context.Context, handleID string) (Status, error)
	// Stream returns a channel of output chunks for a handle. The channel
	// is closed when the workload finishes and all output has been
	// delivered. Output produced between Start and Stream is replayed
	// (bounded) so callers do not race the workload's first writes.
	// Cancelling ctx unsubscribes the caller without affecting the
	// workload or other subscribers.
	Stream(ctx context.Context, handleID string) (<-chan LogLine, error)
	// HealthCheck reports whether this executor is able to accept work.
	HealthCheck(ctx context.Context) error
}

// Lister is an optional interface for drivers that can enumerate the handles
// they currently know about.
//
// It is separate from Executor because not every driver can answer cheaply —
// a remote agent would have to round-trip to a device that may be offline — and
// a UI panel refreshing a load column must never be the reason a page hangs.
// Callers use LiveHandles, which degrades to "unknown" rather than to an error.
type Lister interface {
	// HandleStatuses returns a status snapshot per handle the driver
	// retains, including recently-finished ones. Ordering is unspecified.
	//
	// It is not called Handles because the drivers already expose a
	// diagnostic Handles() []string, and one method name meaning two
	// different things across the same types is how a caller ends up
	// counting strings and believing it counted running workloads.
	HandleStatuses(ctx context.Context) ([]Status, error)
}

// LiveHandles returns the currently-running handles on ex and whether ex could
// report at all. A false second return means "this driver does not enumerate",
// which a UI should render as "—", not as zero: showing an idle executor when
// it is actually saturated is worse than admitting ignorance.
func LiveHandles(ctx context.Context, ex Executor) ([]Status, bool) {
	lister, ok := ex.(Lister)
	if !ok {
		return nil, false
	}
	all, err := lister.HandleStatuses(ctx)
	if err != nil {
		return nil, false
	}
	out := make([]Status, 0, len(all))
	for _, st := range all {
		if !st.State.Terminal() {
			out = append(out, st)
		}
	}
	return out, true
}

// Sentinel errors. Callers use errors.Is against these; drivers wrap them
// with %w and add detail.
var (
	// ErrHandleNotFound: the handle ID is unknown to this executor.
	ErrHandleNotFound = errors.New("executor: handle not found")
	// ErrExecutorNotFound: no executor with the requested ID is registered.
	ErrExecutorNotFound = errors.New("executor: executor not registered")
	// ErrAlreadyRegistered: an executor with this ID is already registered.
	ErrAlreadyRegistered = errors.New("executor: executor already registered")
	// ErrNoDefault: the registry has no default executor to fall back to.
	ErrNoDefault = errors.New("executor: no default executor configured")
	// ErrInvalidSpec: the Spec failed validation.
	ErrInvalidSpec = errors.New("executor: invalid spec")
	// ErrInvalidSignal: the requested signal is not one of the known kinds.
	ErrInvalidSignal = errors.New("executor: invalid signal")
	// ErrUnsupported: the driver does not implement this operation; check
	// Capabilities first.
	ErrUnsupported = errors.New("executor: operation not supported by this executor")
	// ErrHostExecutionDenied: policy forbids running this workload on the
	// control-plane host. Reserved for strict no-host-execution mode.
	ErrHostExecutionDenied = errors.New("executor: host execution denied by policy")
	// ErrNoPlacement: no registered executor satisfies the task's
	// requirements. Always carried by a *PlacementError, which names the
	// unsatisfied constraint; match the sentinel, read the typed error.
	ErrNoPlacement = errors.New("executor: no executor satisfies placement requirements")
	// ErrSessionClaimLost: a session was requeued by someone else first.
	// This is the exactly-once latch reporting that it worked, not a
	// failure — a supervisor that sees it must do nothing further.
	ErrSessionClaimLost = errors.New("executor: session claim lost to another requeue")
	// ErrFailoverExhausted: a session's executor went unreachable after it
	// had already been re-dispatched as often as executors.failover.
	// max_attempts allows (Task 20391). The claim that decided it closed the
	// session; nothing re-dispatches it.
	ErrFailoverExhausted = errors.New("executor: failover attempts exhausted")
	// ErrDrainTimeout: a drain did not reach zero in-flight sessions before
	// its deadline.
	ErrDrainTimeout = errors.New("executor: drain timed out with sessions still in flight")
)

// RunResult is the outcome of a synchronous Run.
type RunResult struct {
	Handle Handle
	Status Status
	// Output is the workload's combined stdout+stderr.
	Output []byte
	// Dropped is true when the consumer fell behind and chunks were
	// discarded, so Output is incomplete. Detected via LogLine.Seq gaps.
	Dropped bool
	// WriteBack is what the driver recovered of the workload's file changes,
	// copied from the terminal Status. Nil when the Spec asked for none.
	WriteBack *WriteBackResult
	// Bundle is the git bundle the driver received, for a bundle-mode
	// write-back. Empty for every other mode — a push leaves the objects at
	// the origin, so there is nothing for the hub to carry.
	Bundle []byte
}

// Collector is implemented by a driver that can start a workload with a
// consumer attached from its first byte, handed every chunk of its output in
// order: none dropped when the consumer falls behind, the workload's output
// held back instead until the consumer reads it (Task 20481).
//
// Stream drops what a consumer falls behind on, and must: a stalled log viewer
// may not stall the workload. Run cannot afford the drop. What it collects is
// parsed — a subcommand's JSON reply, a spec file read on the executor — and a
// reply that lost its middle parses as a shorter one, which a loaded host
// produced whenever Run's goroutine was not scheduled for the millisecond a
// fast workload took to outrun Stream's buffer. Run starts workloads through
// StartCollected where the driver offers it.
type Collector interface {
	// StartCollected is Start, returning with it a stream of the workload's
	// whole output. The stream closes once the workload has finished, or when
	// consumer is cancelled: cancel it when no longer reading, or the
	// workload's output stays held back.
	StartCollected(ctx context.Context, spec Spec, consumer context.Context) (Handle, <-chan LogLine, error)
}

// runOutputCap bounds how much output Run buffers in memory. A misbehaving
// workload that prints unboundedly must not OOM the control plane; callers
// of Run only ever want an error message or a short report, so 4 MiB is
// generous. Excess is discarded from the *front* so the tail — where the
// error message lives — survives.
const runOutputCap = 4 << 20

// RunOption adjusts how Run observes a workload.
type RunOption func(*runOptions)

type runOptions struct {
	onOutput func(LogLine)
}

// WithOutput hands fn every chunk of the workload's output as Run receives
// it, in order, on Run's own goroutine, before Run returns (Task 20442).
//
// It is for a caller that relays a result while it is still being produced —
// the plan assistant streams the answer of a model call made on the project's
// executor. Run still collects everything it relays, so the returned Output is
// the same with or without fn. fn must not block for long: Run reads the
// workload's stream only between calls, and a stalled consumer makes the
// driver drop chunks (RunResult.Dropped). Output that arrives after ctx has
// fired is collected but not relayed: the caller that cancelled is not
// listening.
func WithOutput(fn func(LogLine)) RunOption {
	return func(o *runOptions) { o.onOutput = fn }
}

// Run starts spec on ex, collects its combined output, and blocks until the
// workload finishes.
//
// Unlike Start, Run *does* tie the workload to ctx: if ctx is cancelled or
// its deadline expires before the workload exits, the handle is killed and
// the ctx error is returned alongside whatever output was collected. This
// gives callers the familiar exec.CommandContext semantics on top of the
// lifetime-independent primitives.
//
// The returned error is non-nil when the workload could not be started, when
// ctx fired, or when the workload exited non-zero; RunResult is still
// populated in the latter two cases so callers can show the output.
func Run(ctx context.Context, ex Executor, spec Spec, opts ...RunOption) (RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var o runOptions
	for _, opt := range opts {
		opt(&o)
	}
	if ex == nil {
		return RunResult{}, fmt.Errorf("%w: nil executor", ErrExecutorNotFound)
	}

	// Start is deliberately given a context that cannot be cancelled by the
	// caller's ctx: we want to own the handle for cleanup. If ctx is
	// already dead, bail before spawning anything.
	if err := ctx.Err(); err != nil {
		return RunResult{}, err
	}

	// A workload carrying revocable credentials may not be placed on a driver
	// that cannot give them back, whichever entry point started it. See
	// RequireRevocable.
	if err := RequireRevocable(ex, spec); err != nil {
		return RunResult{}, err
	}

	// Subscribe with a context we control so we can unsubscribe on return
	// without killing the workload's other subscribers.
	streamCtx, unsubscribe := context.WithCancel(context.WithoutCancel(ctx))
	defer unsubscribe()

	var (
		handle Handle
		lines  <-chan LogLine
		err    error
	)
	if c, ok := ex.(Collector); ok {
		// Every byte, from the first: see Collector.
		handle, lines, err = c.StartCollected(context.WithoutCancel(ctx), spec, streamCtx)
		if err != nil {
			return RunResult{}, err
		}
	} else {
		handle, err = ex.Start(context.WithoutCancel(ctx), spec)
		if err != nil {
			return RunResult{}, err
		}
		lines, err = ex.Stream(streamCtx, handle.ID)
		if err != nil && !errors.Is(err, ErrUnsupported) {
			// We started something we can no longer observe — kill it rather
			// than leaking an unsupervised workload.
			_ = ex.Signal(context.WithoutCancel(ctx), handle.ID, SignalKill)
			return RunResult{Handle: handle}, fmt.Errorf("executor: stream %s: %w", handle.ID, err)
		}
	}
	result := RunResult{Handle: handle}

	var (
		buf     []byte
		nextSeq uint64 = 1
		ctxErr  error
	)

collect:
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				break collect
			}
			if line.Seq != 0 {
				if line.Seq != nextSeq {
					result.Dropped = true
				}
				nextSeq = line.Seq + 1
			}
			buf = append(buf, line.Text...)
			if len(buf) > runOutputCap {
				// Keep the tail: errors surface at the end of output.
				buf = buf[len(buf)-runOutputCap:]
				result.Dropped = true
			}
			if o.onOutput != nil {
				o.onOutput(line)
			}
		case <-ctx.Done():
			ctxErr = ctx.Err()
			_ = ex.Signal(context.WithoutCancel(ctx), handle.ID, SignalKill)
			// Keep draining until the driver closes the channel so we
			// return the output produced before the kill.
			for line := range lines {
				buf = append(buf, line.Text...)
				if len(buf) > runOutputCap {
					buf = buf[len(buf)-runOutputCap:]
					result.Dropped = true
				}
			}
			break collect
		}
	}
	result.Output = buf

	// Status is read with a detached context: the caller's ctx may already
	// be dead, and we still want the exit code.
	statusCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if st, statusErr := ex.Status(statusCtx, handle.ID); statusErr == nil {
		result.Status = st
		result.WriteBack = st.WriteBack
	}

	// The bundle is collected only when the driver says one arrived, so a
	// driver that implements the interface is not asked for bytes on every
	// run. A fetch failure is recorded on the result rather than returned:
	// the workload's own outcome is what the caller asked for, and losing the
	// work product is a separate, additive failure that must not mask a
	// successful — or an already-failing — run.
	if result.WriteBack != nil && result.WriteBack.Mode == WriteBackBundle && result.WriteBack.Delivered() {
		if fetcher, ok := ex.(WriteBackFetcher); ok {
			bundle, fetchErr := fetcher.WriteBackBundle(handle.ID)
			if fetchErr != nil {
				wb := *result.WriteBack
				wb.Err = fmt.Sprintf("bundle was reported but could not be collected: %v", fetchErr)
				result.WriteBack = &wb
			} else {
				result.Bundle = bundle
			}
		}
	}

	switch {
	case ctxErr != nil:
		return result, ctxErr
	case result.Status.State == StateFailed && result.Status.Error != "":
		return result, fmt.Errorf("executor: workload failed: %s", result.Status.Error)
	case result.Status.State == StateKilled:
		return result, fmt.Errorf("executor: workload was killed")
	case result.Status.ExitCode != 0:
		return result, fmt.Errorf("executor: exit status %d", result.Status.ExitCode)
	}
	return result, nil
}
