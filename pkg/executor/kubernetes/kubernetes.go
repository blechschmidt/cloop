// Package kubernetes implements the executor.Executor interface by running
// each workload as an ephemeral Pod in a Kubernetes cluster.
//
// It is the fourth backend, alongside localprocess (no isolation),
// container (a sandbox on the control-plane host) and remote (an enrolled
// edge device). Kubernetes is the one that scales: the control plane holds no
// compute, the cluster schedules the work, and a hosted deployment can run
// tenants' agents on nodes that share nothing with the server answering their
// HTTP requests.
//
// # Lifecycle
//
// Start creates a Pod with generateName, restartPolicy Never and no
// long-lived identity, then returns. A watcher goroutine follows the Pod's
// phase; when the container reaches Running it also opens the Pod log API
// with follow=true and pipes every chunk into the same
// pkg/executor/internal/logbus every other driver uses, so the UI's event
// stream is byte-for-byte the same shape it was for a local process.
//
// Signal deletes the Pod: Kubernetes has no signal API, and deletion is what
// makes the kubelet send SIGTERM (or SIGKILL at grace period zero).
// SignalInterrupt is therefore delivered as SIGTERM — the closest thing the
// platform offers — and that difference is documented rather than hidden,
// because a cloop run traps SIGINT to checkpoint and will instead see a TERM.
//
// # Credentials
//
// The kubeconfig comes from a pkg/secretbroker lease and is consumed in
// memory; it never becomes a file on the control-plane host. The lease is
// held for the handle's lifetime (the driver needs it to watch, to read logs
// and above all to delete the Pod), renewed while the run continues, and
// released when the handle reaches a terminal state — on the failure paths as
// well as the success one. See credentials.go.
//
// A git workspace needs a second, unrelated credential: the one that
// authenticates the fetch. It is leased separately, lives in the cluster for
// the length of one init container rather than for the length of the run, and
// never appears in the Pod object. See workspace.go.
//
// # Where the source tree comes from
//
// A Pod shares no filesystem with the control plane, so unlike the container
// driver there is nothing to bind-mount. Spec.Workspace says how the tree
// arrives: kind git adds an init container that fetches it before the harness
// starts, and kind none means the workload wanted an empty directory. A kind
// bind spec is refused, because honouring it would mean starting the harness in
// an empty emptyDir and calling it the project's code.
//
// The project's own state — `.cloop/`, which a clone of the source repository
// does not contain — travels beside the tree as Spec.ProjectSeed: a key of the
// run's lease Secret, placed into the checkout by the init container. What the
// run records there comes back at the end of the Pod's log, as a framed block
// the harness's wrapper prints and ProjectResult hands to the hub. See
// projectresult.go.
//
// # The image a Pod runs
//
// A Pod carries a digest, not a tag. Before the Pod is built the hub resolves
// every tag it would carry — the project's image, the operator's, one of
// cloop's own — at the registry the kubelet will pull it from, checks the
// digest against the image trust policy (and its signature, when the policy
// asks), and writes repo@sha256:<digest> into the spec, so the artifact a
// kubelet pulls later is the one that was evaluated however the tag moves in
// between. A private registry is asked with the registry secret the hub holds
// for this executor, never with the namespace's imagePullSecrets. See
// imageresolve.go.
//
// # What the confinement is, and is not
//
// Every Pod is built by buildPod with runAsNonRoot, a read-only root
// filesystem, all capabilities dropped, seccomp RuntimeDefault, and
// automountServiceAccountToken false so no in-cluster API credential is
// handed to model-authored code. Those are not configurable.
//
// Every Pod gets a companion NetworkPolicy, created before it and deleted with
// it, selecting that Pod alone; see networkpolicy.go. It admits no inbound
// connection (Task 20502), so no run's Pod can be reached from another's —
// another project's least of all. Egress is filtered when — and only when — an
// operator configures it: with executors.kubernetes.egress_filter.enabled set,
// the same policy carries an allowlist compiled from the pkg/netfilter policy
// the container driver's nftables ruleset comes from. Without it a Pod dials
// out over the cluster's pod network, which by default reaches every other Pod
// and the Internet, and this driver says so rather than implying otherwise.
//
// Even with the filter on, one claim stays outside cloop's reach: a
// NetworkPolicy is inert unless the cluster's CNI implements it, and the API
// server accepts the object either way. Preflight reports that as a warning
// because it is a fact about the cluster, not about the driver.
//
// The workload's environment is not in the Pod object. Every Spec.Env value
// travels in the run's lease Secret and reaches the container through a
// secretKeyRef (leaseenv.go), so `get pods` in the namespace shows the names
// and the reference, never a credential. A nil Spec.Env still forwards
// *nothing* (unlike os/exec, which would inherit the control plane's whole
// environment). What the Secret does not change is the namespace boundary: an
// identity that may read Secrets there — or create Pods that mount them — can
// read the run's credentials, so the namespace should still be one only the
// control plane can write to.
package kubernetes

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/internal/logbus"
	"github.com/blechschmidt/cloop/pkg/executor/resultframe"
	"github.com/blechschmidt/cloop/pkg/imagepolicy"
)

// DefaultID is the executor ID used when none is configured.
const DefaultID = "kubernetes"

// DefaultImage is the sandbox image used when the operator names none.
//
// Unlike the container driver there is no bind-mounted host binary to fall
// back on, so the image must actually contain the harness. This default is a
// placeholder that an operator is expected to replace; preflight and
// `cloop executor test` say so.
const DefaultImage = executor.DefaultHarnessImage

const (
	// DefaultNamespace is where Pods land when the config names no namespace.
	DefaultNamespace = "cloop"

	// requestTimeout bounds a unary API call. Generous enough for a busy
	// API server, short enough that a wedged endpoint does not pin a Start.
	requestTimeout = 30 * time.Second

	// cleanupTimeout bounds the deletes issued after a workload ends. These
	// run on a context detached from the caller's, so they need their own
	// ceiling.
	cleanupTimeout = 20 * time.Second

	// DefaultKillGracePeriod is how long a Pod gets between SIGTERM and
	// SIGKILL when Signal(SignalKill) is called. Short by design: a kill is
	// a demand, not a request, and the caller has usually already tried
	// SignalTerminate.
	DefaultKillGracePeriod = 5 * time.Second

	// DefaultTerminationGracePeriod is the Pod's own grace period, used for
	// SignalTerminate and SignalInterrupt. Matches Kubernetes' default so a
	// harness that traps SIGTERM has the time it expects.
	DefaultTerminationGracePeriod = 30 * time.Second

	// DefaultOrphanGracePeriod protects a Pod young enough that it might
	// belong to a start still in flight. Only non-terminal Pods older than
	// this are garbage-collected; terminal ones are reaped immediately.
	DefaultOrphanGracePeriod = 10 * time.Minute

	// logDrainTimeout bounds how long finishing waits for the log follower
	// to deliver the tail after the Pod terminated.
	logDrainTimeout = 15 * time.Second

	// readChunkSize matches the other drivers' pump buffer.
	readChunkSize = 4096

	// maxRetainedHandles caps how many finished handles stay queryable.
	maxRetainedHandles = 256

	// watchBackoff bounds re-establishing a dropped watch. A cluster
	// upgrading its API servers drops every watch at once; retrying
	// instantly would turn that into a thundering herd.
	watchBackoffMin = 500 * time.Millisecond
	watchBackoffMax = 15 * time.Second
	// maxWatchFailures gives up after this many *consecutive* failures, so a
	// deleted namespace surfaces as a failed handle instead of an infinite
	// retry loop.
	maxWatchFailures = 8

	// Log-follow retry bounds. The kubelet reports Running slightly before
	// the log endpoint is ready, so the first attempt is often rejected and
	// must be retried — but with a much tighter budget than a watch, because
	// the pump is waiting on this and a run whose logs never open should
	// reach its terminal status in seconds, not in a minute.
	maxLogStartAttempts = 6
	maxLogStartBackoff  = 2 * time.Second

	// Renewal bounds. A lease's TTL is halved to pick the interval, then
	// clamped: too often is wasted round-trips, too rarely lets a revoked
	// grant keep a Pod alive longer than the broker's contract allows.
	minRenewInterval = 30 * time.Second
	maxRenewInterval = 5 * time.Minute
)

// errPodDeleted reports that the Pod object went away while being watched —
// either because this driver deleted it, or because something else did.
var errPodDeleted = errors.New("kubernetes: pod was deleted")

// errWatchInterrupted reports that the driver itself broke the watch
// connection to force an immediate re-list. See record.interruptWatch.
var errWatchInterrupted = errors.New("kubernetes: watch interrupted deliberately")

// Options configures a Kubernetes executor instance. Every field maps to an
// executors.kubernetes.* config key.
//
// The zero value is deliberately *not* usable: Credentials has no default,
// because the alternative to a brokered kubeconfig is reading one off the
// control-plane host, and a driver that silently did that would defeat the
// isolation the operator chose it for.
type Options struct {
	// ID is the executor's registry identifier. Empty means DefaultID.
	ID string
	// Namespace is where Pods are created. Empty means the grant's pinned
	// namespace, then the kubeconfig context's, then DefaultNamespace.
	Namespace string
	// Image is the harness image. Empty means DefaultImage.
	Image string
	// ImagePullPolicy is "", "Always", "IfNotPresent" or "Never".
	ImagePullPolicy string
	// ImagePullSecrets names Secrets in Namespace holding registry auth.
	ImagePullSecrets []string
	// ServiceAccountName runs the Pod under a named ServiceAccount. Its
	// token is still not mounted (automountServiceAccountToken is forced
	// false); the name is for image-pull secrets and Pod Security admission.
	ServiceAccountName string

	// CPURequest/CPULimit/MemoryRequest/MemoryLimit are Kubernetes quantity
	// strings ("500m", "2", "512Mi", "4Gi"). Empty means unset.
	CPURequest    string
	CPULimit      string
	MemoryRequest string
	MemoryLimit   string
	// EphemeralStorageLimit bounds writable scratch ("10Gi").
	EphemeralStorageLimit string
	// WorkspaceSizeLimit bounds the workspace emptyDir specifically.
	WorkspaceSizeLimit string

	// NodeSelector pins scheduling to labelled nodes.
	NodeSelector map[string]string
	// Tolerations lets Pods schedule onto tainted nodes.
	Tolerations []Toleration
	// RuntimeClass names a RuntimeClass for every Pod this executor creates.
	// Empty leaves the cluster's default handler (runc) in place.
	//
	// A Kata class ("kata", "kata-qemu", "kata-clh") is how a remote Kata
	// sandbox is requested: kube-scheduler places the Pod on a node whose
	// RuntimeClass advertises the handler, and the workload boots in a VM
	// with its own kernel. Capabilities reports Virtualized accordingly.
	//
	// Kata nodes are usually tainted so that ordinary workloads do not land
	// on them, so this is normally set together with Tolerations and often
	// NodeSelector.
	RuntimeClass string

	// ActiveDeadlineSeconds is the server-side wall-clock ceiling applied
	// when a Spec requests no timeout. Zero means unbounded, matching the
	// project-wide decision (Task 20148) that runs are long-lived.
	ActiveDeadlineSeconds int64
	// TerminationGracePeriod is the Pod's grace period. Zero means
	// DefaultTerminationGracePeriod.
	TerminationGracePeriod time.Duration
	// KillGracePeriod is used for Signal(SignalKill). Zero means
	// DefaultKillGracePeriod; negative means "no grace at all".
	KillGracePeriod time.Duration

	// RunAsUser/RunAsGroup override the non-root UID/GID. Zero means the
	// distroless "nonroot" defaults. Zero *values* are rejected: this
	// executor always sets runAsNonRoot.
	RunAsUser  int64
	RunAsGroup int64

	// KeepCompletedPods leaves finished Pods in the cluster instead of
	// deleting them once their final status and logs have been captured.
	// Off by default, because a namespace that accumulates one Terminated
	// Pod per task hits its ResourceQuota's pod count long before anyone
	// looks at them. Turn it on to debug a failing image; ReconcileOrphans
	// then collects them on the next control-plane start.
	KeepCompletedPods bool

	// OrphanGracePeriod protects young Pods from the reconcile sweep. Zero
	// means DefaultOrphanGracePeriod.
	OrphanGracePeriod time.Duration

	// MaxConcurrent caps simultaneously-running Pods. Zero means unbounded
	// (the cluster's ResourceQuota is the real ceiling).
	MaxConcurrent int

	// EgressFilter turns the Pod's cluster egress into an enforced allowlist,
	// carried by the NetworkPolicy created alongside each Pod. The zero value
	// leaves egress exactly as the cluster grants it, which is what keeps an
	// upgrade from silently firewalling a running deployment; the Pod's policy
	// then denies inbound only. See networkpolicy.go.
	EgressFilter EgressFilter

	// NetworkPolicyEnforcement carries what is known about whether this
	// cluster's CNI honours a NetworkPolicy: the operator's assertion from
	// executors.kubernetes.network_policy_enforced, and any verdict a previous
	// probe recorded. The zero value is "unverified", which refuses
	// per-project egress scopes — the direction a missing answer has to fail.
	// See enforcement.go.
	NetworkPolicyEnforcement NetworkPolicyEnforcement

	// Credentials supplies the kubeconfig lease. Required.
	Credentials CredentialSource

	// Workspace leases the credential a git workspace fetch needs. Optional.
	//
	// A nil one is not an error and does not disable workspace provisioning:
	// an unauthenticated fetch of a public repository still works, because the
	// init container simply runs with no token in its environment. What a nil
	// one means is that no *private* repository can be fetched, which preflight
	// reports as a warning rather than leaving an operator to discover it from
	// a git authentication failure inside a Pod.
	//
	// It is an interface from pkg/executor, not a *secretbroker.Broker, so this
	// driver keeps knowing nothing about the hub's secret store — and so a test
	// can supply a credential without a database or a sealing key.
	Workspace executor.WorkspaceCredentialSource

	// ImagePolicy constrains the images a *project* may name in its
	// .cloop/sandbox.yaml (Task 20177). The zero value constrains nothing.
	//
	// A tag in a Pod spec is resolved by a kubelet, on a node, whenever the Pod
	// is scheduled, so the policy's verdict holds for what runs only if the Pod
	// carries the digest that was evaluated. Under ResolveTags it does: the hub
	// resolves the tag at its registry first (imageresolve.go, Task 20457).
	// require_digest and require_signature then also refuse any tag the hub
	// cannot resolve, the operator's Image included.
	//
	// Its allowlists reach Image above only under govern_operator_images (Task
	// 20453).
	ImagePolicy imagepolicy.Policy

	// VerifyOwnImages checks every image from one of cloop's own repositories
	// against the workflow that publishes it before a Pod runs it (Task
	// 20453): its digest — the one a tag resolves to at the registry, under
	// ResolveTags — and the Pod carries that digest. One that cannot be
	// verified is admitted with a warning saying so, or refused when
	// executor.ImageProvenanceRequired. A signature that is present and wrong
	// refuses either way. The hub's driver sets it (pkg/executor/reconcile).
	VerifyOwnImages bool

	// ResolveTags resolves every tag a Pod would carry — a project's image,
	// Image above, one of cloop's own — to the digest its registry serves for
	// it, before the Pod is built, and the Pod carries the digest (Task
	// 20457). The hub's driver sets it (pkg/executor/reconcile); an executor
	// built without it resolves nothing, as before. See imageresolve.go.
	ResolveTags bool

	// RegistryLogins supplies the logins ResolveTags asks a private registry
	// with, and cosign fetches a signature from it with: the registry secret
	// the hub holds for this executor (executors.kubernetes.registry_secret).
	// Nil asks anonymously. Never the namespace's imagePullSecrets, which are
	// the kubelet's and which this driver does not read.
	RegistryLogins RegistryLoginSource

	// RegistryClient makes ResolveTags's requests. Nil uses the image policy
	// package's default; tests point it at a local registry's certificate.
	RegistryClient *http.Client

	// ImageResolver replaces the registry resolver ResolveTags builds, and
	// turns resolution on by itself. Tests set it, to stand in for a registry
	// an image reference names that they cannot serve — ghcr.io. The registry
	// login is still read from RegistryLogins, for cosign.
	ImageResolver imagepolicy.Resolver

	// GitCABundle is a CA bundle in the workload namespace that every Pod's
	// git verifies particular https URLs against — the hub's git proxy, on a
	// certificate no public CA issued (Task 20385). The zero value mounts
	// nothing. See cabundle.go.
	GitCABundle GitCABundle

	// HandleStore persists handle identity so a control plane that restarts
	// can find the Pods it already dispatched (Task 20191). Optional.
	//
	// A nil one is not a degraded mode to apologise for, it is exactly the
	// behaviour this driver had before: the handle map is the only record a
	// Pod exists, and a hub that restarts comes back believing it dispatched
	// nothing while the Pods keep running. Embedders with no state database —
	// the tests in this package, `cloop executor test` — want that, and a
	// driver that refused to construct without a store would make the state
	// database a hard dependency of a package that deliberately has none.
	//
	// It is read once at construction and written on every dispatch and every
	// terminal transition. See rehydrate.go for what a row carries and why.
	HandleStore executor.HandleStore

	// now overrides the clock for tests.
	now func() time.Time
	// configErrorGraceOverride shortens defaultConfigErrorGrace for tests,
	// which would otherwise wait out the real kubelet's backoff.
	configErrorGraceOverride time.Duration
}

// Normalize fills defaults and validates. It returns a copy so a caller's
// struct is never mutated, and is exported so pkg/config can validate an
// operator's YAML against exactly the rules New will apply.
//
// It deliberately does not require Credentials: pkg/config validates a
// config section long before a broker exists. New does require it.
func (o Options) Normalize() (Options, error) {
	if strings.TrimSpace(o.ID) == "" {
		o.ID = DefaultID
	}
	if strings.TrimSpace(o.Image) == "" {
		o.Image = DefaultImage
	}
	o.ID = strings.TrimSpace(o.ID)
	o.Image = strings.TrimSpace(o.Image)
	o.Namespace = strings.TrimSpace(o.Namespace)
	o.ServiceAccountName = strings.TrimSpace(o.ServiceAccountName)

	if o.Namespace != "" {
		if err := ValidateNamespace(o.Namespace); err != nil {
			return o, err
		}
	}
	if o.ServiceAccountName != "" {
		if err := validateDNSSubdomain(o.ServiceAccountName, "service_account"); err != nil {
			return o, err
		}
	}
	for _, s := range o.ImagePullSecrets {
		if err := validateDNSSubdomain(strings.TrimSpace(s), "image_pull_secrets entry"); err != nil {
			return o, err
		}
	}
	switch o.ImagePullPolicy {
	case "", "Always", "IfNotPresent", "Never":
	default:
		return o, fmt.Errorf("kubernetes: image_pull_policy must be \"Always\", \"IfNotPresent\" or \"Never\" (got %q)",
			o.ImagePullPolicy)
	}
	if err := ValidateImageRef(o.Image); err != nil {
		return o, err
	}
	if err := o.ImagePolicy.Validate(); err != nil {
		return o, fmt.Errorf("kubernetes: image policy: %w", err)
	}
	o.ImagePolicy = o.ImagePolicy.Normalize()
	for field, q := range map[string]string{
		"cpu_request":             o.CPURequest,
		"cpu_limit":               o.CPULimit,
		"memory_request":          o.MemoryRequest,
		"memory_limit":            o.MemoryLimit,
		"ephemeral_storage_limit": o.EphemeralStorageLimit,
		"workspace_size_limit":    o.WorkspaceSizeLimit,
	} {
		if err := ValidateQuantity(q); err != nil {
			return o, fmt.Errorf("kubernetes: %s: %w", field, err)
		}
	}
	for k, v := range o.NodeSelector {
		if strings.TrimSpace(k) == "" {
			return o, fmt.Errorf("kubernetes: node_selector has an empty key")
		}
		if len(v) > maxLabelValue {
			return o, fmt.Errorf("kubernetes: node_selector[%q] value exceeds %d characters", k, maxLabelValue)
		}
	}
	for i, t := range o.Tolerations {
		if err := t.Validate(); err != nil {
			return o, fmt.Errorf("kubernetes: tolerations[%d]: %w", i, err)
		}
	}
	o.RuntimeClass = strings.TrimSpace(o.RuntimeClass)
	if err := ValidateRuntimeClass(o.RuntimeClass); err != nil {
		return o, fmt.Errorf("kubernetes: %w", err)
	}
	if o.ActiveDeadlineSeconds < 0 {
		return o, fmt.Errorf("kubernetes: active_deadline_seconds must be >= 0 (got %d)", o.ActiveDeadlineSeconds)
	}
	if o.RunAsUser < 0 || o.RunAsGroup < 0 {
		return o, fmt.Errorf("kubernetes: run_as_user and run_as_group must be >= 0")
	}
	if o.MaxConcurrent < 0 {
		return o, fmt.Errorf("kubernetes: max_concurrent must be >= 0 (got %d)", o.MaxConcurrent)
	}
	// Compiled here, at construction, rather than at Start. A firewall that
	// fails to compile is a run that never happens, and the operator who has to
	// fix it should hear about the CIDR they mistyped when they write it — not
	// from a Pod-create error hours later.
	egress, err := o.EgressFilter.Normalize()
	if err != nil {
		return o, fmt.Errorf("kubernetes: egress_filter: %w", err)
	}
	o.EgressFilter = egress

	bundle, err := o.GitCABundle.Normalize()
	if err != nil {
		return o, fmt.Errorf("kubernetes: %w", err)
	}
	o.GitCABundle = bundle

	if o.TerminationGracePeriod == 0 {
		o.TerminationGracePeriod = DefaultTerminationGracePeriod
	}
	if o.KillGracePeriod == 0 {
		o.KillGracePeriod = DefaultKillGracePeriod
	}
	if o.KillGracePeriod < 0 {
		o.KillGracePeriod = 0
	}
	if o.OrphanGracePeriod <= 0 {
		o.OrphanGracePeriod = DefaultOrphanGracePeriod
	}
	if o.now == nil {
		o.now = time.Now
	}
	return o, nil
}

// Executor runs workloads as ephemeral Pods. Safe for concurrent use.
type Executor struct {
	id   string
	opts Options
	// verifier checks image signatures when opts.ImagePolicy requires them.
	// A nil one fails closed, so a struct-literal Executor in a test refuses a
	// signed-image policy rather than quietly satisfying it.
	verifier imagepolicy.Verifier
	// provenance verifies cloop's own images when opts.VerifyOwnImages; the
	// process's shared verifier for an executor built by New. Nil verifies
	// nothing, so the image is unverifiable.
	provenance imagepolicy.ProvenanceVerifier

	mu      sync.Mutex
	handles map[string]*record
	closed  bool
	// store persists handle identity across control-plane restarts. It is a
	// field of its own rather than a read of opts.HandleStore because
	// AttachHandleStore may install it *after* construction — the state
	// database is opened later in boot than the drivers are built — and opts
	// is read without a lock from every goroutine this driver spawns, so
	// mutating it there would be a data race on a struct the whole file
	// treats as immutable. Guarded by mu; read through handleStore().
	store executor.HandleStore

	// leases maps a secret lease to the Pods started with its material, so a
	// revocation knows which workloads to evict. It carries the bindings,
	// never the Spec: SecretBinding holds names and paths and no values,
	// which is what makes it safe to retain for a handle's lifetime. Its own
	// lock, not mu, because a revocation must not queue behind a slow Pod
	// create holding the executor lock. See revoke.go.
	leases *executor.LeaseIndex
	// revocations is the log of leases this executor has been told to give
	// back, for the Secrets panel.
	revocations *executor.RevocationLog

	// enforcement is what is known about this cluster honouring NetworkPolicy.
	//
	// A mu-guarded field rather than a read of opts, for the same reason store
	// is one: a probe can settle the question *after* construction, opts is
	// read without a lock from every goroutine this driver spawns, and
	// Capabilities — which consults this on every placement decision — is
	// called concurrently with the CLI that records a verdict. Read through
	// EnforcementState, written through RecordNetworkPolicyVerdict.
	enforcement NetworkPolicyEnforcement

	// held accounts the seeded runs' project results waiting to be collected,
	// so the ones nobody collects cannot add up without bound. Guarded by mu.
	// See projectresult.go.
	held heldResults
}

// EnforcementState reports whether this cluster is known to enforce a
// NetworkPolicy, the sentence explaining why, and the verdict it rests on.
//
// The sentence is not decoration: it is what preflight prints, what the
// placement refusal carries and what `cloop hub doctor` renders, and having one
// derivation feed all three is what keeps the report and the refusal from
// disagreeing about the same cluster.
func (e *Executor) EnforcementState() (EnforcementStatus, string, ProbeVerdict) {
	e.mu.Lock()
	n := e.enforcement
	e.mu.Unlock()
	status, reason := n.Resolve(e.id, e.now())
	return status, reason, n.Verdict
}

// EnforcementStatus is the gate alone, for callers that do not need the
// sentence.
//
// Capabilities() calls this for every candidate on every placement decision, so
// it resolves without building the explanation — see
// NetworkPolicyEnforcement.resolve.
func (e *Executor) EnforcementStatus() EnforcementStatus {
	e.mu.Lock()
	n := e.enforcement
	e.mu.Unlock()
	return n.Status(e.id, e.now())
}

// RecordNetworkPolicyVerdict installs a probe result on a live driver, so a
// `cloop hub doctor --probe-network-policy` run against a hub's own executor
// takes effect without waiting for a restart.
//
// It does not persist: durability belongs to the caller that holds the database
// (see reconcile.SaveNetworkPolicyVerdict). Splitting them keeps this package
// free of statedb, and keeps a probe run by a CLI against someone else's
// cluster from writing into a hub's records.
func (e *Executor) RecordNetworkPolicyVerdict(v ProbeVerdict) {
	e.mu.Lock()
	e.enforcement.Verdict = v
	e.mu.Unlock()
}

// now is the driver's clock, and it delegates to the injectable one that every
// other site in this file already uses.
//
// Reading the wall clock directly here would hand a caller that injected a
// clock two of them: rec.startedAt and rec.finishedAt from the fake, and a
// revocation's SentAt/AckedAt from the host. Those timestamps get subtracted
// from each other to answer "how long was the credential still live after the
// operator pressed the button" — a question an incident review asks — and an
// answer computed across two clocks is worse than no answer, because it looks
// like one.
//
// Nil-tolerant, because an Executor is not always built by New. Options.now is
// filled in by Normalize, so a struct-literal Executor — which several tests
// and any future caller assembling one for a pure accessor will produce — has
// none, and a read-only method like Capabilities must not be able to panic on
// one. The fallback is the wall clock, which is exactly what Normalize would
// have installed.
func (e *Executor) now() time.Time {
	if e.opts.now == nil {
		return time.Now()
	}
	return e.opts.now()
}

// record is the driver's bookkeeping for one Pod.
type record struct {
	id        string
	startedAt time.Time
	bus       *logbus.Bus

	// namespace and podName are fixed once the Pod is created.
	namespace string
	podName   string
	// networkPolicyName is the egress NetworkPolicy created for this Pod, or ""
	// when this executor is not filtering egress. Written once, before the
	// record is shared, and only read afterwards — like wantWriteBack — so it
	// needs no lock. Cleanup needs it: without a name recorded here the policy
	// outlives its Pod until the next orphan sweep.
	networkPolicyName string

	// cancelPump stops the watcher, the log follower and the lease renewer.
	cancelPump context.CancelFunc

	// ready is closed once the record has a client to talk to the cluster
	// with, and is nil for records Start created — those hold a lease before
	// they are ever published, so nothing can observe them without one.
	//
	// It exists for the one record that can: an adopted one (rehydrate.go) is
	// inserted into the handle map immediately, so that a concurrent orphan
	// sweep cannot mistake its Pod for untracked, but leases its kubeconfig on
	// its own goroutine a moment later. Signal reaches rec.cli directly, and
	// in that window it would find nil and panic the caller's request
	// goroutine. Waiting is the honest answer: a Stop pressed a millisecond
	// after a hub restart should stop the Pod, not fail because the credential
	// had not landed yet. Written before the record is published; closed
	// exactly once, by markReady.
	ready chan struct{}

	mu sync.Mutex
	// cancelWatch breaks the watch connection currently in flight, without
	// stopping the pump. See interruptWatch.
	cancelWatch context.CancelFunc
	cli         *client
	leaseID     string
	leaseExp    time.Time
	state       executor.State
	exitCode    int
	finishedAt  time.Time
	errMsg      string
	done        bool
	// killRequested records that termination was asked for, so a Pod that
	// exits mid-delete is reported as killed rather than as a plain exit.
	killRequested bool
	// ws is the workspace provisioning state, nil when the Spec asked for no
	// tree. It is what lets the watcher drop the credential Secret the moment
	// the init container finishes. See workspace.go.
	ws *workspaceState
	// leaseSecret is the lease Secret's state — the run's credential files and
	// its whole environment — nil when the Spec carried neither. Unlike ws it
	// has no early drop: the files are read by the harness for the whole of the
	// run — a credential helper is invoked every time git talks to a remote —
	// so the Secret lives until the workload does not. See secretfiles.go and
	// leaseenv.go.
	leaseSecret *leaseSecretState
	// initStarted and harnessStarted record that the kubelet has started the
	// workspace provisioner and the harness, as far as this process has seen.
	//
	// They decide whether a per-run Secret may go when the hub walks away from
	// a run that is still alive (finish, on Close). A container's environment
	// is resolved from its secretKeyRefs when the kubelet creates it, and the
	// Pod's Secret volumes are mounted before any container starts — so once
	// the container that reads a Secret has started, deleting the Secret takes
	// nothing from the workload. Before then it takes everything: the kubelet
	// cannot create the container and holds it in CreateContainerConfigError
	// for good. Both only ever become true.
	initStarted    bool
	harnessStarted bool
	// configErr is set once a container has sat in CreateContainerConfigError
	// past the grace period, and is what the watcher returns to fail the run.
	// recheck is the timer that looks again when the error was first seen
	// inside the grace period. See configerror.go.
	configErr *containerConfigError
	recheck   *time.Timer
	// wantWriteBack is the write-back this workload was dispatched with, so a
	// Pod that produced no report can be told apart from one that was never
	// asked for anything. Outside the mutex because it is written once, before
	// the Pod exists, and only read afterwards.
	wantWriteBack executor.WriteBack
	// writeBack scans the Pod's output for the wrapper's report. It has its
	// own lock: the log pump feeds it on a different goroutine from the one
	// that reads a snapshot, and folding it under rec.mu would put a hot
	// per-chunk write behind the mutex the watcher holds.
	writeBack sentinelScanner
	// result lifts a seeded run's project result frame out of the Pod's log,
	// and holds it until ProjectResult hands it over. Nil for a run that was
	// not seeded, whose log is forwarded untouched. Written once, before the
	// record is shared, and only read afterwards — like wantWriteBack — so it
	// needs no lock of rec's; the scanner has its own. See projectresult.go.
	result *resultframe.Scanner
}

// New returns a Kubernetes executor. It performs no cluster I/O: an
// unreachable cluster surfaces at HealthCheck or Start, not at construction,
// so a control plane still boots when the cluster is briefly down.
//
// That promise survives Options.HandleStore. Rehydration reads the store —
// a local row read — and rebuilds the handle map synchronously, because a
// Pod that is not in the map before New returns is a Pod ReconcileOrphans may
// legitimately kill; every API round-trip an adopted handle needs happens
// afterwards, on that handle's own goroutine. See rehydrate.go.
func New(opts Options) (*Executor, error) {
	norm, err := opts.Normalize()
	if err != nil {
		return nil, err
	}
	if norm.Credentials == nil {
		return nil, fmt.Errorf("kubernetes: executor %q has no credential source. "+
			"This driver only authenticates with a brokered kubeconfig lease; "+
			"mint one with `cloop secret mint --kind kubeconfig` and grant it to executor:%s",
			norm.ID, norm.ID)
	}
	ex := &Executor{
		id:   norm.ID,
		opts: norm,
		// One verifier for the executor's lifetime so its per-digest cache
		// survives across Pod creations; a fresh one per Pod would re-spawn
		// cosign for every task in a project that runs one image.
		verifier:    imagepolicy.NewCosignVerifier(),
		provenance:  imagepolicy.SharedProvenanceVerifier(),
		handles:     make(map[string]*record),
		store:       norm.HandleStore,
		leases:      executor.NewLeaseIndex(),
		revocations: executor.NewRevocationLog(),
		enforcement: norm.NetworkPolicyEnforcement,
	}
	ex.rehydrate()
	return ex, nil
}

// Ensure registers a Kubernetes executor built from opts into reg (nil means
// executor.DefaultRegistry) unless one with the same ID is already present.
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
func (e *Executor) Kind() string { return executor.KindKubernetes }

// Image reports the harness image this executor runs.
func (e *Executor) Image() string { return e.opts.Image }

// Namespace reports the configured namespace, which may be empty when the
// grant or kubeconfig supplies it per-run.
func (e *Executor) Namespace() string { return e.opts.Namespace }

// RuntimeClass reports the RuntimeClass every Pod is created with, empty when
// the cluster default is in use.
func (e *Executor) RuntimeClass() string { return e.opts.RuntimeClass }

// Virtualized reports whether Pods run behind a hypervisor.
func (e *Executor) Virtualized() bool { return executor.IsVirtualizedRuntime(e.opts.RuntimeClass) }

// KernelIsolated reports whether a Pod's system calls are served by something
// other than the node's kernel — a Kata guest kernel or gVisor's Sentry.
//
// The RuntimeClass name is the only evidence available and the whole mechanism:
// a cluster administrator registers `gvisor` or `kata` as a RuntimeClass, the
// node's containerd maps it to a shim, and a client can see the name but never
// the mapping. That is the same trust the Virtualized claim already rests on,
// and Preflight is where a mismatch is surfaced.
func (e *Executor) KernelIsolated() bool {
	return executor.IsKernelIsolatedRuntime(e.opts.RuntimeClass)
}

// Capabilities implements executor.Executor.
//
// Isolation is IsolationRemote rather than IsolationContainer: kube-scheduler
// places the Pod on a cluster node, which in any deployment that is not
// deliberately co-located is a different machine from the control plane. Even
// when it is co-located the boundary is still a container, so the claim is
// never weaker than IsolationContainer would have been.
//
// SharesHostFilesystem is false, and that is the substantive difference from
// the container driver: there is no bind mount, so Spec.WorkDir names a path
// *inside* the Pod and the control plane cannot read what the workload wrote.
//
// NetworkEgress follows the configured egress filter. With no filter a Pod
// joins the cluster network and can reach it, so it is true — reporting false
// would claim an isolation cloop does not enforce. With a filter that names no
// destination it is false, because nothing is reachable, and a project that
// requires the network is better refused at placement than scheduled into a Pod
// whose every packet is dropped.
//
// Virtualized is set from the configured RuntimeClass, and it is why that is a
// field of its own rather than another Isolation value. A Kata Pod is remote
// *and* virtualized: the machine is not the control plane's and the kernel is
// not the node's. Isolation can carry only one of those, so it keeps the one
// this driver always has and Virtualized carries the one it sometimes adds.
func (e *Executor) Capabilities() executor.Capabilities {
	return executor.Capabilities{
		Isolation:              executor.IsolationRemote,
		Virtualized:            e.Virtualized(),
		KernelIsolated:         e.KernelIsolated(),
		SupportsStream:         true,
		SupportsSignal:         true,
		SupportsResourceLimits: true,
		// The disk limit becomes the Pod's ephemeral-storage limit and the
		// workspace emptyDir's sizeLimit, which the kubelet enforces by
		// evicting the Pod (Task 20405 named the mode; the enforcement is
		// older).
		DiskEnforcement:      executor.DiskEnforcementEviction,
		SharesHostFilesystem: false,
		NetworkEgress:        e.opts.EgressFilter.AllowsEgress(),
		// FilteredEgress reports that cloop installs a policy, not that the
		// cluster honours it. A NetworkPolicy is applied by the CNI, and
		// flannel does not implement one — which is a fact about the cluster
		// that no API call reveals, so Preflight warns about it and this
		// field stays a statement about what cloop did.
		FilteredEgress: e.opts.EgressFilter.Enabled,
		// A per-project image is just the Pod's image field. Building one is
		// not: there is no builder here, so a spec with setup: is refused at
		// placement rather than silently degraded (see buildPodFor).
		SupportsImageOverride: true,
		SupportsSandboxBuild:  false,
		SupportsSandboxMounts: true,
		// False, and not because of a missing feature. A hostPath volume on
		// a cluster node names a path on *that node*, which is not the
		// control plane and has never seen the hub's checkouts; honouring the
		// field would mount an unrelated directory, or nothing, and the
		// harness would report that the repository is empty. Refusing at
		// placement is the only outcome that points at the deployment.
		SupportsHostMounts: false,
		// False for a sharper version of the same reason. A device grant names a
		// path like /dev/ttyUSB0 on a specific machine, and Kubernetes does not
		// take device paths at all: a device plugin owns the node and hands a
		// container whichever unit it has free, in response to an extended
		// resource request. So there is nothing honest for this driver to do with
		// a path-shaped grant, and mounting /dev/ttyUSB0 as a hostPath from
		// whatever node the scheduler picked would expose an unrelated piece of
		// that node's hardware — the one failure mode worse than refusing.
		//
		// A cluster that wants GPUs in cloop sandboxes wants the node's device
		// plugin and a resource request, which is a different feature from a
		// host_device grant and is why HostDevice.KubernetesResource exists but
		// is not yet consumed here.
		SupportsDevices: false,
		// False, and unlike devices there is no device-plugin equivalent that
		// could make it true. A Pod's network is built by CNI before the
		// containers start and belongs to the cluster's network model; moving
		// a node's interface into one would take that interface away from a
		// node the scheduler picked, breaking whatever else it carries. A
		// bench with a wire in it is a machine, not a cluster workload: bind
		// the project to a container executor on it.
		SupportsInterfaces: false,
		// True only when something has established that this cluster's CNI
		// actually enforces a NetworkPolicy.
		//
		// The mechanism itself is no longer in doubt: networkpolicy.go compiles
		// a per-run policy selecting one Pod by its unique handle-id label, and
		// Start creates it before the Pod it governs. What remains in doubt is
		// the cluster — flannel accepts the object, returns 201 and enforces
		// nothing — and that is not something the Kubernetes API will answer.
		// So the answer comes from an operator's assertion or from the probe
		// that proves it, and everything else fails closed with a refusal
		// naming the probe command. See enforcement.go.
		SupportsEgressScope: e.EnforcementStatus().Enforced(),
		// The credential files a secret lease produces are projected as a
		// per-run Secret, mounted read-only at the directory the workload's
		// environment already names (see secretfiles.go).
		//
		// SecretFilesFromHostPath is false and the two are not in tension: the
		// hub's filesystem is not reachable from a node, and this driver never
		// writes the material to a node's disk either — the kubelet keeps a
		// secret volume on tmpfs. So the plaintext exists in etcd for the
		// length of one run and in the Pod's memory, and nowhere else.
		SupportsSecretFiles:     true,
		SecretFilesFromHostPath: false,
		// True unconditionally, including when Options.Workspace is nil: what
		// this advertises is that the driver *materialises the tree*, which it
		// does with an init container that needs no broker for a public
		// repository. Gating it on the credential source would refuse a public
		// clone at placement time for want of a credential it does not need,
		// and the failure a missing grant deserves is the typed
		// WorkspaceGrantError from Start — which names the repository and
		// prints the command that fixes it — not a placement message about a
		// capability.
		SupportsWorkspaceProvisioning: true,
		// True for the same reason and with the same shape: the driver wraps
		// the harness so `cloop workspace writeback` runs after it, inside the
		// Pod, while the workspace volume still exists. A Pod has no other
		// moment — restartPolicy is Never, init containers run before, and the
		// emptyDir is destroyed with the Pod — so without the wrapper every
		// file the harness wrote would be discarded on exit.
		//
		// Only push mode is reachable here. A bundle has to travel back over
		// the executor's own transport, and this driver's transport out of a
		// finished Pod is its log stream; buildPod refuses a bundle spec rather
		// than running one and dropping the bytes.
		SupportsWriteBack: true,
		// The project travels in, and its outcome travels back (Task 20402).
		// In: the seed is a key of the run's lease Secret, projected into the
		// workspace init container alone and placed into the checkout by
		// `cloop workspace provision --seed`, so a repository with no `.cloop/`
		// committed runs the hub's project. Out: the harness's wrapper prints
		// what the run changed as a framed block at the end of the log, and
		// ProjectResult hands it over once — so a task the Pod finished shows
		// finished on the dashboard, and the next Start does not run it again.
		// See projectresult.go.
		SupportsProjectSeed: true,
		// The other projects a run may read (Task 20501) arrive as snapshots
		// the workspace container fetches into a volume the harness mounts
		// read-only.
		ReadOnlyProjects:    executor.ReadOnlySnapshot,
		ReturnsProjectState: true,
		MaxConcurrent:       e.opts.MaxConcurrent,
		Platform:            "linux",
		Arch:                e.opts.NodeSelector["kubernetes.io/arch"],
	}
}

// HealthCheck implements executor.Executor: acquire a lease, reach /version,
// release. It exercises the whole credential path rather than just pinging an
// endpoint, because "the cluster is up but the grant was revoked" is the
// failure an operator actually hits.
func (e *Executor) HealthCheck(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	creds, cli, err := e.connect(ctx, "")
	if err != nil {
		return err
	}
	defer func() {
		cli.close()
		e.opts.Credentials.Release(creds.LeaseID)
	}()

	probeCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	if _, err := cli.serverVersion(probeCtx); err != nil {
		return fmt.Errorf("kubernetes: executor %q cannot reach %s: %w", e.id, creds.Rest.Server, err)
	}
	return nil
}

// ServerVersion reports the cluster's version, for diagnostics. It acquires
// and releases its own lease.
func (e *Executor) ServerVersion(ctx context.Context) (string, error) {
	creds, cli, err := e.connect(ctx, "")
	if err != nil {
		return "", err
	}
	defer func() {
		cli.close()
		e.opts.Credentials.Release(creds.LeaseID)
	}()
	return cli.serverVersion(ctx)
}

// connect acquires a lease and builds a client from it. The caller owns both:
// it must close the client and release the lease.
func (e *Executor) connect(ctx context.Context, projectID string) (*Credentials, *client, error) {
	if e.opts.Credentials == nil {
		return nil, nil, fmt.Errorf("kubernetes: executor %q has no credential source", e.id)
	}
	creds, err := e.opts.Credentials.Acquire(ctx, projectID)
	if err != nil {
		return nil, nil, err
	}
	if creds == nil || creds.Rest == nil {
		e.opts.Credentials.Release("")
		return nil, nil, fmt.Errorf("%w: the credential source returned no kubeconfig", ErrNoKubeconfigGrant)
	}
	cli, err := newClient(creds.Rest, requestTimeout)
	if err != nil {
		e.opts.Credentials.Release(creds.LeaseID)
		return nil, nil, err
	}
	return creds, cli, nil
}

// namespaceFor resolves where a Pod goes: the operator's configured
// namespace wins, then the grant's pinned namespace, then the kubeconfig
// context's, then DefaultNamespace.
//
// The configured value comes first because it is the one an operator can see
// in their config file; silently honouring a namespace embedded in a
// credential would make the config a lie.
func (e *Executor) namespaceFor(creds *Credentials) string {
	if ns := strings.TrimSpace(e.opts.Namespace); ns != "" {
		return ns
	}
	if creds != nil {
		if ns := strings.TrimSpace(creds.Namespace); ns != "" {
			return ns
		}
		if creds.Rest != nil {
			if ns := strings.TrimSpace(creds.Rest.Namespace); ns != "" {
				return ns
			}
		}
	}
	return DefaultNamespace
}

// Start implements executor.Executor: create a Pod and return its handle. The
// Pod outlives ctx, which bounds only the act of starting.
func (e *Executor) Start(ctx context.Context, spec executor.Spec) (executor.Handle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return executor.Handle{}, err
	}
	if err := spec.Validate(); err != nil {
		return executor.Handle{}, err
	}
	if err := e.checkRules(spec); err != nil {
		return executor.Handle{}, err
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return executor.Handle{}, fmt.Errorf("kubernetes: executor %q is closed", e.id)
	}
	running := e.runningLocked()
	e.mu.Unlock()
	if max := e.opts.MaxConcurrent; max > 0 && running >= max {
		return executor.Handle{}, fmt.Errorf("kubernetes: executor %q already has %d running Pods (max_concurrent=%d)",
			e.id, running, max)
	}

	projectID := strings.TrimSpace(spec.Labels["project"])
	if projectID == "" {
		projectID = strings.TrimSpace(spec.WorkDir)
	}

	// What the Pod can carry, and the image it runs, before anything is leased
	// (choosePodImage): resolving the image can take a registry round trip and
	// a cosign run, and a refusal at the end of them must not cost a minted
	// credential (Task 20457).
	if err := checkPodSpec(spec); err != nil {
		return executor.Handle{}, err
	}
	img, err := e.choosePodImage(ctx, spec)
	if err != nil {
		return executor.Handle{}, err
	}

	// The lease is acquired with a context detached from the caller's: the
	// credential must outlive the request that started the workload, because
	// the driver needs it to delete the Pod later.
	leaseCtx, cancelLease := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer cancelLease()
	creds, cli, err := e.connect(leaseCtx, projectID)
	if err != nil {
		return executor.Handle{}, err
	}

	// From here every failure path must release the lease, drop any workspace
	// credential already written into the cluster, drop the lease Secret
	// likewise, remove any NetworkPolicy it created, and close the client — or
	// a refused Start leaks a credential the broker still thinks is held, a
	// Secret nothing will ever consume, or a policy no Pod will ever be governed
	// by. ws, leaseSecret and policyName are assigned below and read through the
	// closure, so the same release() is correct before and after any of them
	// exists.
	var (
		ws             *workspaceState
		leaseSecret    *leaseSecretState
		provisionWS    *pendingSecret
		provisionLease *pendingSecret
		policyName     string
		podName        string
	)
	handleID := newHandleID()
	namespace := e.namespaceFor(creds)
	// Before anything exists in the cluster, so the one thing that could make
	// it fail — a handle ID that cannot tag a frame — refuses a run that has
	// created nothing yet.
	resultScanner, err := newResultScanner(len(spec.ProjectSeed) > 0, handleID)
	if err != nil {
		cli.close()
		e.opts.Credentials.Release(creds.LeaseID)
		return executor.Handle{}, err
	}
	release := func() {
		// Abandon before discard. A pending Secret that was never materialised
		// still holds the broker lease behind its credential, and the broker
		// would otherwise believe it is out on loan for the rest of this hub's
		// life. Both are no-ops once the create has run.
		provisionWS.abandon()
		provisionLease.abandon()
		e.discardWorkspaceSecret(ws, cli,
			"the workload was never started, so the tree was never fetched")
		e.discardLeaseSecret(leaseSecret, cli)
		e.deleteNetworkPolicyDetached(cli, namespace, policyName)
		// The Pod is deleted last, and only on the paths that got far enough to
		// create one. Deleting it also cascades to any Secret above whose own
		// delete failed, because both name it as their owner — so a cleanup
		// that half-succeeds still leaves nothing holding credential material.
		e.deleteStartedPodDetached(cli, namespace, podName)
		cli.close()
		e.opts.Credentials.Release(creds.LeaseID)
	}

	// Prepared before the Pod, created after it. The Pod spec references both
	// Secrets by name and is routed by whatever the credential source decided,
	// so those decisions have to happen first; the Secrets themselves cannot be
	// created until the Pod exists, because they carry an ownerReference naming
	// it and only the API server can assign the UID that reference needs.
	//
	// The Pod tolerates the gap. It is unscheduled when created, and the kubelet
	// cannot resolve a secretKeyRef or mount a Secret volume before the
	// scheduler has bound the Pod — which is orders of magnitude slower than the
	// two API calls that follow. If it ever did lose that race the kubelet
	// retries, so the cost is latency, not a failed run, and what it buys is
	// that credential material is never in etcd without an owner responsible for
	// destroying it.
	ws, provisionWS, err = e.provisionWorkspace(ctx, spec, cli, handleID, namespace, projectID)
	if err != nil {
		release()
		return executor.Handle{}, err
	}
	if ws != nil {
		// Everything built below — the init container's fetch, the harness's
		// checkout, the write-back push — must aim at whatever the credential
		// source routed the workspace to. When a git proxy is interposed that
		// is the proxy; otherwise routed is the spec's own workspace and this
		// assignment changes nothing.
		spec.Workspace = ws.routed
	}

	// Prepared here, created after the Pod, for the reason above. It carries
	// the lease's credential files and every value of the environment, which
	// the Pod reads by reference rather than holding (leaseenv.go).
	leaseSecret, provisionLease, err = e.provisionLeaseSecret(ctx, spec, cli, handleID, namespace)
	if err != nil {
		release()
		return executor.Handle{}, err
	}

	// One request builds both objects, so the label the policy selects on and
	// the label the Pod carries cannot drift apart.
	req, err := e.podRequestWith(spec, img, handleID, namespace, ws.secret())
	if err != nil {
		release()
		return executor.Handle{}, err
	}
	desired, err := buildPod(req)
	if err != nil {
		release()
		return executor.Handle{}, err
	}

	// Before the Pod, and fatal if it fails. A Pod that starts before its
	// policy exists has a window — however short — of unrestricted egress, and
	// a window is all an exfiltration needs. Falling through to an unfiltered
	// Pod on a failed create would turn the operator's egress allowlist into a
	// suggestion honoured only when RBAC happens to be right.
	np, err := buildNetworkPolicy(req, e.opts.EgressFilter)
	if err != nil {
		release()
		return executor.Handle{}, err
	}
	if np != nil {
		npCtx, cancelNP := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
		err = cli.createNetworkPolicy(npCtx, namespace, np)
		cancelNP()
		if err != nil {
			// A create that failed may still have landed. A 4xx is the API server
			// stating it did not — a rejection, a conflict, an authorization
			// failure — so there is nothing to clean up and arming the delete
			// would only produce a second confusing 403 in the log. Anything else
			// (a timeout, a 5xx, a connection dropped after the request was
			// written) leaves the question open, and the same reasoning the
			// workspace Secret uses applies: attempt the delete.
			if ae, ok := asAPIError(err); !ok || ae.Code >= 500 {
				policyName = np.Metadata.Name
			}
			release()
			return executor.Handle{}, explainNetworkPolicyFailure(namespace, np.Metadata.Name, err)
		}
		policyName = np.Metadata.Name
	}

	createCtx, cancelCreate := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer cancelCreate()
	created, err := cli.createPod(createCtx, namespace, desired)
	if err != nil {
		release()
		return executor.Handle{}, explainCreateFailure(e.opts, namespace, err)
	}
	podName = created.Metadata.Name

	// The owner every per-run Secret points at. A Pod the API server accepted
	// always carries a UID; if one somehow does not, the Secrets are created
	// unowned rather than the run being refused — that is the behaviour this
	// driver had before ownerReferences existed, and it is recoverable by the
	// explicit deletes, where a failed Start is not recoverable at all.
	owner, owned := podOwnerReference(created)
	if !owned {
		fmt.Fprintf(os.Stderr, "kubernetes: pod %s/%s was created without a UID; its per-run "+
			"Secrets cannot be garbage-collected by the cluster and depend on this hub "+
			"deleting them\n", namespace, podName)
	}

	// Now that there is an owner, materialise the credential objects. A failure
	// here is fatal to the Start: the Pod cannot run without the Secret it
	// references, and leaving it to park in ContainerCreating forever would
	// report a started run that never starts.
	if err := provisionWS.materialise(ctx, owner, owned); err != nil {
		release()
		return executor.Handle{}, err
	}
	if err := provisionLease.materialise(ctx, owner, owned); err != nil {
		release()
		return executor.Handle{}, err
	}

	rec := &record{
		id:                handleID,
		startedAt:         e.opts.now(),
		namespace:         namespace,
		podName:           created.Metadata.Name,
		networkPolicyName: policyName,
		state:             executor.StatePending,
		cli:               cli,
		leaseID:           creds.LeaseID,
		leaseExp:          creds.ExpiresAt,
		ws:                ws,
		leaseSecret:       leaseSecret,

		wantWriteBack: spec.WriteBack,
		result:        resultScanner,
	}
	// The Pod's log stream is this driver's only view of the workload, and it
	// is the same stream that reaches the live-log room and the run artifact.
	// A credential projected into the Pod above must not come back out of it.
	rec.bus = logbus.New(rec.id, executor.StreamCombined, logbus.Options{Redact: spec.Redactor()})
	// What the image's tag resolved to, and anything that ran weaker than the
	// policy wanted, at the top of the run's log (Task 20457) — then one of
	// cloop's own images that runs unverified (Task 20453).
	for _, line := range req.ImageLog {
		rec.bus.Emit(line)
	}
	if p := req.ImageProvenance; p != nil && p.Warning != "" {
		rec.bus.Emit("[cloop] warning: " + p.Warning + "\n")
	}

	e.mu.Lock()
	if e.closed {
		// Raced with Close: undo rather than leave an untracked Pod running.
		e.mu.Unlock()
		delCtx, delCancel := context.WithTimeout(context.Background(), cleanupTimeout)
		_ = cli.deletePod(delCtx, namespace, created.Metadata.Name, 0)
		delCancel()
		release()
		return executor.Handle{}, fmt.Errorf("kubernetes: executor %q is closed", e.id)
	}
	e.handles[rec.id] = rec
	e.pruneLocked()
	e.mu.Unlock()

	// Bound immediately after the handle is reachable, so the window in which
	// a revocation could miss this Pod is closed before anything slow happens.
	// The reverse order would leave a workload holding a credential that
	// HoldsLease reports as absent.
	e.leases.Bind(rec.id, spec.Secrets)

	// Persisted the instant the handle becomes real, and not one statement
	// later than it has to be: everything between the create call above and
	// this line is a window in which a hub killed mid-Start leaves a Pod
	// nothing will ever reattach to. Failure is swallowed by RecordHandle by
	// design — a workload that started must not be reported as failed because
	// the state database was busy — so the worst case here degrades to the
	// pre-Task-20191 behaviour rather than to a double execution.
	//
	// ProjectPath is the *same* string connect() leased this Pod's kubeconfig
	// with, not the Pod's project annotation, and the difference matters:
	// adoption re-acquires a lease with it, and a value that resolved to a
	// different grant would hand the reattached handle authority over a
	// namespace this run was never entitled to.
	//
	// The Spec is deliberately absent (see pkg/executor/handles.go). What is
	// here instead is identity plus the one piece of cleanup state no API
	// query can reconstruct: the egress NetworkPolicy's name. The policy
	// selects the Pod by label, so the Pod does not name it back, and a
	// rehydrated handle that had forgotten it would leave a firewall behind
	// for the orphan sweep to find minutes later.
	executor.RecordHandle(e.handleStore(), executor.HandleRecord{
		HandleID:    rec.id,
		ExecutorID:  e.id,
		Driver:      executor.KindKubernetes,
		ExternalID:  externalIDFor(rec.namespace, rec.podName),
		ProjectPath: projectID,
		TaskID:      taskIDNumber(spec.Labels),
		Image:       podImage(created, desired),
		StartedAt:   rec.startedAt,
		// With the run id, and the lease Secret's file keys, so an adopter
		// finds the workload and refreshes and revokes its files in place
		// (Task 20419); and which containers read the workspace Secret, so
		// it drops that Secret and ends the credential when this process
		// would have (Task 20455).
		Meta: withWorkspaceMeta(withLeaseKeysMeta(executor.WithRunID(handleMeta(rec.networkPolicyName,
			rec.result != nil), spec), leaseSecret), ws),
		// The lease attribution recorded above in e.leases.Bind, persisted so
		// a revocation arriving after a hub restart can rebuild that index and
		// still reach this Pod. Names and paths only — the credential values
		// live in the backing Secrets, which this row does not name.
		Secrets:         spec.Secrets,
		SecretsRecorded: true,
	})

	rec.bus.Emit(fmt.Sprintf("[cloop] pod %s/%s created on %s\n",
		namespace, rec.podName, creds.Rest.Server))

	// The pump is detached from ctx: it must outlive the request that
	// started the workload, and is stopped by cancelPump at finish.
	pumpCtx, cancelPump := context.WithCancel(context.WithoutCancel(ctx))
	rec.cancelPump = cancelPump
	go e.pump(pumpCtx, rec)
	go e.renewLoop(pumpCtx, rec)

	return executor.Handle{
		ID:         rec.id,
		ExecutorID: e.id,
		// PID is 0 and stays 0: the container's PID lives in a namespace on
		// a node this process cannot see, and host-side tooling that
		// signals PIDs directly must go through Signal instead.
		StartedAt: rec.startedAt,
		// The reference as scheduled: the digest a tag resolved to at its
		// registry before the Pod was built (Task 20457), so it names what the
		// kubelet pulls however the tag moves afterwards. A tag only when the
		// hub could not resolve it and the policy let it through, which the
		// run's log says.
		Image: podImage(created, desired),
		// What the check of one of cloop's own images found (Task 20453).
		ImageProvenance: req.ImageProvenance,
	}, nil
}

// podImage reports the image the API server accepted, falling back to the one
// that was requested. They differ only if an admission webhook rewrote it —
// which is exactly the case where echoing the request would be a lie.
func podImage(created, desired *pod) string {
	for _, p := range []*pod{created, desired} {
		if p == nil {
			continue
		}
		for _, c := range p.Spec.Containers {
			if c.Name == ContainerName && strings.TrimSpace(c.Image) != "" {
				return c.Image
			}
		}
	}
	return ""
}

// VerifyOwnImage checks this executor's configured image the way a Pod
// would be checked, when it is one of cloop's own, and records the verdict
// (Task 20453) — resolving a tag at its registry first, as a dispatch does
// (Task 20457). It creates nothing; `cloop hub doctor` calls it. A nil
// Provenance means the image is not cloop's.
func (e *Executor) VerifyOwnImage(ctx context.Context) (*imagepolicy.Provenance, error) {
	if !imagepolicy.IsOwnImage(e.opts.Image) {
		return nil, nil
	}
	r, ctx := e.newImageResolution(ctx)
	p, err := e.ownImageCheck(ctx, e.opts.Image, "executors.kubernetes.image", r.resolver)
	return &p, err
}

// ownImageCheck verifies one of cloop's own images for a Pod (Task 20453),
// resolving a tag to the digest its registry serves with resolver (Task
// 20457). With no resolver only a digest can be verified, and a tag is
// unverifiable — admitted with a warning that says so, refused when
// executor.ImageProvenanceRequired.
func (e *Executor) ownImageCheck(ctx context.Context, image, field string,
	resolver imagepolicy.Resolver) (imagepolicy.Provenance, error) {
	p, err := imagepolicy.OwnImageCheck{
		Image:    image,
		Resolver: resolver,
		Verifier: e.provenance,
		Required: executor.ImageProvenanceRequired(),
		Subject:  "Kubernetes executor " + e.id,
		Field:    field,
	}.Run(ctx)
	if err != nil {
		var denied *imagepolicy.DenyError
		if errors.As(err, &denied) {
			imagepolicy.RecordProvenance(e.id, p)
		}
		return p, classifyImageDenial(err)
	}
	imagepolicy.RecordProvenance(e.id, p)
	if p.Warning != "" {
		fmt.Fprintf(os.Stderr, "[kubernetes] %s\n", p.Warning)
	}
	return p, nil
}

// classifyImageDenial folds a policy refusal into this package's error
// taxonomy.
//
// A reference that is not a reference is a broken file, so it carries
// ErrInvalidSpec and the API renders it as 400 — the author edits the repo and
// nothing on the hub changes. Every other rule is a well-formed request that
// the operator's configuration forbids; it stays a *imagepolicy.DenyError so
// the UI can render the rule and its remediation as a conflict rather than as a
// syntax complaint the author cannot act on.
func classifyImageDenial(err error) error {
	var denied *imagepolicy.DenyError
	if errors.As(err, &denied) && denied.Malformed() {
		return fmt.Errorf("%w: sandbox image: %w", executor.ErrInvalidSpec, err)
	}
	return err
}

// buildPodFor turns a Spec plus this executor's options into a Pod object.
func (e *Executor) buildPodFor(ctx context.Context, spec executor.Spec, handleID, namespace,
	workspaceSecret string) (*pod, error) {
	req, err := e.podRequestFor(ctx, spec, handleID, namespace, workspaceSecret)
	if err != nil {
		return nil, err
	}
	return buildPod(req)
}

// podRequestFor assembles the request both objects a run needs are built from:
// the Pod, and the NetworkPolicy that confines its egress.
//
// It is separate from buildPodFor so that Start can build the two from one
// request. That is not a tidiness argument: the policy selects the Pod by its
// handle-id label, so a request that produced the Pod and a second request that
// produced the policy could disagree about that label and leave a Pod nothing
// governs — which would look exactly like a working, filtered run.
//
// workspaceSecret names the Secret holding the leased fetch credential, or is
// empty when there is none. It is a parameter rather than a field on Options or
// Spec because it is per-run state that exists for the length of one Pod, and
// the two structs it could have gone on are both persisted.
func (e *Executor) podRequestFor(ctx context.Context, spec executor.Spec, handleID, namespace,
	workspaceSecret string) (podRequest, error) {
	if err := checkPodSpec(spec); err != nil {
		return podRequest{}, err
	}
	img, err := e.choosePodImage(ctx, spec)
	if err != nil {
		return podRequest{}, err
	}
	return e.podRequestWith(spec, img, handleID, namespace, workspaceSecret)
}

// checkPodSpec refuses what a Pod cannot express, before anything is resolved
// or leased for it.
func checkPodSpec(spec executor.Spec) error {
	if spec.ResourceLimits.PIDs > 0 {
		// A Pod cannot express a PID cap: podPidsLimit is a kubelet flag,
		// set per node by the cluster operator. Accepting the number and not
		// enforcing it would be worse than saying so.
		return fmt.Errorf("%w: a Pod cannot carry a PID limit — it is the kubelet's "+
			"podPidsLimit, configured per node by the cluster operator", executor.ErrUnsupported)
	}
	if len(spec.SetupCommands) > 0 {
		// There is no builder in a cluster the way there is a local image
		// store beside a container runtime. Running the commands as a Pod
		// prelude would look equivalent and would not be: they would re-run on
		// every task instead of once per sandbox, and their result would be
		// discarded with the Pod. Refusing names the alternative.
		return fmt.Errorf("%w: the Kubernetes executor cannot build a sandbox image; "+
			"build the setup: steps into an image, publish it, and reference it as "+
			"image: in .cloop/sandbox.yaml", executor.ErrUnsupported)
	}
	return nil
}

// chosenImage is the image a Pod carries, as choosePodImage decided it: the
// reference, the check of one of cloop's own images, and what the run's log
// says about both.
type chosenImage struct {
	image string
	prov  *imagepolicy.Provenance
	log   []string
}

// choosePodImage decides the image a Pod for spec carries, resolving every tag
// to the digest its registry serves for it (imageresolve.go, Task 20457).
//
// Start calls it before anything is leased, as a device's dispatch does: it can
// take a registry round trip and a cosign run, and a credential minted for a
// run that is then refused for its image is one the broker believes is out in
// the world.
func (e *Executor) choosePodImage(ctx context.Context, spec executor.Spec) (chosenImage, error) {
	// A per-project image replaces the executor's configured one. It has
	// already been through container.ValidateImageRef in the parser, and goes
	// through this package's ValidateImageRef below on the way into the Pod.
	//
	// Every image goes through the hub's resolution and trust policy here,
	// the last point before the reference becomes a field the API server
	// accepts and a kubelet acts on (imageresolve.go, Task 20457). What comes
	// back is the digest the tag resolved to at its registry — verified, under
	// require_signature — and that is what lands in the Pod: past this line
	// the tag does not exist, so neither a later edit nor the registry
	// repointing it can reintroduce the window between deciding and pulling.
	res, ctx := e.newImageResolution(ctx)
	image, field := e.opts.Image, "executors.kubernetes.image"
	operator := true
	if override := strings.TrimSpace(spec.Image); override != "" {
		authorized, err := res.authorizeProject(ctx, override)
		if err != nil {
			return chosenImage{}, err
		}
		if err := ValidateImageRef(authorized); err != nil {
			return chosenImage{}, fmt.Errorf("%w: sandbox image: %w", executor.ErrInvalidSpec, err)
		}
		image, field, operator = authorized, "image: in the project's .cloop/sandbox.yaml", false
	} else if e.opts.ImagePolicy.GovernsOperatorImage(image) {
		// The operator's own image, under the project rules because the
		// operator asked for it (govern_operator_images, Task 20453).
		authorized, err := res.authorizeProject(ctx, image)
		if err != nil {
			return chosenImage{}, err
		}
		image, operator = authorized, false
	}
	var prov *imagepolicy.Provenance
	switch {
	case e.opts.VerifyOwnImages && imagepolicy.IsOwnImage(image):
		// One of cloop's own, however chosen: its digest — the one its tag
		// resolves to — verified against the workflow that publishes it
		// before a kubelet is handed it (Task 20453).
		p, err := res.checkOwnImage(ctx, image, field)
		if err != nil {
			return chosenImage{}, err
		}
		prov, image = &p, p.Ref
	case operator:
		// The operator's image, which the project rules do not govern: its
		// tag still goes to the kubelet as a digest.
		pinned, err := res.pinOperator(ctx, image, field)
		if err != nil {
			return chosenImage{}, err
		}
		image = pinned
	}
	return chosenImage{image: image, prov: prov, log: res.imageLogLines()}, nil
}

// podRequestWith assembles the request from spec and the image chosen for it.
func (e *Executor) podRequestWith(spec executor.Spec, img chosenImage, handleID, namespace,
	workspaceSecret string) (podRequest, error) {
	image, prov := img.image, img.prov
	// The egress proxy's trust (Task 20541): its files ride in the lease
	// Secret, so they are decided here, where whether there is one is.
	trustFiles, err := egressTrustFiles(spec.EgressTrust, podGitCA(spec.GitCA, e.opts.GitCABundle))
	if err != nil {
		return podRequest{}, err
	}
	req := podRequest{
		ExecutorID:            e.id,
		HandleID:              handleID,
		Namespace:             namespace,
		Image:                 image,
		ImagePullPolicy:       e.opts.ImagePullPolicy,
		ServiceAccountName:    e.opts.ServiceAccountName,
		ImagePullSecrets:      e.opts.ImagePullSecrets,
		NodeSelector:          e.opts.NodeSelector,
		Tolerations:           e.opts.Tolerations,
		RuntimeClass:          e.opts.RuntimeClass,
		Argv:                  spec.Argv,
		Env:                   spec.Env,
		WorkDir:               podWorkDir(spec.WorkDir),
		Labels:                spec.Labels,
		CPURequest:            e.opts.CPURequest,
		CPULimit:              e.opts.CPULimit,
		MemoryRequest:         e.opts.MemoryRequest,
		MemoryLimit:           e.opts.MemoryLimit,
		EphemeralStorageLimit: e.opts.EphemeralStorageLimit,
		WorkspaceSizeLimit:    e.opts.WorkspaceSizeLimit,
		RunAsUser:             e.opts.RunAsUser,
		RunAsGroup:            e.opts.RunAsGroup,
		SandboxMounts:         spec.Mounts,
		SandboxHash:           spec.SandboxHash,
		DisableNetwork:        spec.DisableNetwork || spec.EgressScope.RemovesNetwork(),
		EgressScope:           spec.EgressScope,
		EgressRules:           spec.EgressRules,
		Workspace:             spec.Workspace,
		WriteBack:             spec.WriteBack,
		WorkspaceSecretName:   workspaceSecret,
		SecretFiles:           spec.SecretFiles,
		GitCABundle:           e.opts.GitCABundle,
		GitCA:                 podGitCA(spec.GitCA, e.opts.GitCABundle),
		EgressTrust:           spec.EgressTrust.Clone(),
		EgressTrustFiles:      trustFiles,
		ProjectSeed:           len(spec.ProjectSeed) > 0,
		ReadOnly:              spec.ReadOnly,
		ImageProvenance:       prov,
		ImageLog:              img.log,

		ActiveDeadlineSeconds:         e.opts.ActiveDeadlineSeconds,
		TerminationGracePeriodSeconds: int64(e.opts.TerminationGracePeriod / time.Second),
	}

	// Spec limits are more specific than the executor's configured defaults,
	// so they win — the same precedence the container driver uses.
	if q := quantityFromMillis(spec.ResourceLimits.CPUMillis); q != "" {
		req.CPULimit = q
	}
	if q := quantityFromMB(spec.ResourceLimits.MemoryMB); q != "" {
		req.MemoryLimit = q
	}
	if q := quantityFromMB(spec.ResourceLimits.DiskMB); q != "" {
		req.EphemeralStorageLimit = q
	}

	// The operator's fleet/project ceiling fills whatever is still unbounded
	// (Task 20301).
	//
	// Narrower than the container driver's use of the same ceiling, and the
	// difference is forced by the types rather than chosen. There, every limit
	// is an int and the ceiling can simply be a `min`. Here they are Kubernetes
	// quantity strings — "4Gi", "500m" — and a value that is already set was
	// written by the operator in this hub's own config.yaml, not by a tenant:
	// re-clamping it would mean parsing the quantity grammar to compare two
	// numbers the same person chose. A tenant's request cannot reach this point
	// unclamped, because executor.BoundSpec lowered it before dispatch.
	//
	// What is left is the case a ceiling exists for: no request and no
	// configured limit is a Pod with no limit at all, which on a shared cluster
	// is the one a fleet-wide cap is meant to stop.
	if ceiling := executor.CeilingFor(spec.WorkDir, e.id); !ceiling.IsZero() {
		if req.CPULimit == "" {
			req.CPULimit = quantityFromMillis(ceiling.CPUMillis)
		}
		if req.MemoryLimit == "" {
			req.MemoryLimit = quantityFromMB(ceiling.MemoryMB)
		}
		if req.EphemeralStorageLimit == "" {
			req.EphemeralStorageLimit = quantityFromMB(ceiling.DiskMB)
		}
	}
	// A per-Spec timeout becomes activeDeadlineSeconds, which the API server
	// enforces. That is strictly better than a client-side timer: it survives
	// a control-plane restart, where a timer would not.
	if d := spec.Timeout(); d > 0 {
		req.ActiveDeadlineSeconds = int64(d / time.Second)
	}

	// The lease Secret's name is derived here rather than threaded in the way
	// workspaceSecret is, because the two questions are different shapes. A
	// workspace can legitimately need no Secret at all — a public repository is
	// fetched unauthenticated — so only the create path knows whether one
	// exists, and an empty name is how it says so. Here the Spec itself is the
	// discriminator: files or environment present means a Secret was created
	// for them, under a name that is a pure function of the handle ID, computed
	// by the same function on both sides. buildPod references it only for what
	// the Secret actually carries (leaseSecretData and harnessEnv derive both
	// from the same plans), so an environment of nothing but GIT_CONFIG_COUNT
	// names a Secret nothing reads. A project seed is carried there too
	// (projectresult.go).
	if len(spec.SecretFiles) > 0 || len(spec.Env) > 0 || len(spec.ProjectSeed) > 0 || req.GitCA != nil ||
		len(trustFiles) > 0 {
		req.LeaseSecretName = leaseSecretName(handleID)
	}

	return req, nil
}

// podWorkDir maps a Spec's WorkDir onto a path inside the Pod.
//
// Callers set WorkDir to a control-plane path (that is what it means for
// host-local drivers), and there is no such path here. Anything that is not
// already inside the writable workspace is replaced by the workspace root
// rather than rejected, so binding a project to a Kubernetes executor does
// not fail on a field that has no meaning for it.
func podWorkDir(specWorkDir string) string {
	w := strings.TrimSpace(specWorkDir)
	if w == PodWorkspace || strings.HasPrefix(w, PodWorkspace+"/") {
		return w
	}
	return PodWorkspace
}

// explainCreateFailure turns a rejected Pod create into an actionable error.
func explainCreateFailure(opts Options, namespace string, err error) error {
	ae, ok := asAPIError(err)
	if !ok {
		return fmt.Errorf("kubernetes: create pod in %s: %w", namespace, err)
	}
	switch {
	case ae.Code == 404:
		return fmt.Errorf("kubernetes: namespace %q does not exist (or the kubeconfig cannot see it): %w",
			namespace, err)
	case ae.Code == 403:
		return fmt.Errorf("kubernetes: not allowed to create Pods in %q: %w", namespace, err)
	case ae.Code == 422 || strings.Contains(strings.ToLower(ae.Message), "violates podsecurity"):
		return fmt.Errorf("kubernetes: the API server rejected the Pod: %w — "+
			"cloop always sets runAsNonRoot, readOnlyRootFilesystem and drops all capabilities, so a "+
			"restricted Pod Security policy should accept it; a rejection usually means the namespace "+
			"enforces an additional policy (image provenance, required labels)", err)
	case ae.Code == 507 || strings.Contains(strings.ToLower(ae.Message), "exceeded quota"):
		return fmt.Errorf("kubernetes: the namespace's ResourceQuota refused the Pod: %w — "+
			"lower executors.kubernetes.cpu_request/memory_request or raise the quota", err)
	default:
		_ = opts
		return fmt.Errorf("kubernetes: create pod in %s: %w", namespace, err)
	}
}

// pump watches the Pod to a terminal state, streams its logs, records the
// outcome and releases everything the handle held.
//
// Ordering matters and mirrors the other drivers: the terminal status is
// recorded before the bus is closed, because a consumer that sees its stream
// close is entitled to read a terminal Status immediately — executor.Run
// depends on it.
func (e *Executor) pump(ctx context.Context, rec *record) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "kubernetes: pod pump panic recovered (handle %s): %v\n", rec.id, r)
			e.finish(rec, executor.StateFailed, -1, fmt.Sprintf("pod pump panic: %v", r))
		}
	}()

	var (
		logsStarted bool
		logsDone    = make(chan struct{})
	)
	// The log follower gets a context of its own so the pump can stop it
	// without stopping itself.
	logsCtx, cancelLogs := context.WithCancel(ctx)
	defer cancelLogs()

	// startLogs is only ever called from this goroutine, so the flag needs
	// no synchronisation.
	startLogs := func() {
		if logsStarted {
			return
		}
		logsStarted = true
		go func() {
			defer close(logsDone)
			e.streamLogs(logsCtx, rec)
		}()
	}

	final, watchErr := e.watchToTerminal(ctx, rec, startLogs)

	if !logsStarted {
		close(logsDone)
	}
	// A Pod that died before its container started — an image that will not
	// pull, a config error, a failed mount — has no logs and never will.
	// Waiting out the drain timeout for it would add fifteen silent seconds
	// to the most common misconfiguration there is.
	if containerNeverStarted(final) {
		cancelLogs()
	}
	// Wait for the tail of the log stream, but not forever: a Pod whose logs
	// the API server will not close must not pin the handle in "running".
	select {
	case <-logsDone:
	case <-time.After(logDrainTimeout):
		rec.bus.Emit("\n[cloop] log stream did not close within " + logDrainTimeout.String() + "\n")
	case <-ctx.Done():
	}

	state, exitCode, msg := e.classifyOutcome(rec, final, watchErr)

	// The project result is final once the log is, and has to be by the time
	// finish closes the stream: the hub collects it the moment the stream
	// closes. Not for a workload the hub is merely walking away from (Close):
	// its log is not over, and a process that adopts the Pod re-reads it from
	// the start with a scanner of its own.
	if state.Terminal() {
		e.settleProjectResult(rec)
	}

	// Delete before finishing so the Pod is gone by the time the caller sees
	// a terminal status — otherwise a UI that immediately re-runs would race
	// a completed Pod still holding its ResourceQuota slot.
	//
	// Only for a terminal outcome, and that guard is not cosmetic.
	// classifyOutcome returns a non-terminal state on exactly one path: the
	// pump's context was cancelled, which happens when Close finishes a live
	// handle with StateUnknown. There the workload is still running, and
	// deleting it would destroy the work in flight that Close documents itself
	// as preserving — and, since Task 20191, would delete the very Pod the
	// persisted handle exists so the next boot can reattach to. A restart for
	// an upgrade would have killed every run on the way down and then
	// rehydrated a set of handles whose Pods it had just removed.
	//
	// A Pod failed for a container the kubelet cannot create goes even when
	// KeepCompletedPods asks to keep finished ones, because it is not finished:
	// it is Pending, and would start the moment its missing Secret reappeared —
	// with finish below having removed its egress NetworkPolicy and nobody
	// following it. Its status already says why it failed; there are no logs to
	// keep.
	var stuck *containerConfigError
	if state.Terminal() && (!e.opts.KeepCompletedPods || errors.As(watchErr, &stuck)) {
		e.deletePodDetached(rec, e.opts.KillGracePeriod)
	}
	e.finish(rec, state, exitCode, msg)
}

// watchToTerminal runs a list-then-watch loop until the Pod reaches a
// terminal phase, is deleted, or ctx ends.
//
// The initial list is not an optimisation: a Pod can complete between create
// and watch, and a watch established afterwards would deliver no further
// events, leaving the handle running forever.
func (e *Executor) watchToTerminal(ctx context.Context, rec *record, onPhase func()) (*pod, error) {
	var (
		last     *pod
		failures int
		backoff  = watchBackoffMin
		observe  = func(p *pod) {
			last = p
			e.observePhase(rec, p)
			switch p.Status.Phase {
			case phaseRunning, phaseSucceeded, phaseFailed:
				onPhase()
			}
		}
	)

	for {
		if err := ctx.Err(); err != nil {
			return last, err
		}

		cur, err := e.getPodWithClient(ctx, rec)
		if err != nil {
			if ae, ok := asAPIError(err); ok && ae.NotFound() {
				return last, errPodDeleted
			}
			if ctx.Err() != nil {
				return last, ctx.Err()
			}
			failures++
			if failures >= maxWatchFailures {
				return last, fmt.Errorf("kubernetes: lost track of pod %s/%s after %d attempts: %w",
					rec.namespace, rec.podName, failures, err)
			}
			if !sleepCtx(ctx, backoff) {
				return last, ctx.Err()
			}
			backoff = nextBackoff(backoff)
			continue
		}
		failures, backoff = 0, watchBackoffMin
		observe(cur)
		if terminalPhase(cur.Status.Phase) {
			return cur, nil
		}
		// A container the kubelet will never create ends the watch here: the
		// Pod stays Pending for as long as it exists, so waiting for a
		// terminal phase would wait forever. See configerror.go.
		if err := rec.configFailure(); err != nil {
			return cur, err
		}

		terminal, err := e.watchOnce(ctx, rec, cur.Metadata.ResourceVersion, observe)
		if terminal != nil {
			return terminal, nil
		}
		if err != nil {
			if errors.Is(err, errPodDeleted) {
				return last, errPodDeleted
			}
			var stuck *containerConfigError
			if errors.As(err, &stuck) {
				return last, err
			}
			if ctx.Err() != nil {
				return last, ctx.Err()
			}
			if errors.Is(err, errWatchInterrupted) {
				// We broke the connection on purpose; re-list immediately
				// rather than treating our own action as a fault and
				// sleeping through the backoff.
				continue
			}
			failures++
			if failures >= maxWatchFailures {
				return last, fmt.Errorf("kubernetes: watch on pod %s/%s failed %d times: %w",
					rec.namespace, rec.podName, failures, err)
			}
			if !sleepCtx(ctx, backoff) {
				return last, ctx.Err()
			}
			backoff = nextBackoff(backoff)
		}
		// A watch that ends without error is the API server's own
		// timeoutSeconds firing; loop around and re-list.
	}
}

// watchOnce consumes one watch connection. It returns the terminal Pod when
// it sees one, or an error describing why the stream ended.
func (e *Executor) watchOnce(ctx context.Context, rec *record, resourceVersion string, observe func(*pod)) (*pod, error) {
	// The watch runs on a context of its own so a stop request can break the
	// connection without stopping the pump. Without that, deleting a Pod is
	// invisible until either the API server delivers the event or the watch's
	// own timeout expires, and the UI shows a stopped task as "running" for
	// up to five minutes.
	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()
	rec.mu.Lock()
	rec.cancelWatch = cancelWatch
	rec.mu.Unlock()
	defer func() {
		rec.mu.Lock()
		rec.cancelWatch = nil
		rec.mu.Unlock()
	}()

	body, err := rec.client().watchPod(watchCtx, rec.namespace, rec.podName, resourceVersion)
	if err != nil {
		if ae, ok := asAPIError(err); ok && ae.NotFound() {
			return nil, errPodDeleted
		}
		if watchCtx.Err() != nil && ctx.Err() == nil {
			return nil, errWatchInterrupted
		}
		return nil, err
	}
	// Closed, never drained. A watch body is an open-ended stream the API
	// server holds until it decides otherwise, so reading it to completion
	// on the way out — which is what connection-reuse draining does — waits
	// for an event that is not coming. Abandoning the connection costs one
	// socket; draining it costs the handle.
	defer func() { _ = body.Close() }()

	dec := json.NewDecoder(body)
	for {
		var ev watchEvent
		if err := dec.Decode(&ev); err != nil {
			switch {
			case ctx.Err() != nil:
				return nil, ctx.Err()
			case watchCtx.Err() != nil:
				return nil, errWatchInterrupted
			case errors.Is(err, io.EOF):
				// The API server closed the watch on its own timeoutSeconds;
				// the caller re-lists and re-watches.
				return nil, nil
			}
			return nil, fmt.Errorf("kubernetes: decode watch event: %w", err)
		}
		switch ev.Type {
		case "ADDED", "MODIFIED":
			var p pod
			if err := json.Unmarshal(ev.Object, &p); err != nil {
				// A frame we cannot parse is not a reason to abandon the
				// watch; the next one probably parses, and the outer loop
				// re-lists if it does not.
				continue
			}
			observe(&p)
			if terminalPhase(p.Status.Phase) {
				return &p, nil
			}
			if err := rec.configFailure(); err != nil {
				return nil, err
			}
		case "DELETED":
			return nil, errPodDeleted
		case "ERROR":
			// The API server signals an expired resourceVersion this way.
			// Returning ends this connection; the outer loop re-lists, which
			// is exactly the recovery the protocol asks for.
			var st status
			if json.Unmarshal(ev.Object, &st) == nil && st.Message != "" {
				return nil, fmt.Errorf("kubernetes: watch error: %s", st.Message)
			}
			return nil, fmt.Errorf("kubernetes: watch returned an error frame")
		}
	}
}

// getPodWithClient reads the Pod under a bounded timeout.
func (e *Executor) getPodWithClient(ctx context.Context, rec *record) (*pod, error) {
	getCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	return rec.client().getPod(getCtx, rec.namespace, rec.podName)
}

// observePhase records a non-terminal phase transition and narrates it into
// the log stream.
//
// The narration matters more than it looks: a Pod pulling a large image sits
// Pending for minutes with no container output, and a UI panel showing an
// empty log for a "running" task is indistinguishable from a hang.
func (e *Executor) observePhase(rec *record, p *pod) {
	if p == nil {
		return
	}
	// First, because what it records decides whether finish may delete a
	// per-run Secret, and a terminal Pod is the last chance to record it.
	rec.noteContainerStarts(p)
	// Before the terminal-phase early return below, because a Pod that failed
	// *because* provisioning failed goes straight from Pending to Failed and
	// its credential Secret must still be dropped on the way past.
	e.observeWorkspace(rec, p)

	// A terminal phase is classified by the pump, which has the container's
	// exit code and the Pod's reason to work from. Mapping it here would
	// have to guess, and the only guess available ("not Running, so
	// pending") would walk a finished handle *backwards* from running to
	// pending in the UI moments before it settles.
	if terminalPhase(p.Status.Phase) {
		return
	}
	e.observeConfigError(rec, p)
	state := executor.StatePending
	if p.Status.Phase == phaseRunning {
		state = executor.StateRunning
	}

	rec.mu.Lock()
	changed := !rec.done && rec.state != state && !rec.state.Terminal()
	if changed {
		rec.state = state
	}
	rec.mu.Unlock()

	if !changed {
		return
	}
	detail := podWaitingDetail(p)
	line := fmt.Sprintf("[cloop] pod %s/%s: %s", rec.namespace, rec.podName, p.Status.Phase)
	if detail != "" {
		line += " — " + detail
	}
	rec.bus.Emit(line + "\n")
}

// containerNeverStarted reports whether a terminal Pod's harness container
// never got as far as running, which means there are no logs to collect.
func containerNeverStarted(p *pod) bool {
	if p == nil || !terminalPhase(p.Status.Phase) {
		return false
	}
	cs := p.harnessStatus()
	return cs == nil || (cs.State.Running == nil && cs.State.Terminated == nil)
}

// podWaitingDetail summarises why a Pod has not started yet.
func podWaitingDetail(p *pod) string {
	// The provisioner first: while it runs, the Pod is Pending with no harness
	// status at all, so without this a run that spends two minutes cloning a
	// large repository narrates nothing and is indistinguishable from a hang.
	if cs := p.workspaceInitStatus(); cs != nil {
		switch {
		case cs.State.Running != nil:
			return "provisioning the workspace"
		case cs.State.Waiting != nil && cs.State.Waiting.Message != "":
			return "workspace: " + cs.State.Waiting.Reason + ": " + firstLine(cs.State.Waiting.Message)
		case cs.State.Waiting != nil:
			return "workspace: " + cs.State.Waiting.Reason
		}
	}
	if cs := p.harnessStatus(); cs != nil && cs.State.Waiting != nil {
		w := cs.State.Waiting
		if w.Message != "" {
			return w.Reason + ": " + firstLine(w.Message)
		}
		return w.Reason
	}
	for _, c := range p.Status.Conditions {
		if c.Type == "PodScheduled" && c.Status == "False" && c.Reason != "" {
			if c.Message != "" {
				return c.Reason + ": " + firstLine(c.Message)
			}
			return c.Reason
		}
	}
	if p.Status.Reason != "" {
		return p.Status.Reason
	}
	return ""
}

// streamLogs follows the Pod log API and forwards every chunk to the bus.
//
// It retries the "container is waiting to start" rejection a few times: the
// kubelet reports Running slightly before the log endpoint is ready, and
// giving up on that first 400 would silently drop the whole run's output.
func (e *Executor) streamLogs(ctx context.Context, rec *record) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "kubernetes: log follower panic recovered (handle %s): %v\n", rec.id, r)
		}
	}()

	backoff := watchBackoffMin
	for attempt := 0; attempt < maxLogStartAttempts; attempt++ {
		if ctx.Err() != nil || rec.finished() {
			return
		}
		body, err := rec.client().followLogs(ctx, rec.namespace, rec.podName, ContainerName, true)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			ae, ok := asAPIError(err)
			switch {
			case ok && ae.NotFound():
				// The Pod is gone; its logs went with it. The terminal
				// status carries the explanation.
				return
			case ok && (ae.Code == 400 || ae.Retryable()):
				if !sleepCtx(ctx, backoff) {
					return
				}
				if backoff *= 2; backoff > maxLogStartBackoff {
					backoff = maxLogStartBackoff
				}
				continue
			default:
				rec.bus.Emit(fmt.Sprintf("\n[cloop] could not read pod logs: %v\n", err))
				return
			}
		}

		buf := make([]byte, readChunkSize)
		for {
			n, readErr := body.Read(buf)
			if n > 0 {
				chunk := string(buf[:n])
				// Scanned before it is fanned out, so the write-back is
				// recorded even when nobody is subscribed to the log — an
				// unwatched run's work product must not depend on someone
				// having been watching. See writeback.go.
				rec.writeBack.Observe(chunk)
				// A seeded run's project result frame is lifted out here,
				// for the same reason and one more: it is protocol, up to a
				// megabyte of base64, and the live log and the run's
				// artifact are a transcript. What is left is forwarded
				// unchanged. See projectresult.go.
				if rec.result != nil {
					chunk = rec.result.Feed(chunk)
				}
				if chunk != "" {
					rec.bus.Emit(chunk)
				}
			}
			if readErr != nil {
				break
			}
		}
		_ = body.Close()
		return
	}
}

// classifyOutcome maps the final Pod (and any watch error) onto the
// executor's terminal state, exit code and explanation.
func (e *Executor) classifyOutcome(rec *record, final *pod, watchErr error) (executor.State, int, string) {
	rec.mu.Lock()
	killed := rec.killRequested
	killMsg := rec.errMsg
	rec.mu.Unlock()

	switch {
	case errors.Is(watchErr, errPodDeleted):
		if killed {
			if killMsg == "" {
				killMsg = "the workload was stopped"
			}
			return executor.StateKilled, -1, killMsg
		}
		return executor.StateKilled, -1, fmt.Sprintf(
			"pod %s/%s was deleted out from under this run — an eviction, a node drain, or a `kubectl delete`",
			rec.namespace, rec.podName)

	case watchErr != nil && (errors.Is(watchErr, context.Canceled) || errors.Is(watchErr, context.DeadlineExceeded)):
		return executor.StateUnknown, -1, "the control plane stopped following this Pod; it may still be running"

	case watchErr != nil:
		return executor.StateFailed, -1, watchErr.Error()

	case final == nil:
		return executor.StateFailed, -1, "the Pod produced no observable status"
	}

	state, code, msg := classifyPod(final)
	// A kill we asked for wins over the exit status the cluster reports,
	// which would otherwise read as an ordinary signal death.
	if killed && state == executor.StateExited {
		state = executor.StateKilled
		if killMsg != "" {
			msg = killMsg
		}
	}
	return state, code, msg
}

// classifyPod maps a terminal Pod onto an executor state.
//
// Kubernetes spreads the reason across three places — the Pod's phase, the
// Pod's reason, and the container's terminated state — and which one carries
// the truth depends on how it died. Deciding here, from all three, is what
// lets the UI say "OOMKilled" instead of "exit 137".
func classifyPod(p *pod) (executor.State, int, string) {
	cs := p.harnessStatus()

	// activeDeadlineSeconds and eviction are Pod-level, and the container
	// may carry no terminated state at all when they fire.
	switch p.Status.Reason {
	case "DeadlineExceeded":
		return executor.StateKilled, -1,
			"the Pod exceeded its activeDeadlineSeconds and was terminated by the cluster"
	case "Evicted":
		msg := firstLine(p.Status.Message)
		if msg == "" {
			msg = "the node evicted the Pod (resource pressure)"
		}
		return executor.StateKilled, -1, "evicted: " + msg
	case "Shutdown", "NodeShutdown", "TerminationByKubelet":
		return executor.StateKilled, -1, "the node shut down while the workload was running"
	}

	if cs != nil && cs.State.Terminated != nil {
		t := cs.State.Terminated
		switch {
		case t.Reason == "OOMKilled":
			return executor.StateKilled, t.ExitCode,
				"the workload exceeded its memory limit and was killed by the kernel OOM killer"
		case t.Signal != 0:
			return executor.StateKilled, t.ExitCode, fmt.Sprintf("the workload was killed by signal %d", t.Signal)
		case t.ExitCode == 0:
			return executor.StateExited, 0, ""
		case t.ExitCode == 126:
			return executor.StateFailed, t.ExitCode,
				"the command could not be invoked — check that it is executable in the image (exit 126)"
		case t.ExitCode == 127:
			return executor.StateFailed, t.ExitCode,
				"the command was not found in the image (exit 127) — does the harness image ship cloop?"
		case t.ExitCode == 137:
			return executor.StateKilled, t.ExitCode,
				"the workload was killed (SIGKILL) — a stop request, the grace period expiring, or the memory cap"
		case t.ExitCode == 143:
			return executor.StateKilled, t.ExitCode, "the workload was terminated (SIGTERM)"
		default:
			msg := firstLine(t.Message)
			if t.Reason != "" && msg == "" {
				msg = t.Reason
			}
			return executor.StateExited, t.ExitCode, msg
		}
	}

	// A failed init container is the one failure that must never be reported
	// as a harness failure. The harness never ran, none of the task's code is
	// implicated, and the remedy — a grant, a repository URL, a ref that
	// exists — is somewhere else entirely. Checked before the harness's own
	// waiting state, which in this case says only "PodInitializing".
	if prov := p.workspaceInitStatus(); prov != nil && prov.State.Terminated != nil &&
		(prov.State.Terminated.ExitCode != 0 || prov.State.Terminated.Signal != 0) {
		return executor.StateFailed, prov.State.Terminated.ExitCode,
			"the workspace could not be provisioned, so the harness never ran — " +
				workspaceFailureMessage(prov.State.Terminated)
	}

	// No terminated container: the Pod failed before the harness ran.
	if cs != nil && cs.State.Waiting != nil {
		w := cs.State.Waiting
		msg := w.Reason
		if w.Message != "" {
			msg = w.Reason + ": " + firstLine(w.Message)
		}
		return executor.StateFailed, -1, "the container never started — " + msg
	}
	if p.Status.Phase == phaseSucceeded {
		return executor.StateExited, 0, ""
	}
	msg := firstLine(p.Status.Message)
	if msg == "" {
		msg = p.Status.Reason
	}
	if msg == "" {
		msg = "the Pod failed before the container reported a status"
	}
	return executor.StateFailed, -1, msg
}

// renewLoop keeps the credential lease alive for as long as the workload
// runs, and terminates the workload if the authority behind it is withdrawn.
//
// That second half is the point. Broker.Renew re-evaluates every grant from
// the store, so a kubeconfig grant revoked mid-run stops renewing here, and a
// Pod that is running on a credential the operator just took away is killed
// rather than left to finish.
func (e *Executor) renewLoop(ctx context.Context, rec *record) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "kubernetes: lease renewer panic recovered (handle %s): %v\n", rec.id, r)
		}
	}()

	timer := time.NewTimer(rec.renewInterval(e.opts.now()))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if rec.finished() {
			return
		}

		renewCtx, cancel := context.WithTimeout(ctx, requestTimeout)
		creds, err := e.opts.Credentials.Renew(renewCtx, rec.leaseIDValue())
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			rec.bus.Emit(fmt.Sprintf(
				"\n[cloop] the kubeconfig lease could not be renewed (%v); stopping the workload\n", err))
			e.terminate(rec, "the kubeconfig grant behind this run was revoked or expired", e.opts.KillGracePeriod)
			return
		}
		rec.adoptCredentials(creds)
		timer.Reset(rec.renewInterval(e.opts.now()))
	}
}

// Signal implements executor.Executor.
//
// Kubernetes has no signal API. Deletion is the only lever, and it is what
// makes the kubelet send SIGTERM followed by SIGKILL at the grace period. So:
//
//	SignalKill                    → delete with a short grace period
//	SignalTerminate/SignalInterrupt → delete with the Pod's grace period
//
// SignalInterrupt is therefore *not* SIGINT. A cloop run traps SIGINT to
// checkpoint; under this driver it will see SIGTERM instead. Pretending
// otherwise would be worse than saying it.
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
	// A handle adopted from the durable store is in the map before it has a
	// kubeconfig — see record.ready. Deletion is the only lever this driver
	// has, and it needs a client, so a Stop that lands in that window waits
	// for the lease instead of dereferencing a nil one. Bounded by the
	// caller's context, so a broker that is wedged fails the request rather
	// than hanging it.
	if err := rec.awaitClient(ctx); err != nil {
		return err
	}

	rec.mu.Lock()
	if rec.done || rec.state.Terminal() {
		rec.mu.Unlock()
		// The caller wanted it stopped and it is stopped. This is also the
		// path an adoption that could not lease a credential lands on: it
		// finished the record as failed, so there is nothing left to delete.
		return nil
	}
	rec.killRequested = true
	if rec.errMsg == "" {
		rec.errMsg = "the workload was stopped by a " + string(sig) + " request"
	}
	cli := rec.cli
	rec.mu.Unlock()

	grace := e.opts.TerminationGracePeriod
	if sig == executor.SignalKill {
		grace = e.opts.KillGracePeriod
	}

	delCtx, cancel := context.WithTimeout(ctx, cleanupTimeout)
	defer cancel()
	if err := cli.deletePod(delCtx, rec.namespace, rec.podName, grace); err != nil {
		return fmt.Errorf("kubernetes: stop pod %s/%s: %w", rec.namespace, rec.podName, err)
	}
	// Force the watcher to re-list now. The DELETED event usually arrives on
	// its own, but "usually" is not good enough for a Stop button: a watch
	// that misses it would leave the task showing "running" until the watch's
	// own five-minute timeout expired.
	rec.interruptWatch()
	return nil
}

// terminate records intent and deletes the Pod, on a context detached from
// any caller. Used by the lease renewer, which has no caller to borrow one
// from.
func (e *Executor) terminate(rec *record, reason string, grace time.Duration) {
	rec.mu.Lock()
	if rec.done {
		rec.mu.Unlock()
		return
	}
	rec.killRequested = true
	if reason != "" {
		rec.errMsg = reason
	}
	rec.mu.Unlock()
	e.deletePodDetached(rec, grace)
}

// deletePodDetached removes the Pod with its own bounded context. Failure is
// logged rather than propagated: a leaked Pod is a cleanup problem for the
// reconcile sweep, not a reason to lose the result we already collected.
func (e *Executor) deletePodDetached(rec *record, grace time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	if err := rec.client().deletePod(ctx, rec.namespace, rec.podName, grace); err != nil {
		fmt.Fprintf(os.Stderr, "kubernetes: could not delete pod %s/%s: %v\n",
			rec.namespace, rec.podName, err)
		return
	}
	rec.interruptWatch()
}

// deleteNetworkPolicyDetached removes an egress policy on a context of its own.
//
// Detached for the same reason discardWorkspaceSecret is: this runs on cleanup
// paths whose caller has usually been cancelled already. Failure is logged and
// not propagated — the run's result is the thing worth keeping, and a leaked
// policy is collected by ReconcileOrphans. It is safe with an empty name and a
// nil client, so every cleanup path can call it without first working out which
// of those it is looking at.
func (e *Executor) deleteNetworkPolicyDetached(cli *client, namespace, name string) {
	if cli == nil || strings.TrimSpace(name) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	if err := cli.deleteNetworkPolicy(ctx, namespace, name); err != nil {
		fmt.Fprintf(os.Stderr, "kubernetes: could not delete egress NetworkPolicy %s/%s: %v — "+
			"it governs a Pod that no longer exists and will be collected by the next orphan sweep\n",
			namespace, name, err)
	}
}

// deleteStartedPodDetached removes a Pod created by a Start that then failed.
//
// It is the record-less counterpart of deletePodDetached, because on this path
// there is no record yet: the Pod exists but Start has not got far enough to
// build one.
//
// It exists because the Pod is now created before the Secrets it consumes: a
// failure to materialise either one leaves a Pod that can never run, and
// abandoning it would be a worse leak than the one ownerReferences were added
// to close — a parked Pod holds a scheduler slot and a ResourceQuota slot
// indefinitely, where the orphan sweep would only reach it after the grace
// period.
//
// Deleting it is also what collects the Secrets: they name this Pod as their
// owner, so a Secret whose own delete failed goes with it.
func (e *Executor) deleteStartedPodDetached(cli *client, namespace, name string) {
	if cli == nil || strings.TrimSpace(name) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	if err := cli.deletePod(ctx, namespace, name, e.opts.KillGracePeriod); err != nil {
		fmt.Fprintf(os.Stderr, "kubernetes: could not delete pod %s/%s after a failed start: %v — "+
			"it will be collected by the next orphan sweep\n", namespace, name, err)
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
	return rec.snapshot(e.id), nil
}

// HandleStatuses implements executor.Lister from the driver's own
// bookkeeping. It deliberately does not call the API server: the Executors
// panel reads this for every card it renders, and a slow cluster must not
// turn a status column into a page-load stall.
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

	out := make([]executor.Status, 0, len(recs))
	for _, rec := range recs {
		out = append(out, rec.snapshot(e.id))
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

// ReconcileOrphans deletes Pods this executor owns but no longer tracks.
//
// It is the answer to the failure mode that has no other answer: a control
// plane killed mid-run loses its in-memory handles, and the Pods it created
// keep running — burning a node's CPU, holding a ResourceQuota slot, and
// producing output nobody reads. Nothing else notices, because from the
// cluster's point of view they are perfectly healthy Pods.
//
// Terminal Pods are removed immediately. Non-terminal ones are removed only
// once they are older than OrphanGracePeriod, so a Pod belonging to a Start
// still in flight — or to another control plane that has just booted with the
// same executor ID — is not killed out from under it.
//
// It returns the namespaced names of the Pods removed.
func (e *Executor) ReconcileOrphans(ctx context.Context) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	creds, cli, err := e.connect(ctx, "")
	if err != nil {
		return nil, err
	}
	defer func() {
		cli.close()
		e.opts.Credentials.Release(creds.LeaseID)
	}()

	namespace := e.namespaceFor(creds)
	listCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	list, err := cli.listPods(listCtx, namespace, executorLabelSelector(e.id))
	cancel()
	if err != nil {
		return nil, fmt.Errorf("kubernetes: list pods for reconciliation in %s: %w", namespace, err)
	}

	tracked := e.trackedPodNames()
	// Pods another hub member is running are not orphans (Task 20354).
	for _, rec := range executor.TrackedElsewhere(e.handleStore(), e.id) {
		if _, podName, ok := splitExternalID(rec.ExternalID); ok {
			tracked[podName] = struct{}{}
		}
	}
	cutoff := e.opts.now().Add(-e.opts.OrphanGracePeriod)

	var removed []string
	for i := range list.Items {
		p := &list.Items[i]
		if _, ours := tracked[p.Metadata.Name]; ours {
			continue
		}
		if p.Metadata.DeletionTimestamp != "" {
			// Already terminating; deleting again just adds a request.
			continue
		}
		if !terminalPhase(p.Status.Phase) {
			created, perr := time.Parse(time.RFC3339, p.Metadata.CreationTimestamp)
			if perr != nil || created.After(cutoff) {
				continue
			}
		}
		delCtx, delCancel := context.WithTimeout(ctx, cleanupTimeout)
		derr := cli.deletePod(delCtx, namespace, p.Metadata.Name, e.opts.KillGracePeriod)
		delCancel()
		if derr != nil {
			fmt.Fprintf(os.Stderr, "kubernetes: could not reap orphan pod %s/%s: %v\n",
				namespace, p.Metadata.Name, derr)
			continue
		}
		removed = append(removed, namespace+"/"+p.Metadata.Name)
	}
	removed = append(removed, e.reconcileNetworkPolicies(ctx, cli, namespace, cutoff)...)
	sort.Strings(removed)
	return removed, nil
}

// reconcileNetworkPolicies deletes egress policies this executor owns but no
// longer tracks, and returns what it removed.
//
// It runs after the Pod sweep and applies the same grace period, for a reason
// worth stating: the dangerous mistake here is the opposite of the Pod sweep's.
// Deleting a Pod too eagerly kills a run; deleting a *policy* too eagerly
// unfilters one — the Pod keeps running with its egress restriction quietly
// gone. The grace period is what covers the window in Start between creating
// the policy and creating the Pod that makes it visible to trackedPolicyNames.
//
// A failure to list is not fatal to the sweep as a whole. The Pods have already
// been collected by the time this runs, and an operator whose RBAC lacks the
// networkpolicies rule should hear about it from preflight, not by losing the
// Pod reconciliation they actually needed.
func (e *Executor) reconcileNetworkPolicies(ctx context.Context, cli *client, namespace string,
	cutoff time.Time) []string {

	if !e.createsNetworkPolicies() {
		// This executor creates no policies, and its identity has no reason to
		// hold the RBAC that would let it list them. Sweeping anyway would put a
		// 403 in the log of every deployment that does not use the filter, which
		// is how operators learn to ignore logs. An executor that has stopped
		// creating them leaves its last policies behind; they select a
		// per-run handle-id label no future Pod will ever carry, so they govern
		// nothing, and `kubectl delete netpol -l cloop.dev/managed=true` removes
		// them.
		return nil
	}

	listCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	list, err := cli.listNetworkPolicies(listCtx, namespace, executorLabelSelector(e.id))
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "kubernetes: could not list egress NetworkPolicies for reconciliation in %s: %v\n",
			namespace, err)
		return nil
	}

	tracked := e.trackedPolicyNames()
	var removed []string
	for i := range list.Items {
		meta := list.Items[i].Metadata
		if _, ours := tracked[meta.Name]; ours {
			continue
		}
		if meta.DeletionTimestamp != "" {
			continue
		}
		// An unparsable or absent creationTimestamp is treated as young. The
		// safe direction for a firewall is to leave it in place: a stale policy
		// governs a Pod that no longer exists and costs nothing, while a deleted
		// one may be governing a Pod that does.
		created, perr := time.Parse(time.RFC3339, meta.CreationTimestamp)
		if perr != nil || created.After(cutoff) {
			continue
		}
		delCtx, delCancel := context.WithTimeout(ctx, cleanupTimeout)
		derr := cli.deleteNetworkPolicy(delCtx, namespace, meta.Name)
		delCancel()
		if derr != nil {
			fmt.Fprintf(os.Stderr, "kubernetes: could not reap orphan egress NetworkPolicy %s/%s: %v\n",
				namespace, meta.Name, derr)
			continue
		}
		removed = append(removed, namespace+"/networkpolicy/"+meta.Name)
	}
	return removed
}

// trackedPodNames is the set of Pod names this executor is actively running,
// so reconciliation never deletes a Pod a live handle still needs.
func (e *Executor) trackedPodNames() map[string]struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	names := make(map[string]struct{}, len(e.handles))
	for _, rec := range e.handles {
		rec.mu.Lock()
		if !rec.done {
			names[rec.podName] = struct{}{}
		}
		rec.mu.Unlock()
	}
	return names
}

// createsNetworkPolicies reports whether this executor can have put a
// NetworkPolicy in its namespace, and therefore owes the namespace a sweep.
//
// Two ways, and missing the second one would leak. The obvious way is a
// configured egress_filter, which policies every Pod. The other is a *project*:
// an executor that can carry per-project egress scopes installs a policy for a
// project whose sandbox.yaml asks for one, whatever the executor's own filter
// says — so an executor with `egress_filter.enabled: false` and a proven CNI
// creates policies that a filter-only guard would never collect, and a
// control-plane restart would strand one per interrupted run.
//
// It is also why the probe's own deny-all policy is swept: the probe runs on an
// executor that is being cleared for scopes, and a SIGKILL between creating that
// policy and deleting it is the one exit path its janitor cannot cover.
func (e *Executor) createsNetworkPolicies() bool {
	return e.opts.EgressFilter.Enabled || e.EnforcementStatus().Enforced()
}

// trackedPolicyNames is the set of egress policies belonging to handles this
// executor still has live, so reconciliation never removes the firewall from
// underneath a running Pod.
func (e *Executor) trackedPolicyNames() map[string]struct{} {
	e.mu.Lock()
	names := make(map[string]struct{}, len(e.handles))
	for _, rec := range e.handles {
		rec.mu.Lock()
		if !rec.done && rec.networkPolicyName != "" {
			names[rec.networkPolicyName] = struct{}{}
		}
		rec.mu.Unlock()
	}
	e.mu.Unlock()
	// The firewalls of Pods another hub member runs (Task 20354). Read
	// outside e.mu: handleStore takes it, and the store may do I/O.
	for _, rec := range executor.TrackedElsewhere(e.handleStore(), e.id) {
		if name := strings.TrimSpace(rec.Meta[metaNetworkPolicy]); name != "" {
			names[name] = struct{}{}
		}
	}
	return names
}

// Close stops every watcher, releases every lease and closes every client.
//
// It deliberately does not delete running Pods. A control plane restarting
// for an upgrade should not destroy work in flight; the Pods carry their own
// activeDeadlineSeconds where one is configured, and ReconcileOrphans
// collects whatever is left on the way back up.
func (e *Executor) Close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	recs := make([]*record, 0, len(e.handles))
	for _, rec := range e.handles {
		recs = append(recs, rec)
	}
	e.mu.Unlock()

	for _, rec := range recs {
		e.finish(rec, executor.StateUnknown, -1,
			"the control plane stopped following this Pod; it may still be running")
	}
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

// runningLocked counts handles that have not finished. Caller holds e.mu.
func (e *Executor) runningLocked() int {
	n := 0
	for _, rec := range e.handles {
		rec.mu.Lock()
		if !rec.done {
			n++
		}
		rec.mu.Unlock()
	}
	return n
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
		done, at := rec.done, rec.finishedAt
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
		// A result nobody collected goes with its handle, and stops counting.
		e.held.releaseLocked(f.id)
	}
}

// finish records the terminal state, releases the lease and the client, and
// then releases every stream subscriber.
//
// Lease release lives here, and only here, so that every path out of a
// handle's life — a clean exit, a failed start's watcher, a kill, a panic in
// the pump, a Close — drops the credential exactly once.
//
// The workspace credential Secret is dropped here for the same reason, and
// this is the backstop rather than the usual path: observeWorkspace normally
// removed it seconds after the Pod started, the moment the init container
// terminated. What this catches is every run that never got there — a Pod
// deleted before it scheduled, a watch that lost the transition, a control
// plane shutting down mid-fetch.
//
// The egress NetworkPolicy goes at the same point and never earlier. It is the
// one cleanup that must not be eager: a policy removed while its Pod is still
// terminating would hand a workload in its grace period the unrestricted egress
// the filter exists to deny, and a SIGTERM handler is exactly where a
// compromised harness would put its last outbound call.
//
// The durable handle row is dropped here too, under the same terminal-state
// guard and for a sharper version of the same reason — see below.
func (e *Executor) finish(rec *record, state executor.State, exitCode int, errMsg string) {
	rec.mu.Lock()
	if rec.done {
		rec.mu.Unlock()
		return
	}
	rec.done = true
	if rec.killRequested && state == executor.StateExited {
		state = executor.StateKilled
	}
	if rec.killRequested && errMsg == "" {
		errMsg = rec.errMsg
	}
	rec.state = state
	rec.exitCode = exitCode
	rec.finishedAt = e.opts.now()
	if errMsg != "" {
		rec.errMsg = errMsg
	}
	cancel := rec.cancelPump
	cli := rec.cli
	leaseID := rec.leaseID
	rec.leaseID = ""
	ws := rec.ws
	leaseSecret := rec.leaseSecret
	initStarted, harnessStarted := rec.initStarted, rec.harnessStarted
	recheck := rec.recheck
	rec.recheck = nil
	// The egress policy is dropped only when the workload actually stopped.
	// Close finishes every live handle with StateUnknown and deliberately
	// leaves its Pods running, so a hub restarting for an upgrade would
	// otherwise strip the firewall off every workload in flight — the precise
	// hole this feature exists to close. Those policies are left behind and
	// collected by ReconcileOrphans on the way back up, after it has collected
	// the Pods they governed.
	policyName := ""
	if state.Terminal() {
		policyName = rec.networkPolicyName
	}
	rec.mu.Unlock()

	if recheck != nil {
		recheck.Stop()
	}

	// Before cli.close(): the deletes need the client this record owns.
	//
	// The per-run Secrets go when the workload is over, and — when the hub is
	// walking away from one still alive, which is Close — as soon as every
	// container that reads them has started, never before. Removing them then
	// narrows exposure without taking anything from the workload: the kubelet
	// resolved the containers' environment when it created them and projected
	// the files before any of them started, and clears neither when the
	// source disappears, while the durable copy in etcd — which nothing in
	// this process will renew or revoke once it is gone — stops existing.
	//
	// Removing one *before* its consumer starts takes everything instead. The
	// harness's whole environment is a secretKeyRef into the lease Secret, and
	// a harness behind a workspace fetch is created minutes after its Pod: a
	// hub that restarted mid-fetch used to delete the Secret on its way down
	// and leave the harness in CreateContainerConfigError for good. Such a
	// Secret is left for the Pod — the ownerReference reaps it with the Pod,
	// and a hub that adopts the run after the restart finds the Pod able to
	// start.
	//
	// The workspace credential itself is ended only with a workload that is
	// over (Task 20455): one the hub walks away from may still present it —
	// the provisioner fetching through its git proxy session, a push
	// write-back's harness pushing through it at the end — and the process
	// that adopts the run takes it over. See leaveWorkspace.
	switch {
	case ws == nil:
	case state.Terminal():
		e.discardWorkspaceSecret(ws, cli, "")
	default:
		e.leaveWorkspace(ws, cli, rec.podName,
			initStarted && (!ws.harnessNeedsSecret() || harnessStarted))
	}
	// Not gated on a terminal state the way the egress policy is, and the
	// asymmetry is deliberate. Removing a policy from a Pod that is still
	// running *widens* what it can reach, which is the one thing cleanup must
	// never do. Removing this Secret once the harness has read it narrows.
	if leaseSecret != nil && !state.Terminal() && !harnessStarted {
		leaveLeaseSecret(leaseSecret, rec.podName)
	} else {
		e.discardLeaseSecret(leaseSecret, cli)
	}
	// The lease attribution is dropped only for a workload that is actually
	// over, and the gate is the point rather than a formality — it is the same
	// one ForgetHandle below carries, for the same reason. Close() finishes
	// every live handle as StateUnknown while deliberately leaving its Pods
	// running; unbinding there would make a graceful hub shutdown silently
	// unrevocable, because every Pod still holding projected credentials would
	// stop answering HoldsLease while continuing to use them.
	if state.Terminal() {
		e.leases.Release(rec.id)
	}
	e.deleteNetworkPolicyDetached(cli, rec.namespace, policyName)
	// Past the rec.done guard above, so a double finish — the pump and an
	// explicit reap racing on the same handle — drops the row once.
	//
	// Gated on a terminal state, which is the whole of Task 20191 in one
	// condition. Close finishes every live handle with StateUnknown while
	// deliberately leaving its Pods running; forgetting those rows would erase
	// the identity of every workload in flight at precisely the moment — a
	// graceful restart — that rehydration exists to serve, and the next boot
	// would come up with an empty map and a namespace full of Pods it no
	// longer recognises. A row that outlives its process is the intended
	// outcome; a row whose Pod turns out to be gone is dropped by the adoption
	// that fails to find it, not by guessing here.
	if state.Terminal() {
		executor.ForgetHandle(e.handleStore(), rec.id)
	}
	if leaseID != "" && e.opts.Credentials != nil {
		e.opts.Credentials.Release(leaseID)
	}
	// Close the bus only after the status is final; see pump's doc comment.
	rec.bus.Close()
	if cancel != nil {
		cancel()
	}
	if cli != nil {
		cli.close()
	}
}

// --- record helpers ---------------------------------------------------

func (r *record) client() *client {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cli
}

func (r *record) finished() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.done
}

// leaseSecretState returns the lease Secret's bookkeeping, or nil when this run
// had none — which is also the case for a record adopted after a restart, whose
// Secret names revoke.go re-derives from the handle ID instead.
func (r *record) leaseSecretState() *leaseSecretState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.leaseSecret
}

// workspace returns the provisioning state, or nil when this run had none.
func (r *record) workspace() *workspaceState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ws
}

// interruptWatch breaks the watch connection in flight so the watcher
// re-lists immediately. It is a nudge, not a stop: the pump keeps running and
// re-establishes the watch if the Pod turns out to still exist.
func (r *record) interruptWatch() {
	r.mu.Lock()
	cancel := r.cancelWatch
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (r *record) leaseIDValue() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.leaseID
}

func (r *record) snapshot(executorID string) executor.Status {
	// Read before r.mu is taken: the scanner has its own lock and nesting the
	// two would create an ordering the log pump could deadlock against.
	wb := r.writeBack.Snapshot()

	r.mu.Lock()
	defer r.mu.Unlock()
	st := executor.Status{
		HandleID:   r.id,
		ExecutorID: executorID,
		State:      r.state,
		ExitCode:   r.exitCode,
		StartedAt:  r.startedAt,
		FinishedAt: r.finishedAt,
		Error:      r.errMsg,
	}
	switch {
	case wb != nil:
		st.WriteBack = wb
	case r.wantWriteBack.Enabled() && r.state.Terminal():
		// Asked for, finished, and nothing came back. Reported as a failed
		// write-back rather than as no write-back, because those look the same
		// to a caller and mean opposite things — see missingWriteBack.
		st.WriteBack = missingWriteBack(r.wantWriteBack)
	}
	return st
}

// renewInterval is half the remaining lease TTL, clamped. Halving leaves room
// for one failed attempt before the lease actually lapses.
func (r *record) renewInterval(now time.Time) time.Duration {
	r.mu.Lock()
	exp := r.leaseExp
	r.mu.Unlock()
	if exp.IsZero() {
		return maxRenewInterval
	}
	d := exp.Sub(now) / 2
	if d < minRenewInterval {
		return minRenewInterval
	}
	if d > maxRenewInterval {
		return maxRenewInterval
	}
	return d
}

// adoptCredentials swaps in a renewed lease, rebuilding the HTTP client when
// the credential itself changed (a rotated ServiceAccount token).
func (r *record) adoptCredentials(creds *Credentials) {
	if creds == nil || creds.Rest == nil {
		return
	}
	newCli, err := newClient(creds.Rest, requestTimeout)
	if err != nil {
		// Keep running on the old client: it still works until the
		// credential behind it expires, and dropping the handle because a
		// renewal produced an unusable config would be worse.
		fmt.Fprintf(os.Stderr, "kubernetes: renewed kubeconfig is unusable, keeping the previous one: %v\n", err)
		r.mu.Lock()
		r.leaseID, r.leaseExp = creds.LeaseID, creds.ExpiresAt
		r.mu.Unlock()
		return
	}
	r.mu.Lock()
	old := r.cli
	r.cli = newCli
	r.leaseID = creds.LeaseID
	r.leaseExp = creds.ExpiresAt
	r.mu.Unlock()

	// In-flight watch and log streams keep using the connections they
	// already opened; closing idle ones only reclaims sockets.
	if old != nil && old != newCli {
		old.close()
	}
}

// --- small helpers ----------------------------------------------------

// sleepCtx waits for d, returning false if ctx ended first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func nextBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > watchBackoffMax {
		return watchBackoffMax
	}
	return d
}

// newHandleID returns a collision-resistant handle ID.
func newHandleID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is essentially impossible; fall back to a
		// time-derived ID rather than panicking a control plane.
		return fmt.Sprintf("k-%x", time.Now().UnixNano())
	}
	return "k-" + hex.EncodeToString(b[:])
}
