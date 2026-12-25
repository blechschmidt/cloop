package agent

// agent.go is the device-side main loop: dial out, handshake, serve frames,
// reconnect forever.
//
// The loop never gives up on its own. An edge device that stops retrying after
// N failures needs a human to walk over and restart it, which defeats the
// purpose of unattended deployment — so the only things that end the loop are
// the operator (ctx cancellation) and the control plane explicitly saying
// "do not come back" (a bye frame with Reconnect=false, sent on revocation).

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/denylog"
	"github.com/blechschmidt/cloop/pkg/deviceforward"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/install"
	"github.com/blechschmidt/cloop/pkg/executor/localprocess"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/provenance"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/version"
)

// Reconnect backoff bounds. These mirror pkg/provider/retry.go's semantics —
// exponential growth from an initial delay, capped, with ±25% jitter — but
// with a much higher ceiling: a provider call retries within one request's
// lifetime, whereas an agent may be waiting out a multi-hour outage and must
// not spin on a control plane that is down.
const (
	reconnectInitialDelay = time.Second
	reconnectMaxDelay     = 2 * time.Minute
)

// Config parameterises an agent.
type Config struct {
	// Server is the control-plane WebSocket URL,
	// e.g. wss://cloop.example.com/api/executors/connect.
	Server string
	// Token is an enrollment token, used only until a credential is issued.
	Token string
	// TokenFile is the file Token was read from, when it came from one.
	//
	// The agent deletes it once the token has been redeemed. An enrollment
	// token is single-use, so after redemption the file holds a dead secret
	// that still looks live: it would be carried into every backup and disk
	// image of the device, and an operator finding it later cannot tell
	// whether it is spent. Removing it makes the credential's lifetime match
	// its usefulness. Set by `cloop executor agent --token-file`, which is
	// how the installed service receives its token without it appearing in
	// ExecStart.
	TokenFile string
	// CredentialPath is where the long-lived credential is persisted.
	// Empty uses DefaultCredentialPath().
	CredentialPath string
	// WorkDirRoot confines every workload. Empty uses ~/.cloop/work.
	WorkDirRoot string
	// WorkspaceRoot is where workloads' trees live, when not beneath
	// WorkDirRoot (Task 20484): a runner's persistent volume, so a project's
	// next run finds its checkout and fetches instead of cloning. Workloads
	// are confined beneath it instead; WorkDirRoot keeps the agent's own
	// scratch — shipped branches, the device ledger, staging. An ephemeral
	// runner neither requires it empty nor empties it: its controller wipes
	// the volume, before the runner starts, when it last served another
	// project. Empty is WorkDirRoot.
	WorkspaceRoot string
	// HomeRoot is where payloads' home directories go (Task 20484): a
	// memory-backed directory, so a harness's login state and transcripts
	// never land on a persistent volume. Empty puts each beside its tree.
	// An ephemeral runner empties it on exit.
	HomeRoot string
	// SecretDir is the first place leased credential files are written
	// (Task 20484) — a memory-backed directory a runner's Pod provides —
	// ahead of the usual tmpfs candidates. Empty probes those alone.
	SecretDir string
	// CacheDir is where the package-manager caches of workloads' builds go
	// (Task 20484): Go's module and build caches, npm's, Yarn's, pip's and
	// uv's, each in a directory of its own beneath it, named to them through
	// their own variables unless a payload names one itself. Nothing that
	// holds a login: no home, no config. Empty leaves the caches in each
	// payload's home.
	CacheDir string
	// GitCacheDir keeps a bare repository per upstream that a fresh checkout
	// takes its objects from before it fetches, and that is refreshed from
	// each checkout it can trust (Task 20484). Empty keeps none.
	GitCacheDir string
	// Holds is the tenant whose data the runner's persistent storage — its
	// WorkspaceRoot, CacheDir, GitCacheDir — already holds, as its controller
	// declared it (Task 20484, ephemeral runners only): a start whose
	// executor.LabelPoolTenant names another tenant, or none, is refused
	// before anything touches the volume. Empty — storage that is fresh or
	// was wiped before the runner started — takes a run of any tenant.
	Holds string
	// MaxConcurrent bounds simultaneous workloads. Zero means NumCPU.
	MaxConcurrent int
	// Labels are selectors set on the device and advertised at hello. They
	// are this device's own claim: the hub matches label grants against the
	// labels on the device's credential instead (Task 20432).
	Labels map[string]string
	// RetainBytes overrides DefaultRetainBytes per workload.
	RetainBytes int
	// Pin is the control plane's expected SPKI fingerprint,
	// "sha256:<base64>". Several may be given comma-separated so a key
	// rotation can be staged. Empty means ordinary PKI verification only.
	// Taken from the stored credential when the flag is not passed.
	Pin string
	// RootCAFile adds a PEM bundle to the trusted roots, for a control plane
	// whose certificate the system store does not know — a private CA, or a
	// `cloop hub tls-init` development certificate. This is the supported way
	// to reach such a server; there is deliberately no way to disable
	// verification instead.
	RootCAFile string
	// InsecureTransport permits plaintext ws:// to a non-loopback host.
	// It exists for links already protected some other way (an established
	// mTLS tunnel, a lab with no network). Every connection attempt logs a
	// warning while it is on.
	InsecureTransport bool
	// Logf receives operational messages. Nil discards them.
	Logf func(format string, args ...any)
	// Now overrides the clock for tests.
	Now func() time.Time
	// Dial overrides connection establishment, so tests can drive the agent
	// over an in-memory pipe instead of a real socket.
	Dial func(ctx context.Context, server, token string) (remote.Conn, error)
	// HostProbes turns on the capability probes that run programs — nft(8)
	// for the packet filter, the container engine for its OCI runtimes (Task
	// 20345). The CLI sets it; tests leave it off, so building a hello does
	// not shell out to whatever tooling the test machine happens to have.
	HostProbes bool
	// SysfsRoot and DevRoot override where USB hardware is read from and
	// where device nodes are stat'ed. Tests point them at fixture trees; empty
	// means /sys and /dev.
	SysfsRoot string
	DevRoot   string
	// InstallTarget overrides where this device's managed install is looked
	// for — the unit, the helper and the binary an upgrade replaces. Tests
	// point it at a staged tree; nil is the real install under /etc and
	// /usr/local/bin.
	InstallTarget func() (install.Spec, install.Output, error)
	// UnitActive overrides how the agent asks systemd whether a unit is
	// active, and whether it could tell. Tests set it so that nothing they run
	// queries the machine's systemd; nil asks `systemctl is-active`.
	UnitActive func(unit string) (active, known bool)
	// Devices attaches forwarded devices on this host (Task 20430). Nil is
	// the host's own kernel — vhci_hcd for USB, a TAP for L2 — which is what
	// every caller but a test wants.
	Devices DeviceAttacher
	// ContainerDriver builds the driver for a container-mode payload outside
	// a virtual executor. Nil is the container driver; tests substitute one
	// that needs no engine, to exercise what the agent hands a sandbox.
	ContainerDriver func(executor.SandboxSettings) (executor.Executor, error)
	// IsolationProbe runs the isolation probe (Task 20439) in place of the
	// container driver. Nil is the container driver; tests substitute an
	// answer, so the frame pair can be exercised without an engine.
	IsolationProbe func(context.Context, executor.SandboxSettings) remote.IsolationEvidencePayload
	// Ephemeral runs this agent as an executor pool's runner for one run
	// (Task 20483): it enrolls with a runner token only, never reads or
	// writes a stored credential, exits once its run is over, wipes what it
	// held, and reports its retirement. See ephemeral.go.
	Ephemeral bool
	// TerminationLog is where an ephemeral runner writes its retirement
	// report as it exits — DefaultTerminationLog in a Kubernetes container;
	// "" writes none.
	TerminationLog string
	// RetireGrace is how long an ephemeral runner whose run is over waits for
	// the hub to retire it; zero is DefaultRetireGrace.
	RetireGrace time.Duration
	// Channel is the update channel this device follows (Task 20376), from
	// the unit's channel drop-in by way of CLOOP_UPDATE_CHANNEL. Empty is
	// stable. It is reported in the hello, so the hub knows what to offer,
	// and an edge target is refused without it. Nothing the hub sends sets
	// it.
	Channel provenance.Channel
	// SandboxPin is the limit this device's operator put on where its
	// payloads run (Task 20553): only on its host, or only in a container,
	// optionally under one engine and runtime. From --sandbox flags, or the
	// installer's drop-in by way of CLOOP_AGENT_SANDBOX*. Every start, virtual
	// executor dispatch and isolation probe is held to it — unset settings
	// filled in, contradicting ones refused — and it is reported in the
	// hello. Nothing the hub sends sets or widens it. Nil is no limit.
	SandboxPin *executor.SandboxPin
	// EnrollmentSandbox is the limit the enrollment bundle asks this device
	// for, which SandboxPin must satisfy before the enrollment token is
	// redeemed. Checked only while redeeming: once enrolled, the limit is the
	// operator's alone to change.
	EnrollmentSandbox *executor.SandboxPin
	// RestrictPayloads restores on what the agent runs on its host for the
	// hub what its unit gave up for rootless podman (Task 20554): every host
	// payload and every terminal is kept to its directory in the host
	// sandbox, with no user namespaces, and the harness installer starts
	// through hostsandbox's restrict helper (no_new_privs and no user
	// namespaces). The installer's podman drop-in asks for it by way of
	// CLOOP_AGENT_RESTRICT_PAYLOADS, as a unit relaxed by hand can. A
	// container payload has no_new_privs from its engine either way.
	RestrictPayloads bool
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c Config) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// Agent is the device-side executor client.
type Agent struct {
	cfg Config
	// local runs payloads as host processes. Still a concrete type rather than
	// the payloadDriver interface, because the revocation path uses ScrubEnv,
	// which only this driver can offer — see scrubHandleEnv.
	local *localprocess.Executor
	// drivers holds the container drivers this device has been asked for, one
	// per distinct sandbox configuration. Empty on a device the hub has never
	// configured for container mode, which is every device before Task 20307.
	drivers *driverCache

	// attaches holds the live interactive sessions on this device
	// (Task 20265). It locks itself.
	attaches attachTable
	// devices holds the forwarded devices attached on this host (Task
	// 20430), and ledger records them for the next process to sweep. Both
	// lock themselves.
	devices deviceTable
	ledger  *deviceforward.Ledger
	// runs is the on-disk record of what this agent is running (Task 57), for
	// the process that comes after it. Nil when it keeps none. See
	// runledger.go.
	runs *runLedger
	root string
	// workspaceRoot, homeRoot, secretDir, cacheDir and gitCacheDir are
	// Config's, resolved in New (Task 20484); workspaceRoot is root when the
	// configuration names none, and the others "" when unset.
	workspaceRoot string
	homeRoot      string
	secretDir     string
	cacheDir      string
	gitCacheDir   string

	// Transport settings resolved once in New and read-only thereafter, so
	// the reconnect loop never re-derives them and cannot drift mid-life.
	httpClient      *http.Client
	pinned          bool
	pinDescription  string
	insecureWarning string

	// vault indexes the brokered credentials this device is holding, by
	// lease, so a revoke frame can take one back without walking every
	// workload's environment. It has its own lock: a scrub holds it across
	// file unlinks, and blocking every other agent operation behind that
	// would stall heartbeats.
	vault *vault

	// branches holds the shipped branches being received ahead of their start
	// frames (protocol v16, Task 20367), keyed by handle. Its own lock: a chunk
	// write is disk I/O on the frame loop, and the workload table must not
	// wait behind it. See branch.go.
	branchMu sync.Mutex
	branches map[string]*branchTransfer

	// capture is the capture request being answered (Task 20495). It locks
	// itself. See capture.go.
	capture captureSlot

	mu   sync.Mutex
	cred Credential
	// token is the enrollment token, taken out of cfg in New so the one copy
	// is behind mu and an ephemeral runner's wipe can drop it (Task 20483):
	// cfg is read without a lock everywhere.
	token     string
	workloads map[string]*workload
	sess      *deviceSession
	hbSeq     uint64
	// connected records that the last attempt got as far as a welcome, so
	// the reconnect ladder resets rather than creeping to its ceiling on a
	// device that reconnects successfully every few hours.
	connected bool
	// ephemeral is set once the hub said this agent is an executor pool's
	// runner (Task 20482): its credential lives in cred only, and a retiring
	// bye ends Run with success.
	ephemeral bool
	// eph is what an --ephemeral agent tracks about its one run (Task
	// 20483). Guarded by mu.
	eph ephemeralState
}

// workload is one running task on this device.
type workload struct {
	handleID  string // assigned by the control plane
	localID   string // inner driver's handle
	startedAt time.Time
	buf       *retainBuffer

	// driver is what started this payload and therefore the only thing that can
	// address it afterwards: localID is the inner driver's handle, and a pid
	// means nothing to a container engine while a container name means nothing
	// to localprocess. Recorded per workload rather than read from the agent
	// because an admin may change the executor's sandbox mode while this task is
	// running, and the task has to keep being stoppable by whatever it was
	// started by. Written once, under mu, beside localID (Task 20307).
	driver payloadDriver

	// sendMu serialises flushes so two goroutines (the output pump and a
	// reconnect resume) cannot interleave chunks and produce out-of-order
	// offsets on the wire.
	sendMu     sync.Mutex
	sentOffset int64

	mu       sync.Mutex
	status   executor.Status
	finished bool
	// scratch is the private directory a workload that named no project
	// directory runs in (Task 20500), removed when the workload is forgotten.
	scratch string
	// readOnly is the directory the other projects the workload may read were
	// placed in (Task 20501), removed when the workload is forgotten.
	readOnly string
	// confined is the spec a host-mode workload kept to its project was
	// started with (Task 20500), so that an attach terminal beside it is kept
	// to the same reach; nil for a workload that is not.
	confined *executor.Spec
	// workDir is where an interactive session starts (Task 20265). Recorded
	// once the control-plane-supplied path has been resolved and confined by
	// Agent.resolveWorkDir, so a terminal can never be opened at a path that
	// the start path itself would have refused.
	workDir string
	// redactSet scrubs this workload's leased credentials out of anything the
	// device sends back. The hub installs the same set on its log bus; this
	// copy is what lets an attach transcript be scrubbed *before* it crosses
	// the wire rather than after.
	redactSet *redact.Set
	// cancelProvision aborts an in-flight workspace fetch. It is the only
	// handle anything has on a workload between the start frame and the launch
	// — a clone can run for minutes, and during that window there is no process
	// for a signal to reach. Nil whenever nothing is being fetched.
	cancelProvision context.CancelFunc
	// reported records that the terminal status reached the control plane.
	// A workload that exits while the link is down must keep its slot until
	// a later session can deliver the outcome, or its exit code and log tail
	// would be lost and the control plane would eventually mis-resolve it as
	// failed.
	reported bool
	// progressSum is the digest of the last plan this workload reported while
	// it was running (Task 50), and progressTo the connection it was reported
	// on, so an unchanged plan is not sent twice to one hub process — and is
	// sent once to the next (Task 57).
	progressSum [sha256.Size]byte
	progressTo  *deviceSession
	// plan is what this workload needs in order to write its work product back
	// once the harness exits: the mode, the branch, the origin, and the commit
	// the tree started at. Nil when the Spec asked for no write-back. See
	// writeback.go for why it is remembered rather than re-derived.
	plan *writeBackPlan
	// wroteBack records that the result frame reached the control plane, so a
	// reconnect that races the output pump cannot deliver two results — and,
	// more to the point, cannot commit the tree twice.
	wroteBack bool
	// secrets is the credential files this device wrote for the workload, and
	// the means to unlink them. Held on the workload rather than in the vault
	// because the vault indexes by *lease* — which is the right key for a
	// revocation and the wrong one for "this run ended, wipe what it was given".
	// Nil when the lease delivered no files, which is most workloads.
	secrets *placedSecrets
	// seed is the project the control plane sent with this workload, kept so
	// the run's changes can be measured against it once the harness exits
	// (Task 20339). Nil for an unseeded workload, which has nothing to return.
	seed []byte
	// projectResult is the read-back of the finished run, taken once and kept
	// until it has been delivered: a reconnect re-sends the same reading rather
	// than a second one of a directory the next dispatch may be about to reuse.
	projectResult *remote.ProjectResultPayload
	// projectReturned records that the project result reached the control
	// plane — or that this session's hub is too old to take one — so neither
	// a reconnect nor the output pump sends it twice.
	projectReturned bool
	// returning is held while the outcome is read back and sent, so that
	// whoever ends the run and a connection made at that moment do not both
	// read a directory the first of them is about to give up (Task 57). Taken
	// before mu and sendMu.
	returning sync.Mutex
	// recovered marks a workload this agent took over from the ledger of a
	// process that is gone (Task 57): there is no payload of this agent's
	// behind it, only an outcome to deliver.
	recovered bool
	// results is the session a seeded run was dispatched with to send the
	// hub the files it attaches, which this agent uses for the ones the run
	// did not send (Task 20515). Nil when the hub gave the run none.
	results *runSession
	// stopFiles ends that sending early; set while it goes on, and called
	// by a stop that arrives meanwhile. filesStopped records a stop, so one
	// that comes before the sending starts still holds.
	stopFiles    context.CancelFunc
	filesStopped bool

	// tree and role say which project directory this workload works in and
	// what it is to the project there (Task 20517): a run, which holds the
	// directory until its outcome has been read back, or a helper. preparing
	// is open while the workload prepares the directory — fetches the tree,
	// places the project — and closed once it is done, or the workload is
	// gone; a start for the same directory waits on it. Guarded by Agent.mu
	// rather than mu: claimTree reads them for every workload at once,
	// deciding and recording a start under the one lock. See sharedtree.go.
	tree      string
	role      string
	preparing chan struct{}
}

// setSecrets records the credential files placed for this workload.
func (w *workload) setSecrets(p *placedSecrets) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.secrets = p
}

// takeSecrets removes and returns the placement, so a caller can wipe it
// outside the lock and a second caller finds nothing left to wipe. Wiping under
// w.mu would hold it across a handful of unlinks while the output pump wants it
// to record a status.
func (w *workload) takeSecrets() *placedSecrets {
	w.mu.Lock()
	defer w.mu.Unlock()
	p := w.secrets
	w.secrets = nil
	return p
}

// setScratch records the private directory a workload with no project runs in.
func (w *workload) setScratch(dir string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.scratch = dir
}

// setConfined records the spec a confined workload was started with.
func (w *workload) setConfined(spec executor.Spec) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.confined = &spec
}

// confinedSpec returns a copy of that spec, or nil.
func (w *workload) confinedSpec() *executor.Spec {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.confined == nil {
		return nil
	}
	spec := *w.confined
	return &spec
}

// setReadOnly records the directory a workload's read-only projects are in.
func (w *workload) setReadOnly(dir string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.readOnly = dir
}

// takeReadOnly removes and returns that directory, so it is removed once.
func (w *workload) takeReadOnly() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	dir := w.readOnly
	w.readOnly = ""
	return dir
}

// takeScratch removes and returns that directory, so it is removed once.
func (w *workload) takeScratch() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	dir := w.scratch
	w.scratch = ""
	return dir
}

// writeBackSpec returns the workload's write-back plan, or false when there is
// nothing left to do.
func (w *workload) writeBackSpec() (writeBackPlan, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.plan == nil || w.wroteBack {
		return writeBackPlan{}, false
	}
	return *w.plan, true
}

// exitCode reports the harness's exit status, which is what decides whether a
// write-back happens at all.
//
// Anything that is not a clean exit reports -1 rather than its own code: a
// killed workload can report ExitCode 0, and "the tree was left mid-edit" is
// the question being asked, not "what number did it end with".
func (w *workload) exitCode() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.status.State != executor.StateExited {
		return -1
	}
	return w.status.ExitCode
}

// isFinished reports whether the harness has exited and its status recorded.
func (w *workload) isFinished() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.finished
}

// markWrittenBack records that the result reached the control plane.
func (w *workload) markWrittenBack() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.wroteBack = true
}

// New builds an agent. It does not connect; call Run.
func New(cfg Config) (*Agent, error) {
	if strings.TrimSpace(cfg.CredentialPath) == "" {
		p, err := DefaultCredentialPath()
		if err != nil {
			return nil, err
		}
		cfg.CredentialPath = p
	}

	token := cfg.Token
	cfg.Token = ""
	local := localprocess.New("agent-local")
	local.SetRestrictPayloads(cfg.RestrictPayloads)
	a := &Agent{
		cfg:       cfg,
		token:     token,
		local:     local,
		drivers:   newDriverCache(),
		workloads: make(map[string]*workload),
		branches:  make(map[string]*branchTransfer),
		vault:     newVault(),
	}

	// A stored credential supplies defaults for anything the operator did not
	// pass, so `cloop executor agent` with no flags works after enrollment.
	// Never for an ephemeral runner (Task 20483): its identity is the runner
	// token it was started with, and a device's credential lying in the same
	// home must not turn it into that device.
	if cfg.Ephemeral {
		if strings.TrimSpace(token) == "" {
			return nil, fmt.Errorf("agent: --ephemeral needs a runner token (--token-file or --bundle), " +
				"which the runner's controller provides")
		}
	} else if cred, err := LoadCredential(cfg.CredentialPath); err == nil {
		a.cred = cred
		if strings.TrimSpace(cfg.Server) == "" {
			a.cfg.Server = cred.Server
		}
		if strings.TrimSpace(cfg.WorkDirRoot) == "" {
			a.cfg.WorkDirRoot = cred.WorkDirRoot
		}
		// An explicit --pin wins, so an operator can re-pin a device after a
		// key rotation without deleting and re-enrolling it.
		if strings.TrimSpace(cfg.Pin) == "" {
			a.cfg.Pin = cred.Pin
		}
		if warn := CheckCredentialPermissions(cfg.CredentialPath); warn != "" {
			a.cfg.logf("warning: %s", warn)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if strings.TrimSpace(a.cfg.Server) == "" {
		return nil, fmt.Errorf("agent: --server is required (no credential at %s to take it from)",
			cfg.CredentialPath)
	}
	// The device's own limit, settled before anything is dialled: a limit
	// this build cannot enforce must stop the agent rather than leave it
	// running without one (Task 20553).
	if err := a.cfg.SandboxPin.Validate(); err != nil {
		return nil, fmt.Errorf("agent: sandbox limit: %w", err)
	}
	a.cfg.SandboxPin = a.cfg.SandboxPin.Normalized()
	// An enrollment that asks for a limit is redeemed only by a device that
	// has it, checked here so a refusal costs nothing: the token never left
	// the device and stays redeemable until it expires.
	if !a.cred.Valid() && strings.TrimSpace(token) != "" {
		if err := (remote.Bundle{Sandbox: cfg.EnrollmentSandbox}).CheckSandbox(a.cfg.SandboxPin); err != nil {
			return nil, fmt.Errorf("agent: %w", err)
		}
	}
	if !a.cred.Valid() && strings.TrimSpace(token) == "" {
		// Name the enrollment file when one was configured. Otherwise this
		// reads as "no --token was given" to an operator who did supply one,
		// via the path the installed unit uses — and who then has no hint
		// that the path is what is wrong.
		if tf := strings.TrimSpace(cfg.TokenFile); tf != "" {
			return nil, fmt.Errorf(
				"agent: this device is not enrolled, and no token was found at %s.\n"+
					"Run `cloop executor enroll --name <name>` on the control plane, then write the token to that file",
				tf)
		}
		return nil, fmt.Errorf(
			"agent: this device is not enrolled and no --token was given.\n" +
				"Run `cloop executor enroll --name <name>` on the control plane, then re-run with --token <token>")
	}

	// Settle transport security before anything is dialled. Failing here
	// costs the operator one error message; failing later, mid-handshake,
	// costs them a spent enrollment token and a credential on the wire.
	if err := a.resolveTransport(); err != nil {
		return nil, err
	}

	// Persist a pin supplied by flag on an already-enrolled device.
	//
	// persistCredential only runs at enrollment, so without this a re-pin after
	// a key rotation would apply to this process and vanish on restart — the
	// agent would come back unpinned and say so cheerfully in its banner. It
	// also gives devices enrolled before pinning existed a way to acquire one
	// without being torn down and re-enrolled. Placed after resolveTransport so
	// only a pin that parsed, and is compatible with the endpoint, is written.
	if a.cred.Valid() && strings.TrimSpace(a.cfg.Pin) != strings.TrimSpace(a.cred.Pin) {
		a.cred.Pin = a.cfg.Pin
		if err := SaveCredential(a.cfg.CredentialPath, a.cred); err != nil {
			// Non-fatal: the pin is in effect for this process either way, and
			// refusing to start would be a worse outcome than a warning.
			a.cfg.logf("warning: could not persist the updated pin to %s: %v",
				a.cfg.CredentialPath, err)
		}
	}

	// Normalise the concurrency ceiling once, here, so the value advertised
	// in Capabilities is the same one admission control enforces. Leaving it
	// at zero would advertise NumCPU to the scheduler while accepting an
	// unbounded number of workloads — the control plane would believe in a
	// limit the device does not apply.
	if a.cfg.MaxConcurrent <= 0 {
		a.cfg.MaxConcurrent = defaultConcurrency()
	}

	root, err := resolveRoot(a.cfg.WorkDirRoot)
	if err != nil {
		return nil, err
	}
	a.root = root
	a.cfg.WorkDirRoot = root
	if err := a.resolveStorageRoots(); err != nil {
		return nil, err
	}
	if a.cfg.Ephemeral {
		if err := a.initEphemeral(); err != nil {
			return nil, err
		}
	} else if strings.TrimSpace(a.cfg.Holds) != "" {
		return nil, errors.New("agent: --holds applies to --ephemeral runners only")
	}
	a.clearBranchIncoming()
	a.clearReadOnly()
	if !a.cfg.Ephemeral {
		// What this agent runs, kept for the one after it (Task 57).
		a.runs = newRunLedger(a.root, a.cfg.logf)
	}
	if a.runs != nil {
		a.drivers.store = payloadRecorder{payloadStore{a.runs}}
	}
	// Undo what a previous agent process left attached — a vhci port, a TAP —
	// before this one attaches anything (Task 20430).
	a.openDeviceLedger()
	return a, nil
}

// resolveRoot resolves and creates the workdir confinement root.
func resolveRoot(configured string) (string, error) {
	root := strings.TrimSpace(configured)
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("agent: locate home directory for the default workdir root: %w", err)
		}
		root = filepath.Join(home, ".cloop", "work")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("agent: resolve workdir root %q: %w", root, err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", fmt.Errorf("agent: create workdir root %s: %w", abs, err)
	}
	// Resolve symlinks once, at startup, so every later containment check
	// compares two fully-resolved paths. Comparing a resolved candidate
	// against an unresolved root would reject legitimate paths on any system
	// where the root traverses a symlink — /home → /var/home on several
	// distributions, /tmp → /private/tmp on macOS.
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	return abs, nil
}

// AgentID returns the enrolled identity, or "" before enrollment.
func (a *Agent) AgentID() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cred.AgentID
}

// WorkDirRoot returns the confinement root.
func (a *Agent) WorkDirRoot() string { return a.root }

// Capabilities reports what this device advertises. MaxConcurrent is
// normalised in New, so this is exactly the ceiling admission control applies.
func (a *Agent) Capabilities() remote.AgentCapabilities {
	// Before detecting, not after. A harness installed by its own official
	// installer lives under the home directory, which is not on a service
	// manager's PATH — so without this a device would fail to detect a harness
	// it already has, refuse every dispatch needing it, and then install a
	// second copy the next time it was asked. Idempotent; harnesspath.go has
	// the argument for why the fix has to be to the process environment.
	EnsureHarnessPath()

	opts := DetectOptions{
		WorkDirRoot:   a.root,
		MaxConcurrent: a.cfg.MaxConcurrent,
		Labels:        a.cfg.Labels,
		SysfsRoot:     a.cfg.SysfsRoot,
		DevRoot:       a.cfg.DevRoot,
	}
	if a.cfg.HostProbes {
		opts.ProbePacketFilter = probePacketFilter
		opts.ProbeOCIRuntimes = probeOCIRuntimes
		opts.ProbeContainerEngine = probeContainerEngine
	}
	caps := Detect(opts)
	// The devices this agent attached for forwarders are other runs' and are
	// not offered for an admin to give a virtual executor (Task 20502).
	caps.USBDevices, _ = withoutForwarded(caps.USBDevices, a.forwardedHeld(caps.USBDevices))
	// Whether forwarded devices can be attached here (Task 20430): a probe of
	// the kernel and this process's privileges, so only an agent with host
	// probes — or a configured attacher — claims it.
	if a.cfg.Devices != nil || a.cfg.HostProbes {
		caps.ForwardedUSB, caps.ForwardedUSBIssue, caps.ForwardedL2, caps.ForwardedL2Issue = a.deviceAttacher().Support()
	}
	// The channel is configuration rather than a probe, so it is reported
	// always; whether the device can carry out an upgrade is a probe of the
	// install around it, and only an agent with host probes asks (Task 20376).
	caps.UpdateChannel = string(a.channel())
	// And the limit on where payloads run, configuration of the same kind:
	// the device's operator's, reported so the hub applies it too (Task
	// 20553).
	caps.SandboxPin = a.cfg.SandboxPin.Normalized()
	// The build's place on main, which the device's installer orders upgrades
	// by (Task 20380); reported so the hub never offers a build it would refuse.
	caps.BuildSequence, _ = version.BuildSequence()
	if a.cfg.HostProbes {
		// The kernel an isolation probe's evidence is compared with (Task
		// 20439). A reading of files and a syscall, but the machine's, which
		// a test's hello has no business carrying.
		caps.HostKernel = hostKernel()
		mode, _, _, issue := a.remoteUpgradeReadiness()
		caps.RemoteUpgrade = mode != remoteUpgradeUnavailable
		caps.RemoteUpgradeIssue = issue
		// Whether its sandboxes' refusals reach the hub (Task 20437).
		caps.DenialLog, caps.DenialLogIssue = denialLogCapability(caps.PacketFilter)
	}
	return caps
}

// channel is the update channel this device follows; stable unless the
// operator on the device opted in.
func (a *Agent) channel() provenance.Channel {
	if a.cfg.Channel == provenance.ChannelEdge {
		return provenance.ChannelEdge
	}
	return provenance.ChannelStable
}

// Run connects and serves until ctx is cancelled or the control plane refuses
// this agent permanently. An ephemeral runner (Config.Ephemeral) serves until
// its one run is over, then wipes what it held and reports its retirement.
func (a *Agent) Run(ctx context.Context) error {
	if a.cfg.Ephemeral {
		return a.runEphemeral(ctx)
	}
	return a.serve(ctx)
}

// serve is Run's connect-and-reconnect loop.
func (a *Agent) serve(ctx context.Context) error {
	// What this device's sandbox firewalls refuse goes to the hub (Task
	// 20437) — only from an agent that probes its host, which is the one that
	// installs firewalls: a test agent in another process's tests must not
	// take that process's sink.
	if a.cfg.HostProbes {
		defer denylog.SetSink(a.sendDenials)()
	}
	// What the agent before this one was running when it ended (Task 57),
	// found before the first hello so that the hello can say so.
	a.recoverRuns(ctx)
	attempt := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}

		err := a.runOnce(ctx)
		switch {
		case err == nil:
			// Clean shutdown requested by the control plane.
			return nil
		case errors.Is(err, errRetired):
			// An ephemeral runner retired after its run (Task 20482): the
			// ordinary end of its life, not a refusal.
			a.cfg.logf("ephemeral runner retired: %v", err)
			a.noteRetiredByHub(strings.TrimSpace(strings.TrimPrefix(err.Error(), errRetired.Error()+":")))
			return nil
		case errors.Is(err, errDoNotReconnect):
			a.cfg.logf("control plane refused this agent permanently: %v", errors.Unwrap(err))
			return err
		case errors.Is(err, remote.ErrCredentialInvalid) && (a.cfg.Ephemeral || a.isEphemeral()):
			// An ephemeral runner whose credential the hub stopped accepting
			// while it was away (Task 20482): it was retired, and there is no
			// enrollment to fall back to. A device would retry until an
			// operator re-enrolled it; a runner is replaced by its controller.
			// The same for an --ephemeral runner refused before it ever
			// enrolled (Task 20483) — its token lapsed during a slow start, or
			// its pool was revoked — which no retry can mend.
			a.cfg.logf("ephemeral runner's credential was refused; it was retired while disconnected: %v", err)
			return fmt.Errorf("%w: %w", errDoNotReconnect, err)
		case errors.Is(err, context.Canceled):
			return nil
		}

		attempt++
		delay := reconnectDelay(attempt)
		a.cfg.logf("disconnected (%v); reconnecting in %s", err, delay.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		// A successful session resets the ladder; that is handled in runOnce
		// by clearing the counter through the returned sentinel below.
		if a.consumeConnectedFlag() {
			attempt = 0
		}
	}
}

// connectedFlag lets a session that got as far as a welcome reset the backoff
// ladder, so a device that reconnects successfully every few hours does not
// creep up to the two-minute ceiling and stay there.
var errDoNotReconnect = errors.New("agent: control plane declined reconnection")

// errRetired is an ephemeral runner told its run is over (Task 20482).
var errRetired = errors.New("agent: ephemeral runner retired")

// isEphemeral reports whether this agent enrolled as an executor pool's
// ephemeral runner.
func (a *Agent) isEphemeral() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ephemeral
}

func (a *Agent) consumeConnectedFlag() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	was := a.connected
	a.connected = false
	return was
}

// reconnectDelay mirrors pkg/provider/retry.go: exponential growth capped at
// reconnectMaxDelay with ±25% jitter. The jitter matters more here than for
// provider calls — a control plane restarting with a thousand agents attached
// would otherwise get all thousand back in the same millisecond, forever.
func reconnectDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	exp := math.Pow(2, float64(attempt-1))
	delay := time.Duration(float64(reconnectInitialDelay) * exp)
	if delay > reconnectMaxDelay || delay <= 0 {
		delay = reconnectMaxDelay
	}
	jitter := time.Duration((rand.Float64() - 0.5) * 2 * remote.JitterFraction * float64(delay))
	delay += jitter
	if delay < 0 {
		delay = 0
	}
	return delay
}

func defaultConcurrency() int {
	if n := runtime.NumCPU(); n > 0 {
		return n
	}
	return 1
}

// AgentVersion identifies this agent build to the control plane, so version
// skew across a fleet is visible from the Executors panel rather than being
// inferred from behaviour.
//
// It was a hardcoded "1" for as long as this file existed, and was never once
// incremented — so the field meant to diagnose version skew was itself the
// reason skew could not be diagnosed. Every device in every fleet reported the
// same value, whatever it was actually running.
//
// The real build version lives in pkg/version, below both this package and the
// CLI, which is what makes it askable from here at all. A var rather than a
// const so a test can stage a specific build without rebuilding, and because
// its value is no longer a compile-time constant.
var AgentVersion = version.String()

// rand64 returns a uniform [0,1) float. Wrapped so the jitter call sites read
// clearly and so a test can substitute a deterministic source if one is ever
// needed.
func rand64() float64 { return rand.Float64() }
