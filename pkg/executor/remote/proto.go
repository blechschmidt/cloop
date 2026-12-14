// Package remote implements the control-plane half of cloop's remote
// executor: a driver that satisfies executor.Executor by proxying frames to a
// cloop agent running on another machine.
//
// The defining constraint is direction. Edge devices, laptops, and build boxes
// generally sit behind NAT or a firewall that permits outbound connections and
// nothing inbound. A control plane cannot dial them. So the agent dials *out*,
// holds one long-lived WebSocket to the control plane, and the control plane
// pushes work down that already-established connection. Everything else in the
// protocol follows from that inversion:
//
//   - the control plane never knows an agent's address, only its identity;
//   - liveness is the agent's job (heartbeats), because the control plane has
//     no way to probe;
//   - reconnects are routine, not exceptional, so log streaming has to be
//     resumable rather than restartable.
//
// proto.go defines the wire format. It is deliberately a separate file from
// the transport: both the control plane (pkg/executor/remote) and the device
// (pkg/executor/agent) encode against these types, and a protocol change that
// only compiles on one side is the bug class this split is meant to prevent.
//
// # Versioning
//
// Every frame carries V. The control plane accepts any version in
// [MinProtocolVersion, ProtocolVersion] and tells the agent which version the
// session settled on in the Welcome frame. Agents older than the floor are
// rejected at hello with a legible error rather than failing later on a field
// they do not understand. Frames are JSON objects with an open payload, so
// adding a field is backward compatible; removing one or changing its meaning
// requires a version bump.
//
// # Authentication
//
// The connection is authenticated once, at the HTTP upgrade, by a bearer
// credential (see enroll.go). Individual frames are not separately signed:
// over an authenticated, ordered, TLS-protected channel a per-frame MAC keyed
// by the same secret proves nothing the handshake did not already prove, and
// pretending otherwise would be security theatre.
//
// What frames *are* subject to is authorization. The session binds the
// connection to exactly one agent identity, and every inbound frame is checked
// against it: an agent may only report on handles the control plane dispatched
// to that same agent. A frame naming another agent's handle is dropped and the
// connection closed, so a compromised agent cannot forge status for or steal
// logs from its peers.
package remote

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/imagepolicy"
	"github.com/blechschmidt/cloop/pkg/isolationprobe"
)

// Protocol version bounds. Bump ProtocolVersion for any incompatible change;
// raise MinProtocolVersion only when support for old agents is genuinely
// dropped, since doing so strands every deployed device until it is upgraded.
const (
	// ProtocolVersion is the newest version this build speaks.
	//
	// v2 added the revoke frame (see TypeRevoke): the control plane can take
	// one secret lease back from a task that is already running, rather than
	// waiting for the task to exit.
	//
	// v3 added StartPayload.WorkspaceCredential: the control plane hands the
	// device the short-lived material for one authenticated git fetch, so an
	// agent can materialise a private source tree before the harness starts
	// instead of running it against an empty directory.
	//
	// v4 added the result frames (see TypeResultChunk and TypeResult): the
	// device sends back the work product — a branch and commit SHA, and for a
	// device with no egress the git bundle itself — so a task's edits survive
	// the workload that made them.
	//
	// v5 gave ResumeAck an Action (see ResumeAction). Until then the only way
	// the control plane could refuse a resume offer was to leave the handle out
	// of Welcome.ResumeAccepted, and the agent read that as "stop reporting" —
	// so a hub that restarted with an empty handle map refused every offer and
	// left every workload running on the device forever, unreadable and
	// unstoppable. An explicit action lets the refusal say "terminate this",
	// which is the only honest answer for work nobody is left to collect.
	//
	// v6 added StartPayload.SecretFiles: the *contents* of a secret lease's
	// credential files, so a device that shares no filesystem with the hub can
	// place them itself. Until then a lease's files were written into the hub's
	// own /dev/shm and named in Spec.Env — a delivery that means nothing on
	// another machine — so a repository-scoped github_pat arrived at an edge
	// device as an environment variable pointing at a path that did not exist
	// there, with no token behind it.
	//
	// v7 added the attach frames (see TypeAttachOpen): an operator's
	// interactive session inside a running workload, multiplexed onto the
	// session the device already holds open. Additive in the strictest sense —
	// an older agent is never sent one, because the hub checks SupportsAttach
	// before offering the capability at all.
	//
	// v8 added StartPayload.Sandbox: the admin's answer to whether this
	// executor's payloads run on the device's host or in a container on it, and
	// under which engine, runtime and image. Until then the device decided, and
	// it always decided host — while advertising the container runtimes it had
	// found on PATH, so the fleet view showed a containment that did not exist.
	//
	// Unlike the additive fields above, this one has a rule about *old* agents
	// that matters more than the field itself. A pre-v8 agent cannot honour a
	// container mode; it would receive the frame, ignore the unknown key, and
	// run the payload on its host. So the hub refuses to dispatch a
	// container-mode workload to a pre-v8 device rather than sending it and
	// hoping — see Executor.Start. Host mode and unset are sent to any version,
	// because for those the old behaviour and the new instruction agree.
	//
	// v9 added AgentCapabilities.Virtualization: the device's own answer to
	// whether it can start a VM at all. v8 let an admin name a Kata runtime for
	// a device, and the hub believed the name — Capabilities reported
	// Virtualized from the configured string alone, because nothing on the wire
	// could contradict it. On a device without nested virtualization that claim
	// is simply false, and it is false in the direction the isolation model
	// says must never happen: placement routes work that *required* a
	// hypervisor onto a machine that has none, and the run dies ~50s later
	// inside the sandbox with a QMP connection timeout that names neither KVM
	// nor the device. Kata hardcodes accel=kvm and its bundled QEMU is built
	// --disable-tcg, so there is no degraded mode to fall back to; the only
	// honest answers are "yes" and "refuse".
	// v10 added StartPayload.ProjectSeed: the hub's `.cloop/` — goal,
	// instructions, provider selection and plan — placed into the tree the
	// device just cloned. Until then nothing carried a cloop *project* across
	// a dispatch, only a source repository, so `cloop run` on the device
	// exited on its first line with "no cloop project found" against a
	// perfectly good checkout. The only way to make a remote run work at all
	// was to commit `.cloop/state.db` — a live SQLite file — into the user's
	// repository.
	//
	// Additive like v6, and gated the same way and for the same shape of
	// reason: a pre-v10 agent does not reject the field, it ignores it and
	// runs the harness in a tree with no project. See MinProjectSeedVersion.
	//
	// v11 adds the upgrade frame, which lets the control plane ask a device to
	// roll its own binary forward (Task 20331). Additive, and gated harder than
	// the rest: see MinUpgradeVersion in upgradeproto.go for why a pre-v11
	// agent is refused outright rather than allowed to ignore the frame.
	//
	// v12 adds the harness-install frame, which lets the control plane ask a
	// device to install the harness a project needs from that harness's own
	// official installer (Task 20336). Additive, and gated the *softest* of
	// any frame here: a pre-v12 agent simply keeps the Task 20332 behaviour of
	// refusing a harness it does not have, so the hub skips the attempt rather
	// than failing on it. See MinHarnessInstallVersion in installproto.go.
	//
	// v13 adds the project_result frame (see TypeProjectResult): after a
	// seeded workload exits, the device reads back what the run changed —
	// the tasks it finished or created, its steps, journal and cost rows — and
	// sends it for the hub to merge into its own copy of the project (Task
	// 20339). v10 carried the project out and nothing carried it back, so a run
	// could finish its task on a device while the dashboard, which renders the
	// hub's database, kept showing it pending — and the next start ran it
	// again. Gated on the *sending* side: an older hub has no case for the
	// frame and would answer it with a protocol error, so an agent sends it
	// only on a session that negotiated v13. See MinProjectResultVersion.
	//
	// v14 adds virtual executors (Task 20345). The hello carries the device's
	// USB inventory, whether it can install a host-side packet filter, and the
	// OCI runtimes its engine has registered; the start frame gains a Virtual
	// section naming the sub-executor, its IP firewall and the devices its
	// sandbox is given; and an inventory frame pair lets the hub re-read the
	// hardware without waiting for a reconnect. Gated on the *hub* side: a
	// pre-v14 agent ignores the Virtual section like any unknown key and would
	// start the sandbox unfiltered and without its hardware, so the hub refuses
	// such a dispatch instead. See MinVirtualExecutorVersion.
	//
	// v15 adds firewall rules stored in the hub (Task 20363): Spec.EgressRules,
	// the firewall the hub composed for one workload from the device's rule set
	// and the project's, and Spec.EgressBound, the device's rule set itself, so
	// the agent proves the containment before installing anything. Gated on the
	// hub side like v14, and for the same reason: an older agent ignores both
	// fields and would start the sandbox under the virtual executor's firewall
	// alone, or under no firewall at all. See MinEgressRulesVersion.
	//
	// v16 adds shipped branches (Task 20367): the hub streams a git bundle to
	// the device in branch_chunk frames ahead of a start frame whose workspace
	// carries a branch_bundle, and the device builds the tree from it — how a
	// feature, a branch of a repository on the hub, reaches a remote sandbox.
	// The hello gains branch_bundles. Gated on the hub side: an older agent
	// has no handler for the chunks and would ignore the workspace's branch,
	// running the harness on the feature's base without any of its work. See
	// MinBranchBundleVersion.
	//
	// v17 adds the secret_refresh frame pair (Task 20375): the hub replaces a
	// credential file it already delivered to a running workload — a GitHub App
	// installation token re-minted before GitHub's hour ran out — and the agent
	// rewrites it in place in the lease directory and acknowledges. Gated on the
	// hub side and degraded rather than refused: an older agent has no handler
	// for the frame, so the hub does not send it, keeps the dispatch, and
	// journals that the run's token lapses an hour after dispatch on that
	// device. See MinSecretRefreshVersion.
	//
	// v18 adds the start frame's egress_proxy route (Task 20378): the hub's
	// egress proxy as this workload reaches it, which the agent's sandbox
	// driver opens in the workload's firewall. No frame changes; the version
	// says the agent's drivers honour the field. Gated on the hub side: an
	// older agent ignores it and would install the firewall without the
	// proxy in it, so the hub issues no proxy session to a firewalled sandbox
	// on such a device and journals why. See MinEgressProxyVersion.
	//
	// v19 makes a revoke frame naming a grant exact (Task 20403): the agent
	// takes back that grant's files and variables and leaves the lease's other
	// grants where they are. No frame changes; grant_id was always on the
	// wire, but an older agent's vault remembered one grant per lease, so it
	// either took the whole lease back or answered "not held" while the
	// revoked grant's file stayed on the device. Gated on the hub side: to an
	// older agent the hub sends the revocation for the whole lease, and says
	// so. See MinGrantRevocationVersion.
	//
	// v20 adds disk limits (Task 20405): the agent's container driver holds a
	// workload to ResourceLimits.DiskMB by sampling its workspace, and reports
	// a workload it stopped at the limit with Status.Outcome "disk_limit" and
	// the measurement. No frame changes; the status frame carries the new
	// fields like any other. Gated on the hub side: an older agent's container
	// driver refuses any disk limit outright, so the hub routes no
	// disk-limited spec to it, and fills in no ceiling it would refuse. See
	// MinDiskLimitVersion.
	//
	// v21 makes the agent honour Spec.GitCA (Task 20409): the hub's own CA,
	// which a git proxy serving a certificate the hub issued
	// (executors.git_proxy.tls: auto) chains to. The agent's provisioning
	// fetch and write-back push trust it for the proxy's URL, and its inner
	// drivers write it into the payload's sandbox and name it with
	// http.<url>.sslCAInfo. No frame changes — the field rides inside the
	// Spec. Gated on the hub side: an older agent ignores it and its
	// workload's git would refuse the proxy's certificate, so the hub refuses
	// a dispatch that would talk to the proxy and names the upgrade, rather
	// than fall back to delivering the forge credential. See MinGitCAVersion.
	//
	// v22 adds the device channel (Task 20430, deviceproto.go): device_open,
	// device_opened, device_data and device_close, which carry a device
	// forwarder's stream from the hub to the agent; the start frame's
	// forwarded_devices, naming the channels its sandbox is given; and the
	// hello's forwarded_usb and forwarded_l2, saying whether the device can
	// attach each kind. The agent attaches a USB device through vhci_hcd with
	// a socketpair and an L2 segment through a TAP, with no listener, and
	// gives it to the sandbox. Gated on the hub side: an older agent would
	// ignore forwarded_devices and start the sandbox without the hardware, so
	// a dispatch whose project holds a forwarder binding is refused there and
	// names the upgrade. See MinForwardedDeviceVersion.
	//
	// v23 makes the agent honour Spec.GitCA.Node (Task 20435): its inner
	// drivers also name the hub's CA in NODE_EXTRA_CA_CERTS, so a harness on
	// Node.js — Claude Code — verifies the hub's model relay on the git
	// proxy's listener. No frame changes; the field rides inside the Spec.
	// Gated on the hub side: an older agent ignores it and the harness would
	// refuse the relay's certificate, so the hub relays no run to such a
	// device — the run gets its credential the way it did before the relay,
	// and its journal says why. See MinNodeCAVersion.
	//
	// v24 adds the denials frame (Task 20437, denialproto.go): the agent reads
	// its sandboxes' packet log — every deny path of their firewalls refuses
	// and logs to an NFLOG group — and reports each workload's refusals by
	// destination, port, protocol and rule, capped, every few seconds and once
	// more before its terminal status. The hello gains denial_log and
	// denial_log_issue. Gated on the sending side, like project_result: an
	// agent sends the frame only on a v24 session, and an older agent's
	// sandboxes are filtered exactly as strictly, only unreported — the hub
	// says so where their refusals would be shown. See MinDenialLogVersion.
	//
	// v25 lets Spec.GitCA.Node hold two CAs (Task 20438): while the hub
	// rotates its CA, a sandbox dispatched after the stage trusts both, and so
	// does the harness's Node.js. No frame changes; an older agent's
	// validation refuses a Node bundle of more than one certificate, so the
	// hub hands such an agent the active CA alone and records that the run
	// trusts only it — an activation then waits for the run, or names it. See
	// MinNodeCABundleVersion.
	//
	// v26 verifies a runtime's isolation claim (Task 20439, isolationproto.go).
	// The hello gains host_kernel, the device's own kernel as the agent reads
	// it, and a frame pair — isolation_probe and isolation_evidence — lets the
	// hub ask the device to run `cloop isolation-probe` in a sandbox under a
	// runtime it names and send back what the kernel serving it said. The hub
	// compares the two: a runtime named kata that is runc reads the device's
	// own boot ID. Gated on the hub side: an older agent has no handler and
	// would never answer, so the hub does not ask, and records the device's
	// claim as unverified with the upgrade named. See MinIsolationProbeVersion.
	//
	// v27 says the agent's cloop honours human review gates in a seeded plan
	// (Task 20477): an entry of kind human_gate holds the queue, the run stops
	// when it reaches one, and none is ever handed to the harness. No frame
	// changes; the kind rides in the seed's task rows. Gated on the hub side:
	// an older agent's cloop ignores the field it does not know and would run
	// the gate as one more task — and report it done, opening it without the
	// review it stands for — so the hub refuses to dispatch a plan holding a
	// pending gate to such a device and names the upgrade. See
	// MinHumanGateVersion.
	//
	// v28 adds ephemeral runners (Task 20482): an executor pool's runner
	// enrolls with a single-use runner token, takes one run and is retired.
	// The welcome gains ephemeral, telling the agent to keep its credential in
	// memory rather than on disk — it is good for one run — and the bye gains
	// retired, the hub's "your run is over, exit cleanly", which an ephemeral
	// agent answers by ending its process with success instead of reporting a
	// refusal. No frame changes. Gated on the hub side and degraded rather than
	// refused: an older agent ignores ephemeral and saves the credential, and
	// reads the retiring bye as a permanent refusal, so it exits all the same —
	// with an error — and the hub retires its executor either way. See
	// MinEphemeralVersion.
	//
	// v29 adds the capture frames (Task 20495, captureproto.go): capture_req,
	// capture_chunk, capture_result and capture_cancel. A project move whose
	// project runs on a device — or on a virtual executor of one, or on an
	// executor pool's runner with a persistent volume — asks the device's
	// agent for what the hub would capture from its own tree: the uncommitted
	// state on a hidden ref, one git bundle of the local branches and the
	// features' working copies, and a tar of the .cloop files a move delivers;
	// or, for the move's preflight, only what the working copy holds. The
	// agent reads only the working copies the request names, under its trees
	// root and through an os.Root, and streams the answer in capture_chunk
	// frames the hub assembles like write-back's: per-part caps the request
	// set, the executor's and the process's budget, nothing accepted late,
	// everything let go of on cancel, session end or revocation. Gated on the
	// hub side and refused, not degraded: an older agent would never answer,
	// and a move that went on without the device's working copy would lose
	// it, so the preflight blocks the move and names the upgrade. See
	// MinProjectCaptureVersion.
	//
	// v30 makes the agent honour Spec.ConfineToProject (Task 20500): a
	// workload it runs as a host process — no container, no virtual
	// executor — is kept by the host sandbox (Landlock, no_new_privs) to its
	// own project's directory beneath the agent's root, the home and caches
	// kept for that project, its own lease files and the system's read-only
	// directories, so a device serving several projects keeps them out of
	// each other's trees. Each project's directory beneath the root is the
	// project's own, 0700, one level deep; an empty work directory gets a
	// private one for the workload instead of the root. No frame changes; the
	// field rides inside the Spec. Gated on the hub side and refused, not
	// degraded: an older agent ignores the field and would run the workload
	// with every other project's tree in reach, so the hub refuses a host-mode
	// dispatch it asked to confine and names the upgrade, or the opt-out. See
	// MinProjectConfinementVersion.
	//
	// v31 makes the agent honour Spec.ReadOnly (Task 20501): before it starts
	// the payload it fetches, from the hub, a snapshot of each other project
	// the run may read — with the run's session token, from the URL the
	// entry names — unpacks it beneath its root where only it can write, and
	// gives it to the payload read-only: bound at /readonly/<slug> in a
	// container, granted read-only by the host sandbox to a confined host
	// process. No frame changes; the field rides inside the Spec. Gated on
	// the hub side by degrading: an older agent's sessions advertise no
	// read-only delivery, so the hub gives their runs no other project and
	// says so in the journal; a spec carrying some is refused. See
	// MinReadOnlyProjectsVersion.
	//
	// v32 lets a seeded run report its plan while it is still running (Task
	// 50): the agent sends project_result frames — the same frame, marked
	// interim — for as long as the workload lives, each carrying the plan as it
	// stands and nothing else. Until this version the plan a run *made*
	// existed only on the device until the run settled, so a project whose
	// tasks the run plans itself (pm mode, auto-evolve) showed the operator an
	// empty plan for the whole run, and a run whose executor was lost took its
	// plan with it. No new frame: the hub holds the newest report per handle as
	// it already held the final one, renders it over its own copy while the run
	// is live, and merges it if the run ends without a final report. Gated on
	// the agent side and degraded, not refused: an older hub has no handler for
	// an interim frame and would answer it with a protocol error, so an agent
	// only sends them on a session that negotiated v32. See
	// MinInterimProjectResultVersion.
	//
	// v33 makes the agent honour Spec.EgressTrust (Task 20541): for a run
	// whose project binds proxy-only credentials, the hub's egress proxy
	// session comes with its interception CA — name-constrained to the bound
	// https hosts — and the SSH relay's known_hosts line for the bound ssh
	// hosts. The agent's drivers write them, with the ssh_config that sends
	// OpenSSH through the relay, where the workload reads them (read-only at
	// executor.SandboxEgressDir in a container, a private directory beside a
	// host process) and set the variables naming them. No frame changes; the
	// field rides inside the Spec, public like Spec.GitCA. Gated on the hub
	// side and refused, not degraded: an older agent ignores the field, and
	// its run would reach the bound hosts with no credential presented and
	// fail in ways nothing names — or, worse, look like it worked — so the
	// hub refuses the dispatch and names the upgrade. See
	// MinEgressTrustVersion.
	//
	// v34 makes the agent prove it can drive a container engine before
	// advertising it. Until now AgentCapabilities.ContainerRuntimes was
	// `exec.LookPath` and nothing else, so a device whose own service unit
	// forbids user namespaces — which the installer's hardened unit does —
	// advertised the rootless podman it could not re-exec. The panel offered
	// that engine as a chip, an admin selected it, and every dispatch and every
	// isolation probe then failed with an error that blamed the image. The agent
	// now runs each engine it finds and reports the ones that answer, with
	// ContainerRuntimeIssues naming why each of the others was left out. No
	// frame changes: both fields ride in the hello's capabilities. Degraded,
	// not refused — an older agent simply reports the PATH answer it always
	// did, and the hub says the list is unprobed rather than inventing a
	// problem. See MinContainerEngineProbeVersion.
	//
	// v35 says the agent's cloop reaches OpenRouter through the hub's model
	// relay (Task 20550): an OpenRouter run on the device is given the relay's
	// address and a session token in the provider's relay variables, and never
	// the person's key. An older agent's cloop either has no openrouter
	// provider or reads only a key, which the run is never given, so it would
	// fail on a missing key in a transcript that blames the project. No frame
	// changes; the hub refuses such a dispatch and names the upgrade. See
	// MinOpenRouterRelayVersion.
	ProtocolVersion = 35
	// MinProtocolVersion is the oldest version this build still accepts.
	MinProtocolVersion = 1
	// MinRevocationVersion is the first version whose agents understand the
	// revoke frame. A v1 agent connects and runs work perfectly well; it just
	// cannot be trusted with material that must be revocable, so the hub
	// refuses to place such a workload there (see Executor.Start).
	//
	// This is a placement rule, not a connectivity rule. Refusing the *device*
	// would strand a fleet mid-upgrade over a capability most of its work does
	// not need; refusing the *workload that depends on it* fails exactly the
	// runs whose guarantee could not be met, and names the reason.
	MinRevocationVersion = 2
	// MinWorkspaceVersion is the first version whose agents provision a git
	// workspace before launching the harness.
	//
	// It is a placement rule for the same reason MinRevocationVersion is, with
	// a sharper edge: an older agent does not *reject* the credential field, it
	// ignores it. It would answer the start frame cheerfully, run the harness
	// in the empty directory it created, and produce a transcript that looks
	// like a working run operating on no code at all — which is the precise
	// failure the workspace contract exists to remove. So the hub refuses to
	// dispatch such a workload rather than trusting the device to complain.
	MinWorkspaceVersion = 3
	// MinWriteBackVersion is the first version whose agents return the work
	// product after a task finishes.
	//
	// A placement rule again, and for the sharpest version of the same reason.
	// An older agent ignores Spec.WriteBack exactly as it would ignore any
	// unknown field: it runs the harness, streams a transcript describing the
	// files it edited, reports success — and then the device's tree, the only
	// copy of that work, stays on the device. The run is indistinguishable from
	// one that delivered. So the hub refuses to dispatch a workload that asks
	// for a write-back to a device that cannot make one, rather than
	// discovering the loss after the work is gone.
	MinWriteBackVersion = 4
	// MinResumeTerminateVersion is the first version whose agents understand an
	// explicit refusal in ResumeAck.Action.
	//
	// Unlike the three floors above this one is *not* a placement rule, because
	// there is nothing to refuse to place: it governs what the hub may say to an
	// agent that is already connected and already running work. An older agent
	// does not reject an unknown Action, it ignores it — and then reads the
	// handle's mere presence in ResumeAccepted as "keep streaming", which for a
	// handle the hub has forgotten means chunks the hub answers with
	// CodeUnknownHandle forever. So the hub omits refusals entirely below this
	// version, which reproduces the pre-v5 wire exactly: the agent sees the
	// handle missing from the list and abandons it, which is what it did before.
	//
	// The leak that behaviour causes is fixed on the *device* rather than here
	// (see the agent's applyResume): an upgraded agent kills an abandoned
	// workload whatever the hub's version, so the fix reaches a fleet through
	// the half that can actually stop a process.
	MinResumeTerminateVersion = 5
	// MinSecretFilesVersion is the first version whose agents receive a secret
	// lease's credential files and place them where the workload will look.
	//
	// A placement rule, like MinWorkspaceVersion and for the same shape of
	// reason: an older agent does not reject StartPayload.SecretFiles, it
	// ignores it. It would answer the start cheerfully and run the harness with
	// an environment naming GIT_CONFIG_GLOBAL, KUBECONFIG and CLOOP_LEASE_DIR
	// under a directory nothing ever created — and a repository-scoped
	// github_pat, whose entire enforcement *is* those files, would arrive with
	// no token at all. git then fails to authenticate for a reason nothing in
	// the transcript names.
	//
	// So the hub refuses the *workload*, not the device. A v5 agent still
	// connects and still runs everything that needs no credential files;
	// stranding a fleet mid-upgrade over a capability most work does not use
	// would be a worse failure than the one being prevented.
	MinSecretFilesVersion = 6
	// MinSandboxModeVersion is the first version whose agents read
	// StartPayload.Sandbox and choose a driver from it.
	//
	// A placement rule, like the two above, and the one whose failure mode is
	// least visible. An older agent handed a container mode does not error: it
	// ignores a JSON key it does not know and runs the harness as a host
	// process, reporting success. Nothing in the transcript says the boundary
	// the admin configured was never applied — which is precisely why this has
	// to be checked before dispatch rather than discovered afterwards.
	//
	// Only container mode is gated. Host and unset are what a pre-v8 agent does
	// anyway, so sending them to one is not a downgrade; refusing those would
	// strand a fleet mid-upgrade for no gain.
	MinSandboxModeVersion = 8
	// MinVirtualizationProbeVersion is the first version whose agents report
	// whether the device can start a VM (AgentCapabilities.Virtualization).
	//
	// This one is a rule about *silence*, which makes it the inverse of the
	// floors above. They ask "may the hub send this?"; this asks "may the hub
	// believe a field the agent never set?". A pre-v9 agent omits
	// Virtualization, and the zero value of a bool is false — so reading the
	// field unconditionally would demote every already-deployed Kata device to
	// "cannot virtualize" the moment this build ships, refusing placements that
	// work today. That is the stranding MinProtocolVersion's comment warns
	// about, arriving through a default rather than a version bump.
	//
	// So absence means "unknown", not "no": below this version the hub keeps
	// trusting the configured runtime name exactly as v8 did, and only a device
	// that *did* answer can contradict it. An operator upgrading the agent is
	// what turns the guess into a fact.
	MinVirtualizationProbeVersion = 9
	// MinContainerEngineProbeVersion is the first version whose agents prove
	// a container engine works before advertising it, and report why an
	// installed engine does not.
	//
	// Read by the panel and nothing else: below it, ContainerRuntimes is the
	// PATH answer and an empty ContainerRuntimeIssues means "not probed"
	// rather than "nothing wrong", so the advice an admin is given has to
	// differ. Placement is unchanged — an engine list is still an engine
	// list, and a device whose list is now correctly empty is refused by the
	// rule that was always there.
	MinContainerEngineProbeVersion = 34
	// MinProjectSeedVersion is the first version whose agents place the hub's
	// project state into the workspace before starting the harness.
	//
	// A placement rule, like MinSecretFilesVersion, and its failure is loud but
	// aimed at the wrong thing — which is worse than quiet. A pre-v10 agent
	// ignores the field, provisions a correct tree, and the harness exits
	// immediately with "no cloop project found (run 'cloop init' first)". An
	// operator reading that goes to look at the project, which is intact, and
	// has no reason to suspect the device.
	//
	// The workload is refused, not the device, for the reason given at
	// MinSecretFilesVersion: a v9 agent still runs everything that needs no
	// seed, and every executor that shares the hub's filesystem needs none.
	MinProjectSeedVersion = 10
	// MinProjectResultVersion is the first version whose agents send a seeded
	// run's changes back in a project_result frame (Task 20339).
	//
	// Not a placement rule, and deliberately so. An older agent runs a seeded
	// project correctly; what it cannot do is report the outcome, and refusing
	// it placement would turn "the dashboard is stale after a remote run" into
	// "remote runs are impossible until every device upgrades". The hub instead
	// records, on the project's journal, that the executor is too old to say
	// how the run went, and names the upgrade. The rule that *is* enforced runs
	// the other way: an agent must not send the frame to a hub below this
	// version, which has no handler for it.
	MinProjectResultVersion = 13
	// MinInterimProjectResultVersion is the first version whose hubs accept a
	// project_result frame marked interim — a seeded run's plan sent back while
	// the run is still going (Task 50).
	//
	// The rule runs the same way as MinProjectResultVersion's: an agent must
	// not send the frame to a hub below this version. Such a hub refuses any
	// project_result for a handle it has not seen finish, and answers with a
	// protocol error; an agent speaking to one sends none, and the run's plan
	// appears when the run settles, as before.
	MinInterimProjectResultVersion = 32
	// MinVirtualExecutorVersion is the first version whose agents honour
	// StartPayload.Virtual — a sub-executor's firewall and device list — and
	// report the inventory those are chosen from (Task 20345).
	//
	// A placement rule, and one with the quietest failure of any here. An
	// older agent handed a Virtual section ignores it and starts the sandbox
	// from the plain Sandbox settings: same engine, same runtime, a working
	// run — with no firewall on its bridge and none of the hardware it was
	// configured with. So the hub refuses to send one, and only a virtual
	// executor that asks for a firewall or a device needs it: one that only
	// picks an engine and a runtime is fully described by Sandbox, which v8
	// agents already obey.
	MinVirtualExecutorVersion = 14
	// MinEgressRulesVersion is the first version whose agents install
	// Spec.EgressRules and check them against Spec.EgressBound (Task 20363).
	//
	// Required for every dispatch that carries either field, including one
	// whose rules reach nothing: the agent's own containment check is the
	// authoritative one, and an agent that cannot make it is not handed rules it
	// would silently drop.
	MinEgressRulesVersion = 15
)

// SupportsEgressRules reports whether an agent speaking this protocol version
// installs a workload's firewall rules and proves them against the device's.
func SupportsEgressRules(version int) bool { return version >= MinEgressRulesVersion }

// MinBranchBundleVersion is the first version whose agents receive a shipped
// branch: branch_chunk frames ahead of the start, and a tree built from them.
//
// A placement rule like MinWorkspaceVersion, and for the reason stated at
// ProtocolVersion: an older agent would not fail on the workspace's branch, it
// would ignore it and start the harness on the base commit.
const MinBranchBundleVersion = 16

// SupportsBranchBundle reports whether an agent speaking this protocol version
// can receive a shipped branch.
func SupportsBranchBundle(version int) bool { return version >= MinBranchBundleVersion }

// MinEgressProxyVersion is the first version whose agents open the hub's
// egress proxy in a workload's firewall from the route its Spec carries.
//
// A placement rule for the firewalled case only: a sandbox with no firewall
// reaches the proxy over its ordinary route whatever its agent speaks, so an
// older device is refused a proxy session only where its firewall would drop
// the proxy.
const MinEgressProxyVersion = 18

// SupportsEgressProxy reports whether an agent speaking this protocol version
// opens a workload's egress proxy route in its firewall.
func SupportsEgressProxy(version int) bool { return version >= MinEgressProxyVersion }

// MinGrantRevocationVersion is the first version whose agents take back
// exactly the grant a revoke frame names.
//
// Not a placement rule. An older agent still honours the frame for the whole
// lease, which is what the hub sends it instead: taking back more than the
// revoked grant costs the run credentials it was still entitled to until its
// next dispatch, where sending the narrowed frame could leave the revoked one
// on the device.
const MinGrantRevocationVersion = 19

// SupportsGrantRevocation reports whether an agent speaking this protocol
// version takes back exactly the grant a revoke frame names.
func SupportsGrantRevocation(version int) bool { return version >= MinGrantRevocationVersion }

// MinDiskLimitVersion is the first version whose agents hold a container
// workload to ResourceLimits.DiskMB (Task 20405).
//
// A placement rule, and not for the usual reason. An older agent does not
// ignore the field — its container driver refuses any disk limit with "disk
// quotas need a storage driver that supports them" — so the failure is loud,
// but it is a refused run on a device that is otherwise fine, from a limit the
// hub put there. So below this version the hub advertises no disk enforcement
// for the device, placement refuses a spec that states one, and a disk ceiling
// is reported as unenforced there rather than filled in for the device to turn
// down.
const MinDiskLimitVersion = 20

// SupportsDiskLimit reports whether an agent speaking this protocol version
// holds a container workload to a disk limit.
func SupportsDiskLimit(version int) bool { return version >= MinDiskLimitVersion }

// MinGitCAVersion is the first version whose agents make a workload's git —
// and their own provisioning and write-back git — trust Spec.GitCA for the
// URLs it names (Task 20409).
//
// A placement rule for the workloads that would talk to the hub's git proxy
// only: one whose lease rewrites GitHub to the proxy, or whose workspace is
// fetched through it. Every other workload is dispatched to an older device
// exactly as before, without the CA.
const MinGitCAVersion = 21

// SupportsGitCA reports whether an agent speaking this protocol version
// honours Spec.GitCA.
func SupportsGitCA(version int) bool { return version >= MinGitCAVersion }

// MinNodeCAVersion is the first protocol whose agents hand the hub's CA to a
// harness on Node.js (Spec.GitCA.Node, Task 20435), which a run relayed
// through the hub's model relay on the git proxy's listener needs. A run on
// an older device is not relayed: it keeps the credential delivery it had.
const MinNodeCAVersion = 23

// SupportsNodeCA reports whether an agent speaking this protocol version
// honours Spec.GitCA.Node.
func SupportsNodeCA(version int) bool { return version >= MinNodeCAVersion }

// MinNodeCABundleVersion is the first protocol whose agents accept a bundle
// for Node.js holding two CAs: the hub's, and during a rotation of it the one
// replacing it or the one it replaced (Task 20438).
const MinNodeCABundleVersion = 25

// SupportsNodeCABundle reports whether an agent speaking this protocol version
// accepts a Node bundle of more than one CA.
func SupportsNodeCABundle(version int) bool { return version >= MinNodeCABundleVersion }

// MinHumanGateVersion is the first protocol whose agents run a seeded plan
// holding human review gates as gates (Task 20477): they stop at one and never
// hand it to the harness. An older agent runs it as a task.
const MinHumanGateVersion = 27

// SupportsHumanGates reports whether an agent speaking this protocol version
// honours the human review gates in a seeded plan.
func SupportsHumanGates(version int) bool { return version >= MinHumanGateVersion }

// MinEphemeralVersion is the first protocol whose agents know they may be an
// executor pool's ephemeral runner (Task 20482): told so in the welcome, they
// keep the credential in memory, and a bye marked retired ends them cleanly.
const MinEphemeralVersion = 28

// SupportsEphemeral reports whether an agent speaking this protocol version
// honours the welcome's ephemeral flag and the bye's retired flag.
func SupportsEphemeral(version int) bool { return version >= MinEphemeralVersion }

// MinProjectConfinementVersion is the first protocol whose agents keep a
// host-process workload to its own project when the hub asks
// (Spec.ConfineToProject, Task 20500). An older agent ignores the field.
const MinProjectConfinementVersion = 30

// SupportsProjectConfinement reports whether an agent speaking this protocol
// version honours Spec.ConfineToProject.
func SupportsProjectConfinement(version int) bool { return version >= MinProjectConfinementVersion }

// MinEgressTrustVersion is the first protocol whose agents place the egress
// proxy's trust for a workload (Spec.EgressTrust, Task 20541). An older agent
// ignores the field.
const MinEgressTrustVersion = 33

// SupportsEgressTrust reports whether an agent speaking this protocol version
// honours Spec.EgressTrust.
func SupportsEgressTrust(version int) bool { return version >= MinEgressTrustVersion }

// MinOpenRouterRelayVersion is the first protocol whose agents' cloop reaches
// OpenRouter through the hub's model relay (Task 20550). A placement rule for
// OpenRouter runs only: the hub refuses one for an older device, which would
// otherwise start a run that fails for want of a key it is never given.
const MinOpenRouterRelayVersion = 35

// SupportsOpenRouterRelay reports whether an agent speaking this protocol
// version runs an OpenRouter run through the hub's model relay.
func SupportsOpenRouterRelay(version int) bool { return version >= MinOpenRouterRelayVersion }

// MinReadOnlyProjectsVersion is the first protocol whose agents place the
// other projects a run may read (Spec.ReadOnly, Task 20501). An older agent
// ignores the field.
const MinReadOnlyProjectsVersion = 31

// SupportsReadOnlyProjects reports whether an agent speaking this protocol
// version honours Spec.ReadOnly.
func SupportsReadOnlyProjects(version int) bool { return version >= MinReadOnlyProjectsVersion }

// MinHostSandboxReportVersion is the first protocol whose agents report
// whether they can build the host sandbox a confinement is made of
// (AgentCapabilities.HostSandbox). It is MinReadOnlyProjectsVersion because
// the field arrived with Spec.ReadOnly, in the same release.
//
// Below it, a false flag means "this agent never said", not "this device
// cannot" — so a dispatch is not refused on it (Task 49).
const MinHostSandboxReportVersion = MinReadOnlyProjectsVersion

// ReportsHostSandbox reports whether an agent speaking this protocol version
// says whether it can build the host sandbox.
func ReportsHostSandbox(version int) bool { return version >= MinHostSandboxReportVersion }

// SupportsRevocation reports whether an agent speaking this protocol version
// honours the revoke frame.
func SupportsRevocation(version int) bool { return version >= MinRevocationVersion }

// SupportsWorkspaceProvisioning reports whether an agent speaking this protocol
// version materialises a git workspace before starting the harness.
func SupportsWorkspaceProvisioning(version int) bool { return version >= MinWorkspaceVersion }

// SupportsWriteBack reports whether an agent speaking this protocol version
// returns the work product after a task finishes.
func SupportsWriteBack(version int) bool { return version >= MinWriteBackVersion }

// SupportsResumeTerminate reports whether an agent speaking this protocol
// version acts on an explicit ResumeAck.Action rather than reading only
// membership of Welcome.ResumeAccepted.
func SupportsResumeTerminate(version int) bool { return version >= MinResumeTerminateVersion }

// SupportsSecretFiles reports whether an agent speaking this protocol version
// receives a lease's credential file contents and places them for the workload.
func SupportsSecretFiles(version int) bool { return version >= MinSecretFilesVersion }

// SupportsProjectSeed reports whether an agent speaking this protocol version
// places the hub's `.cloop/` project state into the workspace it provisioned.
func SupportsProjectSeed(version int) bool { return version >= MinProjectSeedVersion }

// SupportsProjectResult reports whether a session at this protocol version can
// carry a seeded run's changes back in a project_result frame.
func SupportsProjectResult(version int) bool { return version >= MinProjectResultVersion }

// SupportsInterimProjectResult reports whether a session at this protocol
// version accepts a seeded run's plan while the run is still running. See
// MinInterimProjectResultVersion.
func SupportsInterimProjectResult(version int) bool {
	return version >= MinInterimProjectResultVersion
}

// SupportsVirtualExecutor reports whether an agent speaking this protocol
// version applies StartPayload.Virtual and reports its hardware inventory.
func SupportsVirtualExecutor(version int) bool { return version >= MinVirtualExecutorVersion }

// SupportsSandboxMode reports whether an agent speaking this protocol version
// reads StartPayload.Sandbox and selects its driver from it, rather than always
// running the payload as a host process.
func SupportsSandboxMode(version int) bool { return version >= MinSandboxModeVersion }

// ProbesContainerEngines reports whether an agent speaking this protocol
// version proved its container engines before advertising them.
func ProbesContainerEngines(version int) bool {
	return version >= MinContainerEngineProbeVersion
}

// SupportsVirtualizationProbe reports whether an agent speaking this protocol
// version answers AgentCapabilities.Virtualization, and therefore whether a
// false in that field means "this device cannot start a VM" rather than "this
// agent is too old to have been asked".
func SupportsVirtualizationProbe(version int) bool {
	return version >= MinVirtualizationProbeVersion
}

// agentKVMDevice is the device an agent probes for AgentCapabilities.
// Virtualization, named here only so hub-side messages can quote it. The
// authoritative constant is agent.KVMDevice; this package cannot import it,
// because the agent imports this one.
const agentKVMDevice = "/dev/kvm"

// Timing constants. These are protocol-level agreements, not tunables: both
// sides must derive their timeouts from the same numbers or a healthy agent
// gets reaped as dead.
const (
	// HeartbeatInterval is the nominal gap between agent heartbeats. The
	// agent applies jitter (see JitterFraction) so that a fleet reconnecting
	// after a control-plane restart does not resynchronise into a thundering
	// herd that beats in lockstep forever after.
	HeartbeatInterval = 15 * time.Second

	// MissedHeartbeatLimit is how many consecutive intervals may elapse with
	// no traffic before the control plane declares the agent unreachable.
	// Three is chosen so a single dropped packet or a brief radio outage on
	// an LTE edge device does not evict a working executor.
	MissedHeartbeatLimit = 3

	// JitterFraction is the maximum proportional deviation applied to the
	// heartbeat interval and to reconnect backoff, matching the ±25% jitter
	// pkg/provider/retry.go uses for provider calls.
	JitterFraction = 0.25

	// WriteTimeout bounds a single frame write. A wedged TCP connection that
	// never drains must not block the control plane's dispatch goroutine
	// forever; exceeding this closes the session and the agent reconnects.
	WriteTimeout = 20 * time.Second
)

// HeartbeatDeadline is how long the control plane waits for traffic from an
// agent before marking it unreachable. It is derived from the protocol
// constants rather than written as a literal so the two can never drift.
func HeartbeatDeadline() time.Duration {
	return HeartbeatInterval * MissedHeartbeatLimit
}

// MaxFrameBytes bounds a single decoded frame. This ceiling exists so a
// malicious or malfunctioning agent cannot make the control plane allocate
// unboundedly from a single read.
//
// Two frames are large enough to need their own bound underneath this one: a
// log chunk, capped at MaxLogChunkBytes, and — since v6 — a start frame
// carrying credential files, capped at MaxSecretFilesBytes. Everything else is
// small.
const MaxFrameBytes = 1 << 20 // 1 MiB

// MaxSecretFilesBytes bounds the total plaintext one start frame may carry in
// StartPayload.SecretFiles.
//
// Before v6 a start frame was small and bounded by the Spec alone; now it can
// carry file contents, so it is the one frame that could plausibly approach
// MaxFrameBytes. The ceiling is set well below it because JSON encodes []byte
// as base64: 512 KiB of plaintext is ~683 KiB on the wire, which still leaves
// room for the Spec, the workspace credential and the envelope.
//
// It is checked on both sides and it is not the same check as MaxFrameBytes.
// Hitting the frame limit produces "payload 1103241 bytes exceeds 1048576",
// which tells an operator nothing about which lease is too big; hitting this
// one names the credential files. And enforcing it on the sending side means
// the hub refuses a lease it could never deliver instead of dispatching a frame
// the device will drop.
//
// executor.MaxSecretFileBytes (256 KiB) bounds one file; this bounds the set,
// which is the quantity a frame actually has to carry.
const MaxSecretFilesBytes = 512 << 10 // 512 KiB

// MaxLogChunkBytes is the largest amount of workload output an agent puts in
// one log_chunk frame. Output beyond this is split across frames; it is never
// accumulated waiting for a newline, because a harness that prints a progress
// bar with no trailing newline still has to reach the live log panel.
const MaxLogChunkBytes = 32 << 10 // 32 KiB

// FrameType discriminates the payload. Values are strings rather than integers
// so that a packet capture or a debug log is readable without a decoder ring.
type FrameType string

const (
	// TypeHello (agent → control plane) opens a session: protocol version,
	// agent identity, advertised capabilities, and any handles the agent is
	// still running from a previous connection.
	TypeHello FrameType = "hello"
	// TypeWelcome (control plane → agent) accepts a session and states the
	// negotiated version and heartbeat interval.
	TypeWelcome FrameType = "welcome"

	// TypeHeartbeat (agent → control plane) proves liveness and reports
	// which handles the agent still considers running.
	TypeHeartbeat FrameType = "heartbeat"
	// TypeHeartbeatAck (control plane → agent) confirms receipt. An agent
	// that stops seeing acks knows the path is broken in the return
	// direction, which a send-only heartbeat could not detect.
	TypeHeartbeatAck FrameType = "heartbeat_ack"

	// TypeStart (control plane → agent) dispatches a workload.
	TypeStart FrameType = "start"
	// TypeStarted (agent → control plane) answers a start with the handle or
	// the reason it could not run.
	TypeStarted FrameType = "started"

	// TypeSignal (control plane → agent) asks the agent to signal a handle.
	TypeSignal FrameType = "signal"

	// TypeLogChunk (agent → control plane) carries workload output with the
	// byte offset it starts at, which is what makes resume possible.
	TypeLogChunk FrameType = "log_chunk"
	// TypeLogAck (control plane → agent) reports the highest contiguous byte
	// offset durably received, releasing the agent's retained buffer.
	TypeLogAck FrameType = "log_ack"

	// TypeStatusReq (control plane → agent) requests a status refresh.
	TypeStatusReq FrameType = "status_req"
	// TypeStatus (agent → control plane) reports a handle's state; sent both
	// on request and unsolicited when a workload terminates.
	TypeStatus FrameType = "status"

	// TypeResultChunk (agent → control plane) carries a slice of the git
	// bundle holding a finished task's work product, with the byte offset it
	// starts at. Added in protocol v4.
	//
	// It is a separate frame from TypeLogChunk rather than a stream flag on it
	// because the two have opposite requirements. Log output is lossy on
	// purpose — a subscriber that falls behind has chunks dropped so the
	// workload is never blocked — while a bundle with a hole in it is not a
	// smaller bundle, it is not a bundle. So this one is offset-checked,
	// size-capped and digest-verified end to end, and a gap fails the
	// write-back instead of being tolerated.
	TypeResultChunk FrameType = "result_chunk"
	// TypeResult (agent → control plane) closes a write-back: the branch, the
	// commit SHA, the bundle's length and digest, or the reason there is
	// nothing to send. Added in protocol v4.
	//
	// It is what the hub waits for — chunk delivery alone can never signal
	// completeness, since "no more chunks" and "the link dropped" look
	// identical from the receiving end.
	//
	// The frame order for a finished workload is fixed and load-bearing:
	// result chunks, then this frame, then the terminal TypeStatus. The status
	// frame is what closes the log stream, and executor.Run reads Status the
	// instant that stream closes — so a write-back arriving after it would be
	// recorded on a handle whose consumer had already returned. Sending it
	// before means the ordering is a property of the agent's control flow
	// rather than of a flag both sides have to agree about.
	TypeResult FrameType = "result"

	// TypeProjectResult (agent → control plane) carries what a seeded run
	// changed in its project — tasks finished or created, steps, journal
	// events, cost rows — or the device's reason for having nothing to send.
	// Added in protocol v13, and sent only on a v13 session.
	//
	// It travels in the same slot as the write-back and for the same reason:
	// after the workload has exited, so the database it read is final, and
	// before the terminal TypeStatus, because that frame closes the hub's log
	// stream and the hub settles the run the moment the stream closes. A
	// result arriving later would land on a run the hub had already recorded
	// as having changed nothing.
	//
	// One frame rather than chunks: the document holds only what the run
	// changed, and the device shrinks it to fit (dropping step output first)
	// rather than splitting it. See executor.MaxProjectResultBytes.
	TypeProjectResult FrameType = "project_result"

	// TypeBranchChunk (control plane → agent) carries a slice of the git
	// bundle a start frame's workspace names in branch_bundle, with the byte
	// offset it starts at. Added in protocol v16 (Task 20367).
	//
	// All of a bundle's chunks are written before its start frame, on the same
	// connection, so they have all arrived by the time the device handles the
	// start; the start then names the bundle's size and digest, and the device
	// refuses to build the tree from anything else. Like a result chunk it is
	// offset-checked and bounded, because a bundle with a hole in it is not a
	// smaller bundle.
	TypeBranchChunk FrameType = "branch_chunk"

	// TypeRevoke (control plane → agent) takes one secret lease back from a
	// running task. Added in protocol v2.
	TypeRevoke FrameType = "revoke"
	// TypeRevoked (agent → control plane) acknowledges a revoke, reporting
	// what was actually scrubbed. The ack is what lets the UI distinguish
	// "revoked" from "revoke pending" from "unreachable" — a fire-and-forget
	// revoke could only ever claim the first.
	TypeRevoked FrameType = "revoked"

	// TypeBye (either direction) announces an orderly shutdown, so the peer
	// can distinguish a planned disconnect from a dropped link.
	TypeBye FrameType = "bye"
	// TypeError (either direction) reports a request-scoped failure without
	// tearing down the session.
	TypeError FrameType = "error"
)

// Frame is the envelope for every message in both directions.
type Frame struct {
	// V is the protocol version of this frame.
	V int `json:"v"`
	// Type discriminates Payload.
	Type FrameType `json:"type"`
	// ID correlates a response with its request. Empty for unsolicited
	// frames such as log chunks and terminal status reports.
	ID string `json:"id,omitempty"`
	// Handle scopes the frame to one workload. Empty for session-level
	// frames (hello, welcome, heartbeat, bye).
	Handle string `json:"handle,omitempty"`
	// Payload is the type-specific body, decoded by the Decode* helpers.
	Payload json.RawMessage `json:"payload,omitempty"`
}

// NewFrame builds a frame of the current protocol version with payload
// marshalled. A payload that cannot be marshalled is a programming error in
// the caller, so it is returned rather than silently dropped.
func NewFrame(t FrameType, id, handle string, payload any) (Frame, error) {
	return NewFrameAt(ProtocolVersion, t, id, handle, payload)
}

// NewFrameAt builds a frame stamped with an explicit protocol version.
//
// Once a session has negotiated a version, every frame it sends must carry
// that version and not this build's maximum. The receiver validates the
// envelope version against its own supported range, so a v2 control plane
// that stamped v2 onto a frame for a v1 agent would have every frame
// rejected as out of range — the negotiation would be decorative. Versions
// above the negotiated one are clamped rather than trusted, so a caller
// cannot accidentally widen a session past what the peer agreed to.
func NewFrameAt(version int, t FrameType, id, handle string, payload any) (Frame, error) {
	if version < MinProtocolVersion || version > ProtocolVersion {
		version = ProtocolVersion
	}
	f := Frame{V: version, Type: t, ID: id, Handle: handle}
	if payload == nil {
		return f, nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Frame{}, fmt.Errorf("remote: marshal %s payload: %w", t, err)
	}
	f.Payload = raw
	return f, nil
}

// String renders a frame for a diagnostic, without its payload.
//
// The omission is the point. Since protocol v3 a start frame's payload carries
// the brokered credential for a workspace fetch (see
// StartPayload.WorkspaceCredential), and since v6 the plaintext of the lease's
// credential files as well (StartPayload.SecretFiles) — so a single `%v` on a
// Frame in some future log line would write live tokens into the control
// plane's log and, on the device, into the agent's. What identifies a frame is
// its type, its correlation ID, its handle and its size; none of those is a
// secret, and nothing else belongs in a log line anyway.
func (f Frame) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "frame v%d %s", f.V, f.Type)
	if f.ID != "" {
		b.WriteString(" id=" + f.ID)
	}
	if f.Handle != "" {
		b.WriteString(" handle=" + f.Handle)
	}
	fmt.Fprintf(&b, " payload=%dB", len(f.Payload))
	return b.String()
}

// Validate checks envelope-level invariants that every receiver needs, so
// neither side has to re-derive them.
func (f Frame) Validate() error {
	if f.V < MinProtocolVersion || f.V > ProtocolVersion {
		return fmt.Errorf("%w: frame version %d not in [%d,%d]",
			ErrProtocol, f.V, MinProtocolVersion, ProtocolVersion)
	}
	if strings.TrimSpace(string(f.Type)) == "" {
		return fmt.Errorf("%w: frame has no type", ErrProtocol)
	}
	if len(f.Payload) > MaxFrameBytes {
		return fmt.Errorf("%w: payload %d bytes exceeds %d", ErrProtocol, len(f.Payload), MaxFrameBytes)
	}
	// Handle-scoped frames are meaningless without one; catching it here
	// turns a confusing downstream "unknown handle \"\"" into a protocol
	// error naming the frame that was malformed.
	switch f.Type {
	case TypeStart, TypeStarted, TypeSignal, TypeLogChunk, TypeLogAck, TypeStatus, TypeStatusReq,
		TypeProjectResult:
		if strings.TrimSpace(f.Handle) == "" {
			return fmt.Errorf("%w: %s frame has no handle", ErrProtocol, f.Type)
		}
	}
	return nil
}

// decodePayload unmarshals f.Payload into dst.
func decodePayload(f Frame, dst any) error {
	if len(f.Payload) == 0 {
		return fmt.Errorf("%w: %s frame has empty payload", ErrProtocol, f.Type)
	}
	if err := json.Unmarshal(f.Payload, dst); err != nil {
		return fmt.Errorf("%w: decode %s payload: %v", ErrProtocol, f.Type, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Payloads
// ---------------------------------------------------------------------------

// HelloPayload opens a session.
type HelloPayload struct {
	// ProtocolVersion is the newest version the agent speaks. The control
	// plane replies with the version actually negotiated.
	ProtocolVersion int `json:"protocol_version"`
	// AgentID is the identity the credential was issued to. It is checked
	// against the authenticated identity, never trusted on its own — a frame
	// claiming to be another agent is a session-fatal error.
	AgentID string `json:"agent_id"`
	// Name is the operator-facing label chosen at enrollment.
	Name string `json:"name,omitempty"`
	// AgentVersion is the cloop build running on the device, for diagnosing
	// version-skew problems from the control plane.
	AgentVersion string `json:"agent_version,omitempty"`
	// Capabilities is what this device can run; the scheduler matches on it.
	Capabilities AgentCapabilities `json:"capabilities"`
	// Resume lists workloads still running from a previous connection,
	// with the offset each one's log stream reached. A reconnecting agent
	// uses this to hand the control plane back its in-flight work instead of
	// orphaning it.
	Resume []ResumeHandle `json:"resume,omitempty"`
}

// ResumeHandle re-attaches one surviving workload after a reconnect.
type ResumeHandle struct {
	HandleID  string    `json:"handle_id"`
	StartedAt time.Time `json:"started_at"`
	// LogOffset is the total number of output bytes the agent has produced
	// for this handle so far. The control plane compares it against what it
	// received and asks for the gap.
	LogOffset int64 `json:"log_offset"`
}

// AgentCapabilities describes the device, so the control plane can decide
// whether a workload belongs here. It is a superset of executor.Capabilities:
// the extra fields (CPU count, memory, container runtimes, harnesses) are what
// a scheduler needs and an in-process driver never had to report.
type AgentCapabilities struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
	// CPUs is the number of logical cores visible to the agent.
	CPUs int `json:"cpus,omitempty"`
	// MemoryMB is total system memory in megabytes; 0 when undetectable.
	MemoryMB int `json:"memory_mb,omitempty"`
	// ContainerRuntimes lists the container engines this device can actually
	// drive, so the control plane can route container workloads to a device
	// that can honour them.
	//
	// "Can drive" and not "is installed": an agent with host probes runs each
	// engine it finds on PATH before advertising it, for the reason
	// Virtualization is probed rather than inferred. The agent's own service
	// unit is the common reason the two answers differ — the installer's
	// hardened unit denies user namespaces, so a rootless podman on PATH
	// cannot re-exec itself at all — and a device that advertised such an
	// engine had its container mode selected from the panel's own chips and
	// then failed every dispatch. ContainerRuntimeIssues says why each
	// installed engine was left out.
	ContainerRuntimes []string `json:"container_runtimes,omitempty"`
	// ContainerRuntimeIssues maps an engine found on PATH that the agent
	// cannot drive to the reason, as the engine itself reported it, with the
	// remedy named where the shape of the failure identifies one. Keyed by
	// engine name so a panel can put the reason beside the engine it is
	// about.
	//
	// It is the pair to ContainerRuntimes in the way PacketFilterIssue is the
	// pair to PacketFilter: without it, "no container engine" and "two
	// container engines neither of which answers" are the same card. Absent
	// below v34 and from an agent without host probes, which is read as "no
	// engine has a known problem".
	ContainerRuntimeIssues map[string]string `json:"container_runtime_issues,omitempty"`
	// Harnesses lists agent CLIs found on PATH ("claude", "codex", ...). A
	// device without the harness a project needs should not be sent its work.
	Harnesses []string `json:"harnesses,omitempty"`
	// WorkDirRoot is the directory the agent confines every workload to.
	// Reported so an operator can see the sandbox boundary from the UI.
	WorkDirRoot string `json:"workdir_root,omitempty"`
	// WorkspaceProvisioning reports that this device can materialise a git
	// workspace itself — it has git on PATH and a build that knows how to use
	// it. Advertised rather than assumed because the failure it prevents is
	// silent: a device without git would answer the start frame and run the
	// harness against an empty tree.
	WorkspaceProvisioning bool `json:"workspace_provisioning,omitempty"`
	// WriteBack reports that this device can return a finished task's work
	// product — it has git and a build that knows how to commit and bundle.
	// Advertised for the same reason WorkspaceProvisioning is, and against the
	// same silent failure at the other end of the run: a device that cannot
	// write back does not say so, it just keeps the work.
	WriteBack bool `json:"write_back,omitempty"`
	// BranchBundles reports that this device can build a workload's tree from
	// a branch the hub ships with the start frame (protocol v16, Task 20367).
	// It needs git, like WorkspaceProvisioning and WriteBack, and is
	// advertised for the same reason: without it a feature placed here would
	// run on its base commit with none of its work.
	BranchBundles bool `json:"branch_bundles,omitempty"`
	// MaxConcurrent is the agent's ceiling on simultaneous workloads.
	MaxConcurrent int `json:"max_concurrent,omitempty"`
	// Virtualization reports that this device can actually start a
	// hypervisor-backed sandbox: /dev/kvm exists and the agent can open it
	// read-write.
	//
	// Advertised for the same reason WorkspaceProvisioning and WriteBack are,
	// against the same shape of silent failure — but this one is the only
	// capability here that the control plane would otherwise assert on the
	// device's behalf. Whether a payload is virtualized was treated as purely a
	// property of the runtime name an admin configured, which is true of the
	// *intent* and not of the *ability*: naming kata for a device with no
	// nested virtualization produced a hub that reported a hypervisor boundary
	// that could never exist. Only the device can answer this, so only the
	// device does.
	//
	// False on a v9+ agent is load-bearing: see Executor.Capabilities, which
	// stops claiming Virtualized, and Executor.Start, which refuses the
	// dispatch rather than letting QEMU fail inside the sandbox.
	//
	// This is deliberately *only* about a hypervisor. gVisor needs no /dev/kvm
	// — its Sentry is a userspace kernel — so a device reporting false here can
	// still serve a kernel-isolated sandbox under runsc, and KernelIsolated is
	// never narrowed by it.
	Virtualization bool `json:"virtualization,omitempty"`
	// USBDevices is the USB hardware attached to the device, as the kernel
	// enumerates it (Task 20345). It is what an admin chooses from when giving
	// a virtual executor's sandboxes a device, and it is a snapshot: the hub
	// re-reads it on demand with an inventory frame, and a selection is
	// resolved against the device's own live view at every dispatch.
	USBDevices []executor.USBDevice `json:"usb_devices,omitempty"`
	// PacketFilter reports that the agent can install a host-side IP filter
	// on a sandbox bridge — nft(8) is present and the agent holds
	// CAP_NET_ADMIN. PacketFilterIssue says why not when it cannot.
	//
	// A virtual executor with a firewall is refused on a device that reports
	// false, because the only alternative is a sandbox whose firewall exists
	// in the control plane's database and nowhere on the machine. Below v14
	// the field is absent, which the hub reads as "cannot" — there is no
	// firewall-capable agent older than the field.
	PacketFilter      bool   `json:"packet_filter,omitempty"`
	PacketFilterIssue string `json:"packet_filter_issue,omitempty"`
	// HostSandbox reports that the agent can keep a host-process payload in
	// the host sandbox (Landlock ABI 3 or later). The hub asks it of a run it
	// gives another project to read (Task 20501): only the sandbox makes such
	// a project read-only to a host payload, so the hub confines one where the
	// device can, and says the projects are not read-only where it cannot.
	// Absent below v31, which the hub reads as "cannot".
	HostSandbox bool `json:"host_sandbox,omitempty"`
	// DenialLog reports that the agent reads its sandboxes' packet log and
	// reports what their firewalls refused (Task 20437): it bound an NFLOG
	// group with the CAP_NET_ADMIN its packet filter already has.
	// DenialLogIssue says why not when it cannot. Absent below v24, which the
	// hub reads as "cannot".
	DenialLog      bool   `json:"denial_log,omitempty"`
	DenialLogIssue string `json:"denial_log_issue,omitempty"`
	// ForwardedUSB reports that the agent can attach a forwarded USB device
	// on its host — vhci_hcd is loaded and the agent may write its attach
	// file — and ForwardedL2 that it can create a TAP and move it into a
	// container sandbox (Task 20430). The issues say why not. Absent below
	// v22, which the hub reads as "cannot".
	ForwardedUSB      bool   `json:"forwarded_usb,omitempty"`
	ForwardedUSBIssue string `json:"forwarded_usb_issue,omitempty"`
	ForwardedL2       bool   `json:"forwarded_l2,omitempty"`
	ForwardedL2Issue  string `json:"forwarded_l2_issue,omitempty"`
	// OCIRuntimes are the low-level runtimes the device's container engine
	// has registered ("runc", "runsc", "kata"), so the dashboard can offer
	// them instead of asking an admin to type a name the device may not know.
	OCIRuntimes []string `json:"oci_runtimes,omitempty"`
	// Labels are free-form selectors (region, site, gpu) set on the device,
	// with `cloop executor agent --label`. They are the device's own claim, and
	// stored with the rest of its advertisement only: the labels a grant to a
	// label selector is matched against are the ones on the device's
	// credential, which the hub recorded at enrollment (Task 20432), and
	// nothing reads these to decide one.
	Labels map[string]string `json:"labels,omitempty"`

	// UpdateChannel is the channel the device installs builds from (Task
	// 20376): "stable", releases only, or "edge", signed builds of commits on
	// main as well. An operator on the device chooses it, with a drop-in the
	// hub has no way to change; the hub reads it only to decide what the
	// Upgrade dialog and the auto-update policy offer. Absent from an agent
	// older than the field, which the hub reads as stable — there is no
	// edge-capable agent older than it, so no protocol bump is needed: the
	// field is its own capability flag.
	UpdateChannel string `json:"update_channel,omitempty"`
	// SandboxPin is the limit the device's own operator put on where its
	// payloads run (Task 20553): only on its host, or only in a container,
	// optionally under one engine and runtime. Set with the installer's
	// --sandbox flags into a drop-in the hub cannot change, and enforced by
	// the agent on every start, virtual executor dispatch and isolation probe.
	// The hub reads it to apply the same limit before it dispatches, to show
	// it, and to refuse sandbox settings that contradict it. Absent means no
	// limit — including from an agent older than the field, which enforces
	// none — so, like UpdateChannel, the field is its own capability flag and
	// needs no protocol bump.
	SandboxPin *executor.SandboxPin `json:"sandbox_pin,omitempty"`
	// RemoteUpgrade reports that the device can carry out an upgrade the hub
	// asks for: it has the root helper (install --remote-upgrade), or the
	// agent runs as root, and cosign is installed to verify what it fetches.
	// RemoteUpgradeIssue says why not when it cannot. Both absent means an
	// agent older than the fields, whose answer is unknown.
	RemoteUpgrade      bool   `json:"remote_upgrade,omitempty"`
	RemoteUpgradeIssue string `json:"remote_upgrade_issue,omitempty"`
	// BuildSequence is the agent build's first-parent position on main (Task
	// 20380), the number the device's root helper orders installs by: it
	// refuses a build whose sequence is lower than the installed one's. The
	// hub reads it to show in the fleet inventory, to never offer a device a
	// build it would refuse, and for hub doctor to say how far behind its own
	// build a device is. Absent from a build that was not stamped with one —
	// and from every agent older than the field, which the hub reads the same
	// way: unknown. Informational to the hub, so no protocol bump: the
	// device's own installer is what enforces the order.
	BuildSequence int `json:"build_sequence,omitempty"`
	// HostKernel is the device's own kernel as the agent reads it — uname,
	// /proc/version, the boot ID — the reference an isolation probe's evidence
	// is compared with (Task 20439, protocol v26). The probe's reply carries a
	// fresh reading too; this one is for the fleet view. Absent from an older
	// agent, whose runtimes the hub then cannot verify.
	HostKernel *isolationprobe.Evidence `json:"host_kernel,omitempty"`
}

// Executor projects the device's advertised capabilities onto the
// driver-independent executor.Capabilities the rest of cloop reasons about.
//
// Isolation is always IsolationRemote and SharesHostFilesystem always false:
// whatever the device does internally, from the control plane's perspective
// the workload is on another machine and Spec.WorkDir is not a path it can
// read. Claiming otherwise would let host-side tooling silently look in the
// wrong place.
func (c AgentCapabilities) Executor() executor.Capabilities {
	return executor.Capabilities{
		Isolation:      executor.IsolationRemote,
		SupportsStream: true,
		SupportsSignal: true,
		// A device fetches each other project a run may read as a snapshot
		// (Task 20501); the session narrows it for an older agent.
		ReadOnlyProjects:       executor.ReadOnlySnapshot,
		SupportsResourceLimits: false,
		SharesHostFilesystem:   false,
		NetworkEgress:          true,
		// A remote agent is the driver that most needs to provision: it shares
		// no filesystem with the control plane, so "bind" is not available to
		// it and an unprovisioned workspace is necessarily an empty one. The
		// hub narrows this further by protocol version — see
		// Executor.Capabilities — because a device that can clone is no use if
		// the session cannot deliver the credential.
		SupportsWorkspaceProvisioning: c.WorkspaceProvisioning,
		// Left false, and it is worth being explicit about why, because an edge
		// device with hardware attached is exactly the case someone will expect
		// this to cover. Two things stand in the way, and only one of them is a
		// missing feature.
		//
		// The first is that a host_device grant names a path on the *hub's*
		// host. A device at /dev/ttyUSB0 there says nothing about /dev/ttyUSB0
		// on a device in another building, and handing the path over would
		// expose whatever that machine happens to have at the same path.
		//
		// The second is that the agent runs each workload with localprocess —
		// a plain process in its own namespaces — so it has no sandbox to put a
		// device *into*. The devices it can reach are already reachable. Pass
		// hardware into a confined sandbox by running the container executor on
		// the machine that has the hardware; see docs/guides/enterprise-hosts.md.
		SupportsDevices: false,
		// False for the second of those reasons, which applies with no
		// qualification: localprocess gives the workload the agent's own
		// network namespace, so there is no namespace to move an interface
		// *into*. The interfaces the workload can reach are the ones the
		// device already has, and moving one within a single namespace is
		// not an operation.
		//
		// This is the capability an edge device with a wire attached most
		// wants, so the remedy is worth naming rather than leaving to be
		// discovered: run the *container* executor on that machine — enrolled
		// directly, or alongside the agent — and bind the project to it. The
		// hardware is then behind a sandbox boundary instead of beside the
		// agent, which is the whole point of passing it in.
		SupportsInterfaces: false,
		// False for the second of those reasons alone: there is no per-workload
		// network namespace on the agent to filter. A project needing bounded
		// egress on a remote site needs a sandbox there, not a scope here.
		SupportsEgressScope: false,
		// The device advertised it; the hub narrows it further by protocol
		// version in Executor.Capabilities, because a device that can commit
		// and bundle is no use if the session cannot carry the result frames.
		SupportsWriteBack: c.WriteBack,
		// The device advertised it; the hub narrows it by protocol version in
		// Executor.Capabilities, because the frames that carry the bundle in
		// only exist from v16.
		SupportsBranchBundle: c.BranchBundles,
		// Unconditionally true, and deliberately *not* an AgentCapabilities
		// field — which is the difference between this capability and the two
		// above it. Provisioning and write-back need git on the device, so
		// there is something to detect and advertise; placing a credential file
		// needs os.WriteFile and a directory the agent already owns, which
		// every device that can run a workload at all can do. The only thing
		// that can vary is whether the *session* can carry the bytes, so that
		// is the one narrowing, and it happens in Executor.Capabilities where
		// the protocol version is known.
		SupportsSecretFiles: true,
		// Left false: the device shares no filesystem with the control plane,
		// so it can never read files at the path the hub wrote them to. That is
		// exactly why the bytes travel in the start frame.
		SecretFilesFromHostPath: false,
		// True for the same reason and with the same narrowing: placing the
		// project state is os.MkdirAll plus a write into a directory the agent
		// has already provisioned and confined. Whether the *session* can
		// carry the bytes is decided in Executor.Capabilities, which knows the
		// protocol version.
		SupportsProjectSeed: true,
		// True for the same reason and with the same narrowing: reading back a
		// directory the agent itself provisioned needs no tool, only a build
		// that knows the frame and a session that can carry it — decided in
		// Executor.Capabilities, where the protocol version is known.
		ReturnsProjectState: true,
		MaxConcurrent:       c.MaxConcurrent,
		Platform:            c.OS,
		Arch:                c.Arch,
	}
}

// WelcomePayload accepts a session.
type WelcomePayload struct {
	// ProtocolVersion is the version the session settled on: the lower of
	// what the two sides support. Both must encode at this version.
	ProtocolVersion int `json:"protocol_version"`
	// ExecutorID is the control plane's ID for this agent, which is also the
	// agent's own identity and the registry key projects bind to. The three
	// are deliberately one value: an operator reading a project binding, an
	// executors-table row, and an agent's log should not have to correlate
	// three different identifiers for the same device.
	ExecutorID string `json:"executor_id"`

	// Credential is the long-lived per-agent credential, sent only on the
	// connection that redeemed an enrollment token. Redemption happens
	// inline on the connect rather than as a separate HTTP call so a device
	// needs exactly one reachable URL and one round trip to enroll.
	//
	// It is the single time this secret crosses the wire; the control plane
	// keeps only its hash. An agent that fails to persist it must re-enroll.
	Credential string `json:"credential,omitempty"`
	// HeartbeatSeconds is the interval the agent must beat at. Sent rather
	// than assumed so the control plane can slow down a large fleet without
	// redeploying every device.
	HeartbeatSeconds int `json:"heartbeat_seconds"`
	// ResumeAccepted answers Hello.Resume, one entry per offer the control
	// plane has a verdict for. Since v5 the verdict is explicit: an entry may
	// say "resume from this offset" or "terminate this workload" (see
	// ResumeAck.Action). Below v5 the hub emits accepted handles only, because
	// an older agent would read a refusal's presence in this list as
	// permission to keep streaming.
	//
	// The field name is historical and no longer literal — every entry used to
	// be an acceptance. It is kept because it is a wire name, and renaming it
	// would strand every deployed agent for the sake of a better noun.
	//
	// A handle the agent offered and that is absent here still means "the
	// control plane is not tracking this". An agent that receives no entry for
	// a workload must stop it rather than merely stop reporting it: nothing
	// will ever read its output, collect its result, or be able to signal it.
	ResumeAccepted []ResumeAck `json:"resume_accepted,omitempty"`
	// Ephemeral tells the agent it is an executor pool's runner (Task 20482,
	// v28): it takes one run and is then retired, so its credential is kept
	// in memory only, and a bye with Retired set ends it with success.
	Ephemeral bool `json:"ephemeral,omitempty"`
}

// ResumeAction is the control plane's verdict on one resume offer.
//
// It exists because absence used to be the only way to say no, and absence
// cannot be distinguished from an old hub, a truncated list, or a bug — so the
// agent's only safe reading of it was the destructive one. Naming the verdict
// makes the destructive path deliberate and lets it carry a reason the device
// can put in its own log, which is where the operator looks when a workload
// dies moments after the hub came back.
type ResumeAction string

const (
	// ResumeContinue resends this handle's output from FromOffset and carries
	// on. This is the default for an absent or unrecognised action: a frame
	// from a possibly-newer control plane must not be read as an instruction
	// to destroy work.
	ResumeContinue ResumeAction = "continue"
	// ResumeTerminate stops the workload. The control plane has no record of
	// it — most often because it restarted and this handle was never
	// persisted — so nothing can read its output, collect its work product or
	// signal it. Leaving it running would burn the device's CPU on a result
	// with no destination, invisibly and until someone logs into the device.
	ResumeTerminate ResumeAction = "terminate"
)

// Valid reports whether the action is one this build knows.
func (a ResumeAction) Valid() bool { return a == ResumeContinue || a == ResumeTerminate }

// ResumeAck is the control plane's answer to one resume offer.
type ResumeAck struct {
	HandleID string `json:"handle_id"`
	// FromOffset is the first byte the control plane still needs. The agent
	// resends from here; anything below it was already delivered. Meaningless
	// when Action is ResumeTerminate.
	FromOffset int64 `json:"from_offset"`
	// Action is the verdict. Empty means ResumeContinue, which is what a v4
	// hub's acks decode to and is therefore the only backward-compatible
	// default. Added in protocol v5.
	Action ResumeAction `json:"action,omitempty"`
	// Reason is operator-facing text explaining a refusal, carried into the
	// device's log so "why did my task die" has an answer on the machine it
	// died on and not only in the control plane's.
	Reason string `json:"reason,omitempty"`
}

// Effective returns the action to apply, defaulting an absent or unknown value
// to ResumeContinue.
//
// The default is the non-destructive one on purpose, and for the same reason
// RevokePayload.Effective defaults to scrub: an agent that met a control plane
// speaking a dialect it does not understand must fail towards keeping the work,
// because the workload is hours of compute and the ack is one field.
func (a ResumeAck) Effective() ResumeAction {
	if a.Action.Valid() {
		return a.Action
	}
	return ResumeContinue
}

// HeartbeatPayload proves liveness.
type HeartbeatPayload struct {
	// Seq increments per heartbeat, letting the control plane log gaps.
	Seq uint64 `json:"seq"`
	// ActiveHandles is what the agent believes is still running. The control
	// plane reconciles: a handle it thinks is running but the agent has
	// forgotten is resolved as failed rather than left hanging forever.
	ActiveHandles []string `json:"active_handles,omitempty"`
	// LoadPercent is a coarse 0-100 busy signal for scheduling; -1 unknown.
	LoadPercent int `json:"load_percent,omitempty"`
}

// HeartbeatAckPayload confirms a heartbeat.
type HeartbeatAckPayload struct {
	Seq uint64 `json:"seq"`
	// ServerTime lets the agent log clock skew, which is the usual cause of
	// otherwise inexplicable credential-expiry failures on edge devices with
	// no RTC.
	ServerTime time.Time `json:"server_time"`
}

// StartPayload dispatches a workload. The Spec is the same struct host and
// container drivers consume; it was designed to be serializable for exactly
// this reason.
type StartPayload struct {
	Spec executor.Spec `json:"spec"`
	// HandleID is assigned by the control plane rather than the agent, so a
	// start whose response is lost to a disconnect is still addressable: the
	// control plane can ask about the handle it named, and the agent can
	// treat a repeated start for a known handle as a no-op instead of
	// launching the workload twice.
	HandleID string `json:"handle_id"`
	// WorkspaceCredential is the material for the single authenticated git
	// fetch Spec.Workspace needs, when it needs one. Added in protocol v3; nil
	// for a public repository or a workspace that needs no provisioning.
	//
	// It is a sibling of Spec rather than a field inside it, and that is a
	// hard rule rather than a stylistic one: pkg/executorstore persists the
	// dispatched Spec, the audit trail echoes it, and the reconcile loop
	// re-reads it after a control-plane restart. A token placed anywhere in a
	// Spec would be durable in three places within a second of being minted.
	// Here it is one field of one frame — written to a socket, never to a disk
	// — and the hub releases the lease as soon as the agent confirms the start.
	WorkspaceCredential *WorkspaceCredential `json:"workspace_credential,omitempty"`
	// SecretFiles carries the plaintext of the credential files this workload's
	// secret lease produced, for the device to write where Spec.Env already
	// says they are. Added in protocol v6; nil when the lease carries none,
	// which is every workload that leases only environment variables.
	//
	// It is a sibling of Spec for exactly the reason WorkspaceCredential is,
	// and here the rule is enforced by the type system rather than by
	// convention: executor.Spec.SecretFiles is tagged json:"-" precisely so
	// that it *cannot* travel inside a Spec. pkg/executorstore persists the
	// dispatched Spec, the audit trail echoes it, and reconcile re-reads it
	// after a control-plane restart — a credential that reached a Spec field
	// would be durable in three places within a second of being minted. Here
	// the bytes are one field of one frame, written to a socket and never to a
	// disk, and the device wipes them when the workload ends.
	//
	// This is also why the remote protocol has to carry them explicitly: a
	// driver that shares the hub's filesystem reads the files the broker
	// already wrote, and a driver on another machine has nothing to read.
	SecretFiles []SecretFile `json:"secret_files,omitempty"`
	// ProjectSeed is the hub's `.cloop/` project state — gzip-compressed JSON
	// in the shape state.Load already migrates from — for the device to place
	// into the tree it provisions. Added in protocol v10.
	//
	// A sibling of Spec like the two fields above, and for the size reason
	// rather than the secrecy one: executor.Spec.ProjectSeed is json:"-" so a
	// few hundred kilobytes of plan are not written to the handle store, echoed
	// into the audit trail and re-read by reconcile on every dispatch. Here the
	// bytes are one field of one frame.
	//
	// []byte, so encoding/json base64s it on the wire — the payload is
	// compressed binary, and it is validated on receipt before a byte of it
	// reaches a filesystem.
	ProjectSeed []byte `json:"project_seed,omitempty"`
	// Sandbox is the admin's per-executor answer to where this payload runs on
	// the device: as a host process, or in a container on that host, and under
	// which engine, runtime and image. Added in protocol v8; the zero value
	// means "unset" and leaves the device's own default alone.
	//
	// A value rather than a pointer, and sent on every start rather than
	// negotiated once at hello. Both follow from the same property: this is the
	// control plane *instructing* the device, not asking it. A pointer would
	// make "the hub said nothing" and "the hub said default" two states the
	// agent has to tell apart when they mean the same thing, and a
	// hello-time negotiation would mean an admin's change in the UI took effect
	// only after the device happened to reconnect — leaving a window in which
	// the hub believed an executor was contained and the device did not agree.
	//
	// Unlike WorkspaceCredential and SecretFiles, this belongs inside no
	// secret-free carve-out: it holds no credential, so it is safe for
	// pkg/executorstore to persist and for the audit trail to echo. That it is
	// a sibling of Spec rather than a Spec field is instead about ownership —
	// Spec describes one workload, and this describes the executor every
	// workload on that device gets.
	Sandbox executor.SandboxSettings `json:"sandbox,omitempty"`
	// Virtual is set when the workload was dispatched through a virtual
	// executor with a firewall or a device list (Task 20345, protocol v14).
	// Sandbox above then carries that executor's engine, runtime, image and
	// network rather than the device's own.
	//
	// Nil for every other dispatch, and for a virtual executor that only
	// picks an engine and a runtime: those are fully described by Sandbox,
	// which is also what keeps such a virtual executor usable on a v8 agent.
	Virtual *VirtualStart `json:"virtual,omitempty"`
	// ForwardedDevices names the device channels opened for this handle that
	// its sandbox is given (Task 20430, protocol v22). Each was opened by a
	// device_open frame ahead of this one and answered device_opened, so the
	// device is attached on the agent's host by the time this arrives; the
	// agent refuses a start naming a channel it does not hold for the handle.
	ForwardedDevices []string `json:"forwarded_devices,omitempty"`
}

// VirtualStart is the part of a virtual executor's configuration only the
// device can apply: the firewall it installs on the sandbox bridge and the
// hardware it resolves from its own sysfs.
type VirtualStart struct {
	// ID is the virtual executor's ID. The device keys the sandbox bridge and
	// its nftables table by it, so two virtual executors on one machine get
	// two firewalls rather than whichever was installed last.
	ID string `json:"id"`
	// Name is the operator-facing label, for the device's own log.
	Name string `json:"name,omitempty"`
	// Firewall is the IP policy for the sandbox bridge. Nil means none.
	Firewall *executor.FirewallRules `json:"firewall,omitempty"`
	// Devices are resolved against the device's live USB inventory at start.
	Devices []executor.DeviceSelector `json:"devices,omitempty"`
}

// Validate checks a VirtualStart as received. The device re-validates for the
// reason it re-validates Sandbox: an engine name becomes a program it runs and
// a device path becomes hardware it hands out, so "the sender checked" is not
// a property the receiving side may rely on.
func (v VirtualStart) Validate(sandbox executor.SandboxSettings) error {
	if !virtualIDPattern.MatchString(v.ID) {
		return fmt.Errorf("%w: virtual executor id %q is malformed", ErrProtocol, v.ID)
	}
	spec := executor.VirtualSpec{Sandbox: sandbox, Firewall: v.Firewall, Devices: v.Devices}
	if err := spec.Validate(); err != nil {
		return err
	}
	return nil
}

// virtualIDPattern bounds a virtual executor ID as it travels to a device,
// where it becomes part of a network name, an nftables table and a container
// label.
var virtualIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,62}$`)

// SecretFile is one credential file, with the bytes, on its way to a device.
//
// It mirrors executor.SecretFile rather than reusing it because the two have
// opposite serialization contracts: the executor type must never appear in
// JSON (see its json:"-" field on Spec), and this one exists only to be
// marshalled. Keeping them separate makes "the bytes are on the wire" an
// explicit, greppable opt-in of exactly one struct instead of a property that
// could be reintroduced by adding a tag somewhere else.
type SecretFile struct {
	// LeaseID and GrantID attribute the file, so the device can tie what it
	// wrote to the binding a later revoke frame will name.
	LeaseID string `json:"lease_id,omitempty"`
	GrantID string `json:"grant_id,omitempty"`
	// Dir is the directory the workload's environment already points at. It is
	// the hub's *declaration*, not an instruction: the hub has no idea what is
	// writable on an edge device, so the agent picks a real directory of its
	// own and relocates the environment onto it (see the agent's
	// materializeSecretFiles and Spec.RelocateSecrets).
	Dir string `json:"dir"`
	// Name is a bare file name. Re-validated on receipt: a name with a
	// separator in it is an arbitrary-file-write primitive aimed at the device.
	Name string `json:"name"`
	// Mode is the permission bits, as a plain uint32 because fs.FileMode's
	// JSON form is an opaque integer whose high bits mean things a wire format
	// should not be able to assert. Zero means 0600.
	Mode uint32 `json:"mode,omitempty"`
	// Content is the plaintext, base64 in JSON. This is the credential;
	// everything else in this struct is bookkeeping.
	Content []byte `json:"content"`
}

// String renders the file without its content, so a `%v` on a start payload —
// or on a slice of these, which is how they travel — cannot write a live
// credential into the hub's log or the device's. Marshalling is unaffected;
// only fmt goes through here.
//
// The rendering is delegated to executor.SecretFile so the two redactions
// cannot drift apart: a future field added to one and printed there would
// otherwise be printed here too, unredacted.
func (f SecretFile) String() string { return f.Executor().String() }

// GoString mirrors String so %#v cannot print the content either.
func (f SecretFile) GoString() string { return f.String() }

// Executor converts the wire form into the type a driver consumes.
func (f SecretFile) Executor() executor.SecretFile {
	return executor.SecretFile{
		LeaseID: f.LeaseID,
		GrantID: f.GrantID,
		Dir:     f.Dir,
		Name:    f.Name,
		Mode:    fs.FileMode(f.Mode),
		Content: f.Content,
	}
}

// Validate re-derives executor.SecretFile.Validate on the receiving side.
//
// Re-deriving rather than trusting is the whole point. The sender validated
// too, but this struct crossed a process boundary and, in this system's threat
// model, the control plane is a party that can be compromised (see the
// confinement note at the top of the agent's vault.go). A device that took the
// hub's word for "this is a bare file name" would hand a compromised hub a
// write anywhere on every enrolled machine.
func (f SecretFile) Validate() error { return f.Executor().Validate() }

// NewSecretFile converts a driver-facing credential file into the wire form.
func NewSecretFile(f executor.SecretFile) SecretFile {
	return SecretFile{
		LeaseID: f.LeaseID,
		GrantID: f.GrantID,
		Dir:     f.Dir,
		Name:    f.Name,
		// FileMode, not Mode: the default (0600) is applied once, here, so the
		// device is told the mode to create the file with rather than left to
		// re-derive a default the two sides could disagree about.
		Mode:    uint32(f.FileMode()),
		Content: f.Content,
	}
}

// NewSecretFiles converts a set, returning nil for an empty one so the field is
// omitted from the frame entirely rather than encoded as an empty array.
func NewSecretFiles(files []executor.SecretFile) []SecretFile {
	if len(files) == 0 {
		return nil
	}
	out := make([]SecretFile, 0, len(files))
	for _, f := range files {
		out = append(out, NewSecretFile(f))
	}
	return out
}

// CredentialFiles converts a start payload's files into the type the device's
// placement code consumes.
//
// It is not called SecretFiles() because that name belongs to the field; the
// asymmetry mirrors GitCredential() above, which is the accessor for
// WorkspaceCredential for the same reason.
func (p StartPayload) CredentialFiles() []executor.SecretFile {
	if len(p.SecretFiles) == 0 {
		return nil
	}
	out := make([]executor.SecretFile, 0, len(p.SecretFiles))
	for _, f := range p.SecretFiles {
		out = append(out, f.Executor())
	}
	return out
}

// ValidateSecretFiles checks a start payload's credential files: each one
// individually, plus the aggregate size no single file can see.
//
// Both sides call it. The hub calls it before dispatch, so a lease it could
// never deliver fails with a message naming the files instead of producing a
// frame the device silently drops; the agent calls it at decode, before a byte
// of it reaches a filesystem.
func ValidateSecretFiles(files []SecretFile) error {
	if len(files) == 0 {
		return nil
	}
	total := 0
	converted := make([]executor.SecretFile, 0, len(files))
	for _, f := range files {
		total += len(f.Content)
		converted = append(converted, f.Executor())
	}
	if total > MaxSecretFilesBytes {
		return fmt.Errorf(
			"%w: this workload's %d credential file(s) total %d bytes, over the %d-byte ceiling a "+
				"start frame can carry",
			ErrProtocol, len(files), total, MaxSecretFilesBytes)
	}
	// Delegated so the per-file rules — bare names, absolute clean directories,
	// no group- or world-readable modes, the per-file size cap — have exactly
	// one implementation, shared with every other driver that places files.
	if err := executor.ValidateSecretFiles(converted); err != nil {
		return fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	return nil
}

// WorkspaceCredential is HTTP basic material for one git fetch.
//
// It deliberately carries no lease or grant identifier. The device neither
// renews nor releases the lease — the hub does both — so an identifier here
// would buy nothing and cost the ability to correlate a captured frame with a
// lease in the hub's audit trail.
type WorkspaceCredential struct {
	// Username is the HTTP basic user. Empty means the broker's GitHub
	// convention, "x-access-token", which executor.GitCredential applies.
	Username string `json:"username,omitempty"`
	// Password is the token. This is the secret; everything else in this
	// struct is bookkeeping.
	Password string `json:"password"`
	// ExpiresAt is the lease deadline, so a device can decline to begin a
	// fetch with a credential that will lapse mid-transfer rather than failing
	// halfway through with an opaque 401.
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	// Host is the host the credential may be presented to (Task 20423): its
	// grant's forge host, or the git proxy's for a session token. The hub
	// chose it for exactly that host; a device scopes it there and refuses a
	// workspace on any other, as executor.GitCredentialConfig does. Not
	// secret. An older hub sends none, and an older agent ignores it.
	Host string `json:"host,omitempty"`
}

// String renders the credential without its secret, so a `%v` on a start
// payload — or on this struct directly — cannot write a live token into a log.
// Marshalling is unaffected: only fmt goes through here.
func (c WorkspaceCredential) String() string {
	user := strings.TrimSpace(c.Username)
	if user == "" {
		user = "x-access-token"
	}
	return "workspace credential for " + user + " [redacted]"
}

// GoString mirrors String so %#v cannot print the token either.
func (c WorkspaceCredential) GoString() string { return c.String() }

// GitCredential converts the wire form into the type the device's provisioner
// consumes. A payload with no credential yields the zero value, which
// executor.GitCredential.Empty reports as "this fetch is unauthenticated".
func (p StartPayload) GitCredential() executor.GitCredential {
	if p.WorkspaceCredential == nil {
		return executor.GitCredential{}
	}
	return executor.GitCredential{
		Username:  p.WorkspaceCredential.Username,
		Password:  p.WorkspaceCredential.Password,
		ExpiresAt: p.WorkspaceCredential.ExpiresAt,
		Host:      p.WorkspaceCredential.Host,
	}
}

// StartedPayload answers a start.
type StartedPayload struct {
	HandleID  string    `json:"handle_id"`
	PID       int       `json:"pid,omitempty"`
	StartedAt time.Time `json:"started_at"`
	// Error is non-empty when the workload could not be started; the control
	// plane surfaces it verbatim so the operator sees the device's reason
	// (missing binary, workdir outside root) rather than a generic failure.
	Error string `json:"error,omitempty"`
	// DiskLimit is set beside Error when the refusal was a workspace already
	// over its disk limit (protocol v20, Task 20405), so the hub can answer it
	// as the refusal it is — journalled, and a conflict rather than a fault —
	// instead of as an opaque device error.
	DiskLimit *executor.DiskLimitBreach `json:"disk_limit,omitempty"`
	// HarnessRefusal is set beside Error when the device's container driver
	// refused the image because its org.cloop.harnesses label lists what it
	// carries without the workload's harness (Task 20450), so the hub answers
	// it as that refusal — a conflict naming an image that carries the
	// harness — rather than as an opaque device error. An older agent never
	// sets it, and an older hub reads Error alone; neither needs a protocol
	// version to agree on it.
	HarnessRefusal *HarnessRefusal `json:"harness_refusal,omitempty"`
}

// HarnessRefusal is what a device's driver refused an image for: the image
// as it was configured, the harness the workload needs, and what the image's
// label lists.
type HarnessRefusal struct {
	Image   string   `json:"image"`
	Harness string   `json:"harness"`
	Carries []string `json:"carries,omitempty"`
}

// maxHarnessRefusal bounds the device's account of a harness refusal, which
// the hub renders: an image reference is at most imagepolicy.MaxRefLen, and a
// label listing more programs than this is not one a person wrote.
const (
	maxHarnessRefusalCarries = 32
	maxHarnessName           = 64
)

// MissingHarnessError turns the device's account into the hub's refusal, or
// nil when it is not one the hub can repeat: the device's word, bounded first
// like every string a device sends that a page renders.
func (r *HarnessRefusal) MissingHarnessError() *imagepolicy.MissingHarnessError {
	if r == nil {
		return nil
	}
	image, harness := strings.TrimSpace(r.Image), strings.TrimSpace(r.Harness)
	if image == "" || len(image) > imagepolicy.MaxRefLen || harness == "" || len(harness) > maxHarnessName ||
		len(r.Carries) > maxHarnessRefusalCarries {
		return nil
	}
	carries := make([]string, 0, len(r.Carries))
	for _, c := range r.Carries {
		if c = strings.TrimSpace(c); c == "" || len(c) > maxHarnessName {
			return nil
		}
		carries = append(carries, c)
	}
	return &imagepolicy.MissingHarnessError{Ref: image, Harness: harness, Carries: carries,
		Remediation: executor.HarnessImageRemedy(harness)}
}

// SignalPayload asks the agent to signal a handle.
type SignalPayload struct {
	Signal executor.Signal `json:"signal"`
}

// LogChunkPayload carries workload output.
type LogChunkPayload struct {
	Stream executor.StreamName `json:"stream"`
	// Offset is the byte position of Text's first byte within this handle's
	// output. Offsets, not sequence numbers, are the unit of acknowledgement:
	// after a reconnect the agent may re-chunk the same bytes differently, so
	// only a byte position identifies "where we got to" unambiguously.
	Offset int64  `json:"offset"`
	Text   string `json:"text"`
	// Time is the device's clock when the output was read.
	Time time.Time `json:"time"`
}

// End returns the offset just past this chunk, i.e. the next expected offset.
func (p LogChunkPayload) End() int64 { return p.Offset + int64(len(p.Text)) }

// LogAckPayload releases the agent's retained output buffer.
type LogAckPayload struct {
	// Offset is the highest contiguous byte offset the control plane has
	// accepted. The agent may discard everything below it.
	Offset int64 `json:"offset"`
}

// StatusReqPayload requests a status refresh. It carries no fields today;
// the handle is in the envelope. It exists as a named type so adding one
// later does not change the frame's shape.
type StatusReqPayload struct{}

// StatusPayload reports a handle's state.
type StatusPayload struct {
	Status executor.Status `json:"status"`
	// FinalOffset is the total output byte count when the workload reached a
	// terminal state. The control plane uses it to tell "the stream ended"
	// apart from "the connection dropped mid-stream": if it has fewer bytes
	// than FinalOffset it knows output is still outstanding.
	FinalOffset int64 `json:"final_offset,omitempty"`
}

// MaxResultChunkBytes bounds one bundle slice.
//
// Larger than a log chunk because a bundle is a bulk transfer with no latency
// requirement — nobody is watching it scroll — and well under MaxFrameBytes so
// base64's 4/3 expansion plus the envelope still fits with room to spare.
const MaxResultChunkBytes = 256 << 10 // 256 KiB

// ResultChunkPayload carries a slice of the work product's git bundle.
type ResultChunkPayload struct {
	// Offset is the byte position of Data's first byte within the bundle.
	// Unlike a log chunk's offset this is not merely an acknowledgement
	// token: the hub refuses a chunk that does not start exactly where the
	// previous one ended, because a bundle assembled out of order or with a
	// hole is corrupt in a way git will report as something else entirely.
	Offset int64 `json:"offset"`
	// Data is the raw slice. A []byte marshals to base64 in JSON, so no
	// encoding decision is made here.
	Data []byte `json:"data"`
}

// End returns the offset just past this chunk, i.e. the next expected offset.
func (p ResultChunkPayload) End() int64 { return p.Offset + int64(len(p.Data)) }

// ResultPayload closes a write-back.
type ResultPayload struct {
	// Result is the metadata: mode, branch, commit, digest, or the failure.
	// It never contains bundle bytes — those arrived as chunks — for the same
	// reason executor.Status does not: this struct is logged and persisted.
	Result executor.WriteBackResult `json:"result"`
}

// ProjectResultPayload carries a seeded run's changes back to the hub (v13).
type ProjectResultPayload struct {
	// Data is the compressed result document pkg/executor/projectseed builds
	// and decodes. The hub parses it; this layer only bounds it.
	Data []byte `json:"data,omitempty"`
	// Err is the device's reason for sending no document — the workload
	// removed its project, the database was written by a newer cloop than the
	// agent's. Carried rather than dropped so the hub's journal can say why a
	// run came back without results instead of only that it did.
	Err string `json:"error,omitempty"`
	// Interim marks a report sent while the workload is still running (Task
	// 50, protocol v32): the plan as it stands, so the dashboard can show the
	// work a run on another machine is going through instead of an empty
	// project. It is not the run's outcome — the final report, sent once the
	// harness has exited, is — and the hub keeps only the newest one.
	Interim bool `json:"interim,omitempty"`
}

// maxProjectResultErrBytes bounds ProjectResultPayload.Err. It is the bound
// every transport applies (executor.MaxProjectResultErrBytes), so a Pod's log
// frame cannot carry a longer reason than a device's frame.
const maxProjectResultErrBytes = executor.MaxProjectResultErrBytes

// DecodeProjectResult decodes a project_result frame, refusing one no
// well-behaved agent could have sent.
func DecodeProjectResult(f Frame) (ProjectResultPayload, error) {
	var p ProjectResultPayload
	if err := decodePayload(f, &p); err != nil {
		return p, err
	}
	switch {
	case len(p.Data) == 0 && strings.TrimSpace(p.Err) == "":
		return p, fmt.Errorf("%w: project result carries neither a document nor a reason", ErrProtocol)
	case len(p.Data) > 0 && p.Err != "":
		return p, fmt.Errorf("%w: project result carries both a document and an error", ErrProtocol)
	case len(p.Data) > executor.MaxProjectResultBytes:
		return p, fmt.Errorf("%w: project result is %d bytes, over the %d-byte ceiling",
			ErrProtocol, len(p.Data), executor.MaxProjectResultBytes)
	case len(p.Err) > maxProjectResultErrBytes:
		return p, fmt.Errorf("%w: project result error is %d bytes, over %d",
			ErrProtocol, len(p.Err), maxProjectResultErrBytes)
	case p.Interim && len(p.Data) == 0:
		// An interim report exists to carry the plan. A device that cannot
		// read its own project mid-run says so once, in the final report,
		// where the project's journal has somewhere to put the reason.
		return p, fmt.Errorf("%w: an interim project result carries no document", ErrProtocol)
	}
	return p, nil
}

// The revocation vocabulary is defined in pkg/executor and aliased here.
//
// It lived in this file first, because this driver was the only one that could
// revoke anything. That turned out to be the bug rather than the design: a
// guarantee implemented in one driver is not a property of the system, and the
// container and Kubernetes backends silently accepted credentials they could
// not give back. The types moved up to pkg/executor so every driver speaks one
// vocabulary; the aliases keep this the wire contract.
//
// Aliases rather than conversions because these values cross the link: a
// separate wire type would have to be converted at every frame boundary, and
// the conversion that was eventually forgotten would be the one that dropped a
// field from an ack. They are JSON-encoded with omitempty throughout, so a
// field added upstream is backward-compatible with an older agent — which is
// what makes sharing them across a versioned protocol safe.
type (
	// RevokeAction is what the agent should do about a workload still using
	// the material being taken away: scrub or kill.
	RevokeAction = executor.RevokeAction
	// RevokePayload takes one lease's material back from a running agent.
	RevokePayload = executor.RevokeRequest
	// RevokedPayload acknowledges a revoke and reports what was actually
	// done. It is deliberately specific rather than a bare "ok": an operator
	// revoking a kubeconfig needs to know whether the file is gone or
	// whether the agent merely forgot about it, and an ack that cannot
	// distinguish the two would let a UI claim a guarantee the system did
	// not deliver.
	RevokedPayload = executor.RevokeReport
)

const (
	// RevokeScrub invalidates the material and lets the task keep running.
	RevokeScrub = executor.RevokeScrub
	// RevokeKill scrubs and then terminates every task holding the lease.
	RevokeKill = executor.RevokeKill
)

// ByePayload announces an orderly shutdown.
type ByePayload struct {
	Reason string `json:"reason,omitempty"`
	// Reconnect tells the peer whether to come back. False means the
	// credential was revoked or the agent deregistered, so an agent that
	// obeys it stops hammering a control plane that will never accept it.
	Reconnect bool `json:"reconnect"`
	// Retired says the bye ends an ephemeral runner whose run is over (Task
	// 20482, v28). Reconnect is false with it; an agent that knows the flag
	// exits cleanly rather than reporting a refusal.
	Retired bool `json:"retired,omitempty"`
}

// ErrorPayload reports a request-scoped failure.
type ErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Error codes carried in ErrorPayload.Code. They are matched programmatically,
// so unlike Message they must stay stable.
const (
	// CodeUnauthorized: the credential is unknown, expired, or revoked.
	CodeUnauthorized = "unauthorized"
	// CodeVersionUnsupported: the peer's protocol version is out of range.
	CodeVersionUnsupported = "version_unsupported"
	// CodeUnknownHandle: the handle is not known to the receiver.
	CodeUnknownHandle = "unknown_handle"
	// CodeStartFailed: the workload could not be started.
	CodeStartFailed = "start_failed"
	// CodeForbiddenPath: the spec's workdir escapes the agent's root.
	CodeForbiddenPath = "forbidden_path"
	// CodeProtocol: the frame was malformed or out of sequence.
	CodeProtocol = "protocol"
	// CodeBusy: the agent is at its concurrency ceiling.
	CodeBusy = "busy"
	// CodeRevokeUnsupported: the agent's protocol version predates the
	// revoke frame. Distinct from CodeProtocol so the hub can report
	// "upgrade this device" rather than "the device is broken".
	CodeRevokeUnsupported = "revoke_unsupported"
	// CodeWriteBackFailed: the work product could not be returned. Distinct
	// from CodeStartFailed because the workload ran — the operator's problem
	// is a delivery one, and the transcript they are about to read describes
	// edits that did not arrive.
	CodeWriteBackFailed = "write_back_failed"
)

// Decode helpers. Each returns a typed payload or a wrapped ErrProtocol, so
// callers never hand-roll json.Unmarshal against a RawMessage.

func DecodeHello(f Frame) (HelloPayload, error) {
	var p HelloPayload
	err := decodePayload(f, &p)
	p.Capabilities.USBDevices = CleanUSBInventory(p.Capabilities.USBDevices)
	p.Capabilities.HostKernel = cleanHostKernel(p.Capabilities.HostKernel)
	p.Capabilities.ContainerRuntimeIssues = cleanEngineIssues(p.Capabilities.ContainerRuntimeIssues)
	return p, err
}

// maxEngineIssueText bounds one engine's reason. The agent bounds it too; this
// is the hub refusing to take a device's word for how long its own error
// message is, since the string is stored and rendered.
const maxEngineIssueText = 1024

// cleanEngineIssues bounds a hello's engine issues and drops the entries that
// say nothing.
//
// Keyed by engine name, and a key is only kept when it is an engine this build
// knows: the map is rendered next to an engine selector, and an unrecognised
// key would put a device's free text where a name belongs.
func cleanEngineIssues(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for name, why := range in {
		if !executor.ValidContainerEngine(name) || strings.TrimSpace(name) == "" {
			continue
		}
		if why = boundText(why, maxEngineIssueText); why != "" {
			out[name] = why
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func DecodeWelcome(f Frame) (WelcomePayload, error) {
	var p WelcomePayload
	err := decodePayload(f, &p)
	return p, err
}

func DecodeHeartbeat(f Frame) (HeartbeatPayload, error) {
	var p HeartbeatPayload
	err := decodePayload(f, &p)
	return p, err
}

func DecodeHeartbeatAck(f Frame) (HeartbeatAckPayload, error) {
	var p HeartbeatAckPayload
	err := decodePayload(f, &p)
	return p, err
}

// DecodeStart decodes a dispatch, refusing one whose credential files could not
// have come from a well-behaved hub.
//
// The check is here rather than at the point of the write because this is the
// boundary: everything past it is device code that has already accepted the
// frame. A traversal in a file name, a mode that would make a token
// world-readable, or a payload too large to be a lease is rejected before the
// agent has decided where anything goes.
func DecodeStart(f Frame) (StartPayload, error) {
	var p StartPayload
	if err := decodePayload(f, &p); err != nil {
		return p, err
	}
	if err := ValidateSecretFiles(p.SecretFiles); err != nil {
		return p, err
	}
	return p, nil
}

func DecodeStarted(f Frame) (StartedPayload, error) {
	var p StartedPayload
	err := decodePayload(f, &p)
	return p, err
}

func DecodeSignal(f Frame) (SignalPayload, error) {
	var p SignalPayload
	if err := decodePayload(f, &p); err != nil {
		return p, err
	}
	if !p.Signal.Valid() {
		return p, fmt.Errorf("%w: %v", executor.ErrInvalidSignal, p.Signal)
	}
	return p, nil
}

func DecodeLogChunk(f Frame) (LogChunkPayload, error) {
	var p LogChunkPayload
	if err := decodePayload(f, &p); err != nil {
		return p, err
	}
	if p.Offset < 0 {
		return p, fmt.Errorf("%w: negative log offset %d", ErrProtocol, p.Offset)
	}
	if len(p.Text) > MaxLogChunkBytes {
		return p, fmt.Errorf("%w: log chunk %d bytes exceeds %d", ErrProtocol, len(p.Text), MaxLogChunkBytes)
	}
	return p, nil
}

// DecodeResultChunk decodes a bundle slice, refusing one that could not have
// come from a well-behaved agent.
//
// The bounds are enforced at decode rather than at assembly so a malformed
// frame is rejected before its contents are ever appended to anything. An empty
// chunk is refused too: it advances nothing and would let a peer hold a
// write-back open indefinitely at no cost to itself.
func DecodeResultChunk(f Frame) (ResultChunkPayload, error) {
	var p ResultChunkPayload
	if err := decodePayload(f, &p); err != nil {
		return p, err
	}
	switch {
	case p.Offset < 0:
		return p, fmt.Errorf("%w: negative result offset %d", ErrProtocol, p.Offset)
	case len(p.Data) == 0:
		return p, fmt.Errorf("%w: result chunk carries no data", ErrProtocol)
	case len(p.Data) > MaxResultChunkBytes:
		return p, fmt.Errorf("%w: result chunk %d bytes exceeds %d",
			ErrProtocol, len(p.Data), MaxResultChunkBytes)
	case p.End() > executor.MaxWriteBackBundleBytes:
		return p, fmt.Errorf("%w: result chunk ends at %d, past the %d-byte write-back ceiling",
			ErrProtocol, p.End(), executor.MaxWriteBackBundleBytes)
	}
	return p, nil
}

// MaxBranchChunkBytes is the largest slice of a shipped branch one
// branch_chunk frame carries. Half the frame limit, because JSON encodes []byte
// as base64 and the envelope needs room besides.
const MaxBranchChunkBytes = 512 << 10

// BranchChunkPayload is one slice of a shipped branch's bundle.
type BranchChunkPayload struct {
	// Offset is where Data starts in the bundle.
	Offset int64 `json:"offset"`
	// Data is the slice.
	Data []byte `json:"data"`
	// Total is the bundle's full size, repeated on every chunk so a device can
	// refuse an oversized transfer on its first frame instead of its last.
	Total int64 `json:"total"`
}

// End is the offset just past this chunk.
func (p BranchChunkPayload) End() int64 { return p.Offset + int64(len(p.Data)) }

// DecodeBranchChunk decodes a slice of a shipped branch, refusing one no
// well-behaved hub would send.
func DecodeBranchChunk(f Frame) (BranchChunkPayload, error) {
	var p BranchChunkPayload
	if err := decodePayload(f, &p); err != nil {
		return p, err
	}
	switch {
	case strings.TrimSpace(f.Handle) == "":
		return p, fmt.Errorf("%w: branch chunk names no handle", ErrProtocol)
	case p.Offset < 0:
		return p, fmt.Errorf("%w: negative branch offset %d", ErrProtocol, p.Offset)
	case len(p.Data) == 0:
		return p, fmt.Errorf("%w: branch chunk carries no data", ErrProtocol)
	case len(p.Data) > MaxBranchChunkBytes:
		return p, fmt.Errorf("%w: branch chunk %d bytes exceeds %d",
			ErrProtocol, len(p.Data), MaxBranchChunkBytes)
	case p.Total <= 0 || p.Total > executor.MaxBranchBundleBytes:
		return p, fmt.Errorf("%w: branch bundle of %d bytes is outside (0, %d]",
			ErrProtocol, p.Total, executor.MaxBranchBundleBytes)
	case p.End() > p.Total:
		return p, fmt.Errorf("%w: branch chunk ends at %d, past the bundle's %d bytes",
			ErrProtocol, p.End(), p.Total)
	}
	return p, nil
}

// maxResultObjectName bounds the object names a result reports — the commit,
// its base and the bundle's digest. A SHA-256 object name in hex is 64
// characters, the longest any of them can honestly be.
const maxResultObjectName = 64

// DecodeResult decodes the frame that closes a write-back, refusing one that
// could not have come from a well-behaved agent.
//
// The names in it are bounded here, at decode, because the result is kept with
// its handle for as long as the handle is retained: without these a result was
// a megabyte of whatever a device chose to call its branch, per handle
// (Task 20399). They are refused rather than shortened, because a shortened
// name can become a different valid one — 41 hex characters cut to 40 are an
// object name. The prose fields are a different matter and are shortened where
// the result is stored instead (see applyResult).
func DecodeResult(f Frame) (ResultPayload, error) {
	var p ResultPayload
	if err := decodePayload(f, &p); err != nil {
		return p, err
	}
	r := p.Result
	switch {
	case r.BundleBytes < 0:
		return p, fmt.Errorf("%w: negative bundle length %d", ErrProtocol, r.BundleBytes)
	case r.BundleBytes > executor.MaxWriteBackBundleBytes:
		return p, fmt.Errorf("%w: reported bundle of %d bytes exceeds the %d-byte ceiling",
			ErrProtocol, r.BundleBytes, executor.MaxWriteBackBundleBytes)
	case !r.Mode.Valid():
		return p, fmt.Errorf("%w: write-back mode %.32q is not one of push, bundle", ErrProtocol, string(r.Mode))
	case len(r.Branch) > executor.MaxWriteBackBranchLen:
		return p, fmt.Errorf("%w: reported branch is %d bytes, over the %d a write-back branch may be",
			ErrProtocol, len(r.Branch), executor.MaxWriteBackBranchLen)
	case len(r.CommitSHA) > maxResultObjectName || len(r.BaseSHA) > maxResultObjectName ||
		len(r.BundleSHA256) > maxResultObjectName:
		return p, fmt.Errorf("%w: a reported object name is over %d characters", ErrProtocol,
			maxResultObjectName)
	}
	return p, nil
}

func DecodeLogAck(f Frame) (LogAckPayload, error) {
	var p LogAckPayload
	if err := decodePayload(f, &p); err != nil {
		return p, err
	}
	if p.Offset < 0 {
		return p, fmt.Errorf("%w: negative ack offset %d", ErrProtocol, p.Offset)
	}
	return p, nil
}

func DecodeStatus(f Frame) (StatusPayload, error) {
	var p StatusPayload
	err := decodePayload(f, &p)
	return p, err
}

// DecodeRevoke decodes a revoke frame. A revoke with no lease ID is rejected
// rather than treated as "revoke everything": a wildcard revocation is not a
// thing this protocol offers, and silently inventing one from a malformed
// frame would let a truncated write take a whole device's credentials away.
func DecodeRevoke(f Frame) (RevokePayload, error) {
	var p RevokePayload
	if err := decodePayload(f, &p); err != nil {
		return p, err
	}
	if strings.TrimSpace(p.LeaseID) == "" {
		return p, fmt.Errorf("%w: revoke frame has no lease_id", ErrProtocol)
	}
	return p, nil
}

func DecodeRevoked(f Frame) (RevokedPayload, error) {
	var p RevokedPayload
	err := decodePayload(f, &p)
	return p, err
}

func DecodeBye(f Frame) (ByePayload, error) {
	var p ByePayload
	err := decodePayload(f, &p)
	return p, err
}

func DecodeError(f Frame) (ErrorPayload, error) {
	var p ErrorPayload
	err := decodePayload(f, &p)
	return p, err
}

// NegotiateVersion returns the version two peers should speak, or an error
// when their supported ranges do not overlap. Taking the lower of the two
// advertised maxima is what lets a newer control plane keep serving older
// agents through a staged fleet upgrade.
func NegotiateVersion(peerVersion int) (int, error) {
	if peerVersion < MinProtocolVersion {
		return 0, fmt.Errorf("%w: peer speaks v%d, minimum supported is v%d",
			ErrVersionUnsupported, peerVersion, MinProtocolVersion)
	}
	if peerVersion > ProtocolVersion {
		// The peer is newer. Ask it to drop to our maximum rather than
		// refusing: the whole point of an open payload is that a newer peer
		// can speak an older dialect.
		return ProtocolVersion, nil
	}
	return peerVersion, nil
}
