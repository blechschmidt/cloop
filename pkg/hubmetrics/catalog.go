package hubmetrics

// The hub's metric catalog.
//
// Every metric the control plane exports is declared here rather than at its
// call site. That is a deliberate trade: a subsystem gains a package-level
// reference it has to reach for, and in exchange the label schema of the whole
// hub is one file an operator or a reviewer can read end to end.
//
// The property that buys is cardinality review. "Does this metric label by
// anything unbounded?" is answerable by reading this file, where scattered
// declarations would make it a question about the whole repository — and the
// answer would rot the first time someone added a label in a subsystem nobody
// re-read. The registry's ceiling is the backstop for when this review fails;
// this file is the thing that makes the review possible in the first place.
//
// Rules for adding a metric here:
//
//   - Label values come from a closed enumeration declared in Go source.
//     If you cannot point at the constant block the values come from, the
//     label is unbounded and does not belong.
//   - Never label by task ID, project path, identity subject, executor ID,
//     branch name, commit SHA, or host. Those are per-request, per-tenant, or
//     per-object identities; a hub with real traffic turns each into
//     unbounded series. Aggregate instead, or use a collector-backed gauge
//     that resets each scrape.
//   - Counters end in _total and only ever go up. A counter that resets makes
//     rate() report a spike that never happened.
//   - Document it in docs/operations/metrics.md. TestCatalogIsDocumented
//     fails the build if you do not.
//   - Record it. A family with no call site and no collector renders as HELP
//     and TYPE with no samples forever, and every alert written against it is
//     one that can never fire. TestEveryFamilyIsRecorded fails the build when
//     a family has neither (see recorded_test.go).
//   - A gauge read from the shared database is exported by the cluster leader
//     only. Every member of a hub cluster sees the same rows, so a gauge each
//     of them reported would read N times its value under sum(). Counters
//     need no such rule: each member counts what it did, and the sum is the
//     cluster's total.

import "sync"

// Default is the process-wide registry. A hub has exactly one.
//
// A package-level registry is the shape every metrics library converges on for
// the same reason: the alternative is threading a *Registry through
// constructors in a dozen packages that otherwise have no reason to know
// metrics exist, and the first constructor that cannot take a new parameter
// gets a global anyway. The cost — that instrumentation is not injectable —
// is bounded here because the registry is the only global and tests can build
// their own with New.
var Default = New()

// Executor and task lifecycle: the harness runs the hub dispatches to an
// executor and settles when they end (pkg/ui startWorkloadAs and runEnded).
//
// executor_kind is pkg/executor.Kind* (5 values); isolation is
// pkg/executor.Isolation (4 values). Neither carries an executor ID: a hub
// fronting a fleet of edge devices would turn that into one series per device
// per metric, which is exactly the unbounded-by-tenant-behaviour case the
// ceiling exists to catch.
//
// Every start is counted once more when the run is settled — as a completion,
// or as a failure with one of the Fail* reasons — so starts minus completions
// minus failures is the number of runs in flight.
var (
	TaskStarts = Default.MustRegister(Definition{
		Name:   "cloop_executor_task_starts_total",
		Help:   "Runs dispatched to an executor, by driver kind and isolation level, counted once the executor is chosen whether or not it then launches the run.",
		Type:   TypeCounter,
		Labels: []string{"executor_kind", "isolation"},
	})

	TaskCompletions = Default.MustRegister(Definition{
		Name:   "cloop_executor_task_completions_total",
		Help:   "Dispatched runs whose workload ran to completion and exited zero.",
		Type:   TypeCounter,
		Labels: []string{"executor_kind", "isolation"},
	})

	TaskFailures = Default.MustRegister(Definition{
		Name:   "cloop_executor_task_failures_total",
		Help:   "Dispatched runs that did not complete successfully. reason is one of start (it never began: the executor refused it or could not launch it), run (it launched and failed, or ended in a way its executor could not account for), cancelled (the control plane stopped it), disk_limit (its executor stopped it because its workspace grew past its disk limit).",
		Type:   TypeCounter,
		Labels: []string{"executor_kind", "isolation", "reason"},
	})

	// Buckets span a second to two hours because that is the real range: a
	// run with nothing left to do, or one that crashes on start, is over in
	// seconds; an agent task on a remote sandbox runs for an hour. Linear
	// buckets would put every interesting value in one bin at one end or the
	// other.
	TaskDuration = Default.MustRegister(Definition{
		Name:    "cloop_executor_task_duration_seconds",
		Help:    "Wall-clock duration of dispatched runs that launched and reached a terminal state, as the executor timed them.",
		Type:    TypeHistogram,
		Labels:  []string{"executor_kind", "isolation"},
		Buckets: []float64{1, 5, 15, 60, 300, 900, 1800, 3600, 7200},
	})
)

// Executor fleet health. Collector-backed: the truth is the registry and the
// supervisor's health store, and a shadow copy maintained at mutation time
// would be a second source of truth with drift. The health store is the shared
// database, so a hub cluster exports both from its leader only.
var (
	ExecutorsByState = Default.MustRegister(Definition{
		Name:   "cloop_executors",
		Help:   "Registered executors by driver kind and scheduling state (ready, degraded, unreachable, cordoned, draining). Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"kind", "state"},
	})

	// The oldest heartbeat per kind rather than one gauge per executor.
	// The alert that matters is "some executor of this kind has gone
	// quiet", and a max answers it in one series instead of one per device
	// — which for an edge fleet is the difference between a bounded metric
	// and a per-device one.
	ExecutorHeartbeatAgeMax = Default.MustRegister(Definition{
		Name:   "cloop_executor_heartbeat_age_seconds_max",
		Help:   "Age of the least-recently-successful liveness probe across executors of this kind. Rises without bound while a node is unreachable. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"kind"},
	})

	Placements = Default.MustRegister(Definition{
		Name:   "cloop_executor_placements_total",
		Help:   "Placement decisions, by result (placed or failed).",
		Type:   TypeCounter,
		Labels: []string{"result"},
	})

	// constraint is pkg/executor.Constraint (24 values), the headline
	// reason Select reports. The per-candidate Detail string is not a label:
	// it interpolates executor IDs and byte counts.
	PlacementFailures = Default.MustRegister(Definition{
		Name:   "cloop_executor_placement_failures_total",
		Help:   "Placement attempts that found no eligible executor, by the constraint that rejected the most candidates.",
		Type:   TypeCounter,
		Labels: []string{"constraint"},
	})

	// point is executor.ProbePoint* (5 values); status is IsolationProbe*
	// (4 values). Task 20439.
	IsolationProbes = Default.MustRegister(Definition{
		Name:   "cloop_executor_isolation_probes_total",
		Help:   "Isolation probes run under an executor's runtime, by where they were run from and how the runtime's claim stood after: verified, contradicted, unverified, or failed when the probe could not run.",
		Type:   TypeCounter,
		Labels: []string{"point", "status"},
	})
)

// Executor pools (Task 20482): ephemeral runners a controller starts on
// demand. Never labelled by pool: pools are created per team and per site,
// which is the per-tenant cardinality the catalog's rules forbid; the per-pool
// numbers are in each controller's feed. The two gauges are read from the
// shared database and exported by the cluster leader only; the counters are
// each member's own.
var (
	ExecutorPoolDemand = Default.MustRegister(Definition{
		Name:   "cloop_executor_pool_demand",
		Help:   "Runs waiting in executor pools' queues that their pools may see and run: what the pools' controllers are asked to meet, summed over pools. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: nil,
	})
	// state is one of the ExecutorPoolRunner* values.
	ExecutorPoolRunners = Default.MustRegister(Definition{
		Name:   "cloop_executor_pool_runners",
		Help:   "Executor pool runners by state: busy (handed a run), idle (enrolled, waiting for one), pending (a runner token minted and not yet redeemed). Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"state"},
	})
	// reason is one of the ExecutorPoolRefusal* values.
	ExecutorPoolMintRefusals = Default.MustRegister(Definition{
		Name:   "cloop_executor_pool_mint_refusals_total",
		Help:   "Runner-token requests from executor pool controllers that were refused, by reason: max_runners (the pool would exceed it), revoked (the pool or the credential was revoked), cordoned (an administrator holds the pool), customer_held (the pool's customer's budget, credit or billing holds its runs), invalid_credential, invalid_request.",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})
	ExecutorPoolRunnersMinted = Default.MustRegister(Definition{
		Name: "cloop_executor_pool_runners_minted_total",
		Help: "Runner tokens issued to executor pool controllers.",
		Type: TypeCounter,
	})
	// reason is one of the ExecutorPoolRetired* values.
	ExecutorPoolRunnersRetired = Default.MustRegister(Definition{
		Name:   "cloop_executor_pool_runners_retired_total",
		Help:   "Executor pool runners retired, by reason: run_settled, left_idle (it went offline before it was handed a run), idle_timeout, pool_revoked, credential_revoked (the controller credential that minted it was revoked), lost (its run was lost with it), start_failed (a queued run could not be started on it), token_expired (minted and never redeemed), scaled_down (its controller retired it, idle or never enrolled), other.",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})
)

// ExecutorPoolRunners state values.
const (
	ExecutorPoolRunnerBusy    = "busy"
	ExecutorPoolRunnerIdle    = "idle"
	ExecutorPoolRunnerPending = "pending"
)

// ExecutorPoolMintRefusals reason values.
const (
	ExecutorPoolRefusalMaxRunners        = "max_runners"
	ExecutorPoolRefusalRevoked           = "revoked"
	ExecutorPoolRefusalCordoned          = "cordoned"
	ExecutorPoolRefusalCustomerHeld      = "customer_held"
	ExecutorPoolRefusalInvalidCredential = "invalid_credential"
	ExecutorPoolRefusalInvalidRequest    = "invalid_request"
)

// IsolationProbes status values.
const (
	IsolationProbeVerified     = "verified"
	IsolationProbeContradicted = "contradicted"
	IsolationProbeUnverified   = "unverified"
	IsolationProbeFailed       = "failed"
)

// Secret broker leases. kind is pkg/secretbroker.Kind* (9 values).
var (
	LeaseEvents = Default.MustRegister(Definition{
		Name:   "cloop_secret_lease_events_total",
		Help:   "Lease lifecycle transitions by credential kind and event (issued, renewed, revoked, expired).",
		Type:   TypeCounter,
		Labels: []string{"kind", "event"},
	})

	// Per process, not per cluster: a lease's material lives with the member
	// that materialised it, so each member reports the leases it holds and
	// the sum is the cluster's.
	LeasesLive = Default.MustRegister(Definition{
		Name:   "cloop_secret_leases_live",
		Help:   "Leases this hub process issued, still holds and has not seen expire, by credential kind. Each cluster member reports its own.",
		Type:   TypeGauge,
		Labels: []string{"kind"},
	})
)

// Sealing key health. An unseal failure is the signal that the hub can no
// longer read its own secrets — a wrong passphrase, a retired key still
// referenced, or ciphertext that failed authentication. All three are
// operator-visible emergencies and none of them is self-healing.
var (
	UnsealFailures = Default.MustRegister(Definition{
		Name:   "cloop_secret_unseal_failures_total",
		Help:   "Envelope opens that failed, by reason (key_unknown, key_retired, key_unavailable, kms_unavailable, seal_failed). Any non-zero rate means secrets are unreadable.",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})

	// Calls to the external key-management service the sealing keys are
	// wrapped by (Task 20433). backend is config.KMSProvider* (2 values),
	// operation pkg/kms Op* (4) and result pkg/kms Result* (6). Per process:
	// each member counts the calls it made, and the sum is the cluster's.
	KMSRequests = Default.MustRegister(Definition{
		Name:   "cloop_kms_requests_total",
		Help:   "Calls this hub process made to the key-management service its sealing keys are wrapped by, by backend (kmsv2, transit), operation (status, encrypt, decrypt, login) and result (ok, unavailable, timeout, denied, invalid, error).",
		Type:   TypeCounter,
		Labels: []string{"backend", "operation", "result"},
	})

	// Buckets from 5 ms, a plugin answering from the same Pod, to 10 s, past
	// any configured timeout's default: a call slower than that has failed.
	KMSRequestDuration = Default.MustRegister(Definition{
		Name:    "cloop_kms_request_duration_seconds",
		Help:    "Latency of calls to the key-management service, by backend and operation, whatever their result.",
		Type:    TypeHistogram,
		Labels:  []string{"backend", "operation"},
		Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	})

	// Both read the rotation history `cloop hub key rotate` writes to the
	// shared database, so a hub cluster exports them from its leader only.
	KEKRotationRecords = Default.MustRegister(Definition{
		Name:   "cloop_secret_kek_rotation_records",
		Help:   "Progress of the current or most recent key-encryption-key rotation, by phase (total, rewrapped, skipped, failed). Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"phase"},
	})

	KEKRotationActive = Default.MustRegister(Definition{
		Name: "cloop_secret_kek_rotation_active",
		Help: "1 while a key-encryption-key rotation is in progress, 0 otherwise. A rotation that stays at 1 across scrapes has stalled with records still wrapped under the old key. Exported by the cluster leader only.",
		Type: TypeGauge,
	})
)

// The hub's own certificate authority and its rotation (Task 20438). The
// labels are pkg/hubca's closed sets: monitor is hubca.Monitor (git_proxy,
// kube_guard), reason a hubca.Reason* (first, renewal, names, activation,
// unreadable), slot a hubca.Slot (active, next, previous), phase a hubca.Phase
// (none, steady, staged, activated), proxy the three a rotation ends sessions
// on (HubCAProxy*). The three counters are each member's own; the gauges read
// the shared database and are exported by the cluster leader only.
var (
	HubCALeavesIssued = Default.MustRegister(Definition{
		Name:   "cloop_hub_ca_leaves_issued_total",
		Help:   "Credential monitor certificates this hub process issued from the hub CA, by monitor (git_proxy, kube_guard) and reason (first, renewal, names, activation, unreadable).",
		Type:   TypeCounter,
		Labels: []string{"monitor", "reason"},
	})

	HubCATrustAdoptions = Default.MustRegister(Definition{
		Name: "cloop_hub_ca_trust_adoptions_total",
		Help: "Times this hub process started handing sandboxes a different set of hub CAs, or signing with a different one: once per rotation step it saw.",
		Type: TypeCounter,
	})

	HubCASessionsEnded = Default.MustRegister(Definition{
		Name:   "cloop_hub_ca_sessions_ended_total",
		Help:   "Proxy sessions this hub process ended because an emergency rotation named their runs, by proxy (git_proxy, kube_guard, model_relay).",
		Type:   TypeCounter,
		Labels: []string{"proxy"},
	})

	HubCANotAfter = Default.MustRegister(Definition{
		Name:   "cloop_hub_ca_not_after_timestamp_seconds",
		Help:   "When each hub CA expires, as a Unix time, by slot (active, next, previous). Alert well ahead of the active one's: replacing it is a staged rotation. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"slot"},
	})

	HubCARotationPhase = Default.MustRegister(Definition{
		Name:   "cloop_hub_ca_rotation_phase",
		Help:   "1 for the phase the hub CA is in (none, steady, staged, activated), 0 for the others. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"phase"},
	})

	HubCARotationStepAge = Default.MustRegister(Definition{
		Name: "cloop_hub_ca_rotation_step_age_seconds",
		Help: "Seconds since the rotation under way took its last step (staged, or activated with the previous CA not yet retired); 0 when none is under way. Exported by the cluster leader only.",
		Type: TypeGauge,
	})

	HubCARunsBlocking = Default.MustRegister(Definition{
		Name: "cloop_hub_ca_runs_blocking",
		Help: "Running runs the rotation's next step would break: while staged, those not given the staged CA; once activated, those given only the previous one. Exported by the cluster leader only.",
		Type: TypeGauge,
	})

	HubCAMembersBehind = Default.MustRegister(Definition{
		Name: "cloop_hub_ca_members_behind",
		Help: "Live hub members that have not adopted the rotation's current step, or whose build predates rotation. Exported by the cluster leader only.",
		Type: TypeGauge,
	})
)

// Sessions. Deliberately unlabelled by subject: the count of sessions is
// operational, the roster of who holds them is in the audit trail behind
// audit.read, and putting subjects in a scrape would copy that roster into
// every monitoring system that touches it.
var (
	SessionsCreated = Default.MustRegister(Definition{
		Name: "cloop_sessions_created_total",
		Help: "Browser sessions established after a successful OIDC exchange.",
		Type: TypeCounter,
	})

	// Counted where the session store's delete is the arbiter, so a session
	// two requests both found expired, or a janitor pass racing a sign-out,
	// ends once in this counter as it does in the audit trail.
	SessionsTerminated = Default.MustRegister(Definition{
		Name:   "cloop_sessions_terminated_total",
		Help:   "Sessions ended, by reason (idle_evicted, absolute_expired, admin_revoked, self_logout, idp_revoked, quota_evicted).",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})

	SessionsLive = Default.MustRegister(Definition{
		Name: "cloop_sessions_live",
		Help: "Sessions currently valid: neither past their absolute expiry nor idle beyond the timeout. Exported by the cluster leader only.",
		Type: TypeGauge,
	})
)

// OIDC sign-in. The credential path a human uses, which until Task 20247 was
// the only one with no metric at all while API tokens had two.
//
// The outcomes are oidcauth.Login* — a closed set declared in Go source, which
// is what makes them admissible as a label. They are worth separating rather
// than folding into success/failure because they name different problems with
// different owners: discovery_failed is the hub's config, exchange_failed is
// the client registration at the provider, invalid_state at any volume is
// somebody replaying callbacks, and idp_error is the provider's own decision.
var (
	OIDCLogins = Default.MustRegister(Definition{
		Name:   "cloop_oidc_login_total",
		Help:   "Sign-in attempts that reached a verdict, by outcome (success, discovery_failed, idp_error, invalid_request, invalid_state, exchange_failed, token_invalid, session_error, state_error). A redirect to the provider is not counted until it comes back.",
		Type:   TypeCounter,
		Labels: []string{"outcome"},
	})

	// Unlabelled deliberately. The reason for a discovery failure is in the
	// hub's log and in `cloop hub doctor`, both of which can afford prose;
	// what a scrape needs is the single number an alert fires on, because
	// any non-zero rate means nobody new can sign in.
	OIDCDiscoveryFailures = Default.MustRegister(Definition{
		Name: "cloop_oidc_discovery_failures_total",
		Help: "Failures to resolve the OIDC issuer (discovery or JWKS). Any non-zero rate means no new sign-in can complete; run `cloop hub doctor` for which of the two failed and why.",
		Type: TypeCounter,
	})

	// Silent claim renewals (Task 20359): the prompt=none round trip a
	// signed-in dashboard makes from a hidden frame when the hub holds no
	// refresh token to re-assert the session's claims with. The outcomes are
	// oidcauth.Renew*, a closed set.
	//
	// Separate from OIDCLogins rather than another outcome on it: a renewal
	// runs every few minutes per open tab, so folding it in would swamp the
	// sign-in ratio an operator reads as "can people sign in". The ratio worth
	// watching here is interaction_required against ok — a hub where it climbs
	// is one whose users are being sent back to the provider mid-session, most
	// often because their browser blocks the provider's cookies inside a frame.
	// The issuer's metadata documents fetched (Task 20446): its discovery
	// document and its key set, by whom. client is signin — the hub's own
	// sign-in client, which fetches them at startup, on a sign-in that finds
	// them missing, and for a token signed by a key it does not hold — or
	// preflight, a standalone resolution of an issuer: `cloop hub doctor`,
	// Settings → Single sign-on's Test, and Hub health's check of an issuer
	// the running client is not using. outcome is ok or error. All three are
	// closed sets declared in pkg/oidcauth. A hub whose dashboards are open
	// should fetch next to nothing: Hub health reads the sign-in client's own
	// cache, so a steady rate is something asking the issuer per request.
	OIDCIdPFetches = Default.MustRegister(Definition{
		Name:   "cloop_oidc_idp_fetches_total",
		Help:   "Fetches of the OIDC issuer's discovery document and key set, by document (discovery, jwks), client (signin, the hub's sign-in client; preflight, a standalone resolution such as cloop hub doctor or Settings' Test) and outcome (ok, error). Steady traffic while nobody signs in is something asking the issuer per request.",
		Type:   TypeCounter,
		Labels: []string{"document", "client", "outcome"},
	})

	// Sudo mode (Task 20448): privileged requests refused because the
	// session's last interactive sign-in is older than
	// ui.oidc.sudo_max_age_minutes (stale-refused), and the confirm-it's-you
	// sign-ins that answer them (granted, refused). The outcomes are
	// oidcauth.Reauth*, a closed set. stale-refused counts every refusal,
	// including the ones the session.reauth audit rows' rate limit does not
	// write. A burst of stale-refused with no granted after it, from one
	// session, is somebody holding a cookie they cannot sign in behind.
	SessionReauth = Default.MustRegister(Definition{
		Name:   "cloop_session_reauth_total",
		Help:   "Recent-sign-in (sudo mode) events, by outcome: stale-refused, a privileged request refused because the session's last interactive sign-in is too old; granted, a confirm-it's-you sign-in that counted; refused, one that did not (another account, a provider that did not ask, a provider error). Stale-refused with no granted after it is a cookie used by somebody who cannot sign in behind it.",
		Type:   TypeCounter,
		Labels: []string{"outcome"},
	})

	OIDCRenewals = Default.MustRegister(Definition{
		Name:   "cloop_oidc_renewal_total",
		Help:   "Silent claim renewals that reached a verdict, by outcome (ok, interaction_required, no_session, not_enabled, idp_error, discovery_failed, state_error, invalid_state, exchange_failed, token_invalid, subject_mismatch, store_error). A rising interaction_required rate means users are being sent back to the provider mid-session.",
		Type:   TypeCounter,
		Labels: []string{"outcome"},
	})
)

// API token authentication. The failure reasons are pkg/apitoken's sentinel
// errors, which is what makes them a closed set, plus store_error for a token
// the hub could not check because its own store failed.
var (
	TokenAuth = Default.MustRegister(Definition{
		Name:   "cloop_apitoken_auth_total",
		Help:   "API token verification attempts, by result (success or failure).",
		Type:   TypeCounter,
		Labels: []string{"result"},
	})

	TokenAuthFailures = Default.MustRegister(Definition{
		Name:   "cloop_apitoken_auth_failures_total",
		Help:   "API token verifications that failed, by reason (malformed, not_found, bad_secret, revoked, expired, no_roles, store_error). A bad_secret spike against many token IDs is credential stuffing; store_error is the hub, not the caller.",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})
)

// Requests a page on another origin made (Task 20394): a state-changing
// request or a WebSocket handshake the hub refused because the browser said
// it came from elsewhere, a form body a JSON API does not take, or — on a hub
// with no sign-in — a Host name DNS rebinding would use. The reasons are
// sameorigin.Reason's refusals, a closed set.
//
// Never labelled by origin or host: those are chosen by whoever sends the
// request, so every one would be a new series. The origin is in the audit
// trail (request.origin_refused, request.host_refused), which can afford it.
var (
	CrossOriginRefusals = Default.MustRegister(Definition{
		Name:   "cloop_cross_origin_refusals_total",
		Help:   "Requests refused because a page on another origin made them, by reason (cross_site, same_site, unknown_fetch_site, foreign_origin, media_type, unknown_host). Any sustained rate is a page somebody opened trying to drive the hub, or a proxy that hides the hub's own origin from it.",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})
)

// What a browser reports the hub's Content-Security-Policy blocked (Task
// 20408), from the same-origin report endpoint. directive is the effective
// directive, and document which of the hub's documents the page was — both
// mapped onto the closed sets in pkg/ui's csp.go, since a report is whatever
// its sender wrote and an unrecognised value counts as "other". Never labelled
// by the blocked URL or the source file, which a sender chooses.
var (
	CSPViolations = Default.MustRegister(Definition{
		Name:   "cloop_csp_violations_total",
		Help:   "Content-Security-Policy violations browsers reported, by effective directive (script-src-attr, script-src-elem, script-src, style-src-attr, style-src-elem, style-src, img-src, connect-src, frame-src, frame-ancestors, base-uri, form-action, object-src, default-src, worker-src, font-src, media-src, manifest-src, other) and by document (dashboard, glasses, sign-in, other). script-src-attr on the dashboard is an inline handler a conversion missed, or markup somebody injected: a button that does nothing, or an attack the policy stopped.",
		Type:   TypeCounter,
		Labels: []string{"directive", "document"},
	})
)

// Result write-back. The distinction the labels carry is the one the code
// makes: a rejection is the hub refusing what a sandbox returned, an outage is
// the hub being unable to find out. They page differently — the first is a
// misbehaving or compromised sandbox, the second is broken infrastructure.
var (
	WriteBackBundles = Default.MustRegister(Definition{
		Name:   "cloop_writeback_bundles_total",
		Help:   "Write-back bundles offered by executors, by result (accepted, rejected, unavailable).",
		Type:   TypeCounter,
		Labels: []string{"result"},
	})

	WriteBackRejections = Default.MustRegister(Definition{
		Name:   "cloop_writeback_rejections_total",
		Help:   "Bundles refused on their content, by reason code. Reasons are executor.WriteBackReason*; the prose refusal is in the audit trail, not here, because it interpolates branch names and commit SHAs.",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})
)

// The transport half of write-back (Task 20399): what a remote executor's
// returned work holds in hub memory before anyone collects it, and the frames
// refused before their bytes were kept. reason is one of the WriteBackRefused*
// constants below.
//
// Both gauges are per process — a member holds what reached it — and neither
// is labelled by executor: the catalog's rule, and a fleet of edge devices is
// exactly the unbounded set it exists for. The largest single executor is what
// an alert on one device approaching its budget needs, and a max answers it in
// one series.
var (
	WriteBackFrameRefusals = Default.MustRegister(Definition{
		Name:   "cloop_writeback_frame_refusals_total",
		Help:   "Result frames from remote executors the hub refused before keeping their bytes, by reason (late: after the handle's final status or its result; not_requested: for a handle dispatched with no such write-back or no project seed; over_cap: past the bundle cap the handle's spec asked for; executor_budget, process_budget: holding it would cross executors.remote.max_pinned_writeback_bytes or max_pinned_writeback_total_bytes). An honest agent sends none of the first three.",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})

	WriteBackPinnedBytes = Default.MustRegister(Definition{
		Name: "cloop_writeback_pinned_bytes",
		Help: "Returned work this hub process holds in memory waiting to be collected: bundles remote executors are sending or have sent, and seeded runs' project-state documents. Bounded by executors.remote.max_pinned_writeback_total_bytes. Each cluster member reports its own.",
		Type: TypeGauge,
	})

	WriteBackPinnedBytesMax = Default.MustRegister(Definition{
		Name: "cloop_writeback_pinned_bytes_max",
		Help: "The most returned work any single remote executor has this hub process hold, against its executors.remote.max_pinned_writeback_bytes budget. Each cluster member reports its own.",
		Type: TypeGauge,
	})
)

// Merge queue.
var (
	MergeQueueDepth = Default.MustRegister(Definition{
		Name: "cloop_mergequeue_depth",
		Help: "Merges waiting to be applied. The queue is serial, so sustained depth is the integration path falling behind task completion.",
		Type: TypeGauge,
	})

	MergeOutcomes = Default.MustRegister(Definition{
		Name:   "cloop_mergequeue_merges_total",
		Help:   "Completed merge attempts, by outcome (clean, auto_resolved, unresolved, error).",
		Type:   TypeCounter,
		Labels: []string{"outcome"},
	})
)

// Git interception proxy. This is the boundary a sandbox pushes through, so
// its denial counter is a security signal and not only an operational one.
var (
	GitProxyPushes = Default.MustRegister(Definition{
		Name:   "cloop_gitproxy_pushes_total",
		Help:   "Pushes evaluated by the interception proxy, by result (allowed or denied).",
		Type:   TypeCounter,
		Labels: []string{"result"},
	})

	GitProxyDenials = Default.MustRegister(Definition{
		Name:   "cloop_gitproxy_push_denials_total",
		Help:   "Pushes refused, by reason (ref_not_allowed, delete_denied, create_denied, update_denied, no_write, too_many_commands, push_cert, and from the push scan secret_in_push, scan_limit, unreadable_pack). A sandbox repeatedly hitting ref_not_allowed is probing the allowlist; any secret_in_push is a run that tried to publish a credential it was given.",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})

	// The push scan (Task 20436): every push the policy allows is inflated
	// and scanned for the run's credentials on its way to the forge.
	GitProxyPushScans = Default.MustRegister(Definition{
		Name:   "cloop_gitproxy_push_scans_total",
		Help:   "Pushes the policy allowed, by what their scan found (clean, secret, limit, unreadable, incomplete — the sandbox or the forge went away mid-scan — or unscanned, with executors.git_proxy.push_scan: off).",
		Type:   TypeCounter,
		Labels: []string{"result"},
	})

	GitProxyPushScanBytes = Default.MustRegister(Definition{
		Name: "cloop_gitproxy_push_scanned_bytes_total",
		Help: "Bytes the push scan inflated and scanned. Its rate against cloop_gitproxy_push_scan_seconds says what the scan costs the hub.",
		Type: TypeCounter,
	})

	// Buckets from 10 ms, a push of a few small objects, to the 300 s default
	// of executors.git_proxy.push_scan_seconds.
	GitProxyPushScanSeconds = Default.MustRegister(Definition{
		Name:    "cloop_gitproxy_push_scan_seconds",
		Help:    "Time one push's scan spent inflating and matching, not waiting on the sandbox or the forge. Pushes nearing executors.git_proxy.push_scan_seconds are about to be refused for it.",
		Type:    TypeHistogram,
		Buckets: []float64{0.01, 0.05, 0.25, 1, 5, 15, 60, 300},
	})

	// Counted rather than audited: see Proxy.reject.
	GitProxyAnonymous = Default.MustRegister(Definition{
		Name: "cloop_gitproxy_anonymous_requests_total",
		Help: "Requests to the git proxy that presented no credential and were refused before reaching a session. Most are git's own authentication challenge, answered with 401 before it retries with the session credential; a rate far above the proxy's request rate is something other than git reaching the port.",
		Type: TypeCounter,
	})
)

// Kubernetes access monitor. Same shape and same reasoning as the git proxy
// above: this is the boundary a sandbox's kubectl passes through, so the
// denial counter says whether the boundary is being tested.
var (
	KubeGuardRequests = Default.MustRegister(Definition{
		Name:   "cloop_kubeguard_requests_total",
		Help:   "Kubernetes API requests evaluated by the access monitor, by result (allowed or denied).",
		Type:   TypeCounter,
		Labels: []string{"result"},
	})

	KubeGuardDenials = Default.MustRegister(Definition{
		Name:   "cloop_kubeguard_denials_total",
		Help:   "Kubernetes API requests refused, by reason (verb_not_allowed, namespace_not_allowed, cluster_scope, resource_not_allowed, dangerous_subresource, non_resource_path, protocol_upgrade, body_too_large, unauthenticated, and for writes that would mint a credential outside the monitor: service_account_token_secret, workload_service_account, host_access, rbac_binding, rbac_role, certificate_signing_request, unreadable_body). Sustained verb_not_allowed is a workload that expects write access it was not granted; dangerous_subresource is an attempt to exec into a pod; any of the credential reasons is a workload reaching for a credential of its own.",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})
)

// Egress broker: the hub's Internet connection, leased to sandboxes. Recorded
// by pkg/egressbroker in whichever process runs the broker and its proxy, so
// all four are per process; a session lives in the broker that issued it.
var (
	EgressRequests = Default.MustRegister(Definition{
		Name:   "cloop_egress_requests_total",
		Help:   "Requests through the egress proxy that reached a policy verdict, by result (allowed or denied). A request that failed for want of DNS or a route is neither.",
		Type:   TypeCounter,
		Labels: []string{"result"},
	})

	// Every refusal the broker makes, which is more than the denied requests:
	// no_grant, revoked and an expired grant refuse a session before any
	// request exists, and quota_exhausted and expired also cut transfers
	// already under way.
	EgressDenials = Default.MustRegister(Definition{
		Name:   "cloop_egress_denials_total",
		Help:   "Egress refusals, by reason (no_grant, revoked, expired, host_not_allowed, port_not_allowed, method_not_allowed, destination_blocked, quota_exhausted).",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})

	EgressBytes = Default.MustRegister(Definition{
		Name:   "cloop_egress_bytes_total",
		Help:   "Bytes proxied on behalf of sandboxes, by direction (up or down).",
		Type:   TypeCounter,
		Labels: []string{"direction"},
	})

	EgressSessionsLive = Default.MustRegister(Definition{
		Name: "cloop_egress_sessions_live",
		Help: "Egress proxy sessions this process has issued and not yet closed. An expired session is closed within the proxy's reap interval.",
		Type: TypeGauge,
	})

	// Proxy-only credentials the egress proxy presented on a run's behalf
	// (Task 20538), and what it refused on a destination it presents one
	// to. Per process, like the families above.
	EgressInjections = Default.MustRegister(Definition{
		Name:   "cloop_egress_injections_total",
		Help:   "Requests the egress proxy presented a proxy-only credential on, by the credential's scheme (basic, bearer, header, query, cookie, digest, oauth2_client_credentials, oauth2_refresh_token, aws_sigv4, mtls_client_cert), and SSH connections its relay logged in to with one (ssh_private_key, ssh_password, ssh_certificate).",
		Type:   TypeCounter,
		Labels: []string{"scheme"},
	})

	EgressInjectionRefusals = Default.MustRegister(Definition{
		Name:   "cloop_egress_injection_refusals_total",
		Help:   "Requests and connections on a destination the egress proxy presents credentials to that failed, by reason: what the proxy refused (binding_refused, cleartext, websocket, misdirected, protocol, upstream_tls, unscrubbable, connection_limit, body_too_large, busy, token_endpoint, challenge, signing; for SSH host_key, user, forwarding, command) and answers in which the destination rejected the credential presented (credential_rejected).",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})

	// Access tokens the egress proxy obtained from an OAuth 2.0 token
	// endpoint for a proxy-only credential (Task 20539). Per process: each
	// hub member caches its own tokens.
	EgressTokenFetches = Default.MustRegister(Definition{
		Name:   "cloop_egress_token_fetches_total",
		Help:   "Requests the egress proxy made to an OAuth 2.0 token endpoint for a proxy-only credential, by result (success, failure).",
		Type:   TypeCounter,
		Labels: []string{"result"},
	})
)

// Sandbox firewall refusals (Task 20437): what a sandbox's IP firewall
// refused, as its packet log reported it — read by the hub for its own
// container executor and by each device's agent for its sandboxes. Recorded by
// pkg/ui as each batch is recorded on its run, so both are per process.
//
// executor_kind is pkg/executor.Kind*; rule is the deny path's kind
// (pkg/netfilter tags: default, deny, meta, block, xlat) or unitemised for the
// refusals a run's capped aggregate counted without itemising. reason is
// pkg/ui's closed list: late, no_sink, rate, malformed, unknown_run,
// queue_full.
var (
	FirewallDenials = Default.MustRegister(Definition{
		Name:   "cloop_firewall_denials_total",
		Help:   "Connections a sandbox's IP firewall refused, as its packet log reported them, by executor kind and the deny path that refused them (default, deny, meta, block, xlat, unitemised). The log is rate-limited per deny path, so a flood counts as at least the rate.",
		Type:   TypeCounter,
		Labels: []string{"executor_kind", "rule"},
	})

	FirewallDenialReportsDropped = Default.MustRegister(Definition{
		Name:   "cloop_firewall_denial_reports_dropped_total",
		Help:   "Reports of sandbox firewall refusals the hub did not record, by reason: late (after the run's final status), no_sink (no hub in this process), rate (a device past its per-run report rate), malformed (failed validation), unknown_run (a handle no run here owns), queue_full (the recorder was behind).",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})
)

// The model relay for sandboxed runs (Task 20435): a run's Claude credential
// kept on the hub, its calls relayed and metered. Recorded by pkg/ui in the
// process holding each session, so every family is per process; the identity
// paying is never a label — what each identity spent is the quota gauges'.
var (
	ModelRelayRequests = Default.MustRegister(Definition{
		Name:   "cloop_model_relay_requests_total",
		Help:   "Model calls that reached the relay, by outcome: allowed (relayed to the API), refused (a policy or budget refusal, never relayed), ended (presented a session that has ended, told why), rejected (no usable session token at all).",
		Type:   TypeCounter,
		Labels: []string{"outcome"},
	})

	ModelRelayRefusals = Default.MustRegister(Definition{
		Name:   "cloop_model_relay_refusals_total",
		Help:   "Relayed model calls refused before they reached the API, by reason (budget_exhausted, model_not_allowed, path_not_allowed, method_not_allowed, body_too_large, body_malformed). Sustained budget_exhausted is a run working past its payer's daily budget; model_not_allowed a harness asking for a model the project's allowlist leaves out.",
		Type:   TypeCounter,
		Labels: []string{"reason"},
	})

	ModelRelayTokens = Default.MustRegister(Definition{
		Name:   "cloop_model_relay_tokens_total",
		Help:   "Tokens the API reported spending on relayed calls, by kind (input, output, cache_read, cache_write). What the relay charges each run's payer.",
		Type:   TypeCounter,
		Labels: []string{"kind"},
	})

	ModelRelayCostUSD = Default.MustRegister(Definition{
		Name: "cloop_model_relay_cost_usd_total",
		Help: "Estimated USD of relayed calls, priced from the API's counts with cache reads and writes at their own rates.",
		Type: TypeCounter,
	})

	ModelRelaySessionsLive = Default.MustRegister(Definition{
		Name: "cloop_model_relay_sessions_live",
		Help: "Model relay sessions this process serves.",
		Type: TypeGauge,
	})

	ModelRelayUsageGap = Default.MustRegister(Definition{
		Name:   "cloop_model_relay_usage_gap_tokens_total",
		Help:   "Tokens by which relayed runs' own reports differed from the relay's count at run end, by direction: unreported (the relay counted more than the run reported) or overreported. A claudecode run reports none, so its whole spend is unreported.",
		Type:   TypeCounter,
		Labels: []string{"direction"},
	})
)

// Model relay label values.
const (
	ModelRelayAllowed  = "allowed"
	ModelRelayRefused  = "refused"
	ModelRelayEnded    = "ended"
	ModelRelayRejected = "rejected"

	ModelRelayInput      = "input"
	ModelRelayOutput     = "output"
	ModelRelayCacheRead  = "cache_read"
	ModelRelayCacheWrite = "cache_write"

	ModelRelayUnreported   = "unreported"
	ModelRelayOverreported = "overreported"
)

// What a hub process adopting a run brings back of what the run's lease feeds
// (Task 20383): its git proxy, Kubernetes monitor and egress sessions, and its
// GitHub App token slots — and, since Task 20390, the CI relay sessions a hub
// process restores for the job call that presents one. Per process, like the
// leases themselves: the member that restores counts its restores.
var (
	SessionRestores = Default.MustRegister(Definition{
		Name:   "cloop_proxy_session_restores_total",
		Help:   "Sessions and GitHub App token slots a hub process adopting a run, or receiving a CI job's call, tried to bring back, by kind (git, kube, egress, app_token, ci, model) and outcome (restored; refused — its grant or rule was revoked, expired or narrowed while no process held it; expired — it lapsed first; lost — another process restored it first; failed — its credential could not be re-derived for a reason that may pass, and it is retried).",
		Type:   TypeCounter,
		Labels: []string{"kind", "outcome"},
	})
)

// SessionRestores label values.
const (
	RestoreKindGit      = "git"
	RestoreKindKube     = "kube"
	RestoreKindEgress   = "egress"
	RestoreKindAppToken = "app_token"
	RestoreKindCI       = "ci"
	RestoreKindModel    = "model"

	RestoreRestored = "restored"
	RestoreRefused  = "refused"
	RestoreExpired  = "expired"
	RestoreLost     = "lost"
	RestoreFailed   = "failed"
)

// What a hub process adopting a run made of each credential the run's owner
// row names (Task 20451): its secret leases, its workspace lease and its
// egress sessions. Every attempt is counted, so a takeover the store could not
// decide shows as retrying until its last attempt counts what it came to. Per
// process: the member that adopts the run counts its takeovers.
var (
	LeaseTakeovers = Default.MustRegister(Definition{
		Name:   "cloop_lease_takeovers_total",
		Help:   "Attempts by a hub process adopting a run to take over a credential the run's owner row names, by kind (run — a secret lease; workspace — the lease a pinned git session stands on; egress — an egress proxy session) and outcome (taken_over; moved — another process holds it; not_found — released, or never recorded; revoked — revoked while no process held it, and taken back; refused — lapsed, or its grant was withdrawn; retrying — nothing could be decided, the store unreadable for a moment, and it is tried again; failed — still undecided when it lapsed or its run ended, recorded on the run).",
		Type:   TypeCounter,
		Labels: []string{"kind", "outcome"},
	})
)

// LeaseTakeovers label values.
const (
	TakeoverKindRun       = "run"
	TakeoverKindWorkspace = "workspace"
	TakeoverKindEgress    = "egress"

	TakeoverTakenOver = "taken_over"
	TakeoverMoved     = "moved"
	TakeoverNotFound  = "not_found"
	TakeoverRevoked   = "revoked"
	TakeoverRefused   = "refused"
	TakeoverRetrying  = "retrying"
	TakeoverFailed    = "failed"
)

// Quotas and admission control.
//
// These four preserve the names and label schemas the hand-built exposition
// used before this registry existed, because an operator's scrape config and
// recording rules are already written against them. Moving them here changes
// nothing an operator sees and gains them the ceiling, the escaping, and the
// stable ordering that every other metric gets.
//
// cloop_quota_limit and cloop_quota_usage are the one place the hub labels by
// identity, and they are the exception that the collector-reset rule makes
// safe: both Reset before every scrape, so their cardinality is the number of
// identities the hub is accounting *right now*, not the number it has ever
// seen. A tenant cannot grow them by churning. The raised ceiling bounds even
// that, at a hub far larger than the ceiling on identities a single hub is
// expected to serve.
//
// The gauges here describe state every member of a hub cluster shares — the
// policy, the usage the enforcers synchronise through the database, the
// project registry — so they are exported by the leader only. The denials
// counter is each member's own refusals and is exported by all of them.
const quotaIdentityCeiling = 4096

var (
	QuotaEnforcementEnabled = Default.MustRegister(Definition{
		Name: "cloop_quota_enforcement_enabled",
		Help: "Whether a per-identity quota policy is in force. Exported by the cluster leader only.",
		Type: TypeGauge,
	})

	QuotaLimit = Default.MustRegister(Definition{
		Name:      "cloop_quota_limit",
		Help:      "Configured ceiling per identity and resource. Exported by the cluster leader only.",
		Type:      TypeGauge,
		Labels:    []string{"identity", "resource"},
		MaxSeries: quotaIdentityCeiling,
	})

	QuotaUsage = Default.MustRegister(Definition{
		Name:      "cloop_quota_usage",
		Help:      "Live consumption per identity and resource. Exported by the cluster leader only.",
		Type:      TypeGauge,
		Labels:    []string{"identity", "resource"},
		MaxSeries: quotaIdentityCeiling,
	})

	QuotaDenials = Default.MustRegister(Definition{
		Name:   "cloop_quota_denials_total",
		Help:   "Admission refusals since this hub started, by resource.",
		Type:   TypeCounter,
		Labels: []string{"resource"},
	})

	QuotaIdentities = Default.MustRegister(Definition{
		Name: "cloop_quota_identities",
		Help: "Identities the hub is currently accounting. Exported by the cluster leader only.",
		Type: TypeGauge,
	})

	ProjectsRegistered = Default.MustRegister(Definition{
		Name: "cloop_projects_registered",
		Help: "Projects in the hub registry. Exported by the cluster leader only.",
		Type: TypeGauge,
	})
)

// The usage ledger (Task 20524): what each customer used, recorded by the hub
// process that observed it (pkg/metering). Counters, so every member counts the
// events it wrote, and the cluster's sum is what the ledger gained. An event
// another member wrote first is written once and counted once, by that member.
//
// kind is pkg/metering's Kind* (model_tokens, model_cost_usd,
// executor_seconds, storage_gb_hours, egress_bytes, and the cloud costs
// cloud_compute_estimate, cloud_cost_actual, cloud_cost_markup), source its
// Source* (model_relay, ci_relay, run_outcome, run_meter, helper, pool_storage,
// egress_proxy, cloud_estimate, cloud_billing), reason one of the
// UsageDropped* values below.
var (
	UsageEventsRecorded = Default.MustRegister(Definition{
		Name:   "cloop_usage_events_recorded_total",
		Help:   "Usage events this hub process wrote to the usage ledger, by kind (model_tokens, model_cost_usd, executor_seconds, storage_gb_hours, egress_bytes, cloud_compute_estimate, cloud_cost_actual, cloud_cost_markup) and source (model_relay, ci_relay, run_outcome, run_meter, helper, pool_storage, egress_proxy, cloud_estimate, cloud_billing). An event another hub process had already written is not counted again.",
		Type:   TypeCounter,
		Labels: []string{"kind", "source"},
	})

	UsageEventsDropped = Default.MustRegister(Definition{
		Name:   "cloop_usage_events_dropped_total",
		Help:   "Usage this hub process observed and did not record, by kind and reason: store_error (the ledger could not be written, and nothing retries this event) or invalid (a negative or non-finite quantity, an unknown kind, or no time or id). Anything above zero is usage no customer is billed for.",
		Type:   TypeCounter,
		Labels: []string{"kind", "reason"},
	})
)

// UsageEventsDropped reasons.
const (
	UsageDroppedStoreError = "store_error"
	UsageDroppedInvalid    = "invalid"
)

// Cloud cost pass-through (Task 20526): what the cloud bills for customers'
// dedicated nodes, estimated as they run and replaced by the cloud's billed
// figures once a day (pkg/cloudcost). The cluster leader syncs; the gauges
// describe the shared database, so only the leader exports them, and the
// counters are per process.
//
// `cloud` is the provider whose bill is passed through (azure). `outcome` is
// CloudCostSync* below, `api` CloudCostAPI* below. `currency` is the ISO 4217
// code the cloud billed in, a handful at most.
var (
	CloudCostSyncAge = Default.MustRegister(Definition{
		Name:   "cloop_cloud_cost_sync_age_seconds",
		Help:   "Seconds since the cloud's billed figures were last synced, by cloud: since the last sync that finished, or, for one that never has, since the first attempt. cloop hub doctor fails above 48 hours. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"cloud"},
	})

	CloudCostUnattributed = Default.MustRegister(Definition{
		Name:      "cloop_cloud_cost_unattributed",
		Help:      "Cloud cost billed this UTC month that no customer could be attributed — untagged resources, tags naming no customer or pool the hub knows, tags the hub's record of the pool contradicts — in the currency billed, by cloud and currency. The provider carries it; it is never spread over the customers. Exported by the cluster leader only.",
		Type:      TypeGauge,
		Labels:    []string{"cloud", "currency"},
		MaxSeries: 16,
	})

	CloudCostSyncs = Default.MustRegister(Definition{
		Name:   "cloop_cloud_cost_syncs_total",
		Help:   "Syncs of the cloud's billed figures this hub process ran, by cloud and outcome: ok, error (the cloud or the database failed; tried again within the hour), throttled (the cloud asked the hub to wait longer than it waits; tried again when it said).",
		Type:   TypeCounter,
		Labels: []string{"cloud", "outcome"},
	})

	CloudCostThrottled = Default.MustRegister(Definition{
		Name:   "cloop_cloud_cost_throttled_total",
		Help:   "Answers from a cloud API that told this hub process to wait (HTTP 429), by cloud and API: cost_query (Cost Management), retail_prices, token (the sign-in). Each was waited out, up to ten minutes, or ended the sync for later.",
		Type:   TypeCounter,
		Labels: []string{"cloud", "api"},
	})
)

// Billing (Task 20528): what the hub reports to a billing system, and the
// notifications it takes from one (pkg/billing). The cluster leader reports;
// any member takes a notification. The counters are per process, the gauges
// describe the shared journal and are exported by the leader alone.
//
// `processor` is the billing system (stripe, paypal). `kind` is BillingKind* below,
// `outcome` BillingReport* or BillingWebhook*, `state` a journal state
// (pending, sent, unconfirmed, skipped).
var (
	BillingReports = Default.MustRegister(Definition{
		Name:   "cloop_billing_reports_total",
		Help:   "Requests this hub process sent the billing system from the billing journal, by processor, kind (customer, usage, pass_through, invoice) and outcome: sent (confirmed), retry (failed, sent again later under the same idempotency key) or unconfirmed (sent without an answer longer ago than the billing system keeps idempotency keys, and held for a person to settle).",
		Type:   TypeCounter,
		Labels: []string{"processor", "kind", "outcome"},
	})

	BillingWebhookEvents = Default.MustRegister(Definition{
		Name:   "cloop_billing_webhook_events_total",
		Help:   "Notifications this hub process took at the billing webhook, by processor and outcome: applied (an account's standing changed), unchanged (read back, nothing changed), ignored (nothing to act on), replay (an event acted on already), refused (no valid signature, or one older than the tolerance), limited (over the webhook's rate limit), too_large (a body over the limit), error (could not be acted on; the billing system retries).",
		Type:   TypeCounter,
		Labels: []string{"processor", "outcome"},
	})

	BillingJournalRows = Default.MustRegister(Definition{
		Name:   "cloop_billing_journal_rows",
		Help:   "Rows of the billing journal by processor and state: pending (to send), sent, unconfirmed (a person must settle them before anything is sent again for them) and skipped. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"processor", "state"},
	})

	BillingOldestPending = Default.MustRegister(Definition{
		Name:   "cloop_billing_oldest_pending_seconds",
		Help:   "Seconds since the oldest billing journal row still pending was planned, by processor: 0 when none is. Usage the billing system has not confirmed for hours means its invoices will lack it. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"processor"},
	})
)

// BillingReports kinds and outcomes, and BillingWebhookEvents outcomes.
const (
	BillingKindCustomer    = "customer"
	BillingKindUsage       = "usage"
	BillingKindPassThrough = "pass_through"
	BillingKindInvoice     = "invoice"

	BillingReportSent        = "sent"
	BillingReportRetry       = "retry"
	BillingReportUnconfirmed = "unconfirmed"

	BillingWebhookApplied   = "applied"
	BillingWebhookUnchanged = "unchanged"
	BillingWebhookIgnored   = "ignored"
	BillingWebhookReplay    = "replay"
	BillingWebhookRefused   = "refused"
	BillingWebhookLimited   = "limited"
	BillingWebhookTooLarge  = "too_large"
	BillingWebhookError     = "error"
)

// CloudCostSyncs outcomes and CloudCostThrottled APIs.
const (
	CloudCostSyncOK        = "ok"
	CloudCostSyncError     = "error"
	CloudCostSyncThrottled = "throttled"

	CloudCostAPICostQuery    = "cost_query"
	CloudCostAPIRetailPrices = "retail_prices"
	CloudCostAPIToken        = "token"
)

// Disk (Task 20381). Per process, not per cluster: each member reports the
// volumes it writes to — the one holding its control-plane .cloop and those of
// the projects registered with it, deduplicated by device — so a member whose
// disk fills shows up as itself. Several members on one volume each report it;
// aggregate with max() or min() by volume, not sum().
//
// `volume` is the mount point, a closed set at scrape time: the collector
// resets the family before every run, so its cardinality is the number of
// filesystems the hub writes to now, capped by DiskVolumesMax.
var (
	DiskFreeBytes = Default.MustRegister(Definition{
		Name:      "cloop_hub_disk_free_bytes",
		Help:      "Free space this hub process could still write on each volume it writes to, by mount point: its own state volume and its projects'. Runs pause below orchestrator.min_free_disk_mb. Each cluster member reports its own.",
		Type:      TypeGauge,
		Labels:    []string{"volume"},
		MaxSeries: DiskVolumesMax,
	})
)

// DiskVolumesMax caps the volumes cloop_hub_disk_free_bytes reports. A hub
// writes to a handful of filesystems; one registering projects on hundreds is
// past what a per-volume series is good for.
const DiskVolumesMax = 32

// Settings → Hub health (Task 20446): the doctor's checks a hub member runs on
// itself. A report is made on a cadence (ui.hub_health_interval) and pushed to
// the dashboards that may read it, so its rate is the member's, not its
// audience's: an administrator's open tab used to cost one run a minute, and a
// rate well above one per cadence per member is a regression of that kind.
//
// `trigger` is why the run was made — schedule (the cadence came round),
// config (a configuration file changed), event (an executor, CA rotation or
// sealing-key change), rerun (Run the checks again) or request (a read found no
// report it could serve) — a closed set declared in pkg/ui. Counters, so each
// member counts its own.
var (
	HubHealthReports = Default.MustRegister(Definition{
		Name:   "cloop_hub_health_reports_total",
		Help:   "Hub health reports this hub member computed of itself, by trigger (schedule, config, event, rerun, request). Made on the member's cadence, not per open dashboard: a rate far above one per ui.hub_health_interval is reports made on behalf of readers.",
		Type:   TypeCounter,
		Labels: []string{"trigger"},
	})
)

// The control-plane database (Task 20392). Its write-ahead log takes every
// write before a checkpoint copies it into the database, and SQLite never
// shrinks the file on its own: read-write connections trim it to 64 MiB when
// they start it over, and the leader's janitor truncates it after each
// retention pass and every minute while it is larger. One file in the shared
// database's directory, so exported by the cluster leader only.
var (
	StateDBWALBytes = Default.MustRegister(Definition{
		Name: "cloop_statedb_wal_bytes",
		Help: "Size of the control-plane database's write-ahead log (.cloop/state.db-wal) in bytes. Read-write connections trim it to 64 MiB when they restart it and the leader truncates it while it is larger, so one that stays above that is held open by a reader or written only by builds that predate the limit. Exported by the cluster leader only.",
		Type: TypeGauge,
	})
)

// The audit trail's own losses and its off-database checkpoints (Task 20404).
//
// An append that fails leaves nothing in a hash chain, so statedb counts it on
// the way out of its append path, where no caller can skip the counting, and
// later writes an audit.gap row saying what was lost. The two counters are the
// two halves of that: events lost, and events since recorded as lost. Their
// difference is what this process still owes the trail. Counters, so each
// cluster member counts its own and sum() is the cluster's.
//
// `chain` is the role of the database handle (AuditChain*) and `reason` the
// failure class (AuditFail*): both closed sets, and neither names a database,
// because a project path in a label is a series per project.
var (
	AuditAppendFailures = Default.MustRegister(Definition{
		Name:   "cloop_audit_append_failures_total",
		Help:   "Audit events that could not be appended to a hash chain, by the role of the database handle and the failure class. Every one is later recorded in that chain as part of an audit.gap row, or reported on stderr if the process exits first.",
		Type:   TypeCounter,
		Labels: []string{"chain", "reason"},
	})

	AuditGapEvents = Default.MustRegister(Definition{
		Name:   "cloop_audit_gap_events_total",
		Help:   "Lost audit events that have been written into their chain as part of an audit.gap row, by the role of the database handle. Trails cloop_audit_append_failures_total by what is still unrecorded.",
		Type:   TypeCounter,
		Labels: []string{"chain"},
	})

	AuditCheckpoints = Default.MustRegister(Definition{
		Name:   "cloop_audit_checkpoints_total",
		Help:   "Audit head checkpoints the cluster leader wrote off the database, by outcome: signed under CLOOP_SECRET_KEY, unsigned because the hub has no key, or failed to reach the configured file.",
		Type:   TypeCounter,
		Labels: []string{"outcome"},
	})
)

// Audit forwarding (Task 20426): the leader ships every chain's rows to the
// sinks in audit.forward, advancing a cursor per sink and chain only once the
// sink acknowledges.
//
// `sink` is the one label in the catalog whose values are not declared in Go
// source, and it is closed anyway: the values are the names of the configured
// sinks, which the hub's own configuration declares — at most
// config.AuditForwardMaxSinks of them, each a short lower-case token — not
// anything a tenant or a request can choose. The counter can accumulate a
// series for a sink renamed or removed since the process started, which is
// bounded by how often an operator edits the file; the two gauges are
// collector-backed and Reset every scrape, so they name only the sinks in
// force. `outcome` is AuditForward*.
//
// The gauges describe the shared database — the same rows, cursors and
// backlog whichever member reads them — so only the leader exports them.
var (
	AuditForwardRows = Default.MustRegister(Definition{
		Name:   "cloop_audit_forward_rows_total",
		Help:   "Audit rows the forwarder handled, by sink and outcome: delivered (the sink acknowledged them), truncated (acknowledged with the payload left out to fit the sink's message size), failed (a send that failed; the rows are sent again), lost (rows the sink can no longer receive: pruned before it acknowledged them, or missing from the chain).",
		Type:   TypeCounter,
		Labels: []string{"sink", "outcome"},
	})

	AuditForwardLag = Default.MustRegister(Definition{
		Name:   "cloop_audit_forward_lag_seconds",
		Help:   "Age of the oldest audit row the sink has not acknowledged, across every chain the hub serves; 0 when it is caught up. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"sink"},
	})

	AuditForwardBacklog = Default.MustRegister(Definition{
		Name:   "cloop_audit_forward_backlog_rows",
		Help:   "Audit rows written but not yet acknowledged by the sink, across every chain the hub serves. The backlog is read from the database, never held in memory. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"sink"},
	})
)

// Approval notifications (Task 20427): the leader posts a notice to every
// webhook in notifications.webhooks when a grant request is filed, twelve
// hours from lapsing, decided, withdrawn or lapsed, and when an API token
// starts waiting for an administrator.
//
// `sink` is the webhook's name, closed for the reason audit forwarding's is:
// the hub's own configuration declares the values, at most
// config.NotificationsMaxWebhooks of them, each a short lower-case token.
// `event` is config.NotifyEvent* (7 values), or `test` for the message
// Settings sends to check a webhook, and `outcome` ApprovalNotify*. Counters
// only, so every member may count what it sent: only the leader sends notices
// (a test goes from whichever member served it), and the sum over a cluster is
// the cluster's total.
var ApprovalNotifications = Default.MustRegister(Definition{
	Name:   "cloop_approval_notifications_total",
	Help:   "Approval notices handled per webhook, by event and outcome: delivered (the webhook acknowledged it), failed (one send that failed; the notice is retried), dropped (given up on after its retries, refused for good, or a day old), superseded (the request or token was settled before the notice went out, so it was not sent).",
	Type:   TypeCounter,
	Labels: []string{"sink", "event", "outcome"},
})

// Knowledge syncs (Task 20470): the hub-cluster leader syncs every enabled
// knowledge source on the source's interval, and any member runs a sync a
// person asks for — each under the source's lease, so never two at once.
//
// `kind` is the connector's kind: one of the connectors this build registers
// (pkg/knowledge's registry, populated from source code: confluence, jira),
// or KnowledgeKindUnknown for a source of a kind it has none for. `outcome`
// is knowledge.Status* (ok, error, interrupted), `change` KnowledgeChange*
// below, `reason` knowledge.Reason* (6 values). The histogram and the
// counters are per process — each member counts the syncs it ran, and the sum
// is the cluster's. The index gauges describe the shared database, so only the
// leader exports them.
var (
	KnowledgeSyncDuration = Default.MustRegister(Definition{
		Name:    "cloop_knowledge_sync_duration_seconds",
		Help:    "How long each knowledge source sync ran, by connector kind and outcome: ok, error, or interrupted (the hub process running it stopped, or stopped leading its cluster; the sync resumes from its cursor).",
		Type:    TypeHistogram,
		Labels:  []string{"kind", "outcome"},
		Buckets: []float64{0.1, 0.5, 1, 5, 15, 60, 300, 900, 1800, 3600},
	})

	KnowledgeDocumentsIndexed = Default.MustRegister(Definition{
		Name:   "cloop_knowledge_documents_indexed_total",
		Help:   "Documents knowledge syncs handled, by connector kind and change: created and updated (chunked and indexed), unchanged (listed again, its content the same, not chunked again), deleted (the source reported it deleted), removed (a full listing's sweep or a reconciliation found it gone), rejected (malformed, left out).",
		Type:   TypeCounter,
		Labels: []string{"kind", "change"},
	})

	KnowledgeSyncErrors = Default.MustRegister(Definition{
		Name:   "cloop_knowledge_sync_errors_total",
		Help:   "Knowledge source syncs that failed, by connector kind and reason: connector (the remote failed or sent what the sync refuses), credential (the source's secret could not be opened), panic, lease (the sync lost its source's lease), unavailable (no connector of its kind, or no secret store), storage (the hub's database). A sync overtaken by a change to its source is interrupted, not failed.",
		Type:   TypeCounter,
		Labels: []string{"kind", "reason"},
	})

	KnowledgeIndexDocuments = Default.MustRegister(Definition{
		Name:   "cloop_knowledge_index_documents",
		Help:   "Documents the hub's knowledge index holds, by connector kind; the tombstones of deleted documents are not among them. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"kind"},
	})

	KnowledgeIndexChunks = Default.MustRegister(Definition{
		Name:   "cloop_knowledge_index_chunks",
		Help:   "Chunks — full-text index entries — the hub's knowledge index holds, by connector kind. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"kind"},
	})

	KnowledgeIndexBytes = Default.MustRegister(Definition{
		Name:   "cloop_knowledge_index_bytes",
		Help:   "Text the hub's knowledge index was made from, in bytes of the documents' bodies, by connector kind. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"kind"},
	})
)

// Knowledge search and semantic retrieval (Task 20471). With
// knowledge.embeddings on, each chunk gets a vector from the configured
// embedding endpoint during its source's sync, and a search fuses the full-text
// index's ranking with a brute-force cosine scan of the searching project's
// vectors; when the query cannot be embedded the search ranks by words alone.
//
// `retrieval` is knowledge.Retrieval* (lexical, hybrid, fallback), `purpose`
// KnowledgeEmbedPurpose* below, `outcome` KnowledgeEmbedRequest* or
// KnowledgeEmbedChunk* below, `kind` as for the syncs. Every family but the
// index gauge is per process — each member counts its own searches and the
// syncs it ran — and the gauge describes the shared database, so only the
// leader exports it.
var (
	KnowledgeSearches = Default.MustRegister(Definition{
		Name:   "cloop_knowledge_searches_total",
		Help:   "Knowledge searches, by how they ranked: lexical (by words alone; semantic retrieval is off), hybrid (the full-text ranking fused with the vector ranking), fallback (semantic retrieval is on, and the query could not be embedded — the endpoint down, slow, refusing its key, or answering with a vector of the wrong length — so the search ranked by words alone).",
		Type:   TypeCounter,
		Labels: []string{"retrieval"},
	})

	KnowledgeSearchVectorsCompared = Default.MustRegister(Definition{
		Name: "cloop_knowledge_search_vectors_compared_total",
		Help: "Vectors hybrid knowledge searches compared their query with — the current vectors of the sources bound to each searching project, at most knowledge.embeddings.max_candidates per search. Divided by cloop_knowledge_searches_total{retrieval=\"hybrid\"}, the vectors one search compares.",
		Type: TypeCounter,
	})

	KnowledgeSearchVectorScanDuration = Default.MustRegister(Definition{
		Name:    "cloop_knowledge_search_vector_scan_seconds",
		Help:    "How long each hybrid knowledge search took to compare its query with the vectors of the searching project's bound sources: the brute-force cosine scan, which grows with the project's knowledge.",
		Type:    TypeHistogram,
		Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	})

	KnowledgeSearchVectorsCapped = Default.MustRegister(Definition{
		Name: "cloop_knowledge_search_vectors_capped_total",
		Help: "Hybrid knowledge searches whose project's sources held more current vectors than knowledge.embeddings.max_candidates: the query was compared with that many, and the rest were found by their words alone.",
		Type: TypeCounter,
	})

	KnowledgeEmbeddingRequests = Default.MustRegister(Definition{
		Name:   "cloop_knowledge_embedding_requests_total",
		Help:   "Requests to the knowledge embedding endpoint, by purpose — document (a sync's batch of chunks) or query (a search's) — and outcome: ok, error (it failed, timed out, or answered an error), rejected (it answered with vectors the hub refuses: too many or too few, of the wrong length, or not finite), skipped (a query not sent because the endpoint failed within the last 30 seconds).",
		Type:   TypeCounter,
		Labels: []string{"purpose", "outcome"},
	})

	KnowledgeEmbeddingRequestDuration = Default.MustRegister(Definition{
		Name:    "cloop_knowledge_embedding_request_duration_seconds",
		Help:    "How long each request to the knowledge embedding endpoint took, by purpose: document or query.",
		Type:    TypeHistogram,
		Labels:  []string{"purpose"},
		Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60},
	})

	KnowledgeEmbeddedChunks = Default.MustRegister(Definition{
		Name:   "cloop_knowledge_embedded_chunks_total",
		Help:   "Chunks the embedding passes of knowledge syncs handled, by connector kind and outcome: embedded (given a new vector), reused (their document changed and their own text did not, so they kept their vector), failed (sent to the endpoint and given no usable vector; they wait for the next sync).",
		Type:   TypeCounter,
		Labels: []string{"kind", "outcome"},
	})

	KnowledgeIndexVectors = Default.MustRegister(Definition{
		Name:   "cloop_knowledge_index_vectors",
		Help:   "Chunks of the hub's knowledge index with a vector of the configured embedding model — current, or awaiting their source's next sync — by connector kind; 0 while knowledge.embeddings is off. Exported by the cluster leader only.",
		Type:   TypeGauge,
		Labels: []string{"kind"},
	})
)

// What a request to the embedding endpoint was for, and how it went; what an
// embedding pass did with one chunk.
const (
	KnowledgeEmbedPurposeDocument = "document"
	KnowledgeEmbedPurposeQuery    = "query"

	KnowledgeEmbedRequestOK       = "ok"
	KnowledgeEmbedRequestError    = "error"
	KnowledgeEmbedRequestRejected = "rejected"
	KnowledgeEmbedRequestSkipped  = "skipped"

	KnowledgeEmbedChunkEmbedded = "embedded"
	KnowledgeEmbedChunkReused   = "reused"
	KnowledgeEmbedChunkFailed   = "failed"
)

// Project moves (Task 20494): a move stops a project's run, captures its
// source into the hub's move store, switches its binding and seeds and checks
// the target, one phase at a time (pkg/projectmove). A cluster runs each move
// on the one member holding its lease, so the counters are per process and
// their sum is the cluster's. `outcome` on the totals is the phase a move
// ended in (done, failed, rolled_back); `phase` is one of the open phases
// (preflight's time is the request's, and is not timed) and `outcome` on the
// histogram ok or failed.
var (
	ProjectMoves = Default.MustRegister(Definition{
		Name:   "cloop_project_moves_total",
		Help:   "Project moves that ended, by outcome: done (the target was verified to hold what was captured), failed (a phase before the switch failed; the binding never changed), rolled_back (the seed or the verification failed after the switch, and the binding was put back).",
		Type:   TypeCounter,
		Labels: []string{"outcome"},
	})

	ProjectMovePhaseDuration = Default.MustRegister(Definition{
		Name:    "cloop_project_move_phase_duration_seconds",
		Help:    "How long each phase of a project move ran on this hub process, by phase (quiesce, capture, switch, seed, verify) and outcome (ok or failed). A phase run again after a hub restart is timed again.",
		Type:    TypeHistogram,
		Labels:  []string{"phase", "outcome"},
		Buckets: []float64{0.1, 0.5, 1, 5, 15, 60, 300, 900, 1800},
	})

	ProjectMoveCapturedBytes = Default.MustRegister(Definition{
		Name: "cloop_project_move_captured_bytes_total",
		Help: "Bytes project moves wrote into the hub's move store: the bundle of each source's repository and the tar of its .cloop files.",
		Type: TypeCounter,
	})
)

// Schedule dispatch (Task 20545). The cluster leader fires every project's
// schedules (pkg/scheduler): it claims each due firing, creates its task and,
// when the project has no run, starts one acting for the schedule's owner. A
// member that took over finishes what a stopped one claimed, so the counters
// are per process and their sum is the cluster's. `outcome` is
// schedule.Outcome (created, skipped_overlap, skipped_missed, skipped_refused,
// skipped_owner) or failed; `run` is schedule.Run without due.
var (
	ScheduleFirings = Default.MustRegister(Definition{
		Name:   "cloop_schedule_firings_total",
		Help:   "Schedule firings this hub process settled, by outcome: created (the firing's task exists, whether this process claimed it or finished a claim another left), skipped_overlap (an earlier task of the schedule is unfinished), skipped_missed (claimed later than the grace after downtime, under the skip policy), skipped_refused (a gate the run must pass refused it: a budget, a quota, the owner's credential, a held customer, the disk floor), skipped_owner (the owner may no longer be acted for; the schedule is disabled), failed (the claim was made but its task could not be created yet; a later pass finishes it).",
		Type:   TypeCounter,
		Labels: []string{"outcome"},
	})

	ScheduleLag = Default.MustRegister(Definition{
		Name:    "cloop_schedule_lag_seconds",
		Help:    "How long after it was due each schedule firing was claimed, whatever it then did. A firing claimed later than the grace (ten minutes) is a missed one, and its schedule's missed-run policy decides it.",
		Type:    TypeHistogram,
		Buckets: []float64{1, 5, 15, 30, 60, 300, 600, 1800, 3600, 21600, 86400},
	})

	ScheduleRuns = Default.MustRegister(Definition{
		Name:   "cloop_schedule_runs_total",
		Help:   "What firings that created a task did about a run of their project, by run: started, queued (for an executor pool's runner), handed (to the hub member holding the project's device), joined (a run was in progress), gate (the task is a review gate), held (a review gate earlier in the plan stops any run), refused (a gate refused the run after the task was created), failed (the dispatch failed), settled (the task was no longer waiting when a later pass decided its run).",
		Type:   TypeCounter,
		Labels: []string{"run"},
	})
)

// ScheduleFiringFailed is the outcome of a firing this process claimed and
// could not create the task of yet.
const ScheduleFiringFailed = "failed"

// What a knowledge sync did with one document, and the kind of a source this
// build has no connector for.
const (
	KnowledgeChangeCreated   = "created"
	KnowledgeChangeUpdated   = "updated"
	KnowledgeChangeUnchanged = "unchanged"
	KnowledgeChangeDeleted   = "deleted"
	KnowledgeChangeRemoved   = "removed"
	KnowledgeChangeRejected  = "rejected"

	KnowledgeKindUnknown = "unknown"
)

// What became of one approval notice at one webhook.
const (
	ApprovalNotifyDelivered  = "delivered"
	ApprovalNotifyFailed     = "failed"
	ApprovalNotifyDropped    = "dropped"
	ApprovalNotifySuperseded = "superseded"
)

// What became of audit rows the forwarder handled.
const (
	AuditForwardDelivered = "delivered"
	AuditForwardTruncated = "truncated"
	AuditForwardFailed    = "failed"
	AuditForwardLost      = "lost"
)

// Audit metric label values.
const (
	// The role of the database handle an audit append went through
	// (statedb.Role).
	AuditChainControlPlane = "control-plane"
	AuditChainProject      = "project"
	AuditChainUnclassified = "unclassified"

	// Why an audit append failed.
	AuditFailLocked   = "locked"
	AuditFailReadOnly = "readonly"
	AuditFailFull     = "full"
	AuditFailIO       = "io"
	AuditFailClosed   = "closed"
	AuditFailOther    = "other"

	// What became of one checkpoint record.
	AuditCheckpointSigned   = "signed"
	AuditCheckpointUnsigned = "unsigned"
	AuditCheckpointFailed   = "failed"
)

// Bounded reason vocabularies used by call sites whose own packages have no
// enumeration to borrow. Declaring them here rather than as string literals at
// the call site is what keeps the label a closed set: a typo becomes a compile
// error instead of a new series.
const (
	// Task failure reasons. disk_limit is a run its executor stopped because
	// the workspace grew past its disk limit (Task 20405).
	FailStart     = "start"
	FailRun       = "run"
	FailCancelled = "cancelled"
	FailDiskLimit = "disk_limit"

	// Lease lifecycle events.
	LeaseIssued  = "issued"
	LeaseRenewed = "renewed"
	LeaseRevoked = "revoked"
	LeaseExpired = "expired"

	// Session termination reasons. The last two are the endings neither the
	// user nor an operator chose: the identity provider refusing to renew the
	// grant, and the per-identity session quota making room for a new one.
	SessionIdleEvicted     = "idle_evicted"
	SessionAbsoluteExpired = "absolute_expired"
	SessionAdminRevoked    = "admin_revoked"
	SessionSelfLogout      = "self_logout"
	SessionIdPRevoked      = "idp_revoked"
	SessionQuotaEvicted    = "quota_evicted"

	// API token verification failures: one per pkg/apitoken sentinel, and
	// store_error for a token the hub could not check at all.
	TokenMalformed  = "malformed"
	TokenNotFound   = "not_found"
	TokenBadSecret  = "bad_secret"
	TokenRevoked    = "revoked"
	TokenExpired    = "expired"
	TokenNoRoles    = "no_roles"
	TokenStoreError = "store_error"

	// Egress refusals: one per pkg/egressbroker denial sentinel. expired
	// covers both an expired grant and an expired session.
	EgressNoGrant            = "no_grant"
	EgressRevoked            = "revoked"
	EgressExpired            = "expired"
	EgressHostNotAllowed     = "host_not_allowed"
	EgressPortNotAllowed     = "port_not_allowed"
	EgressMethodNotAllowed   = "method_not_allowed"
	EgressDestinationBlocked = "destination_blocked"
	EgressQuotaExhausted     = "quota_exhausted"

	// Refusals on a destination the egress proxy presents a credential to
	// (Task 20538).
	//
	// binding_refused: the broker would not present the binding that names
	// the request — unbound, its secret gone, a scheme the proxy does not
	// present — or the request asked the server to read it as another
	// method. cleartext: plain HTTP to a host a credential is bound to, by
	// no binding that accepts cleartext. websocket: an upgrade no binding
	// allows. misdirected: a Host, an absolute-form target or a TLS server
	// name that disagrees with the CONNECT the connection was opened for.
	// protocol: a request the proxy presents nothing on by design (HTTP/1.0,
	// TRACE, CONNECT, an upgrade to another protocol). upstream_tls: the
	// destination's certificate did not verify. unscrubbable: an answer in an
	// encoding the proxy cannot scrub of the credential.
	InjectionBindingRefused = "binding_refused"
	InjectionCleartext      = "cleartext"
	InjectionWebSocket      = "websocket"
	InjectionMisdirected    = "misdirected"
	InjectionProtocol       = "protocol"
	InjectionUpstreamTLS    = "upstream_tls"
	InjectionUnscrubbable   = "unscrubbable"
	// connection_limit: a session asked for more connections terminated at
	// once than one session may have.
	InjectionConnectionLimit = "connection_limit"
	// The failures of the schemes the proxy computes per request (Task
	// 20539). body_too_large: a body a digest or SigV4 credential needs held
	// was larger than the proxy holds. busy: the proxy was holding as many
	// bodies as it may. token_endpoint: no access token could be obtained
	// for an OAuth 2.0 credential — the endpoint was not allowed for the run,
	// unreachable, refused the client or answered with no usable token.
	// challenge: a destination's 401 offered no Digest challenge the proxy
	// answers. signing: a request a SigV4 credential cannot sign, such as one
	// whose payload the workload signs chunk by chunk. credential_rejected:
	// the destination answered the credential presented with 401, which is
	// relayed to the run.
	InjectionBodyTooLarge       = "body_too_large"
	InjectionBusy               = "busy"
	InjectionTokenEndpoint      = "token_endpoint"
	InjectionChallenge          = "challenge"
	InjectionSigning            = "signing"
	InjectionCredentialRejected = "credential_rejected"
	// The SSH relay's (Task 20540). host_key: the server presented a host
	// key the credential's pin does not name, and the relay did not log in.
	// user: the workload asked to log in as another user than the
	// credential's. forwarding: agent, X11 or port forwarding the binding
	// does not allow, or a channel the relay does not carry. command: a
	// program the relay does not run — a subsystem other than sftp, a git
	// service the git proxy's policy refuses the run, a disguised
	// git-receive-pack, git-lfs's commands.
	InjectionHostKey    = "host_key"
	InjectionUser       = "user"
	InjectionForwarding = "forwarding"
	InjectionCommand    = "command"

	// Generic binary results.
	ResultSuccess = "success"
	ResultFailure = "failure"
	ResultAllowed = "allowed"
	ResultDenied  = "denied"

	// Placement results.
	PlacementPlaced = "placed"
	PlacementFailed = "failed"

	// Write-back results.
	WriteBackAccepted    = "accepted"
	WriteBackRejected    = "rejected"
	WriteBackUnavailable = "unavailable"

	// Write-back frame refusals (Task 20399).
	WriteBackRefusedLate           = "late"
	WriteBackRefusedNotRequested   = "not_requested"
	WriteBackRefusedOverCap        = "over_cap"
	WriteBackRefusedExecutorBudget = "executor_budget"
	WriteBackRefusedProcessBudget  = "process_budget"

	// Merge outcomes.
	MergeClean        = "clean"
	MergeAutoResolved = "auto_resolved"
	MergeUnresolved   = "unresolved"
	MergeError        = "error"

	// Hub CA rotation: the proxies a rotation ends sessions on.
	HubCAProxyGit   = "git_proxy"
	HubCAProxyKube  = "kube_guard"
	HubCAProxyRelay = "model_relay"

	// KEK rotation phases.
	RotationTotal     = "total"
	RotationRewrapped = "rewrapped"
	RotationSkipped   = "skipped"
	RotationFailed    = "failed"

	// Egress directions.
	EgressUp   = "up"
	EgressDown = "down"
)

// CollectorSpec is one scrape-time collector for the default registry and the
// gauges it owns (see Registry.RegisterCollector, which Resets them before
// every run).
//
// Families is also how TestEveryFamilyIsRecorded knows a gauge is populated:
// a family named here counts as recorded even where no Set call names it.
type CollectorSpec struct {
	Name     string
	Families []*Metric
	Collect  Collector
}

// collectorsOnce guards RegisterCollectors so a hub that constructs more than
// one Server — every test in pkg/ui does — does not stack duplicate collectors
// on the process registry and double-count every gauge.
var collectorsOnce sync.Once

// RegisterCollectors installs scrape-time collectors on the default registry,
// at most once per process and in the order given. Calls after the first are
// no-ops, so the hub registers every collector it has in one call.
func RegisterCollectors(specs ...CollectorSpec) {
	collectorsOnce.Do(func() {
		for _, s := range specs {
			Default.RegisterCollector(s.Name, s.Collect, s.Families...)
		}
	})
}
