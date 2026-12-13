// Package config manages the .cloop/config.yaml project configuration file.
//
// Storage model (Task 20075): the canonical source remains the human-readable
// .cloop/config.yaml file, but every Save() also mirrors the serialised YAML
// into a metadata row of the project's SQLite state.db (when one exists).
// This makes config queryable alongside cost and step data, and provides a
// recovery fallback if the YAML file is lost or quarantined for corruption.
// Load() prefers YAML when present; if YAML is missing, it transparently
// rehydrates from the SQLite mirror so the project keeps working.
package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/kubernetes"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const configFile = ".cloop/config.yaml"

// Bounds for numeric config values. Centralised here so both Load()'s
// warn-and-clamp path and `cloop config set`'s reject path agree on the
// same limits, and so pkg/configvalidate can import them without hard-coding
// constants in three places.
const (
	// MaxParallel: 1..MaxParallelUpper. Zero in YAML means "not set"
	// (omitempty zero value) and stays untouched — runtime treats 0 as
	// "use default". Anything else outside the range is pathological:
	// negative spawns no workers; an absurdly large value would create
	// thousands of goroutines per parallel tick.
	MaxParallelLower = 1
	MaxParallelUpper = 64

	// Rate limiter: zero means "use HTTP server default", but if the user
	// sets a value it must be a sane positive rate / burst.
	RateLimitRPSLower   = 1.0
	RateLimitBurstLower = 1

	// Budget alert threshold percent must be 0..100. 0 is allowed and
	// disables alerting; >100 is meaningless.
	AlertThresholdMin = 0
	AlertThresholdMax = 100

	// WebSocket connection caps for the cloop ui server (Task 20090).
	// Zero in YAML means "not set" — runtime substitutes the *Default*
	// values below. Non-zero values outside the allowed band are clamped
	// back to zero (validateAndClamp) and rejected by `cloop config set`
	// (ValidateNumeric) to keep the goroutine pool bounded.
	//
	// Upper bounds are intentionally generous: 4096 total connections is
	// far above any realistic single-tenant dashboard load (a browser
	// opens at most a handful of WebSocket peers per tab) but below the
	// default Linux open-file ulimit (1024 → 4096 with `ulimit -n`).
	// Per-IP cap of 1024 is similarly headroom-laden but stops a single
	// misbehaving client from monopolising the total budget.
	WebSocketConnsLower        = 1
	WebSocketConnsUpper        = 4096
	WebSocketConnsPerIPLower   = 1
	WebSocketConnsPerIPUpper   = 1024
	WebSocketConnsDefault      = 256
	WebSocketConnsPerIPDefault = 8

	// Audit-trail retention window in days (Task 20218). Zero in YAML means
	// "keep everything", which is the pre-Task-20218 behaviour and stays the
	// default — see AuditConfig for why retention on a compliance record is
	// opt-in. Non-zero values outside the band are clamped back to zero
	// (validateAndClamp) and rejected by `cloop config set` (ValidateNumeric).
	//
	// Bounds: one day lower, because a sub-day window would prune rows a
	// running incident investigation is still reading. Ten years upper,
	// which is past every retention schedule cloop is likely to meet and
	// exists to catch a units mix-up (hours or minutes typed into a field
	// counted in days) rather than to express a policy.
	AuditRetentionDaysLower = 1
	AuditRetentionDaysUpper = 3650

	// Audit head checkpoint interval bounds (Task 20404). A minute is the
	// shortest window worth one record per chain; a day is the longest a
	// truncation should go unpinned.
	AuditCheckpointIntervalDefault = 5 * time.Minute
	AuditCheckpointIntervalLower   = time.Minute
	AuditCheckpointIntervalUpper   = 24 * time.Hour

	// Hub health cadence bounds (Task 20446): how often each hub member
	// computes its Settings → Hub health report of itself. A minute is the
	// shortest a full run of the doctor's checks is worth; an hour the longest
	// a certificate nearing expiry or a filling disk should go unannounced.
	HubHealthIntervalDefault = 5 * time.Minute
	HubHealthIntervalLower   = time.Minute
	HubHealthIntervalUpper   = time.Hour

	// Retention janitor bounds (Task 20229). Zero in YAML means "use the
	// package default" for every one of these — see RetentionConfig for why
	// this section defaults on where audit retention defaults off. Values
	// outside the band are clamped back to zero (validateAndClamp), which
	// restores the default rather than disabling the step: a mis-typed
	// interval should not silently stop a hub reclaiming its disk.
	//
	// Interval: one hour lower, because a pass walks the whole .cloop tree
	// and running it more often than that costs more I/O than the growth it
	// would find. A fortnight upper, past which an operator is not really
	// running a janitor and should say `enabled: false` instead.
	RetentionIntervalHoursLower = 1
	RetentionIntervalHoursUpper = 336

	// Keep-count: one lower, because keeping zero snapshots is expressed by
	// disabling the step, not by a keep-count that would delete the snapshot
	// written a moment ago. 10,000 upper to catch a units mix-up; the
	// directory this bounds reached 3,983 files before anything bounded it.
	RetentionKeepSnapshotsLower = 1
	RetentionKeepSnapshotsUpper = 10000

	// Archive limits, in MiB and days. Both are opt-in (zero keeps
	// everything); the bands only constrain a value an operator did set.
	RetentionArchiveMaxMBLower      = 1
	RetentionArchiveMaxMBUpper      = 1 << 20 // 1 TiB
	RetentionArchiveMaxAgeDaysLower = 1
	RetentionArchiveMaxAgeDaysUpper = 3650

	// Vacuum threshold: a fraction of the file, so the band is 0..1. The
	// lower bound is 0.01 rather than 0 because 0 means "unset, use the
	// default" — an operator who genuinely wants to vacuum unconditionally
	// is asking to rewrite a multi-gigabyte file daily, and 1% is close
	// enough to that while still being a threshold. 1 or more disables
	// vacuuming and is accepted, not clamped.
	RetentionVacuumFreeRatioLower = 0.01

	// Absolute floor beneath the ratio, in MiB. 1 MiB lower; 1 TiB upper to
	// catch a units mix-up.
	RetentionVacuumMinFreeMBLower = 1
	RetentionVacuumMinFreeMBUpper = 1 << 20

	// Ceiling on the live data an in-process VACUUM will rewrite, in MiB.
	// Same band as the floor above; the default lives in pkg/janitor.
	RetentionVacuumMaxInlineMBLower = 1
	RetentionVacuumMaxInlineMBUpper = 1 << 20

	// Row-table retention (Task 20291). These share the zero-means-default
	// convention above and add one value to it: RetentionKeepEverything opts a
	// single table out. The opt-out is needed because these limits, unlike the
	// archive's, are on by default — so an operator who wants a table kept in
	// full has to have a way to say so that is not "disable the janitor".
	RetentionProviderCallBodyAgeDaysLower = 1
	RetentionProviderCallBodyAgeDaysUpper = 3650
	RetentionTelemetryMaxAgeDaysLower     = 1
	RetentionTelemetryMaxAgeDaysUpper     = 3650
	RetentionKnowledgeDeletedDaysLower    = 1
	RetentionKnowledgeDeletedDaysUpper    = 3650
	RetentionUsageEventDaysLower          = 1
	RetentionUsageEventDaysUpper          = 3650
	RetentionUsageHourlyDaysLower         = 1
	RetentionUsageHourlyDaysUpper         = 3650
	RetentionScheduleFiringDaysLower      = 1
	RetentionScheduleFiringDaysUpper      = 3650

	// RetentionRowsLower is the floor every row ceiling shares. Below a
	// hundred, a ceiling stops bounding a table and starts emptying it, and a
	// mistyped `10` would silently discard a project's history on the next
	// pass.
	RetentionRowsLower = 100
	RetentionRowsUpper = 100_000_000

	// RetentionKeepEverything disables one row limit while leaving the rest of
	// the retention policy in force.
	RetentionKeepEverything = -1

	// HTTP request body cap for the cloop ui and cloop serve servers
	// (Task 20102). The cap protects against memory-exhaustion DoS via
	// oversized POST/PUT/PATCH payloads on the long-running daemon. Zero
	// in YAML means "not set" — runtime substitutes MaxRequestBodyBytesDefault.
	// Non-zero values outside the allowed band are clamped back to zero
	// (validateAndClamp) and rejected by `cloop config set` (ValidateNumeric).
	//
	// Bounds: 1 KiB lower (anything smaller would reject normal task PATCHes)
	// and 1 GiB upper (anything larger defeats the protection while being
	// well above any legitimate JSON payload). Default 10 MiB covers chat
	// transcripts and large bulk-edit JSON arrays with comfortable headroom.
	MaxRequestBodyBytesLower   int64 = 1 << 10  // 1 KiB
	MaxRequestBodyBytesUpper   int64 = 1 << 30  // 1 GiB
	MaxRequestBodyBytesDefault int64 = 10 << 20 // 10 MiB

	// Orchestrator per-task wall-clock timeout bounds. Zero in YAML means no
	// task timeout (Task 20148); a positive value is an explicit opt-in that
	// must fall within [Lower, Upper] (otherwise it is treated as 0 / no
	// timeout). OrchestratorTaskTimeoutMinutesDefault is retained only for
	// validation error messages and is no longer applied as a fallback.
	//
	// Lower bound is 1 minute: anything smaller would race the AI's first
	// token on every call. Upper bound is one week (7*24*60), well above
	// any legitimate single-task budget but a hard ceiling against an
	// operator hand-editing nonsense like "1000000 minutes".
	OrchestratorTaskTimeoutMinutesLower   = 1
	OrchestratorTaskTimeoutMinutesUpper   = 7 * 24 * 60
	OrchestratorTaskTimeoutMinutesDefault = 30

	// Free-space floor (Task 20381): below orchestrator.min_free_disk_mb on a
	// volume a run writes to, no task attempt or evolve round starts. Unset
	// means MinFreeDiskMBDefault; 0 switches the check (and the .cloop/reserve
	// file behind it) off.
	//
	// The default is a gigabyte because that is what one task can plausibly
	// write before its outcome is recorded — a build, a test run's scratch,
	// a few thousand plan-history snapshots — on a host whose state.db alone
	// is gigabytes. The floor is 64 MB, the same as the workspace floor: below
	// it, the check would pass on a disk too full to hold the 16 MiB reserve
	// plus one SQLite checkpoint, which is the space the check exists to keep.
	// The ceiling is the workspace ceiling, a terabyte, and is a guard against
	// a value typed in bytes or kilobytes rather than a claim about disks.
	MinFreeDiskMBDefault = 1024
	MinFreeDiskMBLower   = 64
	MinFreeDiskMBUpper   = 1 << 20 // 1 TiB

	// Container executor limits (Task 20157). Zero means "no limit
	// requested" for every one of these; a non-zero value must be usable.
	//
	// The upper bounds are not a guess at what a host has — they are a
	// guard against a typo becoming a silent non-limit. A container asked
	// for 100000 CPUs does not get them; the runtime clamps or errors, and
	// the operator believes a cap is in force that is not. Refusing the
	// value is the only outcome that keeps config honest.
	ContainerCPUsUpper = 1024.0
	// Memory floor: below ~64 MiB a Go binary cannot even start, so a
	// smaller cap would make every run fail with an unrelated-looking OOM.
	ContainerMemoryMBLower = 64
	ContainerMemoryMBUpper = 1 << 20 // 1 TiB
	// PID cap: 1 is enough for a single process; the ceiling is well above
	// any build's fan-out but below the kernel's default pid_max.
	ContainerPIDsLower = 1
	ContainerPIDsUpper = 1 << 16
	// Workspace/scratch disk bounds (Task 20179). Deliberately the same
	// numbers as the memory pair rather than a second opinion about what a
	// machine has: both bound a repo-committed request against a ceiling that
	// exists to stop a typo becoming a silent non-limit, and two different
	// sets would only invite the question of which one is authoritative.
	//
	// The floor is an error rather than a clamp, for the same reason the
	// memory floor is: clamping *up* would hand the project more than it
	// asked for, which is the direction a sandbox spec never moves in. Below
	// it, a checkout plus the harness's own scratch does not fit, and the run
	// fails on the fetch with a message about the repository rather than
	// about the limit that actually refused it.
	ContainerDiskMBLower = 64
	ContainerDiskMBUpper = 1 << 20 // 1 TiB

	// Kubernetes executor bounds (Task 20161).
	//
	// One week, matching OrchestratorTaskTimeoutMinutesUpper. Every duration
	// in the section is a deadline or a grace period, and none of them has a
	// legitimate value beyond that; a larger number is a units mistake
	// (milliseconds typed into a seconds field) that would otherwise become
	// an effectively-unbounded Pod.
	KubernetesSecondsUpper = 7 * 24 * 60 * 60
	// Concurrency ceiling. Not a claim about cluster capacity — the
	// namespace's ResourceQuota is that — but a guard against a runaway loop
	// asking for a Pod count no operator typed on purpose.
	KubernetesMaxConcurrentUpper = 1024

	// Egress broker bounds (Task 20163).
	//
	// A proxy session is a live credential, so its ceiling is the security
	// control and not a convenience. Four hours is already generous for
	// something whose whole point is to be short-lived; beyond that the value
	// is not a lease, it is a configuration, and the broker's own
	// MaxSessionTTLCeiling refuses it a second time.
	EgressMaxSessionMinutesUpper = 4 * 60
	// Dial ceiling. A destination that has not answered in five minutes is
	// not going to, and a larger value only holds a sandbox's request open
	// while it waits to fail.
	EgressDialTimeoutSecondsUpper = 300
)

// permWarnedPaths tracks which config paths have already emitted the
// "wide permissions" warning. Long-running processes (the Web UI, daemon,
// auto-evolve loops) call Load() many times per second; without dedup the
// warning floods stderr and the journal. Each unique path warns at most once
// per process lifetime.
var (
	permWarnedMu    sync.Mutex
	permWarnedPaths = map[string]struct{}{}
)

// clampWarnedMu serialises the once-per-(path,field) clamp warnings emitted by
// validateAndClamp. Same dedup rationale as permWarnedPaths: Load() runs hot
// and we don't want to flood stderr with the same "max_parallel out of range"
// line every second.
var (
	clampWarnedMu    sync.Mutex
	clampWarnedPairs = map[string]struct{}{}
)

// Config is the project configuration loaded from .cloop/config.yaml.
type Config struct {
	// Default provider: anthropic, openai, openrouter, ollama, claudecode,
	// copilot, mock
	Provider string `yaml:"provider"`

	// loadRepairs records what validateAndClamp changed; see LoadRepairs.
	// Unexported, so neither YAML nor JSON ever carries it.
	loadRepairs []LoadRepair

	Anthropic  AnthropicConfig  `yaml:"anthropic"`
	OpenAI     OpenAIConfig     `yaml:"openai"`
	OpenRouter OpenRouterConfig `yaml:"openrouter,omitempty"`
	Ollama     OllamaConfig     `yaml:"ollama"`
	ClaudeCode ClaudeCodeConfig `yaml:"claudecode"`
	Copilot    CopilotConfig    `yaml:"copilot,omitempty"`
	Mock       MockConfig       `yaml:"mock,omitempty"`
	Webhook    WebhookConfig    `yaml:"webhook,omitempty"`
	GitHub     GitHubConfig     `yaml:"github,omitempty"`
	// Router maps task roles to provider names for heterogeneous multi-agent execution.
	// Example: router.backend = "anthropic", router.frontend = "openai"
	Router RouterConfig `yaml:"router,omitempty"`
	// Hooks defines shell commands to run at task and plan lifecycle events.
	Hooks HooksConfig `yaml:"hooks,omitempty"`

	// MaxParallel sets the default worker pool size for parallel PM mode.
	// 0 means no limit (all ready tasks run concurrently).
	// Overridden by --max-parallel / -j on the command line.
	MaxParallel int `yaml:"max_parallel,omitempty"`

	// StepTimeout is the maximum duration per task step (e.g. "10m", "30m", "0").
	// "0" or empty means no timeout. Overridden by --step-timeout on the command line.
	StepTimeout string `yaml:"step_timeout,omitempty"`

	// Watch configures the file-watch mode for `cloop watch --glob`.
	Watch WatchConfig `yaml:"watch,omitempty"`

	// STT configures speech-to-text for dictated tasks (Task 20238).
	STT STTConfig `yaml:"stt,omitempty"`

	// Notify configures Slack and Discord incoming webhook notifications.
	Notify NotifyConfig `yaml:"notify,omitempty"`

	// Sync configures git-based team plan sharing and merging.
	Sync SyncConfig `yaml:"sync,omitempty"`

	// LogJSON switches all cloop output to newline-delimited JSON (NDJSON).
	// Equivalent to passing --log-json on the command line.
	// Each structured event is emitted as a JSON object with fields:
	//   time, level, event, task_id, message, data
	LogJSON bool `yaml:"log_json,omitempty"`

	// Budget configures monthly spend limits.
	Budget BudgetConfig `yaml:"budget,omitempty"`

	// CalibrationFactor is set by 'cloop task effort-calibrate --apply'.
	// When non-zero and != 1.0, Decompose() multiplies every AI-generated
	// time_estimate_minutes value by this factor before storing the task.
	// This closes the feedback loop between historical actuals and future plans.
	CalibrationFactor float64 `yaml:"calibration_factor,omitempty"`

	// RateLimit configures the per-IP token-bucket rate limiter for HTTP servers
	// (cloop serve and cloop ui). Zero values use built-in defaults.
	RateLimit RateLimitConfig `yaml:"rate_limit,omitempty"`

	// Tracing configures OTLP distributed trace export.
	// When Tracing.Enabled is true and Tracing.Endpoint is set, cloop exports
	// per-call spans to the specified OTLP HTTP endpoint (e.g. Jaeger, Tempo,
	// or an OTel Collector). Disabled by default (zero overhead when off).
	Tracing TracingConfig `yaml:"tracing,omitempty"`

	// Orchestrator configures the PM orchestrator's wall-clock execution
	// budgets. See OrchestratorConfig.TaskTimeoutMinutes for the default
	// per-task timeout applied when neither the task nor the project state
	// has a more specific budget set.
	Orchestrator OrchestratorConfig `yaml:"orchestrator,omitempty"`

	// Requirements declares the project's requirements gate (Task 20461):
	// requirements.gate is off, linked or linked+must, and requirements.assess
	// asks the model about untested requirements. See RequirementsConfig.
	Requirements RequirementsConfig `yaml:"requirements,omitempty"`

	// UI configures the cloop ui Web dashboard server. See UIConfig.
	UI UIConfig `yaml:"ui,omitempty"`

	// Backup configures hot backups of .cloop/state.db (Task 20115).
	// When AutoBackup is true, the long-running cloop ui server runs a
	// daily backup and prunes old files. Disabled by default.
	Backup BackupConfig `yaml:"backup,omitempty"`

	// Executors configures the pluggable execution backends (Task 20156+).
	// Absent means "host process only", which is the zero-configuration
	// single-machine default.
	Executors ExecutorsConfig `yaml:"executors,omitempty"`

	// Sandbox configures the envelope around a project's own
	// .cloop/sandbox.yaml (Task 20177). It is a separate section from
	// Executors because it governs what a *project* may ask for, not what
	// backends the operator runs — and it applies identically to every
	// backend that honours an image override.
	Sandbox SandboxConfig `yaml:"sandbox,omitempty"`

	// Audit configures retention for the hash-chained audit trail
	// (Task 20218). Absent means "keep everything", which is what every
	// deployment did before there was a retention path at all.
	Audit AuditConfig `yaml:"audit,omitempty"`

	// Retention configures the background janitor that bounds .cloop
	// (Task 20229). Absent means the defaults in pkg/janitor, which are on:
	// unlike audit retention, the growth this bounds is not a compliance
	// record and an unattended hub that fills its disk is an outage.
	Retention RetentionConfig `yaml:"retention,omitempty"`

	// Notifications tells approvers that a grant request or an API token is
	// waiting on them, through webhooks (Task 20427). Hub-scope: read by
	// `cloop ui` with its per-instance overlay merged in.
	Notifications NotificationsConfig `yaml:"notifications,omitempty"`

	// Secrets says where the secret store's key-encryption keys come from:
	// CLOOP_SECRET_KEY, or a key in an external key-management service
	// (Task 20433). Hub-scope: read by `cloop ui` with its per-instance
	// overlay merged in. See secrets.go.
	Secrets SecretsConfig `yaml:"secrets,omitempty"`

	// Knowledge configures how the knowledge index is searched: semantic
	// retrieval through an embedding endpoint, off unless enabled (Task
	// 20471). Hub-scope: read by `cloop ui` with its per-instance overlay
	// merged in. See knowledge.go.
	Knowledge KnowledgeConfig `yaml:"knowledge,omitempty"`

	// Metering prices the hub's own resources in its usage ledger and sets
	// how finely a run's executor time is recorded (Task 20524). Hub-scope:
	// read by `cloop ui` with its per-instance overlay merged in. See
	// metering.go.
	Metering MeteringConfig `yaml:"metering,omitempty"`

	// CloudCost passes a cloud's bill for customer-dedicated nodes through to
	// the customers' usage: estimated as the nodes run, replaced by the
	// cloud's billed figures once a day (Task 20526). Off unless a provider
	// is named. Hub-scope: read by `cloop ui` with its per-instance overlay
	// merged in. See cloudcost.go.
	CloudCost CloudCostConfig `yaml:"cloud_cost,omitempty"`

	// Billing names the currency the hub bills its customers in, which every
	// customer budget and credit is kept in, and how many units of it a US
	// dollar buys (Task 20527). USD, with no section, by default. Hub-scope:
	// read by `cloop ui` with its per-instance overlay merged in. See
	// billing.go.
	Billing BillingConfig `yaml:"billing,omitempty"`

	// envShadow records what the file held for each credential the
	// environment overrode, so Save can write the file's own value back
	// instead of committing a secret that was deliberately kept out of it.
	// Unexported, so it is invisible to yaml.Marshal — see
	// withoutEnvSourcedSecrets.
	envShadow map[string]string
}

// RetentionConfig is the policy for the in-hub retention janitor
// (Task 20229).
//
// It is the opposite default to AuditConfig, on purpose. Audit retention is
// opt-in because it governs a compliance record. This governs plan snapshots,
// which are a derived convenience, and SQLite freelist pages, which are not
// data at all — so leaving it off by default would mean shipping a hub that
// still fills its disk, which is the defect.
//
// Every field's zero value selects the package default rather than "off", so
// an existing config.yaml that has never heard of this section gets the
// working policy. Disabling is explicit: `enabled: false`.
type RetentionConfig struct {
	// Enabled turns the janitor off when set to false. Pointer-valued so an
	// absent key is distinguishable from an explicit false — absent means
	// "use the default", which is on.
	Enabled *bool `yaml:"enabled,omitempty"`

	// IntervalHours is how often a pass runs. Zero selects the default of 24.
	// Validated to RetentionIntervalHoursLower..RetentionIntervalHoursUpper.
	IntervalHours int `yaml:"interval_hours,omitempty"`

	// KeepSnapshots bounds .cloop/plan-history, enforced both by the janitor
	// and by pm.SaveSnapshot at write time. Zero selects
	// pm.DefaultSnapshotRetention. Validated to
	// RetentionKeepSnapshotsLower..RetentionKeepSnapshotsUpper.
	KeepSnapshots int `yaml:"keep_snapshots,omitempty"`

	// ArchiveMaxMB caps the total size of .cloop/audit-archive. Zero — the
	// default — keeps every seal, because a seal is the only remaining copy
	// of the rows it holds. See janitor.Policy.ArchiveMaxBytes.
	ArchiveMaxMB int `yaml:"archive_max_mb,omitempty"`

	// ArchiveMaxAgeDays deletes seals older than this. Zero — the default —
	// keeps every seal. See ArchiveMaxMB.
	ArchiveMaxAgeDays int `yaml:"archive_max_age_days,omitempty"`

	// VacuumFreeRatio is the freelist fraction at which the janitor vacuums.
	// Zero selects janitor.DefaultVacuumFreeRatio; 1 or more disables
	// vacuuming and is accepted as-is. Values between zero and
	// RetentionVacuumFreeRatioLower are rejected as nonsense.
	VacuumFreeRatio float64 `yaml:"vacuum_free_ratio,omitempty"`

	// VacuumMinFreeMB is an absolute floor below which the ratio is ignored,
	// so a small database is not rewritten daily to reclaim a few hundred
	// kilobytes. Zero selects janitor.DefaultVacuumMinFreeBytes.
	VacuumMinFreeMB int `yaml:"vacuum_min_free_mb,omitempty"`

	// VacuumMaxInlineMB caps the live data the hub will rewrite *without
	// being stopped*. The control-plane database holds the hub's own lease,
	// so a VACUUM that outlasts the lease TTL starves its heartbeat and the
	// hub stands down believing another instance took over. Above this bound
	// the janitor declines and points at `cloop hub retention --apply`, which
	// has no heartbeat to lose. Zero selects
	// janitor.DefaultVacuumMaxInlineBytes.
	VacuumMaxInlineMB int `yaml:"vacuum_max_inline_mb,omitempty"`

	// ── Row tables (Task 20291) ──
	//
	// The keys above bound files and dead pages. These bound the tables that
	// grow a row per unit of work, none of which anything reclaimed before:
	// on this repository's control plane provider_calls alone held 47.5 MB of
	// prompt text in 265 rows, and no code path in the tree would ever have
	// removed it.
	//
	// All default on. Each takes RetentionKeepEverything (-1) to opt one table
	// out; zero means "use the default" as everywhere else in this struct.

	// ProviderCallBodyAgeDays clears the recorded prompt, system prompt and
	// response of provider-call rows older than this, keeping the row's
	// metadata — which is what the inspector list and the cost reports read.
	// Default 30. Validated to
	// RetentionProviderCallBodyAgeDaysLower..Upper.
	ProviderCallBodyAgeDays int `yaml:"provider_call_body_age_days,omitempty"`

	// ProviderCallMaxRows, StepMaxRows, EventMaxRows and CostMaxRows are row
	// ceilings; the newest rows survive. Validated to
	// RetentionRowsLower..RetentionRowsUpper.
	ProviderCallMaxRows int `yaml:"provider_call_max_rows,omitempty"`
	StepMaxRows         int `yaml:"step_max_rows,omitempty"`
	EventMaxRows        int `yaml:"event_max_rows,omitempty"`
	CostMaxRows         int `yaml:"cost_max_rows,omitempty"`

	// TelemetryMaxAgeDays deletes browser telemetry older than this. Age
	// rather than a row count because statedb already caps that table on the
	// write path — a public ingest endpoint must not be able to fill a disk
	// between two passes — leaving only the question a write-time cap cannot
	// answer: when does a trail nobody returned to expire. Default 30.
	TelemetryMaxAgeDays int `yaml:"telemetry_max_age_days,omitempty"`

	// KnowledgeDeletedDays purges the tombstone a knowledge document leaves
	// when its source deletes it, this many days on (Task 20470). What the
	// document said leaves the index at once; the tombstone keeps only its id
	// and external id, so a citation made before still resolves and a
	// document that comes back keeps its id. Default 30.
	KnowledgeDeletedDays int `yaml:"knowledge_deleted_days,omitempty"`

	// UsageEventDays deletes the usage ledger's raw events this many days
	// after they happened, once the hourly and daily rollups hold them (Task
	// 20524); an event not rolled up yet is kept whatever its age. Default
	// 90.
	UsageEventDays int `yaml:"usage_event_days,omitempty"`

	// UsageHourlyDays deletes the usage ledger's hourly rollups this many
	// days on; the daily rollups keep their sums for good. Default 400.
	UsageHourlyDays int `yaml:"usage_hourly_days,omitempty"`

	// ScheduleFiringDays deletes the record of a schedule's firings this many
	// days after they were due — what each created or why it was skipped,
	// and what it did about a run — and the rows of schedules deleted that
	// long ago once no firing names them (Task 20545). The tasks the firings
	// created are the project's and are never touched. Default 90.
	ScheduleFiringDays int `yaml:"schedule_firing_days,omitempty"`
}

// RetentionEnabled reports whether the janitor should run, resolving the
// absent-means-default pointer.
func (r RetentionConfig) RetentionEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

// rowLimitField describes one row-table limit to the validators.
type rowLimitField struct {
	key          string
	value        *int
	lower, upper int
}

// rowLimitFields is the single description of the row-table bands, walked by
// both validateAndClamp and ValidateNumeric.
//
// One table rather than twelve near-identical if statements because the two
// validators are meant to agree, and the way they stop agreeing is a key added
// to one and forgotten in the other — cloop already has three config paths that
// disagree about what they check.
func (r *RetentionConfig) rowLimitFields() []rowLimitField {
	return []rowLimitField{
		{"retention.provider_call_body_age_days", &r.ProviderCallBodyAgeDays,
			RetentionProviderCallBodyAgeDaysLower, RetentionProviderCallBodyAgeDaysUpper},
		{"retention.telemetry_max_age_days", &r.TelemetryMaxAgeDays,
			RetentionTelemetryMaxAgeDaysLower, RetentionTelemetryMaxAgeDaysUpper},
		{"retention.knowledge_deleted_days", &r.KnowledgeDeletedDays,
			RetentionKnowledgeDeletedDaysLower, RetentionKnowledgeDeletedDaysUpper},
		{"retention.usage_event_days", &r.UsageEventDays,
			RetentionUsageEventDaysLower, RetentionUsageEventDaysUpper},
		{"retention.usage_hourly_days", &r.UsageHourlyDays,
			RetentionUsageHourlyDaysLower, RetentionUsageHourlyDaysUpper},
		{"retention.schedule_firing_days", &r.ScheduleFiringDays,
			RetentionScheduleFiringDaysLower, RetentionScheduleFiringDaysUpper},
		{"retention.provider_call_max_rows", &r.ProviderCallMaxRows, RetentionRowsLower, RetentionRowsUpper},
		{"retention.step_max_rows", &r.StepMaxRows, RetentionRowsLower, RetentionRowsUpper},
		{"retention.event_max_rows", &r.EventMaxRows, RetentionRowsLower, RetentionRowsUpper},
		{"retention.cost_max_rows", &r.CostMaxRows, RetentionRowsLower, RetentionRowsUpper},
	}
}

// AuditConfig is the retention policy for .cloop/state.db's audit_events
// table (Task 20218).
//
// Retention is opt-in, and deliberately so. The table is the compliance
// record; a default that quietly started deleting from it would be a worse
// failure than the unbounded growth it fixes, and an operator who has not
// chosen a window has not told us which one their regulator allows. Zero —
// the zero value, and what every existing config already has — keeps
// everything.
//
// Enabling it does not destroy anything either: a prune seals the removed
// prefix to ExportDir first and records that file's digest in an anchor, so
// "retention" here means "moved out of the hot database", not "gone".
type AuditConfig struct {
	// RetentionDays is how long audit rows stay in the database. Zero
	// disables retention entirely. Non-zero is validated to
	// AuditRetentionDaysLower..AuditRetentionDaysUpper.
	RetentionDays int `yaml:"retention_days,omitempty"`

	// ExportDir is where sealed prefixes are written. Empty selects
	// <workdir>/.cloop/audit-archive. A path on separate storage is the
	// better choice for a real deployment: a seal's value comes from being
	// somewhere an attacker who owns the database does not also own.
	ExportDir string `yaml:"export_dir,omitempty"`

	// PruneOnMaintain lets `cloop db maintain` apply the retention window
	// before it vacuums, so the freed pages are reclaimed in the same pass.
	// Without it, retention is only applied by an explicit
	// `cloop hub audit prune`.
	PruneOnMaintain bool `yaml:"prune_on_maintain,omitempty"`

	// Checkpoints configures the signed head checkpoints the cluster leader
	// writes off the database (Task 20404).
	Checkpoints AuditCheckpointsConfig `yaml:"checkpoints,omitempty"`

	// Forward ships every chain's rows to syslog, HTTPS or file sinks as
	// they are written (Task 20426). See auditforward.go.
	Forward AuditForwardConfig `yaml:"forward,omitempty"`
}

// AuditCheckpointsConfig is where and how often the hub writes the head of
// every audit chain somewhere the database cannot reach (Task 20404).
//
// Deleting the newest audit rows leaves a shorter chain that verifies; a
// checkpoint is what remembers how long it was. On by default, to stderr only,
// because a container platform ships stderr off the box without being asked —
// and a checkpoint kept beside the database it guards is worth nothing.
type AuditCheckpointsConfig struct {
	// Interval is how often a checkpoint is written, as a Go duration ("5m",
	// "1h"). Empty means AuditCheckpointIntervalDefault; anything else must
	// lie in [AuditCheckpointIntervalLower, AuditCheckpointIntervalUpper].
	Interval string `yaml:"interval,omitempty"`

	// File is an absolute path the records are appended to, fsynced, one
	// JSON object per line. It must lie outside every .cloop/ directory:
	// a record the database's attacker can also delete pins nothing.
	File string `yaml:"file,omitempty"`

	// Stderr prints each record as one JSON line on the hub's stderr. Absent
	// means true.
	Stderr *bool `yaml:"stderr,omitempty"`
}

// EffectiveInterval is the interval in force: the configured one when it
// parses and lies in bounds, the default otherwise.
func (c AuditCheckpointsConfig) EffectiveInterval() time.Duration {
	d, err := parseAuditCheckpointInterval(c.Interval)
	if err != nil || d == 0 {
		return AuditCheckpointIntervalDefault
	}
	return d
}

// StderrEnabled reports whether records go to stderr.
func (c AuditCheckpointsConfig) StderrEnabled() bool { return c.Stderr == nil || *c.Stderr }

// Enabled reports whether checkpoints are written anywhere.
func (c AuditCheckpointsConfig) Enabled() bool { return c.File != "" || c.StderrEnabled() }

// parseAuditCheckpointInterval parses and bounds an interval; "" is 0.
func parseAuditCheckpointInterval(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a duration (e.g. 5m, 1h)", s)
	}
	if d < AuditCheckpointIntervalLower || d > AuditCheckpointIntervalUpper {
		return 0, fmt.Errorf("%s is outside [%s, %s]", d, AuditCheckpointIntervalLower, AuditCheckpointIntervalUpper)
	}
	return d, nil
}

// ValidateAuditCheckpointFile reports why path cannot hold audit checkpoints:
// it must be absolute and must not lie inside any .cloop/ directory. Empty is
// valid (no file). Symlinks are resolved where the records are written, not
// here, because the file need not exist yet.
func ValidateAuditCheckpointFile(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%q must be an absolute path", path)
	}
	if PathInsideCloopDir(path) {
		return fmt.Errorf("%q lies inside a .cloop/ directory; checkpoints must be kept outside it, "+
			"where whoever can rewrite the database cannot also rewrite them", path)
	}
	return nil
}

// PathInsideCloopDir reports whether any component of path is ".cloop".
func PathInsideCloopDir(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(filepath.Clean(path)), "/") {
		if part == ".cloop" {
			return true
		}
	}
	return false
}

// ValidateAuditCheckpoints is the strict check of the audit.checkpoints
// section, shared by `cloop config set` and `cloop config validate`.
func ValidateAuditCheckpoints(c AuditCheckpointsConfig) error {
	if _, err := parseAuditCheckpointInterval(c.Interval); err != nil {
		return fmt.Errorf("audit.checkpoints.interval: %w", err)
	}
	if err := ValidateAuditCheckpointFile(c.File); err != nil {
		return fmt.Errorf("audit.checkpoints.file: %w", err)
	}
	return nil
}

// ExecutorsConfig groups the execution backends a control plane offers.
//
// Each sub-struct configures one driver. A driver is registered only when its
// section is present and enabled, so adding a backend is an explicit
// operator decision rather than something that materialises because a binary
// happened to be on PATH.
type ExecutorsConfig struct {
	// AllowHostProcess permits the localprocess driver — running agent
	// workloads as child processes of the control plane, with its user, its
	// filesystem, and its network. Absent means true, so an existing
	// single-machine install keeps working across an upgrade.
	//
	// This is the one setting an enterprise deployment must flip. With it
	// false, cloop enters strict no-host-execution mode: the localprocess
	// driver refuses to Start, executor.Resolve refuses to hand it out, and
	// every Web UI path that would have spawned a harness returns 409 naming
	// the configured alternatives. That is what turns "the web UI never
	// directly spawns a harness on the host" from a convention into an
	// enforced invariant.
	//
	// It is a *bool rather than a bool because all three states are
	// distinguishable and matter: absent (legacy default, permissive),
	// explicitly true (an operator decided), explicitly false (hardened). A
	// plain bool with omitempty would drop an explicit false on the next
	// Save, silently re-opening host execution.
	AllowHostProcess *bool `yaml:"allow_host_process,omitempty"`

	// AutoInstallHarness permits the hub to ask a remote executor to install a
	// missing harness from that harness's official installer, instead of
	// refusing the dispatch and telling the operator to go and do it by hand
	// (Task 20336). Absent means true.
	//
	// The refusal it replaces was itself an improvement — before Task 20332 the
	// same misconfiguration surfaced five minutes into a run as `exec: claude:
	// executable file not found in $PATH`, after a GitHub credential had been
	// leased and a workspace provisioned. But for the ordinary case that
	// produces it, a freshly enrolled device, a better error message is not the
	// right answer: the fleet exists so that machines do not have to be
	// hand-administered one at a time.
	//
	// Set it false where that trade does not hold. On a critical host, "the
	// control plane may fetch and run a vendor shell script here" is a decision
	// an operator may want to keep for themselves, and turning it off restores
	// the Task 20332 refusal exactly. What it never does is widen what the hub
	// can ask for: the frame names a harness, and the *device* holds the table
	// mapping that to an installer URL. See pkg/executor/remote/installproto.go.
	//
	// A *bool for the reason AllowHostProcess is one: absent, explicitly true
	// and explicitly false are three distinguishable states, and a plain bool
	// with omitempty would drop an explicit false on the next Save.
	AutoInstallHarness *bool `yaml:"auto_install_harness,omitempty"`

	// MinAgentBuild is the oldest cloop build a remote executor agent may be
	// running and still receive work. Empty — the default — means no floor.
	//
	// It exists because the negotiated protocol version cannot express most of
	// what changes between builds. The protocol number moves only when a frame
	// moves, so two agents can both speak the current protocol and differ by a
	// year of fixes to things the wire never sees. An operator who has deployed
	// such a fix had no way to stop scheduling onto the devices that predate
	// it, and learned which ones those were from the failures.
	//
	// A device that cannot prove it meets the floor — one reporting no build,
	// the legacy "1" placeholder, or an unreleased build that carries no
	// comparable version — is refused along with one that is genuinely older,
	// and the placement error says which of the two it was. Setting a floor is
	// a request for devices that can substantiate their build, not for devices
	// that decline to answer.
	//
	// Applied as a ratchet (executor.ApplyMinAgentBuild): a hub reads many
	// projects' config.yaml, and a tenant-controlled file must not be able to
	// lower a fleet-wide floor. Lowering means restarting with the looser
	// config. See pkg/executor/agentbuild.go.
	MinAgentBuild string `yaml:"min_agent_build,omitempty"`

	// IsolationEvidence decides what placement does with an executor whose
	// isolation claim has never been verified (Task 20439): "warn", the
	// default, admits it to a project that requires kernel isolation or
	// virtualization and journals a warning on the run; "required" refuses
	// it. An executor whose evidence contradicts its claim is refused either
	// way.
	//
	// The claim is Capabilities.Virtualized or KernelIsolated, read off the
	// runtime's name; the evidence is what `cloop isolation-probe`, run under
	// that runtime, found serving the sandbox. See pkg/executor/isolation.go.
	//
	// Applied as a ratchet (executor.ApplyIsolationEvidencePolicy), like the
	// build floor: one project's config.yaml cannot relax a hub that requires
	// evidence.
	IsolationEvidence string `yaml:"isolation_evidence,omitempty"`

	// ImageProvenance decides what a dispatch does with one of cloop's own
	// images — ghcr.io/blechschmidt/cloop, cloop-harness, cloop-harness-copilot
	// — whose digest could not be verified against the workflow that publishes
	// them (Task 20453): "warn", the default, runs it with a warning on the
	// run and in `cloop hub doctor`; "required" refuses it. A signature that
	// is present and not that workflow's refuses the dispatch either way. See
	// pkg/imagepolicy/provenance.go.
	//
	// Applied as a ratchet (executor.ApplyImageProvenancePolicy), like
	// IsolationEvidence: one project's config.yaml cannot relax a hub that
	// requires verified images.
	ImageProvenance string `yaml:"image_provenance,omitempty"`

	// OrphanSweepIntervalMinutes is how often the hub re-runs the orphan sweep
	// that collects workloads it is no longer tracking. Absent uses
	// reconcile.DefaultSweepInterval (15 minutes); an explicit 0 disables it.
	//
	// Before Task 20281 the sweep ran only at process start, which covered the
	// case it was written for — a control plane killed mid-run — and no other.
	// A node eviction, a cluster upgrade that drains a node, or an operator
	// deleting a Pod by hand all orphan objects while the hub is perfectly
	// healthy, and those accumulated until someone restarted it.
	//
	// A *int for the reason AllowHostProcess is a *bool: absent, explicitly
	// zero and explicitly set are three different intentions, and a plain int
	// with omitempty would drop an operator's deliberate 0 on the next Save,
	// silently re-enabling a sweep they had turned off.
	OrphanSweepIntervalMinutes *int `yaml:"orphan_sweep_interval_minutes,omitempty"`

	// Failover bounds how often the hub moves a workload off an executor that
	// stopped answering onto another one (Task 20391). See FailoverConfig.
	Failover FailoverConfig `yaml:"failover,omitempty"`

	// Remote bounds the memory enrolled remote executors' returned work may
	// occupy on this hub while it waits to be collected (Task 20399). See
	// RemoteExecutorsConfig.
	Remote RemoteExecutorsConfig `yaml:"remote,omitempty"`

	// FeatureBundleMB caps the git bundles a feature run on an isolating
	// executor moves (Task 20367): the feature's branch shipped to the
	// sandbox, and the work the run returns. 0 uses the default of 32; the
	// most it may be is 128, the hard ceiling every receiver enforces.
	//
	// A hub setting rather than a sandbox.yaml one, because the receiving end
	// of the second bundle is this hub's disk and memory, and the file a
	// sandbox could have edited is the wrong authority on how much of either
	// it may have.
	FeatureBundleMB int `yaml:"feature_bundle_mb,omitempty"`

	// WriteBack is how a run returns its work from an executor that does not
	// share this hub's filesystem, when its project is a git checkout with an
	// https origin (Task 20390). Empty — the default — returns none: what
	// the run changed stays on the device unless the run's own git pushes it.
	// "push": once the run's workload exits successfully, the executor
	// commits what it changed to a fresh branch cloop/run-<id> and pushes it
	// to the project's origin with the workspace's credential — through the
	// git proxy's pinned session for the workspace, when the proxy runs, so
	// the proxy's ref policy decides the push. The workspace is then fetched
	// at the commit the hub's origin/<branch> names, which must be on the
	// origin. Read from the hub's own configuration only, like MinAgentBuild.
	WriteBack string `yaml:"write_back,omitempty"`

	// HarnessCredentialExempt names executors that supply their harness's
	// Claude credential themselves, so the hub does not refuse to dispatch to
	// them for want of one (Task 20379): a device whose agent user is signed in
	// to claude, an image with a key in its environment, a cloud role behind
	// Bedrock or Vertex. Every other executor that isolates from the host is
	// refused a claudecode or anthropic run whose lease would carry no
	// credential, because such a run reaches claude logged out.
	//
	// Read from the hub's own configuration only, like MinAgentBuild: a
	// project's config.yaml is authored by whoever can push to it, and must not
	// be able to waive a check that protects the fleet's operators from
	// half-started sandboxes. An exemption waives the check and nothing else —
	// the grants a run holds are delivered exactly as before.
	HarnessCredentialExempt []string `yaml:"harness_credential_exempt,omitempty"`

	// Limits is the hub-wide ceiling on what any single workload may be given,
	// whichever executor runs it.
	//
	// It is the only resource setting in this file that is a *bound* rather
	// than a default. The per-driver keys below (container.memory, and the
	// kubernetes requests/limits) say what a workload gets when it asks for
	// nothing, and a project's .cloop/sandbox.yaml overrides them — which is
	// correct for a default and useless as a policy, because that file is
	// committed to the repository and authored by whoever can push to it.
	// These keys cannot be overridden by it. See pkg/executor/ceiling.go.
	//
	// Applied as a ratchet (executor.ApplyResourceCeiling) for the reason
	// MinAgentBuild is: a control plane reads many projects' config.yaml, and
	// applying them symmetrically would let one tenant's file raise a
	// fleet-wide cap for every other tenant in the process.
	Limits ExecutorLimitsConfig `yaml:"limits,omitempty"`

	// Container configures the Docker/Podman sandbox executor.
	Container ContainerExecutorConfig `yaml:"container,omitempty"`

	// Kubernetes configures the ephemeral-Pod executor.
	Kubernetes KubernetesExecutorConfig `yaml:"kubernetes,omitempty"`

	// Egress configures the scoped forward proxy that lends the control
	// plane's Internet connection to isolated sandboxes.
	Egress EgressConfig `yaml:"egress,omitempty"`

	// GitProxy configures the git interception proxy that keeps the forge
	// credential on the hub and enforces a branch allowlist on every push.
	GitProxy GitProxyConfig `yaml:"git_proxy,omitempty"`

	// KubeGuard configures the Kubernetes access monitor that keeps the
	// cluster credential on the hub and decides every API request.
	KubeGuard KubeGuardConfig `yaml:"kube_guard,omitempty"`

	// ModelRelay keeps a sandboxed run's Claude credential on the hub and
	// meters its spend there (Task 20435). See ModelRelayConfig.
	ModelRelay ModelRelayConfig `yaml:"model_relay,omitempty"`

	// HostSandbox decides which workloads the hub forks on its own host run
	// in the host sandbox, confined to the files of the person they act for
	// (Task 20480). See HostSandboxConfig.
	HostSandbox HostSandboxConfig `yaml:"host_sandbox,omitempty"`
}

// KubeGuardConfig configures the Kubernetes access monitor (Task 20277).
//
// With it off, a kubeconfig grant delivers a *minimised* kubeconfig: the
// contexts outside the allowlist are gone, and with them the clusters and
// users nothing references. That is real, and for "which clusters may this
// project reach" it is sufficient. It cannot do the other two things:
//
//   - the namespace in a delivered context is a client-side default, so
//     `kubectl -n kube-system get secrets` ignores it entirely;
//   - read-only cannot be expressed in a kubeconfig at all, because the
//     document carries a credential and the credential's authority is
//     whatever the cluster's RBAC says — frequently cluster-admin, since the
//     kubeconfig a developer uploads is usually their own.
//
// With it on, the cluster credential stays on the hub. The sandbox receives a
// kubeconfig pointing at this monitor, holding a bearer token worth only what
// the grant's verbs and namespaces permit, for the session's TTL. Every
// request is parsed and decided before it reaches the API server, and every
// refusal lands in the audit trail.
type KubeGuardConfig struct {
	// Enabled starts the monitor with the control plane and routes every
	// kubeconfig grant through it. Off by default: interposing a monitor
	// changes the server a sandbox's kubectl talks to, and that must be an
	// operator's decision rather than something a config file acquires on
	// upgrade.
	Enabled bool `yaml:"enabled,omitempty"`

	// ListenAddr is the monitor's bind address. Empty binds an ephemeral
	// loopback port, which is safe and — for anything but a sandbox sharing
	// the host's network namespace — unusable. See AdvertiseURL.
	ListenAddr string `yaml:"listen_addr,omitempty"`

	// AdvertiseURL is the https base URL sandboxes are pointed at; it becomes
	// the `server:` field of the delivered kubeconfig. It must be reachable
	// *from the sandbox*, which is frequently not where the hub sees itself:
	// podman reaches the host at host.containers.internal, docker at
	// host.docker.internal, a Pod at a Service name, and an edge device at
	// whatever address the hub has on the link between them.
	AdvertiseURL string `yaml:"advertise_url,omitempty"`

	// TLS is "auto" to have the hub issue the monitor's certificate itself,
	// from the hub's own CA (pkg/hubca, Task 20409): a leaf for the advertise
	// URL's host and the listen address's, short-lived and renewed by the
	// cluster leader, with the CA embedded in every kubeconfig the monitor
	// issues. It needs CLOOP_SECRET_KEY, which the CA's key is sealed under,
	// and excludes cert_file, key_file and ca_file. Empty means the files
	// below.
	//
	// An explicit opt-in rather than the default for a section with no files:
	// such a section is switched off at load today, and a config that has
	// said enabled: true for months must not start interposing a monitor on
	// the upgrade that adds this.
	TLS string `yaml:"tls,omitempty"`

	// CertFile and KeyFile are the monitor's TLS material. Both are required
	// when Enabled without tls: auto: the session token rides an
	// Authorization header on every request, and over cleartext that token is
	// published rather than delivered.
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`

	// CAFile is the PEM bundle embedded into the delivered kubeconfig as
	// certificate-authority-data, so the sandbox's kubectl trusts the
	// monitor. Empty falls back to CertFile, which is the right answer for a
	// self-signed certificate and harmless for a publicly-signed one.
	//
	// This exists because a kubeconfig can carry its own trust anchor, unlike
	// git, which has to be told through the image's CA store. It is the one
	// place this section is *easier* to deploy than executors.git_proxy.
	CAFile string `yaml:"ca_file,omitempty"`

	// MinTLSVersion is "1.2" or "1.3". Empty means 1.2, matching the hub.
	MinTLSVersion string `yaml:"min_tls_version,omitempty"`

	// SessionMinutes bounds one session. Zero uses 60. Values outside
	// [1, KubeGuardSessionMinutesUpper] are clamped.
	//
	// This is the deadline that actually bounds a sandbox's access to the
	// cluster. Before the monitor the sandbox held the kubeconfig and its
	// access ended when someone rotated the credential.
	SessionMinutes int `yaml:"session_minutes,omitempty"`

	// Verbs, Namespaces and Resources are a deployment-wide *floor*, not the
	// policy a session runs under. Each grant carries its own, and the
	// session gets the intersection — so narrowing these narrows every
	// project on the hub, and leaving them empty lets each grant speak for
	// itself.
	//
	// Empty means *no ceiling*: each grant decides, and a grant that names no
	// verbs of its own is read-only. Setting these to the read set explicitly
	// is how an operator says "no project on this hub may ever write to a
	// cluster", regardless of what any grant asks for.
	//
	// The difference between unset and read-only is load-bearing, which is
	// why Policy() does not normalise these: defaulting an unset floor to the
	// read set would make `cloop secret grant --verbs create` silently
	// produce a read-only session with no error saying why.
	Verbs      []string `yaml:"verbs,omitempty"`
	Namespaces []string `yaml:"namespaces,omitempty"`
	Resources  []string `yaml:"resources,omitempty"`

	// AuditAllowed records every request the monitor forwards as a
	// kubeguard.request_allowed row, not only the ones it refuses (Task 20385).
	//
	// Off by default, and the default is the right one for most hubs: a single
	// `kubectl get pods` is a burst of discovery requests and a watch is a
	// request that never ends, so a row per allowed request buries the
	// denials that matter. Turn it on where the question "what did this
	// sandbox read from the cluster" has to be answerable from the trail.
	AuditAllowed bool `yaml:"audit_allowed,omitempty"`
}

// GitProxyConfig configures the git interception proxy.
//
// With it off, a sandbox that pushes a work product is handed a GitHub PAT and
// asked to confine itself to the cloop/ namespace; that check runs in code the
// sandbox itself executes, so it is a convention. With it on, the PAT stays on
// the hub, the sandbox gets a session token worth nothing anywhere else, and
// the branch allowlist is enforced on the push's own ref-update list by a
// process the sandbox does not control.
//
// See docs/git-interception-proxy.md.
type GitProxyConfig struct {
	// Enabled starts the proxy with the control plane and routes every git
	// workspace through it. Off by default: interposing a proxy changes the
	// URL sandboxes push to, and that must be an operator's decision rather
	// than something a config file acquires on upgrade.
	Enabled bool `yaml:"enabled,omitempty"`

	// ListenAddr is the proxy's bind address. Empty binds an ephemeral
	// loopback port, which is safe and — for anything but a sandbox sharing
	// the host's network namespace — unusable. See AdvertiseURL.
	ListenAddr string `yaml:"listen_addr,omitempty"`

	// AdvertiseURL is the https base URL sandboxes are pointed at. It must be
	// https, carry no path, and be reachable *from the sandbox*, which is
	// frequently not where the hub sees itself: podman reaches the host at
	// host.containers.internal, docker at host.docker.internal, a Pod at a
	// Service name, and an edge device at whatever address the hub has on the
	// link between them. Empty falls back to the bound address, which is
	// correct only when the sandbox shares the host's network namespace.
	AdvertiseURL string `yaml:"advertise_url,omitempty"`

	// TLS is "auto" to have the hub issue the proxy's certificate itself,
	// from the hub's own CA (pkg/hubca, Task 20409): a leaf for the advertise
	// URL's host and the listen address's, short-lived and renewed by the
	// cluster leader. Every sandbox the hub dispatches is then told to trust
	// that CA for the proxy's URL and nothing else — git's
	// http.<advertise_url>.sslCAInfo, never GIT_SSL_CAINFO — so no image
	// needs a CA baked in. It needs CLOOP_SECRET_KEY, which the CA's key is
	// sealed under, and excludes cert_file and key_file. Empty means the
	// files below.
	//
	// An explicit opt-in rather than the default for a section with no files:
	// such a section is switched off at load today, and a config that has
	// said enabled: true for months must not start interposing a proxy on the
	// upgrade that adds this.
	TLS string `yaml:"tls,omitempty"`

	// CertFile and KeyFile are the proxy's TLS material. Both are required
	// when Enabled without tls: auto: the session token rides an
	// Authorization header on every request, and over cleartext that token is
	// published rather than delivered. A loopback listener is not an
	// exception — a sandbox is by construction something that may share a
	// host with other listeners.
	//
	// The certificate must be trusted by the *sandbox's* git, not by the
	// hub's. A self-signed hub certificate needs its CA in the sandbox image,
	// or git refuses the connection — which is what tls: auto removes.
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`

	// MinTLSVersion is "1.2" or "1.3". Empty means 1.2, matching the hub.
	MinTLSVersion string `yaml:"min_tls_version,omitempty"`

	// SessionMinutes is one session period. Zero uses 60. Values outside
	// [1, GitProxySessionMinutesUpper] are clamped.
	//
	// A workspace session — the run's clone at the start and its write-back
	// push at the end — is renewed a period at a time while its run lives
	// and ended once the run is done with it (Task 20422), so this bounds how
	// long it stays valid once nothing renews it, not how long a run may
	// take. A session a GitHub lease mints for the workload's own git lasts
	// at most this from dispatch. Before interception the sandbox held the
	// PAT and its access ended never.
	SessionMinutes int `yaml:"session_minutes,omitempty"`

	// AllowedRefs overrides the branch allowlist. Empty means
	// refs/heads/cloop/** — the write-back namespace, and the only thing an
	// executor needs.
	//
	// Widening this is how a hub stops protecting the branches a human owns,
	// so it deliberately has no convenient shorthand: a pattern is a full ref
	// glob, and "*" does not cross a "/".
	AllowedRefs []string `yaml:"allowed_refs,omitempty"`

	// AllowDelete permits a sandbox to delete refs it may otherwise write.
	// Off by default, and rarely right: a write-back never deletes, and an
	// allowlist that forgot about deletes would let a sandbox destroy the
	// very branches it was scoped to.
	AllowDelete bool `yaml:"allow_delete,omitempty"`

	// PushScan says what every push through the proxy is scanned for before
	// the forge may accept it (Task 20436): "values" — the exact values the
	// run was given, as delivered, base64-encoded and percent-encoded — which
	// is the default whenever the proxy runs; "shapes", which adds pkg/redact's
	// registry of credential formats; or "off", which forwards packs unread. A
	// project's own .cloop/config.yaml may set a stricter mode for its pushes,
	// never a weaker one.
	//
	// shapes is opt-in because repositories carry realistic fake keys in
	// their test fixtures — this one does — and a mode that refused those
	// would be switched off.
	PushScan string `yaml:"push_scan,omitempty"`

	// PushScanMaxObjectMB bounds the inflated size of one object the scan
	// reads, PushScanMaxPushMB the inflated size of a whole push, and
	// PushScanSeconds the time spent scanning one — inflating and matching,
	// not waiting on the network. Zero is 1024 MiB, 4096 MiB and 300 s. A
	// push past any of them is refused, naming the setting: a scan that gave
	// up is not one that found nothing.
	PushScanMaxObjectMB int `yaml:"push_scan_max_object_mb,omitempty"`
	PushScanMaxPushMB   int `yaml:"push_scan_max_push_mb,omitempty"`
	PushScanSeconds     int `yaml:"push_scan_seconds,omitempty"`
}

// EgressConfig configures the egress broker's forward proxy.
//
// The proxy is what makes network-isolated execution usable rather than
// merely safe. A container started with network "none" cannot fetch a
// dependency, and the usual alternative is to give the sandbox a real network
// and hope; with this enabled it reaches exactly the hosts an egress grant
// names, brokered per connection by the control plane.
type EgressConfig struct {
	// Enabled starts the proxy with the control plane. Off by default: a
	// control plane should not acquire a new outbound path because a config
	// file grew a section.
	Enabled bool `yaml:"enabled,omitempty"`

	// ListenAddr is the proxy's bind address. Empty binds an ephemeral
	// loopback port.
	//
	// Loopback is the safe default and frequently an unusable one: a
	// container on a bridge network cannot reach the host's 127.0.0.1, so an
	// operator running sandboxes sets an address the sandbox can route to —
	// at which point the proxy is reachable by everything else on that
	// network, and the per-session credential is what holds. Bind as
	// narrowly as the sandbox network allows.
	ListenAddr string `yaml:"listen_addr,omitempty"`

	// AdvertiseAddr is what goes into the sandbox's HTTPS_PROXY. Empty uses
	// the bound address.
	//
	// It exists because the two are routinely different: podman reaches the
	// host at host.containers.internal, docker at host.docker.internal, and
	// a remote edge executor at whatever address the control plane has on
	// the network between them. Getting it wrong produces a sandbox whose
	// every outbound request times out, which is a slow thing to diagnose.
	AdvertiseAddr string `yaml:"advertise_addr,omitempty"`

	// MaxSessionMinutes bounds one redemption regardless of what a grant
	// asks for. Zero uses the broker's 15-minute default; values outside
	// [1, EgressMaxSessionMinutesUpper] are clamped.
	MaxSessionMinutes int `yaml:"max_session_minutes,omitempty"`

	// DialTimeoutSeconds bounds the connection to an authorised origin.
	// Zero uses the broker's default.
	DialTimeoutSeconds int `yaml:"dial_timeout_seconds,omitempty"`

	// DefaultMaxBytesUp and DefaultMaxBytesDown are the per-session transfer
	// quotas applied to a grant created without explicit ones, as size
	// strings ("100m", "2g"). Empty means unlimited.
	DefaultMaxBytesUp   string `yaml:"default_max_bytes_up,omitempty"`
	DefaultMaxBytesDown string `yaml:"default_max_bytes_down,omitempty"`
}

// HostProcessAllowed reports the effective policy, applying the
// permissive-by-default rule for an absent setting.
func (e ExecutorsConfig) HostProcessAllowed() bool {
	return e.AllowHostProcess == nil || *e.AllowHostProcess
}

// HostProcessExplicit reports whether an operator stated the policy, as
// opposed to inheriting the back-compat default. The UI banner uses it to
// distinguish "permissive because nobody has decided yet" from "permissive on
// purpose".
func (e ExecutorsConfig) HostProcessExplicit() bool { return e.AllowHostProcess != nil }

// ApplyRatchets installs the fleet-wide policies this section states — host
// execution, the agent build floor and the resource ceiling — into the
// process, each through its ratchet, so they only ever tighten what is in
// force. A malformed ceiling installs nothing; ExecutorLimitWarnings is what
// tells the operator so.
//
// `cloop ui`, every command's startup and `cloop hub doctor` apply the same
// three, and each used to spell them out: a doctor reproducing a hub's registry
// with a ratchet missing reports placements the hub does not make.
func (e ExecutorsConfig) ApplyRatchets() {
	executor.ApplyHostExecutionPolicy(e.HostProcessAllowed())
	// A tenant's config.yaml must not be able to lower the fleet's minimum
	// agent build, nor raise the machine's resource ceiling.
	executor.ApplyMinAgentBuild(e.MinAgentBuild)
	if ceiling, err := e.Limits.Ceiling(); err == nil {
		executor.ApplyResourceCeiling(ceiling)
	}
	// Nor stop a hub requiring isolation evidence from requiring it.
	executor.ApplyIsolationEvidencePolicy(e.IsolationEvidence)
	// Nor one requiring verified images of cloop's own (Task 20453).
	executor.ApplyImageProvenancePolicy(e.ImageProvenance)
}

// FailoverConfig bounds executor failover (Task 20391).
//
// When an executor stops answering while it holds a workload, the hub's
// supervisor claims the workload's session and starts it again on another
// executor. Before this section that happened with no ceiling, so a workload
// that itself takes its node down — a fork bomb, a memory hog, a module that
// panics the kernel — was carried to the next healthy node, and the next,
// until it had taken down every enrolled device in turn.
type FailoverConfig struct {
	// MaxAttempts is how many times one dispatch may be started again
	// elsewhere after the executor running it went unreachable. Absent means
	// FailoverMaxAttemptsDefault (2); 0 turns re-dispatch off, so the first
	// lost node ends the run. Past the cap nothing re-dispatches: the session
	// closes as failover_exhausted and the tasks it was running fail with the
	// nodes that went down named in the reason.
	//
	// Checked inside the claim that makes a failover exactly-once, so of two
	// supervisors or hub members racing for one session, the one that wins
	// decides, and the other has nothing left to decide. A hub-scope key: a
	// per-instance overlay may set it for one hub alone.
	//
	// A *int for the reason OrphanSweepIntervalMinutes is one: absent and an
	// explicit 0 are different intentions, and a plain int with omitempty
	// would drop an operator's deliberate 0 on the next Save — silently
	// turning re-dispatch back on.
	MaxAttempts *int `yaml:"max_attempts,omitempty"`
}

// Bounds of executors.failover.max_attempts. The ceiling is not a claim about
// fleets: each re-dispatch is one more node a node-killing workload can take
// down, and ten is already more than any fleet should be asked to sacrifice
// to one run.
const (
	FailoverMaxAttemptsDefault = executor.DefaultMaxFailoverAttempts
	FailoverMaxAttemptsLower   = 0
	FailoverMaxAttemptsUpper   = executor.MaxFailoverAttemptsCeiling
)

// ValidFailoverMaxAttempts reports whether v may be stored as
// executors.failover.max_attempts.
func ValidFailoverMaxAttempts(v int) bool {
	return v >= FailoverMaxAttemptsLower && v <= FailoverMaxAttemptsUpper
}

// FailoverMaxAttemptsError is the refusal every writer of
// executors.failover.max_attempts returns for a value outside its band.
func FailoverMaxAttemptsError(v int) error {
	return fmt.Errorf("executors.failover.max_attempts must be between %d (no re-dispatch) and %d (got %d); "+
		"unset, it is %d", FailoverMaxAttemptsLower, FailoverMaxAttemptsUpper, v, FailoverMaxAttemptsDefault)
}

// MaxRedispatches is the effective cap: the configured value, or the default
// when it is unset or — defensively, since Load repairs it — out of band.
func (f FailoverConfig) MaxRedispatches() int {
	if f.MaxAttempts == nil || !ValidFailoverMaxAttempts(*f.MaxAttempts) {
		return FailoverMaxAttemptsDefault
	}
	return *f.MaxAttempts
}

// MaxFeatureBundleMB is the most executors.feature_bundle_mb may be: the hard
// ceiling on a branch or write-back bundle (executor.MaxBranchBundleBytes).
const MaxFeatureBundleMB = 128

// FeatureBundleBytes is executors.feature_bundle_mb in bytes, defaulted and
// clamped to (0, MaxFeatureBundleMB].
func (e ExecutorsConfig) FeatureBundleBytes() int64 {
	mb := e.FeatureBundleMB
	switch {
	case mb <= 0:
		mb = 32
	case mb > MaxFeatureBundleMB:
		mb = MaxFeatureBundleMB
	}
	return int64(mb) << 20
}

// RunWriteBackPush reports whether runs on an executor that does not share
// this hub's filesystem push their work back to the project's origin
// (executors.write_back: push).
func (e ExecutorsConfig) RunWriteBackPush() bool {
	return strings.EqualFold(strings.TrimSpace(e.WriteBack), WriteBackPush)
}

// WriteBackPush is the executors.write_back value that makes a run push its
// work back.
const WriteBackPush = "push"

// AutoInstallHarnessAllowed reports the effective policy, applying the
// permissive-by-default rule for an absent setting.
func (e ExecutorsConfig) AutoInstallHarnessAllowed() bool {
	return e.AutoInstallHarness == nil || *e.AutoInstallHarness
}

// OrphanSweepInterval renders the configured cadence as a duration for
// reconcile.Options.SweepInterval.
//
// The two encodings differ on purpose, and this function is the single place
// that reconciles them. An operator writes 0 to mean "off", because that is
// what 0 means in a config file. reconcile.Options is a Go struct whose zero
// value has to be the production default, so "off" there is negative. Doing the
// translation here keeps every caller from having to remember which convention
// it is holding — and getting that backwards would silently disable the sweep
// on every deployment that never set the field.
//
// A negative value in the file is read as "off" too: it is not a cadence, and
// refusing to run is the safer reading of a value nobody can have meant.
func (e ExecutorsConfig) OrphanSweepInterval() time.Duration {
	if e.OrphanSweepIntervalMinutes == nil {
		return 0 // absent: reconcile applies its default
	}
	if m := *e.OrphanSweepIntervalMinutes; m > 0 {
		return time.Duration(m) * time.Minute
	}
	return -1 // explicitly disabled
}

// SetHostProcessAllowed records an explicit policy decision.
func (e *ExecutorsConfig) SetHostProcessAllowed(allowed bool) {
	v := allowed
	e.AllowHostProcess = &v
}

// ContainerExecutorConfig configures the container sandbox executor
// (pkg/executor/container).
//
// Every field here narrows what a workload can do, so a malformed value must
// never widen it. That is why parsing is strict — an unparsable memory limit
// is an error, not a silently-dropped limit — while the *absence* of a value
// falls back to the driver's own conservative defaults (no network, all
// capabilities dropped, a process cap).
type ContainerExecutorConfig struct {
	// Enabled registers the container executor at startup. Off by default:
	// a control plane should not gain a new way to execute code because a
	// container runtime appeared on the host.
	Enabled bool `yaml:"enabled,omitempty"`

	// ID is the executor's registry identifier, used by `cloop executor
	// test <id>` and by project bindings. Empty means "container".
	ID string `yaml:"id,omitempty"`

	// Labels are this executor's labels: what a grant to
	// label:region=eu,gpu=true is matched against (Task 20432). They are the
	// hub's record of the executor — read when a lease is issued, so an edit
	// applies to the next run without a restart, and re-checked against the
	// leases already issued within a minute, which give back what the new
	// labels no longer match. Keys and values follow executor.ValidateLabels.
	Labels map[string]string `yaml:"labels,omitempty"`

	// Runtime pins the container runtime: "podman" or "docker". Empty
	// auto-detects, preferring podman (rootless podman confines a workload
	// with a user namespace as well as with flags).
	Runtime string `yaml:"runtime,omitempty"`

	// OCIRuntime pins the low-level runtime that Runtime delegates to, as a
	// name that runtime already knows: "kata", "kata-qemu", "crun". Empty
	// leaves the CLI's default (runc or crun).
	//
	// A Kata name here is how a *local* Kata sandbox is configured: each
	// workload boots in a lightweight VM with its own kernel, so a kernel
	// exploit reaches the guest rather than the host. The executor then
	// reports isolation "vm" and is eligible for projects that require a
	// virtualized sandbox.
	//
	// It must be a registered runtime name and never a path — docker resolves
	// it against /etc/docker/daemon.json and podman against containers.conf,
	// both root-owned. Kata also needs /dev/kvm on the host, which `cloop
	// executor test <id>` checks.
	OCIRuntime string `yaml:"oci_runtime,omitempty"`

	// Image is the sandbox image reference. Empty uses the driver's
	// documented default; see container.DefaultImage for the contract an
	// image must satisfy.
	Image string `yaml:"image,omitempty"`

	// CPUs is the default core allowance per workload (1.5 = one and a half
	// cores). Zero means unlimited. Bounded by ContainerCPUsUpper.
	CPUs float64 `yaml:"cpus,omitempty"`

	// Memory is the default memory ceiling per workload, as a size string:
	// "512m", "2g", "1024k". A bare integer is read as megabytes. Empty
	// means unlimited. Swap is pinned to the same value, so a workload
	// cannot page past its ceiling.
	Memory string `yaml:"memory,omitempty"`

	// PIDsLimit caps processes and threads per workload. Zero uses the
	// driver default (1024); -1 disables the cap.
	PIDsLimit int `yaml:"pids_limit,omitempty"`

	// Network is "none" (default), "bridge", or an operator-defined network
	// name. "host" is rejected: it removes network isolation entirely and
	// exposes services bound to the host loopback, including the control
	// plane's own API.
	//
	// cloop does not filter egress itself. Anything other than "none" grants
	// unrestricted outbound access unless the named network carries its own
	// policy (a podman --internal network, a CNI plugin, an egress proxy).
	Network string `yaml:"network,omitempty"`

	// AllowHosts pins name resolution inside the sandbox as "host:address"
	// entries. Only valid when Network is not "none".
	AllowHosts []string `yaml:"allow_hosts,omitempty"`

	// ExtraArgs are additional runtime flags. Each must be a flag in
	// --flag=value form, and flags that would dismantle the sandbox
	// (--privileged, --cap-add, --volume, --network, ...) are rejected.
	ExtraArgs []string `yaml:"extra_args,omitempty"`

	// SELinuxLabel is the relabel option applied to bind mounts on SELinux
	// hosts: "z" (shared) or "Z" (private). Required for the workspace to be
	// readable inside the container when SELinux is enforcing.
	SELinuxLabel string `yaml:"selinux_label,omitempty"`

	// OrphanGracePeriodSeconds protects a young container from the startup
	// reconcile sweep. Zero means 600, the same default and meaning as the
	// Kubernetes executor's field of the same name (Task 20191).
	//
	// It is what makes reaping a *running* orphan safe: a container that
	// appeared moments ago may belong to a control plane starting alongside
	// this one, or to this one between `run -d` and recording the handle.
	OrphanGracePeriodSeconds int64 `yaml:"orphan_grace_period_seconds,omitempty"`

	// AllowRootUser permits the sandbox to run as uid 0. Default false.
	//
	// The workload's UID is derived from the project directory's owner, so a
	// control plane running as root over a root-owned project would otherwise
	// get a root sandbox without anyone having chosen one. Root in a container
	// defeats --cap-drop=ALL and turns a runtime escape into host root, so
	// that configuration is refused unless this is set deliberately. The
	// better fix is almost always to chown the project directory to an
	// unprivileged user.
	AllowRootUser bool `yaml:"allow_root_user,omitempty"`

	// EgressFilter bounds what a sandbox on this executor can reach, at the
	// IP layer. Disabled means the configured Network is used as-is, with
	// whatever egress it happens to provide.
	EgressFilter ContainerEgressFilterConfig `yaml:"egress_filter,omitempty"`
}

// ContainerEgressFilterConfig turns a sandbox's outbound access into an
// enforced allowlist rather than an advisory one.
//
// The distinction is the whole point. The egress broker
// (executors.egress / `cloop egress grant`) is an HTTP proxy: it enforces
// hostnames, methods and byte quotas, and it only sees traffic a workload
// chose to send through $HTTP_PROXY. A harness that opens a raw socket walks
// past all of it. This section is what binds that harness.
//
// The recommended shape is two lines:
//
//	egress_filter:
//	  enabled: true
//	  internal: true
//
// which puts sandboxes on a runtime network with no route off the host. The
// broker then becomes the only way out, which is what makes its host
// allowlist meaningful — and it needs no host privileges. Everything else
// here describes *direct* egress, needs nft(8) and CAP_NET_ADMIN, and is for
// destinations a sandbox must dial itself: a Kubernetes API server, an
// internal registry.
type ContainerEgressFilterConfig struct {
	// Enabled turns the filter on. Default false, deliberately: switching it
	// on under a running deployment is a change an operator makes, not one
	// an upgrade makes for them — the symptom would be a sandbox that can no
	// longer reach anything, which reads as a network outage.
	Enabled bool `yaml:"enabled,omitempty"`

	// Internal routes sandboxes onto a network with no route off the host.
	Internal bool `yaml:"internal,omitempty"`

	// AllowCIDRs are address ranges a sandbox may dial directly. This is the
	// only setting that opens private space, and it opens exactly what it
	// names: listing 10.8.0.0/24 does not lift the block on the rest of
	// 10.0.0.0/8, and no entry may cover the cloud metadata service without
	// naming its address outright.
	AllowCIDRs []string `yaml:"allow_cidrs,omitempty"`

	// AllowPorts bounds every allowed destination. Required whenever
	// AllowCIDRs or AllowPublicInternet is set: an allow rule with no port
	// restriction is a hole, and defaulting to 80 and 443 would be this file
	// guessing at a security boundary.
	AllowPorts []int `yaml:"allow_ports,omitempty"`

	// AllowPublicInternet opens every address outside the blocked ranges on
	// AllowPorts. It is what a hostname allowlist necessarily becomes at
	// layer 3, and it is spelled out here rather than inferred so that
	// widening a sandbox to the whole Internet is written down.
	AllowPublicInternet bool `yaml:"allow_public_internet,omitempty"`

	// Resolvers are DNS servers a sandbox may query directly, as address
	// literals ("10.7.0.10" or "10.7.0.10:53"). Without one, a direct-egress
	// filter drops UDP/53 and every name lookup fails — which is the single
	// most common way this section gets misconfigured.
	Resolvers []string `yaml:"resolvers,omitempty"`

	// DropDenied discards a sandbox's denied packets silently instead of
	// refusing them (Task 20437). Left off, a blocked connection is answered
	// with a TCP reset or an ICMP "administratively prohibited", so the
	// workload fails at once rather than after its own timeout; on, the
	// sandbox cannot tell the filter from a host that is not there.
	DropDenied bool `yaml:"drop_denied,omitempty"`

	// Broker is the egress proxy endpoint, as an address:port literal. Only
	// needed alongside direct egress; on an internal network the broker is
	// reachable because it shares the bridge.
	//
	// Names are not accepted. A packet filter matches addresses, so a name
	// here would be resolved once at configuration time and pinned silently,
	// which is the DNS rebinding hazard the broker's own resolve-once
	// discipline exists to prevent.
	Broker string `yaml:"broker,omitempty"`

	// HostPatterns records the L7 allowlist this filter cannot enforce, so
	// that the rendered ruleset and the preflight report can say which
	// allowlist was widened into "the public Internet".
	HostPatterns []string `yaml:"host_patterns,omitempty"`
}

// KubernetesExecutorConfig configures the ephemeral-Pod executor
// (pkg/executor/kubernetes).
//
// One field is unlike anything in the container section: KubeconfigSecret
// names a *secret-broker reference*, not a path. This executor has no
// "kubeconfig file" setting and never will — the credential is leased from
// pkg/secretbroker for the duration of a run and consumed in memory, so that
// a control-plane host compromise does not hand over standing cluster access.
// An operator mints it with `cloop secret mint --kind kubeconfig` and grants
// it with `cloop secret grant ... --to executor:<id>`.
type KubernetesExecutorConfig struct {
	// Enabled registers the executor at startup. Off by default.
	Enabled bool `yaml:"enabled,omitempty"`

	// ID is the executor's registry identifier, used by `cloop executor
	// test <id>`, by grants (`--to executor:<id>`) and by project bindings.
	// Empty means "kubernetes".
	ID string `yaml:"id,omitempty"`

	// Labels are this executor's labels, as for executors.container.labels:
	// what a label grant is matched against, read when a lease is issued
	// (Task 20432).
	Labels map[string]string `yaml:"labels,omitempty"`

	// KubeconfigSecret names the brokered kubeconfig secret, by name or ID.
	// Empty accepts the first kubeconfig grant issued to this executor,
	// which is the common single-cluster case.
	KubeconfigSecret string `yaml:"kubeconfig_secret,omitempty"`

	// InCluster authenticates as the hub Pod's own ServiceAccount instead of
	// leasing a kubeconfig from the broker. Only meaningful when the hub is
	// itself running in the cluster it schedules into, which is what the
	// Helm chart in deploy/helm/cloop-hub sets up.
	//
	// It is not a weaker boundary than a brokered kubeconfig, it is a
	// different one: what the executor may do is a Role in the cluster,
	// enforced by the API server, rather than a grant in cloop's database
	// enforced by cloop. Mutually exclusive with KubeconfigSecret, because
	// "which identity is this executor using" must have one answer.
	InCluster bool `yaml:"in_cluster,omitempty"`

	// Context selects a kubeconfig context. Empty uses current-context.
	// Rarely needed: the broker already minimizes a kubeconfig to the
	// contexts a grant permits, usually leaving exactly one.
	Context string `yaml:"context,omitempty"`

	// Namespace is where Pods are created. Empty falls back to the grant's
	// pinned namespace, then the kubeconfig context's, then "cloop".
	Namespace string `yaml:"namespace,omitempty"`

	// Image is the harness image. Unlike the container executor there is no
	// bind-mounted host binary to fall back on, so this image must contain
	// cloop. Pin it by digest.
	Image string `yaml:"image,omitempty"`

	// ImagePullPolicy is "Always", "IfNotPresent" or "Never". Empty uses the
	// cluster default.
	ImagePullPolicy string `yaml:"image_pull_policy,omitempty"`

	// ImagePullSecrets names Secrets in Namespace holding registry auth.
	//
	// They are the kubelet's: it pulls with them. The hub never reads them —
	// the executor Role grants no access to Secrets — so they cannot be how it
	// resolves a tag; RegistrySecret is.
	ImagePullSecrets []string `yaml:"image_pull_secrets,omitempty"`

	// RegistrySecret names a shared registry secret in the hub's secret store,
	// by name or ID, holding the logins the hub resolves image tags with — and
	// fetches their signatures with — before it builds a Pod (Task 20457):
	// every tag a Pod would carry is resolved at its registry and the Pod
	// carries the digest. It is the Docker configuration `docker login`
	// writes (cloop secret mint <name> --kind registry --file config.json),
	// whose "auths" name the registry each login is presented to and no other.
	//
	// The hub opens it as its own credential, never through a grant — a grant
	// to this executor would be leased to every run on it — so no workload
	// ever holds it. Empty resolves anonymously, which a public registry
	// needs and a private one refuses.
	RegistrySecret string `yaml:"registry_secret,omitempty"`

	// ServiceAccount runs Pods under a named ServiceAccount. Its token is
	// still never mounted — automountServiceAccountToken is forced false —
	// so this is for image-pull secrets and Pod Security admission, not for
	// granting the workload cluster access.
	ServiceAccount string `yaml:"service_account,omitempty"`

	// CPURequest/CPULimit/MemoryRequest/MemoryLimit are Kubernetes quantity
	// strings: "500m", "2", "512Mi", "4Gi".
	CPURequest    string `yaml:"cpu_request,omitempty"`
	CPULimit      string `yaml:"cpu_limit,omitempty"`
	MemoryRequest string `yaml:"memory_request,omitempty"`
	MemoryLimit   string `yaml:"memory_limit,omitempty"`

	// EphemeralStorageLimit bounds writable scratch and logs ("10Gi").
	EphemeralStorageLimit string `yaml:"ephemeral_storage_limit,omitempty"`
	// WorkspaceSizeLimit bounds the workspace emptyDir specifically.
	WorkspaceSizeLimit string `yaml:"workspace_size_limit,omitempty"`

	// NodeSelector pins scheduling to labelled nodes.
	NodeSelector map[string]string `yaml:"node_selector,omitempty"`

	// Tolerations lets Pods schedule onto tainted nodes — the usual way to
	// reach a dedicated, untrusted-workload node pool.
	Tolerations []kubernetes.Toleration `yaml:"tolerations,omitempty"`

	// RuntimeClass names a RuntimeClass for every Pod, e.g. "kata",
	// "kata-qemu" or "kata-clh". Empty leaves the cluster default (runc).
	//
	// This is how a *remote* Kata sandbox is configured: kube-scheduler places
	// the Pod on a node advertising that handler and the workload boots in a
	// VM with its own kernel, on a machine that is not the control plane's.
	// The executor then reports virtualized: true.
	//
	// Kata node pools are conventionally tainted, so this usually appears
	// alongside tolerations and node_selector. The class must already exist in
	// the cluster; cloop does not create it.
	RuntimeClass string `yaml:"runtime_class,omitempty"`

	// ActiveDeadlineSeconds is the server-side wall-clock ceiling applied
	// when a run requests no timeout of its own. Zero means unbounded,
	// matching cloop's project-wide decision that runs are long-lived.
	// Enforced by the API server, so it survives a control-plane restart.
	ActiveDeadlineSeconds int64 `yaml:"active_deadline_seconds,omitempty"`

	// TerminationGracePeriodSeconds is how long a Pod gets between SIGTERM
	// and SIGKILL on a graceful stop. Zero means 30.
	TerminationGracePeriodSeconds int64 `yaml:"termination_grace_period_seconds,omitempty"`

	// KillGracePeriodSeconds is used for a hard stop. Zero means 5.
	KillGracePeriodSeconds int64 `yaml:"kill_grace_period_seconds,omitempty"`

	// RunAsUser/RunAsGroup override the non-root UID/GID the harness runs
	// as. Zero uses the distroless "nonroot" defaults (65532). Zero is not
	// an accepted *value*: this executor always sets runAsNonRoot.
	RunAsUser  int64 `yaml:"run_as_user,omitempty"`
	RunAsGroup int64 `yaml:"run_as_group,omitempty"`

	// KeepCompletedPods leaves finished Pods in the cluster for debugging
	// instead of deleting them once their logs and status are captured.
	KeepCompletedPods bool `yaml:"keep_completed_pods,omitempty"`

	// OrphanGracePeriodSeconds protects a young Pod from the startup
	// reconcile sweep. Zero means 600.
	OrphanGracePeriodSeconds int64 `yaml:"orphan_grace_period_seconds,omitempty"`

	// MaxConcurrent caps simultaneously-running Pods. Zero means unbounded;
	// the namespace's ResourceQuota is the real ceiling.
	MaxConcurrent int `yaml:"max_concurrent,omitempty"`

	// EgressFilter enforces an egress allowlist with a NetworkPolicy per Pod.
	// Absent means no policy is created and Pods keep the cluster's default
	// egress, which is what an upgrade must not change under an operator.
	EgressFilter KubernetesEgressFilterConfig `yaml:"egress_filter,omitempty"`

	// GitCABundle names a ConfigMap in the workload namespace whose PEM bundle
	// every Pod's git verifies the listed https URLs against (Task 20385) —
	// the git proxy's advertise_url, when its certificate is private, which
	// it is whenever it is served under an in-cluster Service name. Scoped to
	// those URLs, so every other host keeps the image's own trust store.
	GitCABundle kubernetes.GitCABundle `yaml:"git_ca_bundle,omitempty"`

	// NetworkPolicyEnforced asserts that this cluster's CNI actually enforces
	// the NetworkPolicy objects cloop creates.
	//
	// It is the one fact this driver needs and cannot obtain. The API server
	// accepts a NetworkPolicy whether or not anything implements it — flannel
	// is the well-known case — so `kubectl get netpol` can list a firewall that
	// does not exist, and a per-project `capabilities.egress` scope on such a
	// cluster would be silently ignored. Placement therefore refuses those
	// projects until somebody settles the question.
	//
	// A *bool with three meanings, because two are not enough:
	//
	//   - unset: nobody has said. A recorded probe verdict decides; with none,
	//     per-project egress scopes are refused. This is every existing
	//     deployment's behaviour and stays that way.
	//   - true: the operator asserts enforcement. Cheapest answer, and only as
	//     good as the person writing it — a probe that contradicts it wins.
	//   - false: the operator states the cluster does *not* enforce policies.
	//     Vetoes any recorded verdict, which is what lets you switch the
	//     capability off the moment a CNI changes rather than waiting for a
	//     stale probe result to age out.
	//
	// The stronger alternative to asserting is `cloop hub doctor
	// --probe-network-policy`, which proves it against the running cluster.
	NetworkPolicyEnforced *bool `yaml:"network_policy_enforced,omitempty"`
}

// KubernetesEgressFilterConfig turns a Pod's cluster egress into an enforced
// allowlist.
//
// It exists because the label was not enough. This executor has always set
// cloop.dev/egress on its Pods to say whether the workload was supposed to
// reach the network, and has always admitted that the label enforced nothing: a
// Pod joins the pod network, and no field in a Pod spec takes that away.
// Everything a sandbox could reach — other tenants' Pods, the node's kubelet,
// an internal service that trusts its network position, the Internet — it
// reached, whatever .cloop/sandbox.yaml asked for.
//
// The section is off by default and that default is load-bearing: an existing
// deployment upgrading into this code must not have its workloads firewalled by
// a field nobody set, and a security control that arrives switched on without
// being asked for is one operators learn to switch off. Enabling it is a
// decision, made once, in a file.
//
// The allowlist compiles to the same pkg/netfilter policy the container
// executor's nftables ruleset compiles from, so "allowed" means the same thing
// on both backends rather than being two rule sets that agree until they do
// not. What it cannot promise is enforcement: a NetworkPolicy is applied by the
// cluster's CNI, and `cloop executor test` warns that cloop cannot tell from
// the API whether yours implements one.
type KubernetesEgressFilterConfig struct {
	// Enabled creates a NetworkPolicy alongside every Pod. Off means no policy
	// object at all, not an empty one — an empty one denies everything.
	Enabled bool `yaml:"enabled,omitempty"`

	// CIDRs are the destination ranges a workload may reach ("10.8.0.0/24").
	//
	// They are also the only thing that waives the hard-block set — loopback,
	// RFC1918, link-local, CGNAT, multicast and the cloud metadata endpoint —
	// exactly as in the egress proxy: naming a private range explicitly buys
	// that range and nothing else. A /0 is refused; see allow_public_internet,
	// which says the same thing and attaches a warning to it.
	CIDRs []string `yaml:"cidrs,omitempty"`

	// Ports bound every destination allow, as destination port numbers.
	// Naming destinations without ports is an error rather than a guess: an
	// allow rule with no port restriction is a hole, and "they probably meant
	// 443" is not a decision a firewall compiler should make on an operator's
	// behalf.
	Ports []int `yaml:"ports,omitempty"`

	// AllowPublicInternet opens every address outside the block set, on Ports.
	//
	// It is the only way to express a hostname allowlist at layer 3, because
	// hostnames do not exist there — "*.github.com" resolves to addresses a
	// packet filter cannot enumerate. Setting it states that the sandbox may
	// dial the Internet directly; the narrow alternative is to route it through
	// the egress broker, which enforces hosts where they can be enforced.
	AllowPublicInternet bool `yaml:"allow_public_internet,omitempty"`

	// Resolvers are DNS servers the sandbox may query directly, as
	// "10.96.0.10" or "10.96.0.10:53". Needed only when the workload resolves
	// somewhere other than cluster DNS.
	Resolvers []string `yaml:"resolvers,omitempty"`

	// AllowClusterDNS opens UDP and TCP 53 to the kube-system namespace.
	// Unset means true, which is why it is a pointer: a default-deny egress
	// policy without it breaks name resolution, and that failure reads to
	// everyone involved as "the network is broken" rather than "DNS is denied".
	AllowClusterDNS *bool `yaml:"allow_cluster_dns,omitempty"`
}

// BackupConfig configures hot backups of the SQLite state database.
//
// AutoBackup is opt-in: cloop never spawns a backup goroutine without
// explicit consent because backups consume disk space and can occasionally
// pause writers briefly during the WAL checkpoint. Operators who want
// rolling daily snapshots set `backup.auto_backup: true` and (optionally)
// `backup.dir` to relocate them off the project working directory.
type BackupConfig struct {
	// AutoBackup, when true, instructs the cloop ui server to run a daily
	// backup of .cloop/state.db. Off by default.
	AutoBackup bool `yaml:"auto_backup,omitempty"`

	// Dir is the destination directory for automatic backups. When empty,
	// "<workdir>/.cloop/backups" is used. May be absolute or relative;
	// relative paths resolve against the project working directory.
	Dir string `yaml:"dir,omitempty"`

	// IntervalHours is the period between consecutive automatic backups.
	// Zero substitutes 24 (daily). Minimum 1, capped at 168 (weekly) so a
	// hand-edited config can't disable backups without setting AutoBackup
	// to false.
	IntervalHours int `yaml:"interval_hours,omitempty"`

	// KeepCount is the number of automatic backup files to retain in Dir.
	// Older files (matched by the "state-*.db" naming convention) are
	// removed after each successful run. Zero substitutes 7. A value of
	// -1 disables pruning entirely.
	KeepCount int `yaml:"keep_count,omitempty"`
}

// EffectiveIntervalHours returns the configured interval, substituting 24
// when zero. Out-of-range values fall back to the default so a corrupt
// config can't accidentally suppress all automatic backups.
func (b BackupConfig) EffectiveIntervalHours() int {
	if b.IntervalHours <= 0 || b.IntervalHours > 168 {
		return 24
	}
	return b.IntervalHours
}

// EffectiveKeepCount returns the configured retention count. -1 means
// "keep everything"; zero substitutes 7.
func (b BackupConfig) EffectiveKeepCount() int {
	if b.KeepCount == 0 {
		return 7
	}
	return b.KeepCount
}

// OrchestratorConfig holds wall-clock budgets and other knobs that bound the
// per-task execution of the PM orchestrator (Task 20108).
//
// The orchestrator already supported a per-task budget via Task.MaxMinutes
// (Task 99) and a per-project default via state.DefaultMaxMinutes. This
// config layer adds an optional process-wide default. The lookup order is:
//
//	task.MaxMinutes > state.DefaultMaxMinutes > config.Orchestrator.TaskTimeoutMinutes
//
// The first positive value wins; if all are zero there is NO task timeout
// (Task 20148): by default tasks run until they finish, are killed manually,
// or the parent run is cancelled. A positive value is an explicit opt-in that
// caps how long a single task may run; the deadline cancels the per-task
// context, which propagates into the provider HTTP call (Task 20081 made
// provider Complete() implementations honor ctx) and the task is marked
// timed_out.
type OrchestratorConfig struct {
	// TaskTimeoutMinutes is an optional process-wide wall-clock budget for a
	// single task, used when neither Task.MaxMinutes nor state.DefaultMaxMinutes
	// is set. Zero means no task timeout (Task 20148). A positive value is
	// validated to OrchestratorTaskTimeoutMinutesLower..OrchestratorTaskTimeoutMinutesUpper.
	TaskTimeoutMinutes int `yaml:"task_timeout_minutes,omitempty"`

	// MinFreeDiskMB is the free space, in MiB, a run requires on the volume
	// holding the project's .cloop and on the working tree's volume before it
	// starts a task attempt or an evolve round (Task 20381). Below it the run
	// pauses with reason disk_low and carries on by itself once both volumes
	// are back above the floor plus a tenth. The hub's doctor and its admin
	// banner hold the hub's own state volume to the same number.
	//
	// A pointer, because its zero is a setting rather than an absence: nil
	// (the key left out) means MinFreeDiskMBDefault, and an explicit 0 turns
	// the check off. Anything else is bounded to [MinFreeDiskMBLower,
	// MinFreeDiskMBUpper]; Load puts an out-of-range value back to the default
	// rather than to 0, because the failure the floor guards against is a run
	// whose outcome a full disk swallows, and a typo should not reinstate it.
	MinFreeDiskMB *int `yaml:"min_free_disk_mb,omitempty"`
}

// EffectiveMinFreeDiskMB returns the free-space floor in MiB: 0 when the check
// is off, MinFreeDiskMBDefault when the key is unset. An out-of-band value —
// which Load already repairs, so this only matters for a Config built in code —
// also yields the default.
func (o OrchestratorConfig) EffectiveMinFreeDiskMB() int {
	if o.MinFreeDiskMB == nil {
		return MinFreeDiskMBDefault
	}
	v := *o.MinFreeDiskMB
	if v == 0 {
		return 0
	}
	if v < MinFreeDiskMBLower || v > MinFreeDiskMBUpper {
		return MinFreeDiskMBDefault
	}
	return v
}

// EnvMinFreeDiskMB carries a hub's floor to a run it dispatches of its own
// directory (Task 20381). `cloop run` reads it ahead of config.yaml, because the
// hub's Settings may have written the floor to its per-instance overlay, which
// `cloop run` never reads. Nothing else reads it: Load does not, so a hub's own
// doctor and banner go by its configuration alone.
const EnvMinFreeDiskMB = "CLOOP_MIN_FREE_DISK_MB"

// ValidMinFreeDiskMB reports whether v is a value orchestrator.min_free_disk_mb
// may hold: 0 (off), or within [MinFreeDiskMBLower, MinFreeDiskMBUpper].
func ValidMinFreeDiskMB(v int) bool {
	return v == 0 || (v >= MinFreeDiskMBLower && v <= MinFreeDiskMBUpper)
}

// EffectiveTaskTimeoutMinutes returns the configured task timeout. Zero (the
// default) means no timeout (Task 20148). Out-of-band positive values are
// coerced to 0 (no timeout) rather than honoured, matching the orchestrator's
// effectiveTaskBudgetMinutes resolution.
func (o OrchestratorConfig) EffectiveTaskTimeoutMinutes() int {
	if o.TaskTimeoutMinutes < OrchestratorTaskTimeoutMinutesLower ||
		o.TaskTimeoutMinutes > OrchestratorTaskTimeoutMinutesUpper {
		return 0
	}
	return o.TaskTimeoutMinutes
}

// UIConfig holds settings for the cloop ui Web dashboard server.
//
// WebSocket caps (Task 20090) protect the server from goroutine exhaustion
// caused by accidental browser tab storms or deliberate connection floods.
// Each accepted upgrade spawns at least three goroutines (handler, drain,
// writer-loop ticker) plus an entry in the per-project hub registry; without
// caps a single client can register thousands of simultaneous peers.
type UIConfig struct {
	// AutoResumeOnCapReset lets the hub restart a run that a Claude Code
	// subscription cap stopped, once the window it was waiting on has rolled
	// over (Task 20285) — including a run budget.block_extra_usage held out of
	// an exhausted window (Task 20440).
	//
	// A *bool rather than a bool because absent and explicitly-false must
	// differ: the default is on, so a plain bool's zero value would silently
	// disable the feature for every existing config file.
	//
	// On is the right default. The alternative is what this replaced — an
	// unattended fleet parked until a human notices, for a condition that had
	// already cleared and whose exact reset time the hub already knew. It only
	// ever restarts a run paused *solely* for a usage cap: a declined
	// approval, a spent budget or an operator's Stop are never resumed on a
	// timer, because each of those is a decision the resume would override.
	// Operators who want a human in that loop can set it to false.
	AutoResumeOnCapReset *bool `yaml:"auto_resume_on_cap_reset,omitempty"`

	// HubHealthInterval is how often each hub member computes its Settings →
	// Hub health report of itself and pushes the summary to the dashboards of
	// the administrators connected to it (Task 20446), as a Go duration ("5m",
	// "15m"). Empty means HubHealthIntervalDefault; anything else must lie in
	// [HubHealthIntervalLower, HubHealthIntervalUpper]. A configuration change,
	// Run the checks again and the events that change findings — an executor
	// enrolled or lost, a CA rotation step, a sealing key rotated — make a
	// report sooner. Per process, so a member may set its own in its overlay.
	HubHealthInterval string `yaml:"hub_health_interval,omitempty"`

	// MaxWebSocketConns caps the total number of concurrent WebSocket
	// connections the UI server will accept across all remote IPs.
	// Zero substitutes WebSocketConnsDefault (256).
	// Validated to WebSocketConnsLower..WebSocketConnsUpper.
	MaxWebSocketConns int `yaml:"max_websocket_conns,omitempty"`

	// MaxWebSocketConnsPerIP caps the number of concurrent WebSocket
	// connections accepted from any single remote IP. A breached cap
	// returns HTTP 429 with a Retry-After header; the connection is
	// rejected before websocket.Accept hijacks the request.
	// Zero substitutes WebSocketConnsPerIPDefault (8).
	// Validated to WebSocketConnsPerIPLower..WebSocketConnsPerIPUpper.
	MaxWebSocketConnsPerIP int `yaml:"max_websocket_conns_per_ip,omitempty"`

	// MaxRequestBodyBytes caps the size of any incoming HTTP request body
	// the UI server will accept (POST/PUT/PATCH on every /api/* endpoint).
	// Zero substitutes MaxRequestBodyBytesDefault (10 MiB). Validated to
	// MaxRequestBodyBytesLower..MaxRequestBodyBytesUpper. A breached cap
	// returns HTTP 413 (Request Entity Too Large) before the handler runs,
	// so a malicious or buggy client cannot OOM the daemon by streaming
	// a multi-GB body. Applies to both cloop ui and cloop serve.
	MaxRequestBodyBytes int64 `yaml:"max_request_body_bytes,omitempty"`

	// AllowedWSOrigins lists additional origins permitted to open a
	// WebSocket to the dashboard socket only, on top of the request's own
	// origin, ui.external_url and AllowedOrigins. Matched exactly — scheme,
	// host and port (Task 20394): a full origin ("https://aiden.example.com"),
	// or host[:port], which means https. Needed only when the browser's origin
	// differs from what the hub can see of the request: a proxy that rewrites
	// Host and is not in TrustedProxies.
	AllowedWSOrigins []string `yaml:"allowed_ws_origins,omitempty"`

	// AllowedOrigins is the deployment-wide origin allowlist: origins, besides
	// the request's own and ui.external_url, that may open a WebSocket to any
	// endpoint of this hub — the executor-agent endpoint at
	// /api/executors/connect included — and that a browser without
	// Sec-Fetch-Site may send a state-changing request from. AllowedWSOrigins
	// remains the dashboard-only one and both are honoured for the dashboard.
	//
	// Matched exactly (Task 20394): a full origin ("https://cloop.example.com",
	// "http://hub.lan:8081"), or host[:port], which means https. Loopback is
	// not special — a page on another port of localhost is another origin —
	// and the request's own origin never needs an entry.
	AllowedOrigins []string `yaml:"allowed_origins,omitempty"`

	// ExternalURL is what this deployment calls itself, e.g.
	// https://cloop.example.com. Its origin is always one of the hub's own, so
	// a correctly-set external URL usually makes allowed_origins unnecessary;
	// an https one also sends HSTS on every response. It is also what `cloop
	// executor enroll` puts in enrollment bundles when --server is not passed.
	ExternalURL string `yaml:"external_url,omitempty"`

	// ProjectsRoot is where the hub creates a project it is asked for by
	// name rather than by directory — what `cloop remote init` does from a
	// checkout on another machine, which cannot know this hub's filesystem
	// (Task 20417). An absolute path; empty means projects/ in the hub's
	// home directory, which in the packaged image is /var/lib/cloop/projects.
	ProjectsRoot string `yaml:"projects_root,omitempty"`

	// TrustedProxies lists the peers — CIDR prefixes or addresses — whose
	// X-Forwarded-Proto, X-Forwarded-Host and X-Forwarded-For the hub believes
	// (Task 20394). Loopback is always trusted and needs no entry: a proxy on
	// this machine is the default deployment. From any other peer the headers
	// are ignored, because they decide the origin a browser's request is
	// judged against and the address the sign-in lockout counts — a client
	// that could set them would choose both. A TLS terminator on another host
	// (an Ingress controller, a load balancer) belongs here; without it the
	// hub treats that proxy's requests as plaintext, refuses install.sh over
	// them and offers no one-line installer. A prefix covering every address
	// is refused.
	TrustedProxies []string `yaml:"trusted_proxies,omitempty"`

	// AllowedHosts lists the host names a hub without sign-in answers to,
	// besides localhost, *.localhost, IP addresses, ui.external_url's host and
	// the hub cluster's advertise hosts (Task 20394). Each entry is a host
	// name (any port) or host:port. Any other Host is refused with 421: DNS
	// rebinding points a name somebody else controls at the hub, which makes a
	// page on it same-origin with an open hub and able to read and drive it.
	// A hub with SSO or a token ignores this — rebinding cannot carry its
	// credential.
	AllowedHosts []string `yaml:"allowed_hosts,omitempty"`

	// Listen is the address the dashboard binds, without the port (that is
	// --port): 127.0.0.1, 0.0.0.0, ::, one interface's address, or a host
	// name. The --listen flag overrides it. Empty takes the default for this
	// hub's authentication: every interface when it has a browser credential
	// (ui.oidc or a static token), 127.0.0.1 when it has none (Task 20393;
	// pkg/exposure). Per process, so where two hubs share a directory it
	// belongs in the instance overlay, config.ui-<port>.yaml.
	Listen string `yaml:"listen,omitempty"`

	// AllowUnauthenticatedNetwork lets a hub with no browser credential
	// listen beyond loopback, on an address ui.listen or --listen names.
	// Without it such a hub refuses to start; with it, the hub warns at every
	// start. It never widens the default: an open hub that names no address
	// still listens on 127.0.0.1.
	AllowUnauthenticatedNetwork bool `yaml:"allow_unauthenticated_network,omitempty"`

	// TLS configures native HTTPS for `cloop ui` and `cloop serve`.
	// Disabled (plaintext) when cert_file and key_file are unset, which is
	// correct for loopback development and for a deployment that terminates
	// TLS in a reverse proxy.
	TLS TLSConfig `yaml:"tls,omitempty"`

	// OIDC configures optional OpenID Connect single sign-on for the web
	// dashboard. Disabled by default; see OIDCConfig.
	OIDC OIDCConfig `yaml:"oidc,omitempty"`

	// Quotas caps how much each identity may consume on a shared hub.
	// Empty (the default) means unlimited, which is what keeps a
	// single-tenant deployment untouched. See QuotasConfig.
	Quotas QuotasConfig `yaml:"quotas,omitempty"`

	// Telemetry governs collection of browser-side diagnostic trails.
	// On by default; see TelemetryConfig.
	Telemetry TelemetryConfig `yaml:"telemetry,omitempty"`

	// CI federates CI/CD pipeline OIDC identities and relays their Anthropic
	// calls. Disabled by default; see CIConfig.
	CI CIConfig `yaml:"ci,omitempty"`

	// Cluster configures how this hub process cooperates with others serving
	// the same control plane. See ClusterConfig.
	Cluster ClusterConfig `yaml:"cluster,omitempty"`
}

// EffectiveHubHealthInterval is the Hub health cadence in force: the
// configured one when it parses and lies in bounds, the default otherwise.
func (u UIConfig) EffectiveHubHealthInterval() time.Duration {
	d, err := parseHubHealthInterval(u.HubHealthInterval)
	if err != nil || d == 0 {
		return HubHealthIntervalDefault
	}
	return d
}

// parseHubHealthInterval parses and bounds ui.hub_health_interval; "" is 0.
func parseHubHealthInterval(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a duration (e.g. 5m, 15m)", s)
	}
	if d < HubHealthIntervalLower || d > HubHealthIntervalUpper {
		return 0, fmt.Errorf("%s is outside [%s, %s]", d, HubHealthIntervalLower, HubHealthIntervalUpper)
	}
	return d, nil
}

// PublicURL is the URL browsers reach this hub at, and the key that says so:
// ui.external_url, or — when that is unset on a hub with SSO — the callback
// ui.oidc.redirect_url, which names the origin people sign in at. Both empty
// when neither is known. It is what decides whether TLS terminates in front
// of a hub that serves plaintext itself (Task 20393).
func (u UIConfig) PublicURL() (url, key string) {
	if ext := strings.TrimSpace(u.ExternalURL); ext != "" {
		return ext, "ui.external_url"
	}
	if u.OIDC.Enabled {
		if r := strings.TrimSpace(u.OIDC.RedirectURL); r != "" {
			return r, "ui.oidc.redirect_url"
		}
	}
	return "", ""
}

// ClusterConfig is how several `cloop ui` processes share one control plane
// (Task 20354).
//
// Nothing here has to be set for a cluster to form: every hub process joins
// the control plane at its working directory as a member, and a second one
// started against the same state.db joins the first instead of refusing to
// start. What these settings decide is how the members reach each other, which
// only matters once there is more than one.
type ClusterConfig struct {
	// AdvertiseURL is how other members reach this process's HTTP listener,
	// e.g. http://10.0.3.17:8080 — a request another member must answer (a
	// Stop for a run it streams, a login callback for a login it began) is
	// forwarded there. Empty uses http(s)://127.0.0.1:<port>, which is right
	// for members on one machine. Per process, so it belongs in the instance
	// overlay (config.ui-<port>.yaml), the --advertise-url flag or
	// CLOOP_CLUSTER_ADVERTISE_URL rather than the shared config.yaml.
	AdvertiseURL string `yaml:"advertise_url,omitempty"`

	// PeerServerName is the name a member's TLS certificate is verified
	// against when its advertise URL is an https address by IP. Empty uses the
	// host of ui.external_url.
	PeerServerName string `yaml:"peer_server_name,omitempty"`

	// PeerCAFile is a PEM bundle trusted for members' certificates, on top of
	// the system roots and this process's own ui.tls certificate.
	PeerCAFile string `yaml:"peer_ca_file,omitempty"`

	// Exclusive restores the pre-cluster rule: this process refuses to start
	// while another hub serves the control plane, and a hub started beside it
	// refuses too. For an operator who wants one process and a guarantee of
	// it.
	Exclusive bool `yaml:"exclusive,omitempty"`
}

// Validate reports a malformed cluster block.
func (c ClusterConfig) Validate() error {
	if u := strings.TrimSpace(c.AdvertiseURL); u != "" {
		if err := ValidateAdvertiseURL(u); err != nil {
			return fmt.Errorf("ui.cluster.advertise_url: %w", err)
		}
	}
	return nil
}

// ValidateAdvertiseURL checks that u is an absolute http(s) URL with a host and
// no path, query or credentials — a base other members append request paths to.
func ValidateAdvertiseURL(u string) error {
	parsed, err := url.Parse(strings.TrimSpace(u))
	if err != nil {
		return err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("%q must be an http or https URL", u)
	}
	if parsed.Host == "" {
		return fmt.Errorf("%q has no host", u)
	}
	if parsed.User != nil {
		return fmt.Errorf("%q must not carry credentials", u)
	}
	if p := strings.Trim(parsed.Path, "/"); p != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("%q must be a bare origin, with no path or query", u)
	}
	return nil
}

// CIConfig turns a cloop hub into an OIDC relying party for CI/CD pipelines,
// and into an Anthropic API proxy for the ones it trusts (Task 20278).
//
// With it on, a GitHub Actions job exchanges its OIDC token at
// POST /api/ci/token for a short-lived session, then points
// ANTHROPIC_BASE_URL at this hub and runs Claude Code. The hub's Anthropic
// credential never reaches the runner.
//
// Which pipelines are trusted is *not* configured here: that lives in the
// database, editable from Settings → CI/CD, because an allowlist is edited far
// more often than a deployment is reconfigured and because every edit should
// leave an audit row. What lives here is the deployment's shape.
type CIConfig struct {
	// Enabled turns CI federation on. Default false: with it off the
	// exchange and proxy routes refuse, and no pipeline can reach this hub
	// whatever rules are stored.
	Enabled bool `yaml:"enabled,omitempty"`

	// Issuer is the pipeline platform's OIDC issuer. Empty uses GitHub
	// Actions (https://token.actions.githubusercontent.com). Any issuer that
	// publishes a standard discovery document and an RS256 or ES256 key set
	// works; the claim names rules match on are GitHub's, so another forge
	// needs rules written with `condition`.
	Issuer string `yaml:"issuer,omitempty"`

	// Audience is the `aud` a pipeline's token must carry. Empty uses
	// "cloop". Set a distinct value per hub if you run more than one: it is
	// not a security boundary on its own — a workflow may request any
	// audience — but it stops a token minted for one hub being accepted by
	// another that trusts the same repositories.
	Audience string `yaml:"audience,omitempty"`

	// ClockSkewSeconds tolerated on the token's exp/iat/nbf. Zero uses 60;
	// values are clamped to 300. These tokens live minutes, so a generous
	// skew is a meaningful extension of their life.
	ClockSkewSeconds int `yaml:"clock_skew_seconds,omitempty"`

	// DefaultModels is the model allowlist applied to a rule that names
	// none. Empty uses DefaultCIModels. It is never "every model": a rule
	// with no models and a hub with no default mints nothing.
	DefaultModels []string `yaml:"default_models,omitempty"`

	// UpstreamBaseURL overrides the Anthropic API endpoint, for a
	// deployment that already fronts it with a gateway. Empty uses
	// https://api.anthropic.com.
	UpstreamBaseURL string `yaml:"upstream_base_url,omitempty"`

	// UpstreamAuthToken relays with an OAuth bearer instead of an API key.
	// Leave empty to use the hub's anthropic.api_key, which is what nearly
	// every deployment wants: one credential, configured once, in the place
	// the rest of cloop already looks for it.
	UpstreamAuthToken string `yaml:"upstream_auth_token,omitempty"`

	// ExchangeKeepRecords bounds the stored exchange log, which is the
	// operator's debugging surface for "my pipeline says 401". Zero uses
	// CIExchangeKeepDefault.
	ExchangeKeepRecords int `yaml:"exchange_keep_records,omitempty"`
}

// CI federation bounds and defaults.
const (
	// CIClockSkewDefault and CIClockSkewMax bound CIConfig.ClockSkewSeconds.
	CIClockSkewDefault = 60
	CIClockSkewMax     = 300

	// CIExchangeKeepDefault and CIExchangeKeepMax bound the exchange log.
	CIExchangeKeepDefault = 200
	CIExchangeKeepMax     = 500
)

// DefaultCIModels is the model allowlist a rule inherits when it names none.
//
// It is a conservative default rather than a permissive one: a pipeline that
// has been lent the hub's credential should reach the models an agent harness
// actually needs, and an operator who wants the largest model available to CI
// should have to say so. The patterns are globs so a point release does not
// silently lock every pipeline out.
var DefaultCIModels = []string{
	"claude-sonnet-*",
	"claude-haiku-*",
}

// Models returns the effective default model allowlist.
func (c CIConfig) Models() []string {
	out := make([]string, 0, len(c.DefaultModels))
	for _, m := range c.DefaultModels {
		if s := strings.TrimSpace(m); s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), DefaultCIModels...)
	}
	return out
}

// ClockSkew returns the clamped skew tolerance in seconds.
func (c CIConfig) ClockSkew() int {
	if c.ClockSkewSeconds <= 0 {
		return CIClockSkewDefault
	}
	if c.ClockSkewSeconds > CIClockSkewMax {
		return CIClockSkewMax
	}
	return c.ClockSkewSeconds
}

// ExchangeKeep returns the clamped exchange-log bound.
func (c CIConfig) ExchangeKeep() int {
	if c.ExchangeKeepRecords <= 0 {
		return CIExchangeKeepDefault
	}
	if c.ExchangeKeepRecords > CIExchangeKeepMax {
		return CIExchangeKeepMax
	}
	return c.ExchangeKeepRecords
}

// TelemetryConfig is the collection policy for browser telemetry (Tasks 20251,
// 20311).
//
//	ui:
//	  telemetry:
//	    enabled: true
//	    sources: [glasses]
//
// # Off unless an operator asks for it
//
// This shipped default-on, and the argument was a real one: the trails exist to
// diagnose front ends the hub cannot otherwise observe — above all the
// display-glasses page, which has no console and no network inspector — and an
// instrument that has to be switched on in advance is never on when the failure
// it was built for happens.
//
// The default is now off anyway, because that argument weighs the operator's
// convenience and not the recorded user's interest, and they are not the same
// person on a hosted hub. A trail carries the URLs somebody visited, the views
// they opened, their user agent and their address. Collecting that is a
// decision about other people's data, and a deployment that has never heard of
// the setting has not made it. Defaulting to collection makes that choice
// silently, on behalf of an operator who would in many jurisdictions have to
// disclose it.
//
// So the instrument is opt-in, and turning it on is one switch in Settings →
// Telemetry rather than a config file edit and a restart. What it costs while
// on is unchanged and still bounded: events are scrubbed of credentials at
// ingest, clamped to fixed field budgets, capped per batch, and stored in a
// table that trims itself on the write path. Reading them back takes audit.read.
//
// # Sources
//
// Enabled is the master switch; Sources narrows it. The two front ends are not
// equally worth recording: the glasses page is the one with no other way to be
// debugged, and the dashboard is the one that generates the bulk of the volume
// and holds the bulk of the privacy cost. `sources: [glasses]` is therefore a
// real deployment posture rather than a completeness knob — collect from the
// device that cannot report for itself, and leave ordinary browser sessions
// alone.
//
// An empty list means every source, so an operator who enables collection and
// says nothing else gets what the setting used to mean.
//
// There is no endpoint setting: the collector is this hub. Pointing a browser
// at a third-party one would need the dashboard's `connect-src 'self'` CSP
// weakened for every page, and would carry the display-glasses page's
// URL-borne credential past the ingest scrubber that exists to remove it. A
// fleet collector belongs behind the hub, after scrubbing.
type TelemetryConfig struct {
	// Enabled is a pointer so that absent and explicitly-false are
	// distinguishable. The difference is not behavioural — both are off — but
	// the Settings panel reports it, so that "nobody has configured this" and
	// "somebody turned it off" do not look identical to the next operator.
	Enabled *bool `yaml:"enabled,omitempty"`

	// Sources restricts collection to the named front ends ("dashboard",
	// "glasses"). Empty means all of them.
	//
	// Names are compared as plain strings rather than validated against
	// pkg/telemetry: keeping this package free of that dependency is worth
	// more than rejecting a typo, and a name no front end answers to simply
	// never matches, which fails closed.
	Sources []string `yaml:"sources,omitempty"`
}

// Effective reports whether collection is on at all.
func (t TelemetryConfig) Effective() bool {
	if t.Enabled == nil {
		return false
	}
	return *t.Enabled
}

// Collects reports whether events from one named front end may be stored.
//
// This is the predicate every write path should ask, rather than Effective:
// a hub with `sources: [glasses]` is enabled, and must still refuse the
// dashboard.
func (t TelemetryConfig) Collects(source string) bool {
	if !t.Effective() {
		return false
	}
	if len(t.Sources) == 0 {
		return true
	}
	source = strings.ToLower(strings.TrimSpace(source))
	for _, s := range t.Sources {
		if strings.ToLower(strings.TrimSpace(s)) == source {
			return true
		}
	}
	return false
}

// QuotasConfig is the per-identity admission policy (Task 20182).
//
// It lives next to ui.oidc.role_mappings on purpose: RBAC decides whether an
// identity may act, this decides how much, and the two are read together when
// answering "what can this tenant do to my hub?". Keeping the bulk of quota
// policy in config rather than in the database also means it is reviewable,
// diffable and deployable like the role mappings it sits beside; the Quotas
// panel's per-identity edits are the escape hatch, stored separately and
// stamped with who made them.
//
//	ui:
//	  quotas:
//	    defaults:
//	      max_projects: 3
//	      max_concurrent_tasks: 1
//	      daily_token_budget: 500000
//	    bindings:
//	      - claim: group
//	        value: engineering
//	        limits:
//	          max_projects: 25
//	          max_concurrent_tasks: 4
//	      - claim: email
//	        value: sre@example.com
//	        limits:
//	          max_executors: 50
//
// Resolution is per-resource and most-specific-wins (sub > email > role >
// group > defaults). Within one tier the *smallest* ceiling wins, so joining
// another group can never raise a tenant's own cap. See pkg/quota.
type QuotasConfig struct {
	// Defaults apply to every identity no binding covers.
	Defaults map[string]float64 `yaml:"defaults,omitempty"`

	// Bindings narrow (or widen) limits per claim value.
	Bindings []QuotaBinding `yaml:"bindings,omitempty"`

	// BudgetSharing lets each person share their daily budget with named
	// colleagues from the Budget tab (Task 20535): a colleague whose own
	// daily_token_budget or daily_cost_usd is spent then carries on, on the
	// sharer's budget, up to the caps the sharer set. On unless set to false.
	// Turning it off keeps the shares people made but makes them inert: no
	// run draws on one, and nobody can make or change one.
	BudgetSharing *bool `yaml:"budget_sharing,omitempty"`
}

// Configured reports whether any quota policy was written.
func (q QuotasConfig) Configured() bool {
	return len(q.Defaults) > 0 || len(q.Bindings) > 0
}

// BudgetSharingEnabled reports whether people may share their daily budgets:
// true unless ui.quotas.budget_sharing is set to false.
func (q QuotasConfig) BudgetSharingEnabled() bool {
	return q.BudgetSharing == nil || *q.BudgetSharing
}

// QuotaBinding is one claim→limits binding in ui.quotas.bindings. It mirrors
// quota.Binding; cmd/ui_cmd.go converts between the two so pkg/config stays
// free of quota logic and pkg/quota stays free of YAML — the same split
// RoleMapping has with authz.Binding.
type QuotaBinding struct {
	// Claim selects what Value is compared against: group, role, email,
	// or sub. Same vocabulary as ui.oidc.role_mappings.
	Claim string `yaml:"claim"`

	// Value is the claim value to match. Group and role values are
	// compared case-insensitively and a leading "/" is ignored, so
	// Keycloak's group-path form works as written.
	Value string `yaml:"value"`

	// Limits are the ceilings this binding contributes. Valid keys are
	// max_projects, max_concurrent_tasks, max_executors, max_sessions,
	// daily_token_budget and daily_cost_usd. Only the keys present are
	// affected; the rest keep resolving from less specific bindings.
	Limits map[string]float64 `yaml:"limits,omitempty"`
}

// TLSConfig configures native TLS termination for cloop's HTTP servers.
//
// cloop can serve HTTPS itself, or sit behind a proxy that does. Both are
// supported; what is not supported is a half-configuration. Setting exactly
// one of cert_file/key_file is an error at startup rather than a silent
// fallback to plaintext, because "the operator asked for TLS and got HTTP
// without being told" is precisely the failure this exists to prevent.
type TLSConfig struct {
	// CertFile is the PEM certificate chain, leaf first.
	CertFile string `yaml:"cert_file,omitempty"`

	// KeyFile is the PEM private key. It should be mode 0600; a
	// world-readable server key is a complete impersonation of the control
	// plane, so cloop warns loudly (but still starts) when it is not.
	KeyFile string `yaml:"key_file,omitempty"`

	// MinVersion is the TLS floor: "1.2" (default) or "1.3". TLS 1.0 and 1.1
	// are rejected — they have no safe configuration left.
	MinVersion string `yaml:"min_version,omitempty"`
}

// Enabled reports whether native TLS is configured.
func (t TLSConfig) Enabled() bool {
	return strings.TrimSpace(t.CertFile) != "" || strings.TrimSpace(t.KeyFile) != ""
}

// Validate rejects a half-configured TLS block. Called by the ui/serve
// commands before binding a listener.
func (t TLSConfig) Validate() error {
	cert, key := strings.TrimSpace(t.CertFile), strings.TrimSpace(t.KeyFile)
	switch {
	case cert == "" && key == "":
		return nil
	case cert == "":
		return fmt.Errorf("ui.tls.key_file is set but ui.tls.cert_file is not; " +
			"both are required to serve HTTPS")
	case key == "":
		return fmt.Errorf("ui.tls.cert_file is set but ui.tls.key_file is not; " +
			"both are required to serve HTTPS")
	}
	return nil
}

// EnvOIDCClientSecret is the environment variable that supplies the OIDC
// client secret, overriding ui.oidc.client_secret.
//
// Named rather than repeated because two things have to agree about it: Load,
// which applies the override, and `cloop hub doctor`, which reports a hub whose
// secret came from the config file instead — and the whole point of the
// override is that config.yaml is the file an operator commits.
const EnvOIDCClientSecret = "CLOOP_OIDC_CLIENT_SECRET"

// OIDCConfig configures optional OpenID Connect single sign-on for the web
// dashboard (cloop ui). When Enabled, every browser request must carry a
// session established via the IdP authorization-code flow; the static
// bearer token (--token / CLOOP_UI_TOKEN) keeps working for API automation.
// Projects created through the UI are stamped with the signed-in user's
// identity and are only visible to that user (and admins); projects without
// an owner remain shared. Disabled by default — enabling requires issuer,
// client_id, and redirect_url to be set, otherwise `cloop ui` refuses to start
// (fail closed). client_secret is optional: see the field.
type OIDCConfig struct {
	// Enabled turns OIDC authentication on. Default false.
	Enabled bool `yaml:"enabled,omitempty"`

	// Issuer is the IdP base URL, e.g. https://auth.example.com/realms/main.
	// Discovery is performed at <issuer>/.well-known/openid-configuration.
	// Plain http is only accepted for localhost development IdPs.
	Issuer string `yaml:"issuer,omitempty"`

	// ClientID identifies cloop at the issuer.
	ClientID string `yaml:"client_id,omitempty"`

	// ClientSecret is optional. Left empty, cloop is a public client: it
	// presents only its client_id at the token endpoint and the PKCE S256
	// challenge it sends on every authorization request is what binds the
	// code to this hub. Set it to add client authentication as well, which
	// requires a registration that expects one — the two must agree, and
	// only the issuer can see that they do.
	//
	// Prefer supplying it through EnvOIDCClientSecret: this file is
	// committed in every deployment topology cloop documents.
	ClientSecret string `yaml:"client_secret,omitempty"`

	// RedirectURL is the externally reachable callback,
	// e.g. https://cloop.example.com/auth/callback.
	RedirectURL string `yaml:"redirect_url,omitempty"`

	// Scopes requested from the IdP. Default: openid profile email.
	// "openid" is always included.
	Scopes []string `yaml:"scopes,omitempty"`

	// AdminEmails lists users who see and manage every project regardless
	// of per-project ownership. Matched case-insensitively against the
	// email claim. Equivalent to a role_mappings entry with
	// claim: email, role: admin and no scope.
	AdminEmails []string `yaml:"admin_emails,omitempty"`

	// DefaultRole is the role granted to an authenticated identity that
	// matches no entry in RoleMappings. Empty (the default) means "none":
	// deny by default. Set to "viewer" for a read-only-by-default
	// deployment. Valid: none, viewer, operator, maintainer, admin.
	DefaultRole string `yaml:"default_role,omitempty"`

	// RoleMappings maps OIDC claim values to cloop roles, optionally
	// scoped to a single project or executor. See pkg/authz for the
	// permission ladder and the precedence rules.
	//
	//	oidc:
	//	  default_role: none
	//	  role_mappings:
	//	    - claim: group
	//	      value: cloop-admins
	//	      role: admin
	//	    - claim: group
	//	      value: engineering
	//	      role: operator
	//	    - claim: email          # narrower scope overrides the broader
	//	      value: dana@example.com
	//	      role: maintainer
	//	      project: payments
	RoleMappings []RoleMapping `yaml:"role_mappings,omitempty"`

	// SessionTTLHours is the absolute lifetime of a dashboard session — the
	// ceiling set at sign-in, which no amount of activity extends. Zero uses
	// the default (24); values are clamped to 1..720 (30 days).
	SessionTTLHours int `yaml:"session_ttl_hours,omitempty"`

	// IdleTimeoutHours ends a session that has gone unused for this long,
	// even though its absolute ceiling has not been reached. Zero uses the
	// default (8); values are clamped to 1..720 and additionally to
	// SessionTTLHours, since an idle window longer than the ceiling could
	// never fire.
	//
	// This is the clock that bounds an unattended browser, and it is the one
	// most deployments should tighten first: shortening it costs a re-login
	// after a long meeting, while shortening SessionTTLHours interrupts people
	// mid-task.
	IdleTimeoutHours int `yaml:"idle_timeout_hours,omitempty"`

	// RefreshIntervalMinutes is how often cloop re-checks a session against
	// the identity provider using the refresh token issued at sign-in. Zero
	// uses the default (15); values are clamped to 1..1440.
	//
	// It is the worst-case delay between the IdP disabling a user and their
	// cloop session ending, so it is the knob to turn when that lag matters.
	// Set it to -1 to disable the check entirely, which also disables
	// IdP-initiated revocation: the two timeouts then become the only way a
	// session ends. Requires CLOOP_SECRET_KEY, without which refresh tokens
	// are not retained — see docs/security/model.md.
	RefreshIntervalMinutes int `yaml:"refresh_interval_minutes,omitempty"`

	// MaxClaimAgeMinutes bounds how stale a session's group and role claims
	// may be at the moment it exercises a permission above operator —
	// secret.grant, secret.revoke, user.manage, token.admin, session.admin,
	// executor.manage, config.write and the rest of the maintainer and admin
	// tiers. Past it, cloop re-asks the identity provider synchronously and
	// refuses the action if it cannot get an answer. Zero uses the default
	// (5); values are clamped to 1..60.
	//
	// This is the bound on how long a demotion at the IdP can go unnoticed
	// *for actions that matter*, and it is deliberately not the same knob as
	// RefreshIntervalMinutes. That one sets a background cadence and may be
	// switched off entirely; a hub with it disabled still holds this one,
	// because "never re-check before granting a credential" should not be
	// expressible by turning off a periodic task.
	//
	// Read paths are not covered and are not meant to be: they stay on the
	// background cadence so an unreachable IdP makes the dashboard slow to
	// revoke, never slow to serve.
	//
	// Set it to -1 to disable the check. That is the right setting for a
	// deployment with no CLOOP_SECRET_KEY — no refresh token is retained, so
	// claims can never be re-asserted and every privileged action would be
	// refused with an explanation. Turning it off there is an explicit,
	// recorded choice to act on sign-in-time claims.
	MaxClaimAgeMinutes int `yaml:"max_claim_age_minutes,omitempty"`

	// ClockSkewSeconds is the leeway applied to an ID token's exp and iat
	// claims. Zero uses the default (300); set it to -1 for no leeway at
	// all. Values above OIDCClockSkewSecondsUpper are a startup error, not
	// a silent clamp — see oidcauth.MaxClockSkew.
	//
	// The knob exists for deployments that cannot fix the underlying
	// problem: an on-premise IdP on a host whose NTP is blocked by the same
	// firewall that makes it on-premise. Raising it accepts tokens that
	// expired that long ago, so raise it only as far as the observed drift.
	ClockSkewSeconds int `yaml:"clock_skew_seconds,omitempty"`

	// RequireIdP makes an unreachable or misconfigured issuer fatal at
	// startup rather than a warning.
	//
	// Off by default, because the hub can serve existing sessions through a
	// transient IdP outage and refusing to start would turn a login outage
	// into a total one. Turn it on where a failed start is the *desired*
	// signal — a Kubernetes rollout, where a pod that never becomes ready
	// is rolled back automatically, rather than a hub nobody can sign in to
	// quietly replacing one that worked.
	RequireIdP bool `yaml:"require_idp,omitempty"`

	// RequireRBAC makes `cloop ui` refuse to start with single sign-on on and
	// no role policy — no role_mappings and no default_role — which is the
	// state where every identity the issuer authenticates holds every
	// permission but executor administration (Task 20395).
	//
	// Off by default, because that state is the upgrade rule: a deployment
	// that turned on SSO before RBAC existed must not be locked out by
	// upgrading. Turn it on once a policy is written, so that a later edit
	// which drops it fails loudly at the next start instead of quietly
	// handing the whole directory full access.
	RequireRBAC bool `yaml:"require_rbac,omitempty"`

	// CookieSecure controls the session cookie's Secure flag:
	// "auto" (default — set when the request arrived over TLS or with
	// X-Forwarded-Proto: https), "always", or "never".
	CookieSecure string `yaml:"cookie_secure,omitempty"`

	// DeviceLogin lets a terminal sign in to this hub with `cloop login`: the
	// RFC 8628 device authorization grant, approved by a signed-in browser at
	// /device (Task 20412). The result is a CLI session — a session like a
	// browser's, on the clocks below — never an API token. On by default
	// wherever single sign-on is; false turns the two endpoints off.
	DeviceLogin *bool `yaml:"device_login,omitempty"`

	// CLISessionTTLHours is a terminal session's absolute lifetime. Zero uses
	// session_ttl_hours; values are clamped to 1..session_ttl_hours, because
	// the credential that lives in a file must not outlive a browser's.
	CLISessionTTLHours int `yaml:"cli_session_ttl_hours,omitempty"`

	// CLIIdleTimeoutHours ends a terminal session unused for this long. Zero
	// uses idle_timeout_hours; values are clamped to 1..idle_timeout_hours
	// and to cli_session_ttl_hours.
	CLIIdleTimeoutHours int `yaml:"cli_idle_timeout_hours,omitempty"`

	// DeviceApprovalMaxAgeMinutes is how long ago a browser session may have
	// signed in and still approve a terminal's code without signing in again
	// at the identity provider. Zero uses the default (120); values are
	// clamped to 1..1440; -1 never asks. Approving a terminal mints a
	// credential, so it gets a sign-in that is recent, the way a forge's
	// "sudo mode" does.
	DeviceApprovalMaxAgeMinutes int `yaml:"device_approval_max_age_minutes,omitempty"`

	// SudoMaxAgeMinutes is how recent a session's last interactive sign-in
	// must be for a privileged action — creating a secret or a grant, minting
	// an API token or an enrollment token, editing this block, attaching to a
	// sandbox and the rest the route table marks (Task 20448, sudo mode). An
	// older one gets a "confirm it's you" sign-in at the identity provider
	// first. Zero uses the default (120); values are clamped to 1..1440; -1
	// never asks. Terminal sessions are held to it from the sign-in behind
	// their approval; API tokens and the static token are not sessions and
	// never are.
	SudoMaxAgeMinutes int `yaml:"sudo_max_age_minutes,omitempty"`

	// SCIM is SCIM 2.0 provisioning (Task 20415): the identity provider
	// creating, deactivating and deleting this hub's users and groups at
	// /scim/v2, authenticated by a credential minted with `cloop hub scim
	// credential create`. Deactivating an account there suspends it here in
	// one transaction — sessions, API tokens, glasses links, leases and
	// running tasks end, and a deny binding refuses it — without an
	// administrator.
	SCIM SCIMConfig `yaml:"scim,omitempty"`
}

// SCIMConfig is ui.oidc.scim.
type SCIMConfig struct {
	// MatchClaim is the claim a provisioned user is matched against: email
	// (the default) — the user's primary email against the email claim;
	// preferred_username — userName against that claim; oid — externalId
	// against Microsoft Entra ID's oid, for an Entra app that maps objectId to
	// externalId; or sub — externalId against the subject, which is what Okta
	// sends. A provisioned user whose value two hub identities carry is
	// ambiguous, and the hub refuses to pick one.
	MatchClaim string `yaml:"match_claim,omitempty"`

	// OffboardAfterDays runs the full offboarding — `cloop hub user offboard`,
	// honouring a legal hold — for a user the identity provider has kept
	// deactivated this long. Zero (the default) never does: a suspension lasts
	// until the provider reactivates or deletes the account. Clamped to
	// 0..3650.
	OffboardAfterDays int `yaml:"offboard_after_days,omitempty"`

	// RateLimitPerMinute is each SCIM credential's request budget, refilled
	// continuously, with bursts of a sixth of it. Zero uses the default (600);
	// values are clamped to 10..60000. A provider that exceeds it is answered
	// 429 with Retry-After, which Entra ID and Okta both pace on.
	RateLimitPerMinute int `yaml:"rate_limit_per_minute,omitempty"`
}

// SCIM bounds.
const (
	SCIMOffboardAfterDaysUpper  = 3650
	SCIMRateLimitDefault        = 600
	SCIMRateLimitPerMinuteLower = 10
	SCIMRateLimitPerMinuteUpper = 60000
)

// EffectiveOffboardAfterDays is OffboardAfterDays clamped to 0..3650.
func (c SCIMConfig) EffectiveOffboardAfterDays() int {
	switch {
	case c.OffboardAfterDays < 0:
		return 0
	case c.OffboardAfterDays > SCIMOffboardAfterDaysUpper:
		return SCIMOffboardAfterDaysUpper
	}
	return c.OffboardAfterDays
}

// EffectiveRateLimitPerMinute is RateLimitPerMinute, defaulted and clamped.
func (c SCIMConfig) EffectiveRateLimitPerMinute() int {
	switch {
	case c.RateLimitPerMinute <= 0:
		return SCIMRateLimitDefault
	case c.RateLimitPerMinute < SCIMRateLimitPerMinuteLower:
		return SCIMRateLimitPerMinuteLower
	case c.RateLimitPerMinute > SCIMRateLimitPerMinuteUpper:
		return SCIMRateLimitPerMinuteUpper
	}
	return c.RateLimitPerMinute
}

// RoleMapping is one claim→role binding in oidc.role_mappings. It mirrors
// authz.Binding; OIDCConfig.AuthzBindings converts between the two by copying
// fields, so the rules stay in authz.New and pkg/authz stays free of YAML.
type RoleMapping struct {
	// Claim selects what Value is compared against: group, role, email,
	// or sub.
	Claim string `yaml:"claim"`

	// Value is the claim value to match. Group and role values are
	// compared case-insensitively; a leading "/" is ignored so Keycloak's
	// "/cloop-admins" group-path form works as written.
	Value string `yaml:"value"`

	// Role is granted to matching identities: viewer, operator,
	// maintainer, or admin (or none, to explicitly deny within a scope).
	Role string `yaml:"role"`

	// Project narrows the binding to one project, matched against either
	// the project's registry name or its filesystem path. Empty means
	// every project.
	Project string `yaml:"project,omitempty"`

	// Executor narrows the binding to one executor ID. Empty means every
	// executor.
	Executor string `yaml:"executor,omitempty"`
}

// OIDCDisabledSentinel is the value the optional OIDC behaviours take to
// switch off rather than to fall back to their default: IdP revalidation,
// the claim-freshness gate, and clock-skew leeway.
//
// Named because three fields share it and two audiences need to agree on it —
// `cloop config set` has to accept it as in-range, and the Settings panel has
// to offer it as a choice rather than reject it as below the lower bound.
const OIDCDisabledSentinel = -1

// OIDC session TTL bounds (hours).
const (
	OIDCSessionTTLHoursDefault = 24
	OIDCSessionTTLHoursLower   = 1
	OIDCSessionTTLHoursUpper   = 720
)

// OIDC idle-timeout bounds (hours). The upper bound matches the absolute TTL's
// because the effective value is clamped to it anyway.
const (
	OIDCIdleTimeoutHoursDefault = 8
	OIDCIdleTimeoutHoursLower   = 1
	OIDCIdleTimeoutHoursUpper   = 720
)

// OIDC IdP-revalidation bounds (minutes).
//
// The lower bound is one minute rather than zero seconds: a hub that asked the
// provider about every session every few seconds would be indistinguishable
// from a denial-of-service against its own IdP. The upper bound is a day,
// beyond which the check no longer meaningfully bounds revocation lag.
const (
	OIDCRefreshIntervalMinutesDefault = 15
	OIDCRefreshIntervalMinutesLower   = 1
	OIDCRefreshIntervalMinutesUpper   = 1440
)

// OIDC claim-freshness bounds (minutes). The upper bound mirrors
// oidcauth.MaxMaxClaimAge; unlike clock skew it is clamped here rather than
// refused, because an operator who wrote a day plainly wanted the check
// relaxed and -1 says that exactly — there is no interpretation under which
// refusing to start the hub helps them.
const (
	OIDCMaxClaimAgeMinutesDefault = 5
	OIDCMaxClaimAgeMinutesLower   = 1
	OIDCMaxClaimAgeMinutesUpper   = 60
)

// EffectiveSessionTTLHours returns the configured session lifetime with the
// zero-default substituted and out-of-band values clamped.
func (o OIDCConfig) EffectiveSessionTTLHours() int {
	switch {
	case o.SessionTTLHours <= 0:
		return OIDCSessionTTLHoursDefault
	case o.SessionTTLHours < OIDCSessionTTLHoursLower:
		return OIDCSessionTTLHoursLower
	case o.SessionTTLHours > OIDCSessionTTLHoursUpper:
		return OIDCSessionTTLHoursUpper
	}
	return o.SessionTTLHours
}

// EffectiveIdleTimeoutHours returns the configured idle window with the
// zero-default substituted, out-of-band values clamped, and the result held
// down to the absolute TTL.
//
// The final clamp is what keeps a half-edited config coherent: lowering
// session_ttl_hours below idle_timeout_hours would otherwise leave an idle
// clock that can never fire, silently removing the protection the operator
// most likely believes is on.
func (o OIDCConfig) EffectiveIdleTimeoutHours() int {
	h := o.IdleTimeoutHours
	switch {
	case h <= 0:
		h = OIDCIdleTimeoutHoursDefault
	case h < OIDCIdleTimeoutHoursLower:
		h = OIDCIdleTimeoutHoursLower
	case h > OIDCIdleTimeoutHoursUpper:
		h = OIDCIdleTimeoutHoursUpper
	}
	if ttl := o.EffectiveSessionTTLHours(); h > ttl {
		h = ttl
	}
	return h
}

// OIDC ID-token clock-skew bounds (seconds).
//
// The upper bound mirrors oidcauth.MaxClockSkew. It is not enforced here:
// pkg/oidcauth validates it and fails startup, which is the same split
// role_mappings has with authz.New — one place decides what is well-formed,
// and this package stays free of the reasoning about why.
const (
	OIDCClockSkewSecondsDefault = 300
	OIDCClockSkewSecondsUpper   = 600
)

// EffectiveClockSkew returns the leeway to apply to ID-token expiry.
//
// Zero means "not set" and yields the default; a negative value is the
// explicit "no leeway" opt-out and is passed through as a negative duration,
// which oidcauth.New normalises to zero. An out-of-range positive value is
// passed through *unclamped* on purpose, so it reaches the validation that
// refuses it: an operator who configured an hour of skew must be told, not
// quietly given ten minutes.
func (o OIDCConfig) EffectiveClockSkew() time.Duration {
	switch {
	case o.ClockSkewSeconds == 0:
		return OIDCClockSkewSecondsDefault * time.Second
	case o.ClockSkewSeconds < 0:
		return -1 * time.Second
	}
	return time.Duration(o.ClockSkewSeconds) * time.Second
}

// EffectiveRefreshIntervalMinutes returns how often a session is revalidated
// against the IdP. A negative configured value is passed through as -1, the
// explicit "never re-check" opt-out; every other out-of-band value is clamped.
func (o OIDCConfig) EffectiveRefreshIntervalMinutes() int {
	switch {
	case o.RefreshIntervalMinutes < 0:
		return -1
	case o.RefreshIntervalMinutes == 0:
		return OIDCRefreshIntervalMinutesDefault
	case o.RefreshIntervalMinutes < OIDCRefreshIntervalMinutesLower:
		return OIDCRefreshIntervalMinutesLower
	case o.RefreshIntervalMinutes > OIDCRefreshIntervalMinutesUpper:
		return OIDCRefreshIntervalMinutesUpper
	}
	return o.RefreshIntervalMinutes
}

// EffectiveMaxClaimAgeMinutes returns how stale a session's claims may be
// before a privileged action re-checks them against the IdP. A negative
// configured value is passed through as -1, the explicit opt-out; every other
// out-of-band value is clamped.
func (o OIDCConfig) EffectiveMaxClaimAgeMinutes() int {
	switch {
	case o.MaxClaimAgeMinutes < 0:
		return -1
	case o.MaxClaimAgeMinutes == 0:
		return OIDCMaxClaimAgeMinutesDefault
	case o.MaxClaimAgeMinutes < OIDCMaxClaimAgeMinutesLower:
		return OIDCMaxClaimAgeMinutesLower
	case o.MaxClaimAgeMinutes > OIDCMaxClaimAgeMinutesUpper:
		return OIDCMaxClaimAgeMinutesUpper
	}
	return o.MaxClaimAgeMinutes
}

// OIDC terminal sign-in bounds (Task 20412). The terminal session's own
// lifetimes have no constants of their own: their default and their ceiling
// are the browser session's.
const (
	OIDCDeviceApprovalMaxAgeMinutesDefault = 120
	OIDCDeviceApprovalMaxAgeMinutesLower   = 1
	OIDCDeviceApprovalMaxAgeMinutesUpper   = 1440
)

// OIDC sudo-mode bounds (Task 20448): the window a privileged action's
// sign-in must fall in. The ceiling is a day, the default session lifetime;
// device approval's bounds, for the rule this generalises.
const (
	OIDCSudoMaxAgeMinutesDefault = 120
	OIDCSudoMaxAgeMinutesLower   = 1
	OIDCSudoMaxAgeMinutesUpper   = 1440
)

// EffectiveSudoMaxAgeMinutes returns how recent a session's last interactive
// sign-in must be for a privileged action. A negative configured value is
// passed through as -1, the explicit "never ask"; every other out-of-band
// value is clamped.
func (o OIDCConfig) EffectiveSudoMaxAgeMinutes() int {
	switch {
	case o.SudoMaxAgeMinutes < 0:
		return -1
	case o.SudoMaxAgeMinutes == 0:
		return OIDCSudoMaxAgeMinutesDefault
	case o.SudoMaxAgeMinutes < OIDCSudoMaxAgeMinutesLower:
		return OIDCSudoMaxAgeMinutesLower
	case o.SudoMaxAgeMinutes > OIDCSudoMaxAgeMinutesUpper:
		return OIDCSudoMaxAgeMinutesUpper
	}
	return o.SudoMaxAgeMinutes
}

// ValidSudoMaxAgeMinutes refuses a sudo_max_age_minutes the hub would not run
// as written: anything but 0 (the default), -1 (off) or 1..1440.
func ValidSudoMaxAgeMinutes(n int) error {
	if n == 0 || n == OIDCDisabledSentinel || (n >= OIDCSudoMaxAgeMinutesLower && n <= OIDCSudoMaxAgeMinutesUpper) {
		return nil
	}
	return fmt.Errorf("ui.oidc.sudo_max_age_minutes must be between %d and %d (0 for the default %d, %d never to ask privileged actions for a recent sign-in) (got %d)",
		OIDCSudoMaxAgeMinutesLower, OIDCSudoMaxAgeMinutesUpper, OIDCSudoMaxAgeMinutesDefault, OIDCDisabledSentinel, n)
}

// SudoOff reports whether this block turns sudo mode off: single sign-on on,
// and privileged actions taken on any live session however long ago its owner
// signed in. Hub doctor and Hub health warn about it.
func (o OIDCConfig) SudoOff() bool {
	return o.Enabled && o.EffectiveSudoMaxAgeMinutes() < 0
}

// DeviceLoginEnabled reports whether terminals may sign in with `cloop login`:
// on unless device_login is set to false.
func (o OIDCConfig) DeviceLoginEnabled() bool {
	return o.DeviceLogin == nil || *o.DeviceLogin
}

// EffectiveCLISessionTTLHours returns a terminal session's absolute lifetime:
// session_ttl_hours unless set lower, and never higher.
func (o OIDCConfig) EffectiveCLISessionTTLHours() int {
	ttl := o.EffectiveSessionTTLHours()
	h := o.CLISessionTTLHours
	switch {
	case h <= 0, h > ttl:
		return ttl
	case h < OIDCSessionTTLHoursLower:
		return OIDCSessionTTLHoursLower
	}
	return h
}

// EffectiveCLIIdleTimeoutHours returns a terminal session's idle window:
// idle_timeout_hours unless set lower, and never higher than it or than the
// terminal session's lifetime.
func (o OIDCConfig) EffectiveCLIIdleTimeoutHours() int {
	idle := o.EffectiveIdleTimeoutHours()
	h := o.CLIIdleTimeoutHours
	switch {
	case h <= 0, h > idle:
		h = idle
	case h < OIDCIdleTimeoutHoursLower:
		h = OIDCIdleTimeoutHoursLower
	}
	if ttl := o.EffectiveCLISessionTTLHours(); h > ttl {
		h = ttl
	}
	return h
}

// EffectiveDeviceApprovalMaxAgeMinutes returns how old a browser session may
// be and still approve a terminal without signing in again. A negative
// configured value is passed through as -1, the explicit "never ask"; every
// other out-of-band value is clamped.
func (o OIDCConfig) EffectiveDeviceApprovalMaxAgeMinutes() int {
	switch {
	case o.DeviceApprovalMaxAgeMinutes < 0:
		return -1
	case o.DeviceApprovalMaxAgeMinutes == 0:
		return OIDCDeviceApprovalMaxAgeMinutesDefault
	case o.DeviceApprovalMaxAgeMinutes < OIDCDeviceApprovalMaxAgeMinutesLower:
		return OIDCDeviceApprovalMaxAgeMinutesLower
	case o.DeviceApprovalMaxAgeMinutes > OIDCDeviceApprovalMaxAgeMinutesUpper:
		return OIDCDeviceApprovalMaxAgeMinutesUpper
	}
	return o.DeviceApprovalMaxAgeMinutes
}

// EffectiveMaxWebSocketConns returns the configured total cap, substituting
// WebSocketConnsDefault when the field is zero (the YAML "not set" sentinel).
func (u UIConfig) EffectiveMaxWebSocketConns() int {
	if u.MaxWebSocketConns <= 0 {
		return WebSocketConnsDefault
	}
	return u.MaxWebSocketConns
}

// EffectiveMaxWebSocketConnsPerIP returns the configured per-IP cap,
// substituting WebSocketConnsPerIPDefault when the field is zero.
func (u UIConfig) EffectiveMaxWebSocketConnsPerIP() int {
	if u.MaxWebSocketConnsPerIP <= 0 {
		return WebSocketConnsPerIPDefault
	}
	return u.MaxWebSocketConnsPerIP
}

// EffectiveMaxRequestBodyBytes returns the configured request-body cap,
// substituting MaxRequestBodyBytesDefault (10 MiB) when the field is zero.
// Used by both pkg/ui and pkg/apiserver to size their http.MaxBytesReader
// wrappers.
func (u UIConfig) EffectiveMaxRequestBodyBytes() int64 {
	if u.MaxRequestBodyBytes <= 0 {
		return MaxRequestBodyBytesDefault
	}
	return u.MaxRequestBodyBytes
}

// TracingConfig holds OpenTelemetry tracing settings.
type TracingConfig struct {
	// Enabled activates OTLP trace export. Default: false (no-op).
	Enabled bool `yaml:"enabled,omitempty"`
	// Endpoint is the OTLP HTTP receiver base URL, e.g. "http://localhost:4318".
	// The exporter appends /v1/traces automatically.
	Endpoint string `yaml:"endpoint,omitempty"`
	// ServiceName is reported as the OTel service.name resource attribute.
	// Defaults to "cloop".
	ServiceName string `yaml:"service_name,omitempty"`
}

// RateLimitConfig controls the per-IP token-bucket rate limiter applied to
// the REST API server (cloop serve) and the Web UI server (cloop ui).
type RateLimitConfig struct {
	// RequestsPerSecond is the sustained request rate allowed per remote IP.
	// Default: 20 requests/second.
	RequestsPerSecond float64 `yaml:"requests_per_second,omitempty"`
	// Burst is the maximum burst size (bucket capacity) per remote IP.
	// Default: 50 requests.
	Burst int `yaml:"burst,omitempty"`
}

// WatchConfig configures file-triggered plan re-evaluation.
type WatchConfig struct {
	// Globs are file patterns to monitor (e.g. "**/*.go").
	// Used as defaults when --glob is not specified on the command line.
	Globs []string `yaml:"globs,omitempty"`
	// Debounce is the duration to wait after the last change before triggering
	// (e.g. "2s", "500ms"). Defaults to 2s.
	Debounce string `yaml:"debounce,omitempty"`
}

// HooksConfig holds shell commands executed at task and plan lifecycle events.
// Commands run via "sh -c" with context passed as environment variables.
type HooksConfig struct {
	// PreTask runs before each task. Exit non-zero causes the task to be skipped.
	// Env: CLOOP_TASK_ID, CLOOP_TASK_TITLE, CLOOP_TASK_STATUS, CLOOP_TASK_ROLE
	PreTask string `yaml:"pre_task,omitempty"`
	// PostTask runs after each task completes (regardless of outcome).
	// Same env vars as PreTask, with CLOOP_TASK_STATUS set to the final status.
	PostTask string `yaml:"post_task,omitempty"`
	// PrePlan runs once before plan execution begins.
	// Env: CLOOP_PLAN_GOAL, CLOOP_PLAN_TOTAL
	PrePlan string `yaml:"pre_plan,omitempty"`
	// PostPlan runs once after the plan finishes.
	// Env: CLOOP_PLAN_GOAL, CLOOP_PLAN_TOTAL, CLOOP_PLAN_DONE, CLOOP_PLAN_FAILED, CLOOP_PLAN_SKIPPED
	PostPlan string `yaml:"post_plan,omitempty"`
	// PostTaskReview enables AI code review annotations after each successful task.
	// Equivalent to passing --post-review on the command line.
	PostTaskReview bool `yaml:"post_task_review,omitempty"`
	// Timeout caps the wall-clock duration of every hook invocation, parsed via
	// time.ParseDuration (e.g. "30s", "5m", "2h"). Empty defaults to 10 minutes.
	// Use "-1s" (or any negative duration) to disable the timeout for hooks
	// that legitimately exceed the default.
	Timeout string `yaml:"timeout,omitempty"`
}

// RouterConfig maps AgentRole names to provider names.
// Roles not listed here use the default provider.
type RouterConfig struct {
	// Routes maps role name (backend, frontend, testing, security, devops, data, docs, review)
	// to a provider name (anthropic, openai, ollama, claudecode).
	Routes map[string]string `yaml:"routes,omitempty"`
}

// WebhookConfig holds outbound notification settings.
type WebhookConfig struct {
	// URL to POST events to (empty = disabled).
	URL string `yaml:"url,omitempty"`
	// Events to fire (empty = all). Valid values:
	//   session_started, session_complete, session_failed,
	//   task_started, task_done, task_failed, task_skipped,
	//   plan_complete, evolve_discovered
	Events []string `yaml:"events,omitempty"`
	// Optional HTTP headers added to every request (e.g. Authorization).
	Headers map[string]string `yaml:"headers,omitempty"`
	// Secret, if set, signs every request with HMAC-SHA256 in the
	// X-Hub-Signature-256 header (GitHub-style webhook signing).
	Secret string `yaml:"secret,omitempty"`
}

type AnthropicConfig struct {
	// API key (falls back to ANTHROPIC_API_KEY env var)
	APIKey  string `yaml:"api_key"`
	Model   string `yaml:"model"`
	BaseURL string `yaml:"base_url"`

	// Inference parameters (nil = use provider default)
	Temperature *float64 `yaml:"temperature,omitempty"`
	TopP        *float64 `yaml:"top_p,omitempty"`
	MaxTokens   int      `yaml:"max_tokens,omitempty"`
}

type OpenAIConfig struct {
	// API key (falls back to OPENAI_API_KEY env var)
	APIKey string `yaml:"api_key"`
	Model  string `yaml:"model"`
	// Optional: set for Azure OpenAI or OpenAI-compatible servers
	BaseURL string `yaml:"base_url"`

	// Inference parameters (nil = use provider default)
	Temperature      *float64 `yaml:"temperature,omitempty"`
	TopP             *float64 `yaml:"top_p,omitempty"`
	FrequencyPenalty *float64 `yaml:"frequency_penalty,omitempty"`
	MaxTokens        int      `yaml:"max_tokens,omitempty"`
}

type OllamaConfig struct {
	BaseURL string `yaml:"base_url"`
	Model   string `yaml:"model"`

	// Inference parameters (nil = use provider default)
	Temperature *float64 `yaml:"temperature,omitempty"`
	TopP        *float64 `yaml:"top_p,omitempty"`
	MaxTokens   int      `yaml:"max_tokens,omitempty"`
}

type ClaudeCodeConfig struct {
	Model string `yaml:"model"`

	// Effort is the default reasoning-effort level passed to the claude CLI
	// as --effort. Valid: low, medium, high, xhigh, max; empty = CLI default.
	// The per-project effort persisted in project state (set via the Web UI,
	// cloop init --effort, or cloop run --effort) takes precedence.
	Effort string `yaml:"effort,omitempty"`

	// MaxWeeklyPct, when > 0, blocks new runs once the global Anthropic weekly
	// (7-day) utilization reported by the OAuth usage API reaches this percent.
	// Example: 50 means "stop running this project once 50% of the weekly limit
	// has been consumed across all your Claude usage" — useful to reserve
	// headroom for other work.
	MaxWeeklyPct float64 `yaml:"max_weekly_pct,omitempty"`

	// MaxFiveHourPct, when > 0, blocks new runs once the global 5-hour window
	// utilization reaches this percent.
	MaxFiveHourPct float64 `yaml:"max_five_hour_pct,omitempty"`

	// MaxWeeklyOpusPct, when > 0, blocks new runs once the weekly Opus
	// utilization reaches this percent.
	MaxWeeklyOpusPct float64 `yaml:"max_weekly_opus_pct,omitempty"`

	// MaxWeeklySonnetPct, when > 0, blocks new runs once the weekly Sonnet
	// utilization reaches this percent.
	MaxWeeklySonnetPct float64 `yaml:"max_weekly_sonnet_pct,omitempty"`

	// Background tunes what happens to work the harness leaves running after
	// it exits (Task 20205). The zero value is the recommended behaviour.
	Background BackgroundConfig `yaml:"background,omitempty"`
}

// CopilotConfig configures the copilot provider, which runs the GitHub Copilot
// CLI. It holds no credential: the CLI signs in for itself (`copilot login`,
// or COPILOT_GITHUB_TOKEN in its environment).
type CopilotConfig struct {
	// Model is passed to the CLI as --model; empty leaves the CLI's own
	// choice. "auto" lets Copilot pick per request.
	Model string `yaml:"model,omitempty"`

	// Effort is the default reasoning-effort level, passed to the CLI as
	// --reasoning-effort. Valid: low, medium, high, xhigh, max; empty = the
	// CLI's default. The per-project effort persisted in project state takes
	// precedence, as it does for claudecode.
	Effort string `yaml:"effort,omitempty"`

	// Background tunes what happens to work the CLI leaves running after it
	// exits — the same knobs as claudecode.background.
	Background BackgroundConfig `yaml:"background,omitempty"`
}

// BackgroundConfig tunes the handling of work an agent harness leaves running
// after it reports a task complete.
//
// It exists because an agent that starts a training run in the background and
// then prints TASK_DONE hands the next task an artifact that is still being
// written. cloop waits for that work and refuses to accept the task while it
// is unfinished; these knobs adjust how long it waits and what it does with
// work that never finishes.
type BackgroundConfig struct {
	// Disabled turns detection off entirely, restoring the older behaviour of
	// trusting a harness that claims success while its work is still running.
	Disabled bool `yaml:"disabled,omitempty"`
	// GraceSeconds is how long a surviving process may live before it counts
	// as background work rather than ordinary teardown. 0 selects the default.
	GraceSeconds int `yaml:"grace_seconds,omitempty"`
	// WaitMinutes bounds how long cloop blocks for that work to finish.
	// 0 selects the default; negative means report it without waiting.
	WaitMinutes int `yaml:"wait_minutes,omitempty"`
	// KeepOrphans leaves work that outlived the budget running instead of
	// terminating it. The task is reported incomplete either way. Off by
	// default: an orphan belongs to no task, and a retry would start a second
	// copy racing the first over the same output files.
	KeepOrphans bool `yaml:"keep_orphans,omitempty"`
}

// Bounds for BackgroundConfig, applied by Clamp. A grace window longer than a
// couple of minutes would be paid by every task that leaves anything behind,
// and a wait measured in days would hang a project on one runaway process.
const (
	BackgroundGraceSecondsMax = 120
	BackgroundWaitMinutesMax  = 24 * 60
)

// Clamp bounds the background settings, returning a note for anything it had
// to correct so a bad config is reported rather than silently reinterpreted.
// The notes name claudecode.background; ClampFor names another section.
func (b *BackgroundConfig) Clamp() []string { return b.ClampFor("claudecode.background") }

// ClampFor is Clamp for the settings at section — "copilot.background", say —
// which is the key its notes name.
func (b *BackgroundConfig) ClampFor(section string) []string {
	var notes []string
	if b.GraceSeconds < 0 {
		notes = append(notes, fmt.Sprintf(
			"%s.grace_seconds %d is negative; using the default", section, b.GraceSeconds))
		b.GraceSeconds = 0
	}
	if b.GraceSeconds > BackgroundGraceSecondsMax {
		notes = append(notes, fmt.Sprintf(
			"%s.grace_seconds %d exceeds %d; clamped",
			section, b.GraceSeconds, BackgroundGraceSecondsMax))
		b.GraceSeconds = BackgroundGraceSecondsMax
	}
	if b.WaitMinutes > BackgroundWaitMinutesMax {
		notes = append(notes, fmt.Sprintf(
			"%s.wait_minutes %d exceeds %d; clamped",
			section, b.WaitMinutes, BackgroundWaitMinutesMax))
		b.WaitMinutes = BackgroundWaitMinutesMax
	}
	return notes
}

// ModelFor returns the model configured for the named provider — its
// `<provider>.model` key — or "" when the provider has no such key.
//
// The one place that maps a provider to its section of this file. Every
// command used to carry its own copy of this switch, and a provider added to
// some copies and not others had its configured model honoured by some
// commands and silently ignored by the rest.
func (c *Config) ModelFor(providerName string) string {
	switch strings.ToLower(strings.TrimSpace(providerName)) {
	case "anthropic":
		return c.Anthropic.Model
	case "openai":
		return c.OpenAI.Model
	case openrouter.ProviderName:
		return c.OpenRouter.Model
	case "ollama":
		return c.Ollama.Model
	case "claudecode":
		return c.ClaudeCode.Model
	case "copilot":
		return c.Copilot.Model
	}
	return ""
}

// MockConfig holds settings for the deterministic offline mock provider.
type MockConfig struct {
	// ResponsesFile is the path (absolute or relative to workdir) to a YAML file
	// mapping prompt substrings/hashes to canned responses.
	// Defaults to .cloop/mock_responses.yaml when empty.
	ResponsesFile string `yaml:"responses_file,omitempty"`
	// Default is the response returned when no rule matches.
	// Defaults to "TASK_DONE".
	Default string `yaml:"default,omitempty"`
}

// NotifyConfig holds notification channel settings.
type NotifyConfig struct {
	// Desktop enables OS desktop notifications (notify-send on Linux, osascript on macOS).
	Desktop bool `yaml:"desktop,omitempty"`
	// SlackWebhook is the Slack incoming webhook URL.
	// Format: https://hooks.slack.com/services/...
	SlackWebhook string `yaml:"slack_webhook,omitempty"`
	// DiscordWebhook is the Discord webhook URL.
	// Format: https://discord.com/api/webhooks/...
	DiscordWebhook string `yaml:"discord_webhook,omitempty"`
	// CustomWebhook is a generic HTTP webhook URL for custom integrations.
	// cloop POSTs JSON: {"title":"...", "body":"...", "source":"cloop"}
	CustomWebhook string `yaml:"custom_webhook,omitempty"`
}

// SyncConfig configures git-based team plan sharing.
type SyncConfig struct {
	// Remote is the git remote name to sync with (default "origin").
	Remote string `yaml:"remote,omitempty"`
	// Branch is the branch name used to push/pull cloop state (default "cloop-state").
	Branch string `yaml:"branch,omitempty"`
}

// GitHubConfig holds GitHub integration settings.
type GitHubConfig struct {
	// Personal access token (falls back to GITHUB_TOKEN env var)
	Token string `yaml:"token,omitempty"`
	// Default repo in "owner/repo" format (falls back to git remote detection)
	Repo string `yaml:"repo,omitempty"`
	// Labels added to issues created by cloop push
	Labels []string `yaml:"labels,omitempty"`
}

// STTConfig holds speech-to-text settings for dictated tasks (Task 20238).
//
// The backend order is the Lisa project's: hosted Whisper on Groq when a key
// is configured, the local openai-whisper CLI otherwise. Leaving every field
// empty is a valid configuration — it resolves to whichever of the two is
// actually available, and the microphone button stays hidden when neither is.
type STTConfig struct {
	// Provider pins the backend: "groq" or "whisper". Empty auto-selects.
	Provider string `yaml:"provider,omitempty"`
	// GroqAPIKey authenticates hosted Whisper (falls back to GROQ_API_KEY).
	GroqAPIKey string `yaml:"groq_api_key,omitempty"`
	// Model overrides the hosted model. Defaults to whisper-large-v3-turbo.
	Model string `yaml:"model,omitempty"`
	// Endpoint overrides the transcription URL for an OpenAI-compatible
	// server that is not Groq.
	Endpoint string `yaml:"endpoint,omitempty"`
	// Language is an ISO-639-1 hint ("en", "de"). Empty means auto-detect,
	// which is the right default for a hub whose users do not share one.
	Language string `yaml:"language,omitempty"`
	// WhisperModel selects the local CLI model: base, small, medium, large.
	WhisperModel string `yaml:"whisper_model,omitempty"`
}

// BudgetConfig holds spend limit settings.
type BudgetConfig struct {
	// MonthlyUSD is the maximum allowed API spend per calendar month.
	// 0 means no limit. When exceeded, cloop warns (or blocks) new task runs.
	MonthlyUSD float64 `yaml:"monthly_usd,omitempty"`

	// DailyUSDLimit is the maximum allowed API spend per calendar day (UTC).
	// 0 means no limit. When exceeded, cloop aborts task execution.
	DailyUSDLimit float64 `yaml:"daily_usd_limit,omitempty"`

	// DailyTokenLimit is the maximum total tokens (input + output) allowed per
	// calendar day (UTC). 0 means no limit.
	DailyTokenLimit int `yaml:"daily_token_limit,omitempty"`

	// AlertThresholdPct is the percentage of the daily budget at which cloop
	// fires a desktop/webhook alert. Default 80 (80%).
	AlertThresholdPct int `yaml:"alert_threshold_pct,omitempty"`

	// GlobalUSDPct caps this project's daily USD spend to a percentage of the
	// global daily USD limit defined in ~/.config/cloop/budget.yaml.
	// E.g. 80 means this project may not exceed 80% of the global daily USD cap.
	// 0 means no percentage cap.
	GlobalUSDPct float64 `yaml:"global_usd_pct,omitempty"`

	// GlobalTokenPct caps this project's daily token usage to a percentage of
	// the global daily token limit defined in ~/.config/cloop/budget.yaml.
	// 0 means no percentage cap.
	GlobalTokenPct float64 `yaml:"global_token_pct,omitempty"`

	// BlockExtraUsage, when true (default), prevents cloop from running tasks
	// when doing so would incur Claude Code extra usage (per-token billing
	// beyond the subscription). Set to false to allow extra usage.
	//
	// A run it holds back is not stopped for good: like a subscription cap,
	// it waits for the exhausted window to reopen when that is near, and
	// otherwise pauses with the reset recorded, so the hub resumes it then
	// (ui.auto_resume_on_cap_reset, Task 20440).
	BlockExtraUsage *bool `yaml:"block_extra_usage,omitempty"`
}

// ShouldBlockExtraUsage returns true if extra usage should be blocked.
// Defaults to true when not explicitly set.
func (b BudgetConfig) ShouldBlockExtraUsage() bool {
	if b.BlockExtraUsage == nil {
		return true // default: block
	}
	return *b.BlockExtraUsage
}

// Default returns a Config with sensible defaults.
func Default() *Config {
	return &Config{
		Provider: "claudecode",
		Anthropic: AnthropicConfig{
			Model: "claude-opus-4-6",
		},
		OpenAI: OpenAIConfig{
			Model: "gpt-4o",
		},
		Ollama: OllamaConfig{
			BaseURL: "http://localhost:11434",
			Model:   "llama3.2",
		},
		// Step timeout is disabled by default (Task 20147): a long task step
		// (e.g. a slow provider call or a large refactor) should not be killed
		// by an arbitrary wall-clock cap unless the user opts in. "0" means
		// "no per-step timeout"; cmd/run treats "0" and "" identically.
		StepTimeout: "0",
	}
}

// ConfigPath returns the path to the config file.
func ConfigPath(workdir string) string {
	return filepath.Join(workdir, configFile)
}

// stateDBPath returns the SQLite state database path for the given workdir.
// Mirrors the location used by pkg/state.effectiveDBPath for the default
// (non-session) case, which is sufficient for Save/Load mirroring: sessions
// have their own state.db and load their own per-session config separately.
func stateDBPath(workdir string) string {
	return filepath.Join(workdir, ".cloop", "state.db")
}

// mirrorToSQLite stores the YAML-serialised config in the project's state.db.
// Best-effort: if state.db doesn't exist or can't be opened, returns nil
// silently — the YAML file is the authoritative store and the SQLite mirror
// is an enhancement, not a requirement. We deliberately do NOT create
// state.db here: that would make Save() a side-effecting init for every
// directory the user happens to pass in.
func mirrorToSQLite(workdir string, data []byte) {
	dbPath := stateDBPath(workdir)
	if _, err := os.Stat(dbPath); err != nil {
		return
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return
	}
	defer db.Close()
	_ = db.SetConfigBlob(string(data))
	// Tighten permissions defensively — config blob may include API keys.
	// state.db is created with the umask default (often 0644); on Unix we
	// shrink to 0600 once it carries credentials. Errors are ignored: this
	// is a hardening pass, not a precondition.
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dbPath, 0o600)
	}
}

// loadFromSQLite returns the YAML-serialised config previously mirrored into
// state.db, or "" if no mirror exists. Used by Load() as a fallback when the
// .cloop/config.yaml file is missing — a config-set followed by a stray
// `rm config.yaml` no longer wipes the user's API keys, model picks, and
// budget caps. Errors are swallowed: the YAML-missing path must keep working
// even if the SQLite mirror is unreadable.
func loadFromSQLite(workdir string) string {
	dbPath := stateDBPath(workdir)
	if _, err := os.Stat(dbPath); err != nil {
		return ""
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return ""
	}
	defer db.Close()
	blob, err := db.GetConfigBlob()
	if err != nil {
		return ""
	}
	return blob
}

// Explicit reports whether workdir has configuration of its own — a
// .cloop/config.yaml, or the SQLite mirror Load falls back to — as opposed to
// only the built-in defaults Load returns for a directory with neither.
//
// It exists for the decision where a default and a choice must not be
// confused: which provider and model `cloop run` uses. Default() names
// claudecode and a model per provider, and for a project that chose otherwise
// a default must not outrank the choice recorded in its state. The case is not
// hypothetical: a project seeded onto a remote executor arrives with its state
// and deliberately without its config, which can hold API keys, so every run
// there used to be a claudecode run whatever the project said (Task 20339).
func Explicit(workdir string) bool {
	if _, err := os.Stat(ConfigPath(workdir)); err == nil {
		return true
	}
	return loadFromSQLite(workdir) != ""
}

// WrittenYAML returns workdir's own configuration as written — the bytes of
// its .cloop/config.yaml, else of the SQLite mirror Load falls back to —
// without Default()'s values or the environment overlay Load applies, and
// whether there is any (Explicit's answer). A file that cannot be read is
// configuration that says nothing.
//
// It is for judging a process that reads this project's configuration in an
// environment other than the caller's: a sandbox on the project's tree gets
// none of its control plane's CLOOP_PROVIDER or API keys (Task 20379).
func WrittenYAML(workdir string) ([]byte, bool) {
	data, err := os.ReadFile(ConfigPath(workdir))
	switch {
	case err == nil:
		return data, true
	case !os.IsNotExist(err):
		return nil, true
	}
	if blob := loadFromSQLite(workdir); blob != "" {
		return []byte(blob), true
	}
	return nil, false
}

// Load reads config from .cloop/config.yaml. Returns defaults if missing.
// Environment variables override file values: ANTHROPIC_API_KEY, OPENAI_API_KEY,
// OPENROUTER_API_KEY, CLOOP_OPENROUTER_API_KEY, ANTHROPIC_BASE_URL,
// OPENAI_BASE_URL, OLLAMA_BASE_URL, CLOOP_PROVIDER, GITHUB_TOKEN,
// CLOOP_OIDC_CLIENT_SECRET.
// On Unix systems, Load prints a warning when the config file is world-readable
// (permissions wider than 0600) because it may contain API keys.
//
// When the YAML file is missing, Load transparently falls back to the SQLite
// mirror written by Save() (see stateDBPath / mirrorToSQLite). The SQLite
// mirror is a recovery store, not the authoritative one — a present YAML
// file always wins so manual edits keep the expected semantics.
func Load(workdir string) (*Config, error) {
	cfg := Default()
	path := ConfigPath(workdir)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		// Fall back to the SQLite mirror so a missing config.yaml doesn't
		// silently revert API keys and budget caps to defaults.
		if blob := loadFromSQLite(workdir); blob != "" {
			if err := yaml.Unmarshal([]byte(blob), cfg); err == nil {
				// Named as the source of what loading repairs: attributed
				// to the bare path, a repair sends the operator to correct
				// a file that is not there.
				cfg.validateAndClamp(path + " (missing, so read from the copy mirrored in state.db)")
				cfg.applyEnvVars()
				return cfg, nil
			}
		}
		cfg.applyEnvVars()
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	warnIfConfigTooOpen(path)
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	cfg.validateAndClamp(path)
	cfg.applyEnvVars()
	return cfg, nil
}

// statesOwnOutcome reports whether a clamp message already says what happened
// to the value, in which case appending the generic "clamped to default" would
// contradict it in the same sentence.
//
// Almost every repair here resets a field, and for those the generic suffix is
// the whole outcome. Two kinds of message are exceptions. Some sections
// disable themselves, because for them the default is *weaker* than the value
// being rejected — an executor whose oci_runtime is malformed must not fall
// back to runc. Others deliberately change nothing: a container egress filter
// that will not compile while switched off confines nothing either way, so
// there is no repair to make and no control to lose, and the warning exists
// only so the operator learns about it before flipping the boolean.
func statesOwnOutcome(msg string) bool {
	return strings.Contains(msg, "disabled") || strings.Contains(msg, "left as written")
}

// validateAndClamp inspects user-supplied numeric values, warns once per
// (path, field) when a value is outside the safe range, and resets the field
// to its zero value (= "use default") so the runtime cannot be steered into
// pathological behaviour by a bad config. This is the *defensive* path —
// `cloop config set` rejects bad values up front; this function exists so a
// hand-edited or migrated YAML can never spawn 5000 goroutines, push
// negative budgets, or emit nonsensical alert thresholds.
func (c *Config) validateAndClamp(path string) {
	warn := func(field, msg string) {
		// Recorded on every load, unlike the stderr line below: the record
		// belongs to this Config, and a reader of it — `cloop hub doctor` —
		// must see the repair even in a process that already printed it.
		c.loadRepairs = append(c.loadRepairs, LoadRepair{File: path, Field: field, Detail: msg})
		key := path + "::" + field
		clampWarnedMu.Lock()
		_, already := clampWarnedPairs[key]
		if !already {
			clampWarnedPairs[key] = struct{}{}
		}
		clampWarnedMu.Unlock()
		if already {
			return
		}
		// "clamped to default" is the outcome for almost every repair here, but
		// not all — see statesOwnOutcome.
		if statesOwnOutcome(msg) {
			fmt.Fprintf(os.Stderr, "warning: config %s: %s\n", field, msg)
			return
		}
		fmt.Fprintf(os.Stderr, "warning: config %s: %s — clamped to default\n", field, msg)
	}
	// max_parallel: zero is "not set"; non-zero must be in [1, 64].
	if c.MaxParallel != 0 && (c.MaxParallel < MaxParallelLower || c.MaxParallel > MaxParallelUpper) {
		warn("max_parallel", fmt.Sprintf("value %d outside [%d, %d]", c.MaxParallel, MaxParallelLower, MaxParallelUpper))
		c.MaxParallel = 0
	}
	// rate_limit.requests_per_second: zero = use HTTP default; non-zero must be positive.
	if c.RateLimit.RequestsPerSecond < 0 || (c.RateLimit.RequestsPerSecond > 0 && c.RateLimit.RequestsPerSecond < RateLimitRPSLower) {
		warn("rate_limit.requests_per_second", fmt.Sprintf("value %.4f must be >= %.0f (or 0 for default)", c.RateLimit.RequestsPerSecond, RateLimitRPSLower))
		c.RateLimit.RequestsPerSecond = 0
	}
	// rate_limit.burst: zero = use HTTP default; non-zero must be positive.
	if c.RateLimit.Burst < 0 || (c.RateLimit.Burst > 0 && c.RateLimit.Burst < RateLimitBurstLower) {
		warn("rate_limit.burst", fmt.Sprintf("value %d must be >= %d (or 0 for default)", c.RateLimit.Burst, RateLimitBurstLower))
		c.RateLimit.Burst = 0
	}
	// Budget caps: must be >= 0. Zero means "no limit"; negative is meaningless.
	if c.Budget.MonthlyUSD < 0 {
		warn("budget.monthly_usd", fmt.Sprintf("value %.4f must be >= 0", c.Budget.MonthlyUSD))
		c.Budget.MonthlyUSD = 0
	}
	if c.Budget.DailyUSDLimit < 0 {
		warn("budget.daily_usd_limit", fmt.Sprintf("value %.4f must be >= 0", c.Budget.DailyUSDLimit))
		c.Budget.DailyUSDLimit = 0
	}
	if c.Budget.DailyTokenLimit < 0 {
		warn("budget.daily_token_limit", fmt.Sprintf("value %d must be >= 0", c.Budget.DailyTokenLimit))
		c.Budget.DailyTokenLimit = 0
	}
	if c.Budget.AlertThresholdPct < AlertThresholdMin || c.Budget.AlertThresholdPct > AlertThresholdMax {
		warn("budget.alert_threshold_pct", fmt.Sprintf("value %d outside [%d, %d]", c.Budget.AlertThresholdPct, AlertThresholdMin, AlertThresholdMax))
		c.Budget.AlertThresholdPct = 0
	}
	if c.Budget.GlobalUSDPct < 0 || c.Budget.GlobalUSDPct > 100 {
		warn("budget.global_usd_pct", fmt.Sprintf("value %.4f outside [0, 100]", c.Budget.GlobalUSDPct))
		c.Budget.GlobalUSDPct = 0
	}
	if c.Budget.GlobalTokenPct < 0 || c.Budget.GlobalTokenPct > 100 {
		warn("budget.global_token_pct", fmt.Sprintf("value %.4f outside [0, 100]", c.Budget.GlobalTokenPct))
		c.Budget.GlobalTokenPct = 0
	}
	// Claude Code subscription caps: 0..100 percent.
	if c.ClaudeCode.MaxWeeklyPct < 0 || c.ClaudeCode.MaxWeeklyPct > 100 {
		warn("claudecode.max_weekly_pct", fmt.Sprintf("value %.4f outside [0, 100]", c.ClaudeCode.MaxWeeklyPct))
		c.ClaudeCode.MaxWeeklyPct = 0
	}
	if c.ClaudeCode.MaxFiveHourPct < 0 || c.ClaudeCode.MaxFiveHourPct > 100 {
		warn("claudecode.max_five_hour_pct", fmt.Sprintf("value %.4f outside [0, 100]", c.ClaudeCode.MaxFiveHourPct))
		c.ClaudeCode.MaxFiveHourPct = 0
	}
	if c.ClaudeCode.MaxWeeklyOpusPct < 0 || c.ClaudeCode.MaxWeeklyOpusPct > 100 {
		warn("claudecode.max_weekly_opus_pct", fmt.Sprintf("value %.4f outside [0, 100]", c.ClaudeCode.MaxWeeklyOpusPct))
		c.ClaudeCode.MaxWeeklyOpusPct = 0
	}
	if c.ClaudeCode.MaxWeeklySonnetPct < 0 || c.ClaudeCode.MaxWeeklySonnetPct > 100 {
		warn("claudecode.max_weekly_sonnet_pct", fmt.Sprintf("value %.4f outside [0, 100]", c.ClaudeCode.MaxWeeklySonnetPct))
		c.ClaudeCode.MaxWeeklySonnetPct = 0
	}
	// Hub health cadence (Task 20446): one that will not parse, or lies out of
	// bounds, runs at the default rather than every few seconds or never.
	if _, err := parseHubHealthInterval(c.UI.HubHealthInterval); err != nil {
		warn("ui.hub_health_interval", err.Error())
		c.UI.HubHealthInterval = ""
	}
	// UI WebSocket caps: zero means "use default"; non-zero must lie inside
	// the allowed band. Out-of-range values fall back to zero so the
	// runtime substitutes the sane default rather than honouring a
	// pathological "0 connections" or "10M per IP" hand-edit.
	if c.UI.MaxWebSocketConns != 0 && (c.UI.MaxWebSocketConns < WebSocketConnsLower || c.UI.MaxWebSocketConns > WebSocketConnsUpper) {
		warn("ui.max_websocket_conns", fmt.Sprintf("value %d outside [%d, %d]", c.UI.MaxWebSocketConns, WebSocketConnsLower, WebSocketConnsUpper))
		c.UI.MaxWebSocketConns = 0
	}
	if c.UI.MaxWebSocketConnsPerIP != 0 && (c.UI.MaxWebSocketConnsPerIP < WebSocketConnsPerIPLower || c.UI.MaxWebSocketConnsPerIP > WebSocketConnsPerIPUpper) {
		warn("ui.max_websocket_conns_per_ip", fmt.Sprintf("value %d outside [%d, %d]", c.UI.MaxWebSocketConnsPerIP, WebSocketConnsPerIPLower, WebSocketConnsPerIPUpper))
		c.UI.MaxWebSocketConnsPerIP = 0
	}
	// A per-IP cap larger than the total cap is meaningless: a single IP
	// could never reach it. Surface the misconfiguration and reset both
	// to defaults so the operator notices.
	if c.UI.MaxWebSocketConns != 0 && c.UI.MaxWebSocketConnsPerIP != 0 && c.UI.MaxWebSocketConnsPerIP > c.UI.MaxWebSocketConns {
		warn("ui.max_websocket_conns_per_ip", fmt.Sprintf("value %d exceeds ui.max_websocket_conns %d", c.UI.MaxWebSocketConnsPerIP, c.UI.MaxWebSocketConns))
		c.UI.MaxWebSocketConnsPerIP = 0
	}
	// Audit retention: zero means "keep everything"; an out-of-range value
	// falls back to zero rather than to a default window, because the
	// conservative reading of a nonsensical retention setting is "do not
	// delete anything until a human says what they meant".
	if c.Audit.RetentionDays != 0 && (c.Audit.RetentionDays < AuditRetentionDaysLower || c.Audit.RetentionDays > AuditRetentionDaysUpper) {
		warn("audit.retention_days", fmt.Sprintf("value %d outside [%d, %d]", c.Audit.RetentionDays, AuditRetentionDaysLower, AuditRetentionDaysUpper))
		c.Audit.RetentionDays = 0
	}
	// Audit checkpoints (Task 20404): an interval that will not parse runs
	// at the default rather than not at all, and a file that may not hold
	// checkpoints is dropped — the records still reach stderr unless that
	// was turned off too, and `cloop hub doctor` reports both the repair and
	// what is left.
	if _, err := parseAuditCheckpointInterval(c.Audit.Checkpoints.Interval); err != nil {
		warn("audit.checkpoints.interval", err.Error())
		c.Audit.Checkpoints.Interval = ""
	}
	if err := ValidateAuditCheckpointFile(c.Audit.Checkpoints.File); err != nil {
		warn("audit.checkpoints.file", err.Error()+"; the checkpoint file is disabled")
		c.Audit.Checkpoints.File = ""
	}
	// Audit forwarding (Task 20426): a sink that fails validation — plaintext
	// off the host, a file inside .cloop/, a credential where a secret
	// reference belongs — is dropped and recorded as switched off, never
	// repaired into a sink nobody configured.
	c.clampAuditForward(path, warn)
	// Approval notifications (Task 20427): a webhook that is not https, keeps
	// its URL in two places or names an address range holding a metadata
	// service is dropped and recorded as switched off.
	c.clampNotifications(path, warn)
	// Knowledge embeddings (Task 20471): a section that names no endpoint,
	// holds a key, or points at a metadata service is switched off — off
	// sends no chunk text anywhere.
	c.clampEmbeddings(path, warn)
	c.clampMetering(warn)
	// Cloud cost pass-through (Task 20526): a section with a secret in it, a
	// scope that is no Cost Management scope, or an endpoint that is not
	// https is switched off — off asks no cloud anything.
	c.clampCloudCost(path, warn)
	// Billing currency (Task 20527): a currency that is no ISO code, or one
	// with no rate from USD, falls back to USD.
	c.clampBilling(path, warn)
	// Retention janitor: zero means "use the package default" for every
	// field, so an out-of-range value falls back to zero and the hub runs the
	// default policy. That is the conservative reading here — the opposite of
	// audit retention above — because the failure mode of not running is a
	// full disk, not a deleted compliance record.
	if c.Retention.IntervalHours != 0 && (c.Retention.IntervalHours < RetentionIntervalHoursLower || c.Retention.IntervalHours > RetentionIntervalHoursUpper) {
		warn("retention.interval_hours", fmt.Sprintf("value %d outside [%d, %d]", c.Retention.IntervalHours, RetentionIntervalHoursLower, RetentionIntervalHoursUpper))
		c.Retention.IntervalHours = 0
	}
	if c.Retention.KeepSnapshots != 0 && (c.Retention.KeepSnapshots < RetentionKeepSnapshotsLower || c.Retention.KeepSnapshots > RetentionKeepSnapshotsUpper) {
		warn("retention.keep_snapshots", fmt.Sprintf("value %d outside [%d, %d]", c.Retention.KeepSnapshots, RetentionKeepSnapshotsLower, RetentionKeepSnapshotsUpper))
		c.Retention.KeepSnapshots = 0
	}
	if c.Retention.ArchiveMaxMB != 0 && (c.Retention.ArchiveMaxMB < RetentionArchiveMaxMBLower || c.Retention.ArchiveMaxMB > RetentionArchiveMaxMBUpper) {
		warn("retention.archive_max_mb", fmt.Sprintf("value %d outside [%d, %d]", c.Retention.ArchiveMaxMB, RetentionArchiveMaxMBLower, RetentionArchiveMaxMBUpper))
		c.Retention.ArchiveMaxMB = 0
	}
	if c.Retention.ArchiveMaxAgeDays != 0 && (c.Retention.ArchiveMaxAgeDays < RetentionArchiveMaxAgeDaysLower || c.Retention.ArchiveMaxAgeDays > RetentionArchiveMaxAgeDaysUpper) {
		warn("retention.archive_max_age_days", fmt.Sprintf("value %d outside [%d, %d]", c.Retention.ArchiveMaxAgeDays, RetentionArchiveMaxAgeDaysLower, RetentionArchiveMaxAgeDaysUpper))
		c.Retention.ArchiveMaxAgeDays = 0
	}
	// A ratio of 1 or more is a legitimate "never vacuum" and is left alone;
	// only a value between zero and the lower bound, or a negative one, is
	// nonsense.
	if c.Retention.VacuumFreeRatio != 0 && c.Retention.VacuumFreeRatio < RetentionVacuumFreeRatioLower {
		warn("retention.vacuum_free_ratio", fmt.Sprintf("value %g below %g", c.Retention.VacuumFreeRatio, RetentionVacuumFreeRatioLower))
		c.Retention.VacuumFreeRatio = 0
	}
	if c.Retention.VacuumMinFreeMB != 0 && (c.Retention.VacuumMinFreeMB < RetentionVacuumMinFreeMBLower || c.Retention.VacuumMinFreeMB > RetentionVacuumMinFreeMBUpper) {
		warn("retention.vacuum_min_free_mb", fmt.Sprintf("value %d outside [%d, %d]", c.Retention.VacuumMinFreeMB, RetentionVacuumMinFreeMBLower, RetentionVacuumMinFreeMBUpper))
		c.Retention.VacuumMinFreeMB = 0
	}
	if c.Retention.VacuumMaxInlineMB != 0 && (c.Retention.VacuumMaxInlineMB < RetentionVacuumMaxInlineMBLower || c.Retention.VacuumMaxInlineMB > RetentionVacuumMaxInlineMBUpper) {
		warn("retention.vacuum_max_inline_mb", fmt.Sprintf("value %d outside [%d, %d]", c.Retention.VacuumMaxInlineMB, RetentionVacuumMaxInlineMBLower, RetentionVacuumMaxInlineMBUpper))
		c.Retention.VacuumMaxInlineMB = 0
	}
	// Row tables: RetentionKeepEverything passes through as the deliberate
	// opt-out; anything else outside the band falls back to zero, which is the
	// default rather than "off". That direction matters — clamping a typo to
	// "keep everything" would silently restore the unbounded growth this policy
	// exists to stop.
	for _, f := range c.Retention.rowLimitFields() {
		if *f.value == 0 || *f.value == RetentionKeepEverything {
			continue
		}
		if *f.value < f.lower || *f.value > f.upper {
			warn(f.key, fmt.Sprintf("value %d outside [%d, %d] (use %d to keep everything)",
				*f.value, f.lower, f.upper, RetentionKeepEverything))
			*f.value = 0
		}
	}
	// Request body cap: zero means default; out-of-range falls back to zero
	// so the runtime substitutes MaxRequestBodyBytesDefault. Pathological
	// values (negative, microscopically small, or absurdly large) are
	// silently corrected rather than left in place.
	if c.UI.MaxRequestBodyBytes != 0 && (c.UI.MaxRequestBodyBytes < MaxRequestBodyBytesLower || c.UI.MaxRequestBodyBytes > MaxRequestBodyBytesUpper) {
		warn("ui.max_request_body_bytes", fmt.Sprintf("value %d outside [%d, %d]", c.UI.MaxRequestBodyBytes, MaxRequestBodyBytesLower, MaxRequestBodyBytesUpper))
		c.UI.MaxRequestBodyBytes = 0
	}
	// orchestrator.task_timeout_minutes: zero means "use default"; non-zero must
	// be in [1, 7*24*60]. Out-of-range falls back to zero so the runtime
	// substitutes OrchestratorTaskTimeoutMinutesDefault rather than honouring a
	// pathological 0-second or week-spanning budget.
	if c.Orchestrator.TaskTimeoutMinutes != 0 && (c.Orchestrator.TaskTimeoutMinutes < OrchestratorTaskTimeoutMinutesLower || c.Orchestrator.TaskTimeoutMinutes > OrchestratorTaskTimeoutMinutesUpper) {
		warn("orchestrator.task_timeout_minutes", fmt.Sprintf("value %d outside [%d, %d]", c.Orchestrator.TaskTimeoutMinutes, OrchestratorTaskTimeoutMinutesLower, OrchestratorTaskTimeoutMinutesUpper))
		c.Orchestrator.TaskTimeoutMinutes = 0
	}
	// orchestrator.min_free_disk_mb: 0 is "off" and is honoured; anything else
	// outside the band goes back to unset, i.e. the default floor. The repair
	// runs toward keeping the check on, the opposite of task_timeout_minutes
	// above, because what an unusable value costs here is a task outcome lost
	// to a full disk.
	// requirements.gate: a mode this build does not know is dropped, so the
	// project's own setting stands rather than a guess at what was meant. It
	// is never read as "off": that would switch off a gate the project's
	// dashboard has on (Task 20461).
	if c.Requirements.Declares() {
		if mode, err := NormalizeRequirementsGate(c.Requirements.Gate); err != nil {
			warn("requirements.gate", fmt.Sprintf("value %q is not one of %s, so it declares nothing and the project's own setting stands",
				c.Requirements.Gate, strings.Join(RequirementsGateModes(), ", ")))
			c.Requirements.Gate = ""
		} else {
			c.Requirements.Gate = mode
		}
	}
	if v := c.Orchestrator.MinFreeDiskMB; v != nil && !ValidMinFreeDiskMB(*v) {
		warn("orchestrator.min_free_disk_mb", fmt.Sprintf("value %d outside [%d, %d] (use 0 to turn the check off); using the default %d",
			*v, MinFreeDiskMBLower, MinFreeDiskMBUpper, MinFreeDiskMBDefault))
		c.Orchestrator.MinFreeDiskMB = nil
	}
	// executors.failover.max_attempts: 0 ("no re-dispatch") is honoured;
	// anything outside the band goes back to unset, the default cap. Never to
	// "no cap": an unbounded failover is the defect this key exists to close.
	if v := c.Executors.Failover.MaxAttempts; v != nil && !ValidFailoverMaxAttempts(*v) {
		warn("executors.failover.max_attempts", fmt.Sprintf("value %d outside [%d, %d]",
			*v, FailoverMaxAttemptsLower, FailoverMaxAttemptsUpper))
		c.Executors.Failover.MaxAttempts = nil
	}
	// executors.remote: a byte budget out of band goes back to its default,
	// never to "unbounded" — an unbounded budget is the defect it closes
	// (Task 20399).
	for _, msg := range clampRemoteExecutors(&c.Executors.Remote) {
		field, detail, _ := strings.Cut(msg, ": ")
		warn(field, detail)
	}
	// The executor sections below are clamped by their own functions, which
	// report a repair as "field: detail". Some repairs switch a section off
	// rather than reset a field; that is recorded as a repair of its own,
	// because "enabled in the file, off in the running hub" is the outcome an
	// operator reading only the file can never see.
	section := func(key string, enabled *bool, clamp func() []string) {
		wasOn := *enabled
		var details []string
		for _, msg := range clamp() {
			field, detail, found := strings.Cut(msg, ": ")
			if !found {
				field, detail = key, msg
			}
			warn(field, detail)
			details = append(details, field+": "+detail)
		}
		if wasOn && !*enabled {
			c.loadRepairs = append(c.loadRepairs, LoadRepair{
				File: path, Field: key + ".enabled", SwitchedOff: key,
				Detail: "switched off at load, with these problems in the section: " + strings.Join(details, "; "),
			})
		}
	}
	// Container executor: every repair resets to the driver's default, which
	// is always the more confined choice, so a bad value can never widen the
	// sandbox. The field name is included in the warning key so each distinct
	// problem is reported once rather than the section as a whole.
	section("executors.container", &c.Executors.Container.Enabled, func() []string {
		return clampContainerExecutor(&c.Executors.Container)
	})
	// Kubernetes executor: same rule, same reason — a repaired field falls
	// back to the driver's confining default rather than being honoured.
	section("executors.kubernetes", &c.Executors.Kubernetes.Enabled, func() []string {
		return clampKubernetesExecutor(&c.Executors.Kubernetes)
	})
	// Egress broker: same rule again. Every repair resets to the broker's
	// default, and every broker default is the tighter one — a shorter
	// session, a shorter dial, an unusable listen address disabling the proxy
	// rather than binding somewhere nobody chose.
	section("executors.egress", &c.Executors.Egress.Enabled, func() []string {
		return clampEgressConfig(&c.Executors.Egress)
	})
	// Git interception proxy: the same rule once more, with one difference
	// worth stating. A repair that would leave the proxy unusable or unsafe
	// disables it rather than binding somewhere nobody chose — and disabling
	// is safe here because the proxy is not a fallback path: with it off a
	// workspace is provisioned exactly as it was before interception existed.
	section("executors.git_proxy", &c.Executors.GitProxy.Enabled, func() []string {
		return clampGitProxyConfig(&c.Executors.GitProxy)
	})

	// The Kubernetes access monitor, on the same terms: a repair that would
	// leave it unusable disables it, and with it off a kubeconfig grant is
	// delivered exactly as it was before the monitor existed.
	section("executors.kube_guard", &c.Executors.KubeGuard.Enabled, func() []string {
		return clampKubeGuardConfig(&c.Executors.KubeGuard)
	})

	// The model relay (Task 20435) is the exception. Off, a run's Claude
	// credential is delivered into its sandbox again — the outcome an
	// operator turns the relay on to end — so a section it cannot run as
	// written stays on and is marked Broken: the hub starts no relay and
	// refuses the runs it would have relayed until the section loads. The
	// repair is recorded as a switch-off all the same, since the relay is
	// not running, and is dropped once a later file mends the section.
	mr := &c.Executors.ModelRelay
	for _, msg := range clampModelRelayConfig(mr) {
		field, detail, found := strings.Cut(msg, ": ")
		if !found {
			field, detail = "executors.model_relay", msg
		}
		warn(field, detail)
	}
	if mr.Enabled && mr.Broken != "" {
		c.loadRepairs = append(c.loadRepairs, LoadRepair{
			File: path, Field: "executors.model_relay.enabled", SwitchedOff: "executors.model_relay",
			Detail: "it cannot run as written, so every run it would relay is refused rather than handed its " +
				"Claude credential: " + mr.Broken,
		})
	}
}

// LoadRepair is one value Load could not honour as written, and what it did
// instead. Load has always made these repairs — reset an out-of-range value to
// its default, switch off a section that could only start unusable or unsafe —
// and said so once on stderr, which is where a service's warnings go to be
// missed. Recording them on the Config is what lets `cloop hub doctor` report
// what the hub is actually running rather than what the file says (Task
// 20387): a section the loader switched off reads as "disabled" to anything
// looking only at the result, indistinguishable from an operator's choice.
type LoadRepair struct {
	// File is the file the value was read from: config.yaml, or the per-port
	// overlay merged over it.
	File string
	// Field is the key, e.g. executors.git_proxy.advertise_url.
	Field string
	// Detail says what was wrong, in the loader's words.
	Detail string
	// SwitchedOff names the section this repair turned off although the file
	// enables it, e.g. "executors.git_proxy". Empty for a repair that reset a
	// value and left its section running.
	SwitchedOff string
}

// LoadRepairs returns every repair the loads that produced c applied, in the
// order they were made. Empty for a Config that was not loaded from a file.
//
// A switch-off is dropped once a later file switched the section back on with
// values that load — an overlay over config.yaml — so every SwitchedOff here
// names a section that is off in c.
func (c *Config) LoadRepairs() []LoadRepair {
	if c == nil {
		return nil
	}
	out := make([]LoadRepair, 0, len(c.loadRepairs))
	for _, r := range c.loadRepairs {
		if r.SwitchedOff != "" && c.sectionEnabled(r.SwitchedOff) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// sectionEnabled reports the Enabled switch of a section validateAndClamp can
// turn off — for the model relay, which it marks Broken instead, whether the
// section is on and loads.
func (c *Config) sectionEnabled(key string) bool {
	switch key {
	case "executors.container":
		return c.Executors.Container.Enabled
	case "executors.kubernetes":
		return c.Executors.Kubernetes.Enabled
	case "executors.egress":
		return c.Executors.Egress.Enabled
	case "executors.git_proxy":
		return c.Executors.GitProxy.Enabled
	case "executors.kube_guard":
		return c.Executors.KubeGuard.Enabled
	case "executors.model_relay":
		return c.Executors.ModelRelay.Enabled && c.Executors.ModelRelay.Broken == ""
	case "knowledge.embeddings":
		return c.Knowledge.Embeddings.Enabled
	case "cloud_cost":
		return c.CloudCost.Enabled()
	}
	return false
}

// ValidateNumeric returns a non-nil error describing the first numeric range
// violation found in c, if any. Unlike validateAndClamp it does not mutate;
// callers (`cloop config set`, the Web UI options endpoints) use it to reject
// invalid inputs up front rather than silently clamping them. The returned
// error message is suitable for showing to a user.
func (c *Config) ValidateNumeric() error {
	if c.MaxParallel != 0 && (c.MaxParallel < MaxParallelLower || c.MaxParallel > MaxParallelUpper) {
		return fmt.Errorf("max_parallel must be between %d and %d (got %d)", MaxParallelLower, MaxParallelUpper, c.MaxParallel)
	}
	if c.RateLimit.RequestsPerSecond < 0 || (c.RateLimit.RequestsPerSecond > 0 && c.RateLimit.RequestsPerSecond < RateLimitRPSLower) {
		return fmt.Errorf("rate_limit.requests_per_second must be >= %.0f or 0 to use the default (got %.4f)", RateLimitRPSLower, c.RateLimit.RequestsPerSecond)
	}
	if c.RateLimit.Burst < 0 || (c.RateLimit.Burst > 0 && c.RateLimit.Burst < RateLimitBurstLower) {
		return fmt.Errorf("rate_limit.burst must be >= %d or 0 to use the default (got %d)", RateLimitBurstLower, c.RateLimit.Burst)
	}
	if c.Budget.MonthlyUSD < 0 {
		return fmt.Errorf("budget.monthly_usd must be >= 0 (got %.4f)", c.Budget.MonthlyUSD)
	}
	if c.Budget.DailyUSDLimit < 0 {
		return fmt.Errorf("budget.daily_usd_limit must be >= 0 (got %.4f)", c.Budget.DailyUSDLimit)
	}
	if c.Budget.DailyTokenLimit < 0 {
		return fmt.Errorf("budget.daily_token_limit must be >= 0 (got %d)", c.Budget.DailyTokenLimit)
	}
	if c.Budget.AlertThresholdPct < AlertThresholdMin || c.Budget.AlertThresholdPct > AlertThresholdMax {
		return fmt.Errorf("budget.alert_threshold_pct must be between %d and %d (got %d)", AlertThresholdMin, AlertThresholdMax, c.Budget.AlertThresholdPct)
	}
	if c.Budget.GlobalUSDPct < 0 || c.Budget.GlobalUSDPct > 100 {
		return fmt.Errorf("budget.global_usd_pct must be between 0 and 100 (got %.4f)", c.Budget.GlobalUSDPct)
	}
	if c.Budget.GlobalTokenPct < 0 || c.Budget.GlobalTokenPct > 100 {
		return fmt.Errorf("budget.global_token_pct must be between 0 and 100 (got %.4f)", c.Budget.GlobalTokenPct)
	}
	if c.ClaudeCode.MaxWeeklyPct < 0 || c.ClaudeCode.MaxWeeklyPct > 100 {
		return fmt.Errorf("claudecode.max_weekly_pct must be between 0 and 100 (got %.4f)", c.ClaudeCode.MaxWeeklyPct)
	}
	if c.ClaudeCode.MaxFiveHourPct < 0 || c.ClaudeCode.MaxFiveHourPct > 100 {
		return fmt.Errorf("claudecode.max_five_hour_pct must be between 0 and 100 (got %.4f)", c.ClaudeCode.MaxFiveHourPct)
	}
	if c.ClaudeCode.MaxWeeklyOpusPct < 0 || c.ClaudeCode.MaxWeeklyOpusPct > 100 {
		return fmt.Errorf("claudecode.max_weekly_opus_pct must be between 0 and 100 (got %.4f)", c.ClaudeCode.MaxWeeklyOpusPct)
	}
	if c.ClaudeCode.MaxWeeklySonnetPct < 0 || c.ClaudeCode.MaxWeeklySonnetPct > 100 {
		return fmt.Errorf("claudecode.max_weekly_sonnet_pct must be between 0 and 100 (got %.4f)", c.ClaudeCode.MaxWeeklySonnetPct)
	}
	if _, err := parseHubHealthInterval(c.UI.HubHealthInterval); err != nil {
		return fmt.Errorf("ui.hub_health_interval: %w", err)
	}
	if err := ValidSudoMaxAgeMinutes(c.UI.OIDC.SudoMaxAgeMinutes); err != nil {
		return err
	}
	if c.UI.MaxWebSocketConns != 0 && (c.UI.MaxWebSocketConns < WebSocketConnsLower || c.UI.MaxWebSocketConns > WebSocketConnsUpper) {
		return fmt.Errorf("ui.max_websocket_conns must be between %d and %d (or 0 for the default %d) (got %d)",
			WebSocketConnsLower, WebSocketConnsUpper, WebSocketConnsDefault, c.UI.MaxWebSocketConns)
	}
	if c.UI.MaxWebSocketConnsPerIP != 0 && (c.UI.MaxWebSocketConnsPerIP < WebSocketConnsPerIPLower || c.UI.MaxWebSocketConnsPerIP > WebSocketConnsPerIPUpper) {
		return fmt.Errorf("ui.max_websocket_conns_per_ip must be between %d and %d (or 0 for the default %d) (got %d)",
			WebSocketConnsPerIPLower, WebSocketConnsPerIPUpper, WebSocketConnsPerIPDefault, c.UI.MaxWebSocketConnsPerIP)
	}
	if c.Audit.RetentionDays != 0 && (c.Audit.RetentionDays < AuditRetentionDaysLower || c.Audit.RetentionDays > AuditRetentionDaysUpper) {
		return fmt.Errorf("audit.retention_days must be between %d and %d (or 0 to keep everything) (got %d)",
			AuditRetentionDaysLower, AuditRetentionDaysUpper, c.Audit.RetentionDays)
	}
	if err := ValidateAuditCheckpoints(c.Audit.Checkpoints); err != nil {
		return err
	}
	if err := ValidateAuditForward(c.Audit.Forward); err != nil {
		return err
	}
	if err := ValidateNotifications(c.Notifications); err != nil {
		return err
	}
	if err := ValidateEmbeddings(c.Knowledge.Embeddings); err != nil {
		return fmt.Errorf("knowledge.embeddings: %w", err)
	}
	if err := ValidateMetering(c.Metering); err != nil {
		return err
	}
	if err := ValidateCloudCost(c.CloudCost); err != nil {
		return fmt.Errorf("cloud_cost: %w", err)
	}
	if err := ValidateBilling(c.Billing); err != nil {
		return err
	}
	if err := ValidateOpenRouter(c.OpenRouter); err != nil {
		return err
	}
	if c.Retention.IntervalHours != 0 && (c.Retention.IntervalHours < RetentionIntervalHoursLower || c.Retention.IntervalHours > RetentionIntervalHoursUpper) {
		return fmt.Errorf("retention.interval_hours must be between %d and %d (or 0 for the default) (got %d)",
			RetentionIntervalHoursLower, RetentionIntervalHoursUpper, c.Retention.IntervalHours)
	}
	if c.Retention.KeepSnapshots != 0 && (c.Retention.KeepSnapshots < RetentionKeepSnapshotsLower || c.Retention.KeepSnapshots > RetentionKeepSnapshotsUpper) {
		return fmt.Errorf("retention.keep_snapshots must be between %d and %d (or 0 for the default) (got %d)",
			RetentionKeepSnapshotsLower, RetentionKeepSnapshotsUpper, c.Retention.KeepSnapshots)
	}
	if c.Retention.ArchiveMaxMB != 0 && (c.Retention.ArchiveMaxMB < RetentionArchiveMaxMBLower || c.Retention.ArchiveMaxMB > RetentionArchiveMaxMBUpper) {
		return fmt.Errorf("retention.archive_max_mb must be between %d and %d (or 0 to keep every seal) (got %d)",
			RetentionArchiveMaxMBLower, RetentionArchiveMaxMBUpper, c.Retention.ArchiveMaxMB)
	}
	if c.Retention.ArchiveMaxAgeDays != 0 && (c.Retention.ArchiveMaxAgeDays < RetentionArchiveMaxAgeDaysLower || c.Retention.ArchiveMaxAgeDays > RetentionArchiveMaxAgeDaysUpper) {
		return fmt.Errorf("retention.archive_max_age_days must be between %d and %d (or 0 to keep every seal) (got %d)",
			RetentionArchiveMaxAgeDaysLower, RetentionArchiveMaxAgeDaysUpper, c.Retention.ArchiveMaxAgeDays)
	}
	if c.Retention.VacuumFreeRatio != 0 && c.Retention.VacuumFreeRatio < RetentionVacuumFreeRatioLower {
		return fmt.Errorf("retention.vacuum_free_ratio must be at least %g (0 for the default, or >= 1 to never vacuum) (got %g)",
			RetentionVacuumFreeRatioLower, c.Retention.VacuumFreeRatio)
	}
	if c.Retention.VacuumMinFreeMB != 0 && (c.Retention.VacuumMinFreeMB < RetentionVacuumMinFreeMBLower || c.Retention.VacuumMinFreeMB > RetentionVacuumMinFreeMBUpper) {
		return fmt.Errorf("retention.vacuum_min_free_mb must be between %d and %d (or 0 for the default) (got %d)",
			RetentionVacuumMinFreeMBLower, RetentionVacuumMinFreeMBUpper, c.Retention.VacuumMinFreeMB)
	}
	if c.Retention.VacuumMaxInlineMB != 0 && (c.Retention.VacuumMaxInlineMB < RetentionVacuumMaxInlineMBLower || c.Retention.VacuumMaxInlineMB > RetentionVacuumMaxInlineMBUpper) {
		return fmt.Errorf("retention.vacuum_max_inline_mb must be between %d and %d (or 0 for the default) (got %d)",
			RetentionVacuumMaxInlineMBLower, RetentionVacuumMaxInlineMBUpper, c.Retention.VacuumMaxInlineMB)
	}
	for _, f := range c.Retention.rowLimitFields() {
		if *f.value == 0 || *f.value == RetentionKeepEverything {
			continue
		}
		if *f.value < f.lower || *f.value > f.upper {
			return fmt.Errorf("%s must be between %d and %d (0 for the default, %d to keep everything) (got %d)",
				f.key, f.lower, f.upper, RetentionKeepEverything, *f.value)
		}
	}
	if c.UI.MaxWebSocketConns != 0 && c.UI.MaxWebSocketConnsPerIP != 0 && c.UI.MaxWebSocketConnsPerIP > c.UI.MaxWebSocketConns {
		return fmt.Errorf("ui.max_websocket_conns_per_ip (%d) must not exceed ui.max_websocket_conns (%d)",
			c.UI.MaxWebSocketConnsPerIP, c.UI.MaxWebSocketConns)
	}
	if c.UI.MaxRequestBodyBytes != 0 && (c.UI.MaxRequestBodyBytes < MaxRequestBodyBytesLower || c.UI.MaxRequestBodyBytes > MaxRequestBodyBytesUpper) {
		return fmt.Errorf("ui.max_request_body_bytes must be between %d and %d (or 0 for the default %d) (got %d)",
			MaxRequestBodyBytesLower, MaxRequestBodyBytesUpper, MaxRequestBodyBytesDefault, c.UI.MaxRequestBodyBytes)
	}
	if c.Orchestrator.TaskTimeoutMinutes != 0 && (c.Orchestrator.TaskTimeoutMinutes < OrchestratorTaskTimeoutMinutesLower || c.Orchestrator.TaskTimeoutMinutes > OrchestratorTaskTimeoutMinutesUpper) {
		return fmt.Errorf("orchestrator.task_timeout_minutes must be between %d and %d (or 0 for the default %d) (got %d)",
			OrchestratorTaskTimeoutMinutesLower, OrchestratorTaskTimeoutMinutesUpper, OrchestratorTaskTimeoutMinutesDefault, c.Orchestrator.TaskTimeoutMinutes)
	}
	if v := c.Orchestrator.MinFreeDiskMB; v != nil && !ValidMinFreeDiskMB(*v) {
		return MinFreeDiskMBError(*v)
	}
	if err := ValidateRequirements(c.Requirements); err != nil {
		return err
	}
	if err := ValidateExecutors(c.Executors); err != nil {
		return err
	}
	return ValidateSandbox(c.Sandbox)
}

// MinFreeDiskMBError is the error every writer of orchestrator.min_free_disk_mb
// returns for a value outside its band, so `cloop config set`, the Settings
// panel and ValidateNumeric word the refusal the same way.
func MinFreeDiskMBError(v int) error {
	return fmt.Errorf("orchestrator.min_free_disk_mb must be 0 (off) or between %d and %d MB (got %d)",
		MinFreeDiskMBLower, MinFreeDiskMBUpper, v)
}

// applyEnvVars overlays environment variable values onto config fields.
// Env vars take precedence over file-based config values.
func (c *Config) applyEnvVars() {
	if v := os.Getenv("CLOOP_PROVIDER"); v != "" {
		c.Provider = v
	}
	// The API keys are not here: they are credentials, and every credential the
	// environment may supply goes through envSecretFields below so that Save
	// can reverse the override rather than commit it.
	if v := os.Getenv("ANTHROPIC_BASE_URL"); v != "" {
		c.Anthropic.BaseURL = v
	}
	if v := os.Getenv("OPENAI_BASE_URL"); v != "" {
		c.OpenAI.BaseURL = v
	}
	if v := os.Getenv("OLLAMA_BASE_URL"); v != "" {
		c.Ollama.BaseURL = v
	}
	// Credentials are overlaid through a table rather than one block each,
	// because Save has to reverse exactly this set — see
	// withoutEnvSourcedSecrets. Two hand-maintained lists would drift, and
	// the direction they would drift in is "a secret gets committed".
	for _, f := range c.envSecretFields() {
		v := os.Getenv(f.env)
		if v == "" {
			continue
		}
		if c.envShadow == nil {
			c.envShadow = map[string]string{}
		}
		c.envShadow[f.env] = *f.field
		*f.field = v
	}
}

// envSecretField pairs an environment variable with the config field it
// overrides. The field is a pointer so one table can serve both directions:
// applyEnvVars writes through it, withoutEnvSourcedSecrets restores through it.
type envSecretField struct {
	env   string
	field *string
}

// envSecretFields lists the credentials the environment may supply.
//
// The OIDC client secret is the one that makes this load-bearing rather than
// tidy. config.yaml is the thing an operator templates into a ConfigMap,
// commits to a config repo and diffs in a pull request; the client secret is
// the thing that must arrive from a Kubernetes Secret or a systemd
// EnvironmentFile. Without the override those two requirements are in direct
// conflict and the secret ends up committed — and without Save reversing the
// override, any later write to the file commits it anyway, which is the same
// outcome by a slower route.
func (c *Config) envSecretFields() []envSecretField {
	return []envSecretField{
		{env: EnvOIDCClientSecret, field: &c.UI.OIDC.ClientSecret},
		{env: "ANTHROPIC_API_KEY", field: &c.Anthropic.APIKey},
		{env: "OPENAI_API_KEY", field: &c.OpenAI.APIKey},
		// Two variables for one key. The cloop-specific one comes second, so
		// it wins when both are set: a shell that exports a key for other
		// tools does not decide which account cloop spends.
		{env: openrouter.EnvAPIKey, field: &c.OpenRouter.APIKey},
		{env: openrouter.EnvCloopAPIKey, field: &c.OpenRouter.APIKey},
		{env: "GITHUB_TOKEN", field: &c.GitHub.Token},
	}
}

// withoutEnvSourcedSecrets returns cfg with any credential that arrived from
// the environment put back to the value the file itself held.
//
// Load overlays the environment, so every load-modify-save — `cloop config
// set`, the Settings panel, config repair — reads a config whose credential
// fields may hold values that were deliberately kept out of the file, and
// would write them into it. The cost is not hypothetical: it turns a hub
// whose secret lives in a Kubernetes Secret into one whose secret is in the
// YAML an operator commits, the first time anybody changes an unrelated
// setting.
//
// The restore is conditional on the field still holding exactly what the
// environment supplied. That is what distinguishes "nobody touched this since
// Load" from "a caller assigned a new value", and the second case must be
// persisted — it is someone typing a key into the Settings panel on a machine
// that happens to also export one.
func withoutEnvSourcedSecrets(cfg *Config) *Config {
	if cfg == nil {
		return nil
	}
	// Shallow copy: only scalar string fields are rewritten below, so sharing
	// the slices and maps with the caller is safe — and the caller must not
	// observe its own config being emptied by a save.
	clean := *cfg
	// Backwards, undoing applyEnvVars's overlays in the reverse of the order
	// it made them. Where two variables supply one field, the second's shadow
	// holds the value the first put there, and only unwinding the second
	// first leads back to the file's own value instead of writing the first
	// variable's credential into the file.
	fields := clean.envSecretFields()
	for i := len(fields) - 1; i >= 0; i-- {
		f := fields[i]
		v := os.Getenv(f.env)
		if v == "" || *f.field != v {
			continue
		}
		*f.field = clean.envShadow[f.env]
	}
	return &clean
}

// Save writes the config to .cloop/config.yaml.
//
// The write is atomic — data is staged in a sibling .tmp file, fsynced, then
// renamed into place. A crash, ENOSPC, or `cloop config set` racing with a
// reader can no longer leave the file half-written and lose the user's API
// keys / provider settings.
func Save(workdir string, cfg *Config) error {
	dir := filepath.Join(workdir, ".cloop")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := yaml.Marshal(withoutEnvSourcedSecrets(cfg))
	if err != nil {
		return err
	}
	// 0o600: owner read/write only — the file may contain API keys.
	path := ConfigPath(workdir)
	tmp, err := os.CreateTemp(dir, ".config.yaml.*.tmp")
	if err != nil {
		return fmt.Errorf("config: create tmp: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if _, statErr := os.Stat(tmpPath); statErr == nil {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: write tmp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: sync tmp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("config: close tmp: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return fmt.Errorf("config: chmod tmp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("config: rename tmp: %w", err)
	}
	// Mirror into SQLite (best-effort). Failure here doesn't roll back the
	// YAML write — YAML is the canonical store, SQLite is a queryable mirror.
	mirrorToSQLite(workdir, data)
	return nil
}

// warnIfConfigTooOpen prints a one-time warning when a config file is world-
// or group-readable.
//
// The warning fires once per path per process: Load() is hot in long-running
// processes (UI, daemon, auto-evolve) and an unconditional Fprintf would flood
// stderr. Shared with the per-instance overlay, which can hold an OIDC client
// secret and so deserves the same check under the same dedup.
func warnIfConfigTooOpen(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm()&0o077 == 0 {
		return
	}
	permWarnedMu.Lock()
	_, already := permWarnedPaths[path]
	if !already {
		permWarnedPaths[path] = struct{}{}
	}
	permWarnedMu.Unlock()
	if already {
		return
	}
	fmt.Fprintf(os.Stderr, "warning: %s has permissions %o — it may contain API keys. Run: chmod 600 %s\n",
		path, fi.Mode().Perm(), path)
}

// WriteDefault creates a default config.yaml if one doesn't exist.
func WriteDefault(workdir string) error {
	path := ConfigPath(workdir)
	if _, err := os.Stat(path); err == nil {
		return nil // already exists
	}
	return Save(workdir, Default())
}
