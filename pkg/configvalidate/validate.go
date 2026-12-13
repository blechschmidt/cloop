// Package configvalidate implements schema and semantic validation for cloop config and state.
package configvalidate

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blechschmidt/cloop/pkg/atomicfile"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/state"
)

// Severity is the severity level of a validation finding.
type Severity string

const (
	SeverityError Severity = "ERROR"
	SeverityWarn  Severity = "WARN"
	SeverityInfo  Severity = "INFO"
)

// Finding is a single validation result.
type Finding struct {
	Severity Severity
	Field    string
	Message  string
	// FixNote describes what --fix will do. Empty means not auto-fixable.
	FixNote string
}

// Report holds all findings from a validation run.
type Report struct {
	Findings []Finding
	// Fixed lists human-readable descriptions of auto-corrections applied by --fix.
	Fixed []string
}

// HasErrors returns true if any ERROR-severity findings exist.
func (r *Report) HasErrors() bool {
	for _, f := range r.Findings {
		if f.Severity == SeverityError {
			return true
		}
	}
	return false
}

// Counts returns counts by severity.
func (r *Report) Counts() (errors, warns, infos int) {
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityError:
			errors++
		case SeverityWarn:
			warns++
		case SeverityInfo:
			infos++
		}
	}
	return
}

// knownTopLevelKeys is the set of valid top-level keys in config.yaml,
// derived from config.Config's own yaml tags.
//
// It used to be a hand-written literal, and it drifted: `ui`, `executors`,
// `orchestrator`, `backup` and `step_timeout` were all added to the struct
// and never added here. The consequence was not cosmetic. `cloop config
// validate` reported them as "unknown top-level key — will be ignored by
// cloop" (they are not; they parse fine) and offered `--fix`, which strips
// unknown keys — so running the tool's own suggested repair on a hardened
// config would delete the entire execution policy and OIDC block and leave a
// hub that silently reverted to permissive defaults.
//
// Reflection removes the failure mode rather than patching this instance of
// it: a new section in config.Config is known here the moment it exists.
var knownTopLevelKeys = topLevelYAMLKeys(reflect.TypeOf(config.Config{}))

// topLevelYAMLKeys reads the yaml tag off each exported field of a struct.
// Fields tagged "-" are skipped; an untagged field falls back to the
// lowercased field name, which is what gopkg.in/yaml.v3 itself does.
func topLevelYAMLKeys(t reflect.Type) map[string]bool {
	keys := make(map[string]bool, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" { // unexported
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		switch name {
		case "-":
			continue
		case "":
			name = strings.ToLower(f.Name)
		}
		keys[name] = true
	}
	return keys
}

// registeredProviders is the set of provider names cloop knows about.
var registeredProviders = map[string]bool{
	"anthropic":  true,
	"openai":     true,
	"openrouter": true,
	"ollama":     true,
	"claudecode": true,
	"copilot":    true,
	"mock":       true,
}

// validTaskStatuses is the full set of known task status values.
var validTaskStatuses = map[string]bool{
	"pending":     true,
	"in_progress": true,
	"done":        true,
	"failed":      true,
	"skipped":     true,
	"timed_out":   true,
}

// ValidateOptions controls optional behaviour.
type ValidateOptions struct {
	// Probe performs live HTTP reachability checks for notification URLs.
	Probe bool
	// Fix auto-corrects safe issues in place (unknown keys stripped, bad statuses reset).
	Fix bool
}

// Run executes all validation checks against the project at workdir.
func Run(ctx context.Context, workdir string, opts ValidateOptions) (*Report, error) {
	rep := &Report{}
	add := func(f Finding) { rep.Findings = append(rep.Findings, f) }

	configPath := config.ConfigPath(workdir)

	// ── 1. Read raw YAML to detect unknown top-level keys ──────────────────
	rawData, readErr := os.ReadFile(configPath)
	if readErr != nil {
		if os.IsNotExist(readErr) {
			add(Finding{
				Severity: SeverityWarn,
				Field:    "config.yaml",
				Message:  "config file not found — using defaults",
			})
		} else {
			add(Finding{
				Severity: SeverityError,
				Field:    "config.yaml",
				Message:  fmt.Sprintf("cannot read config file: %v", readErr),
			})
		}
	} else {
		unknownKeys := checkUnknownKeys(rawData)
		for _, k := range unknownKeys {
			add(Finding{
				Severity: SeverityWarn,
				Field:    fmt.Sprintf("config.%s", k),
				Message:  fmt.Sprintf("unknown top-level key %q — will be ignored by cloop", k),
				FixNote:  "will be stripped from config.yaml",
			})
		}
		if opts.Fix && len(unknownKeys) > 0 {
			if err := stripUnknownKeys(configPath, rawData); err != nil {
				add(Finding{Severity: SeverityWarn, Field: "config.yaml", Message: fmt.Sprintf("--fix: could not strip unknown keys: %v", err)})
			} else {
				rep.Fixed = append(rep.Fixed, fmt.Sprintf("stripped unknown keys from config.yaml: %s", strings.Join(unknownKeys, ", ")))
				// Reload rawData after fix
				rawData, _ = os.ReadFile(configPath)
			}
		}
	}

	// ── 2. Load parsed config for semantic checks ───────────────────────────
	cfg, loadErr := config.Load(workdir)
	if loadErr != nil {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.yaml",
			Message:  fmt.Sprintf("YAML parse error: %v", loadErr),
		})
		// Cannot continue without a valid config struct.
	} else {
		// rawCfg is what the user actually wrote on disk — Load() above runs
		// validateAndClamp which silently rewrites pathological numeric values
		// to their defaults. For the validator's bounds checks we want to
		// surface those issues to the user, so we re-parse the file ourselves.
		// Falls back to cfg when re-parsing fails (e.g. file missing) so the
		// existing checks still run against a valid struct.
		rawCfg := cfg
		if len(rawData) > 0 {
			parsed := config.Default()
			if err := yaml.Unmarshal(rawData, parsed); err == nil {
				rawCfg = parsed
			}
		}

		// 2a. Provider reference
		if cfg.Provider != "" && !registeredProviders[cfg.Provider] {
			add(Finding{
				Severity: SeverityError,
				Field:    "config.provider",
				Message:  fmt.Sprintf("unknown provider %q — valid: %s", cfg.Provider, knownProviderList()),
			})
		}

		// 2b. Router role-to-provider references
		for role, prov := range cfg.Router.Routes {
			if !registeredProviders[prov] {
				add(Finding{
					Severity: SeverityError,
					Field:    fmt.Sprintf("config.router.routes.%s", role),
					Message:  fmt.Sprintf("unknown provider %q in router route — valid: %s", prov, knownProviderList()),
				})
			}
		}

		// 2c. Model strings empty when provider is configured
		checkModelStrings(cfg, add)
		checkOpenRouter(rawCfg, add)

		// 2d. URL fields malformed
		checkURLs(cfg, add)

		// 2e. Budget values negative or out of range — use rawCfg so we see
		// what the user actually wrote, not what Load() clamped it to.
		checkBudgetValues(rawCfg, add)

		// 2e'. Other numeric bounds (max_parallel, rate_limit, claudecode caps)
		checkNumericBounds(rawCfg, add)

		// 2e''. Executor section — the isolation boundary, so a value that
		// fails to parse must not degrade into "no limit".
		checkExecutors(rawCfg, add)

		// 2e'''. Audit checkpoints (Task 20404): Load drops a file that may
		// not hold them and runs a bad interval at the default, so this is
		// where the operator's own text is judged.
		checkAuditCheckpoints(rawCfg, add)

		// 2e''''. Audit forwarding (Task 20426): Load drops a sink that would
		// send in plaintext off the host or keep its copy inside .cloop/, so
		// the file's own text is judged here.
		checkAuditForward(rawCfg, add)
		checkNotifications(rawCfg, add)
		checkEmbeddings(rawCfg, add)
		checkSecrets(rawCfg, add)
		checkRequirements(rawCfg, add)

		// 2f. Hooks referencing non-executable scripts
		checkHookScripts(cfg, add)

		// 2g. Optional notification URL reachability probe
		if opts.Probe {
			checkNotifyURLReachability(ctx, cfg, add)
		}
	}

	// ── 3. State DB: task status validity ───────────────────────────────────
	// state.DBPath, not .cloop/state.db: with a session active the plan lives
	// in the session's database, and that is the one --fix loads and saves.
	dbPath := state.DBPath(workdir)
	if _, err := os.Stat(dbPath); err == nil {
		if err := checkStateDB(workdir, dbPath, opts.Fix, rep, add); err != nil {
			add(Finding{
				Severity: SeverityWarn,
				Field:    "state.db",
				Message:  fmt.Sprintf("cannot open state database: %v", err),
			})
		}
	}

	_ = rawData // used above
	return rep, nil
}

// ── helpers ──────────────────────────────────────────────────────────────────

// checkUnknownKeys decodes YAML as a raw map and returns unknown top-level keys.
func checkUnknownKeys(data []byte) []string {
	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil
	}
	var unknown []string
	for k := range raw {
		if !knownTopLevelKeys[k] {
			unknown = append(unknown, k)
		}
	}
	return unknown
}

// stripUnknownKeys rewrites configPath keeping only known top-level keys.
func stripUnknownKeys(configPath string, data []byte) error {
	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return err
	}
	for k := range raw {
		if !knownTopLevelKeys[k] {
			delete(raw, k)
		}
	}
	out, err := yaml.Marshal(raw)
	if err != nil {
		return err
	}
	// Atomic write — config holds API keys, a torn write here silently loses
	// credentials and the next provider call fails confusingly far from the
	// cause.
	return atomicfile.Write(configPath, out, 0o600)
}

func checkModelStrings(cfg *config.Config, add func(Finding)) {
	// Anthropic: warn if provider is anthropic but model is empty
	if cfg.Provider == "anthropic" && cfg.Anthropic.Model == "" {
		add(Finding{
			Severity: SeverityWarn,
			Field:    "config.anthropic.model",
			Message:  "anthropic provider is active but model string is empty — will use provider default",
		})
	}
	// OpenAI
	if cfg.Provider == "openai" && cfg.OpenAI.Model == "" {
		add(Finding{
			Severity: SeverityWarn,
			Field:    "config.openai.model",
			Message:  "openai provider is active but model string is empty — will use provider default",
		})
	}
	// Ollama
	if cfg.Provider == "ollama" && cfg.Ollama.Model == "" {
		add(Finding{
			Severity: SeverityWarn,
			Field:    "config.ollama.model",
			Message:  "ollama provider is active but model string is empty — will use provider default",
		})
	}
	// OpenRouter has no default model to fall back on, so an empty one is an
	// error wherever OpenRouter is used: as the provider or for a role.
	if usesProvider(cfg, "openrouter") && strings.TrimSpace(cfg.OpenRouter.Model) == "" {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.openrouter.model",
			Message: "openrouter is used but openrouter.model is empty — OpenRouter has no default model; " +
				"set a model slug such as anthropic/claude-opus-5.5 (cloop config set openrouter.model <slug>)",
		})
	}
}

// usesProvider reports whether the config runs anything on the named
// provider: as the default provider, or for a role in the router.
func usesProvider(cfg *config.Config, name string) bool {
	if cfg.Provider == name {
		return true
	}
	for _, p := range cfg.Router.Routes {
		if p == name {
			return true
		}
	}
	return false
}

// checkOpenRouter runs the strict openrouter validator `cloop config set` and
// the provider itself use, against what the file says. The provider refuses
// to start on a section that fails it, so this is where the mistake shows
// before a run does.
func checkOpenRouter(cfg *config.Config, add func(Finding)) {
	if err := config.ValidateOpenRouter(cfg.OpenRouter); err != nil {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.openrouter",
			Message:  err.Error() + " — the openrouter provider refuses to start until it is fixed",
		})
	}
}

func checkURLs(cfg *config.Config, add func(Finding)) {
	type urlField struct {
		field string
		value string
	}
	fields := []urlField{
		{"config.anthropic.base_url", cfg.Anthropic.BaseURL},
		{"config.openai.base_url", cfg.OpenAI.BaseURL},
		{"config.openrouter.base_url", cfg.OpenRouter.BaseURL},
		{"config.ollama.base_url", cfg.Ollama.BaseURL},
		{"config.webhook.url", cfg.Webhook.URL},
		{"config.notify.slack_webhook", cfg.Notify.SlackWebhook},
		{"config.notify.discord_webhook", cfg.Notify.DiscordWebhook},
		{"config.notify.custom_webhook", cfg.Notify.CustomWebhook},
	}
	for _, f := range fields {
		if f.value == "" {
			continue
		}
		u, err := url.ParseRequestURI(f.value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			add(Finding{
				Severity: SeverityError,
				Field:    f.field,
				Message:  fmt.Sprintf("malformed URL %q: must be http:// or https://", f.value),
			})
		}
	}
}

func checkBudgetValues(cfg *config.Config, add func(Finding)) {
	if cfg.Budget.MonthlyUSD < 0 {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.budget.monthly_usd",
			Message:  fmt.Sprintf("monthly_usd is negative (%.4f) — must be 0 (unlimited) or positive", cfg.Budget.MonthlyUSD),
		})
	}
	if cfg.Budget.DailyUSDLimit < 0 {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.budget.daily_usd_limit",
			Message:  fmt.Sprintf("daily_usd_limit is negative (%.4f) — must be 0 (unlimited) or positive", cfg.Budget.DailyUSDLimit),
		})
	}
	if cfg.Budget.DailyTokenLimit < 0 {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.budget.daily_token_limit",
			Message:  fmt.Sprintf("daily_token_limit is negative (%d) — must be 0 (unlimited) or positive", cfg.Budget.DailyTokenLimit),
		})
	}
	if cfg.Budget.AlertThresholdPct < config.AlertThresholdMin || cfg.Budget.AlertThresholdPct > config.AlertThresholdMax {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.budget.alert_threshold_pct",
			Message:  fmt.Sprintf("alert_threshold_pct is %d — expected %d–%d (percent)", cfg.Budget.AlertThresholdPct, config.AlertThresholdMin, config.AlertThresholdMax),
		})
	}
	if cfg.Budget.GlobalUSDPct < 0 || cfg.Budget.GlobalUSDPct > 100 {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.budget.global_usd_pct",
			Message:  fmt.Sprintf("global_usd_pct is %.4f — expected 0–100 (percent)", cfg.Budget.GlobalUSDPct),
		})
	}
	if cfg.Budget.GlobalTokenPct < 0 || cfg.Budget.GlobalTokenPct > 100 {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.budget.global_token_pct",
			Message:  fmt.Sprintf("global_token_pct is %.4f — expected 0–100 (percent)", cfg.Budget.GlobalTokenPct),
		})
	}
}

// checkNumericBounds validates user-supplied numeric knobs that, if set
// pathologically, would cause runtime damage (goroutine fan-out, broken
// rate limiting). These mirror config.ValidateNumeric so the validator and
// the live-config gate stay in lockstep.
func checkNumericBounds(cfg *config.Config, add func(Finding)) {
	// max_parallel: zero is "not set" (use runtime default); non-zero must be
	// inside [MaxParallelLower, MaxParallelUpper]. Anything else is a bomb.
	if cfg.MaxParallel != 0 && (cfg.MaxParallel < config.MaxParallelLower || cfg.MaxParallel > config.MaxParallelUpper) {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.max_parallel",
			Message:  fmt.Sprintf("max_parallel is %d — must be 0 (default) or between %d and %d to avoid spawning unbounded goroutines", cfg.MaxParallel, config.MaxParallelLower, config.MaxParallelUpper),
		})
	}
	// The free-space floor (Task 20381): 0 is "off", anything else must lie in
	// the band. Load would put an out-of-range value back to the default, so
	// this is the only place the operator's own text is judged.
	if v := cfg.Orchestrator.MinFreeDiskMB; v != nil && !config.ValidMinFreeDiskMB(*v) {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.orchestrator.min_free_disk_mb",
			Message: fmt.Sprintf("min_free_disk_mb is %d — must be 0 (off) or between %d and %d MB; until it is, runs use the default %d MB",
				*v, config.MinFreeDiskMBLower, config.MinFreeDiskMBUpper, config.MinFreeDiskMBDefault),
		})
	}
	// Rate limiter: zero = use HTTP server default; non-zero must be sane.
	if cfg.RateLimit.RequestsPerSecond < 0 || (cfg.RateLimit.RequestsPerSecond > 0 && cfg.RateLimit.RequestsPerSecond < config.RateLimitRPSLower) {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.rate_limit.requests_per_second",
			Message:  fmt.Sprintf("requests_per_second is %.4f — must be 0 (default) or >= %.0f", cfg.RateLimit.RequestsPerSecond, config.RateLimitRPSLower),
		})
	}
	if cfg.RateLimit.Burst < 0 || (cfg.RateLimit.Burst > 0 && cfg.RateLimit.Burst < config.RateLimitBurstLower) {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.rate_limit.burst",
			Message:  fmt.Sprintf("burst is %d — must be 0 (default) or >= %d", cfg.RateLimit.Burst, config.RateLimitBurstLower),
		})
	}
	// Claude Code subscription caps are percentages.
	for _, p := range []struct {
		field string
		val   float64
	}{
		{"config.claudecode.max_weekly_pct", cfg.ClaudeCode.MaxWeeklyPct},
		{"config.claudecode.max_five_hour_pct", cfg.ClaudeCode.MaxFiveHourPct},
		{"config.claudecode.max_weekly_opus_pct", cfg.ClaudeCode.MaxWeeklyOpusPct},
		{"config.claudecode.max_weekly_sonnet_pct", cfg.ClaudeCode.MaxWeeklySonnetPct},
	} {
		if p.val < 0 || p.val > 100 {
			add(Finding{
				Severity: SeverityError,
				Field:    p.field,
				Message:  fmt.Sprintf("value %.4f outside 0–100 (percent)", p.val),
			})
		}
	}
}

// checkExecutors runs the strict executor validator, the same one `cloop
// config set` rejects a bad value with.
//
// Until this existed the executor section had two of its three entry points
// uncovered: `config set` validated it, Load only clamped it, and this command
// — the one an operator runs precisely to ask "is my config good?" — never
// looked at it at all. A hand-edited container runtime, Kubernetes namespace
// or egress filter could therefore be reported clean here and refused by the
// driver at the first dispatch.
//
// rawCfg rather than the loaded config on purpose: Load's clamp repairs some
// of these in place, and a validator that inspected the repaired value would
// report the file as healthy while the operator's actual text stayed wrong.
//
// ValidateExecutors reports the first problem rather than all of them, which
// matches what `cloop config set` prints for the same input; a second opinion
// here would be a second place for the two to disagree.
func checkExecutors(cfg *config.Config, add func(Finding)) {
	if err := config.ValidateExecutors(cfg.Executors); err != nil {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.executors",
			Message:  err.Error(),
		})
	}
}

// checkAuditCheckpoints runs the strict audit.checkpoints validator `cloop
// config set` uses, against what the file says rather than what Load kept.
func checkAuditCheckpoints(cfg *config.Config, add func(Finding)) {
	if err := config.ValidateAuditCheckpoints(cfg.Audit.Checkpoints); err != nil {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.audit.checkpoints",
			Message:  err.Error(),
		})
	}
}

// checkAuditForward runs the strict audit.forward validator `cloop config set`
// uses, against what the file says rather than what Load kept.
func checkAuditForward(cfg *config.Config, add func(Finding)) {
	if err := config.ValidateAuditForward(cfg.Audit.Forward); err != nil {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.audit.forward",
			Message:  err.Error(),
		})
	}
}

// checkNotifications runs the strict notifications validator `cloop config
// set` uses, against what the file says rather than what Load kept (Task
// 20427).
func checkNotifications(cfg *config.Config, add func(Finding)) {
	if err := config.ValidateNotifications(cfg.Notifications); err != nil {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.notifications",
			Message:  err.Error(),
		})
	}
}

// checkEmbeddings runs the strict knowledge.embeddings validator against what
// the file says rather than what Load kept, which switches a refused section
// off (Task 20471).
func checkEmbeddings(cfg *config.Config, add func(Finding)) {
	if err := config.ValidateEmbeddings(cfg.Knowledge.Embeddings); err != nil {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.knowledge.embeddings",
			Message:  err.Error() + " — the hub runs with embeddings off until it loads",
		})
	}
}

// checkSecrets runs the validator `cloop ui` refuses to start on, for the
// secrets section — the KMS the sealing keys are held by (Task 20433). Load
// keeps the section as written, so this is where a mistake shows before a
// restart does.
func checkSecrets(cfg *config.Config, add func(Finding)) {
	if err := config.ValidateSecrets(cfg.Secrets); err != nil {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.secrets",
			Message:  err.Error() + " — `cloop ui` refuses to start on it",
		})
	}
}

// checkRequirements runs the strict requirements-gate validator `cloop config
// set` uses, against what the file says: Load drops a mode it does not know
// (so the project's own setting stands), and says so only as a warning (Task
// 20461).
func checkRequirements(cfg *config.Config, add func(Finding)) {
	if err := config.ValidateRequirements(cfg.Requirements); err != nil {
		add(Finding{
			Severity: SeverityError,
			Field:    "config.requirements.gate",
			Message:  err.Error() + " — it declares nothing until fixed, and the project's own setting stands",
		})
	}
}

func checkHookScripts(cfg *config.Config, add func(Finding)) {
	hooks := []struct {
		field string
		cmd   string
	}{
		{"config.hooks.pre_task", cfg.Hooks.PreTask},
		{"config.hooks.post_task", cfg.Hooks.PostTask},
		{"config.hooks.pre_plan", cfg.Hooks.PrePlan},
		{"config.hooks.post_plan", cfg.Hooks.PostPlan},
	}
	for _, h := range hooks {
		if h.cmd == "" {
			continue
		}
		parts := strings.Fields(h.cmd)
		if len(parts) == 0 {
			continue
		}
		script := parts[0]

		if !strings.Contains(script, "/") {
			// System command — check PATH
			if _, err := exec.LookPath(script); err != nil {
				add(Finding{
					Severity: SeverityWarn,
					Field:    h.field,
					Message:  fmt.Sprintf("hook command %q not found in PATH", script),
				})
			}
			continue
		}

		// Absolute or relative file path
		info, err := os.Stat(script)
		if err != nil {
			add(Finding{
				Severity: SeverityError,
				Field:    h.field,
				Message:  fmt.Sprintf("hook script %q does not exist", script),
			})
			continue
		}
		if info.Mode()&0o111 == 0 {
			add(Finding{
				Severity: SeverityError,
				Field:    h.field,
				Message:  fmt.Sprintf("hook script %q is not executable — run: chmod +x %s", script, script),
			})
		}
	}
}

func checkNotifyURLReachability(ctx context.Context, cfg *config.Config, add func(Finding)) {
	type entry struct {
		field string
		url   string
	}
	urls := []entry{
		{"config.webhook.url", cfg.Webhook.URL},
		{"config.notify.slack_webhook", cfg.Notify.SlackWebhook},
		{"config.notify.discord_webhook", cfg.Notify.DiscordWebhook},
		{"config.notify.custom_webhook", cfg.Notify.CustomWebhook},
	}
	client := &http.Client{Timeout: 8 * time.Second}
	for _, e := range urls {
		if e.url == "" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, e.url, nil)
		if err != nil {
			add(Finding{Severity: SeverityError, Field: e.field, Message: fmt.Sprintf("probe failed — cannot build request: %v", err)})
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			add(Finding{Severity: SeverityWarn, Field: e.field, Message: fmt.Sprintf("probe failed — unreachable: %v", err)})
			continue
		}
		resp.Body.Close()
		if resp.StatusCode >= 500 {
			add(Finding{Severity: SeverityWarn, Field: e.field, Message: fmt.Sprintf("probe returned HTTP %d — endpoint may be down", resp.StatusCode)})
		} else {
			add(Finding{Severity: SeverityInfo, Field: e.field, Message: fmt.Sprintf("probe OK (HTTP %d)", resp.StatusCode)})
		}
	}
}

// knownProviderList names registeredProviders, sorted, so the list a finding
// shows cannot drift from the set it is checked against.
func knownProviderList() string {
	names := make([]string, 0, len(registeredProviders))
	for name := range registeredProviders {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}
