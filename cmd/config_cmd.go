package cmd

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/configdiff"
	"github.com/blechschmidt/cloop/pkg/executor/container"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/provision"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Manage cloop configuration",
	Long: `Manage cloop configuration stored in .cloop/config.yaml.

Examples:
  cloop config show                          # show current config
  cloop config set provider anthropic        # set default provider
  cloop config set anthropic.api_key sk-...  # set Anthropic API key
  cloop config set anthropic.model claude-opus-4-6
  cloop config set openai.api_key sk-...
  cloop config set openai.base_url http://localhost:8080/v1
  cloop config set provider openrouter
  cloop config set openrouter.api_key sk-or-v1-...
  cloop config set openrouter.model anthropic/claude-opus-5.5
  cloop config set openrouter.models openai/gpt-5,google/gemini-2.5-pro
  cloop config set openrouter.provider_prefs.data_collection deny
  cloop config set ollama.base_url http://localhost:11434
  cloop config set ollama.model llama3.2
  cloop config set notify.slack_webhook https://hooks.slack.com/services/...
  cloop config set notify.discord_webhook https://discord.com/api/webhooks/...
  cloop config set tracing.enabled true
  cloop config set tracing.endpoint http://localhost:4318
  cloop config set tracing.service_name my-project`,
}

var configShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show current configuration",
	RunE: func(cmd *cobra.Command, args []string) error {
		workdir, _ := os.Getwd()
		cfg, err := config.Load(workdir)
		if err != nil {
			return err
		}

		// Mask API keys for display
		displayCfg := *cfg
		if displayCfg.Anthropic.APIKey != "" {
			displayCfg.Anthropic.APIKey = maskSecret(displayCfg.Anthropic.APIKey)
		}
		if displayCfg.OpenAI.APIKey != "" {
			displayCfg.OpenAI.APIKey = maskSecret(displayCfg.OpenAI.APIKey)
		}
		if displayCfg.OpenRouter.APIKey != "" {
			displayCfg.OpenRouter.APIKey = maskSecret(displayCfg.OpenRouter.APIKey)
		}
		if displayCfg.GitHub.Token != "" {
			displayCfg.GitHub.Token = maskSecret(displayCfg.GitHub.Token)
		}
		if displayCfg.UI.OIDC.ClientSecret != "" {
			displayCfg.UI.OIDC.ClientSecret = maskSecret(displayCfg.UI.OIDC.ClientSecret)
		}
		if displayCfg.STT.GroqAPIKey != "" {
			displayCfg.STT.GroqAPIKey = maskSecret(displayCfg.STT.GroqAPIKey)
		}

		data, err := yaml.Marshal(&displayCfg)
		if err != nil {
			return err
		}

		headerColor := color.New(color.FgCyan, color.Bold)
		headerColor.Printf("Configuration (%s)\n\n", config.ConfigPath(workdir))
		fmt.Printf("%s", string(data))
		return nil
	},
}

var configSetCmd = &cobra.Command{
	Use:   "set <key> <value>",
	Short: "Set a configuration value",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		key := strings.ToLower(args[0])
		value := args[1]
		workdir, _ := os.Getwd()

		cfg, err := config.Load(workdir)
		if err != nil {
			return err
		}

		if err := applyConfigKey(cfg, key, value); err != nil {
			return err
		}

		// Defence in depth: ensure the resulting config still passes the same
		// numeric bounds Load() would clamp. applyConfigKey already rejects
		// out-of-range values per-key, but a value imported earlier (or
		// hand-edited into config.yaml) could already be invalid; this catches
		// it before persistence.
		if err := cfg.ValidateNumeric(); err != nil {
			return fmt.Errorf("config validation failed: %w", err)
		}

		if err := config.Save(workdir, cfg); err != nil {
			return fmt.Errorf("saving config: %w", err)
		}

		color.Green("Config updated: %s = %s", key, displayValue(key, value))
		reportOIDCKeyRBAC(os.Stderr, key, cfg.UI.OIDC)
		return nil
	},
}

// reportOIDCKeyRBAC warns, after a ui.oidc key is set, when the block it leaves
// turns single sign-on on with no role policy (Task 20395) — the state `cloop
// ui` warns about at every start. Said here too, because this is the command
// that produces it: `ui.oidc.enabled true` on a block with only admin_emails.
func reportOIDCKeyRBAC(w io.Writer, key string, oc config.OIDCConfig) {
	if !strings.HasPrefix(key, "ui.oidc.") || !oc.Enabled {
		return
	}
	if enforced, err := oc.RBACEnforced(); err != nil || enforced {
		return
	}
	warnRBACOff(w, oc)
	if err := oc.RequireRBACRefusal(); err != nil {
		color.New(color.FgRed).Fprintln(w, "  ui.oidc.require_rbac is set, so `cloop ui` will refuse to start until a policy is written.")
	}
}

func applyConfigKey(cfg *config.Config, key, value string) error {
	switch key {
	case "provider":
		validProviders := map[string]bool{"anthropic": true, "openai": true, "openrouter": true, "ollama": true, "claudecode": true, "copilot": true, "mock": true}
		if !validProviders[value] {
			return fmt.Errorf("unknown provider %q — valid: anthropic, openai, openrouter, ollama, claudecode, copilot, mock", value)
		}
		cfg.Provider = value

	case "anthropic.api_key":
		cfg.Anthropic.APIKey = value
	case "anthropic.model":
		cfg.Anthropic.Model = value
	case "anthropic.base_url":
		cfg.Anthropic.BaseURL = value

	case "openai.api_key":
		cfg.OpenAI.APIKey = value
	case "openai.model":
		cfg.OpenAI.Model = value
	case "openai.base_url":
		cfg.OpenAI.BaseURL = value

	case "openrouter.api_key",
		"openrouter.model",
		"openrouter.base_url",
		"openrouter.models",
		"openrouter.referer",
		"openrouter.title",
		"openrouter.provider_prefs.order",
		"openrouter.provider_prefs.only",
		"openrouter.provider_prefs.ignore",
		"openrouter.provider_prefs.allow_fallbacks",
		"openrouter.provider_prefs.require_parameters",
		"openrouter.provider_prefs.data_collection",
		"openrouter.provider_prefs.zdr",
		"openrouter.provider_prefs.sort",
		"openrouter.provider_prefs.max_price.prompt",
		"openrouter.provider_prefs.max_price.completion":
		// The whole section is checked before anything is assigned, so a model
		// that is not a slug, or a base URL that would send the key over plain
		// http beyond this machine, is refused as it is typed rather than when
		// the provider refuses to start.
		next := cfg.OpenRouter
		if err := applyOpenRouterKey(&next, key, value); err != nil {
			return err
		}
		if err := config.ValidateOpenRouter(next); err != nil {
			return err
		}
		cfg.OpenRouter = next

	case "ollama.base_url":
		cfg.Ollama.BaseURL = value
	case "ollama.model":
		cfg.Ollama.Model = value

	case "claudecode.model":
		cfg.ClaudeCode.Model = value
	case "claudecode.effort":
		if !provider.ValidEffort(value) {
			return fmt.Errorf("invalid effort %q — valid: %s (or empty to clear)", value, strings.Join(provider.EffortLevels, ", "))
		}
		cfg.ClaudeCode.Effort = value

	case "copilot.model":
		cfg.Copilot.Model = value
	case "copilot.effort":
		if !provider.ValidEffort(value) {
			return fmt.Errorf("invalid effort %q — valid: %s (or empty to clear)", value, strings.Join(provider.EffortLevels, ", "))
		}
		cfg.Copilot.Effort = value

	// Speech-to-text for dictated tasks (Task 20238).
	case "stt.provider":
		if value != "" && value != "groq" && value != "whisper" {
			return fmt.Errorf("invalid stt provider %q — valid: groq, whisper (or empty to auto-select)", value)
		}
		cfg.STT.Provider = value
	case "stt.groq_api_key":
		cfg.STT.GroqAPIKey = value
	case "stt.model":
		cfg.STT.Model = value
	case "stt.endpoint":
		cfg.STT.Endpoint = value
	case "stt.language":
		cfg.STT.Language = value
	case "stt.whisper_model":
		cfg.STT.WhisperModel = value

	case "executors.allow_host_process":
		// Strict no-host-execution mode (Task 20160). Parsed strictly rather
		// than "anything that isn't true means false": a typo in a security
		// control must not silently pick the permissive side, and it must not
		// silently pick the restrictive side either — both are surprises an
		// operator should be told about at the point they typed it.
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true", "1", "yes", "on":
			cfg.Executors.SetHostProcessAllowed(true)
		case "false", "0", "no", "off":
			cfg.Executors.SetHostProcessAllowed(false)
		default:
			return fmt.Errorf("executors.allow_host_process must be true or false (got %q)", value)
		}

	case "executors.min_agent_build":
		// The fleet's minimum agent build (Task 20252). An empty value clears
		// the floor, which is the only way to lower one through this command —
		// and is why it is spelled explicitly rather than falling out of an
		// unparseable input. ValidateNumeric runs ValidateExecutors before the
		// save, so a version this hub cannot order is refused here rather than
		// written and then silently ignored by placement.
		cfg.Executors.MinAgentBuild = strings.TrimSpace(value)

	case "executors.isolation_evidence":
		// What placement does with an executor whose isolation claim was
		// never verified (Task 20439): warn (the default) or required.
		// ValidateNumeric runs ValidateExecutors before the save, so a word
		// this hub does not know is refused rather than read as warn. An
		// empty value clears it.
		cfg.Executors.IsolationEvidence = strings.TrimSpace(value)

	case "executors.failover.max_attempts":
		// The failover cap (Task 20391). Refused rather than clamped, like
		// every numeric key here; 0 means "never re-dispatch". An empty value
		// clears the key back to the default rather than parsing as 0, which
		// would turn failover off by accident.
		if strings.TrimSpace(value) == "" {
			cfg.Executors.Failover.MaxAttempts = nil
			break
		}
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("executors.failover.max_attempts: expected integer, got %q", value)
		}
		if !config.ValidFailoverMaxAttempts(n) {
			return config.FailoverMaxAttemptsError(n)
		}
		cfg.Executors.Failover.MaxAttempts = &n

	case "executors.remote.max_pinned_writeback_bytes", "executors.remote.max_pinned_writeback_total_bytes":
		// The memory budget for remote executors' returned work (Task 20399),
		// in bytes. Refused rather than clamped, like every numeric key here:
		// ValidateNumeric runs before the save. An empty value or 0 restores
		// the default.
		var n int64
		if v := strings.TrimSpace(value); v != "" {
			parsed, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return fmt.Errorf("%s: expected a byte count, got %q", key, value)
			}
			n = parsed
		}
		if !config.ValidPinnedWriteBackBytes(n) {
			return fmt.Errorf("%s must be 0 (the default) or between %d and %d bytes (got %d)",
				key, config.PinnedWriteBackBytesLower, config.PinnedWriteBackBytesUpper, n)
		}
		if key == "executors.remote.max_pinned_writeback_bytes" {
			cfg.Executors.Remote.MaxPinnedWriteBackBytes = n
		} else {
			cfg.Executors.Remote.MaxPinnedWriteBackTotalBytes = n
		}

	case "notify.slack_webhook":
		cfg.Notify.SlackWebhook = value
	case "notify.discord_webhook":
		cfg.Notify.DiscordWebhook = value

	case "webhook.url":
		cfg.Webhook.URL = value
	case "webhook.events":
		// Accept comma-separated list of event names
		if value == "" {
			cfg.Webhook.Events = nil
		} else {
			parts := strings.Split(value, ",")
			events := make([]string, 0, len(parts))
			for _, p := range parts {
				if e := strings.TrimSpace(p); e != "" {
					events = append(events, e)
				}
			}
			cfg.Webhook.Events = events
		}

	case "github.token":
		cfg.GitHub.Token = value
	case "github.repo":
		cfg.GitHub.Repo = value
	case "github.labels":
		if value == "" {
			cfg.GitHub.Labels = nil
		} else {
			parts := strings.Split(value, ",")
			labels := make([]string, 0, len(parts))
			for _, p := range parts {
				if l := strings.TrimSpace(p); l != "" {
					labels = append(labels, l)
				}
			}
			cfg.GitHub.Labels = labels
		}

	case "sync.remote":
		cfg.Sync.Remote = value
	case "sync.branch":
		cfg.Sync.Branch = value

	case "mock.responses_file":
		cfg.Mock.ResponsesFile = value
	case "mock.default":
		cfg.Mock.Default = value

	case "tracing.enabled":
		switch strings.ToLower(value) {
		case "true", "1", "yes", "on":
			cfg.Tracing.Enabled = true
		case "false", "0", "no", "off":
			cfg.Tracing.Enabled = false
		default:
			return fmt.Errorf("tracing.enabled: expected true/false, got %q", value)
		}
	case "tracing.endpoint":
		cfg.Tracing.Endpoint = value
	case "tracing.service_name":
		cfg.Tracing.ServiceName = value

	case "requirements.gate":
		// Requirement-gated completion (Task 20461). An empty value removes
		// the declaration: the project's own setting then stands alone.
		if strings.TrimSpace(value) == "" {
			cfg.Requirements.Gate = ""
			break
		}
		mode, err := config.NormalizeRequirementsGate(value)
		if err != nil {
			return err
		}
		cfg.Requirements.Gate = mode
	case "requirements.assess":
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true", "1", "yes", "on":
			v := true
			cfg.Requirements.Assess = &v
		case "false", "0", "no", "off":
			v := false
			cfg.Requirements.Assess = &v
		case "":
			cfg.Requirements.Assess = nil
		default:
			return fmt.Errorf("requirements.assess: expected true or false, got %q", value)
		}

	case "max_parallel":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("max_parallel: expected integer, got %q", value)
		}
		if n < config.MaxParallelLower || n > config.MaxParallelUpper {
			return fmt.Errorf("max_parallel must be between %d and %d (got %d) — use values in this range to bound the worker pool size", config.MaxParallelLower, config.MaxParallelUpper, n)
		}
		cfg.MaxParallel = n

	case "audit.checkpoints.interval":
		// How often the leader writes the audit head checkpoints (Task 20404).
		// Refused rather than clamped: ValidateNumeric runs
		// ValidateAuditCheckpoints before the save. Empty restores the default.
		cfg.Audit.Checkpoints.Interval = strings.TrimSpace(value)

	case "audit.checkpoints.file":
		// Where they are appended. Must be absolute and outside every .cloop/
		// directory; empty writes no file.
		cfg.Audit.Checkpoints.File = strings.TrimSpace(value)

	case "audit.checkpoints.stderr":
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true", "1", "yes", "on":
			on := true
			cfg.Audit.Checkpoints.Stderr = &on
		case "false", "0", "no", "off":
			off := false
			cfg.Audit.Checkpoints.Stderr = &off
		case "":
			cfg.Audit.Checkpoints.Stderr = nil
		default:
			return fmt.Errorf("audit.checkpoints.stderr must be true or false (got %q)", value)
		}

	case "orchestrator.min_free_disk_mb":
		// The free-space floor (Task 20381). Refused rather than clamped,
		// like every numeric key here: 0 turns the check off.
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("orchestrator.min_free_disk_mb: expected integer, got %q", value)
		}
		if !config.ValidMinFreeDiskMB(n) {
			return config.MinFreeDiskMBError(n)
		}
		cfg.Orchestrator.MinFreeDiskMB = &n

	case "rate_limit.requests_per_second":
		f, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return fmt.Errorf("rate_limit.requests_per_second: expected number, got %q", value)
		}
		if f < config.RateLimitRPSLower {
			return fmt.Errorf("rate_limit.requests_per_second must be >= %.0f (got %.4f)", config.RateLimitRPSLower, f)
		}
		cfg.RateLimit.RequestsPerSecond = f
	case "rate_limit.burst":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("rate_limit.burst: expected integer, got %q", value)
		}
		if n < config.RateLimitBurstLower {
			return fmt.Errorf("rate_limit.burst must be >= %d (got %d)", config.RateLimitBurstLower, n)
		}
		cfg.RateLimit.Burst = n

	case "budget.monthly_usd":
		f, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return fmt.Errorf("budget.monthly_usd: expected number, got %q", value)
		}
		if f < 0 {
			return fmt.Errorf("budget.monthly_usd must be >= 0 (got %.4f) — use 0 for no monthly cap", f)
		}
		cfg.Budget.MonthlyUSD = f
	case "budget.daily_usd_limit":
		f, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return fmt.Errorf("budget.daily_usd_limit: expected number, got %q", value)
		}
		if f < 0 {
			return fmt.Errorf("budget.daily_usd_limit must be >= 0 (got %.4f) — use 0 for no daily cap", f)
		}
		cfg.Budget.DailyUSDLimit = f
	case "budget.daily_token_limit":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("budget.daily_token_limit: expected integer, got %q", value)
		}
		if n < 0 {
			return fmt.Errorf("budget.daily_token_limit must be >= 0 (got %d) — use 0 for no daily token cap", n)
		}
		cfg.Budget.DailyTokenLimit = n
	case "budget.alert_threshold_pct":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("budget.alert_threshold_pct: expected integer, got %q", value)
		}
		if n < config.AlertThresholdMin || n > config.AlertThresholdMax {
			return fmt.Errorf("budget.alert_threshold_pct must be between %d and %d (got %d)", config.AlertThresholdMin, config.AlertThresholdMax, n)
		}
		cfg.Budget.AlertThresholdPct = n
	case "budget.global_usd_pct":
		f, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return fmt.Errorf("budget.global_usd_pct: expected number, got %q", value)
		}
		if f < 0 || f > 100 {
			return fmt.Errorf("budget.global_usd_pct must be between 0 and 100 (got %.4f)", f)
		}
		cfg.Budget.GlobalUSDPct = f
	case "budget.global_token_pct":
		f, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return fmt.Errorf("budget.global_token_pct: expected number, got %q", value)
		}
		if f < 0 || f > 100 {
			return fmt.Errorf("budget.global_token_pct must be between 0 and 100 (got %.4f)", f)
		}
		cfg.Budget.GlobalTokenPct = f

	case "ui.max_websocket_conns":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.max_websocket_conns: expected integer, got %q", value)
		}
		if n != 0 && (n < config.WebSocketConnsLower || n > config.WebSocketConnsUpper) {
			return fmt.Errorf("ui.max_websocket_conns must be between %d and %d (or 0 to use the default %d) (got %d)",
				config.WebSocketConnsLower, config.WebSocketConnsUpper, config.WebSocketConnsDefault, n)
		}
		cfg.UI.MaxWebSocketConns = n
	case "ui.max_websocket_conns_per_ip":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.max_websocket_conns_per_ip: expected integer, got %q", value)
		}
		if n != 0 && (n < config.WebSocketConnsPerIPLower || n > config.WebSocketConnsPerIPUpper) {
			return fmt.Errorf("ui.max_websocket_conns_per_ip must be between %d and %d (or 0 to use the default %d) (got %d)",
				config.WebSocketConnsPerIPLower, config.WebSocketConnsPerIPUpper, config.WebSocketConnsPerIPDefault, n)
		}
		cfg.UI.MaxWebSocketConnsPerIP = n

	case "ui.oidc.enabled":
		switch strings.ToLower(value) {
		case "true", "1", "yes", "on":
			cfg.UI.OIDC.Enabled = true
		case "false", "0", "no", "off":
			cfg.UI.OIDC.Enabled = false
		default:
			return fmt.Errorf("ui.oidc.enabled: expected true/false, got %q", value)
		}
	case "ui.oidc.issuer":
		cfg.UI.OIDC.Issuer = value
	case "ui.oidc.client_id":
		cfg.UI.OIDC.ClientID = value
	case "ui.oidc.client_secret":
		cfg.UI.OIDC.ClientSecret = value
	case "ui.oidc.redirect_url":
		cfg.UI.OIDC.RedirectURL = value
	case "ui.oidc.admin_emails":
		cfg.UI.OIDC.AdminEmails = splitCommaList(value)
	case "ui.oidc.session_ttl_hours":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.oidc.session_ttl_hours: expected integer, got %q", value)
		}
		if n != 0 && (n < config.OIDCSessionTTLHoursLower || n > config.OIDCSessionTTLHoursUpper) {
			return fmt.Errorf("ui.oidc.session_ttl_hours must be between %d and %d (or 0 to use the default %d) (got %d)",
				config.OIDCSessionTTLHoursLower, config.OIDCSessionTTLHoursUpper, config.OIDCSessionTTLHoursDefault, n)
		}
		cfg.UI.OIDC.SessionTTLHours = n
	case "ui.oidc.cookie_secure":
		switch value {
		case "", "auto", "always", "never":
			cfg.UI.OIDC.CookieSecure = value
		default:
			return fmt.Errorf("ui.oidc.cookie_secure must be auto, always, or never (got %q)", value)
		}

	// The rest of ui.oidc (Task 20308). These had no key, so the only way to
	// set them was to hand-edit config.yaml — on a hub whose whole point is
	// that its configuration is reviewable, and where `config set` is what a
	// provisioning script has. Role mappings stay out: they are a list of
	// five-field records, which is a shape a flat key=value setter cannot
	// express honestly. The Settings panel and the YAML file are the two ways
	// to write those.
	case "ui.oidc.scopes":
		cfg.UI.OIDC.Scopes = splitCommaList(value)
	case "ui.oidc.default_role":
		role := strings.ToLower(strings.TrimSpace(value))
		if role != "" && !authz.Role(role).Valid() {
			return fmt.Errorf("ui.oidc.default_role must be one of %s (or empty for %s) (got %q)",
				strings.Join(authzRoleNames(), ", "), authz.RoleNone, value)
		}
		cfg.UI.OIDC.DefaultRole = role
	case "ui.oidc.idle_timeout_hours":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.oidc.idle_timeout_hours: expected integer, got %q", value)
		}
		if n != 0 && (n < config.OIDCIdleTimeoutHoursLower || n > config.OIDCIdleTimeoutHoursUpper) {
			return fmt.Errorf("ui.oidc.idle_timeout_hours must be between %d and %d (or 0 to use the default %d) (got %d)",
				config.OIDCIdleTimeoutHoursLower, config.OIDCIdleTimeoutHoursUpper, config.OIDCIdleTimeoutHoursDefault, n)
		}
		cfg.UI.OIDC.IdleTimeoutHours = n
	case "ui.oidc.refresh_interval_minutes":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.oidc.refresh_interval_minutes: expected integer, got %q", value)
		}
		// -1 is not out of range, it is the documented "off" value: it turns
		// off IdP revalidation, and with it IdP-initiated revocation.
		if n != 0 && n != config.OIDCDisabledSentinel &&
			(n < config.OIDCRefreshIntervalMinutesLower || n > config.OIDCRefreshIntervalMinutesUpper) {
			return fmt.Errorf("ui.oidc.refresh_interval_minutes must be between %d and %d (0 for the default %d, %d to disable revalidation) (got %d)",
				config.OIDCRefreshIntervalMinutesLower, config.OIDCRefreshIntervalMinutesUpper,
				config.OIDCRefreshIntervalMinutesDefault, config.OIDCDisabledSentinel, n)
		}
		cfg.UI.OIDC.RefreshIntervalMinutes = n
	case "ui.oidc.max_claim_age_minutes":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.oidc.max_claim_age_minutes: expected integer, got %q", value)
		}
		if n != 0 && n != config.OIDCDisabledSentinel &&
			(n < config.OIDCMaxClaimAgeMinutesLower || n > config.OIDCMaxClaimAgeMinutesUpper) {
			return fmt.Errorf("ui.oidc.max_claim_age_minutes must be between %d and %d (0 for the default %d, %d to disable the freshness gate) (got %d)",
				config.OIDCMaxClaimAgeMinutesLower, config.OIDCMaxClaimAgeMinutesUpper,
				config.OIDCMaxClaimAgeMinutesDefault, config.OIDCDisabledSentinel, n)
		}
		cfg.UI.OIDC.MaxClaimAgeMinutes = n
	case "ui.oidc.device_login":
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true", "1", "yes", "on":
			v := true
			cfg.UI.OIDC.DeviceLogin = &v
		case "false", "0", "no", "off":
			v := false
			cfg.UI.OIDC.DeviceLogin = &v
		default:
			return fmt.Errorf("ui.oidc.device_login must be true or false (got %q)", value)
		}
	case "ui.oidc.cli_session_ttl_hours", "ui.oidc.cli_idle_timeout_hours":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("%s: expected integer, got %q", key, value)
		}
		// The ceiling is the browser session's own clock, which the
		// effective value is held down to; the hard bounds here are the ones
		// the browser's keys take.
		if n != 0 && (n < config.OIDCSessionTTLHoursLower || n > config.OIDCSessionTTLHoursUpper) {
			return fmt.Errorf("%s must be between %d and %d (or 0 to match the browser session's) (got %d)",
				key, config.OIDCSessionTTLHoursLower, config.OIDCSessionTTLHoursUpper, n)
		}
		if key == "ui.oidc.cli_session_ttl_hours" {
			cfg.UI.OIDC.CLISessionTTLHours = n
		} else {
			cfg.UI.OIDC.CLIIdleTimeoutHours = n
		}
	case "ui.oidc.device_approval_max_age_minutes":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.oidc.device_approval_max_age_minutes: expected integer, got %q", value)
		}
		if n != 0 && n != config.OIDCDisabledSentinel &&
			(n < config.OIDCDeviceApprovalMaxAgeMinutesLower || n > config.OIDCDeviceApprovalMaxAgeMinutesUpper) {
			return fmt.Errorf("ui.oidc.device_approval_max_age_minutes must be between %d and %d (0 for the default %d, %d never to ask for a fresh sign-in) (got %d)",
				config.OIDCDeviceApprovalMaxAgeMinutesLower, config.OIDCDeviceApprovalMaxAgeMinutesUpper,
				config.OIDCDeviceApprovalMaxAgeMinutesDefault, config.OIDCDisabledSentinel, n)
		}
		cfg.UI.OIDC.DeviceApprovalMaxAgeMinutes = n
	case "ui.oidc.sudo_max_age_minutes":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.oidc.sudo_max_age_minutes: expected integer, got %q", value)
		}
		if err := config.ValidSudoMaxAgeMinutes(n); err != nil {
			return err
		}
		cfg.UI.OIDC.SudoMaxAgeMinutes = n
	case "ui.oidc.clock_skew_seconds":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.oidc.clock_skew_seconds: expected integer, got %q", value)
		}
		if n != 0 && n != config.OIDCDisabledSentinel &&
			(n < 0 || n > config.OIDCClockSkewSecondsUpper) {
			return fmt.Errorf("ui.oidc.clock_skew_seconds must be between 0 and %d (0 for the default %d, %d for no leeway) (got %d)",
				config.OIDCClockSkewSecondsUpper, config.OIDCClockSkewSecondsDefault, config.OIDCDisabledSentinel, n)
		}
		cfg.UI.OIDC.ClockSkewSeconds = n
	case "ui.oidc.require_idp":
		switch strings.ToLower(value) {
		case "true", "1", "yes", "on":
			cfg.UI.OIDC.RequireIdP = true
		case "false", "0", "no", "off":
			cfg.UI.OIDC.RequireIdP = false
		default:
			return fmt.Errorf("ui.oidc.require_idp: expected true/false, got %q", value)
		}
	case "ui.oidc.require_rbac":
		switch strings.ToLower(value) {
		case "true", "1", "yes", "on":
			cfg.UI.OIDC.RequireRBAC = true
		case "false", "0", "no", "off":
			cfg.UI.OIDC.RequireRBAC = false
		default:
			return fmt.Errorf("ui.oidc.require_rbac: expected true/false, got %q", value)
		}
	// SCIM provisioning (Task 20415). The match claim is checked by the
	// function `cloop ui` refuses to start on, so the two cannot disagree.
	case "ui.oidc.scim.match_claim":
		claim, err := provision.ParseMatchClaim(value)
		if err != nil {
			return err
		}
		cfg.UI.OIDC.SCIM.MatchClaim = string(claim)
	case "ui.oidc.scim.offboard_after_days":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.oidc.scim.offboard_after_days: expected integer, got %q", value)
		}
		if n < 0 || n > config.SCIMOffboardAfterDaysUpper {
			return fmt.Errorf("ui.oidc.scim.offboard_after_days must be between 0 (never) and %d (got %d)",
				config.SCIMOffboardAfterDaysUpper, n)
		}
		cfg.UI.OIDC.SCIM.OffboardAfterDays = n
	case "ui.oidc.scim.rate_limit_per_minute":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("ui.oidc.scim.rate_limit_per_minute: expected integer, got %q", value)
		}
		if n != 0 && (n < config.SCIMRateLimitPerMinuteLower || n > config.SCIMRateLimitPerMinuteUpper) {
			return fmt.Errorf("ui.oidc.scim.rate_limit_per_minute must be between %d and %d (0 for the default %d) (got %d)",
				config.SCIMRateLimitPerMinuteLower, config.SCIMRateLimitPerMinuteUpper, config.SCIMRateLimitDefault, n)
		}
		cfg.UI.OIDC.SCIM.RateLimitPerMinute = n

	// Container executor (Task 20157). Each case assigns into a copy that is
	// validated as a whole before being committed, because these fields
	// constrain each other — allow_hosts is only meaningful with a network,
	// and a memory floor depends on the parsed unit. Validating the field in
	// isolation would accept combinations the driver then rejects at run
	// time, which is exactly the "config said yes, runtime says no" gap this
	// command exists to close.
	case "executors.container.enabled",
		"executors.container.id",
		"executors.container.runtime",
		"executors.container.oci_runtime",
		"executors.container.image",
		"executors.container.cpus",
		"executors.container.memory",
		"executors.container.pids_limit",
		"executors.container.network",
		"executors.container.allow_hosts",
		"executors.container.extra_args",
		"executors.container.selinux_label":
		next := cfg.Executors.Container
		if err := applyContainerExecutorKey(&next, key, value); err != nil {
			return err
		}
		if err := config.ValidateContainerExecutor(next); err != nil {
			return err
		}
		cfg.Executors.Container = next

	default:
		return fmt.Errorf("unknown config key %q\n\nValid keys:\n  provider\n  anthropic.api_key, anthropic.model, anthropic.base_url\n  openai.api_key, openai.model, openai.base_url\n  openrouter.api_key, openrouter.model, openrouter.base_url, openrouter.models\n  openrouter.referer, openrouter.title\n  openrouter.provider_prefs.order, openrouter.provider_prefs.only, openrouter.provider_prefs.ignore\n  openrouter.provider_prefs.allow_fallbacks, openrouter.provider_prefs.require_parameters\n  openrouter.provider_prefs.data_collection, openrouter.provider_prefs.zdr, openrouter.provider_prefs.sort\n  openrouter.provider_prefs.max_price.prompt, openrouter.provider_prefs.max_price.completion\n  ollama.base_url, ollama.model\n  claudecode.model, claudecode.effort\n  copilot.model, copilot.effort\n  mock.responses_file, mock.default\n  webhook.url, webhook.events\n  notify.slack_webhook, notify.discord_webhook\n  github.token, github.repo, github.labels\n  sync.remote, sync.branch\n  tracing.enabled, tracing.endpoint, tracing.service_name\n  max_parallel\n  orchestrator.min_free_disk_mb\n  requirements.gate, requirements.assess\n  audit.checkpoints.interval, audit.checkpoints.file, audit.checkpoints.stderr\n  rate_limit.requests_per_second, rate_limit.burst\n  budget.monthly_usd, budget.daily_usd_limit, budget.daily_token_limit\n  budget.alert_threshold_pct, budget.global_usd_pct, budget.global_token_pct\n  ui.max_websocket_conns, ui.max_websocket_conns_per_ip\n  ui.oidc.enabled, ui.oidc.issuer, ui.oidc.client_id, ui.oidc.client_secret\n  ui.oidc.redirect_url, ui.oidc.admin_emails, ui.oidc.session_ttl_hours, ui.oidc.cookie_secure\n  executors.allow_host_process, executors.min_agent_build, executors.isolation_evidence\n  executors.failover.max_attempts\n  executors.remote.max_pinned_writeback_bytes, executors.remote.max_pinned_writeback_total_bytes\n  executors.container.enabled, executors.container.id, executors.container.runtime\n  executors.container.oci_runtime, executors.container.image, executors.container.cpus\n  executors.container.memory\n  executors.container.pids_limit, executors.container.network, executors.container.allow_hosts\n  executors.container.extra_args, executors.container.selinux_label", key)
	}
	return nil
}

// applyOpenRouterKey assigns one openrouter.* key into o. Parsing only: the
// caller validates the resulting section as a whole.
//
// The list keys take a comma-separated value, as github.labels does, and the
// true/false and price keys an empty value that clears them, so a preference
// can be removed again without editing the file.
func applyOpenRouterKey(o *config.OpenRouterConfig, key, value string) error {
	list := func(v string) []string {
		var out []string
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	}
	optionalBool := func() (*bool, error) {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "":
			return nil, nil
		case "true", "1", "yes", "on":
			b := true
			return &b, nil
		case "false", "0", "no", "off":
			b := false
			return &b, nil
		}
		return nil, fmt.Errorf("%s must be true or false, or empty to clear it (got %q)", key, value)
	}
	price := func() (*float64, error) {
		v := strings.TrimSpace(value)
		if v == "" {
			return nil, nil
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, fmt.Errorf("%s: expected US dollars per million tokens, got %q", key, value)
		}
		return &f, nil
	}
	prefs := &o.ProviderPrefs
	switch key {
	case "openrouter.api_key":
		o.APIKey = strings.TrimSpace(value)
	case "openrouter.model":
		o.Model = strings.TrimSpace(value)
	case "openrouter.base_url":
		o.BaseURL = strings.TrimSpace(value)
	case "openrouter.models":
		o.Models = list(value)
	case "openrouter.referer":
		o.Referer = strings.TrimSpace(value)
	case "openrouter.title":
		o.Title = strings.TrimSpace(value)
	case "openrouter.provider_prefs.order":
		prefs.Order = list(value)
	case "openrouter.provider_prefs.only":
		prefs.Only = list(value)
	case "openrouter.provider_prefs.ignore":
		prefs.Ignore = list(value)
	case "openrouter.provider_prefs.data_collection":
		prefs.DataCollection = strings.ToLower(strings.TrimSpace(value))
	case "openrouter.provider_prefs.sort":
		prefs.Sort = strings.ToLower(strings.TrimSpace(value))
	case "openrouter.provider_prefs.allow_fallbacks", "openrouter.provider_prefs.require_parameters",
		"openrouter.provider_prefs.zdr":
		b, err := optionalBool()
		if err != nil {
			return err
		}
		switch key {
		case "openrouter.provider_prefs.allow_fallbacks":
			prefs.AllowFallbacks = b
		case "openrouter.provider_prefs.require_parameters":
			prefs.RequireParameters = b
		default:
			prefs.ZDR = b
		}
	case "openrouter.provider_prefs.max_price.prompt", "openrouter.provider_prefs.max_price.completion":
		f, err := price()
		if err != nil {
			return err
		}
		mp := provider.OpenRouterMaxPrice{}
		if prefs.MaxPrice != nil {
			mp = *prefs.MaxPrice
		}
		if key == "openrouter.provider_prefs.max_price.prompt" {
			mp.Prompt = f
		} else {
			mp.Completion = f
		}
		prefs.MaxPrice = &mp
		if mp.Prompt == nil && mp.Completion == nil {
			prefs.MaxPrice = nil
		}
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
	return nil
}

// applyContainerExecutorKey assigns one executors.container.* key into c.
// Parsing only — the cross-field validation happens in the caller against the
// resulting struct.
//
// The list-valued keys (allow_hosts, extra_args) take a comma-separated
// value, matching github.labels and webhook.events. An empty value clears the
// list, which is how an operator removes a setting without hand-editing YAML.
func applyContainerExecutorKey(c *config.ContainerExecutorConfig, key, value string) error {
	parseList := func(v string) []string {
		v = strings.TrimSpace(v)
		if v == "" {
			return nil
		}
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				out = append(out, t)
			}
		}
		return out
	}

	switch key {
	case "executors.container.enabled":
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true", "1", "yes", "on":
			c.Enabled = true
		case "false", "0", "no", "off":
			c.Enabled = false
		default:
			return fmt.Errorf("executors.container.enabled must be true or false (got %q)", value)
		}
	case "executors.container.id":
		c.ID = strings.TrimSpace(value)
	case "executors.container.runtime":
		c.Runtime = strings.TrimSpace(value)
	case "executors.container.oci_runtime":
		// The OCI runtime `--runtime` resolves against (kata, runsc), as
		// distinct from .runtime above, which selects the engine CLI (docker,
		// podman). Adjacent names for unrelated things, so the error paths
		// below name which one they mean.
		//
		// Validated here rather than left to the clamp in ValidateExecutors,
		// because that one *disables the executor* on a bad value: an operator
		// who mistypes a runtime should be told at the point of typing, not
		// discover at the next hub start that their container executor is gone.
		if err := container.ValidateOCIRuntime(strings.TrimSpace(value)); err != nil {
			return fmt.Errorf("executors.container.oci_runtime: %w", err)
		}
		c.OCIRuntime = strings.TrimSpace(value)
	case "executors.container.image":
		c.Image = strings.TrimSpace(value)
	case "executors.container.cpus":
		if strings.TrimSpace(value) == "" {
			c.CPUs = 0
			return nil
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			return fmt.Errorf("executors.container.cpus must be a number such as 1.5 (got %q)", value)
		}
		c.CPUs = f
	case "executors.container.memory":
		// Parsed here too so a bad unit is reported as a memory problem
		// rather than as the downstream constraint it would otherwise trip.
		if _, err := config.ParseMemoryMB(value); err != nil {
			return fmt.Errorf("executors.container.%w", err)
		}
		c.Memory = strings.TrimSpace(value)
	case "executors.container.pids_limit":
		if strings.TrimSpace(value) == "" {
			c.PIDsLimit = 0
			return nil
		}
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("executors.container.pids_limit must be an integer (got %q)", value)
		}
		c.PIDsLimit = n
	case "executors.container.network":
		c.Network = strings.TrimSpace(value)
	case "executors.container.allow_hosts":
		c.AllowHosts = parseList(value)
	case "executors.container.extra_args":
		c.ExtraArgs = parseList(value)
	case "executors.container.selinux_label":
		c.SELinuxLabel = strings.TrimSpace(value)
	default:
		return fmt.Errorf("unhandled container executor key %q", key)
	}
	return nil
}

func maskSecret(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + strings.Repeat("*", len(s)-8) + s[len(s)-4:]
}

func displayValue(key, value string) string {
	if strings.Contains(key, "api_key") || strings.Contains(key, "client_secret") || key == "github.token" {
		return maskSecret(value)
	}
	return value
}

// configDiffCmd compares the canonical YAML against the SQLite mirror so the
// operator can see exactly what's drifted before deciding which way to sync.
//
// Exit codes:
//
//	0 — sources are in sync (no drift).
//	1 — drift detected (or unexpected error). See stderr/stdout for details.
//
// We return a non-zero exit specifically on drift so this command can be
// used in CI / pre-commit hooks to fail-fast when an operator forgot to
// commit a `cloop config set` change.
var configDiffCmd = &cobra.Command{
	Use:   "diff",
	Short: "Compare .cloop/config.yaml against the SQLite-mirrored copy",
	Long: `Show key-by-key differences between the canonical .cloop/config.yaml file
and the copy stored in .cloop/state.db (written by every 'cloop config set'
or programmatic config.Save). Drift here means a tool reading from one store
will see different values than a tool reading from the other.

Exit code is 0 when the two are in sync, 1 otherwise — suitable for CI gates.

To resolve drift, run 'cloop config sync' (default --from-yaml) or
'cloop config sync --from-db' to recover a missing or corrupted YAML.

Sensitive values (api keys, tokens, webhook secrets) are masked in the output.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		// This is not a CLI-usage error class — silence Cobra's auto-help
		// dump on returned errors (matches the convention from Task 20076).
		cmd.SilenceUsage = true

		workdir, _ := os.Getwd()
		rep, err := configdiff.Compute(workdir)
		if err != nil {
			return err
		}
		fmt.Print(configdiff.Render(rep))
		if rep.HasDrift() {
			exitProcess(1)
		}
		return nil
	},
}

// authzRoleNames lists the role names a config key may be set to, for the
// error message when it is set to something else. Derived from authz.AllRoles
// rather than written out, so a role added to the ladder appears here without
// anybody remembering to update a string.
func authzRoleNames() []string {
	names := make([]string, 0, len(authz.AllRoles))
	for _, r := range authz.AllRoles {
		names = append(names, string(r))
	}
	return names
}

// configSyncCmd resolves drift by overwriting one source with the other.
// Default direction is from-yaml because YAML is the canonical, human-edited
// source — Load() already prefers it, so making the SQLite mirror agree is
// the natural recovery path.
var configSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Resolve drift between .cloop/config.yaml and the SQLite mirror",
	Long: `Resolve config drift by copying one source over the other.

By default, --from-yaml is used: the YAML file is the canonical store and
the SQLite mirror is rebuilt from it. Pass --from-db to recover the YAML
from the SQLite copy — useful when config.yaml has been accidentally
deleted or truncated.

Either direction passes the rehydrated config through validateAndClamp
before the destination store is rewritten, so a corrupt source can never
propagate silently.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true

		fromYAML, _ := cmd.Flags().GetBool("from-yaml")
		fromDB, _ := cmd.Flags().GetBool("from-db")
		if fromYAML && fromDB {
			return fmt.Errorf("--from-yaml and --from-db are mutually exclusive")
		}
		dir := configdiff.FromYAML
		if fromDB {
			dir = configdiff.FromDB
		}

		workdir, _ := os.Getwd()
		if err := configdiff.Sync(workdir, dir); err != nil {
			return err
		}

		// Re-compute and report the post-sync state so the user can confirm
		// the drift is gone. This costs one extra SQLite read but it's
		// cheap and the operator-facing reassurance is worth it.
		rep, err := configdiff.Compute(workdir)
		if err != nil {
			color.Yellow("Sync succeeded but post-check failed: %v", err)
			return nil
		}
		if rep.HasDrift() {
			color.Yellow("Sync ran but residual drift remains:")
			fmt.Print(configdiff.Render(rep))
			return nil
		}
		color.Green("Config is now in sync (%s).", dir)
		return nil
	},
}

func init() {
	configCmd.AddCommand(configShowCmd)
	configCmd.AddCommand(configSetCmd)
	configCmd.AddCommand(configDiffCmd)
	configCmd.AddCommand(configSyncCmd)

	configSyncCmd.Flags().Bool("from-yaml", false, "overwrite SQLite mirror from .cloop/config.yaml (default)")
	configSyncCmd.Flags().Bool("from-db", false, "overwrite .cloop/config.yaml from SQLite mirror")

	rootCmd.AddCommand(configCmd)
}
