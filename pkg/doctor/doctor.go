// Package doctor implements environment and configuration health checks for cloop.
package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/configdiff"
	"github.com/blechschmidt/cloop/pkg/configvalidate"
	"github.com/blechschmidt/cloop/pkg/dbverify"
	"github.com/blechschmidt/cloop/pkg/diskusage"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/provider/copilot"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Level indicates the severity of a diagnostic result.
type Level int

const (
	Pass Level = iota
	Warn
	Fail
)

func (l Level) String() string {
	switch l {
	case Pass:
		return "PASS"
	case Warn:
		return "WARN"
	case Fail:
		return "FAIL"
	default:
		return "UNKN"
	}
}

// Result is a single diagnostic check result.
type Result struct {
	Name    string
	Level   Level
	Message string
	Fix     string // optional hint for fixing the issue
}

// Report contains all diagnostic results.
type Report struct {
	Results []Result
}

// Counts returns pass, warn, fail counts.
func (r *Report) Counts() (pass, warn, fail int) {
	for _, res := range r.Results {
		switch res.Level {
		case Pass:
			pass++
		case Warn:
			warn++
		case Fail:
			fail++
		}
	}
	return
}

type addFn func(Result)

// Run executes all diagnostic checks and returns a report.
func Run(ctx context.Context, workdir string, cfg *config.Config, testProviders bool) *Report {
	rep := &Report{}
	add := func(r Result) { rep.Results = append(rep.Results, r) }

	checkDirStructure(workdir, add)
	checkStateJSON(workdir, add)
	checkStateDBIntegrity(workdir, add)
	checkStateDBMaintenance(workdir, add)
	checkGoBinary(add)
	checkEnvVars(cfg, add)
	if testProviders {
		checkProviders(ctx, cfg, add)
	}
	checkGitRepo(workdir, cfg, add)
	checkWebhooks(ctx, cfg, add)
	checkHookScripts(cfg, add)
	checkEnvYamlGitignored(workdir, add)
	checkConfigValidate(ctx, workdir, add)
	checkConfigDrift(workdir, add)
	checkDiskUsage(workdir, add)

	return rep
}

// checkDirStructure verifies .cloop/ directory and key files exist.
func checkDirStructure(workdir string, add addFn) {
	clDir := filepath.Join(workdir, ".cloop")
	info, err := os.Stat(clDir)
	if err != nil || !info.IsDir() {
		add(Result{
			Name:    ".cloop/ directory",
			Level:   Warn,
			Message: ".cloop/ directory not found — project may not be initialized",
			Fix:     "Run: cloop init \"<your goal>\"",
		})
		return
	}
	add(Result{
		Name:    ".cloop/ directory",
		Level:   Pass,
		Message: ".cloop/ directory exists",
	})

	// Check config.yaml
	cfgPath := filepath.Join(clDir, "config.yaml")
	if _, err := os.Stat(cfgPath); err != nil {
		add(Result{
			Name:    ".cloop/config.yaml",
			Level:   Warn,
			Message: "config.yaml not found (using defaults)",
			Fix:     "Run: cloop init to create it, or cloop config set <key> <value>",
		})
	} else {
		add(Result{
			Name:    ".cloop/config.yaml",
			Level:   Pass,
			Message: "config.yaml present",
		})
	}

	// Check tasks/ artifact directory
	tasksDir := filepath.Join(clDir, "tasks")
	if _, err := os.Stat(tasksDir); err != nil {
		add(Result{
			Name:    ".cloop/tasks/ directory",
			Level:   Warn,
			Message: "tasks/ artifact directory not found (created on first task run)",
		})
	} else {
		add(Result{
			Name:    ".cloop/tasks/ directory",
			Level:   Pass,
			Message: "tasks/ artifact directory exists",
		})
	}
}

// checkStateJSON validates a legacy .cloop/state.json, if there is one.
//
// Project state lives in state.db. A state.json appears only when an older
// cloop wrote one, or when a project seed is placed in a workspace, and the
// next load migrates it into state.db. Its absence is the normal case, so it
// reports nothing: a warning here would never clear.
func checkStateJSON(workdir string, add addFn) {
	statePath := filepath.Join(workdir, ".cloop", "state.json")
	data, err := os.ReadFile(statePath)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		add(Result{
			Name:    ".cloop/state.json",
			Level:   Fail,
			Message: fmt.Sprintf("cannot read state.json: %v", err),
			Fix:     "Check file permissions on .cloop/state.json",
		})
		return
	}
	if !json.Valid(data) {
		add(Result{
			Name:    ".cloop/state.json",
			Level:   Fail,
			Message: "state.json contains invalid JSON",
			Fix:     "Run: cloop reset to reinitialize state",
		})
		return
	}
	add(Result{
		Name:    ".cloop/state.json",
		Level:   Pass,
		Message: "state.json is valid JSON",
	})
}

// checkStateDBIntegrity runs PRAGMA quick_check + PRAGMA foreign_key_check
// against .cloop/state.db. We use the faster quick_check variant here so the
// doctor command stays snappy for large state databases; users who suspect
// corruption can run the more thorough `cloop db verify` (without --quick)
// for a full integrity_check.
//
// A missing state.db is downgraded to Pass — fresh projects haven't created
// it yet — and not surfaced as a separate Warn because checkDirStructure /
// checkStateJSON already flag uninitialised projects.
func checkStateDBIntegrity(workdir string, add addFn) {
	dbPath := filepath.Join(workdir, ".cloop", "state.db")
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		// No SQLite store yet — nothing to verify, and other checks will
		// already have surfaced the "uninitialised project" condition.
		return
	}

	rep, err := dbverify.Verify(dbPath, true)
	if err != nil {
		add(Result{
			Name:    ".cloop/state.db integrity",
			Level:   Fail,
			Message: fmt.Sprintf("could not run quick_check: %v", err),
			Fix:     "Inspect file permissions; run 'cloop db verify' for details",
		})
		return
	}

	if rep.OK() {
		add(Result{
			Name:    ".cloop/state.db integrity",
			Level:   Pass,
			Message: "quick_check + foreign_key_check passed",
		})
		return
	}

	if n := len(rep.IntegrityIssues); n > 0 {
		// Show the first issue inline; suggest db verify for the full list.
		first := rep.IntegrityIssues[0]
		msg := fmt.Sprintf("quick_check reported %d issue(s): %s", n, first)
		if n > 1 {
			msg += " (…)"
		}
		add(Result{
			Name:    ".cloop/state.db integrity",
			Level:   Fail,
			Message: msg,
			Fix:     "Run 'cloop db verify' for the full report; restore from a recent 'cloop snapshot' if corrupted",
		})
	}
	if n := len(rep.ForeignKeyViolations); n > 0 {
		v := rep.ForeignKeyViolations[0]
		msg := fmt.Sprintf("foreign_key_check reported %d violation(s) (e.g. table=%s parent=%s)", n, v.Table, v.Parent)
		add(Result{
			Name:    ".cloop/state.db foreign keys",
			Level:   Fail,
			Message: msg,
			Fix:     "Run 'cloop db verify' for the full list; affected rows must be deleted or repaired manually",
		})
	}
}

// checkStateDBMaintenance surfaces DB file size + last-maintenance info so
// operators can see at a glance whether `cloop db maintain` is overdue.
//
// Reports two distinct results:
//
//	".cloop/state.db size"        — current file size on disk; warns when
//	                                the freelist would let VACUUM reclaim
//	                                more than 25% of the total size.
//	".cloop/state.db maintenance" — when the last vacuum ran and how much
//	                                the DB has grown since.
//
// A missing state.db is silently skipped (uninitialised projects are
// already flagged elsewhere).
func checkStateDBMaintenance(workdir string, add addFn) {
	dbPath := filepath.Join(workdir, ".cloop", "state.db")
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return
	}

	db, err := statedb.Open(dbPath)
	if err != nil {
		add(Result{
			Name:    ".cloop/state.db size",
			Level:   Warn,
			Message: fmt.Sprintf("could not open DB to read size: %v", err),
			Fix:     "Run 'cloop db verify' to inspect the database",
		})
		return
	}
	defer db.Close()

	stats, err := db.SizeStats()
	if err != nil {
		add(Result{
			Name:    ".cloop/state.db size",
			Level:   Warn,
			Message: fmt.Sprintf("could not read PRAGMA stats: %v", err),
		})
		return
	}

	freelistBytes := stats.FreelistBytes()
	sizeMsg := fmt.Sprintf("%s on disk (%d pages, %s in freelist)",
		humanBytes(stats.Bytes), stats.PageCount, humanBytes(freelistBytes))

	// Warn when the freelist would reclaim >25% of the file. Below that we
	// don't bother the user — VACUUM has overhead and small reclaim isn't
	// worth surfacing as a doctor warning.
	freelistFraction := 0.0
	if stats.Bytes > 0 {
		freelistFraction = float64(freelistBytes) / float64(stats.Bytes)
	}
	if freelistFraction > 0.25 {
		add(Result{
			Name:    ".cloop/state.db size",
			Level:   Warn,
			Message: sizeMsg + fmt.Sprintf(" (≈%.0f%% reclaimable)", freelistFraction*100),
			Fix:     "Run: cloop db maintain  (or --dry-run to preview)",
		})
	} else {
		add(Result{
			Name:    ".cloop/state.db size",
			Level:   Pass,
			Message: sizeMsg,
		})
	}

	last, err := db.LastMaintenanceLog()
	if err != nil {
		add(Result{
			Name:    ".cloop/state.db maintenance",
			Level:   Warn,
			Message: fmt.Sprintf("could not read maintenance_log: %v", err),
		})
		return
	}
	if last == nil {
		add(Result{
			Name:    ".cloop/state.db maintenance",
			Level:   Warn,
			Message: "no maintenance has been recorded yet",
			Fix:     "Run: cloop db maintain  (reclaims space and refreshes stats)",
		})
		return
	}

	elapsed := time.Since(last.CompletedAt).Round(time.Second)
	growthPct := 0.0
	if last.PageCountAfter > 0 {
		growthPct = float64(stats.PageCount-last.PageCountAfter) / float64(last.PageCountAfter) * 100
	}
	msg := fmt.Sprintf("%s ago (%s, freed %s); DB has grown %.0f%% since",
		elapsed, last.Operation, humanBytes(last.BytesFreed()), growthPct)

	// Warn when growth since last vacuum would now trigger --auto: ≥20%.
	switch {
	case growthPct >= 20:
		add(Result{
			Name:    ".cloop/state.db maintenance",
			Level:   Warn,
			Message: msg,
			Fix:     "Run: cloop db maintain  (DB has grown ≥20% since last vacuum)",
		})
	default:
		add(Result{
			Name:    ".cloop/state.db maintenance",
			Level:   Pass,
			Message: msg,
		})
	}
}

// humanBytes is a local copy of the byte-formatter used in cmd/db_cmd.go,
// duplicated here to keep pkg/doctor free of cmd/* imports (which would
// create a cycle: doctor is a leaf package).
func humanBytes(n int64) string {
	const (
		KB = 1 << 10
		MB = 1 << 20
		GB = 1 << 30
	)
	switch {
	case n < KB:
		return fmt.Sprintf("%d B", n)
	case n < MB:
		return fmt.Sprintf("%.1f KB", float64(n)/KB)
	case n < GB:
		return fmt.Sprintf("%.1f MB", float64(n)/MB)
	default:
		return fmt.Sprintf("%.2f GB", float64(n)/GB)
	}
}

// checkGoBinary checks whether `go` is available and reports its version.
func checkGoBinary(add addFn) {
	goPath, err := exec.LookPath("go")
	if err != nil {
		add(Result{
			Name:    "Go binary",
			Level:   Warn,
			Message: "go binary not found in PATH",
			Fix:     "Install Go from https://go.dev/dl/ or ensure it is on your PATH",
		})
		return
	}
	out, err := exec.Command(goPath, "version").Output()
	if err != nil {
		add(Result{
			Name:    "Go binary",
			Level:   Warn,
			Message: fmt.Sprintf("go binary found at %s but version check failed: %v", goPath, err),
		})
		return
	}
	add(Result{
		Name:    "Go binary",
		Level:   Pass,
		Message: strings.TrimSpace(string(out)),
	})
}

// checkEnvVars checks for expected environment variables based on configuration.
func checkEnvVars(cfg *config.Config, add addFn) {
	// Anthropic: needed if provider is anthropic and no key in config
	if cfg.Provider == "anthropic" || cfg.Anthropic.APIKey != "" {
		key := cfg.Anthropic.APIKey
		if key == "" {
			key = os.Getenv("ANTHROPIC_API_KEY")
		}
		if key == "" {
			add(Result{
				Name:    "ANTHROPIC_API_KEY",
				Level:   Fail,
				Message: "Anthropic provider configured but ANTHROPIC_API_KEY is not set",
				Fix:     "Set env var ANTHROPIC_API_KEY or run: cloop config set anthropic.api_key <key>",
			})
		} else {
			add(Result{
				Name:    "ANTHROPIC_API_KEY",
				Level:   Pass,
				Message: "Anthropic API key is set",
			})
		}
	}

	// OpenAI: needed if provider is openai and no key in config
	if cfg.Provider == "openai" || cfg.OpenAI.APIKey != "" {
		key := cfg.OpenAI.APIKey
		if key == "" {
			key = os.Getenv("OPENAI_API_KEY")
		}
		if key == "" {
			add(Result{
				Name:    "OPENAI_API_KEY",
				Level:   Fail,
				Message: "OpenAI provider configured but OPENAI_API_KEY is not set",
				Fix:     "Set env var OPENAI_API_KEY or run: cloop config set openai.api_key <key>",
			})
		} else {
			add(Result{
				Name:    "OPENAI_API_KEY",
				Level:   Pass,
				Message: "OpenAI API key is set",
			})
		}
	}

	// OpenRouter: a key, and the model it has no default for.
	checkOpenRouterSettings(cfg, add)

	// GitHub token: needed if GitHub sync is configured
	if cfg.GitHub.Repo != "" || cfg.GitHub.Token != "" {
		token := cfg.GitHub.Token
		if token == "" {
			token = os.Getenv("GITHUB_TOKEN")
		}
		if token == "" {
			add(Result{
				Name:    "GITHUB_TOKEN",
				Level:   Warn,
				Message: "GitHub repo configured but GITHUB_TOKEN is not set — sync will fail",
				Fix:     "Set env var GITHUB_TOKEN or run: cloop config set github.token <token>",
			})
		} else {
			add(Result{
				Name:    "GITHUB_TOKEN",
				Level:   Pass,
				Message: "GitHub token is set",
			})
		}
	}

	// claudecode: check that the claude binary is available
	if cfg.Provider == "claudecode" || cfg.Provider == "" {
		if _, err := exec.LookPath("claude"); err != nil {
			add(Result{
				Name:    "claude binary (claudecode provider)",
				Level:   Fail,
				Message: "claude CLI binary not found in PATH — claudecode provider will not work",
				Fix:     "Install Claude Code CLI or switch provider: cloop config set provider anthropic",
			})
		} else {
			add(Result{
				Name:    "claude binary (claudecode provider)",
				Level:   Pass,
				Message: "claude CLI binary found in PATH",
			})
		}
	}

	// copilot: the GitHub Copilot CLI, found where the provider looks for it.
	if cfg.Provider == copilot.ProviderName {
		if path, err := exec.LookPath(copilot.FindBinary()); err != nil {
			add(Result{
				Name:    "copilot binary (copilot provider)",
				Level:   Fail,
				Message: "GitHub Copilot CLI (copilot) not found — the copilot provider will not work",
				Fix:     "Install it (npm install -g @github/copilot, or curl -fsSL https://gh.io/copilot-install | bash) and sign in with `copilot login`",
			})
		} else {
			add(Result{
				Name:    "copilot binary (copilot provider)",
				Level:   Pass,
				Message: "GitHub Copilot CLI found at " + path,
			})
		}
	}
}

// usesOpenRouter reports whether the config runs anything on OpenRouter or
// holds a key for it.
func usesOpenRouter(cfg *config.Config) bool {
	if cfg.Provider == openrouter.ProviderName || openrouter.ResolveAPIKey(cfg.OpenRouter.APIKey) != "" {
		return true
	}
	for _, p := range cfg.Router.Routes {
		if p == openrouter.ProviderName {
			return true
		}
	}
	return false
}

// checkOpenRouterSettings reports on the OpenRouter key without contacting
// OpenRouter. The key is never printed, not even in part.
func checkOpenRouterSettings(cfg *config.Config, add addFn) {
	if !usesOpenRouter(cfg) {
		return
	}
	const name = "OPENROUTER_API_KEY"
	key := openrouter.ResolveAPIKey(cfg.OpenRouter.APIKey)
	switch {
	case key == "":
		add(Result{
			Name:    name,
			Level:   Fail,
			Message: "OpenRouter is used but no key is set",
			Fix:     "Set env var OPENROUTER_API_KEY or run: cloop config set openrouter.api_key <key>",
		})
	case !strings.HasPrefix(key, "sk-or-"):
		add(Result{
			Name:    name,
			Level:   Warn,
			Message: "an OpenRouter key is set, but it does not start with sk-or- as the keys OpenRouter issues do",
			Fix:     "Check that openrouter.api_key holds the key from https://openrouter.ai/settings/keys",
		})
	default:
		add(Result{Name: name, Level: Pass, Message: "OpenRouter API key is set"})
	}
	// The section's values and its missing model are config validate's
	// findings, which checkConfigValidate reports.
}

// checkOpenRouterKey asks OpenRouter about the key (GET /api/v1/key). It
// proves the key works and the API is reachable without a completion, which
// would cost money and need a model.
func checkOpenRouterKey(ctx context.Context, cfg *config.Config, add addFn) {
	const name = "openrouter connectivity"
	p, err := openrouter.New(cfg.OpenRouter.Settings())
	if err != nil {
		add(Result{Name: name, Level: Fail, Message: fmt.Sprintf("failed to build provider: %v", err)})
		return
	}
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	info, err := p.CheckKey(tctx)
	switch {
	case errors.Is(err, openrouter.ErrUnauthorized):
		add(Result{Name: name, Level: Fail, Message: err.Error(),
			Fix: "Create a key at https://openrouter.ai/settings/keys and set it with cloop config set openrouter.api_key"})
		return
	case err != nil:
		add(Result{Name: name, Level: Fail, Message: fmt.Sprintf("key check failed: %v", err),
			Fix: "Check the network, openrouter.base_url, and https://status.openrouter.ai"})
		return
	}
	spent := fmt.Sprintf("$%.2f spent", info.Usage)
	if info.Remaining != nil && *info.Remaining <= 0 {
		add(Result{Name: name, Level: Warn,
			Message: "OpenRouter accepted the key, but its credit limit is used up (" + spent + "): calls fail with HTTP 402",
			Fix:     "Raise the key's limit or add credits at https://openrouter.ai/settings/credits"})
		return
	}
	detail := spent + ", no credit limit on the key"
	if info.Limit != nil && info.Remaining != nil {
		detail = fmt.Sprintf("%s, $%.2f of its $%.2f limit left", spent, *info.Remaining, *info.Limit)
	}
	if info.FreeTier {
		detail += "; free tier, so only :free models answer"
	}
	add(Result{Name: name, Level: Pass, Message: "OpenRouter accepted the key (" + detail + ")"})
}

// checkProviders tests connectivity for each configured provider.
func checkProviders(ctx context.Context, cfg *config.Config, add addFn) {
	if usesOpenRouter(cfg) {
		checkOpenRouterKey(ctx, cfg, add)
	}

	type provCheck struct {
		name    string
		enabled bool
		pcfg    provider.ProviderConfig
	}

	checks := []provCheck{
		{
			name:    "claudecode connectivity",
			enabled: cfg.Provider == "claudecode" || cfg.Provider == "",
			pcfg:    provider.ProviderConfig{Name: "claudecode"},
		},
		{
			name:    "copilot connectivity",
			enabled: cfg.Provider == copilot.ProviderName,
			pcfg:    provider.ProviderConfig{Name: copilot.ProviderName},
		},
		{
			name:    "anthropic connectivity",
			enabled: cfg.Provider == "anthropic" || cfg.Anthropic.APIKey != "" || os.Getenv("ANTHROPIC_API_KEY") != "",
			pcfg: provider.ProviderConfig{
				Name:             "anthropic",
				AnthropicAPIKey:  cfg.Anthropic.APIKey,
				AnthropicBaseURL: cfg.Anthropic.BaseURL,
			},
		},
		{
			name:    "openai connectivity",
			enabled: cfg.Provider == "openai" || cfg.OpenAI.APIKey != "" || os.Getenv("OPENAI_API_KEY") != "",
			pcfg: provider.ProviderConfig{
				Name:          "openai",
				OpenAIAPIKey:  cfg.OpenAI.APIKey,
				OpenAIBaseURL: cfg.OpenAI.BaseURL,
			},
		},
		{
			name:    "ollama connectivity",
			enabled: cfg.Provider == "ollama",
			pcfg: provider.ProviderConfig{
				Name:          "ollama",
				OllamaBaseURL: cfg.Ollama.BaseURL,
			},
		},
	}

	for _, c := range checks {
		if !c.enabled {
			continue
		}
		prov, err := provider.Build(c.pcfg)
		if err != nil {
			add(Result{
				Name:    c.name,
				Level:   Fail,
				Message: fmt.Sprintf("failed to build provider: %v", err),
			})
			continue
		}

		tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, err = prov.Complete(tctx, "Say OK", provider.Options{MaxTokens: 5, Timeout: 30 * time.Second})
		cancel()
		if err != nil {
			add(Result{
				Name:    c.name,
				Level:   Fail,
				Message: fmt.Sprintf("connectivity test failed: %v", err),
				Fix:     "Check API key, network, and provider status",
			})
		} else {
			add(Result{
				Name:    c.name,
				Level:   Pass,
				Message: "connectivity test passed",
			})
		}
	}
}

// checkGitRepo verifies a git repository is present when git workflow features are used.
func checkGitRepo(workdir string, cfg *config.Config, add addFn) {
	// We check for git if the GitHub integration is configured.
	if cfg.GitHub.Repo == "" && cfg.GitHub.Token == "" && os.Getenv("GITHUB_TOKEN") == "" {
		return // git check not applicable
	}

	if _, err := exec.LookPath("git"); err != nil {
		add(Result{
			Name:    "git binary",
			Level:   Fail,
			Message: "git not found in PATH — GitHub sync requires git",
			Fix:     "Install git and ensure it is on your PATH",
		})
		return
	}

	// Check if we're inside a git repo.
	cmd := exec.Command("git", "-C", workdir, "rev-parse", "--git-dir")
	if err := cmd.Run(); err != nil {
		add(Result{
			Name:    "git repository",
			Level:   Warn,
			Message: "current directory is not a git repository — GitHub sync may not detect remote",
			Fix:     "Run: git init && git remote add origin <url>",
		})
	} else {
		add(Result{
			Name:    "git repository",
			Level:   Pass,
			Message: "git repository detected",
		})
	}
}

// checkWebhooks performs a HEAD request to configured webhook URLs.
func checkWebhooks(ctx context.Context, cfg *config.Config, add addFn) {
	type webhookCheck struct {
		name string
		url  string
	}

	var checks []webhookCheck
	if cfg.Webhook.URL != "" {
		checks = append(checks, webhookCheck{"webhook URL", cfg.Webhook.URL})
	}
	if cfg.Notify.SlackWebhook != "" {
		checks = append(checks, webhookCheck{"Slack webhook URL", cfg.Notify.SlackWebhook})
	}
	if cfg.Notify.DiscordWebhook != "" {
		checks = append(checks, webhookCheck{"Discord webhook URL", cfg.Notify.DiscordWebhook})
	}

	client := &http.Client{Timeout: 10 * time.Second}
	for _, wh := range checks {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, wh.url, nil)
		if err != nil {
			add(Result{
				Name:    wh.name,
				Level:   Fail,
				Message: fmt.Sprintf("invalid URL %q: %v", wh.url, err),
				Fix:     "Check the URL in .cloop/config.yaml",
			})
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			add(Result{
				Name:    wh.name,
				Level:   Warn,
				Message: fmt.Sprintf("HEAD %s failed: %v", wh.url, err),
				Fix:     "Check network connectivity and the webhook URL",
			})
			continue
		}
		resp.Body.Close()
		// Webhook endpoints often return 405 (Method Not Allowed) for HEAD — that's fine.
		if resp.StatusCode >= 500 {
			add(Result{
				Name:    wh.name,
				Level:   Warn,
				Message: fmt.Sprintf("HEAD %s returned HTTP %d", wh.url, resp.StatusCode),
				Fix:     "The webhook endpoint may be down or misconfigured",
			})
		} else {
			add(Result{
				Name:    wh.name,
				Level:   Pass,
				Message: fmt.Sprintf("reachable (HTTP %d)", resp.StatusCode),
			})
		}
	}
}

// checkEnvYamlGitignored warns if .cloop/env.yaml exists but is not in .gitignore.
// Committing env.yaml could expose secrets stored in it.
func checkEnvYamlGitignored(workdir string, add addFn) {
	envYaml := filepath.Join(workdir, ".cloop", "env.yaml")
	if _, err := os.Stat(envYaml); os.IsNotExist(err) {
		return // no env.yaml → nothing to check
	}

	giPath := filepath.Join(workdir, ".gitignore")
	data, err := os.ReadFile(giPath)
	if err != nil {
		// No .gitignore at all.
		add(Result{
			Name:    ".cloop/env.yaml in .gitignore",
			Level:   Warn,
			Message: ".cloop/env.yaml exists but no .gitignore found — secrets may be committed",
			Fix:     "Add '.cloop/env.yaml' to .gitignore: echo '.cloop/env.yaml' >> .gitignore",
		})
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == ".cloop/env.yaml" {
			add(Result{
				Name:    ".cloop/env.yaml in .gitignore",
				Level:   Pass,
				Message: ".cloop/env.yaml is listed in .gitignore",
			})
			return
		}
	}
	add(Result{
		Name:    ".cloop/env.yaml in .gitignore",
		Level:   Warn,
		Message: ".cloop/env.yaml is NOT in .gitignore — secrets may be accidentally committed",
		Fix:     "Add '.cloop/env.yaml' to .gitignore: echo '.cloop/env.yaml' >> .gitignore",
	})
}

// checkConfigValidate runs the config/state schema validator and surfaces any findings
// as doctor results. ERRORs → Fail, WARNs → Warn, no issues → Pass.
func checkConfigValidate(ctx context.Context, workdir string, add addFn) {
	rep, err := configvalidate.Run(ctx, workdir, configvalidate.ValidateOptions{})
	if err != nil {
		add(Result{
			Name:    "config validate",
			Level:   Warn,
			Message: fmt.Sprintf("config validate could not run: %v", err),
		})
		return
	}

	if len(rep.Findings) == 0 {
		add(Result{
			Name:    "config validate",
			Level:   Pass,
			Message: "config.yaml and state.db pass schema validation",
		})
		return
	}

	// Surface each finding as its own result so the user sees details.
	for _, f := range rep.Findings {
		var lvl Level
		var fixHint string
		switch f.Severity {
		case configvalidate.SeverityError:
			lvl = Fail
		case configvalidate.SeverityWarn:
			lvl = Warn
		default:
			lvl = Pass
		}
		if f.FixNote != "" {
			fixHint = "cloop config validate --fix: " + f.FixNote
		}
		add(Result{
			Name:    fmt.Sprintf("config validate: %s", f.Field),
			Level:   lvl,
			Message: f.Message,
			Fix:     fixHint,
		})
	}
}

// checkConfigDrift surfaces divergence between .cloop/config.yaml (the
// canonical source) and the SQLite-mirrored copy in state.db (Task 20075).
// Silent drift is a known source of "why did my change not take effect?"
// confusion: Load() prefers YAML when present, but tools that query the
// SQLite mirror (analytics dashboards, third-party scripts) see stale
// values. Doctor reports drift as a Warn so it can't block other diagnostics
// but is still impossible to overlook.
func checkConfigDrift(workdir string, add addFn) {
	rep, err := configdiff.Compute(workdir)
	if err != nil {
		add(Result{
			Name:    "config drift (yaml vs sqlite mirror)",
			Level:   Warn,
			Message: fmt.Sprintf("could not compute drift: %v", err),
		})
		return
	}
	// No drift, and at least one of the stores is present — we have a clear
	// "in sync" signal. If both are absent, doctor's other checks already
	// surface the uninitialised-project state; skip this one quietly.
	if !rep.HasDrift() {
		if rep.YAMLPresent || rep.DBPresent {
			add(Result{
				Name:    "config drift (yaml vs sqlite mirror)",
				Level:   Pass,
				Message: "config.yaml and SQLite mirror agree",
			})
		}
		return
	}
	add(Result{
		Name:    "config drift (yaml vs sqlite mirror)",
		Level:   Warn,
		Message: rep.Summary(),
		Fix:     "Run 'cloop config diff' for details, then 'cloop config sync' (or --from-db) to resolve",
	})
}

// checkHookScripts verifies that configured hook script paths are executable.
func checkHookScripts(cfg *config.Config, add addFn) {
	hooks := []struct {
		name string
		cmd  string
	}{
		{"hooks.pre_task", cfg.Hooks.PreTask},
		{"hooks.post_task", cfg.Hooks.PostTask},
		{"hooks.pre_plan", cfg.Hooks.PrePlan},
		{"hooks.post_plan", cfg.Hooks.PostPlan},
	}

	for _, h := range hooks {
		if h.cmd == "" {
			continue
		}
		// Extract the first word as the potential script path.
		parts := strings.Fields(h.cmd)
		if len(parts) == 0 {
			continue
		}
		script := parts[0]

		// Skip inline shell builtins and short commands (assume they're valid).
		if !strings.Contains(script, "/") {
			// Could be a system command — check with LookPath.
			if _, err := exec.LookPath(script); err != nil {
				add(Result{
					Name:    h.name,
					Level:   Warn,
					Message: fmt.Sprintf("hook command %q not found in PATH", script),
					Fix:     fmt.Sprintf("Ensure %q is installed and on your PATH", script),
				})
			} else {
				add(Result{
					Name:    h.name,
					Level:   Pass,
					Message: fmt.Sprintf("hook command %q found in PATH", script),
				})
			}
			continue
		}

		// It looks like a file path — check it exists and is executable.
		info, err := os.Stat(script)
		if err != nil {
			add(Result{
				Name:    h.name,
				Level:   Fail,
				Message: fmt.Sprintf("hook script %q not found: %v", script, err),
				Fix:     fmt.Sprintf("Create the script or fix the path in .cloop/config.yaml hooks.%s", h.name),
			})
			continue
		}
		if info.Mode()&0o111 == 0 {
			add(Result{
				Name:    h.name,
				Level:   Fail,
				Message: fmt.Sprintf("hook script %q is not executable", script),
				Fix:     fmt.Sprintf("Run: chmod +x %s", script),
			})
		} else {
			add(Result{
				Name:    h.name,
				Level:   Pass,
				Message: fmt.Sprintf("hook script %q exists and is executable", script),
			})
		}
	}
}

// checkDiskUsage reports what .cloop costs, broken down by what produced it
// (Task 20229).
//
// The aggregate this used to print — one number for the whole directory — was
// not actionable. An operator told ".cloop/ uses 4900 MB" cannot tell whether
// to vacuum the database, prune plan history, or ship audit archives to cold
// storage, and those have very different costs and consequences. Naming the
// largest contributors turns the warning into an instruction; the retention
// janitor then acts on it automatically, and this is how an operator confirms
// it is working.
func checkDiskUsage(workdir string, add addFn) {
	const warnThreshold int64 = 50 * 1024 * 1024 // 50 MB
	// Entries smaller than this are noise next to the ones that matter; the
	// total already accounts for them.
	const entryFloor int64 = 10 * 1024 * 1024 // 10 MB
	// Cap the breakdown so a pathological directory cannot bury the rest of
	// the report.
	const maxEntries = 5

	usage, err := diskusage.MeasureFiles(workdir)
	if err != nil {
		add(Result{
			Name:    ".cloop/ disk usage",
			Level:   Warn,
			Message: fmt.Sprintf("could not measure: %v", err),
		})
		return
	}

	msg := fmt.Sprintf(".cloop/ uses %s", humanBytes(usage.TotalBytes))
	if usage.TotalBytes >= warnThreshold {
		add(Result{
			Name:    ".cloop/ disk usage",
			Level:   Warn,
			Message: msg + " (exceeds the 50 MB recommended limit)",
			Fix:     "Enable the retention janitor (config retention.enabled, on by default in the hub), or run: cloop compact",
		})
	} else {
		add(Result{Name: ".cloop/ disk usage", Level: Pass, Message: msg})
	}

	shown := 0
	for _, e := range usage.Entries {
		if e.Bytes < entryFloor || shown >= maxEntries {
			break // Entries is sorted largest-first
		}
		shown++
		detail := humanBytes(e.Bytes)
		if e.IsDir {
			detail += fmt.Sprintf(" in %d files", e.Files)
		}
		add(Result{
			Name:    "  .cloop/" + e.Name,
			Level:   Pass, // informational: the aggregate above carries the verdict
			Message: detail + entryAdvice(e),
		})
	}
}

// entryAdvice appends the one-line "what reclaims this" note for the entries
// a retention policy governs, so the breakdown says what to do about each
// rather than only how big it is.
func entryAdvice(e diskusage.Entry) string {
	switch e.Name {
	case "plan-history":
		return " — bounded by retention.keep_snapshots"
	case "audit-archive":
		return " — sealed audit exports; retention.archive_max_mb is off by default"
	case "state.db":
		return " — reclaimed by VACUUM; see the state.db size check above"
	case "state.db-wal":
		return " — write-ahead log; folded into state.db at the next checkpoint"
	case "tasks", "artifacts":
		return " — task output; bounded by cloop compact"
	default:
		return ""
	}
}
