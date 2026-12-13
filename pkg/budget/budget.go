// Package budget provides daily token and cost budget enforcement for cloop.
// It reads from the cost ledger (.cloop/costs.jsonl) to calculate today's usage
// and enforces configured limits before task execution.
package budget

import (
	"fmt"
	"time"

	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/cost"
	"github.com/blechschmidt/cloop/pkg/globalbudget"
	"github.com/blechschmidt/cloop/pkg/notify"
)

// DailyStats holds today's aggregated usage figures.
type DailyStats struct {
	TotalTokens int
	TotalUSD    float64
	EntryCount  int
}

// DailyUsage reads the cost ledger and returns today's (UTC) aggregated usage.
// Returns an empty DailyStats (not an error) when no records exist.
func DailyUsage(workDir string) (DailyStats, error) {
	entries, err := cost.ReadLedger(workDir)
	if err != nil {
		return DailyStats{}, fmt.Errorf("budget: reading cost ledger: %w", err)
	}
	now := time.Now().UTC()
	var stats DailyStats
	for _, e := range entries {
		ts := e.Timestamp.UTC()
		if ts.Year() == now.Year() && ts.YearDay() == now.YearDay() {
			stats.TotalTokens += e.InputTokens + e.OutputTokens
			stats.TotalUSD += e.EstimatedUSD
			stats.EntryCount++
		}
	}
	return stats, nil
}

// CheckResult is returned by Check, summarising the budget state.
type CheckResult struct {
	// Stats is today's aggregated usage.
	Stats DailyStats

	// USDExceeded is true when DailyUSDLimit > 0 and today's USD spend >= limit.
	USDExceeded bool
	// TokensExceeded is true when DailyTokenLimit > 0 and today's tokens >= limit.
	TokensExceeded bool

	// USDRemaining is the remaining USD budget (negative when exceeded). 0 when no limit.
	USDRemaining float64
	// TokensRemaining is the remaining token budget (negative when exceeded). 0 when no limit.
	TokensRemaining int

	// ThresholdAlertUSD fires when USD spend crosses AlertThresholdPct but is not yet exceeded.
	ThresholdAlertUSD bool
	// ThresholdAlertTokens fires when token count crosses AlertThresholdPct but is not yet exceeded.
	ThresholdAlertTokens bool
}

// Exceeded reports whether any budget limit has been exceeded.
func (r CheckResult) Exceeded() bool {
	return r.USDExceeded || r.TokensExceeded
}

// alertThreshold returns the effective alert threshold percentage (default 80).
func alertThreshold(cfg config.BudgetConfig) float64 {
	if cfg.AlertThresholdPct > 0 {
		return float64(cfg.AlertThresholdPct)
	}
	return 80.0
}

// Check evaluates today's usage against the configured daily limits.
// It fires desktop/webhook alerts when the alert threshold is crossed.
// notifyCfg controls which notification channels are active (may be zero value to skip).
func Check(workDir string, cfg config.BudgetConfig, notifyCfg config.NotifyConfig) (CheckResult, error) {
	result, err := measure(workDir, cfg)
	if err != nil {
		return result, err
	}
	if result.ThresholdAlertUSD {
		fireThresholdAlert(
			fmt.Sprintf("%.0f%% of daily USD budget used ($%.4f / $%.4f)",
				result.Stats.TotalUSD/cfg.DailyUSDLimit*100, result.Stats.TotalUSD, cfg.DailyUSDLimit),
			notifyCfg,
		)
	}
	if result.ThresholdAlertTokens {
		fireThresholdAlert(
			fmt.Sprintf("%.0f%% of daily token budget used (%d / %d tokens)",
				float64(result.Stats.TotalTokens)/float64(cfg.DailyTokenLimit)*100, result.Stats.TotalTokens,
				cfg.DailyTokenLimit),
			notifyCfg,
		)
	}
	return result, nil
}

// measure is Check without its alerts: today's usage against cfg's daily
// limits, the thresholds crossed recorded and not announced.
func measure(workDir string, cfg config.BudgetConfig) (CheckResult, error) {
	stats, err := DailyUsage(workDir)
	if err != nil {
		return CheckResult{}, err
	}

	result := CheckResult{Stats: stats}
	threshold := alertThreshold(cfg)

	if cfg.DailyUSDLimit > 0 {
		result.USDRemaining = cfg.DailyUSDLimit - stats.TotalUSD
		if stats.TotalUSD >= cfg.DailyUSDLimit {
			result.USDExceeded = true
		} else if stats.TotalUSD/cfg.DailyUSDLimit*100 >= threshold {
			result.ThresholdAlertUSD = true
		}
	}

	if cfg.DailyTokenLimit > 0 {
		result.TokensRemaining = cfg.DailyTokenLimit - stats.TotalTokens
		if stats.TotalTokens >= cfg.DailyTokenLimit {
			result.TokensExceeded = true
		} else if float64(stats.TotalTokens)/float64(cfg.DailyTokenLimit)*100 >= threshold {
			result.ThresholdAlertTokens = true
		}
	}

	return result, nil
}

// Limits are the spend ceilings Enforce holds a run to. Zero means none.
//
// budget.monthly_usd is not among them: it is reported by `cloop cost report`
// and enforced nowhere, which is worth knowing before relying on it.
type Limits struct {
	// DailyUSD and DailyTokens are the project's daily caps, each the lower of
	// its own setting and its percentage of the global limit.
	DailyUSD    float64
	DailyTokens int
	// GlobalDailyUSD and GlobalDailyTokens are the host-wide caps, across
	// every project.
	GlobalDailyUSD    float64
	GlobalDailyTokens int
}

// Bounded reports whether any of these ceilings is set. (The Claude Code
// subscription caps and block_extra_usage are enforced elsewhere, and are not
// among them.)
func (l Limits) Bounded() bool {
	return l.DailyUSD > 0 || l.DailyTokens > 0 || l.GlobalDailyUSD > 0 || l.GlobalDailyTokens > 0
}

// EffectiveLimits computes the ceilings Enforce applies for a project with cfg
// on a host with global. Exported so `cloop hub doctor` reports the limits a
// run is held to, rather than reading the budget block and counting every
// field in it as one (Task 20387).
func EffectiveLimits(cfg config.BudgetConfig, global globalbudget.GlobalBudgetConfig) Limits {
	lim := Limits{
		DailyUSD:          cfg.DailyUSDLimit,
		DailyTokens:       cfg.DailyTokenLimit,
		GlobalDailyUSD:    global.DailyUSDLimit,
		GlobalDailyTokens: global.DailyTokenLimit,
	}
	if pct := globalbudget.EffectiveProjectUSDLimit(global, cfg.GlobalUSDPct); pct > 0 {
		if lim.DailyUSD == 0 || pct < lim.DailyUSD {
			lim.DailyUSD = pct
		}
	}
	if pct := globalbudget.EffectiveProjectTokenLimit(global, cfg.GlobalTokenPct); pct > 0 {
		if lim.DailyTokens == 0 || pct < lim.DailyTokens {
			lim.DailyTokens = pct
		}
	}
	return lim
}

// Enforce checks the daily budget and returns a non-nil error if any limit is
// exceeded, with a clear human-readable message. Use this before starting task
// execution to abort early rather than spending tokens on a blocked run.
//
// Enforce also evaluates global (cross-project) budget limits and per-project
// percentage caps derived from the global limits.
func Enforce(workDir string, cfg config.BudgetConfig, notifyCfg config.NotifyConfig) error {
	// Load global budget config (best-effort — errors mean no global limit).
	globalCfg, _ := globalbudget.Load()

	lim := EffectiveLimits(cfg, globalCfg)

	// Check per-project limits (with effective limits applied).
	if lim.DailyUSD > 0 || lim.DailyTokens > 0 {
		result, err := Check(workDir, effectiveConfig(cfg, lim), notifyCfg)
		if err == nil {
			if err := projectExceeded(result, cfg, globalCfg, lim); err != nil {
				return err
			}
		}
	}
	if err := globalExceeded(globalCfg); err != nil {
		return err
	}
	// Claude Code subscription usage caps live in cfg.ClaudeCode.Max*Pct and are
	// enforced by orchestrator.enforceClaudeCodeLimits via
	// ratelimit.EnforceSubscriptionLimits. We deliberately do not duplicate that
	// check here — having two parallel enforcement paths caused user confusion
	// when caps configured in the Budget tab and the Claude Code 'Set Caps'
	// modal shadowed each other. See Task 20074.
	//
	// budget.block_extra_usage is enforced there too, and no longer here
	// (Task 20440). Checked here, an exhausted subscription window came back as
	// a plain error and paused the run as a budget pause: no reset time, and a
	// spent budget is a pause the hub must never resume on a timer, so the run
	// sat until somebody pressed Run although the window reopened by itself
	// within five hours. Next to the caps it carries the window's reset, is
	// waited out when that is near, and is resumed by the hub when it is not.

	return nil
}

// Exceeded returns the error Enforce would return for cfg on a host whose
// host-wide budget is global, and fires no alert: for a caller that asks
// whether a run would be stopped by its budget before it starts one — the
// hub's schedule dispatcher (Task 20545), where an alert would be sent for a
// run that was never started, and a desktop notification is a process the hub
// must not spawn.
func Exceeded(workDir string, cfg config.BudgetConfig, global globalbudget.GlobalBudgetConfig) error {
	lim := EffectiveLimits(cfg, global)
	if lim.DailyUSD > 0 || lim.DailyTokens > 0 {
		result, err := measure(workDir, effectiveConfig(cfg, lim))
		if err == nil {
			if err := projectExceeded(result, cfg, global, lim); err != nil {
				return err
			}
		}
	}
	return globalExceeded(global)
}

// effectiveConfig is cfg with lim's daily caps in force.
func effectiveConfig(cfg config.BudgetConfig, lim Limits) config.BudgetConfig {
	cfg.DailyUSDLimit, cfg.DailyTokenLimit = lim.DailyUSD, lim.DailyTokens
	return cfg
}

// projectExceeded is Enforce's refusal for a project's own daily caps, lim,
// spent as result says.
func projectExceeded(result CheckResult, cfg config.BudgetConfig, global globalbudget.GlobalBudgetConfig, lim Limits) error {
	if result.USDExceeded {
		suffix := ""
		if cfg.GlobalUSDPct > 0 {
			suffix = fmt.Sprintf(" (%.0f%% of global $%.4f limit)", cfg.GlobalUSDPct, global.DailyUSDLimit)
		}
		return fmt.Errorf(
			"daily USD budget exceeded: spent $%.4f of $%.4f project limit%s — run 'cloop budget status' for details",
			result.Stats.TotalUSD, lim.DailyUSD, suffix,
		)
	}
	if result.TokensExceeded {
		suffix := ""
		if cfg.GlobalTokenPct > 0 {
			suffix = fmt.Sprintf(" (%.0f%% of global %d token limit)", cfg.GlobalTokenPct, global.DailyTokenLimit)
		}
		return fmt.Errorf(
			"daily token budget exceeded: used %d of %d token project limit%s — run 'cloop budget status' for details",
			result.Stats.TotalTokens, lim.DailyTokens, suffix,
		)
	}
	return nil
}

// globalExceeded is Enforce's refusal for the host-wide daily caps, across
// every project.
func globalExceeded(global globalbudget.GlobalBudgetConfig) error {
	if global.DailyUSDLimit <= 0 && global.DailyTokenLimit <= 0 {
		return nil
	}
	globalStats, err := globalbudget.DailyUsage()
	if err != nil {
		return nil
	}
	if global.DailyUSDLimit > 0 && globalStats.TotalUSD >= global.DailyUSDLimit {
		return fmt.Errorf(
			"global daily USD budget exceeded: $%.4f of $%.4f spent across all projects — run 'cloop budget status --global' for details",
			globalStats.TotalUSD, global.DailyUSDLimit,
		)
	}
	if global.DailyTokenLimit > 0 && globalStats.TotalTokens >= global.DailyTokenLimit {
		return fmt.Errorf(
			"global daily token budget exceeded: %d of %d tokens used across all projects — run 'cloop budget status --global' for details",
			globalStats.TotalTokens, global.DailyTokenLimit,
		)
	}
	return nil
}

// HostWideExceeded returns the error Enforce would return for the limits that
// come from the host-wide budget in ~/.config/cloop — the global daily caps,
// and a project's percentage of them where it is tighter than the project's own
// cap — and nil when none of those is spent. It fires no alert.
//
// The hub asks it for a run on its own host that the host sandbox confines
// (Task 20524): such a run is given a home of its own, so the host-wide budget
// file is out of its reach, and Enforce inside it holds it to the project's own
// caps alone. Those it still enforces itself; this is the rest.
func HostWideExceeded(workDir string, cfg config.BudgetConfig, global globalbudget.GlobalBudgetConfig) error {
	own := EffectiveLimits(cfg, globalbudget.GlobalBudgetConfig{})
	all := EffectiveLimits(cfg, global)
	tighterUSD := all.DailyUSD > 0 && (own.DailyUSD == 0 || all.DailyUSD < own.DailyUSD)
	tighterTokens := all.DailyTokens > 0 && (own.DailyTokens == 0 || all.DailyTokens < own.DailyTokens)
	if tighterUSD || tighterTokens {
		stats, err := DailyUsage(workDir)
		if err == nil {
			if tighterUSD && stats.TotalUSD >= all.DailyUSD {
				return fmt.Errorf("daily USD budget exceeded: spent $%.4f of $%.4f project limit (%.0f%% of global $%.4f limit) — run 'cloop budget status' for details",
					stats.TotalUSD, all.DailyUSD, cfg.GlobalUSDPct, global.DailyUSDLimit)
			}
			if tighterTokens && stats.TotalTokens >= all.DailyTokens {
				return fmt.Errorf("daily token budget exceeded: used %d of %d token project limit (%.0f%% of global %d token limit) — run 'cloop budget status' for details",
					stats.TotalTokens, all.DailyTokens, cfg.GlobalTokenPct, global.DailyTokenLimit)
			}
		}
	}
	if global.DailyUSDLimit > 0 || global.DailyTokenLimit > 0 {
		globalStats, err := globalbudget.DailyUsage()
		if err == nil {
			if global.DailyUSDLimit > 0 && globalStats.TotalUSD >= global.DailyUSDLimit {
				return fmt.Errorf("global daily USD budget exceeded: $%.4f of $%.4f spent across all projects — run 'cloop budget status --global' for details",
					globalStats.TotalUSD, global.DailyUSDLimit)
			}
			if global.DailyTokenLimit > 0 && globalStats.TotalTokens >= global.DailyTokenLimit {
				return fmt.Errorf("global daily token budget exceeded: %d of %d tokens used across all projects — run 'cloop budget status --global' for details",
					globalStats.TotalTokens, global.DailyTokenLimit)
			}
		}
	}
	return nil
}

// fireThresholdAlert sends a desktop notification and (if configured) a webhook
// alert. Errors are silently discarded — alerts are best-effort.
func fireThresholdAlert(message string, notifyCfg config.NotifyConfig) {
	title := "cloop: Budget Alert"
	if notifyCfg.Desktop {
		notify.Send(title, message)
	}
	for _, u := range []string{notifyCfg.SlackWebhook, notifyCfg.DiscordWebhook, notifyCfg.CustomWebhook} {
		if u != "" {
			_ = notify.SendWebhook(u, title, message)
		}
	}
}
