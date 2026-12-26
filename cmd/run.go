package cmd

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/blechschmidt/cloop/pkg/cache"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/hooks"
	"github.com/blechschmidt/cloop/pkg/metrics"
	"github.com/blechschmidt/cloop/pkg/orchestrator"
	"github.com/blechschmidt/cloop/pkg/outlive"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/profile"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/provider/cached"
	"github.com/blechschmidt/cloop/pkg/provider/fallback"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/tracing"
	"github.com/spf13/cobra"
)

var (
	runModel                 string
	runEffort                string
	stepTimeout              string
	runTimeout               string
	runMaxTokens             int
	runTemperature           float64
	runTopP                  float64
	verbose                  bool
	dryRun                   bool
	continueSteps            int
	runStepsLimit            int
	autoEvolve               bool
	runProvider              string
	planOnly                 bool
	retryFailed              bool
	replan                   bool
	maxFailures              int
	contextSteps             int
	stepDelay                string
	onComplete               string
	tokenBudget              int
	innovateMode             bool
	parallelMode             bool
	maxParallel              int
	injectContext            bool
	adaptiveReplan           bool
	reviewMode               bool
	verifyTasks              bool
	maxVerifyRetries         int
	useMemory                bool
	learn                    bool
	memoryLimit              int
	webhookURL               string
	webhookEvents            []string
	webhookSecret            string
	fallbackProviders        []string
	streamOutput             bool
	notifyEnabled            bool
	costLimit                float64
	gitMode                  bool
	worktreeParallel         bool
	diagnoseFailures         bool
	contextTokenLimit        int
	optimizePlan             bool
	optimizeInteractive      bool
	metricsAddr              string
	noDedup                  bool
	runTags                  []string
	scriptVerify             bool
	runProfile               string
	autoSplit                bool
	multiAgentMode           bool
	postReview               bool
	healRetries              int
	noHeal                   bool
	riskCheck                bool
	riskForce                bool
	consensusN               int
	noContextInject          bool
	requireApproval          bool
	skipClarify              bool
	autoEvalRun              bool
	docsUpdateOnComplete     bool
	docsUpdateFile           string
	noCache                  bool
	cacheTTL                 string
	cacheMaxSize             int
	mockMode                 bool
	extendedThinking         bool
	thinkingBudget           int
	autoPromote              bool
	autoPromoteThresholdDays int
	coachMode                bool
	requireCommitted         string
	followBuilds             bool
	exposeThinking           bool
	requirementsGate         string
)

var runCmd = &cobra.Command{
	Use:   "run",
	Short: "Start or continue the autonomous feedback loop",
	Long: `Run the cloop feedback loop. The AI provider will work through
the project goal step by step until completion or max steps.

Press Ctrl+C to pause gracefully.`,
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		// A run is normally started by the hub, which owns the other end of
		// the pipe this process logs to. Outlive it: if the hub dies, the next
		// progress line would otherwise kill this process partway through a
		// task, committing the work but never recording that it finished.
		outlive.ControlPlane()

		// An image continuing a run that adopted a newer build at a task
		// boundary (Task 20389). Its command line was applied when the run
		// first started; applied again it would undo what the dashboard has
		// changed since, or with --replan throw the plan away.
		resume := takeRunHandoff()
		if resume.active {
			replan, retryFailed, optimizePlan = false, false, false
			autoEvolve, innovateMode = false, false
			parallelMode, maxParallel, worktreeParallel = false, 0, false
			continueSteps = 0
		}

		workdir, _ := os.Getwd()

		// Use config step_timeout if CLI flag wasn't explicitly set.
		effectiveTimeout := stepTimeout
		if !cmd.Flags().Changed("step-timeout") {
			if projCfg, cfgErr := config.Load(workdir); cfgErr == nil && projCfg.StepTimeout != "" {
				effectiveTimeout = projCfg.StepTimeout
			}
		}

		var timeout time.Duration
		var err error
		if effectiveTimeout == "0" || effectiveTimeout == "" {
			timeout = 0 // no timeout
		} else {
			timeout, err = time.ParseDuration(effectiveTimeout)
			if err != nil {
				return fmt.Errorf("invalid step-timeout: %w", err)
			}
		}

		var delay time.Duration
		if stepDelay != "" {
			delay, err = time.ParseDuration(stepDelay)
			if err != nil {
				return fmt.Errorf("invalid step-delay: %w", err)
			}
		}

		// Load config
		cfg, err := config.Load(workdir)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}

		// Load state to check for persisted provider/mode settings
		projectState, _ := state.Load(workdir)

		// Done means committed (Task 20370): the flag sets the project's own
		// setting, which this run — and every later one, and the dashboard —
		// then reads from the project.
		if cmd.Flags().Changed("require-committed") && !resume.active {
			policy, err := pm.ParseCommitRequirement(requireCommitted)
			if err != nil {
				return fmt.Errorf("invalid --require-committed: %w", err)
			}
			if projectState == nil {
				return fmt.Errorf("--require-committed: no cloop project in %s (run 'cloop init' first)", workdir)
			}
			if err := state.SetCommitPolicy(workdir, policy); err != nil {
				return fmt.Errorf("--require-committed: %w", err)
			}
			projectState.CommitPolicy = policy
		}

		// Follow new builds (Task 20389) is the project's own setting too: a
		// run on this host adopts a newly deployed cloop at a task boundary.
		if cmd.Flags().Changed("follow-builds") && !resume.active {
			if projectState == nil {
				return fmt.Errorf("--follow-builds: no cloop project in %s (run 'cloop init' first)", workdir)
			}
			if err := state.SetFollowBuilds(workdir, followBuilds); err != nil {
				return fmt.Errorf("--follow-builds: %w", err)
			}
			projectState.FollowBuilds = followBuilds
		}

		// Expose thinking (Task 20559) is the project's own setting as well:
		// this run and every later one, wherever it executes, shows what the
		// model thinks and does while it works.
		if cmd.Flags().Changed("expose-thinking") && !resume.active {
			if projectState == nil {
				return fmt.Errorf("--expose-thinking: no cloop project in %s (run 'cloop init' first)", workdir)
			}
			if err := state.SetExposeThinking(workdir, exposeThinking); err != nil {
				return fmt.Errorf("--expose-thinking: %w", err)
			}
			projectState.ExposeThinking = exposeThinking
		}

		// Requirements gate (Task 20461): config.yaml's declaration, then
		// the flag, set the project's own setting, which this run — and the
		// dashboard, and a run on an isolating executor — reads from the
		// project.
		if projectState != nil && !resume.active {
			gate, err := applyDeclaredRequirementsGate(workdir, cfg, projectState.RequirementsGate)
			if err != nil {
				return fmt.Errorf("requirements gate: %w", err)
			}
			projectState.RequirementsGate = gate
		}
		if cmd.Flags().Changed("requirements-gate") && !resume.active {
			mode, err := pm.ParseRequirementsGateMode(requirementsGate)
			if err != nil {
				return fmt.Errorf("invalid --requirements-gate: %w", err)
			}
			if projectState == nil {
				return fmt.Errorf("--requirements-gate: no cloop project in %s (run 'cloop init' first)", workdir)
			}
			next := projectState.RequirementsGate.Clone()
			if next == nil {
				next = &pm.RequirementsGate{}
			}
			next.Mode = mode
			if err := state.SetRequirementsGate(workdir, next); err != nil {
				return fmt.Errorf("--requirements-gate: %w", err)
			}
			if err := syncRequirementsGateDeclaration(workdir, next); err != nil {
				return fmt.Errorf("--requirements-gate: config.yaml: %w", err)
			}
			projectState.RequirementsGate = next
		}

		// Apply CLOOP_* environment variable overrides to config (env > config file).
		applyEnvOverrides(cfg)

		// Apply named profile: --profile flag > active profile from ~/.cloop/active_profile.
		// Profiles overlay provider/model/key settings onto the config before CLI flags take effect.
		activeProfileName := runProfile
		if activeProfileName == "" {
			activeProfileName = profile.GetActive()
		}
		if activeProfileName != "" {
			if prof, err := profile.Get(activeProfileName); err == nil {
				profile.Apply(*prof, cfg)
			} else {
				fmt.Fprintf(os.Stderr, "warning: profile %q not found: %v\n", activeProfileName, err)
			}
		}

		// --mock is a shorthand for --provider mock
		if mockMode {
			runProvider = "mock"
		}

		// In a directory with no configuration of its own, cfg is Default(),
		// and its provider and models are defaults rather than choices.
		keepStateModel := preferProjectChoice(cfg, projectState, workdir, runProvider, activeProfileName)

		// Determine provider (flag > env > config > state > auto-detect > claudecode)
		providerName := runProvider
		if providerName == "" {
			providerName = cfg.Provider
		}
		if providerName == "" && projectState != nil {
			providerName = projectState.Provider
		}
		if providerName == "" {
			providerName = autoSelectProvider()
		}

		// Build provider config
		model := runModel
		if model == "" {
			model = os.Getenv("CLOOP_MODEL")
		}
		// Bound the background settings before they reach the provider, and
		// say so rather than silently reinterpreting a bad value.
		for _, note := range cfg.ClaudeCode.Background.Clamp() {
			fmt.Fprintf(os.Stderr, "warning: %s\n", note)
		}
		for _, note := range cfg.Copilot.Background.ClampFor("copilot.background") {
			fmt.Fprintf(os.Stderr, "warning: %s\n", note)
		}
		provCfg := provider.ProviderConfig{
			Name:              providerName,
			AnthropicAPIKey:   cfg.Anthropic.APIKey,
			AnthropicBaseURL:  cfg.Anthropic.BaseURL,
			OpenAIAPIKey:      cfg.OpenAI.APIKey,
			OpenAIBaseURL:     cfg.OpenAI.BaseURL,
			OllamaBaseURL:     cfg.Ollama.BaseURL,
			OpenRouter:        cfg.OpenRouter.Settings(),
			MockResponsesFile: cfg.Mock.ResponsesFile,
			ClaudeCodeBackground: provider.BackgroundPolicyConfig{
				Disabled:     cfg.ClaudeCode.Background.Disabled,
				GraceSeconds: cfg.ClaudeCode.Background.GraceSeconds,
				WaitMinutes:  cfg.ClaudeCode.Background.WaitMinutes,
				KeepOrphans:  cfg.ClaudeCode.Background.KeepOrphans,
			},
			CopilotBackground: provider.BackgroundPolicyConfig{
				Disabled:     cfg.Copilot.Background.Disabled,
				GraceSeconds: cfg.Copilot.Background.GraceSeconds,
				WaitMinutes:  cfg.Copilot.Background.WaitMinutes,
				KeepOrphans:  cfg.Copilot.Background.KeepOrphans,
			},
		}

		// Apply per-provider model defaults from config if not overridden by
		// flag — unless those are only Default()'s and the project named its
		// own, which the orchestrator reads from state when this stays empty.
		if model == "" && !keepStateModel {
			model = cfg.ModelFor(providerName)
		}

		// Effort: flag > config default. Empty leaves the effort persisted in
		// project state (set at init or via the Web UI) untouched — the
		// orchestrator only overrides state when this resolves non-empty,
		// mirroring model resolution above.
		effort := runEffort
		if !provider.ValidEffort(effort) {
			return fmt.Errorf("invalid --effort %q — valid: %s (or empty for provider default)", effort, strings.Join(provider.EffortLevels, ", "))
		}
		if effort == "" && (providerName == "claudecode" || providerName == "copilot") {
			switch providerName {
			case "claudecode":
				effort = cfg.ClaudeCode.Effort
			case "copilot":
				effort = cfg.Copilot.Effort
			}
			if !provider.ValidEffort(effort) {
				fmt.Fprintf(os.Stderr, "warning: ignoring invalid %s.effort %q in config — valid: %s\n", providerName, effort, strings.Join(provider.EffortLevels, ", "))
				effort = ""
			}
		}

		// Resolve inference parameters: flag > per-provider config > nil (provider default).
		// A flag value of -1 means "not set"; use config if present.
		effectiveTemperature := resolveFloatParam(runTemperature, providerName, cfg, "temperature")
		effectiveTopP := resolveFloatParam(runTopP, providerName, cfg, "top_p")
		effectiveFreqPenalty := resolveFloatParam(-1, providerName, cfg, "frequency_penalty")

		// MaxTokens: flag > per-provider config > 0 (orchestrator default)
		effectiveMaxTokens := runMaxTokens
		if effectiveMaxTokens == 0 {
			switch providerName {
			case "anthropic":
				effectiveMaxTokens = cfg.Anthropic.MaxTokens
			case "openai":
				effectiveMaxTokens = cfg.OpenAI.MaxTokens
			case "openrouter":
				effectiveMaxTokens = cfg.OpenRouter.MaxTokens
			case "ollama":
				effectiveMaxTokens = cfg.Ollama.MaxTokens
			}
		}

		prov, err := buildProviderWithFallback(providerName, provCfg, fallbackProviders, cfg)
		if err != nil {
			return fmt.Errorf("provider: %w", err)
		}

		// Wrap with response cache unless --no-cache is set.
		if !noCache {
			ttl := cache.DefaultTTL
			if cacheTTL != "" {
				ttl, err = time.ParseDuration(cacheTTL)
				if err != nil {
					return fmt.Errorf("invalid --cache-ttl: %w", err)
				}
			}
			maxSz := cacheMaxSize
			if maxSz <= 0 {
				maxSz = cache.DefaultMaxSize
			}
			if c, cacheErr := cache.New(workdir, ttl, maxSz); cacheErr == nil {
				prov = cached.New(prov, c)
			}
		}

		// --max-parallel / -j implies parallel mode.
		if maxParallel > 0 {
			parallelMode = true
		}
		// Pick up persisted Parallel toggle (set via UI) when --parallel flag is off.
		if !parallelMode && projectState != nil && projectState.Parallel {
			parallelMode = true
		}
		// Apply config-level MaxParallel as default when flag not set,
		// then fall back to persisted state.
		effectiveMaxParallel := maxParallel
		if effectiveMaxParallel == 0 {
			effectiveMaxParallel = cfg.MaxParallel
		}
		if effectiveMaxParallel == 0 && projectState != nil {
			effectiveMaxParallel = projectState.MaxParallel
		}
		// Treat a configured cap > 1 as the canonical "I want parallel
		// execution" signal (Task 20111). Without this, a user who sets
		// MaxParallel=4 in the UI but never flips the Parallel badge ends up
		// in runPMSequential and never sees concurrency, even though the
		// intent is unambiguous from the cap value.
		if effectiveMaxParallel > 1 {
			parallelMode = true
		}

		// Pick up persisted worktree-parallel toggle (set via UI) when the
		// CLI flag is off.
		if !worktreeParallel && projectState != nil && projectState.WorktreeParallel {
			worktreeParallel = true
		}

		// Merge skip-clarify: CLI flag | persisted state (set by 'cloop init --skip-clarify')
		effectiveSkipClarify := skipClarify
		if !effectiveSkipClarify && projectState != nil && projectState.SkipClarify {
			effectiveSkipClarify = true
		}

		// Merge persisted advanced run flags (set via the Web UI Active Options
		// badges) so that a `cloop run` invocation honors them without needing
		// the corresponding CLI flag.
		effectiveAutoEvolve := autoEvolve
		if !effectiveAutoEvolve && projectState != nil && projectState.AutoEvolve {
			effectiveAutoEvolve = true
		}
		effectiveInnovate := innovateMode
		if !effectiveInnovate && projectState != nil && projectState.InnovateMode {
			effectiveInnovate = true
		}
		effectivePlanOnly := planOnly
		if !effectivePlanOnly && projectState != nil && projectState.PlanOnly {
			effectivePlanOnly = true
		}
		effectiveRetryFailed := retryFailed
		if !effectiveRetryFailed && projectState != nil && projectState.RetryFailed {
			effectiveRetryFailed = true
		}
		effectiveDryRun := dryRun
		if !effectiveDryRun && projectState != nil && projectState.DryRun {
			effectiveDryRun = true
		}

		// Webhook: flag overrides config file
		effectiveWebhookURL := webhookURL
		if effectiveWebhookURL == "" {
			effectiveWebhookURL = cfg.Webhook.URL
		}
		effectiveWebhookEvents := webhookEvents
		if len(effectiveWebhookEvents) == 0 {
			effectiveWebhookEvents = cfg.Webhook.Events
		}
		effectiveWebhookSecret := webhookSecret
		if effectiveWebhookSecret == "" {
			effectiveWebhookSecret = cfg.Webhook.Secret
		}

		// Set up metrics collection when --metrics-addr is provided.
		var runMetrics *metrics.Metrics
		if metricsAddr != "" {
			runMetrics = metrics.New(providerName, model)
			mux := http.NewServeMux()
			mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
				fmt.Fprint(w, runMetrics.Prometheus())
			})
			srv := &http.Server{
				Addr:              metricsAddr,
				Handler:           mux,
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       30 * time.Second,
				WriteTimeout:      30 * time.Second,
				IdleTimeout:       60 * time.Second,
			}
			go func() {
				if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					fmt.Fprintf(os.Stderr, "metrics server: %v\n", err)
				}
			}()
			fmt.Printf("Prometheus metrics: http://%s/metrics\n", metricsAddr)
		}

		// Merge --log-json flag with config file setting.
		effectiveLogJSON := globalLogJSON || cfg.LogJSON

		// Initialise OpenTelemetry tracing when enabled in config.
		// The shutdown function flushes pending spans before the process exits.
		tracingShutdown, tracingErr := tracing.Init(tracing.Config{
			Enabled:     cfg.Tracing.Enabled,
			Endpoint:    cfg.Tracing.Endpoint,
			ServiceName: cfg.Tracing.ServiceName,
		})
		if tracingErr != nil {
			fmt.Fprintf(os.Stderr, "warning: tracing init failed: %v\n", tracingErr)
		} else {
			defer func() { _ = tracingShutdown(context.Background()) }()
		}

		orchCfg := orchestrator.Config{
			LogJSON:                  effectiveLogJSON,
			MultiAgent:               multiAgentMode,
			PostReview:               postReview,
			ConsensusN:               consensusN,
			NoCodeContextInject:      noContextInject,
			RequireApproval:          requireApproval,
			SkipClarify:              effectiveSkipClarify,
			AutoEval:                 autoEvalRun,
			SlackWebhookURL:          cfg.Notify.SlackWebhook,
			DiscordWebhookURL:        cfg.Notify.DiscordWebhook,
			Hooks:                    buildHooksConfig(cfg.Hooks),
			WorkDir:                  workdir,
			Model:                    model,
			MaxTokens:                effectiveMaxTokens,
			Temperature:              effectiveTemperature,
			TopP:                     effectiveTopP,
			FrequencyPenalty:         effectiveFreqPenalty,
			StepTimeout:              timeout,
			Verbose:                  verbose,
			DryRun:                   effectiveDryRun,
			PlanOnly:                 effectivePlanOnly,
			RetryFailed:              effectiveRetryFailed,
			Replan:                   replan,
			MaxFailures:              maxFailures,
			ContextSteps:             contextSteps,
			StepDelay:                delay,
			StepsLimit:               runStepsLimit,
			ProviderName:             providerName,
			ProviderCfg:              provCfg,
			TokenBudget:              tokenBudget,
			CostLimit:                costLimit,
			InnovateMode:             effectiveInnovate,
			Parallel:                 parallelMode,
			MaxParallel:              effectiveMaxParallel,
			InjectContext:            injectContext,
			AdaptiveReplan:           adaptiveReplan,
			ReviewMode:               reviewMode,
			Verify:                   verifyTasks,
			MaxVerifyRetries:         maxVerifyRetries,
			UseMemory:                useMemory,
			Learn:                    learn,
			MemoryLimit:              memoryLimit,
			WebhookURL:               effectiveWebhookURL,
			WebhookEvents:            effectiveWebhookEvents,
			WebhookSecret:            effectiveWebhookSecret,
			Streaming:                streamOutput,
			Notify:                   notifyEnabled,
			GitMode:                  gitMode,
			WorktreeParallel:         worktreeParallel,
			DiagnoseFailures:         diagnoseFailures,
			ContextTokenLimit:        contextTokenLimit,
			Optimize:                 optimizePlan,
			OptimizeInteractive:      optimizeInteractive,
			Metrics:                  runMetrics,
			NoDedup:                  noDedup,
			TagFilter:                runTags,
			ScriptVerify:             scriptVerify,
			AutoSplit:                autoSplit,
			HealRetries:              healRetries,
			NoHeal:                   noHeal,
			RiskCheck:                riskCheck,
			RiskForce:                riskForce,
			Budget:                   cfg.Budget,
			NotifyCfg:                cfg.Notify,
			ClaudeCode:               cfg.ClaudeCode,
			DocsUpdateOnComplete:     docsUpdateOnComplete,
			DocsUpdateFile:           docsUpdateFile,
			CalibrationFactor:        cfg.CalibrationFactor,
			ExtendedThinking:         extendedThinking,
			ThinkingBudget:           thinkingBudget,
			Effort:                   effort,
			TracingEnabled:           cfg.Tracing.Enabled && cfg.Tracing.Endpoint != "",
			AutoPromote:              autoPromote,
			AutoPromoteThresholdDays: autoPromoteThresholdDays,
			CoachMode:                coachMode,
			TaskTimeoutMinutes:       cfg.Orchestrator.TaskTimeoutMinutes,
			MinFreeDiskMB:            minFreeDiskMB(cfg),
			// The review gate's reviewer may run on another provider than the
			// work; with no model of its own it uses config.yaml's for that
			// provider (Task 20357).
			ProviderModels: map[string]string{
				"anthropic":  cfg.Anthropic.Model,
				"openai":     cfg.OpenAI.Model,
				"openrouter": cfg.OpenRouter.Model,
				"ollama":     cfg.Ollama.Model,
				"claudecode": cfg.ClaudeCode.Model,
				"copilot":    cfg.Copilot.Model,
			},
			Resumed:      resume.active,
			Handoff:      resume.handoff,
			HandoffError: resume.err,
		}

		orc, err := orchestrator.New(orchCfg, prov)
		if err != nil {
			return err
		}

		// Wire up role-based provider routing from config.
		if len(cfg.Router.Routes) > 0 {
			for role, routeProvName := range cfg.Router.Routes {
				routeProvCfg := provider.ProviderConfig{
					Name:             routeProvName,
					AnthropicAPIKey:  cfg.Anthropic.APIKey,
					AnthropicBaseURL: cfg.Anthropic.BaseURL,
					OpenAIAPIKey:     cfg.OpenAI.APIKey,
					OpenAIBaseURL:    cfg.OpenAI.BaseURL,
					OllamaBaseURL:    cfg.Ollama.BaseURL,
					OpenRouter:       cfg.OpenRouter.Settings(),
				}
				routeProv, err := provider.Build(routeProvCfg)
				if err != nil {
					return fmt.Errorf("router: role %q provider %q: %w", role, routeProvName, err)
				}
				orc.RegisterRoute(pm.AgentRole(role), routeProv)
			}
		}

		// Persist the resolved provider in state so subsequent runs default to the same provider.
		orc.SetProvider(providerName)

		if continueSteps > 0 {
			orc.AddSteps(continueSteps)
		}
		if effectiveAutoEvolve {
			if err := orc.SetAutoEvolve(true); err != nil {
				return err
			}
		}

		// Build context: support total session timeout via --timeout flag.
		var ctx context.Context
		var cancel context.CancelFunc
		if h := resume.handoff; h != nil && !h.Deadline.IsZero() {
			// The session's deadline is the one the run started with.
			ctx, cancel = context.WithDeadline(context.Background(), h.Deadline)
		} else if runTimeout != "" {
			totalTimeout, err := time.ParseDuration(runTimeout)
			if err != nil {
				return fmt.Errorf("invalid --timeout: %w", err)
			}
			ctx, cancel = context.WithTimeout(context.Background(), totalTimeout)
			fmt.Printf("Session timeout: %s\n", totalTimeout)
		} else {
			ctx, cancel = context.WithCancel(context.Background())
		}
		defer cancel()

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigCh
			// Cancelling interrupts the task in flight rather than waiting for
			// it to finish; the orchestrator returns it to pending, so the
			// next run starts it again (Task 20348).
			fmt.Println("\n⏸ Stopping — the task in progress goes back to pending and the next run picks it up...")
			cancel()
		}()
		if stopArrivedEarly() {
			// A stop sent while this image was starting (Task 20389).
			fmt.Println("\n⏸ Stopping — a stop arrived while this run was moving to a new build...")
			cancel()
		}

		runErr := orc.Run(ctx)

		// Run the on-complete hook if provided and session ended normally.
		if onComplete != "" {
			finalState, _ := state.Load(workdir)
			if finalState != nil && (finalState.Status == "complete" || finalState.Status == "evolving") {
				fmt.Printf("\nRunning --on-complete hook: %s\n", onComplete)
				hookCmd := exec.Command("sh", "-c", onComplete)
				hookCmd.Stdout = os.Stdout
				hookCmd.Stderr = os.Stderr
				if err := hookCmd.Run(); err != nil {
					fmt.Printf("on-complete hook exited with error: %v\n", err)
				}
			}
		}

		return runErr
	},
}

// autoSelectProvider picks a provider based on available environment variables.
// Priority: anthropic > openai > openrouter > claudecode (always available as
// fallback).
func autoSelectProvider() string {
	if os.Getenv("ANTHROPIC_API_KEY") != "" || os.Getenv("CLOOP_ANTHROPIC_API_KEY") != "" {
		return "anthropic"
	}
	if os.Getenv("OPENAI_API_KEY") != "" || os.Getenv("CLOOP_OPENAI_API_KEY") != "" {
		return "openai"
	}
	if config.OpenRouterKeyFromEnv() {
		return "openrouter"
	}
	return "claudecode"
}

// preferProjectChoice lets a project's recorded provider and model outrank the
// built-in defaults in a directory that has no configuration of its own, and
// reports whether the project's model should stand.
//
// That directory is not an odd corner: it is every project seeded onto a remote
// executor, which is sent its state and never its config (a config can hold API
// keys). Before this, Default()'s claudecode outranked the provider recorded in
// the state, so a project on a device ran claudecode whatever it had chosen —
// and failed with "claude: executable file not found" on a device that, for
// the provider it had actually chosen, needed nothing installed (Task 20339).
//
// Anything explicit still wins, exactly as before: a --provider flag,
// CLOOP_PROVIDER, an active profile, or a config file or its database mirror.
func preferProjectChoice(cfg *config.Config, st *state.ProjectState, workdir, flagProvider, profileName string) (keepStateModel bool) {
	if st == nil || flagProvider != "" || profileName != "" || os.Getenv("CLOOP_PROVIDER") != "" ||
		config.Explicit(workdir) {
		return false
	}
	if p := strings.TrimSpace(st.Provider); p != "" {
		cfg.Provider = p
	}
	return strings.TrimSpace(st.Model) != ""
}

// applyEnvOverrides applies CLOOP_* environment variables onto the config.
// Env vars take precedence over config file values but are overridden by CLI flags.
//
//	CLOOP_PROVIDER            → config.Provider
//	CLOOP_ANTHROPIC_API_KEY   → config.Anthropic.APIKey
//	CLOOP_ANTHROPIC_BASE_URL  → config.Anthropic.BaseURL
//	CLOOP_OPENAI_API_KEY      → config.OpenAI.APIKey
//	CLOOP_OPENAI_BASE_URL     → config.OpenAI.BaseURL
//	CLOOP_OLLAMA_BASE_URL     → config.Ollama.BaseURL
//
// CLOOP_OPENROUTER_API_KEY and OPENROUTER_API_KEY are not here: config.Load
// applies them, for every command, and keeps them out of the file on save.
func applyEnvOverrides(cfg *config.Config) {
	if v := os.Getenv("CLOOP_PROVIDER"); v != "" {
		cfg.Provider = v
	}
	if v := os.Getenv("CLOOP_ANTHROPIC_API_KEY"); v != "" {
		cfg.Anthropic.APIKey = v
	}
	if v := os.Getenv("CLOOP_ANTHROPIC_BASE_URL"); v != "" {
		cfg.Anthropic.BaseURL = v
	}
	if v := os.Getenv("CLOOP_OPENAI_API_KEY"); v != "" {
		cfg.OpenAI.APIKey = v
	}
	if v := os.Getenv("CLOOP_OPENAI_BASE_URL"); v != "" {
		cfg.OpenAI.BaseURL = v
	}
	if v := os.Getenv("CLOOP_OLLAMA_BASE_URL"); v != "" {
		cfg.Ollama.BaseURL = v
	}
}

// resolveFloatParam resolves an inference parameter: if flagVal >= 0 it is used;
// otherwise the per-provider config value is returned (nil when not configured).
func resolveFloatParam(flagVal float64, providerName string, cfg *config.Config, param string) *float64 {
	if flagVal >= 0 {
		v := flagVal
		return &v
	}
	// Fall back to per-provider config
	switch param {
	case "temperature":
		switch providerName {
		case "anthropic":
			return cfg.Anthropic.Temperature
		case "openai":
			return cfg.OpenAI.Temperature
		case "openrouter":
			return cfg.OpenRouter.Temperature
		case "ollama":
			return cfg.Ollama.Temperature
		}
	case "top_p":
		switch providerName {
		case "anthropic":
			return cfg.Anthropic.TopP
		case "openai":
			return cfg.OpenAI.TopP
		case "openrouter":
			return cfg.OpenRouter.TopP
		case "ollama":
			return cfg.Ollama.TopP
		}
	case "frequency_penalty":
		if providerName == "openai" {
			return cfg.OpenAI.FrequencyPenalty
		}
	}
	return nil
}

// buildProviderWithFallback builds the primary provider and optionally wraps it
// in a fallback chain if --fallback names are provided.
func buildProviderWithFallback(primaryName string, primaryCfg provider.ProviderConfig, fallbackNames []string, cfg *config.Config) (provider.Provider, error) {
	primary, err := provider.Build(primaryCfg)
	if err != nil {
		return nil, fmt.Errorf("primary provider %q: %w", primaryName, err)
	}

	if len(fallbackNames) == 0 {
		return primary, nil
	}

	providers := []provider.Provider{primary}
	for _, name := range fallbackNames {
		name = strings.TrimSpace(name)
		if name == "" || name == primaryName {
			continue
		}
		fbCfg := provider.ProviderConfig{
			Name:             name,
			AnthropicAPIKey:  cfg.Anthropic.APIKey,
			AnthropicBaseURL: cfg.Anthropic.BaseURL,
			OpenAIAPIKey:     cfg.OpenAI.APIKey,
			OpenAIBaseURL:    cfg.OpenAI.BaseURL,
			OllamaBaseURL:    cfg.Ollama.BaseURL,
			OpenRouter:       cfg.OpenRouter.Settings(),
		}
		fb, err := provider.Build(fbCfg)
		if err != nil {
			return nil, fmt.Errorf("fallback provider %q: %w", name, err)
		}
		providers = append(providers, fb)
	}

	if len(providers) == 1 {
		return primary, nil
	}

	return fallback.New(providers)
}

func init() {
	runCmd.Flags().StringVar(&runModel, "model", "", "Override model for this run")
	runCmd.Flags().StringVar(&runEffort, "effort", "", "Model reasoning-effort level: low, medium, high, xhigh, max (claudecode, copilot and openrouter; empty = provider default)")
	runCmd.Flags().StringVar(&stepTimeout, "step-timeout", "0", "Timeout per step (e.g. 10m, 30m); 0 = disabled (default)")
	runCmd.Flags().StringVar(&runTimeout, "timeout", "", "Total session timeout (e.g. 30m, 2h); 0 = no limit")
	runCmd.Flags().IntVar(&runMaxTokens, "max-tokens", 0, "Max output tokens per step (overrides config provider.max_tokens)")
	runCmd.Flags().Float64Var(&runTemperature, "temperature", -1, "Sampling temperature override (0–1 for Anthropic/Ollama, 0–2 for OpenAI/OpenRouter; -1 = use config/provider default)")
	runCmd.Flags().Float64Var(&runTopP, "top-p", -1, "Top-p nucleus sampling override (0–1; -1 = use config/provider default)")
	runCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output")
	runCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Show prompts without running the provider")
	runCmd.Flags().IntVar(&continueSteps, "add-steps", 0, "Add more steps to max before running")
	runCmd.Flags().IntVar(&runStepsLimit, "steps", 0, "Run at most N steps this session (not persisted; 0 = no session limit)")
	runCmd.Flags().BoolVar(&autoEvolve, "auto-evolve", false, "After goal completion, keep improving the project autonomously")
	runCmd.Flags().StringVar(&runProvider, "provider", "", "AI provider: anthropic, openai, openrouter, ollama, claudecode, copilot")
	runCmd.Flags().BoolVar(&planOnly, "plan-only", false, "Decompose goal into tasks but do not execute them")
	runCmd.Flags().BoolVar(&retryFailed, "retry-failed", false, "Retry tasks that previously failed")
	runCmd.Flags().BoolVar(&replan, "replan", false, "Discard the existing plan and re-decompose the goal")
	runCmd.Flags().IntVar(&maxFailures, "max-failures", 3, "Consecutive task failures before stopping")
	runCmd.Flags().IntVar(&contextSteps, "context-steps", 3, "Recent steps to include in prompts (0 = disable context)")
	runCmd.Flags().StringVar(&stepDelay, "step-delay", "", "Delay between steps (e.g. 5s, 1m)")
	runCmd.Flags().StringVar(&onComplete, "on-complete", "", "Shell command to run when the goal is complete (e.g. 'notify-send done')")
	runCmd.Flags().IntVar(&tokenBudget, "token-budget", 0, "Stop when cumulative tokens (in+out) reach this limit (0 = unlimited)")
	runCmd.Flags().BoolVar(&innovateMode, "innovate", false, "Innovation mode: encourage creative, unconventional features in evolve iterations")
	runCmd.Flags().BoolVar(&parallelMode, "parallel", false, "Run all dependency-ready tasks concurrently")
	runCmd.Flags().IntVarP(&maxParallel, "max-parallel", "j", 0, "Max tasks to run concurrently (implies --parallel; 0 = unlimited)")
	runCmd.Flags().BoolVar(&injectContext, "inject-context", false, "Inject project context (git status, file tree) into task prompts")
	runCmd.Flags().BoolVar(&adaptiveReplan, "adaptive-replan", false, "Re-plan remaining tasks with AI after a failure")
	runCmd.Flags().BoolVar(&reviewMode, "review", false, "Pause before each task for human approval (y/n/skip/quit)")
	runCmd.Flags().BoolVar(&verifyTasks, "verify", false, "Run a second AI verification pass after each TASK_DONE to confirm genuine completion")
	runCmd.Flags().IntVar(&maxVerifyRetries, "max-verify-retries", 2, "Max times a task can be re-queued by verification failure before marking it failed")
	runCmd.Flags().BoolVar(&useMemory, "use-memory", false, "Inject past session learnings into prompts")
	runCmd.Flags().BoolVar(&learn, "learn", false, "Extract key learnings at end of session and store in project memory")
	runCmd.Flags().IntVar(&memoryLimit, "memory-limit", 20, "Max number of memory entries to inject into prompts (0 = all)")
	runCmd.Flags().StringVar(&webhookURL, "webhook-url", "", "HTTP(S) URL to POST lifecycle events to (overrides config webhook.url)")
	runCmd.Flags().StringSliceVar(&webhookEvents, "webhook-events", nil, "Comma-separated events to fire: task_done,task_failed,session_complete,... (default: all)")
	runCmd.Flags().StringVar(&webhookSecret, "webhook-secret", "", "HMAC-SHA256 signing secret; sets X-Hub-Signature-256 on every request (overrides config webhook.secret)")
	runCmd.Flags().StringSliceVar(&fallbackProviders, "fallback", nil, "Fallback provider chain (e.g. --fallback anthropic,openai). Tried in order after primary fails.")
	runCmd.Flags().BoolVar(&streamOutput, "stream", false, "Stream tokens to the terminal as they are generated (anthropic, openai, openrouter, ollama; ignored by claudecode)")
	runCmd.Flags().BoolVar(&notifyEnabled, "notify", false, "Send OS desktop notifications on task done, task failed, and session complete (notify-send on Linux, osascript on macOS)")
	runCmd.Flags().Float64Var(&costLimit, "cost-limit", 0, "Stop when estimated session cost reaches this USD amount (0 = unlimited); warns at 80%")
	runCmd.Flags().BoolVar(&gitMode, "git", false, "Create a git branch per task, commit on done, leave branch on failure (sequential only)")
	runCmd.Flags().BoolVar(&worktreeParallel, "worktree-parallel", false, "With --parallel: isolate each task in a git worktree under .cloop/worktrees/task-<id>/ and merge changes back via a serialized merge queue")
	runCmd.Flags().BoolVar(&diagnoseFailures, "diagnose", false, "Run AI failure diagnosis on TASK_FAILED to analyze root cause and guide retries")
	runCmd.Flags().IntVar(&contextTokenLimit, "context-tokens", 0, "Maximum estimated tokens for step/task-result history in prompts (0 = default 100000); prunes oldest entries when exceeded")
	runCmd.Flags().BoolVar(&optimizePlan, "optimize", false, "Run AI plan optimizer before execution to suggest reordering, splits, merges, and flag issues")
	runCmd.Flags().BoolVar(&optimizeInteractive, "optimize-interactive", false, "Prompt before applying optimizer reordering (default: apply automatically)")
	runCmd.Flags().StringVar(&metricsAddr, "metrics-addr", "", "Start a Prometheus /metrics HTTP server on this address (e.g. :9090); writes metrics.json to .cloop/ at plan completion")
	runCmd.Flags().BoolVar(&noDedup, "no-dedup", false, "auto-evolve: disable semantic task deduplication (inject all discovered tasks without filtering duplicates)")
	runCmd.Flags().StringSliceVar(&runTags, "tags", nil, "Restrict execution to tasks matching any of the given tags (comma-separated or repeated --tags flag)")
	runCmd.Flags().BoolVar(&scriptVerify, "script-verify", false, "After each TASK_DONE, generate and run an AI shell script that confirms the task was accomplished; marks task failed if the script exits non-zero")
	runCmd.Flags().StringVar(&runProfile, "profile", "", "Named configuration profile to apply (overrides the active profile set by 'cloop profile use')")
	runCmd.Flags().BoolVar(&autoSplit, "auto-split", false, "Automatically decompose a task into subtasks when it has failed 2+ times (sequential only)")
	runCmd.Flags().BoolVar(&multiAgentMode, "multi-agent", false, "Run each task through a three-pass specialist pipeline: architect→coder→reviewer (sequential only). Each pass uses a distinct system prompt; the reviewer's verdict overrides the coder's signal. Sub-agent outputs are stored as .cloop/tasks/<id>-<slug>-multiagent/{architect,coder,reviewer}.txt")
	runCmd.Flags().BoolVar(&postReview, "post-review", false, "After each TASK_DONE run an AI code review on `git diff HEAD~1` and store the verdict as a task annotation (sequential only). Can also be enabled via hooks.post_task_review in config.")
	runCmd.Flags().IntVar(&healRetries, "heal-retries", 0, "Max auto-heal re-attempts after TASK_FAILED before permanently marking the task failed (0 = default 2); each attempt diagnoses the failure and retries with a modified prompt")
	runCmd.Flags().BoolVar(&noHeal, "no-heal", false, "Disable the auto-heal loop — TASK_FAILED immediately marks the task failed without any re-attempt")
	runCmd.Flags().BoolVar(&riskCheck, "risk-check", false, "Run AI risk assessment before each task; abort tasks with CRITICAL findings (use --force to override)")
	runCmd.Flags().BoolVar(&riskForce, "force", false, "With --risk-check, execute tasks even when CRITICAL risk findings are present (prints a warning)")
	runCmd.Flags().IntVar(&consensusN, "consensus", 0, "For critical tasks (P0/P1 or tagged 'critical'), fan out to up to N providers in parallel and use an AI judge to select the best response (0 = disabled)")
	runCmd.Flags().BoolVar(&noContextInject, "no-context-inject", false, "Disable automatic codebase context snippet injection in task prompts (keyword-matched source files are injected by default)")
	runCmd.Flags().BoolVar(&requireApproval, "require-approval", false, "Require interactive approval (y/n/skip/edit) before executing P0/P1 tasks or tasks with requires_approval:true; pre-approved tasks (via 'cloop task approve') are not re-prompted")
	runCmd.Flags().BoolVar(&skipClarify, "skip-clarify", false, "Skip the interactive goal clarification Q&A dialog before plan decomposition (useful for automation and CI)")
	runCmd.Flags().BoolVar(&autoEvalRun, "auto-eval", false, "Automatically score each successful task with the default quality rubric and save to .cloop/evals/<task-id>.json (sequential only)")
	runCmd.Flags().BoolVar(&noCache, "no-cache", false, "Disable the disk-based AI response cache for this run")
	runCmd.Flags().StringVar(&cacheTTL, "cache-ttl", "", "Response cache TTL (e.g. 1h, 48h); default 24h")
	runCmd.Flags().IntVar(&cacheMaxSize, "cache-max-size", 0, "Maximum number of cached entries before LRU eviction (default 100)")
	runCmd.Flags().BoolVar(&mockMode, "mock", false, "Use the deterministic offline mock provider (shorthand for --provider mock); responses loaded from .cloop/mock_responses.yaml")
	runCmd.Flags().BoolVar(&docsUpdateOnComplete, "docs-update", false, "AI-refresh all tracked documentation files (README.md, CONTRIBUTING.md, etc.) automatically when the plan finishes")
	runCmd.Flags().StringVar(&docsUpdateFile, "docs-update-file", "", "Limit --docs-update to a single file (e.g. README.md)")
	runCmd.Flags().BoolVar(&extendedThinking, "think", false, "Enable extended thinking/reasoning mode (Anthropic: thinking block; OpenAI o-series: reasoning_effort)")
	runCmd.Flags().IntVar(&thinkingBudget, "think-budget", 8000, "Token budget for reasoning content (--think); maps to budget_tokens for Anthropic, reasoning_effort for OpenAI o-series")
	runCmd.Flags().BoolVar(&autoPromote, "auto-promote", false, "Automatically escalate task priorities when deadlines are within the threshold (see --promote-threshold)")
	runCmd.Flags().IntVar(&autoPromoteThresholdDays, "promote-threshold", 3, "Days-remaining window used by --auto-promote to trigger priority escalation (default 3)")
	runCmd.Flags().StringVar(&requireCommitted, "require-committed", "", "A task is done only once the changes it made are committed: --require-committed, --require-committed=pushed (and on the branch's upstream), --require-committed=off. Stored with the project")
	runCmd.Flags().Lookup("require-committed").NoOptDefVal = pm.CommitRequireCommitted
	runCmd.Flags().StringVar(&requirementsGate, "requirements-gate", "", "A task is done only once its requirements pass: linked (the ones it implements), linked+must (and every approved must requirement), or off. Stored with the project (see cloop requirements gate)")
	runCmd.Flags().BoolVar(&followBuilds, "follow-builds", false, "Adopt a newly deployed cloop build at the next task boundary instead of running the build this run started with until it ends (host-process runs on Linux; --follow-builds=false turns it off). Stored with the project")
	runCmd.Flags().BoolVar(&exposeThinking, "expose-thinking", false, "Show what the model thinks and does while it works: its thinking, what it says, the tools it calls and the same of its sub-agents, in this output and in the dashboard's Live Output (--expose-thinking=false turns it off). Stored with the project")
	runCmd.Flags().BoolVar(&coachMode, "coach", false, "Before each task, run an AI coaching session with 3-5 actionable tips, a key clarifying question, and success criteria (sequential only)")
	acceptRemovedPMFlag(runCmd)
	rootCmd.AddCommand(runCmd)
}

// acceptRemovedPMFlag gives c a --pm flag that does nothing. --pm once
// switched on planning: the goal decomposed into tasks that are then worked
// one by one. Every run has worked that way since May 2026, when the flag was
// removed, but the dashboard's New Project dialog, `cloop watch --auto-run`,
// `cloop serve`'s /run/start, voice commands and the example recipe kept
// passing it, and the help text kept telling people to. Each of those then
// stopped at "unknown flag: --pm" (Task 20491). The flag is hidden from help,
// and using it prints a one-line deprecation notice.
func acceptRemovedPMFlag(c *cobra.Command) {
	c.Flags().Bool("pm", false, "")
	if err := c.Flags().MarkDeprecated("pm", "every run plans its tasks from the goal; drop --pm"); err != nil {
		panic(err) // the flag was registered on the line above
	}
}

// buildHooksConfig converts a config.HooksConfig into the runtime hooks.Config
// used by the orchestrator, parsing the timeout string and falling back to
// hooks.DefaultTimeout when unset or malformed (with a warning to stderr).
func buildHooksConfig(c config.HooksConfig) hooks.Config {
	timeout, err := hooks.ParseTimeout(c.Timeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v; using default %s\n", err, hooks.DefaultTimeout)
		timeout = 0
	}
	return hooks.Config{
		PreTask:        c.PreTask,
		PostTask:       c.PostTask,
		PrePlan:        c.PrePlan,
		PostPlan:       c.PostPlan,
		PostTaskReview: c.PostTaskReview,
		Timeout:        timeout,
	}
}
