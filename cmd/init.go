package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/blechschmidt/cloop/pkg/boundedread"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/profile"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
	"github.com/blechschmidt/cloop/pkg/state"
	clooptemplate "github.com/blechschmidt/cloop/pkg/template"
	"github.com/blechschmidt/cloop/pkg/wizard"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	maxSteps        int
	instructions    string
	model           string
	initEffort      string
	initProvider    string
	initTemplate    string
	initProfile     string
	initMaxMinutes  int
	initSkipClarify bool
	initInteractive bool
)

var initCmd = &cobra.Command{
	Use:   "init [goal]",
	Short: "Initialize a new cloop project with a goal",
	Long: `Set the project goal that cloop will work towards autonomously.

Examples:
  cloop init "Build a Go REST API with SQLite, JWT auth, and user CRUD"
  cloop init --max-steps 20 "Refactor the codebase to use clean architecture"
  cloop init --provider anthropic --model claude-opus-4-6 "Build a CLI tool"
  cloop init --provider ollama --model llama3.2 "Write unit tests for this package"
  cloop init --template web-app "My e-commerce site"
  cloop init --template api-service
  cloop init --template security-audit`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		workdir, _ := os.Getwd()

		// ── Interactive wizard ────────────────────────────────────────────────
		// Launch when -i/--interactive is set, OR when no args/flags that would
		// define a goal are present and stdin is a TTY.
		autoInteractive := len(args) == 0 && initTemplate == "" && !cmd.Flags().Changed("provider") && wizard.IsTTY()
		if initInteractive || autoInteractive {
			res, err := wizard.Run()
			if err != nil {
				return err
			}
			// Map wizard result back onto the flag variables so the rest of the
			// function (profile, template, state init) works without changes.
			if len(args) == 0 {
				args = []string{res.Goal}
			}
			if res.Provider != "" && !cmd.Flags().Changed("provider") {
				initProvider = res.Provider
			}
			if res.Model != "" && !cmd.Flags().Changed("model") {
				model = res.Model
			}
			if res.MaxSteps > 0 && !cmd.Flags().Changed("max-steps") {
				maxSteps = res.MaxSteps
			}
			if res.MaxParallel > 0 {
				// Write max_parallel into config.yaml after init via a deferred action.
				defer func(mp int) {
					cfg, _ := config.Load(workdir)
					if cfg == nil {
						cfg = config.Default()
					}
					if cfg.MaxParallel == 0 {
						cfg.MaxParallel = mp
						_ = config.Save(workdir, cfg)
					}
				}(res.MaxParallel)
			}
			if res.APIKey != "" {
				// Persist the API key into config.yaml.
				defer func(provider, key string) {
					cfg, _ := config.Load(workdir)
					if cfg == nil {
						cfg = config.Default()
					}
					switch provider {
					case "anthropic":
						if cfg.Anthropic.APIKey == "" {
							cfg.Anthropic.APIKey = key
						}
					case "openai":
						if cfg.OpenAI.APIKey == "" {
							cfg.OpenAI.APIKey = key
						}
					case "openrouter":
						if cfg.OpenRouter.APIKey == "" {
							cfg.OpenRouter.APIKey = key
						}
					}
					_ = config.Save(workdir, cfg)
				}(res.Provider, res.APIKey)
			}
		}

		// Resolve template (if requested) before determining goal.
		var tmpl *clooptemplate.Template
		if initTemplate != "" {
			var err error
			tmpl, err = clooptemplate.Get(initTemplate)
			if err != nil {
				return err
			}
		}

		// Determine goal: explicit arg > template default > error.
		var goal string
		if len(args) == 1 {
			goal = args[0]
		} else if tmpl != nil {
			goal = tmpl.Goal
		} else {
			return fmt.Errorf("a goal argument is required when --template is not specified")
		}

		// Check for existing state
		if _, err := state.Load(workdir); err == nil {
			color.Yellow("⚠ Existing cloop project found. Overwriting.")
		}

		s, err := state.Init(workdir, goal, maxSteps)
		if err != nil {
			return fmt.Errorf("failed to initialize: %w", err)
		}

		// Apply named profile before explicit flags so flags always win.
		activeProfileName := initProfile
		if activeProfileName == "" {
			activeProfileName = profile.GetActive()
		}
		if activeProfileName != "" {
			if prof, err := profile.Get(activeProfileName); err == nil {
				cfg, _ := config.Load(workdir)
				if cfg == nil {
					cfg = config.Default()
				}
				profile.Apply(*prof, cfg)
				if s.Provider == "" && cfg.Provider != "" {
					s.Provider = cfg.Provider
				}
				// Derive model from the profile-applied config if not already set.
				if s.Model == "" {
					s.Model = cfg.ModelFor(cfg.Provider)
				}
			} else {
				color.Yellow("⚠ profile %q not found: %v", activeProfileName, err)
			}
		}

		if instructions != "" {
			s.Instructions = instructions
		}
		if model != "" {
			s.Model = model
		}
		if initEffort != "" {
			if !provider.ValidEffort(initEffort) {
				return fmt.Errorf("invalid --effort %q — valid: %s", initEffort, strings.Join(provider.EffortLevels, ", "))
			}
			s.Effort = initEffort
		}
		if initProvider != "" {
			s.Provider = initProvider
		}
		// All projects use PM mode now (Task 20067 removed non-PM mode).
		s.PMMode = true
		if initMaxMinutes > 0 {
			s.DefaultMaxMinutes = initMaxMinutes
		}
		if initSkipClarify {
			s.SkipClarify = true
		}
		// Apply template: pre-populate the plan with template tasks so
		// 'cloop run' executes them directly without calling the AI
		// decomposition step.
		if tmpl != nil {
			s.Plan = tmpl.ToPlan()
			// Allow a custom goal to override the template default.
			if len(args) == 1 {
				s.Plan.Goal = goal
			}
		}
		if err := s.Save(); err != nil {
			return err
		}

		// Write config.yaml if provider was specified and config doesn't exist
		if initProvider != "" {
			cfg, _ := config.Load(workdir)
			if cfg == nil {
				cfg = config.Default()
			}
			cfg.Provider = initProvider
			// OpenRouter has no default model, and `cloop config validate`
			// and every one-off command read it from openrouter.model, so the
			// model chosen here goes there too.
			if initProvider == openrouter.ProviderName && model != "" && cfg.OpenRouter.Model == "" {
				if err := openrouter.ValidateModel(model); err != nil {
					color.Yellow("⚠ %v — set one with: cloop config set openrouter.model <slug>", err)
				} else {
					cfg.OpenRouter.Model = model
				}
			}
			if err := config.Save(workdir, cfg); err != nil {
				color.Yellow("⚠ Could not write config.yaml: %v", err)
			}
		} else {
			// Write default config if none exists
			config.WriteDefault(workdir)
		}

		// Ensure .cloop/env.yaml is in .gitignore so secrets are not committed.
		ensureGitignore(workdir, ".cloop/env.yaml")

		color.Green("✓ cloop initialized")
		fmt.Printf("  Goal: %s\n", goal)
		if tmpl != nil {
			fmt.Printf("  Template: %s (%s)\n", tmpl.Name, tmpl.Description)
			fmt.Printf("  Tasks: %d pre-defined tasks loaded (skipping AI decomposition)\n", len(tmpl.Tasks))
		}
		fmt.Printf("  Max steps: %d\n", maxSteps)
		fmt.Printf("  State: %s\n", state.DBPath(workdir))
		fmt.Printf("  Config: %s\n", config.ConfigPath(workdir))

		prov := initProvider
		if prov == "" {
			prov = "claudecode (default)"
		}
		fmt.Printf("  Provider: %s\n", prov)

		if model != "" {
			fmt.Printf("  Model: %s\n", model)
		}
		if initEffort != "" {
			fmt.Printf("  Effort: %s\n", initEffort)
		}
		if instructions != "" {
			fmt.Printf("  Instructions: %s\n", instructions)
		}
		if tmpl != nil {
			fmt.Printf("\nPre-defined tasks loaded from template '%s'. Run 'cloop run' to execute them.\n", tmpl.Name)
		} else {
			fmt.Printf("\nRun 'cloop run' to decompose your goal into tasks and execute them.\n")
		}
		return nil
	},
}

// ensureGitignore appends entry to .gitignore in workDir if it is not already present.
// Creates the file if it does not exist.
func ensureGitignore(workDir, entry string) {
	giPath := workDir + "/.gitignore"
	// 1 MiB cap — .gitignore is a tiny patterns file; if it's larger than
	// that the file is suspect and we'd rather skip the dedupe scan than
	// pull a huge buffer into memory.
	data, _ := boundedread.ReadFile(giPath, 1<<20)
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == entry {
			return // already present
		}
	}
	f, err := os.OpenFile(giPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	// Ensure new line separation.
	if len(data) > 0 && data[len(data)-1] != '\n' {
		f.WriteString("\n")
	}
	f.WriteString(entry + "\n")
}

func init() {
	initCmd.Flags().IntVar(&maxSteps, "max-steps", 0, "Maximum number of autonomous steps (0 = unlimited)")
	initCmd.Flags().StringVar(&instructions, "instructions", "", "Additional instructions/constraints for the AI")
	initCmd.Flags().StringVar(&model, "model", "", "Model to use (provider-specific)")
	initCmd.Flags().StringVar(&initEffort, "effort", "", "Model reasoning-effort level: low, medium, high, xhigh, max (claudecode and copilot; empty = provider default)")
	initCmd.Flags().StringVar(&initProvider, "provider", "", "AI provider: anthropic, openai, openrouter, ollama, claudecode (default), copilot")
	initCmd.Flags().StringVar(&initTemplate, "template", "", "Bootstrap from a built-in template ("+clooptemplate.NamesString()+")")
	initCmd.Flags().StringVar(&initProfile, "profile", "", "Named configuration profile to apply (overrides the active profile)")
	initCmd.Flags().IntVar(&initMaxMinutes, "max-minutes", 0, "Default per-task execution time budget in minutes for this project (0 = no limit)")
	initCmd.Flags().BoolVar(&initSkipClarify, "skip-clarify", false, "Skip the interactive goal clarification Q&A dialog before plan decomposition")
	initCmd.Flags().BoolVarP(&initInteractive, "interactive", "i", false, "Launch the step-by-step interactive setup wizard")
	acceptRemovedPMFlag(initCmd)
	rootCmd.AddCommand(initCmd)
}
