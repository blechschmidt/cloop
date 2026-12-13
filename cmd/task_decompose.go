package cmd

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/clijson"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/decompose"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/requirements"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	decomposeDepth    int
	decomposeDryRun   bool
	decomposeProvider string
	decomposeModel    string
	decomposeTimeout  string
	decomposeJSON     bool
)

// decomposePreview is what `cloop task decompose --dry-run --json` reports:
// the dashboard's Split preview, which the hub dispatches to the project's
// executor rather than calling the model itself (Task 20442).
type decomposePreview struct {
	ParentID    int                    `json:"parent_id"`
	ParentTitle string                 `json:"parent_title"`
	SubTasks    []decomposePreviewTask `json:"subtasks"`
}

type decomposePreviewTask struct {
	Title            string `json:"title"`
	Description      string `json:"description"`
	Role             string `json:"role,omitempty"`
	EstimatedMinutes int    `json:"estimated_minutes,omitempty"`
	// Requirements are the parent's approved requirements the sub-task
	// makes hold (Task 20463).
	Requirements []int `json:"requirements,omitempty"`
}

var taskDecomposeCmd = &cobra.Command{
	Use:   "decompose <id>",
	Short: "Recursively expand a complex task into 3-7 AI-generated sub-tasks",
	Long: `Ask the AI to break a single complex task into 3-7 concrete sub-tasks.

Sub-tasks:
  - Inherit the parent task's tags and assignee
  - Are assigned sequential IDs (maxID+1, maxID+2, …) and displayed as
    <parent-id>.1, <parent-id>.2, … in the preview
  - Are wired sequentially: sub-task N+1 depends on sub-task N
  - The first sub-task depends on the (now skipped) parent
  - The parent task is marked 'skipped' with annotation 'Decomposed into sub-tasks'

Use --depth 2 to recursively decompose each generated sub-task one more level.
Use --dry-run to preview the proposed sub-tasks without modifying state.

Examples:
  cloop task decompose 5
  cloop task decompose 5 --depth 2
  cloop task decompose 5 --dry-run
  cloop task decompose 5 --provider anthropic --model claude-opus-4-5`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		// With --json every failure is reported framed too, so the hub shows
		// the reason rather than whatever else shared the output stream.
		fail := func(err error) error {
			if decomposeJSON {
				return failFramed(err)
			}
			return err
		}
		if decomposeJSON && !decomposeDryRun {
			return fail(fmt.Errorf("--json reports a preview: pass --dry-run as well"))
		}
		workdir, _ := os.Getwd()

		s, err := state.Load(workdir)
		if err != nil {
			return fail(err)
		}
		if !s.PMMode || s.Plan == nil || len(s.Plan.Tasks) == 0 {
			return fail(fmt.Errorf("no task plan found — run 'cloop run' to create one"))
		}

		taskID, err := strconv.Atoi(args[0])
		if err != nil {
			return fail(fmt.Errorf("invalid task ID %q: must be a number", args[0]))
		}

		// Validate task exists.
		var rootTask *pm.Task
		for _, t := range s.Plan.Tasks {
			if t.ID == taskID {
				rootTask = t
				break
			}
		}
		if rootTask == nil {
			return fail(fmt.Errorf("task %d not found: %w", taskID, statedb.ErrTaskNotFound))
		}

		if decomposeDepth < 1 {
			decomposeDepth = 1
		}
		if decomposeDepth > 5 {
			return fail(fmt.Errorf("--depth must be between 1 and 5"))
		}

		// Build provider.
		cfg, err := config.Load(workdir)
		if err != nil {
			return fail(fmt.Errorf("loading config: %w", err))
		}
		applyEnvOverrides(cfg)

		pName := decomposeProvider
		if pName == "" {
			pName = cfg.Provider
		}
		if pName == "" && s.Provider != "" {
			pName = s.Provider
		}
		if pName == "" {
			pName = autoSelectProvider()
		}

		model := decomposeModel
		if model == "" {
			model = cfg.ModelFor(pName)
		}
		if model == "" {
			model = s.Model
		}

		provCfg := provider.ProviderConfig{
			Name:              pName,
			AnthropicAPIKey:   cfg.Anthropic.APIKey,
			AnthropicBaseURL:  cfg.Anthropic.BaseURL,
			OpenAIAPIKey:      cfg.OpenAI.APIKey,
			OpenAIBaseURL:     cfg.OpenAI.BaseURL,
			OllamaBaseURL:     cfg.Ollama.BaseURL,
			OpenRouter:        cfg.OpenRouter.Settings(),
			MockResponsesFile: cfg.Mock.ResponsesFile,
		}
		prov, err := provider.Build(provCfg)
		if err != nil {
			return fail(fmt.Errorf("provider: %w", err))
		}

		timeout := 5 * time.Minute
		if decomposeTimeout != "" {
			timeout, err = time.ParseDuration(decomposeTimeout)
			if err != nil {
				return fail(fmt.Errorf("invalid timeout: %w", err))
			}
		}

		opts := provider.Options{
			Model:   model,
			WorkDir: workdir,
			Timeout: timeout,
		}

		// The requirements the task implements (Task 20463): the split must
		// cover them, and each sub-task keeps the ones it makes hold. On a
		// device the seed brought the ones the plan links. Best effort: a
		// split without them still splits.
		var reqs []requirements.Requirement
		if len(rootTask.Requirements) > 0 {
			if db, err := statedb.Open(state.DBPath(workdir)); err == nil {
				reqs, _ = db.AsProject().Requirements()
				db.Close()
			}
		}

		if decomposeJSON {
			// One level, whatever --depth says: a preview proposes sub-tasks
			// for the task asked about, and nothing is injected to recurse into.
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			res, err := decompose.DecomposeWith(ctx, prov, opts, s.Plan, taskID, reqs)
			if err != nil {
				return fail(err)
			}
			out := decomposePreview{ParentID: res.Parent.ID, ParentTitle: res.Parent.Title,
				SubTasks: make([]decomposePreviewTask, 0, len(res.SubTasks))}
			for _, st := range res.SubTasks {
				out.SubTasks = append(out.SubTasks, decomposePreviewTask{
					Title:            st.Title,
					Description:      st.Description,
					Role:             string(st.Role),
					EstimatedMinutes: st.EstimatedMinutes,
					Requirements:     st.Requirements,
				})
			}
			return clijson.Emit(os.Stdout, out)
		}

		// Deep-copy plan so we can preview before committing.
		planCopy := deepCopyPlan(s.Plan)

		ctx, cancel := context.WithTimeout(context.Background(), timeout*time.Duration(decomposeDepth))
		defer cancel()

		headerColor := color.New(color.FgCyan, color.Bold)
		warnColor := color.New(color.FgYellow)
		dimColor := color.New(color.Faint)
		successColor := color.New(color.FgGreen)

		headerColor.Printf("Decomposing task %d: %s\n\n", rootTask.ID, rootTask.Title)

		// Recursively decompose with a queue of (taskID, currentDepth, parentLabel).
		type queueItem struct {
			taskID      int
			depth       int
			parentLabel string
		}

		queue := []queueItem{{taskID: taskID, depth: decomposeDepth, parentLabel: fmt.Sprintf("%d", taskID)}}
		totalInjected := 0

		for len(queue) > 0 {
			item := queue[0]
			queue = queue[1:]

			// Find task in the copy.
			var task *pm.Task
			for _, t := range planCopy.Tasks {
				if t.ID == item.taskID {
					task = t
					break
				}
			}
			if task == nil {
				continue
			}

			fmt.Printf("Asking AI to decompose task %d: %s...\n", task.ID, task.Title)

			res, decompErr := decompose.DecomposeWith(ctx, prov, opts, planCopy, item.taskID, reqs)
			if decompErr != nil {
				return fmt.Errorf("decompose task %d: %w", item.taskID, decompErr)
			}

			if len(res.SubTasks) == 0 {
				warnColor.Printf("  No sub-tasks produced for task %d.\n\n", item.taskID)
				continue
			}

			// Print preview with dot-notation IDs.
			fmt.Printf("\n  Sub-tasks for task %s:\n", item.parentLabel)
			for i, st := range res.SubTasks {
				label := fmt.Sprintf("%s.%d", item.parentLabel, i+1)
				rolePart := ""
				if st.Role != "" {
					rolePart = fmt.Sprintf(" [%s]", st.Role)
				}
				warnColor.Printf("    %s%s %s\n", label, rolePart, st.Title)
				if st.Description != "" {
					dimColor.Printf("         %s\n", truncateStr(st.Description, 110))
				}
				if len(st.Tags) > 0 {
					dimColor.Printf("         tags: %s\n", strings.Join(st.Tags, ", "))
				}
				if st.EstimatedMinutes > 0 {
					dimColor.Printf("         est: %d min\n", st.EstimatedMinutes)
				}
				if len(st.Requirements) > 0 {
					dimColor.Printf("         covers:%s\n", taskLinkKeys(st))
				}
			}
			fmt.Println()

			if !decomposeDryRun {
				// Inject into the plan copy.
				injected := decompose.InjectSubTasks(planCopy, res)
				totalInjected += len(injected)

				// If more depth, queue each sub-task for further decomposition.
				if item.depth > 1 {
					for i, st := range injected {
						label := fmt.Sprintf("%s.%d", item.parentLabel, i+1)
						queue = append(queue, queueItem{
							taskID:      st.ID,
							depth:       item.depth - 1,
							parentLabel: label,
						})
					}
				}
			}
		}

		if decomposeDryRun {
			warnColor.Printf("Dry run — no changes saved.\n")
			return nil
		}

		if totalInjected == 0 {
			warnColor.Printf("No sub-tasks were injected.\n")
			return nil
		}

		// Commit the modified plan.
		s.Plan = planCopy
		if err := s.Save(); err != nil {
			return fmt.Errorf("saving state: %w", err)
		}

		successColor.Printf("Decomposition complete: %d sub-task(s) injected.\n", totalInjected)
		dimColor.Printf("Parent task %d marked skipped with annotation.\n", taskID)
		dimColor.Printf("Run 'cloop task list' to view the updated plan.\n")
		return nil
	},
}

func init() {
	taskDecomposeCmd.Flags().IntVar(&decomposeDepth, "depth", 1, "Number of decomposition levels (1 = single level, 2 = recursive)")
	taskDecomposeCmd.Flags().BoolVar(&decomposeDryRun, "dry-run", false, "Print proposed sub-tasks without saving changes")
	taskDecomposeCmd.Flags().StringVar(&decomposeProvider, "provider", "", "AI provider to use (anthropic, openai, openrouter, ollama, claudecode)")
	taskDecomposeCmd.Flags().StringVar(&decomposeModel, "model", "", "Model override for the AI provider")
	taskDecomposeCmd.Flags().StringVar(&decomposeTimeout, "timeout", "5m", "Timeout per AI call (e.g. 2m, 300s)")
	taskDecomposeCmd.Flags().BoolVar(&decomposeJSON, "json", false, "With --dry-run, report the proposal as framed JSON (for the hub)")
	taskCmd.AddCommand(taskDecomposeCmd)
}
