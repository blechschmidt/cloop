package cmd

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/attachments"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/taskadd"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	addDesc       string
	addPriority   int
	addDeps       string
	addRole       string
	addCondition  string
	addDeadline   string
	addMaxMinutes int
	addNoAI       bool
	addAuto       bool
	addProvider   string
	addModel      string
	addTimeout    string
	addReqs       []string
	addInputFiles []string
)

var taskAddCmd = &cobra.Command{
	Use:   "add <description>",
	Short: "Add a new task using AI to structure the description",
	Long: `Add a new task to the plan. By default, the configured AI provider
structures the free-form description into a proper task with title,
description, priority, estimated duration, tags, and suggested dependencies.

The proposed task is previewed and you are prompted for confirmation before
it is appended to the plan. Use --auto to skip confirmation, or --no-ai to
bypass the AI step and add the description as the title directly.

Examples:
  cloop task add "we need to refactor the auth module to use JWT tokens"
  cloop task add "set up CI pipeline with GitHub Actions" --auto
  cloop task add "add unit tests for the payment service" --provider anthropic
  cloop task add "write release notes" --no-ai --priority 5
  cloop task add "make config errors exit non-zero" --no-ai --requirement R-3
  cloop task add "implement the API in the spec" --no-ai --input-file spec.pdf --input-file examples.json

--input-file attaches a file to the new task as an input file: every attempt at
the task is given a copy, named in the agent's prompt and in $CLOOP_TASK_INPUTS.`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		description := strings.Join(args, " ")

		workdir, _ := os.Getwd()
		s, err := state.Load(workdir)
		if err != nil {
			return err
		}
		if !s.PMMode {
			return fmt.Errorf("no task plan yet — run 'cloop run' first to create one")
		}
		if s.Plan == nil {
			s.Plan = pm.NewPlan(s.Goal)
		}
		// Checked before anything else, so a mistyped requirement costs no
		// model call.
		reqLinks, err := taskRequirementLinks(workdir, addReqs, nil)
		if err != nil {
			return err
		}
		// So is every input file, so a task is not added only for its file
		// to be refused.
		if err := checkInputFiles(workdir, addInputFiles); err != nil {
			return err
		}

		// --no-ai: simple add without AI structuring (legacy behavior)
		if addNoAI {
			return addTaskDirect(s, description, reqLinks)
		}

		// Build provider
		cfg, err := config.Load(workdir)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		applyEnvOverrides(cfg)

		pName := addProvider
		if pName == "" {
			pName = cfg.Provider
		}
		if pName == "" && s.Provider != "" {
			pName = s.Provider
		}
		if pName == "" {
			pName = autoSelectProvider()
		}

		model := addModel
		if model == "" {
			model = cfg.ModelFor(pName)
		}
		if model == "" {
			model = s.Model
		}

		provCfg := provider.ProviderConfig{
			Name:             pName,
			AnthropicAPIKey:  cfg.Anthropic.APIKey,
			AnthropicBaseURL: cfg.Anthropic.BaseURL,
			OpenAIAPIKey:     cfg.OpenAI.APIKey,
			OpenAIBaseURL:    cfg.OpenAI.BaseURL,
			OllamaBaseURL:    cfg.Ollama.BaseURL,
			OpenRouter:       cfg.OpenRouter.Settings(),
		}
		prov, err := provider.Build(provCfg)
		if err != nil {
			return fmt.Errorf("provider: %w", err)
		}

		timeout := 3 * time.Minute
		if addTimeout != "" {
			timeout, err = time.ParseDuration(addTimeout)
			if err != nil {
				return fmt.Errorf("invalid timeout: %w", err)
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		opts := provider.Options{
			Model:   model,
			Timeout: timeout,
		}

		headerColor := color.New(color.FgCyan, color.Bold)
		headerColor.Printf("Structuring task with AI...\n\n")

		spec, err := taskadd.Enrich(ctx, prov, opts, description, s.Plan)
		if err != nil {
			return fmt.Errorf("AI structuring failed: %w\n\nUse --no-ai to add without AI structuring.", err)
		}

		if !addAuto {
			// Interactive refinement REPL
			scanner := bufio.NewScanner(os.Stdin)
			var accepted bool
			spec, accepted, err = taskadd.Refine(ctx, prov, opts, description, spec, s.Plan, scanner)
			if err != nil {
				return fmt.Errorf("refinement error: %w", err)
			}
			if !accepted {
				return nil
			}
		}

		// Determine ID
		maxID := 0
		for _, t := range s.Plan.Tasks {
			if t.ID > maxID {
				maxID = t.ID
			}
		}

		// Priority override from flag
		priority := spec.Priority
		if cmd.Flags().Changed("priority") {
			priority = addPriority
		}

		// Validate suggested dependencies exist in the plan
		deps := spec.SuggestedDependsOn
		if cmd.Flags().Changed("depends-on") {
			deps, err = parseDeps(addDeps)
			if err != nil {
				return err
			}
		} else {
			// Filter out any suggested dep IDs that don't exist in the plan
			planIDs := make(map[int]bool, len(s.Plan.Tasks))
			for _, t := range s.Plan.Tasks {
				planIDs[t.ID] = true
			}
			valid := deps[:0:0]
			for _, id := range deps {
				if planIDs[id] {
					valid = append(valid, id)
				}
			}
			deps = valid
		}

		role := pm.AgentRole(spec.Role)
		if cmd.Flags().Changed("role") {
			role = pm.AgentRole(addRole)
		}

		taskCondition := addCondition // may be empty

		var deadlinePtr *time.Time
		if addDeadline != "" {
			dl, err := pm.ParseDeadline(addDeadline)
			if err != nil {
				return fmt.Errorf("invalid deadline: %w", err)
			}
			deadlinePtr = &dl
		}

		maxMin := addMaxMinutes // may be 0 (no limit)

		task := &pm.Task{
			ID:               maxID + 1,
			Title:            spec.Title,
			Description:      spec.Description,
			Priority:         priority,
			Role:             role,
			DependsOn:        deps,
			Tags:             spec.Tags,
			EstimatedMinutes: spec.EstimatedMinutes,
			Condition:        taskCondition,
			Deadline:         deadlinePtr,
			MaxMinutes:       maxMin,
			Requirements:     reqLinks,
			Status:           pm.TaskPending,
		}
		s.Plan.Tasks = append(s.Plan.Tasks, task)

		if err := s.Save(); err != nil {
			return err
		}

		color.New(color.FgGreen).Printf("Added task %d: %s (priority %d)\n", task.ID, task.Title, task.Priority)
		if len(reqLinks) > 0 {
			fmt.Printf("  Implements: %s\n", requirementKeys(reqLinks))
		}

		return attachInputFiles(workdir, task.ID, addInputFiles)
	},
}

// addTaskDirect adds a task directly without AI, using the description as the title.
// This preserves backward-compatible behavior when --no-ai is specified.
// reqLinks are the requirements it implements, already checked.
func addTaskDirect(s *state.ProjectState, description string, reqLinks []int) error {
	maxID := 0
	for _, t := range s.Plan.Tasks {
		if t.ID > maxID {
			maxID = t.ID
		}
	}

	priority := addPriority
	if priority == 0 {
		maxPriority := 0
		for _, t := range s.Plan.Tasks {
			if t.Priority > maxPriority {
				maxPriority = t.Priority
			}
		}
		priority = maxPriority + 1
	}

	deps, err := parseDeps(addDeps)
	if err != nil {
		return err
	}

	var deadlinePtr *time.Time
	if addDeadline != "" {
		dl, err := pm.ParseDeadline(addDeadline)
		if err != nil {
			return fmt.Errorf("invalid deadline: %w", err)
		}
		deadlinePtr = &dl
	}

	task := &pm.Task{
		ID:           maxID + 1,
		Title:        description,
		Description:  addDesc,
		Priority:     priority,
		Role:         pm.AgentRole(addRole),
		DependsOn:    deps,
		Condition:    addCondition,
		Deadline:     deadlinePtr,
		MaxMinutes:   addMaxMinutes,
		Requirements: reqLinks,
		Status:       pm.TaskPending,
	}
	s.Plan.Tasks = append(s.Plan.Tasks, task)

	if err := s.Save(); err != nil {
		return err
	}

	msg := fmt.Sprintf("Added task %d: %s (priority %d)", task.ID, task.Title, task.Priority)
	if task.Role != "" {
		msg += fmt.Sprintf(", role: %s", task.Role)
	}
	color.New(color.FgGreen).Println(msg)
	if len(reqLinks) > 0 {
		fmt.Printf("  Implements: %s\n", requirementKeys(reqLinks))
	}
	return attachInputFiles(s.WorkDir, task.ID, addInputFiles)
}

// checkInputFiles refuses input files that could never be attached to a new
// task of the project in workDir: missing, not a regular file, or over a
// limit — the project's included, counting what it already holds.
func checkInputFiles(workDir string, paths []string) error {
	if len(paths) == 0 {
		return nil
	}
	var held statedb.AttachmentUsage
	if dbPath := state.DBPath(workDir); fileExists(dbPath) {
		db, err := statedb.Open(dbPath)
		if err != nil {
			return err
		}
		// Task 0 is no task: its counts are zero and the project's are all.
		held, err = db.TaskAttachmentUsage(0)
		db.Close()
		if err != nil {
			return err
		}
	}
	u := statedb.AttachmentUsage{ProjectFiles: held.ProjectFiles, ProjectBytes: held.ProjectBytes}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("--input-file: %w", err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("--input-file: %s is not a regular file", p)
		}
		if why := attachments.Room(u, info.Size()); why != "" {
			return fmt.Errorf("--input-file: %s cannot be attached: %s", p, why)
		}
		u.TaskFiles++
		u.TaskBytes += info.Size()
		u.ProjectBytes += info.Size()
	}
	return nil
}

// attachInputFiles attaches the files at paths to the task just added, as
// input files for its agent.
func attachInputFiles(workDir string, taskID int, paths []string) error {
	if len(paths) == 0 {
		return nil
	}
	dbPath := state.DBPath(workDir)
	db, err := statedb.Open(dbPath)
	if err != nil {
		return fmt.Errorf("task %d was added, but its input files were not attached: %w", taskID, err)
	}
	defer db.Close()
	p := &attachmentProject{workDir: workDir, dbPath: dbPath, taskID: taskID, db: db}
	added, err := attachFiles(p, paths, statedb.AttachmentRoleInput, "", "", "cloop task add")
	for _, row := range added {
		printAttached(row, taskID)
	}
	if err != nil {
		return fmt.Errorf("task %d was added, but not all its input files were attached (attach the rest with "+
			"`cloop task attachments add %d <file> --input`): %w", taskID, taskID, err)
	}
	return nil
}

func init() {
	taskAddCmd.Flags().StringVar(&addDesc, "desc", "", "Task description (used with --no-ai)")
	taskAddCmd.Flags().IntVar(&addPriority, "priority", 0, "Override AI-suggested priority (1=highest)")
	taskAddCmd.Flags().StringVar(&addDeps, "depends-on", "", "Override dependency IDs (comma-separated, e.g. '1,2')")
	taskAddCmd.Flags().StringVar(&addRole, "role", "", "Override AI-suggested role (backend, frontend, testing, security, devops, data, docs, review)")
	taskAddCmd.Flags().StringVar(&addCondition, "condition", "", "Execution gate: '$cmd' runs a shell check (exit 0=proceed); any other string is sent to AI for yes/no evaluation")
	taskAddCmd.Flags().StringVar(&addDeadline, "deadline", "", "Task deadline: relative ('2h', '3d', '1w') or RFC3339 ('2025-12-31T23:59:00Z') or date ('2025-12-31')")
	taskAddCmd.Flags().IntVar(&addMaxMinutes, "max-minutes", 0, "Per-task execution time budget in minutes (0 = no limit); triggers auto-interrupt and timed_out status on expiry")
	taskAddCmd.Flags().BoolVar(&addNoAI, "no-ai", false, "Skip AI structuring; use description as task title directly")
	taskAddCmd.Flags().BoolVar(&addAuto, "auto", false, "Skip confirmation prompt and add immediately")
	taskAddCmd.Flags().StringArrayVar(&addInputFiles, "input-file", nil, "Attach a file to the task for its agent to work with (repeatable)")
	taskAddCmd.Flags().StringVar(&addProvider, "provider", "", "AI provider to use (anthropic, openai, openrouter, ollama, claudecode)")
	taskAddCmd.Flags().StringVar(&addModel, "model", "", "Model override for the AI provider")
	taskAddCmd.Flags().StringVar(&addTimeout, "timeout", "3m", "Timeout for the AI call (e.g. 2m, 300s)")
	taskAddCmd.Flags().StringArrayVar(&addReqs, "requirement", nil, requirementFlagUsage)

	taskCmd.AddCommand(taskAddCmd)
}
