package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/blocker"
	"github.com/blechschmidt/cloop/pkg/cost"
	"github.com/blechschmidt/cloop/pkg/milestone"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/profile"
	"github.com/blechschmidt/cloop/pkg/runbuild"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/trace"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var statusJSON bool

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show project status",
	RunE: func(cmd *cobra.Command, args []string) error {
		workdir, _ := os.Getwd()
		s, err := state.Load(workdir)
		if err != nil {
			return err
		}

		if statusJSON {
			data, err := json.MarshalIndent(s, "", "  ")
			if err != nil {
				return fmt.Errorf("marshaling status: %w", err)
			}
			fmt.Println(string(data))
			return nil
		}

		statusColor := color.New(color.FgWhite, color.Bold)
		switch s.Status {
		case "complete":
			statusColor = color.New(color.FgGreen, color.Bold)
		case "running":
			statusColor = color.New(color.FgCyan, color.Bold)
		case "failed":
			statusColor = color.New(color.FgRed, color.Bold)
		case "paused", "initialized":
			statusColor = color.New(color.FgYellow, color.Bold)
		}

		fmt.Printf("Goal:     %s\n", s.Goal)
		fmt.Printf("Status:   ")
		statusColor.Println(s.Status)
		printPauseReason(s)

		if activeProf := profile.GetActive(); activeProf != "" {
			fmt.Printf("Profile:  %s\n", activeProf)
		}

		prov := s.Provider
		if prov == "" {
			prov = "claudecode (default)"
		}
		fmt.Printf("Provider: %s\n", prov)

		if s.Model != "" {
			fmt.Printf("Model:    %s\n", s.Model)
		}

		printRunBuild(s, workdir)

		// Expose thinking (Task 20559), while it is on.
		if s.ExposeThinking {
			fmt.Printf("Thinking: shown live while the agent works (cloop run --expose-thinking=false)\n")
		}

		if s.PMMode {
			fmt.Printf("Mode:     Software Factory\n")
			// Done means committed (Task 20370), shown once it has been set.
			if s.CommitPolicy != nil {
				if s.CommitPolicy.Active() {
					fmt.Printf("Done:     only once %s (cloop require-committed)\n", s.CommitPolicy.Describe())
				} else {
					fmt.Printf("Done:     on the agent's word (cloop require-committed is off)\n")
				}
			}
			// The requirements gate (Task 20461), likewise.
			if s.RequirementsGate != nil {
				if s.RequirementsGate.Active() {
					fmt.Printf("Done:     only once %s (cloop requirements gate %s)\n",
						s.RequirementsGate.Describe(), s.RequirementsGate.EffectiveMode())
				} else {
					fmt.Printf("Done:     without checking requirements (cloop requirements gate is off)\n")
				}
			}
			if s.Plan != nil {
				fmt.Printf("Tasks:    %s\n", s.Plan.Summary())
				// Sort tasks by priority (ascending) for consistent display.
				sorted := make([]*pm.Task, len(s.Plan.Tasks))
				copy(sorted, s.Plan.Tasks)
				sort.SliceStable(sorted, func(i, j int) bool {
					return sorted[i].Priority < sorted[j].Priority
				})
				// Pre-compute blocked task IDs for O(1) lookup
				blockedInfos := blocker.DetectAll(workdir, s.Plan, blockerRun(workdir, s))
				blockedIDs := make(map[int]*blocker.BlockerInfo, len(blockedInfos))
				for _, bi := range blockedInfos {
					blockedIDs[bi.TaskID] = bi
				}
				for _, t := range sorted {
					failCountSuffix := ""
					if t.FailCount > 0 {
						failCountSuffix = fmt.Sprintf(" (failed %d×)", t.FailCount)
					}
					// Surface ai-reviewer verdict separately from human notes.
					reviewVerdict := ""
					humanNotes := 0
					for _, a := range t.Annotations {
						if a.Author == "ai-reviewer" {
							text := a.Text
							if len(text) > 2 && text[0] == '[' {
								if end := strings.Index(text, "]"); end > 0 {
									reviewVerdict = text[1:end]
								}
							}
						} else {
							humanNotes++
						}
					}
					notesSuffix := ""
					if humanNotes > 0 {
						notesSuffix = fmt.Sprintf(" [%d notes]", humanNotes)
					}
					reviewSuffix := ""
					if reviewVerdict == "PASS" {
						reviewSuffix = color.New(color.FgGreen).Sprint(" [review:PASS]")
					} else if reviewVerdict == "FAIL" {
						reviewSuffix = color.New(color.FgRed).Sprint(" [review:FAIL]")
					}
					deadlineSuffix := ""
					if t.Deadline != nil && t.Status != pm.TaskDone && t.Status != pm.TaskSkipped {
						countdown := pm.FormatCountdown(pm.TimeUntilDeadlineD(t))
						if pm.IsOverdue(t) {
							deadlineSuffix = color.New(color.FgRed, color.Bold).Sprintf(" [deadline: %s]", countdown)
						} else {
							deadlineSuffix = color.New(color.FgYellow).Sprintf(" [deadline: %s]", countdown)
						}
					}
					assigneeSuffix := ""
					if t.Assignee != "" {
						assigneeSuffix = color.New(color.FgBlue).Sprintf(" [@%s]", t.Assignee)
					}
					blockerSuffix := ""
					if _, isBlocked := blockedIDs[t.ID]; isBlocked {
						blockerSuffix = color.New(color.FgRed, color.Bold).Sprint(" [BLOCKED]")
					}
					fmt.Printf("          %s Task %d: %s%s%s%s%s%s%s\n", taskMarker(t.Status), t.ID, t.Title, failCountSuffix, notesSuffix, reviewSuffix, deadlineSuffix, assigneeSuffix, blockerSuffix)
					if t.Condition != "" {
						condStr := t.Condition
						if len(condStr) > 80 {
							condStr = condStr[:80] + "..."
						}
						condColor := color.New(color.Faint)
						if t.Status == pm.TaskSkipped {
							condColor = color.New(color.FgYellow)
						}
						condColor.Printf("            [condition: %s]\n", condStr)
					}
					if t.Status == pm.TaskFailed && t.FailureDiagnosis != "" {
						diag := t.FailureDiagnosis
						if len(diag) > 300 {
							diag = diag[:300] + "..."
						}
						color.New(color.FgRed).Printf("            Diagnosis: %s\n", diag)
					}
				}
			}
		} else {
			if s.MaxSteps > 0 {
				fmt.Printf("Progress: %d/%d steps\n", s.CurrentStep, s.MaxSteps)
			} else {
				fmt.Printf("Progress: %d steps (unlimited)\n", s.CurrentStep)
			}
		}

		if len(s.Milestones) > 0 {
			milestone.SortByID(s.Milestones)
			fmt.Printf("Milestones: %d total\n", len(s.Milestones))
			for _, ms := range s.Milestones {
				p := ms.Progress(s.Plan)
				deadlineStr := ""
				if ms.Deadline != nil {
					deadlineStr = " (" + ms.Deadline.Format("2006-01-02") + ")"
				}
				fmt.Printf("           #%d %s%s — %.0f%%\n", ms.ID, ms.Name, deadlineStr, p.PctDone)
			}
		}

		fmt.Printf("Created:  %s\n", s.CreatedAt.Format("2006-01-02 15:04"))
		fmt.Printf("Updated:  %s\n", s.UpdatedAt.Format("2006-01-02 15:04"))

		if s.TotalInputTokens > 0 || s.TotalOutputTokens > 0 {
			fmt.Printf("Tokens:   %d in / %d out\n", s.TotalInputTokens, s.TotalOutputTokens)
			if usd := cost.EstimateSessionCost(s.Provider, s.Model, s.TotalInputTokens, s.TotalOutputTokens); usd > 0 {
				fmt.Printf("Cost:     %s\n", cost.FormatCost(usd))
			}
		}

		if len(s.Steps) > 0 {
			last := s.Steps[len(s.Steps)-1]
			fmt.Printf("\nLast step (#%d): %s, %s\n", last.Step+1, last.Task, last.Duration)
		}

		if linked := trace.LastLinkedCommit(workdir); linked != nil {
			taskRef := fmt.Sprintf("task #%d", linked.MatchedTaskID)
			if linked.MatchedTaskTitle != "" {
				taskRef = fmt.Sprintf("task #%d (%s)", linked.MatchedTaskID, linked.MatchedTaskTitle)
			}
			color.New(color.Faint).Printf("Trace:    last commit %s → %s [%s]\n",
				linked.Hash, taskRef, linked.Confidence)
		}

		return nil
	},
}

// printPauseReason says why a paused run paused, under its status: until it
// did, the reason was stored, shown on the dashboard and in `--json`, and left
// out of the one view an operator at a terminal reads. A run that stopped
// because its progress could not be saved also says what to do about it.
func printPauseReason(s *state.ProjectState) {
	if s.Status != "paused" || s.PauseReason == nil {
		return
	}
	fmt.Printf("Reason:   %s\n", s.PauseReason.Summary(time.Local))
	if s.PauseReason.Code == pausereason.CodeStateNotPersisted {
		color.New(color.Faint).Printf("          Fix the project database (free space, permissions, the damaged row), then run again:\n" +
			"          the next run recovers the tasks this one left in progress.\n")
	}
}

func init() {
	statusCmd.Flags().BoolVar(&statusJSON, "json", false, "Output status as JSON")
	rootCmd.AddCommand(statusCmd)
}

// printRunBuild says which build the project's run executes and how far it is
// behind this cloop (Task 20389), and whether the project follows new builds.
// Nothing for a project whose run never recorded a build, or one that is not
// running.
func printRunBuild(s *state.ProjectState, workdir string) {
	if st := s.RunBuild; st == nil || !st.Live {
		// A run that predates the run-owner record says nothing about its
		// build; say that, rather than nothing, when one is executing here.
		if pids := multiui.CloopRunPIDsInDir(workdir); len(pids) > 0 && (st == nil || st.LiveKnown) {
			fmt.Printf("Build:    not reported by the run (pid %d): it started on a cloop from before runs recorded "+
				"their build; restart it once to see its build here and let it adopt newer ones\n", pids[0])
		}
	}
	if st := s.RunBuild; st != nil && st.Live {
		line := fmt.Sprintf("running %s (pid %d), %s", st.Build.Label(), st.PID,
			runbuild.BehindPhrase(st.Build, st.Reference, "this cloop"))
		if st.Reexecs > 0 && st.Previous != nil {
			line += fmt.Sprintf("; adopted %s, from %s", st.Since.Local().Format("2006-01-02 15:04"), st.Previous.Short())
		}
		fmt.Printf("Build:    %s\n", line)
		if !st.Adoptable {
			fmt.Printf("          its executor (%s) keeps its own upgrade path\n", st.Executor)
		}
	}
	if s.FollowBuilds {
		fmt.Printf("Follow:   a newly deployed build is adopted at the next task boundary (cloop run --follow-builds=false)\n")
	}
	if r := s.AdoptRequest; r != nil && s.RunBuild != nil && s.RunBuild.Live && r.Run.PID == s.RunBuild.PID {
		who := ""
		if r.RequestedBy != "" {
			who = " by " + r.RequestedBy
		}
		fmt.Printf("Adopt:    requested%s at %s — waiting for the next task boundary\n", who, r.RequestedAt.Local().Format("15:04:05"))
	}
}
