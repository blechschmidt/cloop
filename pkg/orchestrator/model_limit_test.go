package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/ratelimit"
	"github.com/blechschmidt/cloop/pkg/state"
)

// Claude Code answers a task with this once the account's included Fable usage
// is spent and no usage credits cover more. No pattern knew it, so the answer
// counted as evidence of work: a run recorded seven tasks in a row as done, the
// first after 22 minutes of work and the other six in three seconds each, and
// then the plan as complete (Task 20555).
const fableLimit = "You've reached your Fable limit. Switch to another model to continue."

// fableChain is a project of three tasks, each waiting on the one before, so
// a run on either loop has exactly one task it can start at a time.
func fableChain(t *testing.T) string {
	t.Helper()
	dir := tempDir(t)
	s := initState(t, dir, "goal", 0)
	s.PMMode = true
	s.Plan = &pm.Plan{Goal: "goal", Tasks: []*pm.Task{
		{ID: 1, Title: "Add the parser", Priority: 1, Status: pm.TaskPending},
		{ID: 2, Title: "Test the parser", Priority: 2, Status: pm.TaskPending, DependsOn: []int{1}},
		{ID: 3, Title: "Document the parser", Priority: 3, Status: pm.TaskPending, DependsOn: []int{2}},
	}}
	if err := s.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	return dir
}

// fableWindow is a usage snapshot whose Fable window is used up, the plan's
// own windows open.
func fableWindow(resetsAt time.Time) *ratelimit.ClaudeUsage {
	return &ratelimit.ClaudeUsage{
		FiveHour: &ratelimit.UsageDetail{Utilization: 12, ResetsAt: resetsAt.Add(-70 * time.Hour)},
		SevenDay: &ratelimit.UsageDetail{Utilization: 64, ResetsAt: resetsAt.Add(30 * time.Hour)},
		SevenDayModels: []ratelimit.ModelWindow{
			{Model: "Fable", UsageDetail: ratelimit.UsageDetail{Utilization: 100, ResetsAt: resetsAt}},
		},
	}
}

// TestRunPM_ModelLimitPausesInsteadOfClosingThePlan is the regression test for
// Task 20555, on both loops. A task answered with the Fable limit is not done:
// it goes back to pending, and the run stops there rather than handing the
// next task to the same wall. The pause is a usage cap; with no reset to be
// had it waits for a person, who can switch the model.
func TestRunPM_ModelLimitPausesInsteadOfClosingThePlan(t *testing.T) {
	for _, parallel := range []bool{false, true} {
		t.Run(fmt.Sprintf("parallel=%v", parallel), func(t *testing.T) {
			dir := fableChain(t)
			prov := &mockProvider{name: "mock", results: []*provider.Result{
				{Output: fableLimit, Provider: "mock"},
				{Output: fableLimit, Provider: "mock"},
				{Output: fableLimit, Provider: "mock"},
			}}
			o := newOrchestrator(t, dir, Config{
				WorkDir: dir, PMMode: true, NoHeal: true,
				ProviderName: "claudecode", Parallel: parallel,
			}, prov)
			// The usage API cannot be read: nothing says when Fable reopens.
			o.testUsage = func() (*ratelimit.ClaudeUsage, error) { return nil, fmt.Errorf("usage API unreachable") }

			if err := o.runPM(context.Background()); err != nil {
				t.Fatalf("runPM: %v", err)
			}
			if prov.calls != 1 {
				t.Errorf("provider called %d times: after the limit the run went on to the next task", prov.calls)
			}

			got, err := state.LoadLite(dir)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			for _, tk := range got.Plan.Tasks {
				if tk.Status != pm.TaskPending {
					t.Errorf("task #%d status = %q, want pending: the Fable limit is not the task done", tk.ID, tk.Status)
				}
			}
			first := got.Plan.Tasks[0]
			if first.CompletedAt != nil {
				t.Error("task #1 has a completion time, but nothing completed")
			}
			if got.Status == "complete" || len(eventsOf(t, dir, state.EventPlanComplete)) != 0 {
				t.Fatalf("the plan was closed as complete on a limit message (status %q)", got.Status)
			}
			if !got.PausedFor(pausereason.CodeUsageCap) {
				t.Fatalf("stored status=%q reason=%+v, want a usage_cap pause", got.Status, got.PauseReason)
			}
			if got.PauseReason.ResumesAt != nil {
				t.Errorf("resumes_at = %v: nothing reported when the limit lifts, so none may be invented", got.PauseReason.ResumesAt)
			}
			if !strings.Contains(got.PauseReason.Detail, "Fable limit reached") ||
				!strings.Contains(got.PauseReason.Detail, "switch the project's model") {
				t.Errorf("pause detail = %q, want it to name the Fable limit and the way on", got.PauseReason.Detail)
			}

			aborted := abortEventsFor(t, dir, 1)
			if len(aborted) == 0 || !strings.Contains(aborted[0].Details, `"abort_class":"model_limit"`) {
				t.Fatalf("task_aborted rows for #1 = %+v, want one naming model_limit", aborted)
			}
			if !strings.Contains(aborted[0].Details, fableLimit) {
				t.Errorf("the journal row %q does not quote what the harness said", aborted[0].Details)
			}
			var note string
			for _, a := range first.Annotations {
				note += a.Text + "\n"
			}
			if !strings.Contains(note, "the limit cut it off") {
				t.Errorf("task #1's notes do not say the limit cut it off:\n%s", note)
			}
		})
	}
}

// TestRunPM_ModelLimitResumesWhenTheModelsWindowResets: when the usage API
// meters the model's own weekly window, its reset is the resume time the
// pause carries, and the hub's sweep restarts the run then.
func TestRunPM_ModelLimitResumesWhenTheModelsWindowResets(t *testing.T) {
	for _, parallel := range []bool{false, true} {
		t.Run(fmt.Sprintf("parallel=%v", parallel), func(t *testing.T) {
			dir := fableChain(t)
			prov := &mockProvider{name: "mock", results: []*provider.Result{{Output: fableLimit, Provider: "mock"}}}
			o := newOrchestrator(t, dir, Config{
				WorkDir: dir, PMMode: true, NoHeal: true,
				ProviderName: "claudecode", Parallel: parallel,
			}, prov)
			reset := time.Now().Add(3*24*time.Hour + 7*time.Hour).Truncate(time.Second).UTC()
			o.testUsage = func() (*ratelimit.ClaudeUsage, error) { return fableWindow(reset), nil }

			if err := o.runPM(context.Background()); err != nil {
				t.Fatalf("runPM: %v", err)
			}
			if prov.calls != 1 {
				t.Errorf("provider called %d times, want the one refused task", prov.calls)
			}
			got, err := state.LoadLite(dir)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if !got.PausedFor(pausereason.CodeUsageCap) || got.PauseReason.ResumesAt == nil ||
				!got.PauseReason.ResumesAt.Equal(reset) {
				t.Fatalf("stored status=%q reason=%+v, want a usage_cap pause resuming at Fable's reset %v",
					got.Status, got.PauseReason, reset)
			}
			if !got.PauseReason.AutoResumable(reset.Add(time.Minute)) {
				t.Error("the stored pause is not one the hub resumes once Fable's window has reset")
			}
			if got.Plan.Tasks[0].Status != pm.TaskPending {
				t.Errorf("task #1 status = %q, want pending", got.Plan.Tasks[0].Status)
			}
		})
	}
}

// TestRunPM_EvolveRoundRefusedOnTheModelLimitPauses: an evolve round asked on
// a model whose limit is spent gets the same answer as a task, and so does one
// the account has no credit left for. Neither is a round that found nothing to
// do, and three of those used to close the run as complete.
func TestRunPM_EvolveRoundRefusedOnTheModelLimitPauses(t *testing.T) {
	for _, tt := range []struct {
		name       string
		output     string
		wantCode   pausereason.Code
		wantDetail string
	}{
		{"model limit", fableLimit, pausereason.CodeUsageCap, "Fable limit reached"},
		{"credits used up", "You're out of usage credits. Switch to another model to continue.", pausereason.CodeAbort, "usage credits are used up"},
	} {
		for _, parallel := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/parallel=%v", tt.name, parallel), func(t *testing.T) {
				dir := evolveProject(t)
				prov := &mockProvider{name: "mock", results: []*provider.Result{{Output: tt.output, Provider: "mock"}}}
				o := newOrchestrator(t, dir, Config{
					WorkDir: dir, PMMode: true, NoHeal: true,
					ProviderName: "claudecode", Parallel: parallel,
				}, prov)
				o.testUsage = func() (*ratelimit.ClaudeUsage, error) { return &ratelimit.ClaudeUsage{}, nil }

				if err := o.runPM(context.Background()); err != nil {
					t.Fatalf("runPM: %v", err)
				}
				if prov.calls != 1 {
					t.Errorf("provider called %d times, want the one refused round", prov.calls)
				}
				got, err := state.LoadLite(dir)
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				if got.Status == "complete" {
					t.Fatalf("the run was closed as complete on %q", tt.output)
				}
				if !got.PausedFor(tt.wantCode) || !strings.Contains(got.PauseReason.Detail, tt.wantDetail) {
					t.Fatalf("stored status=%q reason=%+v, want a %s pause saying %q", got.Status, got.PauseReason, tt.wantCode, tt.wantDetail)
				}
			})
		}
	}
}

// TestSweepReopensATaskRecordedDoneOnTheModelLimit: the runs before this fix
// recorded such tasks as done, and the ledger sweep at the start of the next
// run on this build reopens them.
func TestSweepReopensATaskRecordedDoneOnTheModelLimit(t *testing.T) {
	dir := tempDir(t)
	s := initState(t, dir, "goal", 0)
	s.PMMode = true
	done := time.Date(2026, time.December, 15, 11, 54, 26, 0, time.UTC)
	s.Plan = &pm.Plan{Goal: "goal", Tasks: []*pm.Task{
		{ID: 4, Title: "Write the tests", Status: pm.TaskDone, Result: "Task 4 is done: the unit tests pass."},
		{ID: 5, Title: "Validate the input", Status: pm.TaskDone, Result: fableLimit, CompletedAt: &done, ActualMinutes: 22},
	}}
	if err := s.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true}, &mockProvider{name: "mock"})

	if n := o.sweepAbortedOutcomes(o.state); n != 1 {
		t.Fatalf("sweep reopened %d task(s), want the one recorded done on the Fable limit", n)
	}
	real, refused := o.state.Plan.Tasks[0], o.state.Plan.Tasks[1]
	if real.Status != pm.TaskDone || real.Abort != nil {
		t.Errorf("task #4 = %s with record %+v: real work must be left alone", real.Status, real.Abort)
	}
	if refused.Status != pm.TaskPending || refused.CompletedAt != nil || refused.ActualMinutes != 0 {
		t.Errorf("task #5 = %s, completed %v, %d min; want pending with no completion", refused.Status, refused.CompletedAt, refused.ActualMinutes)
	}
	if refused.Abort == nil || refused.Abort.Class != string(AbortModelLimit) {
		t.Errorf("task #5 record = %+v, want a model_limit record", refused.Abort)
	}
}

// TestWithModelLimitReset pins where a model limit's resume time comes from:
// the usage API's window for that model, and nothing else.
func TestWithModelLimitReset(t *testing.T) {
	now := time.Date(2026, time.December, 15, 11, 54, 0, 0, time.UTC)
	reset := now.Add(75 * time.Hour)
	fable := Abort{Class: AbortModelLimit, Reason: "Fable limit reached", Model: "Fable"}

	tests := []struct {
		name     string
		ab       Abort
		provider string
		usage    *ratelimit.ClaudeUsage
		err      error
		want     time.Time
	}{
		{name: "the model's window gives its reset", ab: fable, provider: "claudecode", usage: fableWindow(reset), want: reset},
		{name: "a model named by version finds its family's window",
			ab: Abort{Class: AbortModelLimit, Model: "Claude Fable 5.2"}, provider: "claudecode", usage: fableWindow(reset), want: reset},
		{name: "a reset already past says nothing", ab: fable, provider: "claudecode", usage: fableWindow(now.Add(-time.Minute))},
		{name: "no window for the model", ab: fable, provider: "claudecode", usage: &ratelimit.ClaudeUsage{}},
		{name: "unreadable usage", ab: fable, provider: "claudecode", err: fmt.Errorf("429")},
		{name: "another provider's run", ab: fable, provider: "anthropic", usage: fableWindow(reset)},
		{name: "a plan-wide limit is not looked up", ab: Abort{Class: AbortUsageLimit, Model: "Fable"}, provider: "claudecode", usage: fableWindow(reset)},
		{name: "a reset the message gave stands",
			ab: Abort{Class: AbortModelLimit, Model: "Fable", RetryAfter: now.Add(time.Hour)}, provider: "claudecode",
			usage: fableWindow(reset), want: now.Add(time.Hour)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := capOrchestrator(now)
			o.config.ProviderName = tt.provider
			o.testUsage = func() (*ratelimit.ClaudeUsage, error) { return tt.usage, tt.err }
			got := o.withModelLimitReset(&state.ProjectState{}, tt.ab)
			if !got.RetryAfter.Equal(tt.want) {
				t.Errorf("RetryAfter = %v, want %v", got.RetryAfter, tt.want)
			}
			if got.Class != tt.ab.Class || got.Reason != tt.ab.Reason || got.Model != tt.ab.Model {
				t.Errorf("abort = %+v: only its reset may change", got)
			}
		})
	}
}
