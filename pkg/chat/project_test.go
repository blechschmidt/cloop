package chat

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
)

func TestParseRoute(t *testing.T) {
	known := func(name string) bool { return name == "task" || name == "goal" || name == "changelog" }
	cmd := func(command string, args ...string) Route {
		return Route{Kind: RouteCommand, Command: command, Args: args}
	}
	q := Route{Kind: RouteQuestion}
	for _, c := range []struct {
		name, out string
		want      Route
	}{
		{"a question", `{"kind":"question"}`, q},
		{"an instruction", `{"kind":"command","command":"task","args":["add","Fix the login"]}`, cmd("task", "add", "Fix the login")},
		{"fenced", "```json\n{\"kind\":\"command\",\"command\":\"goal\",\"args\":[\"Ship v2\"]}\n```", cmd("goal", "Ship v2")},
		{"wrapped in prose", `Sure. {"kind":"command","command":"changelog","args":[]} Done.`, cmd("changelog")},
		{"the command as a path", `{"kind":"command","command":"cloop task add","args":["Fix it","--auto"]}`, cmd("task", "add", "Fix it", "--auto")},
		{"the shape cloop do reads", `{"command":"task","args":["done","3"]}`, cmd("task", "done", "3")},
		{"prose only", "The plan has three tasks left.", q},
		{"nothing", "", q},
		{"broken JSON", `{"kind":"command","command":"task"`, q},
		{"a command the chat cannot run", `{"kind":"command","command":"run","args":[]}`, q},
		{"a command it does not have", `{"kind":"command","command":"frobnicate"}`, q},
		{"ask is a question", `{"kind":"command","command":"ask","args":["what is left?"]}`, q},
		{"another project", `{"kind":"command","command":"task","args":["add","x","--workspace=other"]}`, q},
		{"no command", `{"kind":"command","command":"  ","args":["add"]}`, q},
		{"an unknown kind", `{"kind":"maybe","command":"task","args":["add","x"]}`, q},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := ParseRoute(c.out, known)
			got.Explanation = ""
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("ParseRoute(%q) = %+v, want %+v", c.out, got, c.want)
			}
		})
	}
	r := ParseRoute(`{"kind":"command","command":"task","args":["add","x"],"explanation":"`+strings.Repeat("long ", 400)+`"}`, nil)
	if r.Kind != RouteCommand || len(r.Explanation) > maxExplanation {
		t.Errorf("a long explanation: %+v (%d bytes), want a command with it clipped", r.Kind, len(r.Explanation))
	}
}

func TestCheckCommand(t *testing.T) {
	for _, ok := range [][]string{{"task", "add", "Fix the login", "--auto"}, {"goal", "--", "-starts with a dash"}, {"changelog"},
		{"task", "add", "watch the logs"}, {"task", "chain", "1", "2"}} {
		if err := CheckCommand(ok[0], ok[1:]); err != nil {
			t.Errorf("CheckCommand(%q) = %v, want it allowed", ok, err)
		}
	}
	tooMany := make([]string, maxCommandArgs+1)
	for _, c := range []struct {
		command string
		args    []string
		why     string
	}{
		{"Task", nil, "not a cloop command"},
		{"../cloop", nil, "not a cloop command"},
		{"-rf", nil, "not a cloop command"},
		{"task add", nil, "not a cloop command"},
		{"run", nil, "Run and Stop buttons"},
		{"ui", nil, "server"},
		{"do", []string{"anything"}, "conversation of its own"},
		{"task", []string{"add", "x", "--workspace", "other"}, "own project only"},
		{"task", []string{"attach", "3"}, "shell in a running task's sandbox"},
		{"task", []string{"watch", "3"}, "until the task ends"},
		{"task", []string{"relocate", "3", "--to", "/srv/other"}, "another project"},
		{"task", []string{"list", "--workspace=other"}, "own project only"},
		{"task", []string{"add", "a\x00b"}, "NUL"},
		{"task", []string{strings.Repeat("x", maxCommandArgBytes+1)}, "longer than"},
		{"task", tooMany, "arguments"},
	} {
		err := CheckCommand(c.command, c.args)
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("CheckCommand(%q, %d args) = %v, want a refusal saying %q", c.command, len(c.args), err, c.why)
		}
	}
}

func TestWithoutConfirmation(t *testing.T) {
	in := []string{"add", "Fix the login"}
	got := WithoutConfirmation("task add", in)
	if !reflect.DeepEqual(got, []string{"add", "Fix the login", "--auto"}) {
		t.Errorf("task add: %q", got)
	}
	if !reflect.DeepEqual(in, []string{"add", "Fix the login"}) {
		t.Errorf("the caller's arguments were changed: %q", in)
	}
	for _, already := range [][]string{{"add", "x", "--auto"}, {"add", "--auto=true", "x"}} {
		if got := WithoutConfirmation("task add", already); !reflect.DeepEqual(got, already) {
			t.Errorf("%q gained a flag it already has: %q", already, got)
		}
	}
	if got := WithoutConfirmation("pivot", []string{"Focus on GraphQL"}); got[len(got)-1] != "--yes" {
		t.Errorf("pivot: %q", got)
	}
	if got := WithoutConfirmation("pivot", []string{"Focus", "-y"}); len(got) != 2 {
		t.Errorf("pivot with -y gained another: %q", got)
	}
	// A flag after "--" is text, not the flag.
	if got := WithoutConfirmation("task add", []string{"add", "--", "--auto"}); got[len(got)-1] != "--auto" || len(got) != 4 {
		t.Errorf("after --: %q", got)
	}
	if got := WithoutConfirmation("task list", []string{"list"}); !reflect.DeepEqual(got, []string{"list"}) {
		t.Errorf("a command with no confirmation: %q", got)
	}
}

func TestCommandLine(t *testing.T) {
	if got := CommandLine("task", []string{"add", "Fix the login", "--auto", "", `say "hi"`}); got != `task add "Fix the login" --auto "" "say \"hi\""` {
		t.Errorf("CommandLine = %s", got)
	}
}

func TestRecentTurns(t *testing.T) {
	var h []PlanMessage
	for i := 0; i < 8; i++ {
		h = append(h, PlanMessage{"user", strings.Repeat("a", TurnBytes*2)})
	}
	h = append(h,
		PlanMessage{"system", "dropped"},
		PlanMessage{"assistant", "  "},
		PlanMessage{"user", "first question"},
		PlanMessage{"assistant", strings.Repeat("b", TurnBytes*2)},
		PlanMessage{"user", "follow-up"},
	)
	got := RecentTurns(h)
	n := len(got)
	if n < 3 || got[n-3].Content != "first question" || got[n-1].Content != "follow-up" {
		t.Fatalf("RecentTurns did not keep the latest turns in order: %d kept", n)
	}
	total := 0
	for _, turn := range got {
		total += len(turn.Content)
		if turn.Role != "user" && turn.Role != "assistant" || strings.TrimSpace(turn.Content) == "" {
			t.Errorf("kept a turn it should drop: %+v", turn)
		}
		if len(turn.Content) > TurnBytes {
			t.Errorf("a turn of %d bytes was not clipped", len(turn.Content))
		}
	}
	if total > HistoryBytes || n >= 11 {
		t.Errorf("kept %d turns, %d bytes: the oldest should have gone", n, total)
	}
	if !strings.HasSuffix(got[n-2].Content, "…") {
		t.Error("a clipped turn is not marked")
	}
	if RecentTurns(nil) != nil {
		t.Error("no history kept something")
	}
}

func testPlan() *pm.Plan {
	done := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return &pm.Plan{Tasks: []*pm.Task{
		{ID: 1, Title: "Set up the repository", Status: pm.TaskDone, CompletedAt: &done, Result: "Created go.mod and CI."},
		{ID: 2, Title: "Fetch the forecast", Status: pm.TaskFailed, FailureDiagnosis: "The API returned 429.",
			Description: "Call Open-Meteo for the current temperature.", Result: "Gave up after three retries.",
			Requirements: []int{4}, ExecutorID: "sgx", ExecutorKind: "remote",
			Annotations: []pm.Annotation{{Timestamp: done, Author: "user", Text: "retry after the rate limit resets"}}},
		{ID: 3, Title: "Print the weather", Status: pm.TaskPending, Priority: 2, Description: "Show °C and km/h.", DependsOn: []int{2}},
		{ID: 184, Title: "Write the report", Status: pm.TaskInProgress},
	}}
}

func TestNamedTasks(t *testing.T) {
	plan := testPlan()
	for text, want := range map[string][]int{
		"why did task 2 fail?":                 {2},
		"In attachments to task #184, it says": {184},
		"compare tasks 1, 3 and 2":             {1, 3, 2},
		"what about #3 and #2 and #3 again":    {3, 2},
		"Task No. 1":                           {1},
		"task 99 does not exist":               nil,
		"version 2 of the API":                 nil,
		"":                                     nil,
	} {
		if got := NamedTasks(text, plan); !reflect.DeepEqual(got, want) {
			t.Errorf("NamedTasks(%q) = %v, want %v", text, got, want)
		}
	}
	if got := NamedTasks("task 1", nil); got != nil {
		t.Errorf("no plan: %v", got)
	}
	var big []*pm.Task
	var text []string
	for i := 1; i <= 9; i++ {
		big = append(big, &pm.Task{ID: i})
		text = append(text, fmt.Sprintf("#%d", i))
	}
	if got := NamedTasks(strings.Join(text, " "), &pm.Plan{Tasks: big}); len(got) != maxNamedTasks {
		t.Errorf("nine named tasks kept %d, want %d", len(got), maxNamedTasks)
	}
}

func TestAnswerPromptIsAboutTheProject(t *testing.T) {
	ps := &state.ProjectState{Goal: "Build weatherbot", Instructions: "Use Go only.", Status: "paused",
		Provider: "claudecode", Model: "claude-opus-5-5", Plan: testPlan()}
	brief := ProjectBrief{
		Name: "weatherbot", Dir: "/srv/weatherbot", State: ps,
		Files: map[int][]TaskFile{2: {
			{Name: "retries.log", MediaType: "text/plain", Size: 120, Path: ".cloop/attachments/0123abcd",
				Text: "429 Too Many Requests\nRetry-After: 60"},
			{Name: "spec.pdf", MediaType: "application/pdf", Size: 3 << 20, Input: true, Path: ".cloop/attachments/4567ef00"},
		}},
		Requirements: "## Requirements\nR-4 [must, approved] The forecast is fetched once per run: failing",
		Memory:       "## Project memory\n- The API is rate limited.",
	}
	history := []PlanMessage{{"user", "what is the API?"}, {"assistant", "Open-Meteo."}}
	p := AnswerPrompt(brief, history, "Why did task 2 fail?", []int{2})
	for _, want := range []string{
		`for the project "weatherbot"`, "Directory: /srv/weatherbot", "Goal: Build weatherbot", "Instructions for its agent: Use Go only.",
		"Agent: claudecode, model claude-opus-5-5",
		// The plan, open tasks first, with what each is about.
		"#184 [in_progress] Write the report", "#3 [pending, P2] Print the weather", "depends on #2", "Show °C and km/h.",
		"#1 [done] Set up the repository", "result: Created go.mod and CI.",
		// The task the message names, in full, with its files.
		"### Task #2: Fetch the forecast", "Ran on executor sgx (remote)", "Implements: R-4",
		"Description:\nCall Open-Meteo", "Result (what its run reported):\nGave up after three retries.",
		"Failure diagnosis: The API returned 429.", "retry after the rate limit resets",
		"retries.log (a file its run produced, text/plain, 120 bytes) at .cloop/attachments/0123abcd",
		"| 429 Too Many Requests", "spec.pdf (a file given to its agent, application/pdf, 3.0 MiB)",
		"R-4 [must, approved]", "The API is rate limited.",
		"User: what is the API?", "Chat: Open-Meteo.", "## The message to answer\nWhy did task 2 fail?",
		"You cannot change anything", "Do not guess",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("the prompt omits %q:\n%s", want, p)
		}
	}
	// Open work is listed before finished work.
	if strings.Index(p, "#184 [in_progress]") > strings.Index(p, "#3 [pending") ||
		strings.Index(p, "#3 [pending") > strings.Index(p, "#1 [done]") {
		t.Errorf("the plan is not in order of what is open:\n%s", p)
	}

	empty := AnswerPrompt(ProjectBrief{Name: "new"}, nil, "what is this?", nil)
	if !strings.Contains(empty, "cloop has no state for this project yet") || strings.Contains(empty, "## The plan") {
		t.Errorf("a project with no state:\n%s", empty)
	}
}

func TestAnswerPromptIsBoundedForALongPlan(t *testing.T) {
	var tasks []*pm.Task
	for i := 1; i <= 3000; i++ {
		done := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Minute)
		tasks = append(tasks, &pm.Task{ID: i, Title: fmt.Sprintf("Task number %d with a long title", i), Status: pm.TaskDone,
			CompletedAt: &done, Description: strings.Repeat("d", 5000), Result: strings.Repeat("r", 5000)})
	}
	tasks = append(tasks, &pm.Task{ID: 3001, Title: "The one still open", Status: pm.TaskPending})
	ps := &state.ProjectState{Goal: strings.Repeat("g", 20000), Plan: &pm.Plan{Tasks: tasks}}
	p := AnswerPrompt(ProjectBrief{State: ps}, nil, "what happened to task 7?", []int{7})
	if len(p) > planBudget+namedBudget+20<<10 {
		t.Errorf("the prompt for 3,000 tasks is %d bytes", len(p))
	}
	for _, want := range []string{"#3001 [pending] The one still open", "#3000 [done]", "older finished tasks not listed",
		"### Task #7: Task number 7"} {
		if !strings.Contains(p, want) {
			t.Errorf("the bounded prompt omits %q", want)
		}
	}
	if strings.Contains(p, "#8 [done]") {
		t.Error("the oldest finished tasks were listed ahead of the newest")
	}
}

func TestRoutePromptCarriesNoProjectContent(t *testing.T) {
	p := RoutePrompt("add a task to fix the login", []PlanMessage{{"user", "what is left?"}, {"assistant", "Two tasks."}},
		[]string{"task — Manage the tasks in the project's plan", "goal — Show or change the goal"})
	for _, want := range []string{"## The latest message\nadd a task to fix the login", "User: what is left?", "Chat: Two tasks.",
		"task — Manage the tasks", "When you are not sure, it is a question", `{"kind":"question"}`} {
		if !strings.Contains(p, want) {
			t.Errorf("the route prompt omits %q:\n%s", want, p)
		}
	}
}

func TestPlanPromptCarriesThePlan(t *testing.T) {
	ps := &state.ProjectState{Goal: "ship it", Plan: &pm.Plan{Tasks: []*pm.Task{{ID: 1, Title: "Migrate", Status: pm.TaskPending}}}}
	p := PlanPrompt(PlanSystemPrompt(ps), []PlanMessage{{"user", "hi"}}, "What is next?")
	for _, want := range []string{"**Goal:** ship it", "[#1] **Migrate**", "Human: hi", "Human: What is next?\n\nAssistant: "} {
		if !strings.Contains(p, want) {
			t.Errorf("the plan prompt omits %q:\n%s", want, p)
		}
	}
}

func TestPlanSystemPromptIsBounded(t *testing.T) {
	var tasks []*pm.Task
	for i := 1; i <= 400; i++ {
		done := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Hour)
		tasks = append(tasks, &pm.Task{ID: i, Title: fmt.Sprintf("Finished %d", i), Status: pm.TaskDone, CompletedAt: &done,
			Description: strings.Repeat("x", 4000)})
	}
	tasks = append(tasks, &pm.Task{ID: 401, Title: "Still open", Status: pm.TaskPending, Description: "do it"})
	p := PlanSystemPrompt(&state.ProjectState{Goal: "g", Plan: &pm.Plan{Tasks: tasks}})
	if len(p) > planPromptTaskBytes+4<<10 {
		t.Errorf("the plan prompt for 400 long tasks is %d bytes", len(p))
	}
	for _, want := range []string{"[#401] **Still open**", "[#400] **Finished 400**", "earlier finished tasks, not shown here"} {
		if !strings.Contains(p, want) {
			t.Errorf("the bounded plan prompt omits %q", want)
		}
	}
	if strings.Contains(p, "[#1] **Finished 1**") {
		t.Error("the oldest finished task was kept over newer ones")
	}
	// Shown in plan order still.
	if strings.Index(p, "[#400]") > strings.Index(p, "[#401]") {
		t.Error("the kept tasks are not in plan order")
	}
}
