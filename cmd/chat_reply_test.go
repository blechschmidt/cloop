package cmd

// `cloop chat reply`, the dashboard Chat's model calls (Task 20536), run as
// the hub runs it: this test binary acting as cloop, in the project directory,
// with the real claudecode provider and a stand-in `claude` first on PATH that
// records the arguments and the prompt of every call.

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/clijson"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
)

// chatClaude writes the stand-in `claude`. Each call leaves <n>.args and
// <n>.prompt in the returned directory, and is answered the way a model
// would: the router by what the message asks, everything else in one line.
func chatClaude(t *testing.T) (calls string) {
	t.Helper()
	bin := t.TempDir()
	calls = t.TempDir()
	script := `#!/bin/sh
n=$(ls ` + quoteArg(calls) + ` | grep -c '\.prompt$')
prompt=$(cat)
printf '%s\n' "$@" > ` + quoteArg(calls) + `/$n.args
printf '%s\n' "$prompt" > ` + quoteArg(calls) + `/$n.prompt
case "$prompt" in
*"You read one message sent to the chat"*)
  case "$prompt" in
  *"add a task to write the README"*)
    echo '{"kind":"command","command":"task","args":["add","Write the README"],"explanation":"Adds a task to write the README."}' ;;
  *"start the run"*)
    echo '{"kind":"command","command":"run","args":[]}' ;;
  *)
    echo '{"kind":"question"}' ;;
  esac ;;
*"You are the chat on the cloop dashboard"*)
  echo 'Task 2 failed because the API answered 429.' ;;
*)
  echo 'Plan seen.' ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return calls
}

// chatCall is what the stand-in recorded of its n-th call.
func chatCall(t *testing.T, calls string, n int) (args []string, prompt string) {
	t.Helper()
	a, err := os.ReadFile(filepath.Join(calls, strconv.Itoa(n)+".args"))
	if err != nil {
		t.Fatalf("claude call %d: %v", n, err)
	}
	p, err := os.ReadFile(filepath.Join(calls, strconv.Itoa(n)+".prompt"))
	if err != nil {
		t.Fatalf("claude call %d: %v", n, err)
	}
	return strings.Split(strings.TrimSpace(string(a)), "\n"), string(p)
}

func chatCallCount(t *testing.T, calls string) int {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(calls, "*.prompt"))
	return len(m)
}

// chatProject is a claudecode project with a failed task that has a file
// attached.
func chatProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	ps, err := state.Init(dir, "Build weatherbot", 0)
	if err != nil {
		t.Fatal(err)
	}
	ps.Plan = &pm.Plan{Goal: ps.Goal, Tasks: []*pm.Task{
		{ID: 1, Title: "Migrate the database", Description: "Move every table.", Status: pm.TaskDone, Result: "Moved them."},
		{ID: 2, Title: "Fetch the forecast", Description: "Call Open-Meteo for the current temperature.",
			Status: pm.TaskFailed, Result: "Gave up after three retries."},
	}}
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte("provider: claudecode\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "retries.log")
	if err := os.WriteFile(log, []byte("429 Too Many Requests\nRetry-After: 60\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runHelper(t, cliSelfExe(t), dir, "task", "attachments", "add", "2", log); err != nil {
		t.Fatalf("attaching a file to task 2: %v\n%s", err, out)
	}
	return dir
}

func readOnly(args []string) bool {
	i := slices.Index(args, "--tools")
	return i >= 0 && i+1 < len(args) && args[i+1] == "Read,Grep,Glob"
}

func TestChatReplyAnswersAQuestionFromTheProject(t *testing.T) {
	calls := chatClaude(t)
	dir := chatProject(t)
	out, err := runHelper(t, cliSelfExe(t), dir, "chat", "reply", "--message=Why did task 2 fail?",
		`--history=[{"role":"user","content":"what is the API?"},{"role":"assistant","content":"Open-Meteo."}]`, "--json")
	if err != nil {
		t.Fatalf("chat reply: %v\n%s", err, out)
	}
	var got chatReplyResult
	if err := clijson.Unmarshal(out, &got); err != nil {
		t.Fatalf("no framed result: %v\n%s", err, out)
	}
	if got.Kind != "question" || got.Answer != "Task 2 failed because the API answered 429." || got.Command != "" {
		t.Fatalf("result %+v, want the answer", got)
	}
	if n := chatCallCount(t, calls); n != 2 {
		t.Fatalf("claude ran %d times, want twice: once to read the message, once to answer it", n)
	}

	// The router: the message, the conversation and the commands, read only,
	// and nothing of what the project holds.
	args, prompt := chatCall(t, calls, 0)
	if !readOnly(args) {
		t.Errorf("the router ran with %q, want only tools that read", args)
	}
	for _, want := range []string{"Why did task 2 fail?", "User: what is the API?", "Chat: Open-Meteo.", "task — "} {
		if !strings.Contains(prompt, want) {
			t.Errorf("the router's prompt omits %q:\n%s", want, prompt)
		}
	}
	for _, never := range []string{"Call Open-Meteo for the current temperature", "Too Many Requests"} {
		if strings.Contains(prompt, never) {
			t.Errorf("the router was shown the project's content %q", never)
		}
	}
	for _, refused := range []string{"\n  run — ", "\n  ui — ", "\n  do — ", "\n  ask — "} {
		if strings.Contains(prompt, refused) {
			t.Errorf("the router was offered %q", strings.TrimSpace(refused))
		}
	}

	// The answer: the project, the task the question names in full with its
	// file, and no tool that writes.
	args, prompt = chatCall(t, calls, 1)
	if !readOnly(args) {
		t.Errorf("the answer ran with %q, want only tools that read", args)
	}
	for _, want := range []string{"Goal: Build weatherbot", "### Task #2: Fetch the forecast",
		"Call Open-Meteo for the current temperature.", "Gave up after three retries.",
		"retries.log (a file its run produced", ".cloop/attachments/", "| 429 Too Many Requests",
		"#1 [done] Migrate the database", "User: what is the API?", "Why did task 2 fail?", "You cannot change anything"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("the answer's prompt omits %q:\n%s", want, prompt)
		}
	}
}

func TestChatReplyRoutesAnInstructionToItsCommand(t *testing.T) {
	calls := chatClaude(t)
	dir := chatProject(t)
	out, err := runHelper(t, cliSelfExe(t), dir, "chat", "reply", "--message=add a task to write the README", "--json")
	if err != nil {
		t.Fatalf("chat reply: %v\n%s", err, out)
	}
	var got chatReplyResult
	if err := clijson.Unmarshal(out, &got); err != nil {
		t.Fatalf("no framed result: %v\n%s", err, out)
	}
	// --auto, because nobody can answer task add's confirmation in a chat.
	want := chatReplyResult{Kind: "command", Command: "task", Args: []string{"add", "Write the README", "--auto"},
		Explanation: "Adds a task to write the README."}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("result %+v, want %+v", got, want)
	}
	if n := chatCallCount(t, calls); n != 1 {
		t.Errorf("claude ran %d times for an instruction, want once", n)
	}
	// Reporting the command is all it does: the hub runs it.
	ps, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps.Plan.Tasks) != 2 {
		t.Errorf("chat reply changed the plan: %d tasks", len(ps.Plan.Tasks))
	}
}

func TestChatReplyAnswersWhatItWillNotRun(t *testing.T) {
	calls := chatClaude(t)
	dir := chatProject(t)
	out, err := runHelper(t, cliSelfExe(t), dir, "chat", "reply", "--message=start the run", "--json")
	if err != nil {
		t.Fatalf("chat reply: %v\n%s", err, out)
	}
	var got chatReplyResult
	if err := clijson.Unmarshal(out, &got); err != nil {
		t.Fatalf("no framed result: %v\n%s", err, out)
	}
	// The router named `run`, which the chat leaves to the Run button: the
	// message is answered instead, and the answer is told why.
	if got.Kind != "question" || got.Command != "" {
		t.Fatalf("result %+v, want an answer", got)
	}
	if _, prompt := chatCall(t, calls, 1); !strings.Contains(prompt, "Run and Stop buttons") {
		t.Errorf("the answer was not told how runs start:\n%s", prompt)
	}
}

func TestPlanChatShowsThePlanAndOnlyReads(t *testing.T) {
	calls := chatClaude(t)
	dir := chatProject(t)
	out, err := runHelper(t, cliSelfExe(t), dir, "plan", "chat", "--message=What is next?", "--json")
	if err != nil {
		t.Fatalf("plan chat: %v\n%s", err, out)
	}
	var final struct{ Answer string }
	if err := clijson.Unmarshal(out, &final); err != nil || final.Answer != "Plan seen." {
		t.Fatalf("plan chat answered %q (%v):\n%s", final.Answer, err, out)
	}
	// claudecode has no system prompt: the plan has to be in the prompt
	// itself, or the assistant is asked about a plan it never saw.
	args, prompt := chatCall(t, calls, 0)
	for _, want := range []string{"**Goal:** Build weatherbot", "[#2] **Fetch the forecast**", "Human: What is next?"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("the assistant's prompt omits %q:\n%s", want, prompt)
		}
	}
	if !readOnly(args) {
		t.Errorf("the assistant ran with %q, want only tools that read", args)
	}
}
