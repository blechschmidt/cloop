package claudecode

// Watching a call (Task 20559): what the CLI's events are shown as, and that a
// watched call returns what an unwatched one does. The transcripts in testdata
// are real ones of Claude Code 2.1.319 with identifiers taken out: each was
// produced by the flags outputArgs passes, and what the text format printed for
// the same prompt is what the tests expect output to rebuild.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/provider"
)

func transcript(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// watch feeds raw to an event stream in the pieces chunk says and returns what
// was shown and the stream.
func watch(raw []byte, chunk func(left int) int) ([]provider.Activity, *eventStream) {
	var got []provider.Activity
	s := newEventStream(func(a provider.Activity) { got = append(got, a) }, "/work/project")
	for len(raw) > 0 {
		n := max(1, min(len(raw), chunk(len(raw))))
		_, _ = s.Write(raw[:n])
		raw = raw[n:]
	}
	s.close()
	return got, s
}

func whole(left int) int { return left }

// texts joins the pieces of each stretch of one kind from one agent.
func texts(got []provider.Activity, kind provider.ActivityKind, agent string) []string {
	var out []string
	cur, open := "", false
	for _, a := range got {
		if a.Kind != kind || a.Agent != agent {
			continue
		}
		cur, open = cur+a.Text, true
		if a.End {
			out = append(out, cur)
			cur, open = "", false
		}
	}
	if open {
		out = append(out, cur+" [never ended]")
	}
	return out
}

// completeBlocks returns the text of every complete block of one type in a
// transcript, for the agent itself: what the pieces must add up to.
func completeBlocks(t *testing.T, raw []byte, typ string) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev struct {
			Type    string `json:"type"`
			Parent  string `json:"parent_tool_use_id"`
			Message struct {
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Type != "assistant" || ev.Parent != "" {
			continue
		}
		for _, b := range blocksOf(ev.Message.Content) {
			if b.Type == typ {
				out = append(out, b.Text+b.Thinking)
			}
		}
	}
	return out
}

func TestThinkingIsShownPieceByPieceAndOnce(t *testing.T) {
	raw := transcript(t, "tool.jsonl")
	got, s := watch(raw, whole)

	want := completeBlocks(t, raw, "thinking")
	if len(want) != 2 || want[0] == "" {
		t.Fatalf("the transcript holds %d stretches of thinking; the test would compare nothing", len(want))
	}
	if thought := texts(got, provider.ActivityThinking, ""); !slices.Equal(thought, want) {
		t.Errorf("thinking shown = %q\nwant %q", thought, want)
	}
	if said := texts(got, provider.ActivityText, ""); !slices.Equal(said, completeBlocks(t, raw, "text")) {
		t.Errorf("text shown = %q\nwant %q", said, completeBlocks(t, raw, "text"))
	}
	pieces := 0
	for _, a := range got {
		if a.Kind == provider.ActivityThinking {
			pieces++
		}
	}
	if pieces < 20 {
		t.Errorf("thinking arrived in %d pieces: it is being shown when it is over, not while it is written", pieces)
	}

	// In the order it happened: it thought, spoke, called the tool, thought
	// about what came back and answered.
	var order []string
	for _, a := range got {
		if k := string(a.Kind); len(order) == 0 || order[len(order)-1] != k {
			order = append(order, k)
		}
	}
	if fmt.Sprint(order) != "[thinking text tool thinking text]" {
		t.Errorf("shown in the order %v", order)
	}
	i := slices.IndexFunc(got, func(a provider.Activity) bool { return a.Kind == provider.ActivityTool })
	if i < 0 || got[i].Tool != "Bash" || got[i].Text != "echo hello-from-tool" {
		t.Errorf("the tool call was shown as %+v", got[max(i, 0)])
	}
	for _, a := range got {
		if a.Text == "hello-from-tool" {
			t.Errorf("what the tool returned was shown: %+v", a)
		}
	}
	if out := s.output(true); out != completeBlocks(t, raw, "text")[1] {
		t.Errorf("output = %q, want the last thing the agent said", out)
	}
}

// TestSubAgentsAreNamed: what a sub-agent thinks, says and does is shown as its
// own, under what it was started for — and never what it was told to do, which
// is the agent's text and already in the call.
func TestSubAgentsAreNamed(t *testing.T) {
	got, s := watch(transcript(t, "subagent.jsonl"), whole)

	const helper = "count go files"
	if said := texts(got, provider.ActivityText, helper); !slices.Equal(said, []string{"There is 1 Go file in the current directory."}) {
		t.Errorf("the sub-agent said %q", said)
	}
	thought := texts(got, provider.ActivityThinking, helper)
	if len(thought) != 2 || !strings.Contains(thought[0], "wc -l") {
		t.Errorf("the sub-agent thought %q", thought)
	}
	var calls []string
	for _, a := range got {
		if a.Kind == provider.ActivityTool {
			calls = append(calls, a.Agent+"|"+a.Tool+"|"+a.Text)
		}
		if strings.HasPrefix(a.Text, "Think briefly about how to count") {
			t.Errorf("the sub-agent's instructions were shown as %+v", a)
		}
		if a.Agent != "" && a.Agent != helper {
			t.Errorf("an event was attributed to %q", a.Agent)
		}
	}
	if want := []string{"|Agent|" + helper, helper + "|Bash|ls *.go | wc -l"}; !slices.Equal(calls, want) {
		t.Errorf("tool calls = %q, want %q", calls, want)
	}
	if out := s.output(true); out != "The subagent found there is 1 Go file in the current directory.\nTASK_DONE" {
		t.Errorf("output = %q", out)
	}
}

// TestAgentNameFallsBack: an older CLI does not put the description on a
// sub-agent's events; the call that started it still says what it is for.
func TestAgentNameFallsBack(t *testing.T) {
	start := `{"type":"assistant","message":{"id":"m1","content":[{"type":"tool_use","id":"t1","name":"Task","input":{"description":"find  the\ncallers","subagent_type":"Explore"}}]}}`
	for _, tc := range []struct{ name, events, want string }{
		{"from the call", start + "\n" + `{"type":"assistant","parent_tool_use_id":"t1","message":{"id":"m2","content":[{"type":"text","text":"hi"}]}}`, "find the callers"},
		{"from its type", `{"type":"assistant","parent_tool_use_id":"t9","subagent_type":"Explore","message":{"id":"m2","content":[{"type":"text","text":"hi"}]}}`, "Explore"},
		{"nothing known", `{"type":"assistant","parent_tool_use_id":"t9","message":{"id":"m2","content":[{"type":"text","text":"hi"}]}}`, "sub-agent"},
	} {
		got, _ := watch([]byte(tc.events), whole)
		if last := got[len(got)-1]; last.Agent != tc.want || last.Text != "hi" {
			t.Errorf("%s: %+v, want it from %q", tc.name, last, tc.want)
		}
	}
}

// TestOutputIsWhatTheTextFormatPrints: the transcripts' prompts were run with
// both formats. cloop judges a task by this text, so watching one must not
// change a byte of it.
func TestOutputIsWhatTheTextFormatPrints(t *testing.T) {
	for _, tc := range []struct{ file, want string }{
		// Two turns: the CLI told the agent its background command finished.
		{"background.jsonl", "STARTED\n\nBGDONE"},
		{"auth.jsonl", "Failed to authenticate. API Error: 401 Invalid bearer token"},
	} {
		_, s := watch(transcript(t, tc.file), whole)
		if out := s.output(true); out != tc.want {
			t.Errorf("%s: output = %q, want %q", tc.file, out, tc.want)
		}
	}

	line := func(fields string) string { return `{"type":"result",` + fields + `}` + "\n" }
	said := func(text string) string {
		return `{"type":"assistant","message":{"id":"` + fmt.Sprint(len(text)) + `","content":[{"type":"text","text":"` + text + `"}]}}` + "\n"
	}
	const cut = "API Error: Connection closed mid-response. The response above may be incomplete."
	for _, tc := range []struct {
		name, events string
		exited       bool
		want         string
	}{
		{"an error during execution", line(`"subtype":"error_during_execution","errors":["boom"]`), false, "Execution error"},
		{"the turn limit", line(`"subtype":"error_max_turns","errors":["Reached maximum number of turns (3)"]`), false, "Error: Reached maximum number of turns (3)"},
		{"an ending this version has not heard of", line(`"subtype":"error_new_limit"`), false, "Error: error new limit"},
		{"an empty answer beside another", line(`"subtype":"success","result":""`) + line(`"subtype":"success","result":"done\n"`), true, "done"},
		{"a field of another type", line(`"subtype":"success","errors":{"a":1},"is_error":"no","result":"done"`), true, "done"},
		{"a reply cut off", said("half an answer") + said(cut) + line(`"subtype":"success","is_error":true,"result":"`+cut+`"`), false, "half an answer\n" + cut},
		{"no result, ended well", said("all done"), true, "all done"},
		{"no result, a sub-agent spoke last", said("all done") + `{"type":"assistant","parent_tool_use_id":"t","message":{"id":"h","content":[{"type":"text","text":"found it"}]}}`, true, "all done"},
		{"no result, killed", said("all done"), false, ""},
		{"not events at all", "Error: something plain\n", false, "Error: something plain\n"},
	} {
		_, s := watch([]byte(tc.events), whole)
		if out := s.output(tc.exited); out != tc.want {
			t.Errorf("%s: output = %q, want %q", tc.name, out, tc.want)
		}
	}
}

// TestOmittedThinkingShowsNothing: without --thinking-display the CLI's newer
// models return their thinking empty — the reason the flag is passed. Nothing
// is shown for it, not even an empty line.
func TestOmittedThinkingShowsNothing(t *testing.T) {
	raw := transcript(t, "omitted.jsonl")
	if n := strings.Count(string(raw), `"type": "thinking", "thinking": ""`); n != 2 {
		t.Fatalf("the transcript holds %d empty thinking blocks, want 2", n)
	}
	got, _ := watch(raw, whole)
	for _, a := range got {
		if a.Kind == provider.ActivityThinking {
			t.Errorf("shown for an empty thinking block: %+v", a)
		}
	}
	// Its other messages arrived complete, without pieces, and are shown.
	if said := texts(got, provider.ActivityText, ""); len(said) != 2 {
		t.Errorf("text shown = %q, want both messages", said)
	}
}

func TestToolCallsAndNotices(t *testing.T) {
	call := func(name, input string) string {
		return `{"type":"assistant","message":{"id":"m","content":[{"type":"tool_use","id":"t","name":"` + name + `","input":` + input + `}]}}`
	}
	fail := func(content string) string {
		return call("Bash", `{"command":"x"}`) + "\n" +
			`{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","is_error":true,"content":` + content + `}]}}`
	}
	long := strings.Repeat("a", 5000)
	for _, tc := range []struct {
		name, event string
		want        provider.Activity
	}{
		{"a file under the project", call("Read", `{"file_path":"/work/project/pkg/a.go"}`), provider.Activity{Kind: provider.ActivityTool, Tool: "Read", Text: "pkg/a.go"}},
		{"a file elsewhere", call("Read", `{"file_path":"/work/projection/a.go"}`), provider.Activity{Kind: provider.ActivityTool, Tool: "Read", Text: "/work/projection/a.go"}},
		{"what is written is not shown", call("Write", `{"file_path":"/work/project/.env","content":"KEY=hunter2"}`), provider.Activity{Kind: provider.ActivityTool, Tool: "Write", Text: ".env"}},
		{"a command over several lines", call("Bash", `{"command":"go build ./... &&\n  go test ./...","description":"build"}`), provider.Activity{Kind: provider.ActivityTool, Tool: "Bash", Text: "go build ./... && go test ./..."}},
		{"a search in a directory", call("Grep", `{"pattern":"func Load","path":"/work/project/pkg"}`), provider.Activity{Kind: provider.ActivityTool, Tool: "Grep", Text: "func Load in pkg"}},
		{"an MCP server's tool", call("mcp__cloop__search_knowledge", `{"query":"retention","limit":3}`), provider.Activity{Kind: provider.ActivityTool, Tool: "cloop/search_knowledge", Text: "retention"}},
		{"a tool with nothing to say", call("TaskList", `{}`), provider.Activity{Kind: provider.ActivityTool, Tool: "TaskList"}},
		{"input that is no object", call("Odd", `["a"]`), provider.Activity{Kind: provider.ActivityTool, Tool: "Odd"}},
		// More than is shown: who shows it takes the credentials out first.
		{"a long command", call("Bash", `{"command":"`+long[:3000]+`"}`), provider.Activity{Kind: provider.ActivityTool, Tool: "Bash", Text: long[:3000]}},
		{"a very long command", call("Bash", `{"command":"`+long+`"}`), provider.Activity{Kind: provider.ActivityTool, Tool: "Bash", Text: long[:maxSubjectRunes] + "…"}},
		{"a command that failed", fail(`"Exit code 2\n\nmake: *** No rule to make target"`), provider.Activity{Kind: provider.ActivityToolError, Tool: "Bash", Text: "Exit code 2: make: *** No rule to make target"}},
		{"one that printed nothing", fail(`"Exit code 1"`), provider.Activity{Kind: provider.ActivityToolError, Tool: "Bash", Text: "Exit code 1"}},
		{"an error in blocks", fail(`[{"type":"text","text":"<tool_use_error>File has not been read yet.</tool_use_error>"}]`), provider.Activity{Kind: provider.ActivityToolError, Tool: "Bash", Text: "File has not been read yet."}},
		{"a repeated API call", `{"type":"system","subtype":"api_retry","attempt":3,"max_retries":10,"retry_delay_ms":2100.5,"error_status":529,"error":"overloaded_error"}`,
			provider.Activity{Kind: provider.ActivityNotice, Text: "the API call failed with HTTP 529 (overloaded error); repeating it in 2s, attempt 3 of 10"}},
		{"one that got no answer", `{"type":"system","subtype":"api_retry","attempt":1,"max_retries":10,"retry_delay_ms":500,"error_status":null,"error":{"odd":1}}`,
			provider.Activity{Kind: provider.ActivityNotice, Text: "the API call failed; repeating it in 1s, attempt 1 of 10"}},
		{"a compacted conversation", `{"type":"system","subtype":"compact_boundary","compact_metadata":{"trigger":"auto","pre_tokens":167000}}`,
			provider.Activity{Kind: provider.ActivityNotice, Text: "the conversation was compacted at 167000 tokens"}},
	} {
		got, _ := watch([]byte(tc.event), whole)
		if len(got) == 0 || got[len(got)-1] != tc.want {
			t.Errorf("%s: shown as %+v\nwant %+v", tc.name, got, tc.want)
		}
	}
	for _, quiet := range []string{`{"type":"system","subtype":"init","model":"m"}`, `{"type":"rate_limit_event"}`, `{"type":"new_kind","message":{"content":[{"type":"text","text":"x"}]}}`} {
		if got, _ := watch([]byte(quiet), whole); len(got) != 0 {
			t.Errorf("%s was shown as %+v", quiet, got)
		}
	}
}

// TestChunkingChangesNothing: a pipe cuts the stream anywhere, in the middle of
// a line and of a character.
func TestChunkingChangesNothing(t *testing.T) {
	raw := append(transcript(t, "subagent.jsonl"), []byte(`{"type":"stream_event","event":{"type":"content_block_delta","index":9,"delta":{"type":"thinking_delta","thinking":"→ naïve 💭"}}}`)...)
	want, ref := watch(raw, whole)
	rng := rand.New(rand.NewSource(1))
	for range 25 {
		got, s := watch(raw, func(int) int { return 1 + rng.Intn(700) })
		if !slices.Equal(got, want) || s.output(true) != ref.output(true) {
			t.Fatal("the same bytes in other pieces were shown differently")
		}
	}
}

// TestOversizedEventIsSkipped: a line too long to parse costs that event, not
// the ones after it nor the memory to hold it.
func TestOversizedEventIsSkipped(t *testing.T) {
	big := `{"type":"user","message":{"content":[{"type":"tool_result","content":"` + strings.Repeat("x", maxEventBytes) + `"}]}}` + "\n"
	_, s := watch([]byte(big+`{"type":"result","subtype":"success","result":"done"}`+"\n"), func(left int) int { return 64 << 10 })
	if out := s.output(true); out != "done" {
		t.Errorf("output after an oversized event = %q", out)
	}
	if cap(s.line) > 1<<20 {
		t.Errorf("the line buffer kept %d bytes", cap(s.line))
	}
}

// TestAWatcherThatPanicsDoesNotEndTheCall: showing runs on a goroutine of
// os/exec's, where a panic would end the whole run.
func TestAWatcherThatPanicsDoesNotEndTheCall(t *testing.T) {
	calls := 0
	s := newEventStream(func(provider.Activity) { calls++; panic("a bug in what draws it") }, "")
	if n, err := s.Write(transcript(t, "tool.jsonl")); err != nil || n == 0 {
		t.Fatalf("Write = %d, %v", n, err)
	}
	s.close()
	if calls != 1 {
		t.Errorf("the watcher was called %d times after it panicked", calls-1)
	}
	if !strings.HasPrefix(s.output(true), "Draw from the box") {
		t.Errorf("output = %q", s.output(true))
	}
}

// ── the CLI's arguments ─────────────────────────────────────────────────────

// resetStreamFlags forgets what earlier tests' CLIs rejected.
func resetStreamFlags(t *testing.T) {
	t.Helper()
	clear := func() {
		for _, f := range streamFlags {
			f.rejected.Store(false)
		}
	}
	clear()
	t.Cleanup(clear)
}

// TestOnlyAWatchedCallAsksForEvents: a project that did not opt in runs the CLI
// exactly as it always has.
func TestOnlyAWatchedCallAsksForEvents(t *testing.T) {
	resetStreamFlags(t)
	if got := strings.Join(buildArgs(provider.Options{}), " "); got != "--print --output-format text --permission-mode bypassPermissions" {
		t.Errorf("an unwatched call runs with %q", got)
	}
	got := strings.Join(buildArgs(provider.Options{OnActivity: func(provider.Activity) {}, Effort: "high"}), " ")
	if want := "--print --output-format stream-json --verbose --include-partial-messages --forward-subagent-text " +
		"--thinking-display summarized --permission-mode bypassPermissions --effort high"; got != want {
		t.Errorf("a watched call runs with %q\nwant %q", got, want)
	}
}

// watchedComplete runs one call against a fake CLI and returns what was shown.
func watchedComplete(t *testing.T, script string) ([]provider.Activity, *provider.Result, error) {
	t.Helper()
	t.Setenv("PATH", fakeClaudeScript(t, script)+":"+os.Getenv("PATH"))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var got []provider.Activity
	res, err := New().Complete(ctx, "prompt", provider.Options{OnActivity: func(a provider.Activity) { got = append(got, a) }})
	return got, res, err
}

func TestCompleteShowsAWatchedCall(t *testing.T) {
	resetStreamFlags(t)
	file, err := filepath.Abs("testdata/subagent.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	got, res, err := watchedComplete(t, "#!/bin/sh\ncat '"+file+"'\n")
	if err != nil {
		t.Fatal(err)
	}
	if want := "The subagent found there is 1 Go file in the current directory.\nTASK_DONE"; res.Output != want {
		t.Errorf("Output = %q, want %q", res.Output, want)
	}
	if len(texts(got, provider.ActivityThinking, "")) != 2 || len(texts(got, provider.ActivityThinking, "count go files")) != 2 {
		t.Errorf("the agent's and its sub-agent's thinking were not both shown: %d activities", len(got))
	}
	if res.SessionID == "" {
		t.Error("a watched call reports no session, so its turn could not be handed back")
	}
	if res.InputTokens != 0 || res.OutputTokens != 0 || res.CostReported {
		t.Errorf("watching made the provider report usage (%d in, %d out, cost reported %v): budgets would be charged by a display switch",
			res.InputTokens, res.OutputTokens, res.CostReported)
	}
}

// TestAWatchedCallFailsLikeAnUnwatchedOne: a rejected credential is recognised,
// refreshed and retried once, however it was printed.
func TestAWatchedCallFailsLikeAnUnwatchedOne(t *testing.T) {
	resetStreamFlags(t)
	refreshes := 0
	stubRefresher(t, func() string { refreshes++; return "" })
	file, err := filepath.Abs("testdata/auth.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = watchedComplete(t, "#!/bin/sh\ncat '"+file+"'\nexit 1\n")
	if !errors.Is(err, ErrAuthFailure) {
		t.Fatalf("err = %v, want the authentication failure", err)
	}
	if refreshes != 1 {
		t.Errorf("the credential was refreshed %d times, want once", refreshes)
	}
}

// TestFlagsAnOlderCLIRejectsAreGivenUp: each unknown flag costs what it would
// have shown, never the call — and is not tried again.
func TestFlagsAnOlderCLIRejectsAreGivenUp(t *testing.T) {
	resetStreamFlags(t)
	// Knows neither of two flags, and says so one at a time, as the CLI's
	// argument parser does.
	script := "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in\n" +
		"--forward-subagent-text|--thinking-display) echo \"error: unknown option '$a'\" >&2; exit 1;;\nesac; done\n" +
		`echo '{"type":"assistant","message":{"id":"m","content":[{"type":"text","text":"still shown"}]}}'` + "\n" +
		`echo '{"type":"result","subtype":"success","result":"answered"}'` + "\n"
	got, res, err := watchedComplete(t, script)
	if err != nil {
		t.Fatal(err)
	}
	if res.Output != "answered" || len(got) != 1 || got[0].Text != "still shown" {
		t.Errorf("output %q, shown %+v", res.Output, got)
	}
	args := buildArgs(provider.Options{OnActivity: func(provider.Activity) {}})
	if slices.Contains(args, "--thinking-display") || slices.Contains(args, "summarized") || slices.Contains(args, "--forward-subagent-text") {
		t.Errorf("the next call passes what this CLI rejected: %v", args)
	}
	if !slices.Contains(args, "stream-json") || !slices.Contains(args, "--include-partial-messages") {
		t.Errorf("the next call gave up more than was rejected: %v", args)
	}
}

// TestACLIWithoutEventsStillAnswers: with no stream to read, the call runs as
// an unwatched one.
func TestACLIWithoutEventsStillAnswers(t *testing.T) {
	resetStreamFlags(t)
	got, res, err := watchedComplete(t, "#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = stream-json ]; then\n"+
		"echo \"error: option '--output-format <format>' argument 'stream-json' is invalid. Allowed choices are text, json.\" >&2; exit 1; fi; done\necho plain\n")
	if err != nil || res.Output != "plain" || len(got) != 0 {
		t.Fatalf("Complete = %+v, %v; shown %+v", res, err, got)
	}
	if args := buildArgs(provider.Options{OnActivity: func(provider.Activity) {}}); slices.Contains(args, "--verbose") || slices.Contains(args, "stream-json") {
		t.Errorf("the next call asks for events again: %v", args)
	}
}
