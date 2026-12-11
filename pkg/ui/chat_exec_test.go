package ui

// The dashboard's Chat tab (Task 20536): a question about the project is
// answered, an instruction is carried out by one cloop command. Driven through
// the real handler, with modelStub standing in for the cloop binary the hub
// dispatches (model_calls_test.go). What `cloop chat reply` itself does with a
// model is tested in cmd (chat_reply_test.go).
//
// Before, every message went to `cloop do`, which only turns text into a
// command, so a question came back as the dispatcher's transcript around the
// output of whatever command it picked. Task 48 had already found that it
// could not run anything at all without --yes; the fallback for an older cloop
// keeps that.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/pm"
)

// chatReplyFrame is a `cloop chat reply --json` result as the stand-in prints
// it, after some noise on the same stream.
func chatReplyFrame(t *testing.T, v any) string {
	return "warning: something unrelated on stderr\n" + framed(t, v)
}

func chatProjectDir(t *testing.T) string {
	return setupProjectDir(t, "chat project", []*pm.Task{
		{ID: 1, Title: "Fetch the forecast", Status: pm.TaskPending, Priority: 1},
		{ID: 2, Title: "Print it", Status: pm.TaskPending, Priority: 2},
	})
}

// chatPost sends a message to the chat and decodes the reply.
func chatPost(t *testing.T, ts *httptest.Server, msg string) (int, chatReply) {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"message": msg})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(ts.URL+"/api/chat", "application/json", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("POST /api/chat: %v", err)
	}
	defer resp.Body.Close()
	var got chatReply
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decoding the reply: %v", err)
	}
	return resp.StatusCode, got
}

func chatHistory(t *testing.T, ts *httptest.Server) []ChatMessage {
	t.Helper()
	resp, err := http.Get(ts.URL + "/api/chat/history")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var hist []ChatMessage
	if err := json.NewDecoder(resp.Body).Decode(&hist); err != nil {
		t.Fatal(err)
	}
	return hist
}

// historyArg is the --history a `chat reply` dispatch carried.
func historyArg(t *testing.T, args []string) []map[string]string {
	t.Helper()
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--history="); ok {
			var turns []map[string]string
			if err := json.Unmarshal([]byte(v), &turns); err != nil {
				t.Fatalf("--history %q: %v", v, err)
			}
			return turns
		}
	}
	t.Fatalf("no --history in %q", args)
	return nil
}

func TestChatAnswersAQuestionAboutItsProject(t *testing.T) {
	dir := chatProjectDir(t)
	stub := newModelStub(t)
	stub.answer(t, "chat-reply", chatReplyFrame(t, map[string]any{"kind": "question", "answer": "Two tasks are left: #1 and #2."}), 0)
	ts := modelCallHub(t, dir, stub)

	code, got := chatPost(t, ts, "What is left to do?")
	if code != http.StatusOK {
		t.Fatalf("POST /api/chat = %d %+v", code, got)
	}
	// The answer, and nothing of the stream it came on.
	want := chatReply{OK: true, Kind: chatKindAnswer, Response: "Two tasks are left: #1 and #2."}
	if got != want {
		t.Errorf("reply %+v, want %+v", got, want)
	}
	args := stubArgs(t, dir)
	wantArgs := []string{"chat", "reply", "--message=What is left to do?", "--history=[]", "--timeout", "4m0s", "--json"}
	if !reflect.DeepEqual(args, wantArgs) {
		t.Errorf("the executor was asked for %q, want %q", args, wantArgs)
	}
	hist := chatHistory(t, ts)
	if len(hist) != 2 || hist[0].Content != "What is left to do?" || hist[1].Content != want.Response || hist[1].Action != "" {
		t.Errorf("history %+v", hist)
	}
}

func TestChatCarriesOutAnInstruction(t *testing.T) {
	dir := chatProjectDir(t)
	stub := newModelStub(t)
	// The route's own arguments are kept aside: the command's run is the
	// stand-in's last.
	stub.script(t, "chat-reply", "cp model-call.args chat-reply.args\ncat <<'EOF'\n"+
		chatReplyFrame(t, map[string]any{"kind": "command", "command": "task",
			"args": []string{"add", "Write the README", "--auto"}, "explanation": "Adds a task."})+"EOF\n")
	stub.answer(t, "task-add", "Added task 3: Write the README", 0)
	ts := modelCallHub(t, dir, stub)

	_, got := chatPost(t, ts, "add a task to write the README")
	want := chatReply{OK: true, Kind: chatKindCommand, Action: `task add "Write the README" --auto`,
		Response: "Added task 3: Write the README"}
	if got != want {
		t.Fatalf("reply %+v, want %+v", got, want)
	}
	if args := stubArgs(t, dir); !reflect.DeepEqual(args, []string{"task", "add", "Write the README", "--auto"}) {
		t.Errorf("the command run was %q", args)
	}
	if hist := chatHistory(t, ts); len(hist) != 2 || hist[1].Action != want.Action {
		t.Errorf("history %+v, want the command recorded with the reply", hist)
	}
}

func TestChatDoesNotRunWhatTheChatMayNot(t *testing.T) {
	dir := chatProjectDir(t)
	stub := newModelStub(t)
	ts := modelCallHub(t, dir, stub)
	// The hub's own check of what an executor routed; chat.CheckCommand's
	// whole list is pkg/chat's TestCheckCommand.
	for name, route := range map[string]map[string]any{
		"not a command":      {"kind": "command", "command": "../../bin/sh", "args": []string{"-c", "id"}},
		"another project":    {"kind": "command", "command": "task", "args": []string{"add", "x", "--workspace", "/srv/other"}},
		"neither of the two": {"kind": "maybe"},
	} {
		t.Run(name, func(t *testing.T) {
			stub.answer(t, "chat-reply", chatReplyFrame(t, route), 0)
			_ = os.Remove(filepath.Join(dir, "model-call.args"))
			code, got := chatPost(t, ts, "do the thing")
			if code != http.StatusOK || got.OK {
				t.Fatalf("reply %d %+v, want it refused", code, got)
			}
			if !strings.HasPrefix(got.Response, "Not run: ") && !strings.Contains(got.Response, "neither an answer nor a command") {
				t.Errorf("reply %q does not say why", got.Response)
			}
			if args := stubArgs(t, dir); len(args) < 2 || args[0] != "chat" || args[1] != "reply" {
				t.Errorf("something ran after the route: %q", args)
			}
		})
	}
}

func TestChatAsksAnOlderCloopThroughDo(t *testing.T) {
	dir := chatProjectDir(t)
	stub := newModelStub(t)
	// A cloop that predates `chat reply` refuses its flags.
	stub.answer(t, "chat-reply", "Error: unknown flag: --message\nUsage:\n  cloop chat [flags]", 1)
	stub.answer(t, "do---yes", "Resolved command:\n  cloop task list\n\n#1 Fetch the forecast", 0)
	ts := modelCallHub(t, dir, stub)

	_, got := chatPost(t, ts, "--help me start the run")
	if !got.OK || !strings.Contains(got.Response, "#1 Fetch the forecast") {
		t.Errorf("reply %+v, want what `cloop do` printed", got)
	}
	// --yes, or `cloop do` asks a question nobody can answer and cancels
	// (Task 48); "--", so a message that opens with a dash is text.
	if args := stubArgs(t, dir); !reflect.DeepEqual(args, []string{"do", "--yes", "--", "--help me start the run"}) {
		t.Errorf("the older cloop was asked %q", args)
	}
}

func TestChatPassesAMessageStartingWithADashAsText(t *testing.T) {
	dir := chatProjectDir(t)
	stub := newModelStub(t)
	stub.answer(t, "chat-reply", chatReplyFrame(t, map[string]any{"kind": "question", "answer": "ok"}), 0)
	ts := modelCallHub(t, dir, stub)

	chatPost(t, ts, "--help me start the run")
	args := stubArgs(t, dir)
	if len(args) < 3 || args[2] != "--message=--help me start the run" {
		t.Errorf("argv %q, want the message joined to its flag, where it cannot be read as one", args)
	}
}

func TestChatGivesTheConversationToTheNextReply(t *testing.T) {
	dir := chatProjectDir(t)
	stub := newModelStub(t)
	stub.answer(t, "chat-reply", chatReplyFrame(t, map[string]any{"kind": "question", "answer": "Task 1 <first>."}), 0)
	ts := modelCallHub(t, dir, stub)

	chatPost(t, ts, "What comes first?")
	chatPost(t, ts, "and after it?")
	turns := historyArg(t, stubArgs(t, dir))
	want := []map[string]string{{"role": "user", "content": "What comes first?"}, {"role": "assistant", "content": "Task 1 <first>."}}
	if !reflect.DeepEqual(turns, want) {
		t.Errorf("the second reply was given %v, want the first exchange", turns)
	}
	// Spelled as it is, not as <: the argument is bounded in bytes.
	for _, a := range stubArgs(t, dir) {
		if strings.HasPrefix(a, "--history=") && !strings.Contains(a, "<first>") {
			t.Errorf("the history was HTML-escaped: %s", a)
		}
	}

	// Clear starts again: nothing shown, nothing given to the next reply.
	code, body := rawJSON(t, ts, http.MethodDelete, "/api/chat/history", nil)
	if code != http.StatusOK {
		t.Fatalf("DELETE /api/chat/history = %d %v", code, body)
	}
	if hist := chatHistory(t, ts); len(hist) != 0 {
		t.Errorf("history after Clear: %+v", hist)
	}
	chatPost(t, ts, "hello again")
	if turns := historyArg(t, stubArgs(t, dir)); len(turns) != 0 {
		t.Errorf("after Clear the reply was given %v", turns)
	}
}

func TestChatBoundsWhatTravelsAsArguments(t *testing.T) {
	dir := chatProjectDir(t)
	stub := newModelStub(t)
	stub.answer(t, "chat-reply", chatReplyFrame(t, map[string]any{"kind": "question", "answer": "ok"}), 0)
	srv := New(dir, 0, "")
	srv.SelfExe = stub.exe
	srv.RPS, srv.Burst = 1e6, 1e6
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	for _, msg := range []string{"", "   ", strings.Repeat("x", maxChatMessageBytes+1)} {
		code, body := rawJSON(t, ts, http.MethodPost, "/api/chat", map[string]string{"message": msg})
		if code != http.StatusBadRequest {
			t.Errorf("message of %d bytes = %d %v, want 400", len(msg), code, body)
		}
	}
	if args := stubArgs(t, dir); args != nil {
		t.Fatalf("a refused message was dispatched: %q", args)
	}
	if hist := chatHistory(t, ts); len(hist) != 0 {
		t.Fatalf("a refused message was kept: %+v", hist)
	}

	// A long conversation, with '<' in it, which JSON would escape to six
	// bytes: what travels is the latest of it that fits in one argument.
	for i := 0; i < 40; i++ {
		role := map[bool]string{true: "user", false: "assistant"}[i%2 == 0]
		srv.appendChatMessage(dir, ChatMessage{Role: role, Content: fmt.Sprintf("turn %d %s", i, strings.Repeat("<q>", 3<<10))})
	}
	chatPost(t, ts, "and now?")
	args := stubArgs(t, dir)
	for _, a := range args {
		if len(a) > maxChatHistoryArgBytes+len("--history=") {
			t.Errorf("an argument of %d bytes went to the executor", len(a))
		}
	}
	turns := historyArg(t, args)
	if len(turns) == 0 || len(turns) >= 40 || !strings.HasPrefix(turns[len(turns)-1]["content"], "turn 39 ") {
		t.Errorf("the reply was given %d earlier turns, want the latest few, ending with the last", len(turns))
	}
}

func TestChatReportsAModelFailure(t *testing.T) {
	dir := chatProjectDir(t)
	stub := newModelStub(t)
	stub.answer(t, "chat-reply", framed(t, map[string]string{"error": "claude CLI error: 401"}), 1)
	ts := modelCallHub(t, dir, stub)

	code, got := chatPost(t, ts, "What is left?")
	if code != http.StatusOK || got.OK || got.Response != "Failed: claude CLI error: 401" {
		t.Errorf("reply %d %+v, want the provider's reason", code, got)
	}
}

func TestChatRunsInItsProject(t *testing.T) {
	dir := chatProjectDir(t)
	other := chatProjectDir(t)
	stub := newModelStub(t)
	stub.answer(t, "chat-reply", chatReplyFrame(t, map[string]any{"kind": "question", "answer": "ok"}), 0)
	srv := New(dir, 0, "")
	srv.SelfExe = stub.exe
	srv.RPS, srv.Burst = 1e6, 1e6
	srv.Projects = []string{other}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Post(ts.URL+"/api/chat?project_idx=1", "application/json", strings.NewReader(`{"message":"what is this?"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if stubArgs(t, other) == nil {
		t.Fatal("the chat of project 1 did not run in project 1")
	}
	if stubArgs(t, dir) != nil {
		t.Fatal("the chat of project 1 ran in project 0")
	}
	// Each project keeps its own conversation.
	if hist := chatHistory(t, ts); len(hist) != 0 {
		t.Errorf("project 0's chat shows project 1's conversation: %+v", hist)
	}
}
