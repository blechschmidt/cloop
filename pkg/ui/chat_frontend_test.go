package ui

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type chatRequest struct {
	URL    string `json:"url"`
	Method string `json:"method"`
	Body   string `json:"body"`
	Fields *struct {
		Audio   bool    `json:"audio"`
		Execute *string `json:"execute"`
	} `json:"fields"`
}

// TestDashboard_Chat: the Chat tab asks the open project's chat, shows an
// answer as the answer and an instruction's command under its output, and
// sends what was spoken as the message once it is transcribed (Task 20536).
// See testdata/chat_scenarios.js.
func TestDashboard_Chat(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the bundle")
	}
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.js")
	if err := os.WriteFile(bundle, []byte(loadAssets().bundle), 0o644); err != nil {
		t.Fatal(err)
	}
	shim, err := filepath.Abs("testdata/domshim.js")
	if err != nil {
		t.Fatal(err)
	}
	scenarios, err := filepath.Abs("testdata/chat_scenarios.js")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, scenarios, shim, bundle)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("running the scenarios failed: %v\nstdout:\n%s\nstderr:\n%s", err, out, stderr)
	}
	var got struct {
		Fatal    string `json:"fatal"`
		Question struct {
			Posts      []chatRequest `json:"posts"`
			Answer     string        `json:"answer"`
			Rows       int           `json:"rows"`
			StateReads int           `json:"state_reads"`
			Input      string        `json:"input"`
		} `json:"question"`
		Command struct {
			Answer     string `json:"answer"`
			StateReads int    `json:"state_reads"`
		} `json:"command"`
		Refusal struct {
			Answer string `json:"answer"`
			Toast  string `json:"toast"`
		} `json:"refusal"`
		Spoken struct {
			Transcribe []chatRequest `json:"transcribe"`
			Chat       []chatRequest `json:"chat"`
			Voice      []chatRequest `json:"voice"`
			Answer     string        `json:"answer"`
			MicLive    bool          `json:"mic_live"`
		} `json:"spoken"`
		Fallback struct {
			Voice  []chatRequest `json:"voice"`
			Chat   []chatRequest `json:"chat"`
			Answer string        `json:"answer"`
		} `json:"fallback"`
		Unheard struct {
			Chat   []chatRequest `json:"chat"`
			Answer string        `json:"answer"`
		} `json:"unheard"`
		Cancelled struct {
			Transcribe []chatRequest `json:"transcribe"`
			Chat       []chatRequest `json:"chat"`
			MicLive    bool          `json:"mic_live"`
		} `json:"cancelled"`
		Clear struct {
			Deleted []chatRequest `json:"deleted"`
			HTML    string        `json:"html"`
		} `json:"clear"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("scenario output is not JSON: %v\n%s", err, out)
	}
	if got.Fatal != "" {
		t.Fatalf("the scenarios threw: %s", got.Fatal)
	}

	// A question goes to the open project's chat and its answer is shown as
	// it is: no command under it, nothing read again.
	q := got.Question
	if len(q.Posts) != 1 || !strings.Contains(q.Posts[0].URL, "project_idx=1") || q.Posts[0].Body != `{"message":"What is left to do?"}` {
		t.Errorf("the question was sent as %+v, want one POST for project 1 with the message", q.Posts)
	}
	if !strings.Contains(q.Answer, "Two tasks are left: #201 and #202.") || strings.Contains(q.Answer, "chat-bubble-action") ||
		strings.Contains(q.Answer, " error") {
		t.Errorf("the answer reads %s", q.Answer)
	}
	if q.Rows != 2 || q.Input != "" {
		t.Errorf("after a question: %d messages on screen, input %q; want the question and its answer, and an empty box", q.Rows, q.Input)
	}
	if q.StateReads != 0 {
		t.Errorf("an answer read the project's state again %d times; an answer changes nothing", q.StateReads)
	}

	// An instruction: its output, the command under it, the plan read again.
	if c := got.Command.Answer; !strings.Contains(c, "Added task 203: Write the README") ||
		!strings.Contains(c, `<span class="chat-bubble-action">$ cloop task add &quot;Write the README&quot; --auto</span>`) {
		t.Errorf("the instruction's reply reads %s", c)
	}
	if got.Command.StateReads == 0 {
		t.Error("a command that may have changed the plan did not read it again")
	}

	// A refusal: its reason, as an error, and the credential dialog's toast.
	if r := got.Refusal; !strings.Contains(r.Answer, "No active grant gives the sandbox a Claude credential.") ||
		!strings.Contains(r.Answer, "chat-bubble assistant error") || strings.Contains(r.Answer, "harness_credential") ||
		r.Toast != "Refused: this sandbox has no usable Claude credential" {
		t.Errorf("a refusal reads %s with toast %q", r.Answer, r.Toast)
	}

	// Spoken, with the hub's transcription: transcribed for project 1, sent as
	// the message, and the microphone released. Nothing runs what it heard.
	s := got.Spoken
	if len(s.Transcribe) != 1 || !strings.Contains(s.Transcribe[0].URL, "project_idx=1") || s.Transcribe[0].Fields == nil || !s.Transcribe[0].Fields.Audio {
		t.Errorf("the recording was sent as %+v, want one upload for project 1", s.Transcribe)
	}
	if len(s.Chat) != 1 || s.Chat[0].Body != `{"message":"what is left to do?"}` || !strings.Contains(s.Chat[0].URL, "project_idx=1") {
		t.Errorf("what was heard was sent as %+v, want it as the message to project 1", s.Chat)
	}
	if len(s.Voice) != 0 {
		t.Errorf("the recording also went to /api/voice: %+v", s.Voice)
	}
	if !strings.Contains(s.Answer, "Two tasks.") || s.MicLive {
		t.Errorf("after speaking: answer %s, microphone still on %v", s.Answer, s.MicLive)
	}

	// Spoken, without it: /api/voice as a dry run (no execute field), for
	// project 1, and what it heard is the message.
	f := got.Fallback
	if len(f.Voice) != 1 || !strings.Contains(f.Voice[0].URL, "project_idx=1") || f.Voice[0].Fields == nil || f.Voice[0].Fields.Execute != nil {
		t.Errorf("the fallback transcription was %+v, want a dry run for project 1", f.Voice)
	}
	if len(f.Chat) != 1 || f.Chat[0].Body != `{"message":"show me task 202"}` || !strings.Contains(f.Answer, "Task 202 is pending.") {
		t.Errorf("after the fallback: %+v, answer %s", f.Chat, f.Answer)
	}

	// Nothing heard: nothing sent, and the reason shown.
	if len(got.Unheard.Chat) != 0 || !strings.Contains(got.Unheard.Answer, "no speech was recognised") {
		t.Errorf("an unheard recording: sent %+v, shows %s", got.Unheard.Chat, got.Unheard.Answer)
	}

	// Cancelled: nothing sent, microphone released.
	if c := got.Cancelled; len(c.Transcribe) != 0 || len(c.Chat) != 0 || c.MicLive {
		t.Errorf("a cancelled recording: transcribed %+v, sent %+v, microphone on %v", c.Transcribe, c.Chat, c.MicLive)
	}

	// Clear: the conversation goes on the hub too.
	if c := got.Clear; len(c.Deleted) != 1 || c.Deleted[0].Method != "DELETE" || !strings.Contains(c.Deleted[0].URL, "project_idx=1") ||
		!strings.Contains(c.HTML, "chat-welcome") {
		t.Errorf("Clear sent %+v and shows %s", c.Deleted, c.HTML)
	}
}
