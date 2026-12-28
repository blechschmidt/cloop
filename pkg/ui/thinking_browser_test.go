package ui

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/pm"
)

// spokenExec is a run that prints what it is told to.
type spokenExec struct {
	*harnessExec
	out chan executor.LogLine
}

func (e *spokenExec) Stream(context.Context, string) (<-chan executor.LogLine, error) {
	return e.out, nil
}

// drawnBlock is one element of the live view, as thinking_browser.js reads it:
// its kind, what heads it, the tool, and the text.
type drawnBlock [4]string

type thinkingBrowserResults struct {
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
	Exceptions []string `json:"exceptions"`
	Plain      struct {
		Booted  bool   `json:"booted"`
		Text    string `json:"text"`
		Fetched bool   `json:"fetched"`
		Badge   string `json:"badge"`
	} `json:"plain"`
	Live struct {
		Drawn   bool         `json:"drawn"`
		Fetched bool         `json:"fetched"`
		Badge   string       `json:"badge"`
		Blocks  []drawnBlock `json:"blocks"`
		Markup  int          `json:"markup"`
		Cursor  bool         `json:"cursor"`
		Only    []string     `json:"only"`
		Pressed string       `json:"pressed"`
		All     bool         `json:"all"`
		// Together is how two agents that speak in turns are drawn, and Later
		// one that is heard again when much has happened since.
		Together []drawnBlock `json:"together"`
		Later    []drawnBlock `json:"later"`
		// Open is what is drawn of an answer that stops inside a mark, Closed
		// once it has gone on, and Level that it begins beside its own mark.
		Open   string `json:"open"`
		Closed string `json:"closed"`
		Level  bool   `json:"level"`
	} `json:"live"`
	Row struct {
		Shown    bool   `json:"shown"`
		Text     string `json:"text"`
		Other    bool   `json:"other"`
		Waits    bool   `json:"waits"`
		Sentence string `json:"sentence"`
		Unmarked string `json:"unmarked"`
	} `json:"row"`
	Details struct {
		Opened      bool         `json:"opened"`
		Before      []drawnBlock `json:"before"`
		After       []drawnBlock `json:"after"`
		Text        string       `json:"text"`
		OtherOpened bool         `json:"other_opened"`
		Other       bool         `json:"other"`
	} `json:"details"`
	Reload struct {
		Booted bool         `json:"booted"`
		Drawn  bool         `json:"drawn"`
		First  []drawnBlock `json:"first"`
		Last   []drawnBlock `json:"last"`
	} `json:"reload"`
	Widths map[string]struct {
		Overview int `json:"overview"`
		Box      int `json:"box"`
		Tasks    int `json:"tasks"`
		Row      int `json:"row"`
		Lines    int `json:"lines"`
		Details  int `json:"details"`
	} `json:"widths"`
	Long struct {
		Blocks  int  `json:"blocks"`
		Oldest  bool `json:"oldest"`
		Follows bool `json:"follows"`
		Stays   bool `json:"stays"`
	} `json:"long"`
	Over struct {
		Before bool `json:"before"`
		Gone   bool `json:"gone"`
	} `json:"over"`
	Off struct {
		Badge  bool `json:"badge"`
		Stored bool `json:"stored"`
	} `json:"off"`
}

// TestThinking_DashboardInBrowser drives what a project that exposes its agent's
// thinking shows (Task 20559) in Chrome, from the badge that switches it on to
// the details of the task it is about. The run is followed as the hub follows
// any, so what the page draws has come the whole way.
func TestThinking_DashboardInBrowser(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("no Chrome/Chromium installed")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the browser")
	}
	t.Setenv("HOME", t.TempDir())
	dir := setupProjectDir(t, "watch it think", []*pm.Task{
		{ID: 1, Title: "Add the option", Description: "To the loader and to its tests.", Status: pm.TaskInProgress},
		{ID: 2, Title: "Write it up", Status: pm.TaskPending},
	})
	st := loadStateOrFail(t, dir)
	st.Status = "running"
	if err := st.SaveDirect(); err != nil {
		t.Fatal(err)
	}
	srv := New(dir, 0, "")
	srv.RPS, srv.Burst = 1000, 1000
	run := &spokenExec{harnessExec: newHarnessExec("spoken", executor.KindLocalProcess, executor.IsolationNone), out: make(chan executor.LogLine)}
	run.running.Store(true)
	registerStub(t, run)
	if err := srv.followRun(dir, run, "spoken-1", func() {}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		run.running.Store(false)
		close(run.out)
		settleRuns(t, srv)
	}()
	dashboard := srv.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__say" {
			text, _ := io.ReadAll(r.Body)
			run.out <- executor.LogLine{Text: string(text)}
			return
		}
		if r.URL.Path == "/__done" {
			st := loadStateOrFail(t, dir)
			st.Plan.Tasks[0].Status = pm.TaskDone
			if err := st.SaveDirect(); err != nil {
				t.Error(err)
			}
			srv.broadcastStateDiff(dir, st)
			return
		}
		dashboard.ServeHTTP(w, r)
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, mustAbs(t, "testdata/thinking_browser.js"), chrome, ts.URL).Output()
	var got thinkingBrowserResults
	if jsonErr := json.Unmarshal(out, &got); jsonErr != nil {
		t.Fatalf("driving the browser: %v; decoding what it saw: %v\n%s", err, jsonErr, out)
	}
	if got.Error != nil || err != nil {
		t.Fatalf("driving the browser: %v %+v\n%s", err, got.Error, out)
	}
	if os.Getenv("THINKING_DEBUG") != "" {
		t.Logf("driver output:\n%s", out)
	}
	if len(got.Exceptions) > 0 {
		t.Errorf("the page threw %q", got.Exceptions)
	}

	if p := got.Plain; !p.Booted || p.Fetched || !hasClass(strings.Fields(p.Badge), "off") ||
		!strings.Contains(p.Text, "  💭#1 thought before it was asked for\n") {
		t.Errorf("before the option is on: %+v", p)
	}

	l := got.Live
	if !l.Drawn || !l.Fetched || !hasClass(strings.Fields(l.Badge), "on") || !l.Cursor || !l.All {
		t.Errorf("once it is on: drawn %v, fetched %v, badge %q, cursor %v, all shown again %v", l.Drawn, l.Fetched, l.Badge, l.Cursor, l.All)
	}
	want := []drawnBlock{
		{"raw", "", "", "━━━ Task 1/2: Add the option ━━━"},
		{"think", "💭 #1", "", "thought before it was asked for\nThe loader rejects unknown keys, so the field has to be added.\n\nThen the tests."},
		{"tool", "🔧 #1", "Read", " pkg/config/config.go"},
		{"think", "💭 #1 find callers", "", "They are in cmd."},
		{"fail", "✗ #1", "Bash", " Exit code 1: no such file"},
		{"wait", "⏳ #1", "", "The API is overloaded; attempt 2 of 10"},
		{"say", "💬 #1", "", `The field is <b>there</b>.<img src=x onerror="window.__pwned=1">`},
		{"think", `💭 #2 <img src=x onerror="window.__pwned=1">`, "", "of another task"},
		{"raw", "", "", "the run says\nsomething itself"},
	}
	if !slices.Equal(l.Blocks, want) {
		t.Errorf("drawn:\n%q\nwant:\n%q", l.Blocks, want)
	}
	if l.Markup != 0 {
		t.Errorf("what a model wrote was taken for markup (%d)", l.Markup)
	}
	if l.Pressed != "true" || len(l.Only) != 3 || slices.ContainsFunc(l.Only, func(c string) bool { return c != "tv tv-think" }) {
		t.Errorf("thinking only (pressed %q) leaves %q", l.Pressed, l.Only)
	}

	if !slices.Equal(l.Together, []drawnBlock{{"think", "💭 #1 a", "", "The first goes on, to its end."}, {"think", "💭 #1 b", "", "The second as well."}}) {
		t.Errorf("two agents speaking in turns are drawn as %q", l.Together)
	}
	if !slices.Equal(l.Later, []drawnBlock{{"think", "💭 #1 a", "", "Later."}}) {
		t.Errorf("what an agent says after a while is drawn as %q, not at the end", l.Later)
	}
	const answer = "<p>The <strong>loader</strong> reads <code>config.go</code>:</p><ul><li>one <strong>thing"
	if l.Open != answer+"</strong></li></ul>" || l.Closed != answer+" more</strong> and</li><li>another</li></ul>" || !l.Level {
		t.Errorf("an answer in Markdown is drawn (beside its mark: %v) in the middle of a mark as\n%s\nand after it as\n%s", l.Level, l.Open, l.Closed)
	}

	r := got.Row
	if !r.Shown || r.Text != "🔧 Bash go test ./pkg/config/ -run TestLoad" || r.Other {
		t.Errorf("the running task's row says %q (the pending one's has it too: %v)", r.Text, r.Other)
	}
	if !r.Waits {
		t.Error("a tool that has been running for a minute is not said to")
	}
	if r.Sentence != "💭 Next is the sentence the thought has got to, which is the one to show." {
		t.Errorf("a thought is shown as %q", r.Sentence)
	}
	if r.Unmarked != "💭 Now the loader in config.go is read again," {
		t.Errorf("a thought in Markdown is shown as %q", r.Unmarked)
	}

	d := got.Details
	if !d.Opened || len(d.Before) != 8 || d.Before[0][1] != "💭" || d.Before[2][1] != "💭 find callers" {
		t.Errorf("the details of the running task (opened %v) show %q", d.Opened, d.Before)
	}
	if !slices.Equal(d.After, []drawnBlock{{"tool", "🔧", "Edit", " pkg/config/config.go"}, {"say", "💬", "", "Done, all of it."}}) {
		t.Errorf("while they are open they end with %q", d.After)
	}
	for _, not := range []string{"of another task", "not-of-this-task", "the run says"} {
		if strings.Contains(d.Text, not) {
			t.Errorf("the task's details have %q, which is not its own", not)
		}
	}
	if !d.OtherOpened || d.Other {
		t.Errorf("the pending task's details: opened %v, with a live section %v", d.OtherOpened, d.Other)
	}

	if a := got.Reload; !a.Booted || !a.Drawn || !slices.Equal(a.First, want[:2]) || len(a.Last) != 1 || a.Last[0] != (drawnBlock{"say", "💬 #1", "", "Done, all of it."}) {
		t.Errorf("a page opened in the middle of the run: %+v", a)
	}

	for _, w := range []string{"360", "768", "1280"} {
		at, ok := got.Widths[w]
		if !ok || at.Overview > 0 || at.Box > 0 || at.Tasks > 0 || at.Row > 0 || at.Details > 0 {
			t.Errorf("at %spx something runs out of the page: %+v", w, at)
		}
		if at.Lines > 24 {
			t.Errorf("at %spx the row's line is %d px high: it wraps", w, at.Lines)
		}
	}

	if g := got.Long; g.Blocks < 100 || g.Blocks > 520 || g.Oldest || !g.Follows || !g.Stays {
		t.Errorf("after 700 more lines: %+v", g)
	}

	if !got.Over.Before || !got.Over.Gone {
		t.Errorf("once the task is done its row goes on saying what the agent does: %+v", got.Over)
	}
	if on := loadStateOrFail(t, dir).ExposeThinking; !got.Off.Badge || !got.Off.Stored || on {
		t.Errorf("switched off again: %+v; still on in the project: %v", got.Off, on)
	}
}
