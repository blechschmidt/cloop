package orchestrator

// Task 20559: a project that exposes thinking shows, in its run's output, what
// the model thinks and does while it does it — for every call the run makes,
// under the task it was made for, and only while the option is on.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatih/color"

	"github.com/blechschmidt/cloop/pkg/activity"
	"github.com/blechschmidt/cloop/pkg/artifact"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/state"
)

// talker is an agent that thinks aloud: turn plays one call, saying what it
// likes through opts, and returns the answer.
type talker struct {
	name string
	turn func(call int, prompt string, opts provider.Options) string

	mu    sync.Mutex
	calls int
	// watched counts the calls that were asked to report what they do.
	watched int
}

func (p *talker) Complete(_ context.Context, prompt string, opts provider.Options) (*provider.Result, error) {
	p.mu.Lock()
	call := p.calls
	p.calls++
	if opts.OnActivity != nil {
		p.watched++
	}
	p.mu.Unlock()
	return &provider.Result{Output: p.turn(call, prompt, opts), Provider: p.name, Model: "m"}, nil
}
func (p *talker) Name() string         { return p.name }
func (p *talker) DefaultModel() string { return "m" }

func (p *talker) counts() (calls, watched int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls, p.watched
}

// think and say report as a provider does: only to whoever asked.
func think(opts provider.Options, s string) {
	if opts.OnActivity != nil {
		opts.OnActivity(provider.Activity{Kind: provider.ActivityThinking, Text: s, End: true})
	}
}

func say(opts provider.Options, s string) string {
	if opts.OnActivity != nil {
		opts.OnActivity(provider.Activity{Kind: provider.ActivityText, Text: s, End: true})
	}
	if opts.OnToken != nil {
		opts.OnToken(s)
	}
	return s
}

// shown collects the lines a run shows.
type shown struct {
	mu    sync.Mutex
	lines []string
}

func (s *shown) add(lines []activity.Line) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range lines {
		s.lines = append(s.lines, strings.TrimSpace(l.String()))
	}
}

func (s *shown) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

func (s *shown) has(line string) bool {
	for _, l := range s.all() {
		if l == line {
			return true
		}
	}
	return false
}

// waitFor reports whether line is shown within ten seconds.
func (s *shown) waitFor(line string) bool {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if s.has(line) {
			return true
		}
	}
	return false
}

// tee makes s see what o shows, which is printed as well.
func (s *shown) tee(o *Orchestrator) {
	print := o.expose.write
	o.expose.write = func(lines []activity.Line) { s.add(lines); print(lines) }
}

// exposedProject is a project with one pending task per title.
func exposedProject(t *testing.T, on bool, titles ...string) string {
	t.Helper()
	dir := tempDir(t)
	s := initState(t, dir, "goal", 0)
	s.PMMode = true
	s.Plan = &pm.Plan{Goal: "goal"}
	for i, title := range titles {
		s.Plan.Tasks = append(s.Plan.Tasks, &pm.Task{ID: i + 1, Title: title, Priority: 1, Status: pm.TaskPending})
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if on {
		if err := state.SetExposeThinking(dir, true); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// captureRun returns what fn printed, colored output included.
func captureRun(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, colored := os.Stdout, color.Output
	os.Stdout, color.Output = w, w
	out := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		out <- string(b)
	}()
	defer func() { os.Stdout, color.Output = stdout, colored }()
	fn()
	os.Stdout, color.Output = stdout, colored
	_ = w.Close()
	return <-out
}

// TestExposeThinkingIsOptIn: a project that never asked for it runs as it
// always did — no provider is told to report, so the Claude Code CLI is started
// in the mode it always was — and its output says nothing of what was thought.
func TestExposeThinkingIsOptIn(t *testing.T) {
	dir := exposedProject(t, false, "quiet")
	agent := &talker{name: "agent", turn: func(_ int, _ string, opts provider.Options) string {
		think(opts, "a private thought")
		return say(opts, "All done.\nTASK_DONE")
	}}
	o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true}, agent)
	out := captureRun(t, func() {
		if err := o.Run(context.Background()); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	calls, watched := agent.counts()
	if calls == 0 || watched != 0 {
		t.Errorf("%d of %d calls were asked to report what they do", watched, calls)
	}
	if strings.Contains(out, "💭") || strings.Contains(out, "private thought") {
		t.Errorf("the output shows what was thought:\n%s", out)
	}
	if strings.Count(out, "All done.") != 1 {
		t.Errorf("the answer is not in the output once:\n%s", out)
	}
}

// TestExposeThinkingShowsTheWorkAsItHappens: with the option on, what the agent
// thinks and does is in the output under the task's number, before the call
// returns, and its answer — which has been read by then — is not printed a
// second time.
func TestExposeThinkingShowsTheWorkAsItHappens(t *testing.T) {
	dir := exposedProject(t, true, "first", "second")
	var live shown
	beforeReturn := false
	agent := &talker{name: "agent", turn: func(call int, _ string, opts provider.Options) string {
		think(opts, "The loader rejects unknown keys.")
		if opts.OnActivity != nil {
			opts.OnActivity(provider.Activity{Kind: provider.ActivityTool, Tool: "Read", Text: "pkg/config/config.go"})
			opts.OnActivity(provider.Activity{Kind: provider.ActivityThinking, Agent: "find callers", Text: "They are in cmd.", End: true})
		}
		if call == 0 {
			beforeReturn = live.waitFor("💭#1 The loader rejects unknown keys.")
		}
		return say(opts, "All done.\nTASK_DONE")
	}}
	o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true}, agent)
	live.tee(o)
	out := captureRun(t, func() {
		if err := o.Run(context.Background()); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if !beforeReturn {
		t.Error("the thought was shown only after the call had returned")
	}
	for _, want := range []string{
		"  💭#1 The loader rejects unknown keys.\n  🔧#1 Read pkg/config/config.go\n  💭#1‹find callers› They are in cmd.\n",
		"  💬#1 All done.\n  💬#1 TASK_DONE\n",
		"  💭#2 The loader rejects unknown keys.\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks\n%s\nin\n%s", want, out)
		}
	}
	if n := strings.Count(out, "All done."); n != 2 {
		t.Errorf("two tasks answered, and the output has the answer %d times:\n%s", n, out)
	}
	for id := 1; id <= 2; id++ {
		if got := loadTask(t, dir, id); got.Status != pm.TaskDone {
			t.Errorf("task %d is %s", id, got.Status)
		}
	}
}

// TestExposeThinkingSwitchedWhileACallRuns: switched off, the call going on
// stops being shown — somebody asked for it to stop, not for it to stop once
// the agent is finished — and its answer is printed the way it is without the
// option. Switched on, the next call is shown.
func TestExposeThinkingSwitchedWhileACallRuns(t *testing.T) {
	dir := exposedProject(t, true, "first", "second", "third")
	var o *Orchestrator
	var live shown
	set := func(on bool) {
		if err := state.SetExposeThinking(dir, on); err != nil {
			t.Error(err)
		}
		// The poller does this every few seconds.
		o.refreshLiveDeadlines()
	}
	agent := &talker{name: "agent", turn: func(call int, _ string, opts provider.Options) string {
		switch call {
		case 0:
			think(opts, "before the switch")
			if !live.waitFor("💭#1 before the switch") {
				t.Error("the thought was not shown while the option was on")
			}
			set(false)
			think(opts, "after the switch")
			return say(opts, "answer one\nTASK_DONE")
		case 1:
			if opts.OnActivity != nil {
				t.Error("the option is off, and the call was asked to report what it does")
			}
			set(true)
			return say(opts, "answer two\nTASK_DONE")
		}
		think(opts, "back on")
		return say(opts, "answer three\nTASK_DONE")
	}}
	o = newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true}, agent)
	live.tee(o)
	out := captureRun(t, func() {
		if err := o.Run(context.Background()); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	for _, want := range []string{"💭#1 before the switch", "💭#3 back on", "💬#3 answer three"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	for _, not := range []string{"after the switch", "💬#1", "💬#2", "#2 "} {
		if strings.Contains(out, not) {
			t.Errorf("the output has %q, said while the option was off:\n%s", not, out)
		}
	}
	for _, answer := range []string{"answer one", "answer two", "answer three"} {
		if n := strings.Count(out, answer); n != 1 {
			t.Errorf("the output has %q %d times:\n%s", answer, n, out)
		}
	}
}

// TestExposeThinkingCoversEveryCallOfATask: what is thought about a task is the
// task's, whatever the call was made for: here the diagnosis of its failure and
// the attempts to heal it.
func TestExposeThinkingCoversEveryCallOfATask(t *testing.T) {
	dir := exposedProject(t, true, "hard")
	var live shown
	agent := &talker{name: "agent", turn: func(call int, prompt string, opts provider.Options) string {
		switch call {
		case 0:
			think(opts, "trying")
			return say(opts, "It does not build.\nTASK_FAILED")
		case 1:
			think(opts, "diagnosing")
			return say(opts, "The import is missing.")
		}
		think(opts, "healing")
		return say(opts, "Fixed.\nTASK_DONE")
	}}
	o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true}, agent)
	o.expose.write = live.add
	if err := o.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, want := range []string{"💭#1 trying", "💭#1 diagnosing", "💭#1 healing", "💬#1 Fixed."} {
		if !live.has(want) {
			t.Errorf("%q was not shown: %q", want, live.all())
		}
	}
	if calls, watched := agent.counts(); calls != watched {
		t.Errorf("%d of %d calls were shown", watched, calls)
	}
}

// TestExposeThinkingInParallelRounds: tasks that run at once are told apart by
// their numbers, whatever order they speak in.
func TestExposeThinkingInParallelRounds(t *testing.T) {
	dir := exposedProject(t, true, "alpha", "beta")
	var live shown
	both := make(chan struct{})
	var arrived sync.WaitGroup
	arrived.Add(2)
	go func() { arrived.Wait(); close(both) }()
	agent := &talker{name: "agent", turn: func(_ int, prompt string, opts provider.Options) string {
		who := "alpha"
		if strings.Contains(prompt, "Task 2: beta") {
			who = "beta"
		}
		arrived.Done()
		select {
		case <-both:
		case <-time.After(10 * time.Second):
			t.Error("the tasks did not run at once")
		}
		think(opts, who+" thinks")
		return say(opts, who+" is done.\nTASK_DONE")
	}}
	o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true, Parallel: true, MaxParallel: 2}, agent)
	o.expose.write = live.add
	out := captureRun(t, func() {
		if err := o.Run(context.Background()); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	for _, want := range []string{"💭#1 alpha thinks", "💭#2 beta thinks", "💬#1 alpha is done.", "💬#2 beta is done."} {
		if !live.has(want) {
			t.Errorf("%q was not shown: %q", want, live.all())
		}
	}
	if strings.Contains(out, "is done.") {
		t.Errorf("an answer that had been shown was printed again:\n%s", out)
	}
}

// TestExposeThinkingNamesTheReviewer: the review gate's reviewer is another
// agent looking at the task's work, and what it thinks is not passed off as the
// task's own agent's.
func TestExposeThinkingNamesTheReviewer(t *testing.T) {
	repo := gateProject(t, &pm.ReviewGate{Enabled: true, Mode: pm.ReviewModeBlock}, "Add division")
	if err := state.SetExposeThinking(repo, true); err != nil {
		t.Fatal(err)
	}
	worker := &talker{name: "worker", turn: func(_ int, _ string, opts provider.Options) string {
		think(opts, "guard the divisor")
		commitFile(repo, "calc.txt", "b == 0 ? err : a / b\n")
		return say(opts, "done\nTASK_DONE")
	}}
	reviewer := &talker{name: "reviewer", turn: func(_ int, _ string, opts provider.Options) string {
		think(opts, "is zero handled?")
		return say(opts, approve)
	}}
	var live shown
	o := newOrchestrator(t, repo, Config{WorkDir: repo, PMMode: true, ReviewProvider: reviewer}, worker)
	o.expose.write = live.add
	if err := o.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, want := range []string{"💭#1 guard the divisor", "💭#1‹reviewer› is zero handled?"} {
		if !live.has(want) {
			t.Errorf("%q was not shown: %q", want, live.all())
		}
	}
}

// TestExposeThinkingShowsWhatNoTaskOwns: planning is a call as well, and is
// shown without a task's number.
func TestExposeThinkingShowsWhatNoTaskOwns(t *testing.T) {
	dir := exposedProject(t, true)
	s, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Plan = nil
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	agent := &talker{name: "agent", turn: func(_ int, _ string, opts provider.Options) string {
		think(opts, "two tasks will do")
		return say(opts, `{"tasks":[{"id":1,"title":"Write it","description":"d","priority":1}]}`)
	}}
	var live shown
	o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true, PlanOnly: true}, agent)
	o.expose.write = live.add
	if err := o.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !live.has("💭 two tasks will do") {
		t.Errorf("planning was not shown: %q", live.all())
	}
}

// TestExposeThinkingWithStreaming: --stream prints the answer token by token.
// While thinking is exposed the answer is shown with it, once. The task's live
// artifact, which `cloop task watch` follows and a recovery reads, has the
// answer once either way.
func TestExposeThinkingWithStreaming(t *testing.T) {
	for _, tc := range []struct{ on, stream bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		dir := exposedProject(t, tc.on, "streamed")
		agent := &talker{name: "agent", turn: func(_ int, _ string, opts provider.Options) string {
			think(opts, "hm")
			return say(opts, "All done.\nTASK_DONE")
		}}
		o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true, Streaming: tc.stream}, agent)
		out := captureRun(t, func() {
			if err := o.Run(context.Background()); err != nil {
				t.Errorf("Run: %v", err)
			}
		})
		if n := strings.Count(out, "All done."); n != 1 {
			t.Errorf("%+v: the answer is in the output %d times:\n%s", tc, n, out)
		}
		if got := strings.Contains(out, "💬#1 All done."); got != tc.on {
			t.Errorf("%+v: the answer shown as activity is %v:\n%s", tc, got, out)
		}
		if live, err := os.ReadFile(artifact.LiveArtifactPath(dir, 1)); err != nil || string(live) != "All done.\nTASK_DONE" {
			t.Errorf("%+v: the live artifact holds %q (%v)", tc, live, err)
		}
	}
}

// TestExposeThinkingFollowsARoute: a role with a provider of its own is shown
// like the project's.
func TestExposeThinkingFollowsARoute(t *testing.T) {
	dir := exposedProject(t, true, "routed")
	s, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Plan.Tasks[0].Role = pm.RoleSecurity
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	thinks := func(what string) func(int, string, provider.Options) string {
		return func(_ int, _ string, opts provider.Options) string {
			think(opts, what)
			return say(opts, "done\nTASK_DONE")
		}
	}
	var live shown
	o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true}, &talker{name: "project", turn: thinks("the project's provider")})
	o.RegisterRoute(pm.RoleSecurity, &talker{name: "routed", turn: thinks("the role's provider")})
	o.expose.write = live.add
	if err := o.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !live.has("💭#1 the role's provider") || live.has("💭#1 the project's provider") {
		t.Errorf("shown: %q", live.all())
	}
}

// TestExposeThinkingTellsVotersApart: with --consensus several models answer the
// same task at once, and each one's words are under its name.
func TestExposeThinkingTellsVotersApart(t *testing.T) {
	const here = "http://voter.invalid"
	voter := &talker{name: "ollama", turn: func(_ int, _ string, opts provider.Options) string {
		think(opts, "a second opinion")
		return say(opts, "voted\nTASK_DONE")
	}}
	// This binary registers no provider, so the voters are the project's own and
	// this one, which stands for ollama to this test alone.
	provider.Register("ollama", func(cfg provider.ProviderConfig) (provider.Provider, error) {
		if cfg.OllamaBaseURL != here {
			return nil, errors.New("ollama is not part of this test")
		}
		return voter, nil
	})
	dir := exposedProject(t, true, "critical")
	agent := &talker{name: "agent", turn: func(call int, _ string, opts provider.Options) string {
		if call > 0 { // the judge
			return say(opts, `[{"provider":"agent","correctness":9,"safety":9,"completeness":9}]`)
		}
		think(opts, "a first opinion")
		return say(opts, "done\nTASK_DONE")
	}}
	var live shown
	o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true, ConsensusN: 2,
		ProviderCfg: provider.ProviderConfig{OllamaBaseURL: here}}, agent)
	o.expose.write = live.add
	if err := o.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, want := range []string{"💭#1 a first opinion", "💭#1‹ollama› a second opinion"} {
		if !live.has(want) {
			t.Errorf("%q was not shown: %q", want, live.all())
		}
	}
}

// TestExposeThinkingInStructuredLogs: with --log-json the output is log entries
// a program reads, so what is shown is entries as well.
func TestExposeThinkingInStructuredLogs(t *testing.T) {
	dir := exposedProject(t, true, "logged")
	agent := &talker{name: "agent", turn: func(_ int, _ string, opts provider.Options) string {
		think(opts, "hm")
		if opts.OnActivity != nil {
			opts.OnActivity(provider.Activity{Kind: provider.ActivityTool, Agent: "helper", Tool: "Bash", Text: "make test"})
		}
		return say(opts, "All done.\nTASK_DONE")
	}}
	var o *Orchestrator
	out := captureRun(t, func() {
		o = newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true, LogJSON: true}, agent)
		if err := o.Run(context.Background()); err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	if strings.Contains(out, "💭") {
		t.Errorf("activity was printed as text between the log entries:\n%s", out)
	}
	type entry struct {
		Msg   string          `json:"msg"`
		Event string          `json:"event"`
		Task  int             `json:"task_id"`
		Data  json.RawMessage `json:"data"`
		Kind  string          `json:"kind"`
		Agent string          `json:"agent"`
		Tool  string          `json:"tool"`
	}
	var got []entry
	for _, line := range bytes.Split([]byte(out), []byte("\n")) {
		var e entry
		if json.Unmarshal(line, &e) == nil && e.Event == "activity" {
			if len(e.Data) > 0 {
				_ = json.Unmarshal(e.Data, &e)
			}
			e.Data = nil
			got = append(got, e)
		}
	}
	want := []entry{
		{Msg: "hm", Event: "activity", Task: 1, Kind: "thinking"},
		{Msg: "make test", Event: "activity", Task: 1, Kind: "tool", Agent: "helper", Tool: "Bash"},
		{Msg: "All done.", Event: "activity", Task: 1, Kind: "text"},
		{Msg: "TASK_DONE", Event: "activity", Task: 1, Kind: "text"},
	}
	if len(got) != len(want) {
		t.Fatalf("activity entries = %+v\nin\n%s", got, out)
	}
	for i := range want {
		if g, _ := json.Marshal(got[i]); string(g) != mustJSON(t, want[i]) {
			t.Errorf("entry %d = %s, want %s", i, g, mustJSON(t, want[i]))
		}
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestExposureKeepsItsLastReading: a database that is busy when a call starts
// is no answer. The run goes on as it was, either way.
func TestExposureKeepsItsLastReading(t *testing.T) {
	e := newExposure()
	on, fail := true, false
	e.read = func() (bool, error) {
		if fail {
			return !on, errors.New("database is locked")
		}
		return on, nil
	}
	if !e.refresh() || !e.shows() {
		t.Fatal("switched on, and not shown")
	}
	fail = true
	if !e.refresh() {
		t.Error("an unreadable database switched the option off")
	}
	fail, on = false, false
	if e.refresh() || e.shows() {
		t.Error("switched off, and still shown")
	}
	fail = true
	if e.refresh() {
		t.Error("an unreadable database switched the option on")
	}

	// Orchestrators built without New have no exposure at all.
	var none *exposure
	agent := &talker{name: "agent"}
	if none.refresh() || none.shows() || none.wrap(agent, "") != provider.Provider(agent) {
		t.Error("an orchestrator without an exposure shows something")
	}
}

// TestExposureMasksWhatNobodyLentTheRun: the providers scrub the credentials a
// run was given. One the agent came across by itself — it read a file — is
// recognised by its shape.
func TestExposureMasksWhatNobodyLentTheRun(t *testing.T) {
	dir := exposedProject(t, true, "nosy")
	key := "ghp_" + strings.Repeat("aB3", 12)
	var live shown
	agent := &talker{name: "agent", turn: func(_ int, _ string, opts provider.Options) string {
		think(opts, "The file has the token "+key+" in it.")
		return say(opts, "done\nTASK_DONE")
	}}
	o := newOrchestrator(t, dir, Config{WorkDir: dir, PMMode: true}, agent)
	o.expose.write = live.add
	if err := o.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	all := strings.Join(live.all(), "\n")
	if strings.Contains(all, key) || !strings.Contains(all, "The file has the token") {
		t.Errorf("shown: %q", all)
	}
}
