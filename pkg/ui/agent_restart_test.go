package ui

// A run that ended with the agent running it is started again (Task 57):
// through the hub's own settling and auto-resume, over the fake devices of
// failover_track_test.go. tests/e2e/agentrestart_test.go does it with a real
// agent that is really killed.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor/projectseed"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
)

// restartRig is a project on one device, whose hub says when it has settled a
// run.
type restartRig struct {
	*trackRig
	settled chan string
}

func newRestartRig(t *testing.T) *restartRig {
	t.Helper()
	r := &restartRig{settled: make(chan string, 32), trackRig: newDeviceRig(t, 1, []*pm.Task{
		{ID: 1, Title: "first", Status: pm.TaskPending, Priority: 1},
		{ID: 2, Title: "second", Status: pm.TaskPending, Priority: 2},
		{ID: 3, Title: "third", Status: pm.TaskPending, Priority: 3},
	})}
	r.srv.nowFn = r.clock.Now
	r.srv.runSettledHook = func(handle, _ string) { r.settled <- handle }
	return r
}

// configure adds yaml to the hub's configuration, in place of what the last call
// added.
func (r *restartRig) configure(t *testing.T, yaml string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, ".cloop", "config.yaml"), []byte(failoverConfig(yaml)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// waitEnded waits until the hub has done all it does about the end of a run.
func (r *restartRig) waitEnded(t *testing.T, handle string) {
	t.Helper()
	for {
		select {
		case h := <-r.settled:
			if h == handle {
				return
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("the end of run %s was never settled", handle)
		}
	}
}

// agentDies ends the device's current run with its agent, done tasks done and
// task being worked on, and returns the pause the hub recorded.
func (r *restartRig) agentDies(t *testing.T, task int, done ...int) *pausereason.Reason {
	t.Helper()
	dev := r.nodes[0]
	handle := dev.last(t).handle
	dev.agentRestarted(t, handle, func(st *state.ProjectState) {
		for _, id := range done {
			st.Plan.TaskByID(id).Status = pm.TaskDone
			st.Plan.TaskByID(id).Result = "done before the agent went away"
		}
		if task > 0 {
			st.Plan.TaskByID(task).Status = pm.TaskInProgress
		}
		st.Status = "running"
	})
	r.waitEnded(t, handle)
	return r.pause(t)
}

func (r *restartRig) pause(t *testing.T) *pausereason.Reason {
	t.Helper()
	st, err := state.Load(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != "paused" || st.PauseReason == nil {
		t.Fatalf("the project is %q (%+v), want paused with a reason", st.Status, st.PauseReason)
	}
	return st.PauseReason
}

// sweepAt lets d pass and has the hub look for runs to restart.
func (r *restartRig) sweepAt(d time.Duration) {
	r.clock.advance(d)
	r.srv.runAutoResumeSweep(context.Background())
}

func TestARunThatEndedWithItsAgentIsStartedAgain(t *testing.T) {
	r := newRestartRig(t)
	dev := r.nodes[0]
	r.dispatch(t)
	ws := openProjectStream(t, r.ts, 0)

	p := r.agentDies(t, 2, 1)
	if p.Code != pausereason.CodeExecutorLost || p.Restarts != 1 || p.ResumesAt == nil ||
		p.ResumesAt.Sub(r.clock.Now()).Round(time.Second) != agentRestartDelays[0] {
		t.Fatalf("paused for %+v, want its executor lost and a restart in %s", p, agentRestartDelays[0])
	}
	if !strings.Contains(p.Detail, "the agent on executor "+dev.id+" was restarted") {
		t.Errorf("the pause says %q", p.Detail)
	}
	// What the run had done is on the hub, and what it was doing is to do.
	if task := r.task(t, 1); task.Status != pm.TaskDone || task.Result != "done before the agent went away" {
		t.Errorf("task 1 = %s (%q), want it done", task.Status, task.Result)
	}
	if task := r.task(t, 2); task.Status != pm.TaskPending || task.FailCount != 0 {
		t.Errorf("task 2 = %s with %d failures, want it pending and nothing held against it", task.Status, task.FailCount)
	}
	if !r.journalSays(t, state.EventSessionFailed, "The run ended with the agent running it", "went back to pending",
		"The hub starts it again at", "Stop cancels that") {
		t.Errorf("the event history does not say what happened to the run: %v", r.journal(t, state.EventSessionFailed))
	}
	if !r.journalSays(t, state.EventTaskStatusChange, "Task #2 reset to pending", "the agent on executor "+dev.id+" was restarted") {
		t.Errorf("nor to its task: %v", r.journal(t, state.EventTaskStatusChange))
	}

	// Not before its time.
	r.srv.runAutoResumeSweep(context.Background())
	if got := dev.startCount(); got != 1 {
		t.Fatalf("the run was started again before its time (%d starts)", got)
	}
	r.sweepAt(agentRestartDelays[0] + time.Second)
	if got := dev.startCount(); got != 2 {
		t.Fatalf("%d runs were started, want the second", got)
	}
	again := dev.last(t)
	if id, handle, ok := r.tracked(); !ok || id != dev.id || handle != again.handle {
		t.Fatalf("the hub follows %s/%s (%v), want the run it started", id, handle, ok)
	}
	seeded := again.project(t)
	if seeded.Plan.TaskByID(1).Status != pm.TaskDone || seeded.Plan.TaskByID(2).Status != pm.TaskPending {
		t.Errorf("the second run was sent task 1 %s and task 2 %s, want done and pending",
			seeded.Plan.TaskByID(1).Status, seeded.Plan.TaskByID(2).Status)
	}
	ws.waitFor(t, "why the run started again, in the live log", "step_output", "the hub started the run again")

	// It finishes the plan.
	dev.complete(t, again.handle, func(st *state.ProjectState) {
		for _, task := range st.Plan.Tasks {
			task.Status = pm.TaskDone
		}
		st.Status = "complete"
	})
	r.waitEnded(t, again.handle)
	if st, err := state.Load(r.dir); err != nil || st.Status != "complete" {
		t.Errorf("the project is %q (%v), want complete", st.Status, err)
	}
	r.sweepAt(24 * time.Hour)
	if got := dev.startCount(); got != 2 {
		t.Errorf("a finished project was started again (%d starts)", got)
	}
}

// A run can be what takes its agent down. It is not started for ever, and one
// that gets something done in between is not one of those. With a limit of one,
// to see the end of it soon; what each limit comes to is in
// TestWhatIsNotStartedAgain.
func TestARunThatTakesItsAgentDownEveryTimeIsLeftToAPerson(t *testing.T) {
	r := newRestartRig(t)
	r.configure(t, "executors:\n  failover:\n    max_attempts: 1\n")
	dev := r.nodes[0]
	r.dispatch(t)
	p := r.agentDies(t, 1)
	if p.ResumesAt == nil || p.Restarts != 1 {
		t.Fatalf("after its first death: %+v, want the run started again", p)
	}
	r.sweepAt(agentRestartDelays[0] + time.Second)
	// This one finishes a task, so its death is the first again.
	if p = r.agentDies(t, 2, 1); p.ResumesAt == nil || p.Restarts != 1 {
		t.Fatalf("a run that finished a task counts as %+v, want the first restart again", p)
	}
	r.sweepAt(agentRestartDelays[0] + time.Second)
	if p = r.agentDies(t, 2); p.ResumesAt != nil || p.Restarts != 0 || p.Code != pausereason.CodeExecutorLost {
		t.Fatalf("after two deaths in a row: %+v, want it left to a person", p)
	}
	for _, want := range []string{"started again once in a row", "max_attempts", "Press Run to go on"} {
		if !strings.Contains(p.Detail, want) {
			t.Errorf("the pause says %q, want %q in it", p.Detail, want)
		}
	}
	r.sweepAt(24 * time.Hour)
	if got := dev.startCount(); got != 3 {
		t.Errorf("%d runs were started, want three and no more", got)
	}
}

// What the run's own account or a person says ended it is what ended it.
func TestARunThatWasOverIsNotStartedAgain(t *testing.T) {
	t.Run("stopped", func(t *testing.T) {
		r := newRestartRig(t)
		r.dispatch(t)
		run, _ := r.srv.trackedRun(r.dir)
		r.srv.noteStopRequested(r.dir, run.handleID, true)
		if p := r.agentDies(t, 1); p.Code != pausereason.CodeOperator || p.ResumesAt != nil {
			t.Errorf("a run somebody had stopped is paused for %+v", p)
		}
	})
	t.Run("finished", func(t *testing.T) {
		r := newRestartRig(t)
		h := r.dispatch(t)
		r.nodes[0].agentRestarted(t, h, func(st *state.ProjectState) {
			for _, task := range st.Plan.Tasks {
				task.Status = pm.TaskDone
			}
			st.Status = "complete"
		})
		r.waitEnded(t, h)
		if st, err := state.Load(r.dir); err != nil || st.Status != "complete" || st.PauseReason != nil {
			t.Errorf("a run that had finished left the project %q (%+v, %v)", st.Status, st.PauseReason, err)
		}
	})
	t.Run("at a usage cap", func(t *testing.T) {
		r := newRestartRig(t)
		h := r.dispatch(t)
		resets := r.clock.Now().Add(3 * time.Hour).UTC()
		r.nodes[0].agentRestarted(t, h, func(st *state.ProjectState) {
			st.SetPaused(pausereason.NewUntil(pausereason.CodeUsageCap, "five-hour window used up", resets))
		})
		r.waitEnded(t, h)
		if p := r.pause(t); p.Code != pausereason.CodeUsageCap || p.ResumesAt == nil || !p.ResumesAt.Equal(resets) {
			t.Errorf("a run at its usage cap is paused for %+v, want the cap", p)
		}
	})
}

func TestWhatIsNotStartedAgain(t *testing.T) {
	r := newRestartRig(t)
	dev := r.nodes[0]
	seededRun := seededDispatch{prov: projectseed.Provenance{ExecutorID: dev.id}}
	with := func(edit func(d *seededDispatch)) seededDispatch {
		d := seededRun
		edit(&d)
		return d
	}
	for _, tc := range []struct {
		name  string
		proto int
		d     seededDispatch
		known bool
		yaml  string
		rep   projectseed.MergeReport
		held  string // "" for a run that is started again
		count int
	}{
		{name: "a run", d: seededRun, known: true, count: 1},
		{name: "its second time", d: with(func(d *seededDispatch) { d.prov.Restarts = 1 }), known: true, count: 2},
		{name: "its third", d: with(func(d *seededDispatch) { d.prov.Restarts = 2 }), known: true, held: "2 times in a row"},
		{name: "its third, a task finished", d: with(func(d *seededDispatch) { d.prov.Restarts = 2 }), known: true,
			rep: projectseed.MergeReport{Finished: 1}, count: 1},
		{name: "a higher limit", d: with(func(d *seededDispatch) { d.prov.Restarts = 2 }), known: true,
			yaml: "executors:\n  failover:\n    max_attempts: 5\n", count: 3},
		{name: "turned off", d: seededRun, known: true,
			yaml: "executors:\n  failover:\n    max_attempts: 0\n", held: "max_attempts is 0"},
		{name: "unknown", held: "no record"},
		{name: "a feature", d: with(func(d *seededDispatch) { d.feature = &featureReturn{Branch: "f"} }), known: true,
			held: "a feature's commits"},
		{name: "a run whose work is pushed at its end", d: with(func(d *seededDispatch) { d.prov.Pushes = true }),
			known: true, held: "was to be pushed"},
		{name: "a pool's run", d: with(func(d *seededDispatch) { d.prov.Pooled = true }), known: true, held: "executor pool"},
		{name: "an agent that reports its plan", proto: 32, d: seededRun, known: true, count: 1},
		{name: "an agent from before that", proto: 31, d: seededRun, known: true, held: "too old"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r.configure(t, tc.yaml)
			got := r.srv.planAgentRestart(dev, tc.proto, tc.d, tc.known, tc.rep)
			if tc.held != "" {
				if !got.At.IsZero() || got.Count != 0 || !strings.Contains(got.Held, tc.held) {
					t.Errorf("plan = %+v, want it left to a person: %s", got, tc.held)
				}
				if !strings.Contains(got.journal(0), "Press Run to go on") || !strings.Contains(got.detail(), "Press Run to go on") {
					t.Errorf("neither %q nor %q says what to do", got.journal(0), got.detail())
				}
				return
			}
			want := agentRestartDelays[tc.count-1]
			if got.Held != "" || got.Count != tc.count || got.At.Sub(r.clock.Now()).Round(time.Second) != want {
				t.Errorf("plan = %+v, want restart %d in %s", got, tc.count, want)
			}
		})
	}
}

// The hub that starts it again may not be the one that settled it.
func TestAHubStartedSinceCarriesTheRestartOut(t *testing.T) {
	r := newRestartRig(t)
	dev := r.nodes[0]
	r.dispatch(t)
	r.agentDies(t, 1)

	next := New(r.dir, 0, "")
	next.nowFn = r.clock.Now
	r.clock.advance(time.Minute)
	next.runAutoResumeSweep(context.Background())
	t.Cleanup(func() {
		dev.endAll()
		r.waitUntil(t, "the second hub to settle its run", func() bool {
			_, ok := next.trackedRun(r.dir)
			return !ok
		})
	})
	if got := dev.startCount(); got != 2 {
		t.Fatalf("a hub started since ran it %d times, want it started again", got-1)
	}
	d, ok := peekSeededDispatch(dev, dev.last(t).handle)
	if !ok || d.prov.Restarts != 1 {
		t.Errorf("the run was dispatched as restart %d (%v), want 1", d.prov.Restarts, ok)
	}
}
