package ui

// A run whose project's working copy is on its device alone waits for the
// device when it stops answering (Task 57): through the hub's own wiring — the
// supervisor, the session store, holdHandler — over the fake devices of
// failover_track_test.go. The supervisor's rule by itself is tested in
// pkg/executor/hold_test.go.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// newDeviceRig is a trackRig whose project has no repository, so that its
// working copy is on the device it runs on and nowhere else — the shape of a
// project created from the dashboard — and whose supervisor is the one the
// dashboard reads the devices' health from.
func newDeviceRig(t *testing.T, nodes int, tasks []*pm.Task) *trackRig {
	t.Helper()
	r := newTrackRig(t, nodes, tasks)
	if err := os.RemoveAll(filepath.Join(r.dir, ".git")); err != nil {
		t.Fatal(err)
	}
	supervisorMu.Lock()
	prev := fleetSupervisor
	fleetSupervisor = r.sv
	supervisorMu.Unlock()
	t.Cleanup(func() {
		supervisorMu.Lock()
		fleetSupervisor = prev
		supervisorMu.Unlock()
	})
	return r
}

// shown is how the dashboard shows the project: its Overview and its card.
func (r *trackRig) shown(t *testing.T) (overview, card map[string]interface{}) {
	t.Helper()
	overview = apiGET(t, r.ts, "/api/state")
	card, _ = projectCard(t, apiGET(t, r.ts, "/api/projects"), r.dir)
	return overview, card
}

func pauseCodeIn(m map[string]interface{}) string {
	p, _ := m["pause_reason"].(map[string]interface{})
	code, _ := p["code"].(string)
	return code
}

func TestARunWaitsForTheDeviceItsProjectIsOn(t *testing.T) {
	r := newDeviceRig(t, 2, []*pm.Task{
		{ID: 1, Title: "first", Status: pm.TaskPending, Priority: 1},
		{ID: 2, Title: "second", Status: pm.TaskPending, Priority: 2},
	})
	dev, spare := r.nodes[0], r.nodes[1]
	h := r.dispatch(t)
	dev.say(t, h, "━━━ Task 1/2: first ━━━")
	overview, card := r.shown(t)
	if overview["status"] != "running" || card["status"] != "running" {
		t.Fatalf("a run on the device reads as %v / %v, want running", overview["status"], card["status"])
	}
	ws := openProjectStream(t, r.ts, 0)

	r.killAndProbe(dev)

	// Nobody else can go on with it, so nobody else is asked to, and it is not
	// given up either.
	if got := spare.startCount(); got != 0 {
		t.Fatalf("the spare device started %d workloads, in a directory with nothing of the project in it", got)
	}
	if id, handle, ok := r.tracked(); !ok || id != dev.id || handle != h {
		t.Fatalf("the hub follows %s/%s (%v), want the run on the device", id, handle, ok)
	}
	if w, _ := dev.workload(h); w.abandoned != "" {
		t.Fatalf("the run was abandoned: %s", w.abandoned)
	}
	if !r.srv.projectExecuting(r.dir) {
		t.Error("the project reads as not executing, so a second run could be started beside the first")
	}
	// It is shown as what it is: a run that waits, with Stop to offer.
	overview, card = r.shown(t)
	for name, view := range map[string]map[string]interface{}{"the Overview": overview, "the card": card} {
		if view["status"] != "paused" || pauseCodeIn(view) != string(pausereason.CodeExecutorUnreachable) {
			t.Errorf("%s shows status %v (%v), want a run waiting for its executor", name, view["status"], view["pause_reason"])
		}
	}
	if card["running"] != true {
		t.Error("the card of a waiting run does not say it is live")
	}
	ws.waitFor(t, "the wait, in the project's state", "state_diff", string(pausereason.CodeExecutorUnreachable))
	ws.waitFor(t, "the wait, in the live log", "step_output", "stopped answering; waiting for it")
	if !r.journalSays(t, state.EventFailover, "The run waits for it", "nowhere else", "press Stop") {
		t.Errorf("the event history does not say the run waits: %v", r.journal(t, state.EventFailover))
	}
	// A view, not the record: the hub that comes up next would otherwise read
	// a wait nobody is in.
	if st, err := state.LoadLite(r.dir); err != nil || st.PausedFor(pausereason.CodeExecutorUnreachable) {
		t.Errorf("the wait was written to the project's database (%+v, %v)", st.PauseReason, err)
	}

	// The device is back, and had been working all along. The dashboard says
	// so at once, not from the next probe on.
	mark := ws.count()
	dev.revive()
	r.srv.showDeviceAgain(dev.id)
	ws.waitForAfter(t, mark, "the run going again", "state_diff", `"running"`)
	overview, card = r.shown(t)
	if overview["status"] != "running" || card["status"] != "running" || pauseCodeIn(overview) != "" {
		t.Errorf("once the device is back the run reads as %v (%v) / %v, want running",
			overview["status"], overview["pause_reason"], card["status"])
	}
	r.probeAfter(time.Hour)
	if !r.journalSays(t, state.EventFailover, "answers again") {
		t.Error("the event history does not say the device is back")
	}
	dev.complete(t, h, func(st *state.ProjectState) {
		for _, task := range st.Plan.Tasks {
			task.Status, task.Result = pm.TaskDone, "done on the device"
		}
		st.Status = "complete"
	})
	r.waitSettled(t)
	for _, id := range []int{1, 2} {
		if task := r.task(t, id); task.Status != pm.TaskDone || task.FailCount != 0 {
			t.Errorf("task %d is %s with %d failures, want what the run did on the device", id, task.Status, task.FailCount)
		}
	}
	if dev.startCount() != 1 || spare.startCount() != 0 {
		t.Errorf("%d and %d workloads were started, want the one", dev.startCount(), spare.startCount())
	}
}

// probeAfter lets d pass and probes, as the supervisor's loop would.
func (r *trackRig) probeAfter(d time.Duration) {
	r.clock.advance(d)
	r.sv.ProbeOnce(context.Background())
}

// waitSettled waits until the hub has let go of the project's run and recorded
// how it ended, which follows a moment later.
func (r *trackRig) waitSettled(t *testing.T) {
	t.Helper()
	r.waitUntil(t, "the run to be settled", func() bool {
		if _, _, ok := r.tracked(); ok {
			return false
		}
		st, err := state.LoadLite(r.dir)
		return err == nil && !st.ClaimsLiveRun()
	})
}

func TestADeviceThatStaysAwayPausesTheProjectInTheEnd(t *testing.T) {
	r := newDeviceRig(t, 2, []*pm.Task{{ID: 1, Title: "only", Status: pm.TaskPending, Priority: 1}})
	dev, spare := r.nodes[0], r.nodes[1]
	h := r.dispatch(t)
	dev.reports(t, h, func(st *state.ProjectState) {
		st.Plan.Tasks = append(st.Plan.Tasks, &pm.Task{ID: 2, Title: "planned on the device", Priority: 2, Status: pm.TaskDone, Result: "found out"})
		st.Status = "running"
	})
	r.killAndProbe(dev)
	r.probeAfter(12 * time.Hour)
	if _, _, ok := r.tracked(); !ok {
		t.Fatal("the run was given up after half a day")
	}
	r.probeAfter(13 * time.Hour)
	r.waitSettled(t)
	st, err := state.Load(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.PausedFor(pausereason.CodeExecutorLost) || st.PauseReason.ResumesAt != nil ||
		!strings.Contains(st.PauseReason.Detail, "press Run once the device is back") {
		t.Errorf("paused for %+v, want its executor lost and what to do about it", st.PauseReason)
	}
	if spare.startCount() != 0 {
		t.Error("the run was moved to a device with nothing of the project on it")
	}
	if !r.journalSays(t, state.EventFailover, "Another executor would start the project in an empty directory") {
		t.Errorf("the event history = %v", r.journal(t, state.EventFailover))
	}
}

// A hub that shares the database and is no member of the cluster knows nothing
// of waiting, and claims the session as it always did. The claim is undone while
// the run has time left, and stands when it has not.
func TestAnOutsideClaimDoesNotEndAWaitBeforeItsTime(t *testing.T) {
	r := newDeviceRig(t, 1, []*pm.Task{{ID: 1, Title: "only", Status: pm.TaskPending, Priority: 1}})
	dev := r.nodes[0]
	dev.setKind(executor.KindRemoteAgent)
	h := r.dispatch(t)
	dev.say(t, h, "━━━ Task 1/1: only ━━━")
	r.killAndProbe(dev)

	sess := claimFromOutside(t, r, dev, h, time.Now().Add(-2*failoverReplacementWindow))
	if !r.srv.projectExecuting(r.dir) {
		t.Error("the project reads as not executing after a claim by a hub that knows nothing of waiting")
	}
	r.srv.sweepLostRuns(time.Now())
	if _, handle, ok := r.tracked(); !ok || handle != h {
		t.Fatal("the hub let go of a run that waits for its device")
	}
	if w, _ := dev.workload(h); w.abandoned != "" {
		t.Fatalf("the run was abandoned: %s", w.abandoned)
	}
	if row, _, err := r.db.ExecutorSessionForHandle(dev.id, h); err != nil || row.State != statedb.ExecutorSessionRunning {
		t.Fatalf("the session = %+v, %v; want running again, for the supervisor to give up in time", row, err)
	}
	rows, _, err := r.db.ListAuditEvents(statedb.AuditFilter{EventType: "executor.failover_refuted", EntityID: sess.ID})
	if err != nil || len(rows) != 1 || !strings.Contains(rows[0].Payload, "only working copy") {
		t.Errorf("refutation rows = %+v, %v; want one that says why", rows, err)
	}
	if overview, _ := r.shown(t); pauseCodeIn(overview) != string(pausereason.CodeExecutorUnreachable) {
		t.Errorf("the Overview shows %v, want the wait", overview["pause_reason"])
	}

	claimFromOutside(t, r, dev, h, r.clock.Now().Add(executor.DefaultHoldLimit+time.Hour))
	r.srv.sweepLostRuns(r.clock.Now().Add(executor.DefaultHoldLimit + 2*time.Hour))
	r.waitSettled(t)
	if st, err := state.LoadLite(r.dir); err != nil || !st.PausedFor(pausereason.CodeExecutorLost) {
		t.Errorf("after a day the project is paused for %+v (%v), want its executor lost", st.PauseReason, err)
	}
}

// A run can take longer than a day, and its device can go away on the second.
// Its session, and whatever takes its credentials back when it ends, last as
// long as it does.
func TestARunInItsSecondDayIsStillARun(t *testing.T) {
	const day = 20 * time.Millisecond
	prev := workloadWatchLimit.Swap(int64(day))
	t.Cleanup(func() { workloadWatchLimit.Store(prev) })
	r := newDeviceRig(t, 1, []*pm.Task{{ID: 1, Title: "only", Status: pm.TaskPending, Priority: 1}})
	dev := r.nodes[0]
	h := r.dispatch(t)
	ended := make(chan struct{})
	go func() { defer close(ended); watchWorkloadExit(dev, h) }()

	time.Sleep(10 * day)
	select {
	case <-ended:
		t.Fatal("the run was taken for over, and its credentials with it, while it was going")
	default:
	}
	if sessions, err := r.sched.RunningSessions(dev.id); err != nil || len(sessions) != 1 {
		t.Fatalf("a run that is going has %d sessions (%v), want its one", len(sessions), err)
	}
	r.killAndProbe(dev)
	if !r.journalSays(t, state.EventFailover, "The run waits for it") {
		t.Error("the project does not say what its run is waiting for")
	}

	dev.finish(h, executor.StateExited, 0, "", nil)
	r.waitUntil(t, "the end of the run to be noticed", func() bool {
		select {
		case <-ended:
		default:
			return false
		}
		sessions, err := r.sched.RunningSessions(dev.id)
		return err == nil && len(sessions) == 0
	})
	// And one its driver has lost does not keep them for ever.
	watchWorkloadExit(dev, "no such workload")
}

// Both Stop buttons: the project's own page and its card in the list.
func TestStopEndsAWaitForADevice(t *testing.T) {
	for _, route := range []string{"/api/stop", "/api/projects/0/stop"} {
		t.Run(route, func(t *testing.T) { testStopEndsAWait(t, route) })
	}
}

func testStopEndsAWait(t *testing.T, route string) {
	r := newDeviceRig(t, 1, []*pm.Task{{ID: 1, Title: "only", Status: pm.TaskPending, Priority: 1}})
	dev := r.nodes[0]
	h := r.dispatch(t)
	dev.say(t, h, "━━━ Task 1/1: only ━━━")

	// A device that was there a moment ago is worth another try.
	dev.kill()
	if body := apiPOST(t, r.ts, route, map[string]any{}); body["ok"] != false ||
		!strings.Contains(fmt.Sprint(body["message"]), "could not reach the executor") {
		t.Errorf("Stop, the moment the link dropped = %v, want it to say so", body)
	}
	if _, _, ok := r.tracked(); !ok {
		t.Fatal("the run was let go of over a dropped connection")
	}

	r.killAndProbe(dev)
	body := apiPOST(t, r.ts, route, map[string]any{})
	if body["ok"] != true || !strings.Contains(fmt.Sprint(body["message"]), "is not answering") {
		t.Fatalf("Stop = %v, want the run let go of", body)
	}
	r.waitSettled(t)
	if w, _ := dev.workload(h); w.abandoned == "" {
		t.Error("the device is not told to end the run when it is back")
	}
	st, err := state.Load(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.PausedFor(pausereason.CodeOperator) {
		t.Errorf("paused for %+v, want: stopped by a person", st.PauseReason)
	}
	if task := r.task(t, 1); task.Status != pm.TaskPending {
		t.Errorf("task 1 is %s, want pending", task.Status)
	}
	overview, _ := r.shown(t)
	if pauseCodeIn(overview) != string(pausereason.CodeOperator) {
		t.Errorf("the Overview shows %v after Stop", overview["pause_reason"])
	}
}
