package ui

// stale_recovery.go resolves what a dead run left behind, at the moment the hub
// notices it died.
//
// A run that exits normally tidies up after itself: it writes a terminal status
// for the project and a terminal status for whatever task it was executing. A
// run that is killed — OOM killer, SIGKILL, host reboot — writes neither, and
// what it leaves is a project the dashboard renders as running forever. Both
// halves of that are on-screen state:
//
//   - ProjectState.Status is what the Run/Stop button and the health dot render
//     from, so a stale "running" means a Stop button that can never succeed.
//   - Tasks left in_progress render with a spinner, indistinguishable from a
//     task that is merely slow.
//
// Until this file, only the second half was repaired automatically (Task 20207)
// and the first half was repaired only when a human pressed Stop and read
// "cleared stale running status" — the report behind Task 20209. They are one
// event with two consequences, so they are repaired together, by one function,
// at every moment the hub can learn a run is gone:
//
//	dispatch site   the output stream closed          runEnded, with the
//	                                                  executor's verdict
//	watcher tick    running→stopped, or a persisted   reconcileDeadRun
//	                "running" with nothing behind it
//	startup         no edge to observe; sweep once    reconcileDeadRunsOnStartup
//	Stop pressed    the button found no process       handleStop
//
// See pkg/taskrecover for what recovery then decides about each task.

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/projectseed"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/taskrecover"
)

// staleRunGrace is how long a project must look dead before the watcher infers
// a stale status from the absence of a process alone.
//
// The other triggers have positive evidence — a stream that closed, a handle
// the driver calls terminal — and need no delay. Inference from an empty /proc
// scan has none, so it waits: a scan can miss a process that is mid-exec, and
// pausing a live run would be a worse bug than the one being fixed. Two
// watcher ticks is enough for a transient miss to correct itself.
const staleRunGrace = 5 * time.Second

// staleRunRetry is how long the watcher waits before trying again after a
// repair it could not apply. Reaching this at all means something is wrong with
// the project — its state points at another directory, its database will not
// open — and retrying such a project on every tick would cost a full state load
// and a warning line each time, forever.
const staleRunRetry = time.Minute

// workloadStatusTimeout bounds the Status call made while settling a finished
// run. The driver may be a remote agent, and a hub must not block a watcher
// tick or a run goroutine on an unreachable one.
const workloadStatusTimeout = 5 * time.Second

// dispatchedRun is the workload this hub started for a project.
//
// It is remembered so that liveness can be settled by asking the driver rather
// than by inferring it from whether output is still arriving. Those are not the
// same question: the output stream stays open while *anything* holding the
// workload's stdout is alive, so a background process the agent left behind
// keeps it open long after the run itself is gone. A hub reading the stream as
// liveness then believes the project is running forever, which is exactly the
// state a human had to clear by hand.
type dispatchedRun struct {
	ex       executor.Executor
	handleID string
	// cancel ends this member's subscription to the run's output. Set for runs
	// whose stream was opened with a cancellable context, so that a run
	// adopted by another hub member can be let go without being settled here
	// (Task 20354).
	cancel context.CancelFunc
	// handedOver marks a run another member took over.
	handedOver bool
	// stopRequested records that the control plane asked the run to stop —
	// Stop pressed, a budget stop (interruptRun). It is what lets settling
	// tell a run that was withdrawn from one that exited of its own accord:
	// a run told to stop pauses and exits zero, exactly like one that finished.
	stopRequested bool
	// tracked is when this member began tracking the run: its dispatch, or
	// its adoption from another member.
	tracked time.Time
	// lost marks a run the failover claim took off an executor that stopped
	// answering (Task 20396), between being given up and being forgotten. It
	// is not executing, whatever its driver says.
	lost bool
	// settling is when runEnded began settling the run (Task 20516): over,
	// its result possibly not merged yet. No run of the project starts until
	// it is forgotten, or runSettleGrace has passed (run_start.go). Zero
	// while nobody settles it.
	settling time.Time
}

// trackRun remembers the workload dispatched for workDir.
func (s *Server) trackRun(workDir string, ex executor.Executor, handleID string) {
	s.trackRunWithCancel(workDir, ex, handleID, nil)
}

// trackRunWithCancel is trackRun for a run whose output subscription can be
// cancelled — see dispatchedRun.cancel.
func (s *Server) trackRunWithCancel(workDir string, ex executor.Executor, handleID string, cancel context.CancelFunc) {
	if workDir == "" || ex == nil || handleID == "" {
		return
	}
	s.runHandleMu.Lock()
	defer s.runHandleMu.Unlock()
	if s.runHandles == nil {
		s.runHandles = make(map[string]dispatchedRun)
	}
	s.runHandles[workDir] = dispatchedRun{ex: ex, handleID: handleID, cancel: cancel, tracked: time.Now()}
	// The start that dispatched it, if any, is over: the tracked run answers
	// for the project from here on (run_start.go).
	delete(s.runStarts, workDir)
}

// noteStopRequested records whether the control plane asked handleID's run to
// stop, and returns what was recorded before. Keyed on the handle as well as
// the project, so a stop meant for a run that has since ended cannot mark the
// next one.
func (s *Server) noteStopRequested(workDir, handleID string, requested bool) (was bool) {
	s.runHandleMu.Lock()
	defer s.runHandleMu.Unlock()
	if run, ok := s.runHandles[workDir]; ok && run.handleID == handleID {
		was = run.stopRequested
		run.stopRequested = requested
		s.runHandles[workDir] = run
	}
	return was
}

// untrackRun forgets workDir's workload. The map is therefore bounded by the
// number of runs currently in flight rather than by the number this hub has
// ever started. The run's cluster-wide owner row goes with it (Task 20354):
// the run is over, and another member may start the next one.
func (s *Server) untrackRun(workDir string) {
	s.untrackRunKeepClaim(workDir)
	s.releaseRunClaim(workDir)
}

// untrackRunKeepClaim forgets workDir's workload here without releasing its
// owner row — for a run another member took over, which now owns the row.
func (s *Server) untrackRunKeepClaim(workDir string) {
	s.runHandleMu.Lock()
	defer s.runHandleMu.Unlock()
	// A run handed over was marked so when it was (detachRun,
	// retireLostRun), before its stream was cancelled; marking it again here
	// would leave a mark nobody takes once its consumer has taken the first.
	delete(s.runHandles, workDir)
}

// takeHandedOver reports, once, whether handleID's run was handed over to
// another member — the consumer of its output asks when its stream ends, to
// know it must not settle a run it no longer owns.
func (s *Server) takeHandedOver(handleID string) bool {
	s.runHandleMu.Lock()
	defer s.runHandleMu.Unlock()
	if !s.handedOverRuns[handleID] {
		return false
	}
	delete(s.handedOverRuns, handleID)
	return true
}

// trackedRun returns the workload dispatched for workDir, if this hub started
// one and it has not yet been settled.
func (s *Server) trackedRun(workDir string) (dispatchedRun, bool) {
	s.runHandleMu.Lock()
	defer s.runHandleMu.Unlock()
	run, ok := s.runHandles[workDir]
	return run, ok
}

// projectExecuting reports whether anything is currently executing this
// project.
//
// Three sources, in order of authority:
//
//   - A local `cloop run` process. Conclusive when present, and free.
//   - The driver's own view of a workload this hub dispatched. Conclusive
//     whenever there is one, and the only source that works for an isolated
//     executor, whose workload owns tasks with no local process to find.
//   - The live-log flag, for a run this hub is streaming but whose handle it no
//     longer holds.
//
// The flag is the fallback rather than the answer because the stream it tracks
// outlives the workload whenever something inherited the workload's stdout: a
// background process the agent left behind holds the pipe open, the driver
// never reports EOF, and a hub reading that as liveness believes the project is
// running forever — which is the state a human had to clear by hand.
//
// It fails closed: a driver that cannot be reached is treated as still running
// it, because refusing to repair is always recoverable and repairing a live run
// is not — with one exception, the session store's verdict (Task 20396). A
// run whose session the failover claim recorded as requeued, replaced or
// failover_exhausted is not this project's run any more, however its driver
// answers: a device that stopped answering says "unknown" for as long as the
// hub lives, and before this check that kept its project "running" forever.
// A replacement another member follows still counts, through the owner row.
// A requeued session with no replacement yet counts as executing for
// failoverReplacementWindow, so nobody starts a second run beside one that is
// about to begin.
func (s *Server) projectExecuting(workDir string) bool {
	// A run this member is starting is one (Task 20516): nothing is tracked
	// until its dispatch returns, and a second start in between would put a
	// second harness in the project.
	if s.runStarting(workDir) {
		return true
	}
	if multiui.IsCloopRunningInDir(workDir) {
		return true
	}
	if run, ok := s.trackedRun(workDir); ok {
		if run.lost {
			return s.peerRunExecuting(workDir)
		}
		ctx, cancel := context.WithTimeout(context.Background(), workloadStatusTimeout)
		defer cancel()
		st, err := run.ex.Status(ctx, run.handleID)
		if err == nil && st.State.Terminal() {
			return false
		}
		// Alive by its driver's account, or no account at all.
		switch s.runLossState(run) {
		case runReplaced, runLostForGood:
			return s.peerRunExecuting(workDir)
		}
		return true
	}
	// A run another hub member started (Task 20354). It is in neither this
	// member's process table nor its handle map, and before this check a
	// member that did not start a run concluded it was dead — and paused the
	// project and reset its tasks underneath it. See peerRunExecuting.
	if s.peerRunExecuting(workDir) {
		return true
	}
	return s.liveLogLocalRunningFor(workDir)
}

// runVerdict is how a run ended, in terms a project's event journal can carry.
// The zero value says only that the run is gone, which is all the watcher and
// the startup sweep ever know.
type runVerdict struct {
	// Detail names the cause in a sentence fragment, e.g. "it was killed by a
	// signal cloop did not send". Empty when nothing is known.
	Detail string
	// OOM reports that the evidence points at an out-of-memory kill, which is
	// worth saying out loud because the remedy is different from every other
	// cause: give the executor more memory, or make the task smaller.
	OOM bool
	// Requested reports that cloop itself asked for the kill — the Stop
	// button, not a crash. It is the difference between a pause the operator
	// chose and one that happened to them, and only the latter is worth
	// flagging as something that went wrong (Task 20285).
	Requested bool
	// GivenUp reports that the hub let go of the run for a person who pressed
	// Stop while its device was not answering (Task 57). Requested is set too.
	GivenUp bool
	// Unsaved reports that the run stopped itself because the project
	// database refused its writes (Task 20362), and could not store even
	// that: the hub records the same reason the run would have.
	Unsaved bool
	// Lost reports that the run stopped with its executor (Task 20396): the
	// supervisor declared the executor lost, the failover claim took the
	// run's session, and nothing carried the run on. Detail names the
	// executor and why the run stopped there.
	Lost bool
	// StarterUnavailable reports that what stopped a lost run there was its
	// replacement being refused, because it could not act for the person who
	// started the run (Task 20443): the run is paused starter_unavailable,
	// not executor_lost, since a person starting it is what it waits for.
	StarterUnavailable bool
	// DiskLimit is the measurement its executor stopped the run at, when the
	// workspace grew past its disk limit (Task 20405). The run is paused, not
	// retried, and the task it was running goes back to pending saying so.
	DiskLimit *executor.DiskLimitBreach
	// AgentGone reports that the run ended because the agent running it on its
	// device did (Task 57), and Restart what the hub does about it: starts the
	// run again, or leaves it, saying why. Restart is set by whoever settles
	// the run (agentGoneVerdict), who knows what it was sent and what came
	// back.
	AgentGone bool
	Restart   *agentRestart
	// Executor is the id of the executor the run ended on, for the verdicts
	// whose journal row carries it as a field.
	Executor string
}

// stop is what the verdict tells task recovery about why the run ended, or nil
// when it was not stopped from outside.
func (v runVerdict) stop() *taskrecover.Stop {
	if v.Restart != nil {
		return v.Restart.stop()
	}
	b := v.DiskLimit
	if b == nil {
		return nil
	}
	return &taskrecover.Stop{
		Reason: "stopped at its disk limit — " + b.Describe(),
		Task: pm.TaskStop{
			Cause:       pm.StopDiskLimit,
			Detail:      b.Describe(),
			DiskUsedMB:  b.UsedMB(),
			DiskLimitMB: b.LimitMB,
		},
	}
}

// deadRunPauseReason turns a verdict about a vanished run into the reason the
// dashboard shows. A stop the operator asked for is not a fault and should not
// be dressed as one; everything else is a run that ended without saying so.
func deadRunPauseReason(v runVerdict) pausereason.Reason {
	if v.Lost && v.StarterUnavailable {
		return pausereason.New(pausereason.CodeStarterUnavailable, v.Detail)
	}
	if v.Lost {
		return pausereason.New(pausereason.CodeExecutorLost, v.Detail)
	}
	if b := v.DiskLimit; b != nil {
		return diskLimitPause(*b)
	}
	if v.GivenUp {
		return pausereason.New(pausereason.CodeOperator, "run stopped: "+v.Detail)
	}
	if v.Requested {
		return pausereason.New(pausereason.CodeOperator, "run stopped")
	}
	if r := v.Restart; r != nil {
		pr := pausereason.NewUntil(pausereason.CodeExecutorLost, r.detail(), r.At)
		pr.Restarts = r.Count
		return pr
	}
	if v.Unsaved {
		return pausereason.New(pausereason.CodeStateNotPersisted, v.Detail)
	}
	detail := "previous run ended without reporting an outcome"
	if v.Detail != "" {
		detail = "previous run ended unexpectedly: " + v.Detail
	}
	return pausereason.New(pausereason.CodeStale, detail)
}

// diskLimitPause is the pause a run gets when its workspace is over its disk
// limit (Task 20405). Short, because a badge renders it; the journal row has
// the remedy in full.
func diskLimitPause(b executor.DiskLimitBreach) pausereason.Reason {
	return pausereason.New(pausereason.CodeDiskLimit,
		b.Describe()+"; free space in the workspace or raise the limit, then press Run")
}

// runEnded settles a run whose output stream has closed. Every dispatch site
// funnels through it so a run that died the same way is recorded the same way,
// whichever handler started it.
//
// Callers must have cleared their live-log running flag first: this asks
// projectExecuting whether anything is still running the project, and a flag
// left standing would answer yes about the very run being settled.
func (s *Server) runEnded(workDir string, ex executor.Executor, handleID string) {
	// Nothing starts another run of the project while this one is settled:
	// its result may not be in the plan yet (run_start.go). The mark goes
	// with the run, or — should settling panic part-way — when this returns.
	s.markRunSettling(workDir, handleID)
	defer s.clearRunSettling(workDir, handleID)
	stopAsked := false
	// The run's egress session ends with it (Task 20378). The exit watcher
	// closes it too; this is the same close from the path every settled run
	// takes, including one adopted from another hub member, whose watcher —
	// and whose session — were on the member that dispatched it.
	closeRunEgress(handleID, "the run ended")
	// And its knowledge session (Task 20472).
	closeRunKnowledge(handleID, "the run ended")
	// And its forwarded devices (Task 20430), for the same reason.
	closeRunForwards(handleID, "the run ended")
	// And whatever of an adopted run's credentials could not be taken over
	// yet: recorded on the run as failed, the run having ended without them
	// (Task 20451).
	s.endRunTakeovers(ex, handleID, "the run ended", true)
	// Whether the hub asked this run to stop, read before its result is
	// merged: a run that finished before the stop reached it is recorded as
	// stopped, not followed by another (Task 20516).
	if run, ok := s.trackedRun(workDir); ok && run.handleID == handleID && run.stopRequested {
		stopAsked = true
	}
	// What the hub sent it, which collecting its result forgets.
	sent, sentKnown := peekSeededDispatch(ex, handleID)
	// First: a run on an executor that does not share this filesystem kept
	// its outcomes in its own copy of the project, and everything below reads
	// this hub's. Merging it before recovery means a task the run left in
	// progress is recovered from the run's own account rather than from a plan
	// that never heard it started (Task 20339).
	merged, seeded := s.collectRunResult(workDir, ex, handleID, stopAsked)
	// Its firewall's last refusals recorded, and its summary and audit rows
	// written (Task 20437) — after the merge above, so a device run's tasks
	// have the times its refusals are matched to them by.
	endRunDenials(ex, handleID)
	// A run behind the model relay (Task 20435): its session ends, and its
	// ledger is brought to what the relay counted — after the merge above, so
	// a device run's own report is in it to compare with.
	s.settleModelRelayRun(workDir)
	// Its spend, as its result reported it, on the usage ledger (Task 20524)
	// — after the merge, which is where a device run's cost rows arrive.
	bookRunUsage(workDir)
	// One Status call answers both questions: what the project's journal
	// says about the end, and how the run is counted.
	var verdict runVerdict
	st, stErr := executor.Status{}, errNoWorkload
	if ex != nil && handleID != "" {
		st, stErr = workloadStatus(ex, handleID)
		verdict = verdictFor(st, stErr)
		if stErr == nil {
			// What came of its push write-back, when it asked for one
			// (Task 20390).
			journalPushWriteBack(workDir, ex, st)
		}
		// Its runtime meter ends with it, at the time its executor says it
		// finished (Task 20524).
		closeRunUsage(ex, handleID, st, stErr)
	}
	// Read before untrackRun forgets it: whether the hub asked this run to
	// stop — a stop pressed while its result was merged counts too — and
	// since when this member has been following it.
	run, _ := s.trackedRun(workDir)
	stopped := stopAsked || (run.handleID == handleID && run.stopRequested)
	verdict = s.agentGoneVerdict(verdict, ex, sent, sentKnown, merged, stopped)
	// A stop wins over any restart the hub would make by itself, and is
	// recorded while this member still follows the run, so that nothing can
	// start another for the project in between (Task 20516).
	if stopped {
		s.holdForStop(workDir, false)
	}
	if run.handleID != handleID {
		run = dispatchedRun{} // another run's, started since: nothing of it is this one's
	}
	s.untrackSettledRun(workDir, handleID)
	s.reconcileDeadRun(workDir, verdict)
	reason := countRunSettled(ex, st, stErr, stopped, run.tracked)
	if s.runSettledHook != nil && ex != nil {
		s.runSettledHook(handleID, reason)
	}
	// A feature that completed and asked for it gets its pull request now
	// (Task 20341). A no-op for everything else; the work is backgrounded.
	s.maybeAutoOpenFeaturePR(workDir)
	// An executor pool's runner took its one run, now settled: it is retired
	// (Task 20482) — last, after everything above read what it had to from
	// the runner.
	s.retireEphemeralAfterRun(ex)
	// A run that ended paused for a reason the hub lifts at once is followed
	// by another now, not at the next sweep: one that stopped at a task
	// boundary because a project it read stopped listing it (Task 20501),
	// given what the readers lists name now, and one that finished the plan
	// it was sent while work was added on the hub (Task 20516), given the
	// plan as it stands now. Not one the hub was asked to stop: it finished
	// before the stop reached it, and the stop stands.
	if !stopped {
		s.resumeAtOnceAfter(workDir, seeded, merged, run.tracked)
		// Nor is a run that ended with its agent over: it is started again a
		// little later (Task 57).
		s.startAgainWhenDue(workDir, verdict.Restart)
		// And a schedule's task that joined this run as it was ending, and
		// that it never took, gets a run of its own (Task 20547). A run
		// carried out as a seed is followed by another through its merge
		// instead (work_added).
		if !seeded {
			s.redecideJoinedFirings(workDir, run.tracked)
			// And a CI/CD pipeline's task likewise (Task 20548), from the
			// watcher: a run is started there, not by the run that ended.
			s.queuePipelineRedecide(workDir)
		}
	}
}

// resumeAtOnceAfter hands workDir to watchResumeAtOnce when the run that just
// ended left it paused for a reason the hub restarts at once
// (pausereason.Reason.ResumedAtOnce), for it to be restarted through the same
// checks and the same routing as the auto-resume sweep. A process that is not
// watching, or has a backlog, leaves it to the sweep.
//
// For a run carried out as a seed that is the verdict of the run's own merge
// (merged.ResumesAtOnce). The project's stored status is the previous run's
// until a merge replaces it, so a run that brought nothing back would
// otherwise be followed by another, and that one by another (Task 20516). A
// run on this filesystem stores its own status as it ends — when it got that
// far: a pause recorded before since, when this member began following the
// run, is an earlier run's, left by one that failed before it wrote anything.
func (s *Server) resumeAtOnceAfter(workDir string, seeded bool, merged projectseed.MergeReport, since time.Time) {
	if workDir == "" {
		return
	}
	if seeded {
		if merged.ResumesAtOnce {
			s.queueResumeAtOnce(workDir)
		}
		return
	}
	st, err := state.LoadLite(workDir)
	if err != nil || st == nil || st.Status != "paused" || !st.PauseReason.ResumedAtOnce() {
		return
	}
	if !since.IsZero() && st.PauseReason.ResumesAt.Before(since) {
		return
	}
	s.queueResumeAtOnce(workDir)
}

// queueResumeAtOnce hands workDir to watchResumeAtOnce, unless it is not
// running or is backed up.
func (s *Server) queueResumeAtOnce(workDir string) {
	s.resumeNowMu.Lock()
	ch := s.resumeNow
	s.resumeNowMu.Unlock()
	select {
	case ch <- workDir:
	default:
	}
}

// holdForStop records a project the hub was asked to stop as stopped when it is
// paused for a reason the hub would restart it for by itself, and reports
// whether it was. Paused operator, as a run the stop reached is, so a person
// starts the next one.
//
// Two stops meet such a pause. One reaches a run that finished — at the end of
// its plan, at a task boundary, at a cap — before the stop did: runEnded calls
// this while its member still follows the run, so no restart starts in
// between. The other is Stop pressed while nothing runs (cancelled): the
// restart is what it stops, unless a run is already on its way.
func (s *Server) holdForStop(workDir string, cancelled bool) bool {
	if cancelled {
		// As a start would: not beside a start or a run, and no start while
		// the pause is rewritten. A restart that won the race goes ahead and
		// is the run Stop then stops; one that loses finds the pause gone
		// (startAutoResumeRun asks again once it holds the start).
		if s.projectExecuting(workDir) || !s.beginRunStart(workDir) {
			return false
		}
		defer s.endRunStart(workDir)
	}
	st, err := state.LoadLite(workDir)
	if err != nil || st == nil || st.Status != "paused" || !st.PauseReason.ResumedByHub() {
		return false
	}
	prior := st.PauseReason.Label()
	st.SetPaused(pausereason.New(pausereason.CodeOperator, "run stopped"))
	if err := st.SaveDirect(); err != nil {
		s.log().Warn(logger.EventCheckpoint, 0, "could not record a stopped run as stopped",
			map[string]interface{}{"project": workDir, "error": err.Error()})
		return false
	}
	msg := fmt.Sprintf("The run was asked to stop as it finished, so the hub does not start it again "+
		"by itself (it would have: %s). Press Run to carry on.", prior)
	if cancelled {
		msg = fmt.Sprintf("Stop cancelled the run the hub was about to start by itself (%s). "+
			"Press Run to carry on.", prior)
	}
	state.LogEventDetails(workDir, state.EventRow{
		Type:    state.EventSessionPaused,
		Step:    state.NoStep,
		Message: msg,
	}, map[string]any{"pause_code": string(pausereason.CodeOperator), "was": prior})
	s.broadcastStateDiff(workDir, st)
	s.refreshProjectStatuses()
	s.broadcastProjectsUpdate()
	return true
}

// errNoWorkload stands in for a Status nobody could ask for: no executor, or
// no handle.
var errNoWorkload = errors.New("no workload to ask about")

// workloadStatus asks the driver for a finished workload's last status,
// bounded by workloadStatusTimeout.
func workloadStatus(ex executor.Executor, handleID string) (executor.Status, error) {
	ctx, cancel := context.WithTimeout(context.Background(), workloadStatusTimeout)
	defer cancel()
	return ex.Status(ctx, handleID)
}

// workloadVerdict asks the driver how a finished workload ended.
func workloadVerdict(ex executor.Executor, handleID string) runVerdict {
	if ex == nil || handleID == "" {
		return runVerdict{}
	}
	return verdictFor(workloadStatus(ex, handleID))
}

// verdictFor reads a finished workload's status as a verdict.
//
// The OOM determination rests on one property of the drivers: a termination
// cloop requested carries the reason the requester gave, so a kill that reports
// only the kernel's bare account ("signal: killed", or a container's exit 137)
// is by construction one nothing in cloop asked for. On a host that just lost a
// process to SIGKILL without anyone sending it, the OOM killer is far and away
// the likeliest explanation — so the message says "typically", and names the
// alternative rather than asserting a cause it cannot prove.
func verdictFor(st executor.Status, err error) runVerdict {
	if err != nil {
		return runVerdict{Detail: "its executor could not say how it ended"}
	}

	// Not a failure of the run's, whatever its state says: its agent went away
	// and took it along (Task 57).
	if st.Outcome == executor.OutcomeAgentRestarted {
		return runVerdict{Detail: "the agent running it was restarted", AgentGone: true}
	}

	// Before the signal reading below, which would claim it: a container the
	// driver stopped at its disk limit was SIGKILLed and exits 137, the very
	// shape an out-of-memory kill has (Task 20405).
	if st.Outcome == executor.OutcomeDiskLimit && st.DiskLimit != nil {
		b := *st.DiskLimit
		return runVerdict{
			Detail:    "its executor stopped it at its disk limit: " + b.Describe(),
			DiskLimit: &b,
		}
	}

	switch {
	case unrequestedKill(st):
		return runVerdict{
			Detail: "it was killed by a signal that cloop did not send — typically the kernel's " +
				"out-of-memory killer, otherwise an external kill",
			OOM: true,
		}
	case st.State == executor.StateKilled:
		// unrequestedKill already claimed the signal kills above, so what is
		// left here is a stop cloop asked for.
		return runVerdict{
			Detail:    "it was killed before it finished (" + st.Error + ")",
			Requested: true,
		}
	case st.State == executor.StateFailed:
		detail := st.Error
		if detail == "" {
			detail = "the executor lost track of it"
		}
		return runVerdict{Detail: "its executor reported a failure (" + detail + ")"}
	case st.ExitCode == pausereason.ExitStateNotPersisted:
		// The run stopped itself because the project database refused a
		// write it could not do without, and could not store even that.
		return runVerdict{
			Detail: fmt.Sprintf("the run stopped because the project database refused its writes "+
				"(exit status %d); its output names the write that failed", st.ExitCode),
			Unsaved: true,
		}
	case st.ExitCode != 0:
		return runVerdict{Detail: fmt.Sprintf("it exited with status %d", st.ExitCode)}
	default:
		return runVerdict{Detail: "it exited without recording an outcome"}
	}
}

// agentGoneVerdict completes the verdict on a run that ended with its agent,
// once its result is merged: with what the hub does about it, or with nothing
// for a run that was over anyway. One the hub had been asked to stop has
// stopped, and why it did so before the stop reached it makes no difference; one
// whose own account says it had finished, or paused for a usage cap, had — its
// agent went away between that and saying so. Every other verdict is returned as
// it is.
func (s *Server) agentGoneVerdict(v runVerdict, ex executor.Executor, d seededDispatch, known bool,
	merged projectseed.MergeReport, stopped bool) runVerdict {
	if !v.AgentGone {
		return v
	}
	if stopped {
		return runVerdict{Detail: v.Detail, Requested: true}
	}
	if merged.Ended {
		return runVerdict{Detail: v.Detail}
	}
	v.Restart, v.Executor = s.planAgentRestart(ex, sessionProtocolOf(ex), d, known, merged), ex.ID()
	return v
}

// unrequestedKill reports whether a status describes a SIGKILL that cloop did
// not ask for. Exit 137 is the same event seen through a container runtime,
// which reports 128+SIGKILL rather than a signal.
func unrequestedKill(st executor.Status) bool {
	if st.ExitCode == 137 {
		return true
	}
	if st.State != executor.StateKilled {
		return false
	}
	return st.Error == "" || strings.Contains(st.Error, "signal: killed")
}

// reconcileDeadRunsOnStartup sweeps every registered project once, as the hub
// comes up.
//
// The running→stopped edge cannot cover this case, because the edge needs a
// previous state and a hub that has just started has none. That is not a corner
// case: the incident this file exists for took out the hub and the run
// together, so by the time anything was watching again there was no transition
// left to observe. A hub that restarts should not need someone to press Run
// before it stops showing work that nothing is doing.
//
// Failures are per-project and non-fatal — one unreadable project must not stop
// the sweep, and none of this is worth delaying startup over.
func (s *Server) reconcileDeadRunsOnStartup() {
	for _, e := range s.allProjectEntries() {
		s.reconcileDeadRun(e.Path, runVerdict{})
	}
}

// wasRunning reports the last run state this server broadcast for workDir, and
// whether it has ever broadcast one. Read under the same mutex broadcastRunState
// writes, so the edge test and the broadcast agree on ordering.
func (s *Server) wasRunning(workDir string) (running, known bool) {
	s.runStateMu.Lock()
	defer s.runStateMu.Unlock()
	prev, ok := s.runStates[workDir]
	return prev, ok
}

// reconcileDeadRun repairs everything a departed run left behind for one
// project: the tasks it stranded in_progress, and the "running" status it never
// got to clear. It is a no-op for a project whose run ended cleanly, because a
// run that ended cleanly left neither.
//
// It reports whether it cleared a stale running status, which is what the Stop
// button branches on to choose between "we signalled the run" and "there was
// nothing to signal, so we tidied up after it".
//
// The liveness checks are a second line of defence rather than the primary one:
// resetting a task out from under a process that is still executing it would be
// far worse than the bug this fixes, so the check is repeated immediately before
// the write as well as before the read. A run that starts inside that window
// loses nothing — it runs its own recovery pass before it schedules anything.
func (s *Server) reconcileDeadRun(workDir string, verdict runVerdict) bool {
	if workDir == "" || s.projectExecuting(workDir) {
		return false
	}

	st, err := state.Load(workDir)
	if err != nil || st == nil {
		return false
	}

	// ProjectState.WorkDir is a *persisted* field and Load only fills it when
	// it is empty, so a project whose directory was copied, moved or restored
	// comes back pointing at wherever it used to live — and SaveDirect follows
	// that pointer rather than the path we read from. Reconciling would then
	// judge one project by another's artifacts and write the verdict into the
	// wrong plan. Refuse instead: a repair skipped is recoverable, a repair
	// applied to the wrong project is not.
	if !sameDir(st.WorkDir, workDir) {
		s.log().Warn(logger.EventCheckpoint, 0, "stale-run recovery: skipped, state points at another directory",
			map[string]interface{}{"project": workDir, "state_workdir": st.WorkDir})
		return false
	}

	// A run stopped from outside says why to the tasks it leaves behind:
	// stopped at its disk limit, not "interrupted" (Task 20405).
	outcomes := taskrecover.ReconcileStopped(workDir, st.Plan, verdict.stop())

	// "paused" is the terminal the orchestrator itself writes on a graceful
	// interrupt, and it is deliberately used for a killed run too: the field
	// says whether a run is in flight and whether one may be started, and both
	// answers are the same however the last one ended. A second terminal status
	// would only fragment the recovery path — but *why* it ended now rides
	// along in the pause reason rather than only in the event journal, so a
	// dashboard can distinguish "this crashed" from "this finished cleanly"
	// without joining two stores (Task 20285).
	// A paused run waiting out a full disk is a live run's claim as much as
	// "running" is (Task 20381): its process holds the pause and resumes on
	// its own, so one that died while it waited left the claim behind.
	claimed := st.Status
	if claimed == "paused" && st.PauseReason.RunWaits() {
		claimed = "paused (waiting for disk space)"
	}
	// A run lost with its executor is paused whatever the status says (Task
	// 20396). A run on a device works on a copy of the project, so the hub's
	// own status may never have claimed it live — the dashboard showed it
	// running from the hub's knowledge of the run — and without this its
	// project would fall back to whatever the run before it left, with no word
	// that an executor was lost.
	// So is one stopped at its disk limit (Task 20405), for the same reason:
	// a device's run works on a copy of the project, and the stop has to be
	// recorded as the project's pause whatever the hub's copy last said. And so
	// is one that ended with its agent (Task 57), whose pause is also what
	// starts it again, and one a person gave up while its device was away.
	staleStatus := st.ClaimsLiveRun() || verdict.Lost || verdict.DiskLimit != nil || verdict.Restart != nil ||
		verdict.GivenUp
	if staleStatus {
		st.SetPaused(deadRunPauseReason(verdict))
	}

	if len(outcomes) == 0 && !staleStatus {
		return false
	}

	// Re-check before committing: a run may have started while we were
	// loading. Dropping the repair is always safe, writing over a live run is
	// not.
	if s.projectExecuting(workDir) {
		return false
	}
	if err := st.SaveDirect(); err != nil {
		s.log().Warn(logger.EventCheckpoint, 0, "stale-run recovery: persist repaired state",
			map[string]interface{}{"project": workDir, "error": err.Error()})
		return false
	}

	for _, oc := range outcomes {
		taskrecover.LogOutcome(workDir, oc)
	}
	if staleStatus && verdict.DiskLimit != nil {
		logDiskLimitStop(workDir, *verdict.DiskLimit, outcomes)
		s.broadcastRunState(workDir, false, true)
	} else if r := verdict.Restart; staleStatus && r != nil {
		state.LogEventDetails(workDir, state.EventRow{
			Type:    state.EventSessionFailed,
			Step:    state.NoStep,
			Message: r.journal(len(outcomes)),
		}, r.details(verdict.Executor))
		s.broadcastRunState(workDir, false, true)
	} else if staleStatus {
		logDeadRun(workDir, claimed, verdict, len(outcomes))
		s.broadcastRunState(workDir, false, true)
	}

	s.broadcastStateDiff(workDir, st)
	s.refreshProjectStatuses()
	s.broadcastProjectsUpdate()
	return staleStatus
}

// logDeadRun records the death in the project's event journal, so the timeline
// says why a project stopped instead of only showing that it did.
//
// Best-effort, like every other event write: observability must never be the
// reason a repair fails.
func logDeadRun(workDir, claimed string, verdict runVerdict, repaired int) {
	var b strings.Builder
	switch {
	case verdict.Lost:
		b.WriteString("The run stopped with its executor")
	case verdict.GivenUp:
		b.WriteString("The run was stopped")
	default:
		b.WriteString("The run ended without recording an outcome")
	}
	if verdict.Detail != "" {
		b.WriteString(": ")
		b.WriteString(verdict.Detail)
	}
	fmt.Fprintf(&b, ". Its status was reset from %s to paused so the project can be started again", claimed)
	switch repaired {
	case 0:
	case 1:
		b.WriteString(", and 1 task it left in progress was recovered")
	default:
		fmt.Fprintf(&b, ", and %d tasks it left in progress were recovered", repaired)
	}
	b.WriteString(".")
	if verdict.OOM {
		b.WriteString(" If this repeats, give the executor more memory or reduce what the run holds at once.")
	}

	state.LogEvent(workDir, state.EventRow{
		Type:    state.EventSessionFailed,
		Step:    state.NoStep,
		Message: b.String(),
	})
}

// logDiskLimitStop records a run its executor stopped at its disk limit
// (Task 20405): both sizes, where the limit came from and how to raise it, on
// a row of its own type so the timeline can show it apart from a crash.
func logDiskLimitStop(workDir string, b executor.DiskLimitBreach, outcomes []taskrecover.Outcome) {
	var requeued []string
	for _, oc := range outcomes {
		if oc.Action == taskrecover.ActionRequeued {
			requeued = append(requeued, fmt.Sprintf("#%d", oc.TaskID))
		}
	}
	var msg strings.Builder
	fmt.Fprintf(&msg, "The run was stopped at its disk limit: %s. The project is paused rather than "+
		"retried", b.Describe())
	switch len(requeued) {
	case 0:
	case 1:
		fmt.Fprintf(&msg, ", and task %s, which it was running, went back to pending", requeued[0])
	default:
		fmt.Fprintf(&msg, ", and tasks %s, which it was running, went back to pending",
			strings.Join(requeued, ", "))
	}
	fmt.Fprintf(&msg, ". To go on, %s, then press Run; a workspace still over the limit is refused at "+
		"the start.", b.Remedy())
	details := map[string]any{
		"disk_used_mb":  b.UsedMB(),
		"disk_limit_mb": b.LimitMB,
		"used_bytes":    b.UsedBytes,
	}
	if b.Source != "" {
		details["limit_source"] = b.Source
	}
	if b.Path != "" {
		details["path"] = b.Path
	}
	state.LogEventDetails(workDir, state.EventRow{
		Type:    state.EventDiskLimit,
		Step:    state.NoStep,
		Message: msg.String(),
	}, details)
}

// journalDiskLimitRefusal records a start its executor refused because the
// workspace was already over its disk limit, and does nothing for any other
// error. The run never started, so this row and the error shown to whoever
// pressed Run are all there is of it.
func journalDiskLimitRefusal(workDir string, err error) {
	var refused *executor.DiskLimitError
	if workDir == "" || !errors.As(err, &refused) {
		return
	}
	b := refused.Breach
	state.LogEventDetails(workDir, state.EventRow{
		Type: state.EventDiskLimit,
		Step: state.NoStep,
		Message: fmt.Sprintf("A run was refused at the start: the workspace already holds %s, over its disk "+
			"limit of %s (%s); %s.", executor.FormatUsedMB(b.UsedMB()), executor.FormatMB(b.LimitMB),
			executor.DiskLimitSourcePhrase(b.Source), b.Remedy()),
	}, map[string]any{
		"refused":       true,
		"disk_used_mb":  b.UsedMB(),
		"disk_limit_mb": b.LimitMB,
		"used_bytes":    b.UsedBytes,
	})
}

// sameDir reports whether two paths denote the same directory, resolving
// symlinks where it can. An empty stored WorkDir is treated as a match: Load
// backfills it from the load path in that case, so there is no other directory
// it could mean.
func sameDir(a, b string) bool {
	if a == "" {
		return true
	}
	resolve := func(p string) string {
		abs, err := filepath.Abs(p)
		if err != nil {
			return p
		}
		if real, err := filepath.EvalSymlinks(abs); err == nil {
			return real
		}
		return abs
	}
	return resolve(a) == resolve(b)
}
