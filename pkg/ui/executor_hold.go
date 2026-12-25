package ui

// executor_hold.go says in the project what a run that waits for its device is
// waiting for, and lets a person end the wait (Task 57). The rule itself, and
// why there is one, is pkg/executor/hold.go.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/executorstore"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/state"
)

// waitingRun returns how workDir's run is shown while the device it is on is
// not answering: as a pause held by a live run (pausereason.Reason.RunWaits),
// which is as much as anybody knows. False when it waits for no device.
//
// It is read off what is so rather than noted when the wait begins: the wait
// outlives this process, and the hub that comes up after a nightly rebuild has
// to say the same. A run the supervisor did not leave waiting has been given up
// or replaced by the time its executor is marked unreachable, and is not
// followed here any more.
func (s *Server) waitingRun(workDir string) (pausereason.Reason, bool) {
	run, ok := s.seededRunHandle(workDir)
	if !ok {
		return pausereason.Reason{}, false
	}
	// The link first, which this process knows: the supervisor's mark stays on
	// a device that is back for as long as its next probe is away.
	if link, ok := run.ex.(interface{ Connected() bool }); !ok || link.Connected() {
		return pausereason.Reason{}, false
	}
	h := schedulingHealth(run.ex.ID())
	if h.State != executor.NodeUnreachable {
		return pausereason.Reason{}, false
	}
	return pausereason.New(pausereason.CodeExecutorUnreachable, fmt.Sprintf(
		"executor %s has not answered since %s; the run waits for it, because the project's working copy is there",
		executorDisplayName(run.ex), h.StateChangedAt.UTC().Format("2006-01-02 15:04 MST"))), true
}

// showDeviceAgain has dashboards show the projects with a run on the device
// executorID — or on a virtual executor of it — as they are now that its link
// came up, went down, or was given up on. A device that is back then reads as
// running at once, and not from the supervisor's next probe on, which may be
// minutes away.
func (s *Server) showDeviceAgain(executorID string) {
	shown := false
	for workDir, run := range s.trackedRuns() {
		if run.lost || run.ex == nil {
			continue
		}
		if v, ok := run.ex.(interface{ ParentID() string }); run.ex.ID() != executorID && !(ok && v.ParentID() == executorID) {
			continue
		}
		if st, err := state.LoadLite(workDir); err == nil {
			s.broadcastStateDiff(workDir, st)
			shown = true
		}
	}
	if shown {
		s.broadcastProjectsUpdate()
	}
}

// holdHandler journals a run's waiting for its executor, and the end of it, for
// the control plane at dir, and has the dashboard show it. Without a word on why
// nothing more is heard of the run it would look like the hub had not noticed,
// or like the project had stopped for no reason.
func holdHandler(dir string) executor.HoldHandler {
	return func(_ context.Context, ev executor.HoldEvent) {
		projectPath := executorstore.FailoverProjectPath(ev.Session)
		if projectPath == "" || !hasProjectDB(projectPath) {
			return
		}
		name := ev.Executor
		if ex, err := executor.Get(ev.Executor); err == nil {
			name = executorDisplayName(ex)
		}
		details := map[string]any{"executor": ev.Executor, "executor_name": name, "session_id": ev.Session.ID, "held": !ev.Over}
		msg := fmt.Sprintf("Executor %s answers again. If the run was working on there all along, it goes on from here; "+
			"if the device was restarted, its agent says so and the hub starts the run again.", name)
		line := fmt.Sprintf("\n[cloop] executor %s answers again\n\n", name)
		if !ev.Over {
			until := ev.Until.UTC().Format("2006-01-02 15:04 MST")
			details["until"] = ev.Until.UTC().Format(time.RFC3339)
			msg = fmt.Sprintf("Executor %s stopped answering. The run waits for it instead of moving to another executor, "+
				"because the project's working copy is on %s and nowhere else. It may well be working on there; the hub "+
				"follows it again as soon as the device can be reached. It is given up if that takes until %s, or when "+
				"you press Stop.", name, name, until)
			line = fmt.Sprintf("\n[cloop] executor %s stopped answering; waiting for it, because the project's working "+
				"copy is there (until %s, or until you press Stop)\n\n", name, until)
		}
		state.LogEventDetails(projectPath, state.EventRow{Type: state.EventFailover, Step: state.NoStep, Message: msg}, details)
		if s := failoverServer(dir, ev.Executor, ev.Session.HandleID, projectPath); s != nil {
			s.broadcastLog(projectPath, line)
			s.showDeviceAgain(ev.Executor)
		}
	}
}

// giveUpUnreachableRun ends a run Stop could not be delivered to because its
// device is not answering: the hub lets go of it, keeping what it last
// reported, and the device is told to end it when it is back
// (executor.Abandoner). err is why the stop was not delivered. It reports the
// answer for whoever pressed Stop, and false when this is not such a run.
//
// Stop used to answer that the executor could not be reached, which left the
// person to wait for the failover to give up on their behalf. Since a run whose
// working copy is on its device waits for the device, that could be a day.
//
// Only once the run is shown to wait. A device that dropped its connection a
// moment ago is back in another, and a run stopped then ends in good order and
// brings back its steps and its cost, which one that is let go of does not.
func (s *Server) giveUpUnreachableRun(workDir string, err error) (string, bool) {
	if !errors.Is(err, remote.ErrAgentUnreachable) {
		return "", false
	}
	if _, waits := s.waitingRun(workDir); !waits {
		return "", false
	}
	run, ok := s.trackedRun(workDir)
	if !ok || run.ex == nil || run.lost {
		return "", false
	}
	name := executorDisplayName(run.ex)
	s.noteStopRequested(workDir, run.handleID, true)
	verdict := runVerdict{Requested: true, GivenUp: true, Detail: fmt.Sprintf(
		"executor %s was not answering, so the hub let go of the run; the device ends it when it is back", name)}
	if !s.retireLostRun(workDir, run.ex.ID(), run.handleID, verdict, true) {
		return "", false
	}
	return fmt.Sprintf("executor %s is not answering, so the hub let go of the run; the device is told to end it "+
		"when it is back", name), true
}
