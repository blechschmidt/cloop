package ui

// agent_restart.go carries on a run that ended with the agent running it
// (Task 57).
//
// A run on a device ends with the device's agent. The service it runs as is
// restarted because a library was updated, it is upgraded, it crashes, or the
// machine is rebooted, and the agent that comes up afterwards says so of every
// run its predecessor had (executor.OutcomeAgentRestarted); the hub concludes it
// for an older agent, which comes up knowing nothing. Until this file that was
// one more run that had ended for reasons unknown. The hub merged what it had of
// it and settled the project — and since a run on a device never touches the
// hub's own copy of the status, there was nothing to settle: no pause, no
// reason, no journal row about the project. On 2026-12-25 an unattended update
// restarted a device's agent at 06:11 and two projects with eighteen unfinished
// tasks between them stood still until their owner woke up and asked why.
//
// Nothing the run did ended it, so there is nothing for a person to decide. The
// hub records why the project stopped and starts the run again, by the way it
// restarts any run by itself: paused with a time to resume at
// (pausereason.CodeExecutorLost), through the auto-resume path and every check
// on it. That path starts it for the person who started the one before, or not
// at all.
//
// # What bounds it
//
// A payload can be what takes its agent down: one that exhausts the device's
// memory, or whose tests reboot it. Started again, it does it again. So the hub
// counts how often in a row it has started the run again without a task being
// finished in between (projectseed.Provenance.Restarts), and stops at the limit
// it keeps to when it moves a run off a lost executor, for the same reason:
// executors.failover.max_attempts, 0 of which turns this off as well. A run that
// gets something done in between starts the count over, because a device whose
// agent is restarted once a night must not run out of nights.
//
// The first restart follows in seconds and the next ones do not
// (agentRestartDelays): system updates come in batches, and each package of a
// batch can restart the service again.
//
// # What it leaves to a person
//
//   - A run somebody asked to stop. It has stopped.
//   - A feature's run, and one whose work is pushed when it ends
//     (executors.write_back: push). Its commits are on the device until it ends
//     by itself, and a run started now would be given the repository without
//     them, in the directory that has them.
//   - A run given to an executor pool's runner, which the hub queues for
//     another one only when asked (Task 20482).
//   - A run whose agent is too old to report its plan as it goes: nothing here
//     knows what it had done, and starting it again would do it all again.

import (
	"fmt"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/projectseed"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/taskrecover"
)

// agentRestartDelays is how long after its agent came back a run is started
// again: the first time in a row, the second, and every one after that. A
// variable so a test need not wait for the second.
var agentRestartDelays = []time.Duration{15 * time.Second, 10 * time.Minute, 30 * time.Minute}

// agentRestart is what the hub does about a run that ended with its agent.
type agentRestart struct {
	// Executor names the device, as the dashboard shows it.
	Executor string
	// At is when the run is started again, and Count how many times in a row
	// that will make it, no task finished in between. At is zero when the hub
	// does not start it, and Held then says why.
	At    time.Time
	Count int
	Held  string
}

// executorDisplayName names ex the way the Executors panel does: by the name it
// was enrolled under, which a person recognises, rather than by its id.
func executorDisplayName(ex executor.Executor) string {
	if ex == nil {
		return "an unknown executor"
	}
	if n, ok := ex.(interface{ Name() string }); ok {
		if name := strings.TrimSpace(n.Name()); name != "" {
			return name
		}
	}
	return ex.ID()
}

// planAgentRestart decides whether and when the run that ended with ex's agent
// is started again. protocol is what that agent speaks now, 0 when it is not
// known; d is the hub's record of the run's dispatch, known whether there was
// one, and rep what its result merged.
func (s *Server) planAgentRestart(ex executor.Executor, protocol int, d seededDispatch, known bool,
	rep projectseed.MergeReport) *agentRestart {
	r := &agentRestart{Executor: executorDisplayName(ex)}
	limit := failoverLimit()
	done := d.prov.Restarts
	if rep.Finished > 0 {
		done = 0
	}
	switch {
	case !known:
		r.Held = "the hub has no record of what this run was sent, so it cannot tell what is left to do"
	case d.feature != nil:
		r.Held = "a feature's commits stay on the device until its run ends by itself, and another run would be " +
			"sent the branch without them"
	case d.prov.Pushes:
		r.Held = "what the run had committed was to be pushed when it ended and is on the device only, and another " +
			"run would start from the repository without it, in the same directory"
	case d.prov.Pooled || executor.IsEphemeral(ex):
		r.Held = "the project runs on an executor pool, whose runs are queued only when somebody starts them"
	case protocol > 0 && !remote.SupportsInterimProjectResult(protocol):
		r.Held = "its agent is too old to say what the run had done, and another run would do it again; " +
			"upgrade the agent from the Executors panel"
	case limit <= 0:
		r.Held = "executors.failover.max_attempts is 0, which leaves that to you"
	case done >= limit:
		r.Held = fmt.Sprintf("it has already been started again %s in a row without finishing a task "+
			"(executors.failover.max_attempts), so the run itself may be what takes the agent down",
			timesWord(done))
	default:
		r.Count = done + 1
		r.At = s.clock().Add(agentRestartDelays[min(done, len(agentRestartDelays)-1)]).UTC()
	}
	return r
}

func timesWord(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

// ended says what happened to the run, as a clause.
func (r *agentRestart) ended() string {
	return fmt.Sprintf("the agent on executor %s was restarted while the run was going, which ended it", r.Executor)
}

// detail is the pause's detail: one line on a badge, which adds "resumes 06:12"
// itself.
func (r *agentRestart) detail() string {
	if r.Held != "" {
		return r.ended() + "; the hub does not start it again: " + r.Held + ". Press Run to go on"
	}
	return r.ended()
}

// stop is what the tasks the run was working on are told.
func (r *agentRestart) stop() *taskrecover.Stop {
	why := fmt.Sprintf("the agent on executor %s was restarted while the run was working on it", r.Executor)
	return &taskrecover.Stop{Reason: why, Task: pm.TaskStop{Cause: pm.StopAgentRestarted, Detail: why}}
}

// journal is the project's journal row.
func (r *agentRestart) journal(recovered int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "The run ended with the agent running it: the agent on executor %s was restarted. A system "+
		"update, an upgrade of the agent, a crash or a reboot of the device does that; nothing the run did is "+
		"known to be why.", r.Executor)
	switch recovered {
	case 0:
	case 1:
		b.WriteString(" The task it was working on went back to pending.")
	default:
		fmt.Fprintf(&b, " The %d tasks it was working on went back to pending.", recovered)
	}
	if r.Held != "" {
		fmt.Fprintf(&b, " The hub does not start it again by itself: %s. Press Run to go on.", r.Held)
		return b.String()
	}
	fmt.Fprintf(&b, " The hub starts it again at %s, for whoever started this one; Stop cancels that.",
		r.At.Format("15:04:05 MST"))
	return b.String()
}

// details are the journal row's machine-readable half.
func (r *agentRestart) details(ex string) map[string]any {
	d := map[string]any{"executor": ex, "executor_name": r.Executor, "cause": string(executor.OutcomeAgentRestarted)}
	if r.Held != "" {
		d["held"] = r.Held
		return d
	}
	d["restart_at"] = r.At.Format(time.RFC3339)
	d["restarts"] = r.Count
	return d
}

// startAgainWhenDue hands workDir to the auto-resume path at the time its pause
// says. Only a nudge: the pause is what is recorded, and the sweep acts on it
// should this process not be there to.
func (s *Server) startAgainWhenDue(workDir string, r *agentRestart) {
	if r == nil || r.At.IsZero() {
		return
	}
	time.AfterFunc(max(r.At.Sub(s.clock()), 0), func() { s.queueResumeAtOnce(workDir) })
}
