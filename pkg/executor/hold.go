package executor

// hold.go keeps a run on the executor that has its work (Task 57).
//
// Failover answers "this executor is gone, who can carry on?". For a run whose
// tree was fetched from somewhere, or whose branch the hub sent, any executor
// can: it fetches the tree again. For a run in a working copy that is its
// executor's (Workspace.OnlyOnExecutor) nobody can. The hub sends such a run no
// source, because there is none to send: what the project is, apart from its
// plan, is a directory on that one device. Moved to another executor, the run
// started over in an empty one, from the plan as the hub had it before the run —
// for a project whose run had planned its own tasks, no plan at all — and the
// project had two working copies that knew nothing of each other. Not moved, but
// given up all the same, it left the project standing still, and the run on the
// device was killed the moment the device could be reached again, although in the
// commonest case, a link that was down, the run had never noticed.
//
// So such a session is not claimed when its executor becomes unreachable. It
// waits. What the executor says when it is back decides: its workload was
// running all along, and the hub follows it again from where it stopped
// hearing; or the device was rebooted, and its agent reports the run over with
// everything it had done, which the hub carries on from
// (pkg/ui/agent_restart.go).
//
// Not forever: a device that does not come back within HoldLimit is taken to be
// gone, and the run is given up as any other whose executor is — except that no
// replacement is looked for, then either.

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// DefaultHoldLimit is how long a run waits for the executor that has its working
// copy. Long, because giving up gains nothing: nobody else can do the run's
// work, and Stop ends the wait at any time. It is there for the device that is
// never coming back, so that its project says so in the end.
const DefaultHoldLimit = 24 * time.Hour

// ErrWorkingCopyOnExecutor reports that a session cannot be moved off its
// executor because its project's working copy is there and nowhere else.
var ErrWorkingCopyOnExecutor = errors.New("executor: the project's working copy is on this executor alone")

// HoldEvent describes a session that waits for its executor instead of being
// failed over, as the wait begins and as it ends.
type HoldEvent struct {
	Session Session
	// Executor is the executor waited for, and Since when it was found
	// unreachable — or, once Over, when it was found to answer again.
	Executor string
	Since    time.Time
	// Until is when the session is given up if the executor is not back.
	Until time.Time
	// Over reports that the executor answers again. Whether its workload is
	// still there is for the executor to say.
	Over bool
}

// HoldHandler is told of the sessions that wait. It is supplied by the control
// plane, which is what can say in the project why its run has gone quiet.
type HoldHandler func(ctx context.Context, ev HoldEvent)

// WithHoldHandler installs the callback for sessions that wait.
func WithHoldHandler(h HoldHandler) SupervisorOption {
	return func(sv *Supervisor) { sv.onHold = h }
}

// waitsForExecutor reports whether sess waits for its executor rather than
// being failed over. An executor pool's runner is waited for by nobody: it is
// started for one run, and what connects after it is another runner.
func (sv *Supervisor) waitsForExecutor(sess Session) bool {
	if !sess.Spec.Workspace.OnlyOnExecutor() {
		return false
	}
	ex, err := sv.registry.Get(sess.ExecutorID)
	return err != nil || !IsEphemeral(ex)
}

// ownView is what this supervisor has found of one executor with its own probes.
type ownView struct {
	probed   bool
	failures int // in a row
	// gone reports that it found the executor out of reach and acted on it:
	// failed its sessions over, or had them wait.
	gone bool
}

// noteProbe takes a probe into this supervisor's own view of an executor, h
// being its stored health after the probe and tr the transition that made, and
// reports whether the executor is gone as of this probe, or back.
//
// The stored record is not enough to tell by, because it is written by others
// too: by the hub before this one, and by a hub outside the cluster that shares
// the database and, holding no agent's connection, finds every device
// unreachable. An executor marked by somebody else is gone here once this
// supervisor's own probes have run out as well — until Task 57 it was gone for
// nobody then, since the record did not change any more, and the sessions on it
// stayed where they were. And one that this supervisor never missed is not back,
// whoever had marked it; except on its very first probe, when the mark may be
// from before this process.
func (sv *Supervisor) noteProbe(h Health, failed bool, tr *Transition) (gone, back bool) {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	v := sv.seen[h.ExecutorID]
	first := !v.probed
	v.probed = true
	if failed {
		v.failures++
		if gone = !v.gone && h.State == NodeUnreachable && (tr != nil || v.failures >= sv.cfg.Policy.UnreachableAfter); gone {
			v.gone = true
		}
	} else {
		back = v.gone || (first && tr != nil && tr.From == NodeUnreachable)
		v.failures, v.gone = 0, false
	}
	sv.seen[h.ExecutorID] = v
	return gone, back
}

// lossOf describes the loss of an unreachable executor for the sessions it held.
func lossOf(h Health) Transition {
	return Transition{ExecutorID: h.ExecutorID, From: NodeUnreachable, To: NodeUnreachable, At: h.StateChangedAt, Reason: h.Reason}
}

// noteHold tells the control plane about the sessions that wait for the executor
// h describes: that they do, or that it is back.
func (sv *Supervisor) noteHold(ctx context.Context, h Health, over bool) {
	if sv.sessions == nil || sv.onHold == nil {
		return
	}
	if !over && !h.StateChangedAt.After(sv.started) {
		// The process before this one said so.
		return
	}
	sessions, err := sv.sessions.RunningSessions(h.ExecutorID)
	if err != nil {
		fmt.Printf("executor: list the sessions waiting for %s: %v\n", h.ExecutorID, err)
		return
	}
	for _, sess := range sessions {
		if sv.waitsForExecutor(sess) {
			sv.onHold(ctx, HoldEvent{Session: sess, Executor: h.ExecutorID, Since: h.StateChangedAt,
				Until: h.StateChangedAt.Add(sv.cfg.HoldLimit), Over: over})
		}
	}
}

// giveUpHeld fails over the sessions that have waited HoldLimit for an executor
// that is still unreachable. Called on every failed probe of one, which backoff
// spaces minutes apart.
func (sv *Supervisor) giveUpHeld(ctx context.Context, h Health, now time.Time) {
	if sv.sessions == nil || h.StateChangedAt.IsZero() || now.Sub(h.StateChangedAt) < sv.cfg.HoldLimit {
		return
	}
	sessions, err := sv.sessions.RunningSessions(h.ExecutorID)
	if err != nil {
		fmt.Printf("executor: list the sessions waiting for %s: %v\n", h.ExecutorID, err)
		return
	}
	for _, sess := range sessions {
		if sv.waitsForExecutor(sess) {
			sv.failOverSession(ctx, lossOf(h), sess)
		}
	}
}
