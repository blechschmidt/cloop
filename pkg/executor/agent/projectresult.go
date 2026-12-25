package agent

// projectresult.go sends a seeded run's changes back to the control plane
// (Task 20339) — the return half of the project seed.
//
// The hub sends the project with the start frame because this device cannot
// read the hub's database. For the same reason the hub cannot read this
// device's: once `cloop run` has recorded its outcomes in the workspace and
// exited, nothing but this frame carries them to the database the dashboard
// renders. Before it existed a remote run could finish its task and the
// dashboard would still show the task pending, and the next start ran it again.
//
// # Ordering
//
// The same slot as the write-back, for the same reasons: after the harness has
// exited, because the database is only final then, and before the terminal
// status, because that frame closes the hub's log stream and the hub settles
// the run — merges its result — the moment the stream closes.
//
// # Placement
//
// A seeded workload is also told where it is running. The orchestrator stamps
// every task it starts with the executor it finds in .cloop/sandbox-run.json —
// a record the hub writes into the project directory, which is a directory this
// device cannot see. Without a copy here the run concluded it was a bare local
// process and said so on every task ("executor local, isolation none"), which
// is precisely the claim the dashboard exists to flag as host execution. The
// hub does not believe the device's account either way — it stamps its own
// dispatch record when it merges — but the run's own journal and notes should
// not be wrong.

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/artifact"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/projectseed"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// maxProjectResultErrLen bounds the reason sent when there is no result. The
// hub refuses a longer one as a protocol error, which would lose the reason
// altogether.
const maxProjectResultErrLen = 2000

// recordSeed remembers the project this workload was started with.
func (w *workload) recordSeed(seed []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seed = seed
}

// projectReturn reports what returnProjectState needs, and whether there is
// anything left to do.
func (w *workload) projectReturn() (seed []byte, dir string, cached *remote.ProjectResultPayload, pending bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.seed) == 0 || w.projectReturned || !w.finished {
		return nil, "", nil, false
	}
	return w.seed, w.workDir, w.projectResult, true
}

func (w *workload) cacheProjectResult(p remote.ProjectResultPayload) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.projectResult = &p
}

func (w *workload) markProjectReturned() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.projectReturned = true
	// The seed and the reading are only needed until delivery; a finished
	// workload is retained until its status goes out, and these are the two
	// largest things it holds.
	w.seed = nil
	w.projectResult = nil
}

// recordPlacement writes the device's own placement record into a seeded
// workspace, so the run attributes its tasks to this executor. See the package
// comment above. Best-effort: a missing record costs the run's notes their
// accuracy, not the run.
func (a *Agent) recordPlacement(wl *workload, dir string, spec executor.Spec) {
	rec := artifact.SandboxRecord{
		ExecutorID:   a.AgentID(),
		ExecutorKind: executor.KindRemoteAgent,
		Isolation:    string(executor.IsolationRemote),
		RunID:        strings.TrimSpace(spec.Labels[executor.LabelRunID]),
		StartedAt:    a.cfg.now(),
	}
	if _, err := artifact.WriteSandboxRun(dir, rec); err != nil {
		a.cfg.logf("workload %s: could not record where it runs (%v); its tasks will be "+
			"attributed as local on this device's side", wl.handleID, err)
	}
}

// returnProjectState reads back what a finished, seeded run changed and sends it
// to the control plane. It never returns an error: a result that cannot be read
// is reported *as* the result, carrying the reason, because the hub's journal
// is where an operator will look for why the dashboard did not update.
func (a *Agent) returnProjectState(ctx context.Context, wl *workload, sess *deviceSession) {
	defer func() {
		if r := recover(); r != nil {
			a.cfg.logf("panic returning the project state of %s: %v", wl.handleID, r)
		}
	}()

	wl.returning.Lock()
	defer wl.returning.Unlock()
	seed, dir, cached, pending := wl.projectReturn()
	if !pending || sess == nil {
		return
	}
	if !remote.SupportsProjectResult(sess.version) {
		// A hub below v13 has no handler for the frame and would answer it
		// with a protocol error — and, predating the merge, would have nothing
		// to do with a result anyway. Nothing is lost by not sending, and
		// marking it done keeps a reconnect from trying again.
		wl.markProjectReturned()
		return
	}

	payload := cached
	if payload == nil {
		started := a.cfg.now()
		scrub := wl.redactor().String
		if wl.recovered {
			// What the run was leased went with the agent that leased it (Task
			// 57). The hub, which issued it, scrubs what it is sent; what this
			// device can still do is find what looks like a credential.
			scrub = redact.Scrub
		}
		p := remote.ProjectResultPayload{}
		data, err := projectseed.Harvest(dir, seed, scrub)
		if err != nil {
			reason := scrub(err.Error())
			if len(reason) > maxProjectResultErrLen {
				reason = reason[:maxProjectResultErrLen]
			}
			p.Err = reason
			a.cfg.logf("workload %s: could not read the run's changes back: %s", wl.handleID, reason)
		} else {
			p.Data = data
			a.cfg.logf("workload %s: read the run's changes back in %s (%d bytes)",
				wl.handleID, a.cfg.now().Sub(started).Round(time.Millisecond), len(data))
		}
		wl.cacheProjectResult(p)
		payload = &p
	}

	frame, err := sess.frame(remote.TypeProjectResult, "", wl.handleID, *payload)
	if err != nil {
		a.cfg.logf("workload %s: encode the project result: %v", wl.handleID, err)
		return
	}
	// Serialised with the output flusher, like every other frame for this
	// handle: the hub settles the run when its status arrives, and this frame
	// must not overtake the output that precedes it.
	wl.sendMu.Lock()
	err = sess.write(ctx, frame)
	wl.sendMu.Unlock()
	if err != nil {
		a.cfg.logf("workload %s: send the project result: %v; it will be re-sent after the next reconnect",
			wl.handleID, err)
		return
	}
	wl.markProjectReturned()
}

// ── progress reports ────────────────────────────────────────────────────────
//
// Everything above carries a *finished* run's project state. A seeded run also
// reports the plan while it is still running (Task 50), and that is what the
// rest of this file is.
//
// The reason is the half of the return nothing covered. A run on a device
// records its plan in its own copy of the project, and until the run settled
// nothing carried the plan home — so a project whose tasks the run plans
// itself (pm mode, auto-evolve) showed the operator an empty plan for the
// whole run, however long it was, and a run whose executor was lost before it
// settled took the plan with it: twelve tasks planned and one finished on the
// device, nothing on the hub, and the next start planned them all again.
//
// What goes out is the plan and nothing else (projectseed.HarvestProgress):
// no journal, no steps, no spend rows, no attachments. A report is produced
// every interimProjectReportEvery for as long as the workload lives and is
// superseded by the next one, so it has to be cheap to make and cheap to
// hold, and everything left out is reported in full by the run's own outcome.
//
// It is read from a database the harness is still writing. That is the
// concurrency model cloop is built on — WAL plus a busy timeout, the same way
// two dashboards read one project — and a reading that loses a race sees the
// plan a moment ago rather than a corrupt one.

// interimProjectReportEvery is how often a running seeded workload reports its
// plan. Tasks take minutes; a report every quarter-minute keeps the dashboard
// close enough to the device without reading its database in a loop. A var so
// tests do not have to wait for it.
var interimProjectReportEvery = 15 * time.Second

// projectProgress reports what reportProjectProgress needs, and whether there
// is anything worth reading: a seeded workload that is still running and has
// not already sent its outcome.
func (w *workload) projectProgress() (seed []byte, dir string, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.seed) == 0 || w.projectReturned || w.finished {
		return nil, "", false
	}
	return w.seed, w.workDir, true
}

// sentProgress records the digest of the report about to be sent on sess and
// reports whether that connection has not had it yet. An unchanged plan is not
// sent again: a run spends minutes per task, and re-sending the same document
// would make the hub hold and decode it for nothing.
//
// Unchanged since when is a question about the connection, not about the run
// (Task 57). The digest used to be the run's alone, so a plan reported once was
// reported for good: a hub that restarted took the run over with no idea what it
// had done, and this device kept quiet until the plan next changed — an hour and
// a half on the night that mattered, and then the run was killed. A report
// written into a link that had already died is lost the same way, and looks sent.
// Every connection is told once, whatever the one before it was told.
func (w *workload) sentProgress(sess *deviceSession, sum [sha256.Size]byte) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.progressTo == sess && w.progressSum == sum {
		return false
	}
	w.progressTo, w.progressSum = sess, sum
	return true
}

// forgetProgress clears the digest of the last report, so the same plan is
// offered again: a report that could not be sent was not received.
func (w *workload) forgetProgress() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.progressTo, w.progressSum = nil, [sha256.Size]byte{}
}

// followProjectProgress reports wl's plan to the control plane every
// interimProjectReportEvery until the returned function is called.
//
// Started when the workload's output stream is opened and stopped before its
// outcome is read back, so a progress report can never race the document that
// supersedes it. A workload with no seed, or a hub too old for the frame,
// starts nothing.
func (a *Agent) followProjectProgress(wl *workload) func() {
	if _, _, ok := wl.projectProgress(); !ok {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				a.cfg.logf("panic reporting the progress of %s: %v", wl.handleID, r)
			}
		}()
		t := time.NewTicker(interimProjectReportEvery)
		defer t.Stop()
		// A device whose project cannot be read fails every tick for the
		// length of the run — a newer cloop in the harness image wrote the
		// database, the workload removed it — so the reason is logged once
		// per run of failures rather than once per tick. The run's own
		// outcome carries it to the hub's journal, which is where an operator
		// looks for why the dashboard did not move.
		failures := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := a.reportProjectProgress(ctx, wl); err != nil {
					failures++
					if failures == 1 {
						a.cfg.logf("workload %s: could not read the run's plan while it runs: %v",
							wl.handleID, err)
					}
					continue
				}
				failures = 0
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// reportProjectProgress sends one progress report, if there is one to send,
// and returns why it could not be read.
//
// Nothing here is fatal to the run: a report is for the dashboard, the next
// one is seconds away, and the run's outcome does not depend on any of them
// arriving. A link that drops takes the reports with it until it is back, and
// the hub's own view falls back to what it last received.
func (a *Agent) reportProjectProgress(ctx context.Context, wl *workload) error {
	seed, dir, ok := wl.projectProgress()
	if !ok {
		return nil
	}
	sess := a.currentSession()
	if sess == nil || !remote.SupportsInterimProjectResult(sess.version) {
		return nil
	}
	data, err := projectseed.HarvestProgress(dir, seed, wl.redactor().String)
	if err != nil {
		return err
	}
	if len(data) == 0 || !wl.sentProgress(sess, sha256.Sum256(data)) {
		return nil
	}
	frame, err := sess.frame(remote.TypeProjectResult, "", wl.handleID,
		remote.ProjectResultPayload{Data: data, Interim: true})
	if err != nil {
		return err
	}
	// Serialised with the output flusher like every other frame for this
	// handle, so a report cannot land between a chunk and its successor.
	wl.sendMu.Lock()
	err = sess.write(ctx, frame)
	wl.sendMu.Unlock()
	if err != nil && ctx.Err() == nil {
		// The next report is the next tick's; this one is not re-sent, so the
		// digest is cleared and the same plan is offered again.
		wl.forgetProgress()
		return err
	}
	return nil
}
