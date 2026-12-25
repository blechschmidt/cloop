package remote

// projectresult.go holds what a device sent back of a seeded run until the hub
// collects it (Task 20339).
//
// This layer does not parse the document. It is the transport: it bounds the
// frame, keeps the bytes on the handle they belong to, and hands them — with
// the handle's redaction set — to whoever settles the run. What the hub accepts
// from the document is pkg/executor/projectseed's decision, made with the hub's
// own copy of the project in hand, which this package never has.
//
// # Kept beyond this process
//
// What a run reported is also written to the handle store (Task 57), and read
// back when a process adopts the run. Until then the hub's knowledge of a run
// on a device was only as old as the hub process: one restarted for its nightly
// build came back following a run nine hours old and knowing nothing it had
// done, and when the run was killed before its plan changed again there was
// nothing to merge. An outcome is written too, because between its arrival and
// its merge a hub that dies takes it along: the agent has been told nothing
// went wrong, and forgets the run.
//
// The stored copy goes when the document is collected, in ProjectResult, and
// when it must not be: a handle abandoned to a failover, or an executor revoked
// or deregistered. It does not go when this process lets go of its own copy for
// want of a consumer (releaseUncollected), or evicts a finished handle: that is
// about this process's memory, and the run may be another member's to settle.

import (
	"fmt"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// projectResultState is a device's report for one handle.
type projectResultState struct {
	data []byte
	err  string
	// interim marks a report the device sent while the run was still going
	// (Task 50). The newest one stands in for the outcome if the run never
	// sends one, and the outcome replaces it for good.
	interim bool
}

// applyProjectResult records a project_result frame on its handle.
//
// A second frame for the same handle replaces the first rather than being
// refused: the agent re-reads and re-sends after a reconnect, and the later
// reading of the same finished workload's directory is the better one. The
// same rule carries the progress reports a running seeded run sends (Task
// 50) — each replaces the last — with one exception in the other direction:
// a progress report never replaces the run's outcome. The outcome
// is read from a workspace whose harness has exited, a progress report from
// one still being written, and after the outcome has arrived the only thing a
// late progress report could do is stale what the hub is about to merge.
//
// The document is held until the hub collects it, so it is counted against the
// executor's ResultBudget like a bundle (Task 20399). One the budget cannot
// hold is not kept. A replacement that does not fit leaves the earlier reading
// in place, still counted — it is as true as it was a moment ago — and a first
// document that does not fit leaves the reason instead, so the run's journal
// names the limit rather than reporting a run that sent nothing back.
func (e *Executor) applyProjectResult(handleID string, p ProjectResultPayload) error {
	hs, err := e.lookup(handleID)
	if err != nil {
		return err
	}
	// Held from here to the store's answer, so that two reports of one run are
	// stored in the order they were kept: a progress report must not overwrite
	// the outcome that followed it. A lock of its own, not the handle's, which
	// every reader of the run's status takes and a busy database must not hold
	// up.
	hs.reportMu.Lock()
	defer hs.reportMu.Unlock()
	kept, err := e.keepProjectResult(hs, handleID, p)
	if err != nil || kept == nil || hs.returns.helper {
		return err
	}
	executor.RecordHandleReport(e.handleStore(), executor.HandleReport{
		HandleID:   handleID,
		ExecutorID: e.id,
		Data:       kept.data,
		Interim:    kept.interim,
		Err:        kept.err,
		ReceivedAt: e.opts.now(),
	})
	return nil
}

// keepProjectResult is applyProjectResult's bookkeeping in memory: it returns
// what it kept, or nil for a report that was rightly ignored.
func (e *Executor) keepProjectResult(hs *handleState, handleID string, p ProjectResultPayload) (*projectResultState, error) {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	if hs.closed {
		// The terminal status has already closed the stream, which means the
		// run has been — or is being — settled without this. Accepting it now
		// would hold bytes nobody will collect; saying so tells a device that
		// is out of order that it is.
		refuseFrame(hubmetrics.WriteBackRefusedLate)
		return nil, fmt.Errorf("%w: handle %s already reported its final status", ErrProtocol, handleID)
	}
	if !hs.returns.acceptsProjectResult() {
		// The run was dispatched without a project seed, so the device was
		// given no project to read back. A document anyway is bytes nothing
		// would ever collect.
		refuseFrame(hubmetrics.WriteBackRefusedNotRequested)
		return nil, fmt.Errorf("%w: handle %s was dispatched with no project seed, so it has no project "+
			"state to return", ErrProtocol, handleID)
	}
	if p.Interim && hs.projectResult != nil && !hs.projectResult.interim {
		// The run's outcome is already here; see the note above. Not an
		// error: an agent whose progress ticker raced the final report did
		// nothing wrong, and answering a protocol error would make it log one.
		return nil, nil
	}
	var held int64
	if hs.projectResult != nil {
		held = int64(len(hs.projectResult.data))
	}
	if refused := e.budget.swap(e.id, held, int64(len(p.Data))); refused != nil {
		refuseFrame(refused.metricReason())
		reason := refused.reason("the run's project state", e.id)
		if hs.projectResult == nil && !p.Interim {
			hs.projectResult = &projectResultState{err: "the hub refused to hold it: " + reason}
		}
		return nil, fmt.Errorf("%w: %s", ErrWriteBackBudget, reason)
	}
	pr := &projectResultState{
		data:    append([]byte(nil), p.Data...),
		err:     p.Err,
		interim: p.Interim,
	}
	hs.projectResult = pr
	return pr, nil
}

// restoreReport gives an adopted handle what its run last reported to the
// process that followed it before (Task 57), so the dashboard goes on showing
// the plan and a run that ends without another word still has one to merge. A
// document this process has no budget to hold stays in the store, where
// ProjectResult finds it.
func (e *Executor) restoreReport(hs *handleState) {
	if hs == nil || !hs.returns.acceptsProjectResult() || hs.returns.helper {
		return
	}
	rep, ok := executor.LoadHandleReport(e.handleStore(), e.id, hs.id)
	if !ok {
		return
	}
	hs.mu.Lock()
	defer hs.mu.Unlock()
	if hs.projectResult != nil {
		// The device was quicker: what it said since is newer.
		return
	}
	if refused := e.budget.reserve(e.id, int64(len(rep.Data))); refused != nil {
		return
	}
	hs.projectResult = &projectResultState{data: rep.Data, err: rep.Err, interim: rep.Interim}
}

// storedReport takes a run's report out of the store, for a handle this process
// holds none for: one it does not know, because the run ended — which forgets
// the handle's row — in the moment before the process following it died.
func (e *Executor) storedReport(handleID string) (*projectResultState, bool) {
	store := e.handleStore()
	rep, ok := executor.LoadHandleReport(store, e.id, handleID)
	if !ok {
		return nil, false
	}
	executor.ForgetHandleReport(store, e.id, handleID)
	return &projectResultState{data: rep.Data, err: rep.Err, interim: rep.Interim}, true
}

// ProjectResult implements executor.ProjectResultFetcher.
//
// Released once: the bytes go to the caller and are dropped here and in the
// handle store, because a second merge of the same run would book its spend
// twice — and add every task it created a second time. That is why the stored
// copy goes before the merge rather than after it: a hub that dies in between
// loses one report, and one that merged it again would leave a plan somebody
// has to take apart by hand.
func (e *Executor) ProjectResult(handleID string) (executor.ProjectResult, error) {
	hs, err := e.lookup(handleID)
	if err != nil {
		// A run that ended just before the hub process following it did
		// (Task 57): its handle is forgotten, and what it returned is not.
		if pr, ok := e.storedReport(handleID); ok {
			// Nothing here knows any more what the run was leased. The device
			// scrubbed the document with exactly that before it was sent; what
			// can still be done is to look for what looks like a credential.
			return executor.ProjectResult{Data: pr.data, Err: pr.err, Interim: pr.interim, Redact: redact.Scrub}, nil
		}
		return executor.ProjectResult{}, err
	}
	hs.reportMu.Lock()
	defer hs.reportMu.Unlock()
	hs.mu.Lock()
	pr := hs.projectResult
	hs.projectResult = nil
	hs.mu.Unlock()
	if pr == nil {
		if stored, ok := e.storedReport(handleID); ok {
			return executor.ProjectResult{Data: stored.data, Err: stored.err, Interim: stored.interim,
				Redact: hs.bus.Redactor().String}, nil
		}
		return executor.ProjectResult{}, fmt.Errorf("%w: handle %s on agent %s",
			executor.ErrProjectResultUnavailable, handleID, e.id)
	}
	// Given back as the bytes leave: from here they are the caller's.
	e.budget.release(e.id, int64(len(pr.data)))
	executor.ForgetHandleReport(e.handleStore(), e.id, handleID)
	// The set the hub installed on this handle's log bus from the Spec it
	// dispatched — the same one that scrubs the live log. A rehydrated handle
	// has none (the Spec's secrets are not persisted), and scrubs nothing,
	// which is no worse than its log.
	redactor := hs.bus.Redactor()
	return executor.ProjectResult{
		Data:    pr.data,
		Err:     pr.err,
		Redact:  redactor.String,
		Interim: pr.interim,
	}, nil
}

// InterimProjectResult implements executor.InterimProjectResultFetcher.
//
// The document stays where it is: this is read on the dashboard's path, once
// per render of the project, and the run it describes has not ended. Only
// ProjectResult releases it, and only once.
func (e *Executor) InterimProjectResult(handleID string) (executor.ProjectResult, error) {
	hs, err := e.lookup(handleID)
	if err != nil {
		return executor.ProjectResult{}, err
	}
	hs.mu.Lock()
	pr := hs.projectResult
	hs.mu.Unlock()
	if pr == nil || len(pr.data) == 0 {
		return executor.ProjectResult{}, fmt.Errorf("%w: handle %s on agent %s",
			executor.ErrProjectResultUnavailable, handleID, e.id)
	}
	redactor := hs.bus.Redactor()
	return executor.ProjectResult{
		// Not copied: every caller reads it and hands it to a decoder.
		Data:    pr.data,
		Redact:  redactor.String,
		Interim: pr.interim,
	}, nil
}

var (
	_ executor.ProjectResultFetcher        = (*Executor)(nil)
	_ executor.InterimProjectResultFetcher = (*Executor)(nil)
)
