package remote_test

// What a run on a device last said of its project outlives the hub process it
// said it to (Task 57).
//
// On 2026-12-25 a hub was restarted for its nightly build with a run nine hours
// old in flight on a device. It adopted the run and knew nothing the run had
// done, because the reports were in the memory of the process that had gone;
// the device had nothing new to say; and when the run was killed there was
// nothing to merge, so seven finished tasks were gone from the project. As in
// rehydrate_test.go the restart is simulated the only honest way: the executor
// is thrown away and a new one built from nothing but the store.

import (
	"context"
	"errors"
	"testing"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
)

func TestARunsLastReportSurvivesAHubRestart(t *testing.T) {
	store := executor.NewMemoryHandleStore()
	before := newStoredExecutor(t, store)
	p, _ := connect(t, before, remote.AgentRecord{AgentID: "agent-1"}, defaultHello(), nil)
	handle := startedHandle(t, before, p, seededSpec())
	doc, _ := fakeBundle(400)
	sendProgress(t, p, handle, doc, true)
	barrier(t, p, handle)

	// The hub restarts. Nothing changes on the device, so it says nothing.
	after := newStoredExecutor(t, store)
	got, err := after.InterimProjectResult(handle)
	if err != nil || len(got.Data) != len(doc) || !got.Interim {
		t.Fatalf("after the restart the hub holds %d bytes (interim %v), %v; want the run's last report (%d)",
			len(got.Data), got.Interim, err, len(doc))
	}

	// The agent comes back without the workload: it was restarted too.
	p2, _ := connect(t, after, remote.AgentRecord{AgentID: "agent-1"}, defaultHello(), nil)
	barrier(t, p2)
	st, err := after.Status(context.Background(), handle)
	if err != nil || st.State != executor.StateFailed || st.Outcome != executor.OutcomeAgentRestarted {
		t.Fatalf("status = %+v, %v; want failed, because its agent restarted", st, err)
	}

	collected, err := after.ProjectResult(handle)
	if err != nil || len(collected.Data) != len(doc) || !collected.Interim {
		t.Fatalf("collected %d bytes (interim %v), %v; want the last report (%d)",
			len(collected.Data), collected.Interim, err, len(doc))
	}
	// Once, on every process: merging it twice would add its tasks twice.
	if _, err := after.ProjectResult(handle); !errors.Is(err, executor.ErrProjectResultUnavailable) {
		t.Errorf("second collection = %v, want ErrProjectResultUnavailable", err)
	}
	if _, err := newStoredExecutor(t, store).ProjectResult(handle); err == nil {
		t.Error("a hub process started afterwards could collect the report again")
	}
}

// The outcome is as exposed as the reports before it, for the moment between
// its arrival and its merge: the agent has delivered it and forgets the run.
func TestARunsOutcomeSurvivesAHubThatDiesBeforeMergingIt(t *testing.T) {
	store := executor.NewMemoryHandleStore()
	before := newStoredExecutor(t, store)
	p, _ := connect(t, before, remote.AgentRecord{AgentID: "agent-1"}, defaultHello(), nil)
	handle := startedHandle(t, before, p, seededSpec())
	progress, _ := fakeBundle(300)
	sendProgress(t, p, handle, progress, true)
	outcome, _ := fakeBundle(600)
	sendProgress(t, p, handle, outcome, false)
	// A ticker that raced it must not overwrite the stored outcome either.
	sendProgress(t, p, handle, progress, true)
	finish(t, p, handle, 0)
	barrier(t, p)
	if rows, _ := store.ListHandles("agent-1"); len(rows) != 0 {
		t.Fatalf("a finished workload left %d handle rows", len(rows))
	}

	// The hub dies here, its merge not done; the next process has no handle.
	after := newStoredExecutor(t, store)
	got, err := after.ProjectResult(handle)
	if err != nil {
		t.Fatalf("ProjectResult after the restart: %v — the run's outcome was lost", err)
	}
	if got.Interim || len(got.Data) != len(outcome) {
		t.Errorf("collected %d bytes (interim %v), want the outcome (%d)", len(got.Data), got.Interim, len(outcome))
	}
	if got.Redact == nil {
		t.Error("the document came without anything to scrub it with, and the merge calls it")
	}
	if _, err := after.ProjectResult(handle); err == nil {
		t.Error("the outcome could be collected twice")
	}
}

func TestReportsNobodyMayMergeAreNotKept(t *testing.T) {
	kept := func(store executor.HandleReportStore, handle string) bool {
		_, ok, _ := store.HandleReportFor("agent-1", handle)
		return ok
	}
	doc, _ := fakeBundle(300)

	t.Run("a helper's", func(t *testing.T) {
		store := executor.NewMemoryHandleStore()
		ex := newStoredExecutor(t, store)
		p, _ := connect(t, ex, remote.AgentRecord{AgentID: "agent-1"}, defaultHello(), nil)
		spec := seededSpec()
		spec.Labels = map[string]string{executor.LabelWorkload: executor.WorkloadHelper}
		handle := startedHandle(t, ex, p, spec)
		sendProgress(t, p, handle, doc, true)
		barrier(t, p, handle)
		if kept(store, handle) {
			t.Error("what a helper changed was stored, and nothing will ever collect it")
		}
		// Nor by the process that adopts it.
		again := newStoredExecutor(t, store)
		if _, err := again.InterimProjectResult(handle); err == nil {
			t.Error("the adopted helper has a report")
		}
	})
	t.Run("an abandoned run's", func(t *testing.T) {
		store := executor.NewMemoryHandleStore()
		ex := newStoredExecutor(t, store)
		p, sess := connect(t, ex, remote.AgentRecord{AgentID: "agent-1"}, defaultHello(), nil)
		handle := startedHandle(t, ex, p, seededSpec())
		sendProgress(t, p, handle, doc, true)
		barrier(t, p, handle)
		_ = sess.Close()
		_ = ex.Abandon(context.Background(), handle, "failed over")
		if kept(store, handle) {
			t.Error("the report of a run that moved elsewhere is still there to be merged behind its replacement")
		}
	})
}
