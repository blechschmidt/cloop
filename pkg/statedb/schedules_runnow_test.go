package statedb_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// A schedule acts for its owner, so a change that makes it fire — an edit, an
// enabling — is its owner's to make, or takes it over (Task 20546). Disabling
// and deleting act for nobody.
func TestAChangeThatMakesAScheduleFireIsItsOwners(t *testing.T) {
	f := newSchedFixture(t)
	now := at("2026-12-12T09:30:00Z")
	s := f.create(t, projA, scheduleSpec("Scan", "0 9 * * 1"), now)
	bob := statedb.ScheduleChange{Actor: "bob@example.com", Owner: "bob@example.com", ProjectDB: f.pdb, Now: now}

	spec := s.Spec
	spec.Template.Title = "Scan everything"
	_, err := f.cp.UpdateSchedule(projA, s.ID, spec, bob)
	var owned *statedb.ScheduleOwnedError
	if !errors.Is(err, statedb.ErrScheduleOwned) || !errors.As(err, &owned) || owned.Owner != "alice@example.com" ||
		statedb.HTTPStatus(err) != http.StatusConflict {
		t.Fatalf("bob's edit of alice's schedule = %v, want ErrScheduleOwned naming alice", err)
	}
	if got, _ := f.cp.Schedule(projA, s.ID); got.Template.Title != s.Template.Title || got.Owner != "alice@example.com" {
		t.Fatalf("the refused edit changed the schedule: %+v", got)
	}
	// Her own edit needs nothing more, whatever the case of her address.
	alice := statedb.ScheduleChange{Actor: "alice@example.com", Owner: "Alice@Example.com", ProjectDB: f.pdb, Now: now}
	if _, err := f.cp.UpdateSchedule(projA, s.ID, spec, alice); err != nil {
		t.Fatalf("alice's own edit: %v", err)
	}
	// Disabling acts for nobody: bob may.
	if got, err := f.cp.SetScheduleEnabled(projA, s.ID, false, bob); err != nil || got.Enabled || got.Owner != "alice@example.com" {
		t.Fatalf("bob disabling alice's schedule = %+v, %v", got, err)
	}
	// Enabling makes it fire again, for its owner: bob takes it over to.
	if _, err := f.cp.SetScheduleEnabled(projA, s.ID, true, bob); !errors.Is(err, statedb.ErrScheduleOwned) {
		t.Fatalf("bob enabling alice's schedule = %v", err)
	}
	take := bob
	take.TakeOver = true
	got, err := f.cp.SetScheduleEnabled(projA, s.ID, true, take)
	if err != nil || !got.Enabled || got.Owner != "bob@example.com" || got.NextRunAt.IsZero() {
		t.Fatalf("bob taking it over by enabling it = %+v, %v", got, err)
	}
	rows := auditRows(t, f.cp, auditaction.ActionScheduleUpdate)
	last := rows[len(rows)-1]
	if last["owner"] != "bob@example.com" || !strings.Contains(strings.Join(anyStrings(last["changed"]), ","), "owner") {
		t.Errorf("the takeover's audit row = %v, want the new owner and owner among changed", last)
	}
	// Now alice is the one who would have to take it over.
	if _, err := f.cp.UpdateSchedule(projA, s.ID, spec, alice); !errors.Is(err, statedb.ErrScheduleOwned) {
		t.Fatalf("alice's edit of bob's schedule = %v", err)
	}
	// An edit that takes it over.
	alice.TakeOver = true
	if got, err := f.cp.UpdateSchedule(projA, s.ID, spec, alice); err != nil || !strings.EqualFold(got.Owner, "alice@example.com") {
		t.Fatalf("alice taking it back = %+v, %v", got, err)
	}
	// No owner in the change — the CLI on the hub's own files — changes
	// whatever it is asked to, for the owner the schedule has.
	if got, err := f.cp.UpdateSchedule(projA, s.ID, spec, statedb.ScheduleChange{Actor: "operator", ProjectDB: f.pdb}); err != nil ||
		!strings.EqualFold(got.Owner, "alice@example.com") {
		t.Fatalf("an operator's edit = %+v, %v", got, err)
	}
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// Run now: a firing out of turn creates the schedule's task now, leaves its
// next firing where it was, acts for whoever asked, and still keeps to the
// overlap policy.
func TestFireNow(t *testing.T) {
	f := newSchedFixture(t)
	created := at("2026-12-12T09:30:00Z")
	s := f.create(t, projA, scheduleSpec("Scan", "0 9 * * 1"), created)
	// Disabled, so nothing but the firing out of turn could fire it.
	s, err := f.cp.SetScheduleEnabled(projA, s.ID, false, statedb.ScheduleChange{Actor: "alice@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	now := at("2026-12-12T10:00:00Z") // on a whole minute
	claim, err := f.cp.FireNow(projA, s.ID, schedule.Instances{}, statedb.RunNowOptions{
		Now: now, ClaimedBy: "hub-a", RequestedBy: "bob@example.com", Actor: "bob@example.com", DecideRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if claim.Outcome != statedb.FiringPending || claim.Owner != "bob@example.com" || claim.RequestedBy != "bob@example.com" ||
		claim.Run != string(schedule.RunDue) || claim.Template == nil {
		t.Fatalf("claim = %+v", claim)
	}
	// Never a whole minute, where scheduled firings fall.
	if !claim.FireAt.After(now) || claim.FireAt.Sub(now) != time.Microsecond {
		t.Errorf("fire_at = %s, want a microsecond past the whole minute %s", claim.FireAt, now)
	}
	done, err := statedb.FinishFiring(f.cp, f.pdb, claim, "bob@example.com")
	if err != nil || !done.Recorded || done.Task == nil || done.Task.ScheduleID != s.ID {
		t.Fatalf("FinishFiring = %+v, %v", done, err)
	}
	after, _ := f.cp.Schedule(projA, s.ID)
	if after.Enabled || !after.NextRunAt.IsZero() || after.LastInstanceTaskID != done.TaskID {
		t.Errorf("the schedule after a firing out of turn = %+v", after)
	}
	// Its run acts for bob, on every read a later pass decides it from.
	und, err := f.cp.UndecidedRuns(now.Add(time.Minute), 0)
	if err != nil || len(und) != 1 || und[0].Owner != "bob@example.com" || und[0].RequestedBy != "bob@example.com" {
		t.Fatalf("undecided = %+v, %v", und, err)
	}
	ledger, _ := f.cp.ScheduleFirings(projA, s.ID, 0)
	if len(ledger) != 1 || ledger[0].RequestedBy != "bob@example.com" || ledger[0].Owner != "bob@example.com" {
		t.Fatalf("ledger = %+v", ledger)
	}
	rows := auditRows(t, f.cp, auditaction.ActionScheduleRun)
	if len(rows) != 1 || rows[0]["requested_by"] != "bob@example.com" || rows[0]["owner"] != "alice@example.com" {
		t.Fatalf("schedule.run rows = %v", rows)
	}

	// The overlap policy: the task is still pending, so a second one is
	// refused, and nothing recorded.
	inst, _ := f.pdb.ScheduleInstances(s.ID)
	_, err = f.cp.FireNow(projA, s.ID, inst, statedb.RunNowOptions{Now: now.Add(time.Second), RequestedBy: "bob@example.com"})
	if !errors.Is(err, statedb.ErrScheduleBusy) || statedb.HTTPStatus(err) != http.StatusConflict ||
		!strings.Contains(err.Error(), "still pending or running") {
		t.Fatalf("a second firing while the first's task waits = %v", err)
	}
	if ledger, _ := f.cp.ScheduleFirings(projA, s.ID, 0); len(ledger) != 1 {
		t.Fatalf("a refused firing was recorded: %+v", ledger)
	}
	// A deleted schedule, or another project's, does not fire.
	if _, err := f.cp.FireNow(projB, s.ID, schedule.Instances{}, statedb.RunNowOptions{RequestedBy: "bob@example.com"}); !errors.Is(err, statedb.ErrScheduleNotFound) {
		t.Fatalf("another project's schedule = %v", err)
	}
	if _, err := f.cp.FireNow(projA, s.ID, schedule.Instances{}, statedb.RunNowOptions{}); !errors.Is(err, schedule.ErrInvalid) {
		t.Fatalf("nobody asking = %v", err)
	}
	if _, err := f.cp.DeleteSchedule(projA, s.ID, statedb.ScheduleChange{Actor: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.cp.FireNow(projA, s.ID, schedule.Instances{}, statedb.RunNowOptions{RequestedBy: "bob@example.com"}); !errors.Is(err, statedb.ErrScheduleNotFound) {
		t.Fatalf("a deleted schedule = %v", err)
	}
}

// LastFirings names each live schedule's newest firing.
func TestLastFirings(t *testing.T) {
	f := newSchedFixture(t)
	a := f.create(t, projA, scheduleSpec("A", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	b := f.create(t, projA, scheduleSpec("B", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	f.create(t, projA, scheduleSpec("Never fired", "0 9 * * 1"), at("2026-12-12T09:30:00Z"))
	other := f.create(t, projB, scheduleSpec("Elsewhere", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	for _, s := range []statedb.Schedule{a, b, other} {
		if _, err := statedb.CreateInstance(f.cp, f.pdb, s.Project, s.ID, s.NextRunAt, statedb.ClaimOptions{Now: s.NextRunAt}); err != nil {
			t.Fatal(err)
		}
	}
	// A's next firing finds its first task pending: skipped.
	next, _ := f.cp.Schedule(projA, a.ID)
	if _, err := statedb.CreateInstance(f.cp, f.pdb, projA, a.ID, next.NextRunAt, statedb.ClaimOptions{Now: next.NextRunAt}); err != nil {
		t.Fatal(err)
	}
	last, err := f.cp.LastFirings(projA)
	if err != nil {
		t.Fatal(err)
	}
	if len(last) != 2 || last[a.ID].Outcome != string(schedule.OutcomeSkippedOverlap) ||
		!last[a.ID].FireAt.Equal(next.NextRunAt) || last[b.ID].Outcome != string(schedule.OutcomeCreated) ||
		last[b.ID].TaskID == 0 {
		t.Fatalf("last firings = %+v", last)
	}
	if _, ok := last[other.ID]; ok {
		t.Error("another project's schedule is among this one's")
	}
}

// A gate ahead of the task: each firing creates the gate and the task behind
// it, which depends on it; the gate is the firing's task; and finishing the
// firing twice creates neither twice.
func TestAGateBeforeTheTaskHoldsIt(t *testing.T) {
	f := newSchedFixture(t)
	spec := scheduleSpec("Deploy", "0 6 * * 4")
	spec.Template = schedule.Template{Title: "Deploy the latest update", Description: "Deploy it.", HumanGate: true,
		GateBefore: true, MaxMinutes: 45, Tags: []string{"deployment"}}
	s := f.create(t, projA, spec, at("2026-12-12T09:30:00Z"))
	if got, _ := f.cp.Schedule(projA, s.ID); !got.Template.HumanGate || !got.Template.GateBefore {
		t.Fatalf("stored template = %+v", got.Template)
	}
	fire, err := statedb.CreateInstance(f.cp, f.pdb, projA, s.ID, s.NextRunAt, statedb.ClaimOptions{Now: s.NextRunAt})
	if err != nil {
		t.Fatal(err)
	}
	tasks := scheduleTasks(t, f.pdb, s.ID)
	if len(tasks) != 2 {
		t.Fatalf("the firing created %d tasks, want the gate and the task", len(tasks))
	}
	gate, work := tasks[0], tasks[1]
	if gate.ID > work.ID {
		gate, work = work, gate
	}
	if !gate.IsHumanGate() || !gate.GateClosed() || fire.TaskID != gate.ID || !strings.Contains(gate.Title, "Deploy the latest update") ||
		!strings.Contains(gate.Description, "bypassing the gate alone lets the task run") {
		t.Fatalf("gate = %+v (firing's task %d)", gate, fire.TaskID)
	}
	if !work.IsWork() || work.Title != "Deploy the latest update" || work.MaxMinutes != 45 || work.Priority != gate.Priority ||
		len(work.DependsOn) != 1 || work.DependsOn[0] != gate.ID || work.FireAt == nil || !work.FireAt.Equal(s.NextRunAt) {
		t.Fatalf("task = %+v", work)
	}
	st, _ := f.pdb.LoadState()
	if ready := st.Plan.ReadyTasks(); len(ready) != 0 {
		t.Fatalf("ready behind a closed gate: %+v", ready)
	}
	inst, _ := f.pdb.ScheduleInstances(s.ID)
	if inst.Active != 2 || inst.Queued != 2 {
		t.Errorf("instances = %+v, want the gate and the task", inst)
	}
	// Approved, the task runs.
	pm.ApproveGate(gate, "alice", time.Now())
	if err := f.pdb.UpsertTask(gate); err != nil {
		t.Fatal(err)
	}
	st, _ = f.pdb.LoadState()
	if ready := st.Plan.ReadyTasks(); len(ready) != 1 || ready[0].ID != work.ID {
		t.Fatalf("ready after approval = %+v", ready)
	}
	// Idempotent: the claim finished again finds the gate.
	again := fire
	again.Outcome, again.Template = statedb.FiringPending, &spec.Template
	if t2, created, err := f.pdb.MaterializeInstance(again, "x"); err != nil || created || t2.ID != gate.ID {
		t.Fatalf("again = %+v, %v, %v", t2, created, err)
	}
	if n := len(scheduleTasks(t, f.pdb, s.ID)); n != 2 {
		t.Fatalf("%d tasks after finishing the firing twice", n)
	}
}

// Owner keys are compared as the hub normalizes them: an email in any case, a
// subject exactly (Task 20546).
func TestSameScheduleOwnerIsSecretbrokersNormalization(t *testing.T) {
	keys := []string{"alice@example.com", "Alice@Example.COM", "sub:AbC", "sub:abc", "SUB:AbC", " sub:AbC ", "local", "LOCAL"}
	for _, a := range keys {
		for _, b := range keys {
			want := secretbroker.NormalizeOwner(a) == secretbroker.NormalizeOwner(b)
			if got := statedb.SameScheduleOwner(a, b); got != want {
				t.Errorf("SameScheduleOwner(%q, %q) = %v, want %v", a, b, got, want)
			}
		}
	}
	if statedb.SameScheduleOwner("sub:AbC", "sub:abc") {
		t.Error("two subjects that differ only in case were taken for one person")
	}
}

// Two firings out of turn made side by side, each counting the schedule's
// unfinished tasks before the other's task exists, create one task: the
// second is refused as its task is to be created, and its ledger row says why
// (Task 20546). A claim still creating its task refuses a third at once.
func TestFiringsOutOfTurnKeepToTheOverlapPolicyWhenRacing(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 9 * * 1"), at("2026-12-12T09:30:00Z"))
	now := at("2026-12-12T10:00:00Z")
	opts := func(d time.Duration) statedb.RunNowOptions {
		return statedb.RunNowOptions{Now: now.Add(d), ClaimedBy: "hub-a", RequestedBy: "bob@example.com", DecideRun: true}
	}
	first, err := f.cp.FireNow(projA, s.ID, schedule.Instances{}, opts(0))
	if err != nil {
		t.Fatal(err)
	}
	// While the first is still creating its task, a second is refused.
	if _, err := f.cp.FireNow(projA, s.ID, schedule.Instances{}, opts(time.Second)); !errors.Is(err, statedb.ErrScheduleBusy) ||
		!strings.Contains(err.Error(), "still creating its task") {
		t.Fatalf("a firing while another creates its task = %v", err)
	}
	if _, err := statedb.FinishFiring(f.cp, f.pdb, first, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	// The second counted before the first's task existed: its claim goes
	// through, and its task is refused where it would be created.
	second, err := f.cp.FireNow(projA, s.ID, schedule.Instances{}, opts(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	done, err := statedb.FinishFiring(f.cp, f.pdb, second, "bob@example.com")
	if !errors.Is(err, statedb.ErrScheduleBusy) || done.Outcome != string(schedule.OutcomeSkippedOverlap) {
		t.Fatalf("the second firing = %+v, %v", done, err)
	}
	if n := len(scheduleTasks(t, f.pdb, s.ID)); n != 1 {
		t.Fatalf("%d tasks, want one", n)
	}
	ledger, _ := f.cp.ScheduleFirings(projA, s.ID, 0)
	if len(ledger) != 2 || ledger[0].Outcome != string(schedule.OutcomeSkippedOverlap) ||
		!strings.Contains(ledger[0].Reason, "still pending or running") || ledger[0].Run != "" {
		t.Fatalf("ledger = %+v", ledger)
	}
	if und, _ := f.cp.UndecidedRuns(now.Add(time.Hour), 0); len(und) != 1 || und[0].FireAt.Equal(second.FireAt) {
		t.Fatalf("undecided runs = %+v, want only the first firing's", und)
	}
	if rows := auditRows(t, f.cp, auditaction.ActionScheduleSkipped); len(rows) != 1 || rows[0]["owner"] != "alice@example.com" {
		t.Errorf("schedule.skipped rows = %v", rows)
	}

	// A claim a stopped process left is settled the same way by a recovery.
	if err := f.pdb.UpsertTask(&pm.Task{ID: 99, Title: "unrelated", Status: pm.TaskPending}); err != nil {
		t.Fatal(err)
	}
	third, err := f.cp.FireNow(projA, s.ID, schedule.Instances{}, opts(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	out, err := statedb.RecoverInstances(f.cp, f.pdb, projA, statedb.RecoverOptions{Now: now.Add(time.Hour)})
	if err != nil || len(out) != 1 || out[0].Outcome != string(schedule.OutcomeSkippedOverlap) || out[0].Recorded ||
		!out[0].FireAt.Equal(third.FireAt) {
		t.Fatalf("recovery = %+v, %v", out, err)
	}
	if pending, _ := f.cp.PendingFirings(projA, now.Add(time.Hour)); len(pending) != 0 {
		t.Fatalf("still pending: %+v", pending)
	}
}
