package pausereason

import (
	"encoding/json"
	"testing"
	"time"
)

func TestNormalizeDropsReasonWhenNotPaused(t *testing.T) {
	r := New(CodeBudget, "daily budget spent")

	// The invariant that matters: a run that resumed must not keep claiming
	// it is waiting on something. Enforcing it at the persistence funnel is
	// what lets ~26 call sites stay ignorant of the field on the way out.
	for _, status := range []string{"running", "evolving", "complete", "failed", ""} {
		if got := Normalize(status, &r); got != nil {
			t.Errorf("Normalize(%q) = %+v, want nil: a non-paused run must carry no pause reason", status, got)
		}
	}
	if got := Normalize("paused", &r); got == nil || got.Code != CodeBudget {
		t.Errorf("Normalize(\"paused\") = %+v, want the budget reason preserved", got)
	}
}

func TestNormalizeDropsUnknownCode(t *testing.T) {
	// A row written by a newer cloop naming a code this binary has no label
	// for must degrade to a bare "paused", not render a raw identifier.
	r := Reason{Code: Code("teleported"), Detail: "from the future"}
	if got := Normalize("paused", &r); got != nil {
		t.Errorf("Normalize kept unknown code %q: %+v", r.Code, got)
	}
}

func TestNormalizeDoesNotAliasItsInput(t *testing.T) {
	at := time.Date(2026, 9, 15, 14, 50, 0, 0, time.UTC)
	r := NewUntil(CodeUsageCap, "5-hour cap reached", at)

	got := Normalize("paused", &r)
	if got == nil {
		t.Fatal("Normalize returned nil for a paused usage cap")
	}
	// Mutating the result must not reach back into the caller's value: the
	// orchestrator holds one Reason and persists it repeatedly.
	got.Detail = "mutated"
	if r.Detail != "5-hour cap reached" {
		t.Errorf("Normalize aliased its input: caller's Detail became %q", r.Detail)
	}
}

func TestAutoResumableOnlyForARolledOverUsageCap(t *testing.T) {
	past := time.Date(2026, 9, 15, 14, 50, 0, 0, time.UTC)
	now := past.Add(time.Minute)
	future := past.Add(2 * time.Hour)

	cases := []struct {
		name string
		r    *Reason
		want bool
	}{
		{"nil reason", nil, false},
		{"cap whose window reopened", ptr(NewUntil(CodeUsageCap, "5-hour cap reached", past)), true},
		{"cap at the exact reset instant", ptr(NewUntil(CodeUsageCap, "5-hour cap reached", now)), true},
		{"cap still inside its window", ptr(NewUntil(CodeUsageCap, "weekly cap reached", future)), false},
		{"cap with no known reset", ptr(New(CodeUsageCap, "cap reached")), false},
		// A readers change resumes as soon as it is recorded (Task 20501).
		{"readers changed", ptr(NewUntil(CodeReadersChanged, "/p/b no longer lists /p/a", past)), true},
		{"readers changed with no resume time", ptr(New(CodeReadersChanged, "changed")), false},
		// So does work added on the hub while a run was out (Task 20516).
		{"work added", ptr(NewUntil(CodeWorkAdded, "task #4 was added here while the run was out", past)), true},
		{"work added with no resume time", ptr(New(CodeWorkAdded, "added")), false},
		// And a run whose agent was restarted under it and is back (Task 57),
		// which is not a run whose executor is gone.
		{"agent restarted", ptr(NewUntil(CodeExecutorLost, "the agent on edge-1 was restarted", past)), true},
		{"agent restarted a moment ago", ptr(NewUntil(CodeExecutorLost, "the agent on edge-1 was restarted", future)), false},
		{"executor lost", ptr(New(CodeExecutorLost, "edge-1 stopped answering")), false},

		// Every other code needs a human. Resuming these on a timer would
		// override the very decision that stopped the run — which is the
		// whole reason auto-resume is narrow rather than "resume anything
		// with a timestamp".
		{"declined approval", ptr(NewUntil(CodeApproval, "approval declined", past)), false},
		{"spent budget", ptr(NewUntil(CodeBudget, "budget spent", past)), false},
		{"operator stop", ptr(NewUntil(CodeOperator, "run stopped", past)), false},
		{"abort", ptr(NewUntil(CodeAbort, "credentials rejected", past)), false},
		{"plan-only", ptr(NewUntil(CodePlanOnly, "plan only", past)), false},
		{"idle", ptr(NewUntil(CodeIdle, "nothing to run", past)), false},
		{"state not persisted", ptr(NewUntil(CodeStateNotPersisted, "could not save task #3's completion", past)), false},
		// The run waits a disk_low pause out itself, so a hub restarting it
		// would put a second harness in a working tree the first still holds.
		{"disk low", ptr(NewUntil(CodeDiskLow, "/ has 812 MB free, below the 1 GB floor", past)), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.r.AutoResumable(now); got != tc.want {
				t.Errorf("AutoResumable(%v) = %v, want %v", now, got, tc.want)
			}
		})
	}
}

func TestSummaryRendersTheResumeClock(t *testing.T) {
	at := time.Date(2026, 9, 15, 14, 50, 0, 0, time.UTC)
	r := NewUntil(CodeUsageCap, "5-hour cap reached", at)

	if got, want := r.Summary(time.UTC), "5-hour cap reached, resumes 14:50"; got != want {
		t.Errorf("Summary() = %q, want %q", got, want)
	}

	// No reset time: the phrase must not imply one.
	plain := New(CodeApproval, "approval declined for task #7")
	if got, want := plain.Summary(time.UTC), "approval declined for task #7"; got != want {
		t.Errorf("Summary() = %q, want %q", got, want)
	}

	// No detail: fall back to the code's own noun rather than the raw code.
	bare := Reason{Code: CodeStale}
	if got, want := bare.Summary(time.UTC), "previous run ended unexpectedly"; got != want {
		t.Errorf("Summary() = %q, want %q", got, want)
	}
}

func TestReasonRoundTripsThroughJSON(t *testing.T) {
	at := time.Date(2026, 9, 15, 14, 50, 0, 0, time.UTC)
	in := NewUntil(CodeUsageCap, "5-hour cap reached", at)

	blob, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out Reason
	if err := json.Unmarshal(blob, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", blob, err)
	}
	if out.Code != in.Code || out.Detail != in.Detail {
		t.Errorf("round trip changed the reason: %+v -> %+v", in, out)
	}
	if out.ResumesAt == nil || !out.ResumesAt.Equal(at) {
		t.Errorf("round trip lost resumes_at: got %v, want %v", out.ResumesAt, at)
	}
}

func TestEveryCodeHasALabel(t *testing.T) {
	// Known() is what the persistence layer filters on, so a code missing
	// from the label map is silently dropped on the way to disk.
	for _, c := range Codes() {
		if !Known(c) {
			t.Errorf("code %q is declared but Known() rejects it — it would never persist", c)
		}
		r := Reason{Code: c}
		if r.Label() == string(c) {
			t.Errorf("code %q has no prose label; operators would see the raw identifier", c)
		}
	}
}

// TestCodesOrder pins Codes(). Generated documentation and the arch gate list
// codes in this order, so a new code goes at the end and an existing one never
// moves.
func TestCodesOrder(t *testing.T) {
	want := []Code{
		"usage_cap", "budget", "token_budget", "step_limit",
		"approval", "abort", "cancelled", "plan_only",
		"idle", "operator", "stale", "state_not_persisted",
		"uncommitted_work", "disk_low", "executor_lost", "disk_limit",
		"starter_unavailable", "pool_capacity", "readers_changed",
		"work_added", "customer_budget", "executor_unreachable",
	}
	got := Codes()
	if len(got) != len(want) {
		t.Fatalf("Codes() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Codes()[%d] = %q, want %q (full: %v)", i, got[i], want[i], got)
		}
	}
}

// A run the hub could not carry on for its starter waits for a person: it is
// neither resumed on a timer nor a live run waiting in place (Task 20443).
func TestStarterUnavailableWaitsForAPerson(t *testing.T) {
	r := NewUntil(CodeStarterUnavailable, "alice@example.com, who started this run, is not allowed on this hub",
		time.Now().Add(-time.Hour))
	if r.AutoResumable(time.Now()) || r.RunWaits() {
		t.Errorf("starter_unavailable: AutoResumable=%v RunWaits=%v, want neither", r.AutoResumable(time.Now()), r.RunWaits())
	}
	if got := (&Reason{Code: CodeStarterUnavailable}).Label(); got != "starter's Claude account unavailable" {
		t.Errorf("Label() = %q", got)
	}
}

func TestDiskLowLabel(t *testing.T) {
	r := Reason{Code: CodeDiskLow}
	if got, want := r.Label(), "disk space low"; got != want {
		t.Errorf("Label() = %q, want %q", got, want)
	}
	// A detail names the volume, the free space and the floor, and wins over
	// the noun the way every other code's does.
	r.Detail = "/ has 812 MB free, below the 1.0 GB floor"
	if got := r.Summary(time.UTC); got != r.Detail {
		t.Errorf("Summary() = %q, want the detail %q", got, r.Detail)
	}
}

// TestExecutorLostIsNotAutoResumable: a run whose executor was lost waits for
// a human — the executor coming back, or the project moving to another — and
// is not a live run's claim either: nothing is executing it any more.
func TestExecutorLostIsNotAutoResumable(t *testing.T) {
	r := New(CodeExecutorLost, "executor edge-1 stopped answering and no executor could take its run")
	if r.AutoResumable(time.Now().Add(24 * time.Hour)) {
		t.Error("an executor_lost pause resumes on its own")
	}
	if r.RunWaits() {
		t.Error("an executor_lost pause claims a waiting run")
	}
	if got := (&Reason{Code: CodeExecutorLost}).Label(); got != "executor lost" {
		t.Errorf("Label() = %q, want %q", got, "executor lost")
	}
}

// TestDiskLimitWaitsForAHuman: a run stopped at its disk limit is not retried
// — not by a timer, and not by a run still alive and waiting. Someone has to
// free the space or raise the limit first, or the next start is refused.
func TestDiskLimitWaitsForAHuman(t *testing.T) {
	r := New(CodeDiskLimit, "the workspace grew to 70 MB, over its disk limit of 64 MB")
	if r.AutoResumable(time.Now().Add(24 * time.Hour)) {
		t.Error("a disk_limit pause resumes on its own")
	}
	if r.RunWaits() {
		t.Error("a disk_limit pause claims a waiting run")
	}
	if got := r.Summary(time.UTC); got != r.Detail {
		t.Errorf("Summary() = %q, want the detail %q", got, r.Detail)
	}
	if got := (&Reason{Code: CodeDiskLimit}).Label(); got != "workspace over its disk limit" {
		t.Errorf("Label() = %q", got)
	}
}

// TestRunWaitsOnlyForDiskAndDevice: a disk_low pause is one a live run holds,
// and executor_unreachable is how a run is shown whose device is not answering.
// Every other code is written by a run on its way out, and treating one of
// them as live would keep a dead project showing Stop.
func TestRunWaitsOnlyForDiskAndDevice(t *testing.T) {
	var nilReason *Reason
	if nilReason.RunWaits() {
		t.Error("a nil reason claims a waiting run")
	}
	for _, c := range Codes() {
		r := New(c, "")
		if got, want := r.RunWaits(), c == CodeDiskLow || c == CodeExecutorUnreachable; got != want {
			t.Errorf("Reason{%q}.RunWaits() = %v, want %v", c, got, want)
		}
	}
}

func ptr(r Reason) *Reason { return &r }

// TestResumedAtOnceIsTheHubsOwnRestarts: a readers change and work added while
// a run was out are restarted as soon as the run is settled, whatever the
// cap-resume setting says; a usage cap waits for its window and that setting
// (Task 20516).
func TestResumedAtOnceIsTheHubsOwnRestarts(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		r    *Reason
		want bool
	}{
		{"nil", nil, false},
		{"work added", ptr(NewUntil(CodeWorkAdded, "task #4 was added", now)), true},
		{"readers changed", ptr(NewUntil(CodeReadersChanged, "changed", now)), true},
		{"work added with no resume time", ptr(New(CodeWorkAdded, "added")), false},
		{"agent restarted", ptr(NewUntil(CodeExecutorLost, "the agent on edge-1 was restarted", now)), true},
		{"executor lost", ptr(New(CodeExecutorLost, "edge-1 stopped answering")), false},
		{"usage cap", ptr(NewUntil(CodeUsageCap, "5-hour cap reached", now)), false},
		{"idle", ptr(NewUntil(CodeIdle, "every runnable task is finished", now)), false},
	}
	for _, tc := range cases {
		if got := tc.r.ResumedAtOnce(); got != tc.want {
			t.Errorf("%s: ResumedAtOnce() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A customer budget pause resumes by itself only when it knows when its hold
// lifts — the end of the budget period, for a hold of reached caps alone —
// and never at once on settlement (Task 20527).
func TestCustomerBudgetResumesAtThePeriodsEnd(t *testing.T) {
	end := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	r := NewUntil(CodeCustomerBudget, "acme's runs are held", end)
	if !r.ResumedByHub() || r.ResumedAtOnce() || r.RunWaits() {
		t.Fatalf("ResumedByHub=%v ResumedAtOnce=%v RunWaits=%v", r.ResumedByHub(), r.ResumedAtOnce(), r.RunWaits())
	}
	if r.AutoResumable(end.Add(-time.Second)) || !r.AutoResumable(end) {
		t.Fatal("not resumable exactly from the period's end")
	}
	if held := New(CodeCustomerBudget, "credit used up"); held.ResumedByHub() || held.AutoResumable(end) {
		t.Fatal("a hold with no end resumes by itself")
	}
}
