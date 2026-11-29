package ui

// The hub's side of the usage ledger (Task 20524).

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/claudeproxy"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/globalbudget"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// usageCustomerFor makes a customer and gives it the project at dir.
func usageCustomerFor(t *testing.T, db *statedb.DB, id, slug, dir string) {
	t.Helper()
	if _, err := db.CreateCustomer(statedb.CustomerRow{ID: id, Slug: slug, Name: slug}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AssignCustomer("project", dir, id, "test", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
}

func usageEventsOf(t *testing.T, db *statedb.DB, f statedb.UsageEventsFilter) []statedb.UsageEvent {
	t.Helper()
	evs, err := db.ListUsageEvents(f)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// A relayed run on an isolating executor is on the ledger from its dispatch
// to its settlement: its runtime meter opens at dispatch under its project's
// customer, each relayed response is recorded once from the API's own counts,
// and its settlement closes the meter.
func TestUsageLedgerMetersARelayedRunFromDispatchToSettlement(t *testing.T) {
	r := newRelayRig(t, nil)
	forgetUsageSettings()
	project := statedbtest.Dir(t)
	usageCustomerFor(t, r.db, "cus_acme", "acme", project)
	ex := newLiveExec("usage-box")
	t.Cleanup(func() { close(ex.done) })
	registerStub(t, ex)
	if err := executor.Bind(project, ex.ID()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { executor.DefaultRegistry.Unbind(project) })
	r.grant("project:"+project, map[string]string{envClaudeOAuthToken: r.token})

	alice := newHarnessClearance(project, harnessWho{identity: "alice@corp.example"}, "")
	started, handle, err := startWorkloadAs(nil, alice, "alice@corp.example", project, []string{"cloop", "run"}, nil)
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	m, ok, err := r.db.UsageMeterOfHandle(started.ID(), handle.ID)
	if err != nil || !ok {
		t.Fatalf("no runtime meter for the dispatched run (%v)", err)
	}
	if m.State != statedb.UsageMeterOpen || m.CustomerID != "cus_acme" || m.Project != project || m.ExecutorID != ex.ID() {
		t.Fatalf("meter = %+v, want an open meter of acme's project on %s", m, ex.ID())
	}
	cur, ok, _ := r.db.LoadUsageCostCursor(project)
	if !ok || cur.RunID != m.RunID || cur.CustomerID != "cus_acme" || !cur.MirrorLedger || cur.HubCaps || !cur.Relayed ||
		cur.Payer != "alice@corp.example" {
		t.Fatalf("cost cursor = %+v (%v), want the run, relayed, mirrored, paid by alice, not held to the host-wide caps", cur, ok)
	}

	spec := ex.started()[0]
	for i := 0; i < 2; i++ {
		if code, body := r.call(spec); code != http.StatusOK {
			t.Fatalf("relayed call: %d %s", code, body)
		}
	}
	if !waitRelayUsage(10 * time.Second) {
		t.Fatal("relayed usage was still being written after 10s")
	}
	relayed := usageEventsOf(t, r.db, statedb.UsageEventsFilter{RunID: m.RunID, Kind: metering.KindModelTokens})
	if len(relayed) != 2 {
		t.Fatalf("%d model_tokens events for two relayed responses, want 2", len(relayed))
	}
	for _, e := range relayed {
		if e.Source != metering.SourceModelRelay || e.CustomerID != "cus_acme" || e.Quantity != relayTokensPerCall {
			t.Fatalf("relayed event %+v", e)
		}
	}
	if cost := usageEventsOf(t, r.db, statedb.UsageEventsFilter{RunID: m.RunID, Kind: metering.KindModelCostUSD}); len(cost) != 2 || cost[0].Quantity <= 0 {
		t.Fatalf("model_cost_usd events = %+v", cost)
	}

	// The run's own report of the same calls is moved past, not booked again:
	// neither while the run is live, nor when it is settled — which writes the
	// relay's correction into the ledger and then clears the relay's mark —
	// nor when the project's next run is dispatched.
	pdb, err := statedb.Open(state.DBPath(project))
	if err != nil {
		t.Fatal(err)
	}
	if err := pdb.AppendCost(statedb.CostEntry{Timestamp: time.Now(), TaskID: 1, InputTokens: relayTokensPerCall, EstimatedUSD: 0.5}); err != nil {
		t.Fatal(err)
	}
	_ = pdb.Close()
	bookRunUsage(project)
	if outcome := usageEventsOf(t, r.db, statedb.UsageEventsFilter{RunID: m.RunID}); len(outcome) != 4 {
		t.Fatalf("%d events after the relayed run's own report was booked, want the relay's 4 alone", len(outcome))
	}
	pdb, err = statedb.Open(state.DBPath(project))
	if err != nil {
		t.Fatal(err)
	}
	if err := pdb.AppendCost(statedb.CostEntry{Timestamp: time.Now(), TaskID: 2, InputTokens: 7, EstimatedUSD: 0.01}); err != nil {
		t.Fatal(err)
	}
	_ = pdb.Close()
	r.srv.settleModelRelayRun(project)
	if relayedRunSession(r.db, project) != "" {
		t.Fatal("the settled run is still marked relayed")
	}
	bookRunUsage(project)
	prepareRunUsage(project)
	if got := usageEventsOf(t, r.db, statedb.UsageEventsFilter{Kind: metering.KindModelTokens}); len(got) != 2 {
		t.Fatalf("%d model_tokens events after the relayed run was settled, want the relay's 2: its own rows "+
			"and the relay's correction were booked a second time once its mark was cleared\n%+v", len(got), got)
	}
	// The hub's own cost ledger holds the container run's own two rows,
	// written there by the hub, and the relay's correction once.
	hubLedger, err := globalbudget.ReadLedger()
	if err != nil {
		t.Fatal(err)
	}
	own, gaps := 0, 0
	for _, e := range hubLedger {
		if e.ProjectPath != project {
			continue
		}
		if strings.HasPrefix(e.TaskTitle, relayGapTitle) {
			gaps++
			continue
		}
		own++
		if e.Identity != "alice@corp.example" {
			t.Fatalf("a mirrored row is filed under %q, want the payer the hub resolved", e.Identity)
		}
	}
	if own != 2 || gaps != 1 {
		t.Fatalf("the hub's cost ledger has %d of the run's own rows and %d corrections, want 2 and 1", own, gaps)
	}

	// Settled: the meter closes and the run's time is on the ledger.
	closeRunUsage(started, handle.ID, executor.Status{State: executor.StateExited, FinishedAt: time.Now()}, nil)
	m, _, _ = r.db.UsageMeterOfHandle(started.ID(), handle.ID)
	if m.State != statedb.UsageMeterClosed || m.CloseReason != statedb.UsageMeterSettled {
		t.Fatalf("meter after settlement = %+v", m)
	}
	rt := usageEventsOf(t, r.db, statedb.UsageEventsFilter{RunID: m.RunID, Kind: metering.KindExecutorSeconds})
	if len(rt) != 1 || rt[0].Quantity <= 0 || rt[0].Source != metering.SourceRunMeter {
		t.Fatalf("runtime events = %+v", rt)
	}
}

func TestRunLedgerHandlingFollowsWhereTheRunsHomeIs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	host := newHarnessExec("host", executor.KindLocalProcess, executor.IsolationNone)
	box := newHarnessExec("box", executor.KindContainer, executor.IsolationContainer)
	box.shares = false
	for _, c := range []struct {
		name         string
		spec         executor.Spec
		ex           executor.Executor
		mirror, caps bool
	}{
		{"a host run inheriting the hub's environment", executor.Spec{WorkDir: "/srv/p"}, host, false, false},
		{"a host run with the hub's HOME", executor.Spec{WorkDir: "/srv/p", Env: []string{"HOME=" + home}}, host, false, false},
		{"a host run the host sandbox confines", executor.Spec{WorkDir: "/srv/p",
			HostSandbox: &executor.HostSandbox{}}, host, true, true},
		{"a host run with another HOME", executor.Spec{WorkDir: "/srv/p", Env: []string{"HOME=" + home, "HOME=/srv/other"}}, host, true, true},
		{"a host run with no HOME at all", executor.Spec{WorkDir: "/srv/p", Env: []string{"PATH=/bin"}}, host, true, true},
		{"a container run", executor.Spec{WorkDir: "/srv/p"}, box, true, false},
		{"a run in a copy of the project", executor.Spec{WorkDir: "/srv/p", ProjectSeed: []byte("x")}, box, false, false},
	} {
		mirror, caps := runLedgerHandling(c.spec, c.ex)
		if mirror != c.mirror || caps != c.caps {
			t.Errorf("%s: mirror %v, hub caps %v; want %v, %v", c.name, mirror, caps, c.mirror, c.caps)
		}
	}
}

// The known gap this task closes: a run the host sandbox confines writes its
// copy of the hub's cost ledger into its own home. Its spend now reaches the
// hub's ledger, once, through the hub — and the hub holds the run to the
// host-wide budget it cannot read itself.
func TestAConfinedRunsSpendReachesTheHubsLedgerAndItsCaps(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	hub := statedbtest.Dir(t)
	withControlPlaneDir(t, hub)
	project := statedbtest.Dir(t)
	db, err := statedb.Open(state.DBPath(hub))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	l := usageLedger(db)
	if err := l.AttributeCosts(metering.CostCursor{Dir: project, RunID: "run-confined", Project: project,
		ExecutorID: "local", MirrorLedger: true, HubCaps: true}, 0); err != nil {
		t.Fatal(err)
	}
	pdb, err := statedb.Open(state.DBPath(project))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := pdb.AppendCost(statedb.CostEntry{Timestamp: time.Now(), TaskID: i + 1, InputTokens: 1000,
			OutputTokens: 500, EstimatedUSD: 0.4}); err != nil {
			t.Fatal(err)
		}
	}
	// A row the confined run wrote to lower everybody's total and break the
	// file every run on the host reads: it is written as nothing, and short.
	if err := pdb.AppendCost(statedb.CostEntry{Timestamp: time.Now(), TaskID: 9, InputTokens: 10, OutputTokens: -5,
		EstimatedUSD: -1e9, TaskTitle: strings.Repeat("x", 2<<20)}); err != nil {
		t.Fatal(err)
	}
	_ = pdb.Close()
	bookRunCosts(db, project)
	bookRunCosts(db, project) // a second pass books nothing twice
	stats, err := globalbudget.DailyUsage()
	if err != nil || stats.EntryCount != 4 || math.Abs(stats.TotalUSD-1.2) > 1e-9 || stats.TotalTokens != 4510 {
		t.Fatalf("hub ledger today = %+v (%v), want the confined run's 4 rows, 4510 tokens, $1.20: the hostile row's "+
			"cost and negative tokens as nothing, and a file every reader can still read", stats, err)
	}
	evs := usageEventsOf(t, db, statedb.UsageEventsFilter{RunID: "run-confined"})
	if len(evs) != 7 || evs[0].CustomerID != metering.ProviderBucket {
		t.Fatalf("usage events = %d (%+v), want 7 under the provider's bucket: tokens and cost of three rows, and "+
			"the hostile row's tokens alone", len(evs), evs)
	}

	// The host-wide budget is $1: the confined run is stopped. The executor
	// records the interrupt and reports it undelivered, so the stop starts no
	// watcher that would outlive the test.
	if err := globalbudget.Save(globalbudget.GlobalBudgetConfig{DailyUSDLimit: 1}); err != nil {
		t.Fatal(err)
	}
	ex := &interruptRecorder{harnessExec: newHarnessExec("local-confined", executor.KindLocalProcess, executor.IsolationNone)}
	ex.running.Store(true)
	s := &Server{WorkDir: hub}
	s.trackRun(project, ex, "h-confined")
	// Not while its workload has finished: it is being settled, and a stop
	// noted now would record a run that completed as one the hub stopped.
	ex.running.Store(false)
	s.holdToHostWideBudget(db, project)
	if n := ex.interrupts("h-confined"); n != 0 {
		t.Fatalf("a confined run whose workload had finished was interrupted %d time(s)", n)
	}
	ex.running.Store(true)
	s.holdToHostWideBudget(db, project)
	if n := ex.interrupts("h-confined"); n != 1 {
		t.Fatalf("the confined run was interrupted %d time(s) past the host-wide budget, want once", n)
	}
	rows, _, err := db.ListAuditEvents(statedb.AuditFilter{EventType: string(AuditSpendRefused), Limit: 10})
	if err != nil || len(rows) != 1 || !strings.Contains(rows[0].Payload, `"source":"host_budget"`) ||
		!strings.Contains(rows[0].Payload, `"run_id":"run-confined"`) {
		t.Fatalf("spend refusals = %+v (%v), want one from the host budget naming the run", rows, err)
	}

	// A run that is not confined is left to hold itself to the budget.
	other := statedbtest.Dir(t)
	if err := l.AttributeCosts(metering.CostCursor{Dir: other, RunID: "run-host", Project: other}, 0); err != nil {
		t.Fatal(err)
	}
	s.trackRun(other, ex, "h-host")
	s.holdToHostWideBudget(db, other)
	if n := ex.interrupts("h-host"); n != 0 {
		t.Fatal("a run that reads the host-wide budget itself was stopped by the hub")
	}
}

// interruptRecorder is a host executor that records the interrupts it is sent
// and delivers none.
type interruptRecorder struct {
	*harnessExec
	mu   sync.Mutex
	sent map[string]int
}

func (e *interruptRecorder) Signal(_ context.Context, handleID string, sig executor.Signal) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sent == nil {
		e.sent = map[string]int{}
	}
	if sig == executor.SignalInterrupt {
		e.sent[handleID]++
	}
	return errors.New("test executor: not delivered")
}

func (e *interruptRecorder) interrupts(handleID string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sent[handleID]
}

// Every hub process keeps the meters of the runs it holds alive, and records
// their time slice by slice; a run it holds with no meter — dispatched by a
// build that kept none — is metered from when it began holding it.
func TestUsagePassKeepsTheRunsAHubProcessHoldsAlive(t *testing.T) {
	hub := statedbtest.Dir(t)
	withControlPlaneDir(t, hub)
	db, err := statedb.Open(state.DBPath(hub))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	project, legacy := statedbtest.Dir(t), statedbtest.Dir(t)
	ex := newHarnessExec("pass-box", executor.KindContainer, executor.IsolationContainer)
	registerStub(t, ex)
	start := time.Now().Add(-5 * time.Second)
	if _, err := usageLedger(db).OpenRunMeter(metering.RunMeter{RunID: "run-pass", Project: project, ExecutorID: ex.ID(),
		HandleExecutor: ex.ID(), HandleID: "h-pass", Slice: time.Second, StartedAt: start}); err != nil {
		t.Fatal(err)
	}
	s := &Server{WorkDir: hub}
	s.trackRun(project, ex, "h-pass")
	s.trackRun(legacy, ex, "h-legacy")
	s.usagePass(true)
	if evs := usageEventsOf(t, db, statedb.UsageEventsFilter{RunID: "run-pass"}); len(evs) < 4 {
		t.Fatalf("%d runtime events for a run five one-second slices old, want at least 4", len(evs))
	}
	m, ok, err := db.UsageMeterOfHandle(ex.ID(), "h-legacy")
	if err != nil || !ok || m.State != statedb.UsageMeterOpen || !strings.HasPrefix(m.RunID, "handle:") {
		t.Fatalf("the unmetered run's meter = %+v, %v, %v", m, ok, err)
	}
}

// A CI pipeline's relayed calls are on the ledger under the customer of the
// project its rule names, or the provider's.
func TestCIRelaySpendIsRecordedOncePerResponse(t *testing.T) {
	hub := statedbtest.Dir(t)
	withControlPlaneDir(t, hub)
	project := statedbtest.Dir(t)
	db, err := statedb.Open(state.DBPath(hub))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	usageCustomerFor(t, db, "cus_ci", "ci-co", project)
	sess := &claudeproxy.Session{ID: "cis_1", Project: project, RunID: "123456"}
	sp := claudeproxy.Spend{Model: "claude-sonnet-5", Input: 100, Output: 50, RequestID: "req_abc"}
	for i := 0; i < 2; i++ {
		recordRelayUsage(db, "member-test", metering.SourceCIRelay, sess, sp, relayCallUSD(sp))
	}
	if !waitRelayUsage(10 * time.Second) {
		t.Fatal("relayed usage was still being written after 10s")
	}
	evs := usageEventsOf(t, db, statedb.UsageEventsFilter{CustomerID: "cus_ci"})
	if len(evs) != 2 || evs[0].Source != metering.SourceCIRelay || evs[0].RunID != "ci:123456" {
		t.Fatalf("CI relay events = %+v, want tokens and cost once, under the project's customer", evs)
	}
	// A rule naming no project: the provider's.
	recordRelayUsage(nil, "member-test", metering.SourceCIRelay, &claudeproxy.Session{ID: "cis_2"}, claudeproxy.Spend{Input: 10,
		RequestID: "req_x"}, 0)
	if !waitRelayUsage(10 * time.Second) {
		t.Fatal("relayed usage was still being written after 10s")
	}
	if evs := usageEventsOf(t, db, statedb.UsageEventsFilter{CustomerID: metering.ProviderBucket}); len(evs) != 1 {
		t.Fatalf("provider's CI events = %+v", evs)
	}
}

// The leader's pass records pool storage for the hours that are over and
// rolls the ledger up.
func TestUsageLeaderPassRecordsPoolStorageAndRollsUp(t *testing.T) {
	hub := statedbtest.Dir(t)
	withControlPlaneDir(t, hub)
	forgetUsageSettings()
	t.Cleanup(forgetUsageSettings)
	db, err := statedb.Open(state.DBPath(hub))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.CreateExecutorPool(statedb.ExecutorPoolRow{ID: "pool-a", Name: "pool-a", Capabilities: "{}",
		MaxRunners: 2, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	// A report five minutes into the hour before this one: it stands for
	// that hour, which is over, and for the one before it.
	hour := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	if err := db.PutPoolControllerStatus(statedb.PoolControllerStatusRow{PoolID: "pool-a", CredentialID: "cred-1",
		Healthy: true, ReportedAt: hour.Add(5 * time.Minute),
		Storage: `{"claims":2,"bound":2,"bytes_capacity":21474836480}`}); err != nil {
		t.Fatal(err)
	}
	usageLeaderPass()
	usageLeaderPass()
	evs := usageEventsOf(t, db, statedb.UsageEventsFilter{Kind: metering.KindStorageGBHours})
	if len(evs) != 2 {
		t.Fatalf("%d storage events, want the two hours the report stands for, once each", len(evs))
	}
	for _, e := range evs {
		if e.Quantity != 20 || e.ExecutorID != "pool:pool-a" || e.CustomerID != metering.ProviderBucket {
			t.Fatalf("storage event %+v, want 20 GiB-hours of pool-a under the provider's bucket", e)
		}
	}
	if pos, err := db.UsageRollupPosition(); err != nil || pos == 0 {
		t.Fatalf("rollup position = %d, %v; want the events folded", pos, err)
	}
}
