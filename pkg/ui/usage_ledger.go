package ui

// usage_ledger.go: where the hub records each customer's usage (Task 20524).
//
// pkg/metering decides what is recorded and how it is kept exactly once; this
// file is the hub's side, the places it observes usage itself:
//
//   - a run's dispatch opens its runtime meter, and names the run as the one its
//     project's new cost rows belong to (prepareRunUsage, openRunUsage, from
//     startWorkloadAs);
//   - every hub process keeps the runtime meters of the runs it holds alive,
//     books their projects' new cost rows, and holds a run the host sandbox
//     confines to the host-wide budget its process cannot read (watchUsage);
//   - the settlement of a run closes its meter and books what its result
//     brought back (closeRunUsage, bookRunUsage, from runEnded and from an
//     adoption that finds the run over);
//   - the model relay, the CI relay, the egress proxy and helper workloads
//     record what they measured where they measured it;
//   - the cluster leader rolls the ledger up, records pool storage by the hour
//     and closes the meters no process has seen for a long time
//     (watchUsageLedger).
//
// Nothing here ever stops or refuses a run because the ledger could not be
// written: the loss is counted (cloop_usage_events_dropped_total) and logged,
// and what can be retried — a project's cost rows — is read again later.
//
// # The hub's own cost ledger
//
// ~/.config/cloop/costs.jsonl is the host-wide ledger the Budget tab and the
// host-wide daily caps read. A run writes it from its own process, which for a
// run the host sandbox confines — and for one in a container — is a home of its
// own the hub never reads; their spend never reached it. So when the hub books
// such a run's cost rows as usage it writes them into its own copy too, once
// each (mirrorRunCosts), and a confined run on this host is held to the
// host-wide caps by the hub, between tasks, as the run would have held itself
// (holdToHostWideBudget). A run the hub merges back from a copy of the project
// is written there by the merge already (projectseed).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/budget"
	"github.com/blechschmidt/cloop/pkg/claudeproxy"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/cost"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/globalbudget"
	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// usageTick is how often a hub process keeps the runtime meters of the runs
// it holds alive, and books their projects' new cost rows.
const usageTick = time.Minute

// usageLeaderTick is how often the cluster leader rolls the ledger up and
// records pool storage.
const usageLeaderTick = time.Minute

// usageSettings is the metering section as this process applies it.
type usageSettings struct {
	prices metering.Prices
	slice  time.Duration
}

// usageSettingsTTL is how long the settings are reused before the hub's
// configuration is read again.
const usageSettingsTTL = 30 * time.Second

var usageSettingsCache struct {
	mu  sync.Mutex
	dir string
	at  time.Time
	v   usageSettings
}

// currentUsageSettings returns the hub's metering settings: its configuration
// with this instance's overlay, as every hub-scope section is read.
func currentUsageSettings() usageSettings {
	dir := controlPlaneDir()
	c := &usageSettingsCache
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && c.dir == dir && time.Since(c.at) < usageSettingsTTL {
		return c.v
	}
	v := usageSettings{slice: metering.DefaultSlice}
	if cfg, err := controlPlaneConfig(); err == nil && cfg != nil {
		v = usageSettingsFrom(cfg.Metering)
	}
	c.dir, c.at, c.v = dir, time.Now(), v
	return v
}

// usageSettingsFrom turns the configuration's metering section into settings.
func usageSettingsFrom(m config.MeteringConfig) usageSettings {
	return usageSettings{
		prices: metering.Prices{ExecutorHourUSD: m.Prices.ExecutorHourUSD, StorageGBHourUSD: m.Prices.StorageGBHourUSD,
			EgressGBUSD: m.Prices.EgressGBUSD},
		slice: m.RuntimeSlice(),
	}
}

// forgetUsageSettings makes the next read go to the configuration, for a
// change the process made itself and for tests.
func forgetUsageSettings() {
	usageSettingsCache.mu.Lock()
	usageSettingsCache.at = time.Time{}
	usageSettingsCache.mu.Unlock()
}

// usageLedger returns a ledger over db, recording as this hub process.
func usageLedger(db *statedb.DB) *metering.Ledger {
	return metering.New(db, leaseHolderIDOrProcess())
}

// openUsageDB opens the control plane the ledger lives in.
func openUsageDB() (*statedb.DB, error) {
	dir := controlPlaneDir()
	if strings.TrimSpace(dir) == "" {
		return nil, errNoControlPlane
	}
	return statedb.Open(state.DBPath(dir))
}

// usageCustomer returns the customer the usage of workDir's project is
// recorded under: its owner, or the provider's bucket.
func usageCustomer(db *statedb.DB, workDir string) (string, error) {
	if strings.TrimSpace(workDir) == "" {
		return metering.ProviderBucket, nil
	}
	c, err := db.ProjectCustomer(policyProjectPath(workDir))
	if err != nil {
		return "", err
	}
	return metering.Bucket(c), nil
}

// usageExecutor returns what the ledger names ex as: its id, or "pool:<id>"
// for an executor pool's runner, whose own record the hub prunes once it is
// retired.
func usageExecutor(db *statedb.DB, ex executor.Executor) string {
	if ex == nil {
		return ""
	}
	if pool, err := db.PoolOfRunner(ex.ID()); err == nil && pool != "" {
		return "pool:" + pool
	}
	return ex.ID()
}

// usageDropped logs usage the hub could not record, which
// cloop_usage_events_dropped_total has already counted.
func usageDropped(what string, err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "ui: usage ledger: %s: %v\n", what, err)
	}
}

// ── a run's dispatch and settlement ─────────────────────────────────────────

// prepareRunUsage books what workDir's cost ledger holds for its previous run
// and returns where the rows of the run about to start begin. Called just
// before the workload starts, so that neither a row of the previous run is
// booked to this one nor one of this run to the previous.
func prepareRunUsage(workDir string) int64 {
	if strings.TrimSpace(workDir) == "" {
		return 0
	}
	if db, err := openUsageDB(); err == nil {
		bookRunCosts(db, workDir)
		_ = db.Close()
	}
	var at int64
	if pdb, err := statedb.Open(state.DBPath(workDir)); err == nil {
		at, _ = pdb.MaxCostRowID()
		_ = pdb.Close()
	}
	return at
}

// openRunUsage opens the runtime meter of a run just dispatched, from started,
// and names it as the run workDir's new cost rows belong to; costFrom is where
// prepareRunUsage found its ledger ending, payer whom the run bills, relayed
// whether the model relay serves it — and so records its spend, which its own
// rows are then moved past. Best-effort: a run the ledger cannot meter runs all
// the same, and the loss is counted.
func openRunUsage(runID string, ex executor.Executor, handleID, workDir string, spec executor.Spec, started time.Time,
	costFrom int64, payer string, relayed bool) {
	if runID == "" || ex == nil || handleID == "" || strings.TrimSpace(workDir) == "" {
		return
	}
	db, err := openUsageDB()
	if err != nil {
		metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindExecutorSeconds)
		usageDropped("cannot meter run "+runID, err)
		return
	}
	defer func() { _ = db.Close() }()
	customer, err := usageCustomer(db, workDir)
	if err != nil {
		metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindExecutorSeconds)
		usageDropped("cannot tell whose run "+runID+" is", err)
		return
	}
	l := usageLedger(db)
	set := currentUsageSettings()
	project := policyProjectPath(workDir)
	execID := usageExecutor(db, ex)
	if _, err := l.OpenRunMeter(metering.RunMeter{
		RunID: runID, CustomerID: customer, Project: project, ExecutorID: execID, HandleExecutor: ex.ID(),
		HandleID: handleID, UnitPrice: set.prices.ExecutorSecond(), Slice: set.slice, StartedAt: started,
	}); err != nil {
		metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindExecutorSeconds)
		usageDropped("open the runtime meter of run "+runID, err)
	}
	mirror, caps := runLedgerHandling(spec, ex)
	if strings.TrimSpace(payer) == "" {
		payer = cost.IdentityLocal
	}
	if err := l.AttributeCosts(metering.CostCursor{Dir: workDir, RunID: runID, CustomerID: customer, Project: project,
		ExecutorID: execID, MirrorLedger: mirror, HubCaps: caps, Relayed: relayed, Payer: payer}, costFrom); err != nil {
		usageDropped("attribute "+workDir+"'s cost rows to run "+runID, err)
	}
}

// runLedgerHandling says what the hub does for a run's own report of its
// spend beyond booking it: whether it writes the run's rows into the hub's
// cost ledger in ~/.config/cloop (mirror), and whether it holds the run to the
// host-wide daily caps written there (hubCaps).
//
//   - A run carried out in a copy of the project is merged back through
//     cost.AppendLedger, which writes the hub's ledger: neither.
//   - A run on an executor that isolates from this host keeps its home inside
//     its sandbox: its rows are mirrored, and it is not held to the host-wide
//     caps, which an isolated run never was.
//   - A run on this host writes the ledger of the home it runs with: the
//     hub's own, unless the host sandbox gave it one of its own — then its
//     rows are mirrored and the hub holds it to the caps it can no longer
//     read.
func runLedgerHandling(spec executor.Spec, ex executor.Executor) (mirror, hubCaps bool) {
	switch {
	case len(spec.ProjectSeed) > 0:
		return false, false
	case ex == nil || executor.IsolatesFromHost(ex):
		return true, false
	case spec.HostSandbox != nil:
		return true, true
	}
	home, set := lastEnv(spec.Env, "HOME")
	if spec.Env == nil {
		home, set = os.Getenv("HOME"), true
	}
	if !set || home == "" {
		// The host driver gives a workload with no HOME its own directory
		// (localprocess.withRunnableEnv).
		home = spec.WorkDir
	}
	hub, err := os.UserHomeDir()
	if err != nil || hub == "" {
		return false, false
	}
	if sameDir(filepath.Clean(home), filepath.Clean(hub)) {
		return false, false
	}
	return true, true
}

// lastEnv returns the value of the last assignment of name in env, which is
// the one exec keeps.
func lastEnv(env []string, name string) (string, bool) {
	value, found := "", false
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			value, found = v, true
		}
	}
	return value, found
}

// closeRunUsage closes the runtime meter of the run whose workload is
// handleID on ex, at the time its executor reports it finished — held between
// what was recorded already and now — or now when it reports none.
func closeRunUsage(ex executor.Executor, handleID string, st executor.Status, stErr error) {
	if ex == nil || handleID == "" {
		return
	}
	var end time.Time
	if stErr == nil && st.State.Terminal() {
		end = st.FinishedAt
	}
	db, err := openUsageDB()
	if err != nil {
		metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindExecutorSeconds)
		usageDropped("close the runtime meter of workload "+handleID, err)
		return
	}
	defer func() { _ = db.Close() }()
	if _, err := usageLedger(db).CloseHandle(ex.ID(), handleID, end); err != nil {
		usageDropped("close the runtime meter of workload "+handleID, err)
	}
}

// bookRunUsage books workDir's new cost rows as usage: what a run's result
// brought back, merged in as it was settled. Only booking — a run being
// settled is not one to stop.
func bookRunUsage(workDir string) {
	if strings.TrimSpace(workDir) == "" {
		return
	}
	db, err := openUsageDB()
	if err != nil {
		return // read again at the next run's dispatch; nothing is lost
	}
	defer func() { _ = db.Close() }()
	bookRunCosts(db, workDir)
}

// bookRunCosts books workDir's new cost rows through the control plane db,
// and writes those of a run whose own process does not reach the hub's cost
// ledger into it. The rows of a run the model relay served — as the hub
// recorded at its dispatch — are moved past without being booked: the relay
// recorded that spend from the API's own counts.
func bookRunCosts(db *statedb.DB, workDir string) {
	pdb, err := statedb.Open(state.DBPath(workDir))
	if err != nil {
		return
	}
	defer func() { _ = pdb.Close() }()
	booked, err := usageLedger(db).BookCosts(pdb, workDir)
	if err != nil {
		usageDropped("book "+workDir+"'s cost rows (read again on the next pass)", err)
	}
	mirrorRunCosts(workDir, booked)
}

// mirrorRunMaxTitle bounds a mirrored row's title, as a merged one's is.
const mirrorRunMaxTitle = 512

// mirrorRunCosts writes the booked rows of a run whose process does not reach
// the hub's cost ledger into it, each once: a row is booked once, by whichever
// hub process booked it.
//
// The rows were written inside the run's sandbox, so each is taken the way the
// merge of a device run's result takes one (projectseed): token counts below
// zero count as none, the cost is priced again from them when the model is
// priced, a negative or non-finite cost is none, the strings are cut to size,
// and the row is filed under the payer the hub resolved, not the one it names.
// The host-wide ledger is every tenant's budget: a row must not be able to
// lower it, nor break the file every run on the host reads.
//
// A relayed run's own rows are written too — the hub-wide ledger has no other
// account of a container run's spend — but not the relay's correction, which
// the hub wrote there itself when it settled the run.
func mirrorRunCosts(workDir string, booked []metering.BookedRow) {
	for _, b := range booked {
		if !b.Cursor.MirrorLedger {
			continue
		}
		r := b.Row
		if b.Passed && strings.HasPrefix(r.TaskTitle, relayGapTitle) {
			continue
		}
		in, out, think := max(r.InputTokens, 0), max(r.OutputTokens, 0), max(r.ThinkingTokens, 0)
		usd := r.EstimatedUSD
		if est := cost.EstimateSessionCost(r.Provider, r.Model, in, out); est > 0 {
			usd = est
		}
		if math.IsNaN(usd) || math.IsInf(usd, 0) || usd < 0 {
			usd = 0
		}
		identity := b.Cursor.Payer
		if identity == "" {
			identity = cost.IdentityLocal
		}
		if err := globalbudget.AppendLedger(globalbudget.GlobalLedgerEntry{
			Timestamp: r.Timestamp, ProjectPath: workDir, TaskID: r.TaskID,
			TaskTitle: truncateUTF8(r.TaskTitle, mirrorRunMaxTitle), Provider: truncateUTF8(r.Provider, 64),
			Model: truncateUTF8(r.Model, 128), InputTokens: in, OutputTokens: out, ThinkingTokens: think,
			EstimatedUSD: usd, Identity: identity,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "ui: write %s's spend into the hub's cost ledger: %v\n", workDir, err)
		}
	}
}

// truncateUTF8 cuts s to at most n bytes without splitting a character.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// holdToHostWideBudget stops workDir's run when the hub holds it to the
// host-wide daily budget — a run on this host the host sandbox confines — and
// that budget is spent. The run would have stopped itself at its next task
// had it been able to read ~/.config/cloop; it is stopped the way a run over
// its payer's daily budget is (stopRunForBudget), and says why in its log.
func (s *Server) holdToHostWideBudget(db *statedb.DB, workDir string) {
	cur, ok, err := db.LoadUsageCostCursor(workDir)
	if err != nil || !ok || !cur.HubCaps {
		return
	}
	run, tracked := s.trackedRun(workDir)
	if !tracked || run.stopRequested || run.handleID == "" || run.ex == nil || !run.settling.IsZero() {
		return
	}
	// A run whose workload has finished is being settled, or is about to be:
	// it is not one to stop, and a stop noted now would record a run that
	// completed as one the hub stopped.
	if st, err := workloadStatus(run.ex, run.handleID); err != nil || st.State.Terminal() {
		return
	}
	var project config.BudgetConfig
	if pc, err := config.Load(workDir); err == nil && pc != nil {
		project = pc.Budget
	}
	global, _ := globalbudget.Load()
	denial := budget.HostWideExceeded(workDir, project, global)
	if denial == nil {
		return
	}
	s.log().Warn(logger.EventAuthz, 0, "usage: host-wide budget spent, stopping a confined run",
		map[string]interface{}{"project": workDir, "run_id": cur.RunID, "reason": denial.Error()})
	s.broadcastLog(workDir, "cloop: "+denial.Error()+" — this run is confined by the host sandbox, so the hub "+
		"holds it to the host-wide budget; stopping run\n")
	s.auditHostWideStop(workDir, cur, denial)
	s.stopRunForBudget(workDir)
}

// auditHostWideStop records a host-wide budget stop in the compliance trail,
// as a spend refusal from the host budget.
func (s *Server) auditHostWideStop(workDir string, cur statedb.UsageCostCursor, denial error) {
	db, err := statedb.Open(state.DBPath(controlPlaneDir()))
	if err != nil {
		return
	}
	defer func() { _ = db.Close() }()
	db.AsControlPlane()
	payload, err := json.Marshal(map[string]any{
		"resource": "host_daily_budget", "source": "host_budget", "project": workDir,
		"run_id": cur.RunID, "reason": denial.Error(), "outcome": "run_stopped",
	})
	if err != nil {
		return
	}
	_ = db.AppendAuditEvent(&statedb.AuditEvent{
		Actor: "hub", EventType: string(AuditSpendRefused), EntityType: "project", EntityID: workDir,
		Payload: string(payload),
	})
}

// ── every hub process: the runs it holds ────────────────────────────────────

// usageTickFor is how often runtime meters are kept alive for a slice: every
// minute, or every slice when a slice is shorter.
func usageTickFor(slice time.Duration) time.Duration {
	if slice > 0 && slice < usageTick {
		return slice
	}
	return usageTick
}

// watchUsage keeps the runtime meters of the runs this hub process holds alive
// and books their projects' new cost rows, until ctx ends. Every member runs
// it, for the runs it holds; a run two members hold for a moment is recorded
// once all the same.
func (s *Server) watchUsage(ctx context.Context) {
	defer recoverGoroutine("watchUsage")
	tick := usageTickFor(currentUsageSettings().slice)
	t := time.NewTicker(tick)
	defer t.Stop()
	var booked time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			// Meters every tick; cost rows and the host-wide budget once a
			// minute, however short a slice makes the tick.
			book := now.Sub(booked) >= usageTick-time.Second
			if book {
				booked = now
			}
			s.usagePass(book)
			if next := usageTickFor(currentUsageSettings().slice); next != tick {
				tick = next
				t.Reset(tick)
			}
		}
	}
}

// trackedRuns returns the runs this member holds, by project.
func (s *Server) trackedRuns() map[string]dispatchedRun {
	s.runHandleMu.Lock()
	defer s.runHandleMu.Unlock()
	out := make(map[string]dispatchedRun, len(s.runHandles))
	for dir, run := range s.runHandles {
		out[dir] = run
	}
	return out
}

// usagePass is one pass of watchUsage: the runtime meters of the runs this
// process holds kept alive, and with book their projects' cost rows booked and
// the host-wide budget checked.
func (s *Server) usagePass(book bool) {
	defer recoverGoroutine("usage pass")
	runs := s.trackedRuns()
	if len(runs) == 0 {
		return
	}
	db, err := openUsageDB()
	if err != nil {
		return
	}
	defer func() { _ = db.Close() }()
	l := usageLedger(db)
	for workDir, run := range runs {
		if run.ex == nil || run.handleID == "" || run.lost {
			continue
		}
		res, err := l.KeepAliveHandle(run.ex.ID(), run.handleID)
		switch {
		case err != nil:
			usageDropped("keep the runtime meter of workload "+run.handleID+" alive", err)
		case !res.Found:
			s.meterUnmeteredRun(l, workDir, run)
		}
		if book {
			bookRunCosts(db, workDir)
			s.holdToHostWideBudget(db, workDir)
		}
	}
}

// meterUnmeteredRun opens a meter for a run this member holds that has none —
// one dispatched by a hub build that kept no meter, adopted by this one, or
// one whose meter could not be opened at dispatch — from when this member
// began holding it, which is the earliest time it knows the run was live.
func (s *Server) meterUnmeteredRun(l *metering.Ledger, workDir string, run dispatchedRun) {
	runID := s.runIDOfHandle(run.ex, run.handleID)
	if runID == "" {
		runID = "handle:" + run.ex.ID() + "/" + run.handleID
	}
	since := run.tracked
	if since.IsZero() {
		since = time.Now()
	}
	customer, err := usageCustomer(l.DB(), workDir)
	if err != nil {
		return // tried again on the next pass
	}
	set := currentUsageSettings()
	if _, err := l.OpenRunMeter(metering.RunMeter{
		RunID: runID, CustomerID: customer, Project: policyProjectPath(workDir), ExecutorID: usageExecutor(l.DB(), run.ex),
		HandleExecutor: run.ex.ID(), HandleID: run.handleID, UnitPrice: set.prices.ExecutorSecond(), Slice: set.slice,
		StartedAt: since,
	}); err != nil {
		usageDropped("open a runtime meter for workload "+run.handleID, err)
	}
}

// runIDOfHandle returns the run id the hub minted for the workload, as its
// handle record carries it; "" when it records none.
func (s *Server) runIDOfHandle(ex executor.Executor, handleID string) string {
	store := controlPlaneHandleStore()
	if store == nil || ex == nil {
		return ""
	}
	recs, err := store.ListHandles(ex.ID())
	if err != nil {
		return ""
	}
	for _, rec := range recs {
		if rec.HandleID == handleID {
			return strings.TrimSpace(rec.Meta[executor.MetaRunID])
		}
	}
	return ""
}

// ── the cluster leader ───────────────────────────────────────────────────────

// watchUsageLedger is the cluster leader's half of the ledger: each minute it
// folds new events into the rollups, records the pools' storage for the hours
// that are over, and closes the meters no hub process has seen for
// metering.UnobservedAfter. A leader duty, so a cluster does each once.
func (s *Server) watchUsageLedger(ctx context.Context) {
	defer recoverGoroutine("watchUsageLedger")
	t := time.NewTicker(usageLeaderTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// New usage in the ledger moves what the Billing tab shows
			// (Task 20530): at most once a minute, on every member.
			if usageLeaderPass() > 0 {
				s.billingChanged()
			}
		}
	}
}

// usageLeaderPass is one pass of watchUsageLedger. It returns how many
// events it rolled up.
func usageLeaderPass() (rolled int) {
	defer recoverGoroutine("usage leader pass")
	db, err := openUsageDB()
	if err != nil {
		return 0
	}
	defer func() { _ = db.Close() }()
	l := usageLedger(db)
	if _, err := l.SweepUnobserved(metering.UnobservedAfter); err != nil {
		usageDropped("close the runtime meters nobody holds", err)
	}
	if _, err := l.RecordPoolStorage(currentUsageSettings().prices); err != nil {
		usageDropped("record pool storage", err)
	}
	rolled, err = l.RollUp()
	if err != nil {
		usageDropped("roll up usage", err)
	}
	// A pool revoked by an older hub process leaves its dedicated nodes'
	// record open (Task 20525); it ends when the pool was revoked.
	if _, err := db.CloseRevokedPoolNodes(); err != nil {
		usageDropped("close the node records of revoked executor pools", err)
	}
	return rolled
}

// ── what the relays, the egress proxy and helpers measured ──────────────────

// relayCallUSD prices a relayed response from the API's own counts, cache
// reads and writes at their own rates.
func relayCallUSD(sp claudeproxy.Spend) float64 {
	usd, _ := cost.EstimateCached(sp.Model, cost.CachedUsage{
		Input: sp.Input, Output: sp.Output, CacheRead: sp.CacheRead,
		CacheWrite5m: sp.CacheWrite - sp.CacheWrite1h, CacheWrite1h: sp.CacheWrite1h,
	})
	return usd
}

// recordRelayUsage records what a relayed response spent, as the API counted
// it, off the response's own goroutine: the relay calls it once the body has
// gone to the client, which then waits for nothing but the handler's return.
// It writes through db, the relay's own handle on the control plane, which the
// relay closes when it stops — a write still in flight then fails and is
// counted dropped — or through a handle of its own when the relay has none.
// by is the hub process the relay runs in, which it read when it started.
func recordRelayUsage(db *statedb.DB, by, source string, sess *claudeproxy.Session, sp claudeproxy.Spend, usd float64) {
	if sess == nil || (sp.Tokens() <= 0 && usd <= 0) {
		return
	}
	w := queuedRelayUsage{source: source, sessionID: sess.ID, project: strings.TrimSpace(sess.Project),
		runID: sess.RunID, executorID: sess.ExecutorID, requestID: sp.RequestID, tokens: sp.Tokens(), usd: usd,
		at: time.Now()}
	if source == metering.SourceCIRelay && sess.RunID != "" {
		// A pipeline's run id is GitHub's, not a cloop run.
		w.runID = "ci:" + sess.RunID
	}
	// Read here, not on the goroutine below: which control plane the
	// response belongs to is the one it was relayed for.
	dir := controlPlaneDir()
	relayUsageInFlight.Add(1)
	go func() {
		defer relayUsageInFlight.Add(-1)
		defer recoverGoroutine("record relayed usage")
		if db == nil {
			if strings.TrimSpace(dir) == "" {
				return
			}
			opened, err := statedb.Open(state.DBPath(dir))
			if err != nil {
				metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindModelTokens, metering.KindModelCostUSD)
				usageDropped("record relayed response "+w.requestID+" of session "+w.sessionID, err)
				return
			}
			defer func() { _ = opened.Close() }()
			db = opened
		}
		writeRelayUsage(metering.New(db, by), w)
	}()
}

// relayUsageInFlight counts the relayed responses whose usage is being
// written, for a caller that must know they are all on the ledger (tests).
var relayUsageInFlight atomic.Int64

// waitRelayUsage waits up to timeout for every relayed response's usage being
// written to be written, and reports whether it was.
func waitRelayUsage(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for relayUsageInFlight.Load() > 0 {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true
}

// queuedRelayUsage is one relayed response's spend, on its way to the ledger.
type queuedRelayUsage struct {
	source, sessionID, project, runID, executorID, requestID string
	tokens                                                   int64
	usd                                                      float64
	at                                                       time.Time
}

// usageRetries are the waits before each try at writing a relayed response's
// usage: once more while the control plane's write lock is held past its busy
// timeout, and no more. The events' ids make a repeated write harmless.
var usageRetries = []time.Duration{0, time.Second, 4 * time.Second}

// writeRelayUsage records one relayed response's spend through l; a lock held
// past the busy timeout is tried again, anything else gives up, and a response
// that is not written is counted dropped.
func writeRelayUsage(l *metering.Ledger, w queuedRelayUsage) {
	var err error
	for _, wait := range usageRetries {
		time.Sleep(wait)
		var events []metering.Event
		if events, err = relayUsageEvents(l.DB(), w); err == nil {
			if _, err = l.TryRecord(events...); err == nil {
				return
			}
		}
		if !errors.Is(err, statedb.ErrDBLocked) {
			break
		}
	}
	metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindModelTokens, metering.KindModelCostUSD)
	usageDropped("record relayed response "+w.requestID+" of session "+w.sessionID, err)
}

// relayUsageEvents builds a relayed response's events: under the customer of
// the project its session names, and its executor as the ledger names it.
func relayUsageEvents(db *statedb.DB, w queuedRelayUsage) ([]metering.Event, error) {
	customer, err := usageCustomer(db, w.project)
	if err != nil {
		return nil, err
	}
	return metering.ModelEvents(metering.ModelCall{
		CustomerID: customer, Project: w.project, RunID: w.runID, ExecutorID: usageExecutorID(db, w.executorID),
		Source: w.source, Key: []string{w.sessionID, w.requestID}, Tokens: w.tokens, USD: w.usd, OccurredAt: w.at,
	}), nil
}

// usageExecutorID is usageExecutor for an executor known by its id.
func usageExecutorID(db *statedb.DB, id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	if pool, err := db.PoolOfRunner(id); err == nil && pool != "" {
		return "pool:" + pool
	}
	return id
}

// recordEgressUsage records the bytes a run's egress session moved, once,
// when the session ends here.
func recordEgressUsage(r *runEgress) {
	if r == nil || r.sess == nil {
		return
	}
	executorID := r.sess.ExecutorID
	if executorID == "" {
		executorID = r.executorID
	}
	db, err := openUsageDB()
	if err != nil {
		if r.sess.BytesUp()+r.sess.BytesDown() > 0 {
			metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindEgressBytes)
			usageDropped("record egress session "+r.sess.ID, err)
		}
		return
	}
	defer func() { _ = db.Close() }()
	recordEgressSession(db, r.sess.ID, r.workDir, r.sess.RunID, executorID, r.sess.BytesUp()+r.sess.BytesDown())
}

// recordEgressRecordUsage records what an egress session moved from its
// record, for a session that ends with no hub process serving it: its run
// ended, or its executor was lost, while it was suspended. The counters are
// the last its holder checkpointed. The event's id is the one a live close
// would have written, so a session recorded both ways is recorded once.
func recordEgressRecordUsage(db *statedb.DB, row statedb.ProxySessionRow) {
	var c struct {
		BytesUp   int64 `json:"bytes_up"`
		BytesDown int64 `json:"bytes_down"`
	}
	if db == nil || json.Unmarshal([]byte(row.Counters), &c) != nil {
		return
	}
	recordEgressSession(db, row.SessionID, row.ProjectID, row.RunID, row.ExecutorID, max(c.BytesUp, 0)+max(c.BytesDown, 0))
}

// recordEgressSession records one egress session's bytes through db.
func recordEgressSession(db *statedb.DB, sessionID, workDir, runID, executorID string, bytes int64) {
	if bytes <= 0 || sessionID == "" {
		return
	}
	customer, err := usageCustomer(db, workDir)
	if err != nil {
		metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindEgressBytes)
		usageDropped("tell whose egress session "+sessionID+" is", err)
		return
	}
	e := metering.Event{
		ID:         metering.EventID(metering.SourceEgressProxy, sessionID, metering.KindEgressBytes),
		CustomerID: customer, Project: policyProjectPath(workDir), RunID: runID,
		ExecutorID: usageExecutorID(db, executorID), Kind: metering.KindEgressBytes, Quantity: float64(bytes),
		UnitPrice: currentUsageSettings().prices.EgressByte(), Source: metering.SourceEgressProxy, OccurredAt: time.Now(),
	}
	if _, err := usageLedger(db).Record(e); err != nil {
		usageDropped("record egress session "+sessionID, err)
	}
}

// recordHelperUsage records the time a helper workload held ex.
func recordHelperUsage(runID string, ex executor.Executor, workDir string, start, end time.Time) {
	if ex == nil || runID == "" {
		return
	}
	db, err := openUsageDB()
	if err != nil {
		metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindExecutorSeconds)
		usageDropped("record helper "+runID, err)
		return
	}
	defer func() { _ = db.Close() }()
	customer, err := usageCustomer(db, workDir)
	if err != nil {
		metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindExecutorSeconds)
		usageDropped("tell whose helper "+runID+" is", err)
		return
	}
	e, ok := metering.HelperEvent(metering.HelperSpan{
		RunID: runID, CustomerID: customer, Project: policyProjectPath(workDir), ExecutorID: usageExecutor(db, ex),
		Start: start, End: end, UnitPrice: currentUsageSettings().prices.ExecutorSecond(),
	})
	if !ok {
		return
	}
	if _, err := usageLedger(db).Record(e); err != nil {
		usageDropped("record helper "+runID, err)
	}
}

// closeLostRunUsage closes the runtime meter of a run whose executor was lost,
// at the last time a hub process saw it live.
func closeLostRunUsage(executorID, handleID string) {
	if executorID == "" || handleID == "" {
		return
	}
	db, err := openUsageDB()
	if err != nil {
		metering.Dropped(hubmetrics.UsageDroppedStoreError, metering.KindExecutorSeconds)
		usageDropped("close the runtime meter of lost workload "+handleID, err)
		return
	}
	defer func() { _ = db.Close() }()
	if _, err := usageLedger(db).CloseHandleAtLastSight(executorID, handleID); err != nil {
		usageDropped("close the runtime meter of lost workload "+handleID, err)
	}
}
