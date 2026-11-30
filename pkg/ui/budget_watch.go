package ui

// budget_watch.go: the cluster leader's watch over customers' budgets (Task
// 20527).
//
// Every dispatch and every task boundary decides a customer's hold for itself
// (customer_budget.go, budget_run_api.go), so nothing is let through while the
// leader is away. What the leader adds is what has to happen once:
//
//   - the start and the end of each hold, recorded in customer_budget_holds
//     with its audit row in one transaction that moves the hold from the
//     state the leader read — so a new leader taking over in the middle of a
//     period, or two members briefly both leading, record each change once;
//   - each alert threshold a customer's spend crossed this period, recorded
//     once per threshold, cap and period with the notice the approvals
//     notifier delivers to its webhooks;
//   - when a hold starts, the runs a customer's projects have waiting in an
//     executor pool's queue are taken out of it, their projects paused
//     customer_budget; when it lifts, the projects it paused are resumed.
//
// A pass runs every minute, and at once when this member — or, through the
// bus, another, or the CLI — changed a budget, a credit or a billing status.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/approvalnotify"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/customerbudget"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// invalidateBudgets is the bus invalidation a budget, credit or billing change
// publishes.
const invalidateBudgets = "customer_budgets"

// budgetWatchPoll is how often the leader evaluates every budget with nothing
// nudging it: often enough that an alert goes out, and a hold of reached caps
// is recorded, within a minute of the ledger showing it.
const budgetWatchPoll = time.Minute

// budgetWatchState is this member's budget watcher plumbing.
type budgetWatchState struct {
	once  sync.Once
	nudge chan struct{}

	mu sync.Mutex
	// poll is how often a pass runs with nothing nudging it; tests shorten it.
	poll time.Duration
	// alerted holds the alert keys this member has seen recorded, so an
	// alert crossed for the rest of a period costs no write per pass.
	alerted map[string]bool
	// pruned is when alerts of past periods were last pruned.
	pruned time.Time
	// heldSeen is since when this process has seen each customer held, for
	// the grace a run is given with no leader recording the hold; interrupted
	// when it stopped each held run, by its workload's handle.
	heldSeen    map[string]time.Time
	interrupted map[string]time.Time
}

func (st *budgetWatchState) nudges() chan struct{} {
	st.once.Do(func() { st.nudge = make(chan struct{}, 1) })
	return st.nudge
}

// nudgeBudgetWatch asks for a pass now: here, and — through the bus — on
// whichever member leads.
func (s *Server) nudgeBudgetWatch() {
	s.forgetCustomerHolds()
	s.nudgeLocalBudgetWatch()
	s.publishInvalidate(invalidateBudgets, nil)
	// The Billing tab shows the budgets too (Task 20530); the bus notice
	// above owes the other members' dashboards theirs.
	s.oweBilling(nil)
}

func (s *Server) nudgeLocalBudgetWatch() {
	select {
	case s.budgetWatch.nudges() <- struct{}{}:
	default:
	}
}

// AnnounceBudgetChange tells running hub processes that a customer's budget,
// credit or billing status changed, for a writer with no hub in its process
// (`cloop customer budget set`).
func AnnounceBudgetChange(db *statedb.DB, origin, customerID string) error {
	if db == nil {
		return fmt.Errorf("no database")
	}
	payload, err := json.Marshal(map[string]string{"customer": customerID})
	if err != nil {
		return err
	}
	_, err = db.AppendHubEvents([]statedb.HubEventRow{{
		Origin: origin, Topic: busTopicInvalidate, Key: invalidateBudgets,
		Payload: string(payload), CreatedAt: time.Now(),
	}})
	return err
}

// watchCustomerBudgets is the leader duty. It returns when ctx ends.
func (s *Server) watchCustomerBudgets(ctx context.Context) {
	defer recoverGoroutine("watchCustomerBudgets")
	st := &s.budgetWatch
	st.mu.Lock()
	poll := st.poll
	st.mu.Unlock()
	if poll <= 0 {
		poll = budgetWatchPoll
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	s.budgetPass(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-st.nudges():
		}
		if ctx.Err() != nil {
			return
		}
		s.budgetPass(ctx)
	}
}

// BudgetPass runs one pass of the watch now, for a process that serves the
// hub's Handler without Run, and for tests.
func (s *Server) BudgetPass(ctx context.Context) { s.budgetPass(ctx) }

// budgetPass evaluates every customer a budget, a billing status or a hold
// applies to.
func (s *Server) budgetPass(ctx context.Context) {
	defer recoverGoroutine("customer budget pass")
	if !s.customersExist() {
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		return
	}
	defer db.Close()
	ids, err := customerbudget.Customers(db)
	if err != nil {
		s.log().Warn(logger.EventAuthz, 0, "customer budgets: cannot list the budgets to evaluate",
			map[string]interface{}{"error": err.Error()})
		return
	}
	me := s.hubInstanceID()
	if me == "" {
		me = leaseHolderIDOrProcess()
	}
	store := s.customerStore()
	var alerts []approvalnotify.Notice
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		c, known := store.Get(id)
		slug := id
		if known {
			slug = c.Slug
		}
		status, err := s.budgetStatus(db, id, slug)
		if err != nil {
			s.log().Warn(logger.EventAuthz, 0, "customer budgets: cannot evaluate a customer's budget",
				map[string]interface{}{"customer": id, "error": err.Error()})
			continue
		}
		s.recordHoldTransition(db, status, me)
		alerts = append(alerts, s.recordBudgetAlerts(db, status, c, me)...)
		// The runs the hold stopped go on once nothing holds the customer:
		// decided every pass from what is on record, not only on a hold's
		// recorded end, so a hold that came and went between two passes —
		// or one stopped at the customer boundary — still resumes them.
		if !status.Held() && (!known || c.Active()) {
			s.resumeStoppedRuns(db, id)
		}
	}
	if len(alerts) > 0 {
		// Delivered by the approvals notifier on its next pass, which this
		// asks for now; the dashboards hear that budgets moved.
		s.nudgeLocalApprovalNotify()
		s.broadcastBudgetEvent("alert")
	}
	s.pruneBudgetAlerts(db)
}

// recordHoldTransition records a change of the hold on st's customer, once,
// and does what follows from it.
func (s *Server) recordHoldTransition(db *statedb.DB, st customerbudget.Status, me string) {
	current, held, err := db.GetCustomerBudgetHold(st.CustomerID)
	if err != nil {
		return
	}
	next := customerbudget.HoldRow(st, me)
	if !held && next == nil {
		return
	}
	var expect *statedb.CustomerBudgetHoldRow
	if held {
		expect = &current
	}
	if held && next != nil && current.Same(*next) && current.Detail == next.Detail {
		return
	}
	moved, err := db.TransitionCustomerBudgetHold(st.CustomerID, expect, next, budgetHoldAudit(st, me))
	if err != nil {
		s.log().Warn(logger.EventAuthz, 0, "customer budgets: cannot record a hold",
			map[string]interface{}{"customer": st.CustomerID, "error": err.Error()})
		return
	}
	if !moved {
		return
	}
	s.forgetCustomerHolds()
	s.publishInvalidate(invalidateBudgets, map[string]string{"customer": st.CustomerID})
	s.oweBilling([]string{st.CustomerID})
	s.budgetPoolsChanged(st.CustomerID)
	s.broadcastBudgetEvent("hold")
	if next != nil {
		s.log().Info(logger.EventAuthz, 0, "customer budgets: a customer's runs are held",
			map[string]interface{}{"customer": st.CustomerID, "code": next.Code, "detail": next.Detail})
		s.holdQueuedPoolRuns(st)
		return
	}
	s.log().Info(logger.EventAuthz, 0, "customer budgets: the hold on a customer's runs lifted",
		map[string]interface{}{"customer": st.CustomerID})
}

// budgetHoldAudit is the audit row a hold transition commits with.
func budgetHoldAudit(st customerbudget.Status, me string) statedb.CustomerBudgetAudit {
	return func(c statedb.CustomerBudgetChange) ([]*statedb.AuditEvent, error) {
		action := auditaction.ActionCustomerBudgetHold
		payload := map[string]any{"customer": c.Customer.ID, "slug": c.Customer.Slug, "period": st.Period,
			"currency": st.Currency, "via": "leader"}
		h := c.HoldNext
		if h == nil {
			action = auditaction.ActionCustomerBudgetRelease
			h = c.HoldPrev
		}
		if h != nil {
			payload["code"], payload["reasons"], payload["detail"] = h.Code, h.Reasons, h.Detail
			if !h.ResumesAt.IsZero() {
				payload["resumes_at"] = h.ResumesAt.UTC().Format(time.RFC3339)
			}
		}
		if c.HoldPrev != nil && c.HoldNext != nil {
			payload["previous"] = map[string]any{"code": c.HoldPrev.Code, "reasons": c.HoldPrev.Reasons}
		}
		return []*statedb.AuditEvent{{Actor: "system", EventType: string(action), EntityType: "customer",
			EntityID: c.Customer.ID, Payload: statedb.MarshalAuditPayload(payload)}}, nil
	}
}

// recordBudgetAlerts records each threshold st's spend crossed that is not
// recorded yet, returning the notices this call recorded.
func (s *Server) recordBudgetAlerts(db *statedb.DB, st customerbudget.Status, c customer.Customer, me string) []approvalnotify.Notice {
	if len(st.Crossed) == 0 {
		return nil
	}
	var admins []string
	for _, m := range c.Members {
		if m.Role == customer.RoleAdmin {
			admins = append(admins, m.IdentityKey)
		}
	}
	now := s.clock().UTC()
	var fresh []approvalnotify.Notice
	for _, x := range st.Crossed {
		key := x.Key(st.CustomerID, st.Period)
		s.budgetWatch.mu.Lock()
		seen := s.budgetWatch.alerted[key]
		s.budgetWatch.mu.Unlock()
		if seen {
			continue
		}
		period := st.Period
		if x.Source == customerbudget.SourceCredit {
			period = "credit"
		}
		n := approvalnotify.Notice{Event: config.NotifyEventBudgetThreshold, At: now, AlertKey: key,
			CustomerID: st.CustomerID, Customer: st.Customer, CustomerName: c.Label(), Period: st.Period,
			BudgetSource: x.Source, BudgetScope: string(x.Scope), BudgetMode: string(st.Mode), Threshold: x.Threshold,
			Cap: x.Cap, Spent: x.Spent, Currency: st.Currency, Recipients: admins}
		payload, err := json.Marshal(n)
		if err != nil {
			continue
		}
		wrote, err := db.RecordCustomerBudgetAlert(statedb.CustomerBudgetAlertRow{Key: key, CustomerID: st.CustomerID,
			Period: period, RecordedAt: now, RecordedBy: me}, n.Key(), n.Event, string(payload),
			budgetAlertAudit(st, x))
		if err != nil {
			fmt.Fprintf(os.Stderr, "[customer-budget] record alert %s: %v\n", key, err)
			continue
		}
		s.budgetWatch.mu.Lock()
		if s.budgetWatch.alerted == nil || len(s.budgetWatch.alerted) > 4096 {
			s.budgetWatch.alerted = map[string]bool{}
		}
		s.budgetWatch.alerted[key] = true
		s.budgetWatch.mu.Unlock()
		if wrote {
			fresh = append(fresh, n)
		}
	}
	return fresh
}

// budgetAlertAudit is the audit row an alert commits with.
func budgetAlertAudit(st customerbudget.Status, x customerbudget.Crossing) statedb.CustomerBudgetAudit {
	return func(c statedb.CustomerBudgetChange) ([]*statedb.AuditEvent, error) {
		payload := map[string]any{"customer": c.Customer.ID, "slug": c.Customer.Slug, "period": st.Period,
			"source": x.Source, "scope": string(x.Scope), "threshold": x.Threshold, "cap": x.Cap, "spent": x.Spent,
			"currency": st.Currency, "mode": string(st.Mode)}
		return []*statedb.AuditEvent{{Actor: "system", EventType: string(auditaction.ActionCustomerBudgetThreshold),
			EntityType: "customer", EntityID: c.Customer.ID, Payload: statedb.MarshalAuditPayload(payload)}}, nil
	}
}

// pruneBudgetAlerts drops, about once a day, the alerts of periods more than
// a year gone: their thresholds are never evaluated again.
func (s *Server) pruneBudgetAlerts(db *statedb.DB) {
	now := s.clock()
	s.budgetWatch.mu.Lock()
	due := now.Sub(s.budgetWatch.pruned) > 24*time.Hour
	if due {
		s.budgetWatch.pruned = now
	}
	s.budgetWatch.mu.Unlock()
	if !due {
		return
	}
	cutoff := customerbudget.PeriodAt(now.AddDate(-1, 0, 0)).Key()
	if _, err := db.PruneCustomerBudgetAlerts(cutoff, 5000); err != nil {
		fmt.Fprintf(os.Stderr, "[customer-budget] prune alerts: %v\n", err)
	}
}

// broadcastBudgetEvent tells this hub's dashboards that budgets moved: the
// same opaque customers_update a customer change sends, which names nothing.
func (s *Server) broadcastBudgetEvent(event string) {
	if raw, err := json.Marshal(map[string]any{"event": "budget_" + event}); err == nil {
		s.deliverToAll(wsMessage{Type: "customers_update", Data: raw})
	}
}

// budgetPoolsChanged tells the executor pools of a customer their feed
// changed: a held customer's pools are refused any scale-up, a released
// one's may grow again.
func (s *Server) budgetPoolsChanged(customerID string) {
	store := s.customerStore()
	if store == nil {
		return
	}
	for _, p := range store.Owned(customerID)[customer.ResourcePool] {
		s.poolChanged(p)
	}
}

// holdQueuedPoolRuns takes the held customer's runs out of every executor
// pool's queue — its own pools', which start no runner while it is held, and
// shared pools', whose runners would only be refused them at the hand-over —
// and their projects say why instead. A feature's run is its project's.
func (s *Server) holdQueuedPoolRuns(st customerbudget.Status) {
	if st.Hold == nil {
		return
	}
	pools, err := s.poolStore()
	if err != nil {
		return
	}
	queue, err := pools.DB().ListPoolQueue("", statedb.PoolQueueWaiting)
	if err != nil {
		return
	}
	for _, q := range queue {
		// The customer's own pools run its projects alone; a pool no customer
		// owns may run anybody's, so its queue is read entry by entry.
		owner, err := pools.DB().ProjectCustomer(policyProjectPath(q.ProjectPath))
		if err != nil || owner != st.CustomerID {
			continue
		}
		{
			moved, err := pools.DB().MovePoolQueueEntry(q.ID, []string{statedb.PoolQueueWaiting},
				statedb.PoolQueueCancelled, "its customer's runs are held", time.Now())
			if err != nil || !moved {
				continue
			}
			s.settleClosedPoolRun(q, "cancelled", "its customer's runs are held", "system")
			s.holdProjectForBudget(q.ProjectPath, st.Hold, "refused")
		}
	}
}

// resumeStoppedRuns resumes the runs the hold on customerID stopped, now that
// nothing holds it: each is taken off the record — by one member, once — and
// given a pause that is due now, which the auto-resume sweep's own checks then
// act on: the account it acts for, the executor it would use, and
// ui.auto_resume_on_cap_reset. A project somebody started since, or paused for
// something else, is left to them.
func (s *Server) resumeStoppedRuns(db *statedb.DB, customerID string) {
	rows, err := db.ListCustomerBudgetStopped(customerID)
	if err != nil || len(rows) == 0 {
		return
	}
	now := s.clock().UTC()
	for _, row := range rows {
		// A run still going — on its way to the pause it was told to take, or
		// putting its task back after the hub stopped it — keeps its record
		// for the pass after it has.
		if s.projectExecuting(row.Project) {
			continue
		}
		st, err := state.LoadLite(row.Project)
		if err != nil || st == nil {
			continue
		}
		taken, err := db.TakeCustomerBudgetStopped(row.Project)
		if err != nil || !taken {
			continue
		}
		if st.Status != "paused" || st.PauseReason == nil {
			continue
		}
		switch st.PauseReason.Code {
		case pausereason.CodeCustomerBudget, pausereason.CodeCancelled:
			// A run that stopped itself on the hold, or that the hub stopped
			// because it could not be told (budgetRunsPass).
		default:
			// Paused for something else since: a person's to decide.
			continue
		}
		due := now
		detail := st.PauseReason.Detail
		if st.PauseReason.Code != pausereason.CodeCustomerBudget {
			detail = "its customer's hold stopped the run, and has lifted"
		}
		st.SetPaused(pausereason.NewUntil(pausereason.CodeCustomerBudget, detail, due))
		if err := st.SaveRunStatus(); err != nil {
			continue
		}
		s.broadcastStateDiff(row.Project, st)
		// Restarted one at a time by the resumer runEnded hands its restarts
		// to, with the sweep's checks and routing; a process that is not
		// running one, or whose resumer is backed up, leaves the pause to the
		// sweep, which restarts a budget pause that is due in the same way.
		s.queueResumeAtOnce(row.Project)
	}
}

// ── runs that cannot be told ─────────────────────────────────────────────────

// watchBudgetRuns is every member's, not the leader's: a member stops the runs
// it holds whose customer is held and that cannot be told so at a task
// boundary — dispatched without a budget session, because their executor
// could not reach the hub, or by a build older than this one. A run that can
// be told stops itself before its next task; one that cannot would otherwise
// go on spending for as long as its plan lasts. It is interrupted, as a spent
// identity budget's run is: the task in flight goes back to pending.
func (s *Server) watchBudgetRuns(ctx context.Context) {
	defer recoverGoroutine("watchBudgetRuns")
	s.budgetWatch.mu.Lock()
	poll := s.budgetWatch.poll
	s.budgetWatch.mu.Unlock()
	if poll <= 0 {
		poll = budgetWatchPoll
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.budgetRunsPass()
		}
	}
}

// budgetRunsPass is one pass of watchBudgetRuns.
func (s *Server) budgetRunsPass() {
	defer recoverGoroutine("customer budget runs pass")
	if !s.customersExist() {
		return
	}
	runs := s.trackedRuns()
	if len(runs) == 0 {
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		return
	}
	defer db.Close()
	now := s.clock()
	held := map[string]bool{}
	for workDir, run := range runs {
		if run.handedOver || run.lost || !run.settling.IsZero() {
			continue
		}
		id, err := db.ProjectCustomer(policyProjectPath(workDir))
		if err != nil || id == "" {
			continue
		}
		hold, err := s.cachedCustomerHold(id)
		if err != nil || hold == nil {
			continue
		}
		held[id] = true
		since := s.noteHeldSeen(id, now)
		if run.stopRequested {
			// Stopped once already, by the hub or a person: a workload still
			// going well after that is not putting its task back, and is
			// killed — the driver's word, which a sandbox cannot refuse.
			if at, ok := s.budgetInterrupted(run.handleID); ok && now.Sub(at) > budgetKillAfter {
				s.killRunForBudget(workDir, run, hold)
			}
			continue
		}
		why := ""
		switch {
		case !runAsksAboutBudget(db, run.handleID):
			why = "This run cannot be told so at a task boundary — it has no session to ask the hub with — so the " +
				"hub stops it now"
		case s.heldLongerThan(db, id, budgetStopGrace) || now.Sub(since) > budgetStopGrace:
			// It can be told, and has not stopped: a task longer than the
			// grace, or a run that does not ask — an older build, an agent
			// that keeps its orchestrator from asking. Spend is bounded by
			// the grace either way, measured from the hold on record or, with
			// no leader recording one, from when this process first saw it.
			why = fmt.Sprintf("This run has not stopped at a task boundary within %s of the hold, so the hub stops it "+
				"now", budgetStopGrace)
		default:
			continue
		}
		state.LogEvent(workDir, state.EventRow{Type: state.EventCustomerBudget, Step: state.NoStep, Message: hold.Detail +
			". " + why + "; the task it was working on goes back to pending, and the run is resumed once the hold lifts."})
		s.broadcastLog(workDir, "cloop: "+hold.Detail+" — stopping the run\n")
		recordBudgetStopped(db, workDir, id, "the hub")
		s.auditBudgetRun(workDir, hold, "stopped", "")
		s.noteBudgetInterrupted(run.handleID, now)
		s.stopRunForBudget(workDir)
	}
	s.forgetUnheldSeen(held)
}

// budgetKillAfter is how long a held customer's run the hub stopped may take
// to put its task back and exit before the hub kills it.
var budgetKillAfter = 10 * time.Minute

// noteHeldSeen returns since when this process has seen customerID held,
// starting the clock now if it had not.
func (s *Server) noteHeldSeen(customerID string, now time.Time) time.Time {
	s.budgetWatch.mu.Lock()
	defer s.budgetWatch.mu.Unlock()
	if s.budgetWatch.heldSeen == nil {
		s.budgetWatch.heldSeen = map[string]time.Time{}
	}
	if at, ok := s.budgetWatch.heldSeen[customerID]; ok {
		return at
	}
	s.budgetWatch.heldSeen[customerID] = now
	return now
}

// forgetUnheldSeen drops the clocks of customers no run here is held by.
func (s *Server) forgetUnheldSeen(held map[string]bool) {
	s.budgetWatch.mu.Lock()
	defer s.budgetWatch.mu.Unlock()
	for id := range s.budgetWatch.heldSeen {
		if !held[id] {
			delete(s.budgetWatch.heldSeen, id)
		}
	}
	if len(s.budgetWatch.interrupted) > 1024 {
		clear(s.budgetWatch.interrupted)
	}
}

// noteBudgetInterrupted and budgetInterrupted keep when the hub stopped a
// held customer's run, by its workload's handle.
func (s *Server) noteBudgetInterrupted(handleID string, at time.Time) {
	s.budgetWatch.mu.Lock()
	defer s.budgetWatch.mu.Unlock()
	if s.budgetWatch.interrupted == nil {
		s.budgetWatch.interrupted = map[string]time.Time{}
	}
	s.budgetWatch.interrupted[handleID] = at
}

func (s *Server) budgetInterrupted(handleID string) (time.Time, bool) {
	s.budgetWatch.mu.Lock()
	defer s.budgetWatch.mu.Unlock()
	at, ok := s.budgetWatch.interrupted[handleID]
	return at, ok
}

// killRunForBudget kills a held customer's run that did not exit when the hub
// stopped it.
func (s *Server) killRunForBudget(workDir string, run dispatchedRun, hold *quota.CustomerHold) {
	if run.ex == nil {
		return
	}
	s.budgetWatch.mu.Lock()
	delete(s.budgetWatch.interrupted, run.handleID)
	s.budgetWatch.mu.Unlock()
	state.LogEvent(workDir, state.EventRow{Type: state.EventCustomerBudget, Step: state.NoStep, Message: hold.Detail +
		fmt.Sprintf(". The run did not exit within %s of being stopped, so the hub kills it.", budgetKillAfter)})
	s.auditBudgetRun(workDir, hold, "killed", "")
	ctx, cancel := context.WithTimeout(context.Background(), runStopTimeout)
	defer cancel()
	_ = run.ex.Signal(ctx, run.handleID, executor.SignalKill)
}

// budgetStopGrace is how long a held customer's run that can be told at its
// task boundary is given to stop there before the hub stops it.
var budgetStopGrace = time.Hour

// heldLongerThan reports whether the hold on customerID on record started more
// than d ago. A hold the leader has not recorded yet has not.
func (s *Server) heldLongerThan(db *statedb.DB, customerID string, d time.Duration) bool {
	h, held, err := db.GetCustomerBudgetHold(customerID)
	return err == nil && held && !h.Since.IsZero() && s.clock().Sub(h.Since) > d
}

// runAsksAboutBudget reports whether the workload with handleID holds a run
// session that asks about its customer's budget at each task boundary.
func runAsksAboutBudget(db *statedb.DB, handleID string) bool {
	for _, id := range liveKnowledge.idsForHandle(handleID) {
		row, err := db.GetProxySession(statedb.ProxySessionKnowledge, id)
		if err != nil || !row.Open() {
			continue
		}
		var scope knowledgeScope
		if json.Unmarshal([]byte(row.Scope), &scope) == nil && scope.Budget {
			return true
		}
	}
	return false
}
