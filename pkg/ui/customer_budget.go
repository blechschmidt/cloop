package ui

// customer_budget.go: a customer's budget, credit and billing standing at the
// hub (Task 20527).
//
// pkg/customerbudget decides from the usage ledger what a customer spent this
// month and whether its runs are held; pkg/quota names the hold. This file is
// where the hub acts on it:
//
//   - every dispatch asks customerAdmitsRun (customers.go), which refuses a
//     held customer's run with the hold — so a person's Start, an automatic
//     resume, a failover, a pool's queue and a dashboard helper are all
//     refused alike — and the project that was to run is paused
//     customer_budget, saying why, instead of failing;
//   - a run already going asks at each task boundary (budget_run_api.go) and
//     pauses itself there, rather than being killed mid-task;
//   - a pause of reached caps alone carries the period's end as its
//     ResumesAt, which the auto-resume sweep acts on as it does a usage
//     cap's; the cluster leader also resumes a customer's paused projects as
//     soon as its hold lifts earlier (budget_watch.go);
//   - the pool feed refuses a held customer's pools any scale-up.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/claudeproxy"
	"github.com/blechschmidt/cloop/pkg/customerbudget"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// dispatchBudgetHub is the Server whose configuration (the billing currency)
// and clock the package-level dispatch check reads a customer's budget with.
// Nil before a hub opened its customer store: no customers, nothing to check.
var dispatchBudgetHub atomic.Pointer[Server]

// budgetNow is the clock a budget is evaluated at: the hub's, so a test that
// moves the hub's clock to the next month moves the budget period with it.
func budgetNow() time.Time {
	if s := dispatchBudgetHub.Load(); s != nil {
		return s.clock()
	}
	return time.Now()
}

// budgetRates is what the dispatch check knows of currencies.
func budgetRates() customerbudget.Rates {
	if s := dispatchBudgetHub.Load(); s != nil {
		return s.billingRates()
	}
	return customerbudget.Rates{}
}

// billingRates reads the hub's billing currency and its rate from USD from
// the hub's configuration, overlay included. An unreadable configuration is
// USD: a budget in another currency then cannot be checked, and its customer
// is held (customerbudget.Status.Problem) rather than let through on spend
// read as nothing.
func (s *Server) billingRates() customerbudget.Rates {
	cfg, err := s.loadHubConfig()
	if err != nil || cfg == nil {
		return customerbudget.Rates{}
	}
	return customerbudget.Rates{Currency: cfg.Billing.CurrencyCode(), USDRate: cfg.Billing.RateFromUSD()}
}

// customerBudgetHold is the hold on customerID's runs now, nil for none, read
// from the control plane db.
func customerBudgetHold(db *statedb.DB, customerID, slug string) (*quota.CustomerHold, error) {
	st, err := customerbudget.Read(db, customerID, slug, budgetRates(), budgetNow())
	if err != nil {
		return nil, err
	}
	return st.Hold, nil
}

// budgetStatus evaluates customerID's budget now.
func (s *Server) budgetStatus(db *statedb.DB, customerID, slug string) (customerbudget.Status, error) {
	return customerbudget.Read(db, customerID, slug, s.billingRates(), s.clock())
}

// budgetPause is the pause a hold puts a run it stopped in: resumed by the
// hub at the hold's end, when it has one, or as soon as the hold lifts.
func budgetPause(h *quota.CustomerHold) pausereason.Reason {
	return pausereason.NewUntil(pausereason.CodeCustomerBudget, h.Detail, h.ResumesAt)
}

// refusedStartPause is the pause a hold leaves on a project whose start it
// refused. No run was going: nothing is resumed when the hold lifts, since
// starting one then would act for whoever ran the project last, not for the
// person who asked (and was refused before any of their own gates were
// checked). They press Run again.
func refusedStartPause(h *quota.CustomerHold) pausereason.Reason {
	return pausereason.New(pausereason.CodeCustomerBudget, h.Detail+". Press Run once the hold lifts.")
}

// asCustomerHold returns the hold err is, if it is one.
func asCustomerHold(err error) (*quota.CustomerHold, bool) {
	var h *quota.CustomerHold
	if errors.As(err, &h) && h != nil {
		return h, true
	}
	return nil, false
}

// holdProjectForBudget pauses workDir's project customer_budget for hold, when
// no run of it is executing: what a refused dispatch leaves on the project, so
// its card says why nothing runs. A project whose pause the hub would have
// resumed by itself — a usage cap, a run a hold stopped before — stays one the
// hub resumes, now once the hold lifts, and is recorded as a run the hold
// stopped. Any other project, whose start was refused, waits for a person
// (refusedStartPause). A project already paused as it would be is left alone.
// outcome names what was held in the audit row.
func (s *Server) holdProjectForBudget(workDir string, hold *quota.CustomerHold, outcome string) bool {
	if hold == nil || strings.TrimSpace(workDir) == "" || s.projectExecuting(workDir) {
		return false
	}
	st, err := state.LoadLite(workDir)
	if err != nil || st == nil {
		return false
	}
	resumable := st.Status == "paused" && st.PauseReason.ResumedByHub()
	if !resumable && st.PausedFor(pausereason.CodeCustomerBudget) {
		resumable = s.budgetStoppedHere(workDir)
	}
	want := refusedStartPause(hold)
	if resumable {
		want = budgetPause(hold)
		s.noteBudgetStopped(workDir, hold.CustomerID, "the hub")
	}
	if st.PausedFor(pausereason.CodeCustomerBudget) && st.PauseReason.Detail == want.Detail &&
		sameResume(st.PauseReason.ResumesAt, want.ResumesAt) {
		return false
	}
	st.SetPaused(want)
	if err := st.SaveRunStatus(); err != nil {
		s.log().Warn(logger.EventSessionStart, 0, "customer budget: could not record why the project's run is held",
			map[string]interface{}{"project": workDir, "error": err.Error()})
		return false
	}
	s.broadcastStateDiff(workDir, st)
	s.refreshProjectStatuses()
	s.broadcastProjectsUpdate()
	s.auditBudgetRun(workDir, hold, outcome, "")
	return true
}

// noteBudgetStopped records that customerID's hold stopped the run in workDir,
// for the hub to resume once the hold lifts. Best effort: a run whose stop
// could not be recorded is resumed by its pause's own time, or by a person.
func (s *Server) noteBudgetStopped(workDir, customerID, by string) {
	db, err := s.controlPlaneDB()
	if err != nil {
		return
	}
	defer db.Close()
	recordBudgetStopped(db, workDir, customerID, by)
}

// recordBudgetStopped is noteBudgetStopped on an open control plane.
func recordBudgetStopped(db *statedb.DB, workDir, customerID, by string) {
	if err := db.RecordCustomerBudgetStopped(statedb.CustomerBudgetStoppedRow{Project: workDir, CustomerID: customerID,
		StoppedAt: budgetNow(), StoppedBy: by}); err != nil {
		fmt.Fprintf(os.Stderr, "ui: %v\n", err)
	}
}

// clearBudgetStopped forgets a hold's stop of the run in workDir: a run of it
// was dispatched, so a person's later Stop is not overridden by a resume.
// Best effort, and nothing to do on a hub with no customers.
func clearBudgetStopped(workDir string) {
	dir := controlPlaneDir()
	if !dispatchMayMeetCustomers() || strings.TrimSpace(workDir) == "" || dir == "" {
		return
	}
	dbPath := state.DBPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		return
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return
	}
	defer db.Close()
	_, _ = db.TakeCustomerBudgetStopped(workDir)
}

// budgetStoppedHere reports whether a hold's stop of the run in workDir is on
// record.
func (s *Server) budgetStoppedHere(workDir string) bool {
	db, err := s.controlPlaneDB()
	if err != nil {
		return false
	}
	defer db.Close()
	id, err := db.ProjectCustomer(policyProjectPath(workDir))
	if err != nil || id == "" {
		return false
	}
	rows, err := db.ListCustomerBudgetStopped(id)
	if err != nil {
		return false
	}
	for _, r := range rows {
		if r.Project == workDir {
			return true
		}
	}
	return false
}

// sameResume reports whether two resume instants are the same, nil being none.
func sameResume(a, b *time.Time) bool {
	switch {
	case a == nil || b == nil:
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// auditBudgetRun records a run a customer's hold kept from starting
// (outcome "refused"), or stopped at a task boundary ("paused").
func (s *Server) auditBudgetRun(workDir string, hold *quota.CustomerHold, outcome, actor string) {
	if hold == nil {
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		return
	}
	defer db.Close()
	payload := map[string]any{"project": policyProjectPath(workDir), "customer": hold.CustomerID,
		"slug": hold.Customer, "code": string(hold.Code), "reasons": hold.Reasons, "period": hold.Period,
		"outcome": outcome, "detail": hold.Detail}
	if !hold.ResumesAt.IsZero() {
		payload["resumes_at"] = hold.ResumesAt.UTC().Format(time.RFC3339)
	}
	if actor == "" {
		actor = "system"
	}
	_ = db.AppendAuditEvent(&statedb.AuditEvent{Actor: actor, EventType: string(auditaction.ActionCustomerBudgetRunHeld),
		EntityType: "project", EntityID: policyProjectPath(workDir), Payload: statedb.MarshalAuditPayload(payload)})
	s.broadcastAuditAppend(auditaction.ActionCustomerBudgetRunHeld.String())
}

// projectBudgetHold is the hold on the customer of workDir's project now, and
// whether it is held. A project of no customer, and a hub with no customers,
// is never held; an answer that cannot be read is reported as held with no
// hold, so the caller keeps whatever pause stands and the dispatch, which
// fails closed, has the last word.
func (s *Server) projectBudgetHold(workDir string) (*quota.CustomerHold, bool) {
	if !s.customersExist() {
		return nil, false
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		return nil, true
	}
	defer db.Close()
	id, err := db.ProjectCustomer(policyProjectPath(workDir))
	if err != nil {
		return nil, true
	}
	if id == "" {
		return nil, false
	}
	slug := id
	if c, err := db.GetCustomer(id); err == nil {
		slug = c.Slug
	}
	hold, err := customerBudgetHold(db, id, slug)
	if err != nil {
		return nil, true
	}
	return hold, hold != nil
}

// ── the pool feed's view ─────────────────────────────────────────────────────

// budgetCacheTTL bounds how stale the hold the pool feed reports may be. The
// feed is computed on every controller poll and every dispatch tick; a hold
// read a few seconds late only delays a scale-down by as much, and every
// dispatch checks afresh.
const budgetCacheTTL = 15 * time.Second

// budgetCache is this process's recent answers to "is this customer held?",
// and to "whose is this project?" for the CI relay.
type budgetCache struct {
	mu      sync.Mutex
	entries map[string]budgetCacheEntry
	owners  map[string]budgetOwnerEntry
}

type budgetOwnerEntry struct {
	customerID string
	at         time.Time
}

type budgetCacheEntry struct {
	hold *quota.CustomerHold
	at   time.Time
}

// cachedCustomerHold is customerBudgetHold through the cache.
func (s *Server) cachedCustomerHold(customerID string) (*quota.CustomerHold, error) {
	customerID = strings.TrimSpace(customerID)
	if customerID == "" {
		return nil, nil
	}
	now := time.Now()
	s.budgets.mu.Lock()
	if e, ok := s.budgets.entries[customerID]; ok && now.Sub(e.at) < budgetCacheTTL {
		s.budgets.mu.Unlock()
		return e.hold, nil
	}
	s.budgets.mu.Unlock()
	db, err := s.controlPlaneDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	hold, err := customerBudgetHold(db, customerID, "")
	if err != nil {
		return nil, fmt.Errorf("read the budget of customer %s: %w", customerID, err)
	}
	s.budgets.mu.Lock()
	if s.budgets.entries == nil {
		s.budgets.entries = map[string]budgetCacheEntry{}
	}
	if len(s.budgets.entries) > 4096 {
		clear(s.budgets.entries)
	}
	s.budgets.entries[customerID] = budgetCacheEntry{hold: hold, at: now}
	s.budgets.mu.Unlock()
	return hold, nil
}

// forgetCustomerHolds drops the cached answers: a budget, a credit or a
// billing status changed here, or another member said so.
func (s *Server) forgetCustomerHolds() {
	s.budgets.mu.Lock()
	clear(s.budgets.entries)
	clear(s.budgets.owners)
	s.budgets.mu.Unlock()
}

// cachedProjectHold is the hold on the customer of the project at path, nil
// for none or for a project no customer owns, through the cache: for the CI
// relay, which asks on every request a pipeline makes.
func (s *Server) cachedProjectHold(path string) (*quota.CustomerHold, error) {
	path = policyProjectPath(strings.TrimSpace(path))
	if path == "" || !s.customersExist() {
		return nil, nil
	}
	now := time.Now()
	s.budgets.mu.Lock()
	owner, ok := s.budgets.owners[path]
	s.budgets.mu.Unlock()
	if !ok || now.Sub(owner.at) >= budgetCacheTTL {
		db, err := s.controlPlaneDB()
		if err != nil {
			return nil, err
		}
		id, err := db.ProjectCustomer(path)
		_ = db.Close()
		if err != nil {
			return nil, fmt.Errorf("read the customer of %s: %w", path, err)
		}
		owner = budgetOwnerEntry{customerID: id, at: now}
		s.budgets.mu.Lock()
		if s.budgets.owners == nil || len(s.budgets.owners) > 4096 {
			s.budgets.owners = map[string]budgetOwnerEntry{}
		}
		s.budgets.owners[path] = owner
		s.budgets.mu.Unlock()
	}
	if owner.customerID == "" {
		return nil, nil
	}
	return s.cachedCustomerHold(owner.customerID)
}

// ciAdmit is the CI relay's claudeproxy Admit hook: a call of a pipeline whose
// rule's project belongs to a held customer is refused. A hold that cannot be
// read lets the call through, as the run relay's budget check does, and the
// spend still lands on the ledger: the exchange refused new sessions already.
func (s *Server) ciAdmit(sess *claudeproxy.Session, _ string) *claudeproxy.Denial {
	if sess == nil {
		return nil
	}
	hold, err := s.cachedProjectHold(sess.Project)
	if err != nil || hold == nil {
		return nil
	}
	return &claudeproxy.Denial{Reason: claudeproxy.DenyBudget, Status: http.StatusForbidden,
		Message: hold.Detail + ". The CI relay refuses this pipeline's calls until the hold lifts"}
}
