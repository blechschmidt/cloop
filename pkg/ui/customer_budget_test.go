package ui

// Per-customer cost control at the hub (Task 20527): who may set and see a
// customer's budget, how a hold refuses a run and pauses its project, how the
// pause lifts when the budget period rolls over, what a running run is told at
// its task boundary, and that the cluster leader records each hold and each
// alert threshold once — across a change of leader too.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/customerbudget"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/knowledgerun"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// recordSpend records amount USD of model spend for customerID in the
// control plane under dir's ledger, at at.
func recordSpend(t *testing.T, dir, customerID, id string, amount float64, at time.Time) {
	t.Helper()
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l := metering.New(db, "test").WithClock(func() time.Time { return at.Add(time.Second) })
	if _, err := l.Record(metering.Event{ID: id, CustomerID: customerID, Kind: metering.KindModelCostUSD,
		Quantity: amount, Unit: metering.UnitUSD, UnitPrice: 1, Source: metering.SourceModelRelay, OccurredAt: at}); err != nil {
		t.Fatal(err)
	}
}

// putBudget writes a provider budget for customerID directly.
func putBudget(t *testing.T, dir, customerID string, mode customerbudget.Mode, caps customerbudget.Caps) {
	t.Helper()
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b := customerbudget.Budget{CustomerID: customerID, Currency: "usd", Mode: mode, Caps: caps,
		Thresholds: customerbudget.DefaultThresholds, UpdatedBy: "test"}
	if _, _, err := db.AsControlPlane().PutCustomerBudget(customerbudget.RowFromBudget(b), time.Now(), nil); err != nil {
		t.Fatal(err)
	}
}

// budgetAuditCount counts the control plane's audit rows of action about entity.
func budgetAuditCount(t *testing.T, dir string, action auditaction.Action, entity string) int {
	t.Helper()
	n := 0
	for _, e := range auditRowsOf(t, dir, action) {
		if entity == "" || e.EntityID == entity {
			n++
		}
	}
	return n
}

// TestCustomerBudgetRoutesKeepTheProvidersHalfToTheHub: a hub administrator
// sets the provider's caps, credit and billing status; the customer's own
// administrator sees them and sets caps of its own at or below them, and
// nothing more; another customer's people do not learn the customer exists.
func TestCustomerBudgetRoutesKeepTheProvidersHalfToTheHub(t *testing.T) {
	f := newCustomerFixture(t, true)
	useControlPlaneDir(t, f.srv.WorkDir)
	path := "/api/customers/acme/budget"

	code, body := f.call(t, acmeAdminEmail, http.MethodGet, path, nil)
	if code != http.StatusOK || body["manager"] != "customer" || body["may_set"] != false || body["budget"] != nil {
		t.Fatalf("acme's admin GET: %d %v", code, body)
	}
	if code, _ := f.call(t, acmeAdminEmail, http.MethodPut, path, map[string]any{"caps": map[string]any{"total": 1e6}}); code != http.StatusForbidden {
		t.Fatalf("acme's admin sets the provider's caps: %d", code)
	}
	if code, _ := f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/acme/credit", map[string]any{"amount": 100}); code != http.StatusForbidden {
		t.Fatalf("acme's admin grants itself credit: %d", code)
	}
	if code, _ := f.call(t, acmeAdminEmail, http.MethodPut, "/api/customers/acme/billing", map[string]any{"status": "active"}); code != http.StatusForbidden {
		t.Fatalf("acme's admin sets its billing status: %d", code)
	}
	for _, who := range []string{boltEmail, staffEmail} {
		if code, _ := f.call(t, who, http.MethodGet, path, nil); code != http.StatusNotFound {
			t.Fatalf("%s reads acme's budget: %d, want the 404 of a customer that does not exist", who, code)
		}
	}

	code, body = f.call(t, rootEmail, http.MethodPut, path, map[string]any{"caps": map[string]any{"total": 100, "model": 60},
		"mode": "hard_stop", "thresholds": []int{50, 100}, "reason": "contract"})
	if code != http.StatusOK || body["may_set"] != true {
		t.Fatalf("the hub administrator sets acme's budget: %d %v", code, body)
	}
	if code, body := f.call(t, rootEmail, http.MethodPut, path, map[string]any{"caps": map[string]any{"gpu": 5}}); code != http.StatusBadRequest {
		t.Fatalf("an unknown scope: %d %v", code, body)
	}
	if code, body := f.call(t, rootEmail, http.MethodPut, path, map[string]any{"currency": "jpy"}); code != http.StatusBadRequest {
		t.Fatalf("a currency the hub cannot convert into: %d %v", code, body)
	}

	internal := path + "/internal"
	if code, body := f.call(t, acmeAdminEmail, http.MethodPut, internal, map[string]any{"caps": map[string]any{"model": 61}}); code != http.StatusBadRequest ||
		!strings.Contains(fmt.Sprint(body), "above the provider") {
		t.Fatalf("an internal cap above the provider's: %d %v", code, body)
	}
	code, body = f.call(t, acmeAdminEmail, http.MethodPut, internal, map[string]any{"caps": map[string]any{"model": 40}})
	if code != http.StatusOK {
		t.Fatalf("acme's admin sets its own cap: %d %v", code, body)
	}
	b, _ := body["budget"].(map[string]any)
	if caps, _ := b["internal_caps"].(map[string]any); caps["model"] != float64(40) {
		t.Fatalf("the internal caps: %v", b)
	}
	if caps, _ := b["caps"].(map[string]any); caps["total"] != float64(100) || caps["model"] != float64(60) {
		t.Fatalf("the provider's caps changed under the internal write: %v", b)
	}

	if code, body := f.call(t, rootEmail, http.MethodPost, "/api/customers/acme/credit", map[string]any{"amount": 25, "note": "PO 7"}); code != http.StatusOK {
		t.Fatalf("credit: %d %v", code, body)
	}
	if code, body := f.call(t, rootEmail, http.MethodPut, "/api/customers/acme/billing", map[string]any{"status": "overdue"}); code != http.StatusBadRequest {
		t.Fatalf("an unknown billing status: %d %v", code, body)
	}
	code, body = f.call(t, rootEmail, http.MethodPut, "/api/customers/acme/billing", map[string]any{"status": "past_due",
		"reason": "invoice 11"})
	if code != http.StatusOK {
		t.Fatalf("billing: %d %v", code, body)
	}
	st, _ := body["status"].(map[string]any)
	hold, _ := st["hold"].(map[string]any)
	if hold["code"] != string(quota.HoldBillingPastDue) {
		t.Fatalf("a past-due account is not held: %v", st)
	}
	for action, want := range map[auditaction.Action]int{auditaction.ActionCustomerBudgetSet: 1,
		auditaction.ActionCustomerBudgetInternalSet: 1, auditaction.ActionCustomerCreditGrant: 1,
		auditaction.ActionCustomerBillingSet: 1} {
		if n := budgetAuditCount(t, f.srv.WorkDir, action, f.acme.ID); n != want {
			t.Errorf("%s rows: %d, want %d", action, n, want)
		}
	}
}

// TestAHeldCustomersRunIsRefusedAndItsProjectPaused covers each mode: a hard
// cap reached refuses a run and pauses the project until the period ends; the
// same cap in allow_overage mode refuses nothing; the customer's own cap
// refuses whatever the mode; used-up credit refuses with no end date; the
// other customer is never touched.
func TestAHeldCustomersRunIsRefusedAndItsProjectPaused(t *testing.T) {
	f := newCustomerFixture(t, true)
	useControlPlaneDir(t, f.srv.WorkDir)
	dir := f.srv.WorkDir
	putBudget(t, dir, f.acme.ID, customerbudget.ModeHardStop, customerbudget.Caps{customerbudget.ScopeTotal: 10})
	if err := checkCustomerAdmitsRun(f.acmeProject); err != nil {
		t.Fatalf("under the cap: %v", err)
	}
	recordSpend(t, dir, f.acme.ID, "a1", 12, time.Now().Add(-time.Second))
	err := checkCustomerAdmitsRun(f.acmeProject)
	hold, ok := asCustomerHold(err)
	if !ok || hold.Code != quota.HoldBudgetCap {
		t.Fatalf("over a hard cap: %v", err)
	}
	period := customerbudget.PeriodAt(time.Now())
	if !hold.ResumesAt.Equal(period.End) {
		t.Fatalf("the hold lifts at %v, want the period's end %v", hold.ResumesAt, period.End)
	}
	if err := checkCustomerAdmitsRun(f.boltProject); err != nil {
		t.Fatalf("bolt is held by acme's budget: %v", err)
	}

	idx := indexOf(f.projectPaths(t, rootEmail), f.acmeProject)
	code, body := f.call(t, rootEmail, http.MethodPost, fmt.Sprintf("/api/projects/%d/run", idx), map[string]any{})
	if code != http.StatusConflict || body["code"] != string(pausereason.CodeCustomerBudget) || body["hold"] != string(quota.HoldBudgetCap) {
		t.Fatalf("a run of a held customer's project: %d %v", code, body)
	}
	// A start the hold refused: paused saying why, and left to a person — no
	// run was going, so none is resumed for anybody when the hold lifts.
	st, err := state.LoadLite(f.acmeProject)
	if err != nil || !st.PausedFor(pausereason.CodeCustomerBudget) || st.PauseReason.ResumesAt != nil ||
		!strings.Contains(st.PauseReason.Detail, "acme") || !strings.Contains(st.PauseReason.Detail, "Press Run") {
		t.Fatalf("the project's pause: %+v (%v)", st.PauseReason, err)
	}
	if strings.Contains(st.PauseReason.Detail, "10.00") {
		t.Fatalf("the pause gives the budget's figures away: %q", st.PauseReason.Detail)
	}
	if n := budgetAuditCount(t, dir, auditaction.ActionCustomerBudgetRunHeld, f.acmeProject); n != 1 {
		t.Fatalf("%d run_held rows, want 1", n)
	}

	// The same cap, allowing overage, holds nothing.
	putBudget(t, dir, f.acme.ID, customerbudget.ModeAllowOverage, customerbudget.Caps{customerbudget.ScopeTotal: 10})
	if err := checkCustomerAdmitsRun(f.acmeProject); err != nil {
		t.Fatalf("allow_overage: %v", err)
	}
	// The customer's own cap does, whatever the mode.
	db, err := f.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, _, err := db.PutCustomerInternalCaps(f.acme.ID, "usd", map[string]float64{"model": 5}, "ada", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if hold, ok := asCustomerHold(checkCustomerAdmitsRun(f.acmeProject)); !ok || hold.Code != quota.HoldBudgetCap {
		t.Fatalf("the customer's own cap: %v", hold)
	}
	if _, _, err := db.PutCustomerInternalCaps(f.acme.ID, "usd", map[string]float64{}, "ada", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	// Credit used up holds with no end date.
	if _, err := db.AddCustomerCredit(statedb.CustomerCreditGrantRow{CustomerID: f.acme.ID, Amount: 12, Currency: "usd",
		GrantedAt: time.Now().Add(-time.Hour)}, nil); err != nil {
		t.Fatal(err)
	}
	hold, ok = asCustomerHold(checkCustomerAdmitsRun(f.acmeProject))
	if !ok || hold.Code != quota.HoldCreditExhausted || hold.LiftsAtPeriodEnd() {
		t.Fatalf("credit used up: %+v", hold)
	}
	// A hold the hub cannot read the answer to fails closed, like a
	// suspension: the check returns an error, not a pass.
	if err := checkCustomerAdmitsRun(f.boltProject); err != nil {
		t.Fatalf("bolt: %v", err)
	}
}

// budgetClock is a budget test's frozen clock. The hub reads it from
// goroutines of its own — the resumer restarting a run the leader's pass
// resumed — while the test moves it.
type budgetClock struct {
	mu sync.Mutex
	at time.Time
}

func newBudgetClock(at time.Time) *budgetClock { return &budgetClock{at: at} }

func (c *budgetClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *budgetClock) set(at time.Time) {
	c.mu.Lock()
	c.at = at
	c.mu.Unlock()
}

func (c *budgetClock) add(d time.Duration) { c.set(c.now().Add(d)) }

// resumeLog lists the projects the stubbed dispatch restarted, which the
// resumer does on a goroutine of its own.
type resumeLog struct {
	mu   sync.Mutex
	dirs []string
}

func (l *resumeLog) add(dir string) {
	l.mu.Lock()
	l.dirs = append(l.dirs, dir)
	l.mu.Unlock()
}

func (l *resumeLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.dirs...)
}

func (l *resumeLog) reset() {
	l.mu.Lock()
	l.dirs = nil
	l.mu.Unlock()
}

// budgetHub is a hub with customers and a frozen clock: the shape the
// auto-resume sweep runs in, with its dispatch stubbed, and the resumer
// running that the leader's pass hands a lifted hold's runs to — stopped, and
// waited for, before anything of the test's is cleaned up.
func budgetHub(t *testing.T, clk *budgetClock) (*Server, customer.Customer, string, *resumeLog) {
	t.Helper()
	dir := setupProjectDir(t, "the hub", nil)
	useControlPlaneDir(t, dir)
	srv := New(dir, 0, "")
	srv.nowFn = clk.now
	resumed := &resumeLog{}
	srv.autoResumeStart = func(workDir string) error {
		resumed.add(workDir)
		return nil
	}
	if _, err := srv.OpenCustomerStore(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.closeCustomerStore)
	store := srv.customerStore()
	c, err := store.Create(customer.Customer{Slug: "acme", Name: "Acme"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	project := setupProjectDir(t, "acme's project", nil)
	if _, err := store.Assign(customer.ResourceProject, project, "acme", "test", nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.watchResumeAtOnce(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitFor(t, 5*time.Second, "the resumer to start", func() bool {
		srv.resumeNowMu.Lock()
		defer srv.resumeNowMu.Unlock()
		return srv.resumeNow != nil
	})
	return srv, c, project, resumed
}

// stopAtBoundary pauses project as its run does when the hub tells it, at a
// task boundary, that its customer is held — and records the stop, as the
// boundary endpoint does.
func stopAtBoundary(t *testing.T, srv *Server, project string, hold *quota.CustomerHold) {
	t.Helper()
	st, err := state.LoadLite(project)
	if err != nil {
		t.Fatal(err)
	}
	st.SetPaused(budgetPause(hold))
	if err := st.SaveRunStatus(); err != nil {
		t.Fatal(err)
	}
	srv.noteBudgetStopped(project, hold.CustomerID, "test")
}

// TestABudgetPauseResumesWhenThePeriodRollsOver: a run its customer's reached
// cap stopped at a task boundary is paused until the period's end, as a usage
// cap's run is until its window resets; the sweep leaves it alone until then
// and restarts it after, with the new month's spend at nothing. A start the
// hold refused is not restarted. A customer still held at the rollover — its
// credit used up as well — keeps the stopped run's pause, with no end date.
func TestABudgetPauseResumesWhenThePeriodRollsOver(t *testing.T) {
	clk := newBudgetClock(time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	srv, c, project, resumed := budgetHub(t, clk)
	refused := setupProjectDir(t, "acme's other project", nil)
	if _, err := srv.customerStore().Assign(customer.ResourceProject, refused, "acme", "test", nil); err != nil {
		t.Fatal(err)
	}
	putBudget(t, srv.WorkDir, c.ID, customerbudget.ModeHardStop, customerbudget.Caps{customerbudget.ScopeModel: 50})
	recordSpend(t, srv.WorkDir, c.ID, "nov", 55, clk.now().Add(-time.Hour))

	hold, ok := asCustomerHold(checkCustomerAdmitsRun(project))
	if !ok {
		t.Fatal("not held over the cap")
	}
	stopAtBoundary(t, srv, project, hold)
	if !srv.holdProjectForBudget(refused, hold, "refused") {
		t.Fatal("the refused project was not paused")
	}
	if srv.maybeAutoResume(project) || len(resumed.list()) != 0 {
		t.Fatal("resumed before the period ended")
	}
	clk.set(time.Date(2026, 11, 30, 23, 59, 0, 0, time.UTC))
	if srv.maybeAutoResume(project) {
		t.Fatal("resumed a minute before the period ended")
	}
	clk.set(time.Date(2026, 12, 1, 0, 1, 0, 0, time.UTC))
	if !srv.maybeAutoResume(project) || len(resumed.list()) != 1 || resumed.list()[0] != project {
		t.Fatalf("not resumed after the rollover: %v", resumed.list())
	}
	if srv.maybeAutoResume(refused) || len(resumed.list()) != 1 {
		t.Fatalf("a refused start was started by the hub: %v", resumed.list())
	}

	// Stopped again in December, with credit used up beside the cap: the
	// rollover to January does not lift it.
	recordSpend(t, srv.WorkDir, c.ID, "dec", 60, clk.now())
	db, err := srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	hold, _ = asCustomerHold(checkCustomerAdmitsRun(project))
	stopAtBoundary(t, srv, project, hold)
	if _, err := db.AddCustomerCredit(statedb.CustomerCreditGrantRow{CustomerID: c.ID, Amount: 100, Currency: "usd",
		GrantedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}, nil); err != nil {
		t.Fatal(err)
	}
	if hold, ok := asCustomerHold(checkCustomerAdmitsRun(project)); !ok || hold.Code != quota.HoldCreditExhausted {
		t.Fatalf("December: %+v", hold)
	}
	clk.set(time.Date(2027, 1, 1, 0, 1, 0, 0, time.UTC))
	if srv.maybeAutoResume(project) || len(resumed.list()) != 1 {
		t.Fatalf("resumed into a hold of used-up credit: %v", resumed.list())
	}
	st, _ := state.LoadLite(project)
	if !st.PausedFor(pausereason.CodeCustomerBudget) || st.PauseReason.ResumesAt != nil ||
		!strings.Contains(st.PauseReason.Detail, "credit") || !srv.budgetStoppedHere(project) {
		t.Fatalf("the stopped run's pause was not kept up to date: %+v", st.PauseReason)
	}
}

// TestTheBudgetWatchResumesWhatALiftedHoldPaused: a hold the leader saw start
// lifts mid-period — the provider raised the cap — and the runs it stopped
// resume without waiting for the month's end, each once. So does a run a hold
// stopped that the leader never recorded, and a run of a project that was only
// refused stays as it is.
func TestTheBudgetWatchResumesWhatALiftedHoldPaused(t *testing.T) {
	clk := newBudgetClock(time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	srv, c, project, resumed := budgetHub(t, clk)
	refused := setupProjectDir(t, "acme's refused project", nil)
	if _, err := srv.customerStore().Assign(customer.ResourceProject, refused, "acme", "test", nil); err != nil {
		t.Fatal(err)
	}
	putBudget(t, srv.WorkDir, c.ID, customerbudget.ModeHardStop, customerbudget.Caps{customerbudget.ScopeTotal: 10})
	recordSpend(t, srv.WorkDir, c.ID, "a", 11, clk.now().Add(-time.Hour))
	srv.BudgetPass(context.Background())
	if n := budgetAuditCount(t, srv.WorkDir, auditaction.ActionCustomerBudgetHold, c.ID); n != 1 {
		t.Fatalf("%d hold rows, want 1", n)
	}
	srv.BudgetPass(context.Background())
	if n := budgetAuditCount(t, srv.WorkDir, auditaction.ActionCustomerBudgetHold, c.ID); n != 1 {
		t.Fatalf("a second pass recorded the hold again: %d rows", n)
	}
	hold, _ := asCustomerHold(checkCustomerAdmitsRun(project))
	stopAtBoundary(t, srv, project, hold)
	srv.holdProjectForBudget(refused, hold, "refused")

	putBudget(t, srv.WorkDir, c.ID, customerbudget.ModeHardStop, customerbudget.Caps{customerbudget.ScopeTotal: 100})
	srv.BudgetPass(context.Background())
	if n := budgetAuditCount(t, srv.WorkDir, auditaction.ActionCustomerBudgetRelease, c.ID); n != 1 {
		t.Fatalf("%d release rows, want 1", n)
	}
	waitCluster(t, "the stopped run resumed", func() bool { return len(resumed.list()) == 1 })
	srv.BudgetPass(context.Background())
	time.Sleep(100 * time.Millisecond)
	if len(resumed.list()) != 1 || resumed.list()[0] != project {
		t.Fatalf("resumed %v, want the stopped run once", resumed.list())
	}

	// A stop on record with no hold the leader ever saw — credit used up and
	// topped up between two passes — is resumed all the same.
	resumed.reset()
	srv.noteBudgetStopped(project, c.ID, "test")
	st, _ := state.LoadLite(project)
	st.SetPaused(pausereason.New(pausereason.CodeCustomerBudget, "acme's runs are held: its prepaid credit is used up"))
	if err := st.SaveRunStatus(); err != nil {
		t.Fatal(err)
	}
	srv.BudgetPass(context.Background())
	waitCluster(t, "the unrecorded hold's run resumed", func() bool { return len(resumed.list()) == 1 })
}

// TestTheBudgetBoundaryTellsARunItIsHeld: a run of a customer's project gets a
// session that asks at each task boundary, and is told it is held — why, and
// until when — once its customer reaches a cap; a run of a project no customer
// owns gets no budget session at all.
func TestTheBudgetBoundaryTellsARunItIsHeld(t *testing.T) {
	clk := newBudgetClock(time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	srv, c, project, _ := budgetHub(t, clk)
	srv.ExternalURL = "https://hub.example.com"
	srv.RPS, srv.Burst = 100000, 100000
	setKnowledgeRunServer(srv)
	handler := srv.Handler()
	putBudget(t, srv.WorkDir, c.ID, customerbudget.ModeHardStop, customerbudget.Caps{customerbudget.ScopeTotal: 10})

	spec, k := applyRunSession(executor.Spec{WorkDir: project}, &knowledgeRemoteExec{}, project, "run-1", "test",
		runArgv, nil)
	if k == nil {
		t.Fatal("no session for a run of a customer's project")
	}
	env := map[string]string{}
	for _, kv := range spec.Env {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	token := env[knowledgerun.EnvBudgetToken]
	if token == "" || env[knowledgerun.EnvBudgetURL] != "https://hub.example.com"+knowledgerun.MountPath {
		t.Fatalf("the run's environment: %v", env)
	}
	ask := func() (int, knowledgerun.BudgetResponse) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+knowledgerun.MountPath+knowledgerun.PathBudget,
			strings.NewReader("{}"))
		req.Host, req.RemoteAddr = "127.0.0.1", "127.0.0.1:40000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var out knowledgerun.BudgetResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, resp := ask(); code != http.StatusOK || resp.Held {
		t.Fatalf("under the cap: %d %+v", code, resp)
	}
	recordSpend(t, srv.WorkDir, c.ID, "b", 10, clk.now().Add(-time.Minute))
	code, resp := ask()
	if code != http.StatusOK || !resp.Held || resp.Code != string(quota.HoldBudgetCap) || resp.ResumesAt.IsZero() ||
		!strings.Contains(resp.Detail, "acme") {
		t.Fatalf("at the cap: %d %+v", code, resp)
	}
	if n := budgetAuditCount(t, srv.WorkDir, auditaction.ActionCustomerBudgetRunHeld, project); n != 1 {
		t.Fatalf("%d run_held rows for the boundary, want 1", n)
	}

	// A project of no customer gets no budget question.
	other := setupProjectDir(t, "nobody's", nil)
	spec, k = applyRunSession(executor.Spec{WorkDir: other}, &knowledgeRemoteExec{}, other, "run-2", "test", runArgv, nil)
	if k != nil || strings.Contains(strings.Join(spec.Env, " "), knowledgerun.EnvBudgetToken) {
		t.Fatalf("a run of nobody's project was given a budget session: %v", spec.Env)
	}
}

// TestBudgetAlertsGoOutOncePerThresholdAcrossALeaderChange: three members
// serve one control plane, each runs the budget watch and the notifier as
// leader duties; the webhook hears each threshold once, a new leader taking
// over mid-period announces nothing again, and the hold that follows is
// recorded once.
func TestBudgetAlertsGoOutOncePerThresholdAcrossALeaderChange(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CLOOP_HOME", t.TempDir())
	dir := setupProjectDir(t, "one control plane, three hubs", nil)
	rec := newWebhookReceiver(t)
	hook := rec.webhook("finance")
	hook.Events = []string{config.NotifyEventBudgetThreshold}
	configureNotifications(t, dir, hook)

	members := []*clusterMember{newClusterMember(t, dir), newClusterMember(t, dir), newClusterMember(t, dir)}
	for _, m := range members {
		if _, err := m.srv.OpenCustomerStore(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.srv.closeCustomerStore)
	}
	c, err := members[0].srv.customerStore().Create(customer.Customer{Slug: "acme", Name: "Acme"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range members {
		if err := m.srv.customerStore().Refresh(); err != nil {
			t.Fatal(err)
		}
	}
	putBudget(t, dir, c.ID, customerbudget.ModeHardStop, customerbudget.Caps{customerbudget.ScopeTotal: 100})
	waitCluster(t, "the members to see each other", func() bool {
		for _, m := range members {
			if !m.node.HasPeers() {
				return false
			}
		}
		return true
	})
	for _, m := range members {
		m.srv.approvalNotify.poll = 40 * time.Millisecond
		m.srv.budgetWatch.poll = 40 * time.Millisecond
		m.srv.runLeaderDuty(t.Context(), "approval-notify", m.srv.watchApprovalNotices)
		m.srv.runLeaderDuty(t.Context(), "customer-budgets", m.srv.watchCustomerBudgets)
	}
	// The notifier gives a webhook its cursor on its first pass, at the
	// newest notice, so that a webhook added later is not handed the outbox
	// it inherits. An alert the budget duty records before that pass is
	// behind the cursor and never sent: both duties start when a member
	// first leads, which can be after the spend below is recorded, and a
	// cold first pass then lost the race (1 run in 8 under -race). Wait for
	// the cursor, as on a hub whose webhook was configured before its spend.
	waitCluster(t, "the notifier to start the webhook's cursor", func() bool {
		db, err := statedb.Open(state.DBPath(dir))
		if err != nil {
			return false
		}
		defer db.Close()
		cursors, err := db.ApprovalNotifyCursors()
		if err != nil {
			return false
		}
		for _, cur := range cursors {
			if cur.Sink == hook.Name {
				return true
			}
		}
		return false
	})
	count := func(threshold int) int {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		n := 0
		for _, msg := range rec.got {
			b, _ := msg["budget"].(map[string]any)
			if msg["event"] == config.NotifyEventBudgetThreshold && b != nil && b["threshold"] == float64(threshold) &&
				b["customer_id"] == c.ID {
				n++
			}
		}
		return n
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for !cond() && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if !cond() {
			t.Fatalf("timed out waiting for %s", what)
		}
	}

	recordSpend(t, dir, c.ID, "s1", 60, time.Now().Add(-time.Second))
	waitFor("the 50% alert", func() bool { return count(50) == 1 })
	time.Sleep(400 * time.Millisecond)
	if n := count(50); n != 1 || count(80) != 0 {
		t.Fatalf("50%%: %d message(s), 80%%: %d, want one and none", n, count(80))
	}

	var leader *clusterMember
	for _, m := range members {
		if m.node.IsLeader() {
			leader = m
		}
	}
	if leader == nil {
		t.Fatal("no member leads")
	}
	_ = leader.node.Close()
	waitCluster(t, "another member to lead", func() bool {
		for _, m := range members {
			if m != leader && m.node.IsLeader() {
				return true
			}
		}
		return false
	})
	time.Sleep(400 * time.Millisecond)
	if n := count(50); n != 1 {
		t.Fatalf("the new leader announced the 50%% threshold again: %d message(s)", n)
	}
	recordSpend(t, dir, c.ID, "s2", 25, time.Now().Add(-time.Second))
	waitFor("the 80% alert from the new leader", func() bool { return count(80) == 1 })
	recordSpend(t, dir, c.ID, "s3", 20, time.Now().Add(-time.Second))
	waitFor("the 100% alert", func() bool { return count(100) == 1 })
	time.Sleep(400 * time.Millisecond)
	if count(50) != 1 || count(80) != 1 || count(100) != 1 {
		t.Fatalf("alerts: 50%% %d, 80%% %d, 100%% %d; want one each", count(50), count(80), count(100))
	}
	waitFor("the hold recorded", func() bool {
		return budgetAuditCount(t, dir, auditaction.ActionCustomerBudgetHold, c.ID) >= 1
	})
	time.Sleep(300 * time.Millisecond)
	if n := budgetAuditCount(t, dir, auditaction.ActionCustomerBudgetHold, c.ID); n != 1 {
		t.Fatalf("the hold was recorded %d times, want once", n)
	}
	if n := budgetAuditCount(t, dir, auditaction.ActionCustomerBudgetThreshold, c.ID); n != 3 {
		t.Fatalf("%d threshold rows, want 3", n)
	}
	// What the webhook was sent says whom it is for and nothing else.
	rec.mu.Lock()
	raw, _ := json.Marshal(rec.got[len(rec.got)-1])
	rec.mu.Unlock()
	if !strings.Contains(string(raw), `"kind":"budget"`) || !strings.Contains(string(raw), "acme") {
		t.Fatalf("the message: %s", raw)
	}
}

// signalRecorder is a running workload whose Signal records what it was sent
// and fails, so a stop starts no exit watcher in the test's process.
type signalRecorder struct {
	stubExecutor
	id   string
	mu   sync.Mutex
	sent []executor.Signal
}

func (e *signalRecorder) ID() string { return e.id }
func (e *signalRecorder) Signal(_ context.Context, _ string, sig executor.Signal) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sent = append(e.sent, sig)
	return errors.New("recorded, not delivered")
}
func (e *signalRecorder) signals() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.sent)
}

// TestARunThatCannotBeToldIsStoppedWhenItsCustomerIsHeld: a held customer's
// run that was dispatched with a session asking about its budget is left to
// stop at its next task boundary; one dispatched without — its executor could
// not reach the hub — is stopped by the member holding it.
func TestARunThatCannotBeToldIsStoppedWhenItsCustomerIsHeld(t *testing.T) {
	clk := newBudgetClock(time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	srv, c, project, _ := budgetHub(t, clk)
	srv.ExternalURL = "https://hub.example.com"
	setKnowledgeRunServer(srv)
	other := setupProjectDir(t, "acme's second project", nil)
	if _, err := srv.customerStore().Assign(customer.ResourceProject, other, "acme", "test", nil); err != nil {
		t.Fatal(err)
	}
	putBudget(t, srv.WorkDir, c.ID, customerbudget.ModeHardStop, customerbudget.Caps{customerbudget.ScopeTotal: 10})

	told := &signalRecorder{id: "edge-told"}
	_, k := applyRunSession(executor.Spec{WorkDir: project}, &knowledgeRemoteExec{}, project, "run-told", "test", runArgv, nil)
	if k == nil {
		t.Fatal("no session")
	}
	k.bindHandle(told, "h-told")
	t.Cleanup(func() { k.abandon("test over") })
	srv.trackRun(project, told, "h-told")
	untold := &signalRecorder{id: "edge-untold"}
	srv.trackRun(other, untold, "h-untold")

	srv.budgetRunsPass()
	if told.signals() != 0 || untold.signals() != 0 {
		t.Fatalf("runs stopped before any hold: %d, %d", told.signals(), untold.signals())
	}
	recordSpend(t, srv.WorkDir, c.ID, "x", 20, clk.now().Add(-time.Minute))
	srv.forgetCustomerHolds()
	srv.budgetRunsPass()
	if told.signals() != 0 {
		t.Fatal("a run that stops at its own task boundary was interrupted")
	}
	if untold.signals() == 0 {
		t.Fatal("a held customer's run that cannot be told was left running")
	}
	if n := budgetAuditCount(t, srv.WorkDir, auditaction.ActionCustomerBudgetRunHeld, other); n != 1 {
		t.Fatalf("%d run_held rows for the stopped run, want 1", n)
	}
	if !srv.budgetStoppedHere(other) {
		t.Fatal("the stopped run is not on record to be resumed")
	}

	// A run that can be told and has not stopped within the grace of the
	// hold — an older build, a task longer than that — is stopped too.
	srv.BudgetPass(context.Background()) // the leader records the hold, since now
	srv.budgetRunsPass()
	if told.signals() != 0 {
		t.Fatal("a run that can be told was stopped within the grace")
	}
	clk.add(budgetStopGrace + time.Minute)
	srv.forgetCustomerHolds()
	srv.budgetRunsPass()
	if told.signals() == 0 {
		t.Fatal("a held customer's run was left running past the grace")
	}
}

// TestAHeldCustomersPipelinesRelayNothing: a CI pipeline of a held customer's
// project gets no relay session, and a session minted before the hold relays
// nothing more.
func TestAHeldCustomersPipelinesRelayNothing(t *testing.T) {
	h := newCIHarness(t)
	useControlPlaneDir(t, h.dir)
	if _, err := h.srv.OpenCustomerStore(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.srv.closeCustomerStore)
	c, err := h.srv.customerStore().Create(customer.Customer{Slug: "acme", Name: "Acme"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	project := setupProjectDir(t, "acme's tool", nil)
	if _, err := h.srv.customerStore().Assign(customer.ResourceProject, project, "acme", "test", nil); err != nil {
		t.Fatal(err)
	}
	rule := map[string]any{"name": "acme tool", "repository": "acme/tool", "enabled": true, "project": project}
	h.addRule(t, rule)
	resp, got := h.exchange(t, h.forge.token(nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("exchange before any hold: %d", resp.StatusCode)
	}
	if relay := h.relay(t, got.Token, ciRelayBody); relay.StatusCode != http.StatusOK {
		t.Fatalf("relay before any hold: %d", relay.StatusCode)
	}

	db, err := h.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, _, _, err := db.SetCustomerBilling(statedb.CustomerBillingRow{CustomerID: c.ID, Status: "past_due"}, nil); err != nil {
		t.Fatal(err)
	}
	h.srv.forgetCustomerHolds()
	if relay := h.relay(t, got.Token, ciRelayBody); relay.StatusCode != http.StatusForbidden {
		t.Fatalf("a held customer's pipeline relayed: %d", relay.StatusCode)
	}
	resp, _ = h.exchange(t, h.forge.token(nil))
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("a held customer's pipeline was given a session: %d", resp.StatusCode)
	}
}

// TestAStoppedRunIsResumedOnlyOnceItHasStopped: a stopped run still going —
// on its way to its pause — keeps its record until it has paused; a run that
// the hub stopped and that does not exit is killed after the delay.
func TestAStoppedRunIsResumedOnlyOnceItHasStopped(t *testing.T) {
	clk := newBudgetClock(time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	srv, c, project, resumed := budgetHub(t, clk)
	db, err := srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	running := &signalRecorder{id: "edge-running"}
	srv.trackRun(project, running, "h-running")
	srv.noteBudgetStopped(project, c.ID, "test")
	srv.resumeStoppedRuns(db, c.ID)
	if !srv.budgetStoppedHere(project) || len(resumed.list()) != 0 {
		t.Fatalf("a run still going lost its record (%v) or was resumed (%v)", srv.budgetStoppedHere(project), resumed.list())
	}
	srv.untrackRun(project)
	hold := &quota.CustomerHold{CustomerID: c.ID, Customer: "acme", Code: quota.HoldCreditExhausted,
		Detail: "acme's runs are held: its prepaid credit is used up"}
	st, _ := state.LoadLite(project)
	st.SetPaused(budgetPause(hold))
	if err := st.SaveRunStatus(); err != nil {
		t.Fatal(err)
	}
	srv.resumeStoppedRuns(db, c.ID)
	waitCluster(t, "the stopped run resumed", func() bool { return len(resumed.list()) == 1 })
	if srv.budgetStoppedHere(project) {
		t.Fatal("the record outlived the resume")
	}

	// The kill: a run the hub stopped that is still going after the delay.
	putBudget(t, srv.WorkDir, c.ID, customerbudget.ModeHardStop, customerbudget.Caps{customerbudget.ScopeTotal: 1})
	recordSpend(t, srv.WorkDir, c.ID, "k", 5, clk.now().Add(-time.Minute))
	stuck := &signalRecorder{id: "edge-stuck"}
	srv.trackRun(project, stuck, "h-stuck")
	srv.runHandleMu.Lock()
	r := srv.runHandles[project]
	r.stopRequested = true
	srv.runHandles[project] = r
	srv.runHandleMu.Unlock()
	srv.noteBudgetInterrupted("h-stuck", clk.now())
	srv.budgetRunsPass()
	if stuck.signals() != 0 {
		t.Fatal("killed before the delay")
	}
	clk.add(budgetKillAfter + time.Minute)
	srv.forgetCustomerHolds()
	srv.budgetRunsPass()
	stuck.mu.Lock()
	sent := append([]executor.Signal(nil), stuck.sent...)
	stuck.mu.Unlock()
	if len(sent) != 1 || sent[0] != executor.SignalKill {
		t.Fatalf("signals %v, want one kill", sent)
	}
}
