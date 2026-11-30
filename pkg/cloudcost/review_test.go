package cloudcost

// Regressions for what an independent review of the first draft found: each
// test fails on that draft.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// TestChangingTheScopeReplacesWhatTheOldOnePosted: postings were kept per
// scope, so a hub moved from its subscription to its node resource group
// posted every day of the backfill a second time.
func TestChangingTheScopeReplacesWhatTheOldOnePosted(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	w.az.rows = standardBill(acme, "cus_bbbbbbbbbbbbbbbbbbbbbbbb")
	ctx := context.Background()
	if _, err := w.engine(nil).Sync(ctx, SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	before, _ := w.total(acme, metering.KindCloudCostActual, "eur", d(1), d(31))
	cfg := w.az.config(func() ([]byte, error) { return []byte(fakeSecret), nil })
	cfg.Scope = fakeScope + "/resourceGroups/MC_rg_aks_westeurope"
	cfg.Now = w.clock.now
	rg, err := NewAzure(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(w.db, rg, "member-a", Settings{}).WithClock(w.clock.now)
	if _, err := e.Sync(ctx, SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	after, _ := w.total(acme, metering.KindCloudCostActual, "eur", d(1), d(31))
	wantNear(t, "acme billed after the scope changed", after, before)
	rep, err := BuildReport(w.db, ReportQuery{CustomerID: acme, From: d(1), To: d(31)}, now0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Customers) != 1 || !near(rep.Customers[0].Billed[0].Amount, before) {
		t.Fatalf("report = %+v, want %v EUR once", rep.Customers, before)
	}
}

// TestAMissingSignInStillEstimatesAndTheSyncSaysWhy: a sign-in that could not
// be made stopped the leader before it estimated or recorded an attempt, so
// the doctor's alarm never fired.
func TestAMissingSignInStillEstimatesAndTheSyncSaysWhy(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	w.node("pacme", "n1", d(30), time.Time{}, now0)
	cfg := w.az.config(nil)
	cfg.Auth = WorkloadIdentityAuth{Getenv: func(string) string { return "" }}
	cfg.Now = w.clock.now
	p, err := NewAzure(cfg)
	if err != nil {
		t.Fatalf("a provider whose sign-in cannot be made was refused: %v", err)
	}
	e := NewEngine(w.db, p, "m", Settings{}).WithClock(w.clock.now)
	est, err := e.Estimate(context.Background())
	if err != nil || est.Hours != 9 {
		t.Fatalf("estimate = %+v (%v), want today's 9 hours priced without a sign-in", est, err)
	}
	if _, err := e.Sync(context.Background(), SyncOptions{}); err == nil {
		t.Fatal("a sync without a sign-in succeeded")
	}
	st, ok, err := w.db.GetCloudCostSync("azure", fakeScope)
	if err != nil || !ok || !strings.Contains(st.LastError, "needs a tenant") || st.FirstAttemptAt.IsZero() {
		t.Fatalf("sync state = %+v (%v), want the failed attempt and why", st, err)
	}
}

// TestEstimatesAreReplacedByTheFiguresThatMatchThem: an estimate made before
// its node's resource ID was known, or of a node with none, was never
// replaced, so the customer paid it beside the bill; and every in-scope
// estimate went as soon as any line of the day arrived, matching or not.
func TestEstimatesAreReplacedByTheFiguresThatMatchThem(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	globex := w.customer("globex", "bbbbbbbbbbbbbbbbbbbbbbbb")
	w.pool("pacme", acme)
	w.pool("pglobex", globex)
	w.pool("pstatic", acme)
	// n1 is reported first without its resource ID; n2 is globex's; n3 is a
	// node of a static pool with no resource ID at all.
	rec := func(pool, uid, resource string, seen time.Time) {
		n := statedb.PoolNodeRow{NodeUID: uid, NodeName: uid, VMSize: "Standard_D4s_v5", Region: "westeurope",
			ResourceID: resource, CreatedAt: d(28)}
		if _, err := w.db.RecordPoolNodes(statedb.PoolNodeReport{PoolID: pool, CredentialID: "c-" + pool,
			Nodes: []statedb.PoolNodeRow{n}, At: seen}); err != nil {
			t.Fatal(err)
		}
	}
	vmssNode := func(pool, uid string) string {
		return "/subscriptions/" + fakeSub + "/resourceGroups/MC_rg_aks_westeurope/providers/Microsoft.Compute/" +
			"virtualMachineScaleSets/aks-" + pool + "-vmss/virtualMachines/" + uid
	}
	rec("pacme", "n1", "", now0)
	rec("pglobex", "n2", vmssNode("pglobex", "n2"), now0)
	rec("pstatic", "n3", "", now0)
	e := w.engine(nil)
	ctx := context.Background()
	if _, err := e.Estimate(ctx); err != nil {
		t.Fatal(err)
	}
	rec("pacme", "n1", vmssNode("pacme", "n1"), now0) // the resource ID arrives
	// The 28th and 29th bill acme's scale set and the static pool's machine
	// (tagged with its pool); globex's scale set is not in the answer yet.
	w.az.rows = []billed{
		{id: vmss("aks-pacme-vmss"), day: d(28), customer: acme, pool: "pacme", currency: "usd", cost: 4},
		{id: vmss("aks-pacme-vmss"), day: d(29), customer: acme, pool: "pacme", currency: "usd", cost: 4},
		{id: fakeScope + "/resourcegroups/static/providers/microsoft.compute/virtualmachines/n3", day: d(28),
			customer: acme, pool: "pstatic", currency: "usd", cost: 3},
		{id: fakeScope + "/resourcegroups/static/providers/microsoft.compute/virtualmachines/n3", day: d(29),
			customer: acme, pool: "pstatic", currency: "usd", cost: 3},
	}
	if _, err := e.Sync(ctx, SyncOptions{Days: 3}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		customer string
		day      time.Time
		want     float64
	}{
		{acme, d(28), 0}, {acme, d(29), 0}, // replaced by their pools' figures
		{globex, d(28), 24}, // no figure of globex's pool yet, not final: stands
		{globex, d(29), 24},
	} {
		h, _ := w.total(c.customer, metering.KindCloudComputeEstimate, metering.UnitNodeHours, c.day, c.day.AddDate(0, 0, 1))
		wantNear(t, c.customer[:8]+" estimate of "+c.day.Format("01-02"), h, c.want)
	}
	usd, _ := w.total(acme, metering.KindCloudCostActual, "usd", d(28), d(30))
	wantNear(t, "acme billed", usd, 14)
	// Two days later the 28th is asked about for the last time: globex's
	// in-scope estimate goes, as the cloud attributed it nothing.
	w.clock.set(now0.Add(24 * time.Hour))
	if _, err := e.Sync(ctx, SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	h, _ := w.total(globex, metering.KindCloudComputeEstimate, metering.UnitNodeHours, d(28), d(29))
	wantNear(t, "globex's estimate of the 28th after its last re-query", h, 0)
	h, _ = w.total(globex, metering.KindCloudComputeEstimate, metering.UnitNodeHours, d(29), d(30))
	wantNear(t, "globex's estimate of the 29th, still re-queried", h, 24)
}

// TestTheRecordOfTheNodesOutranksTheirTags: a customer's scale set re-tagged
// with another customer's pool and ID still bills its own customer.
func TestTheRecordOfTheNodesOutranksTheirTags(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	globex := w.customer("globex", "bbbbbbbbbbbbbbbbbbbbbbbb")
	w.pool("pacme", acme)
	w.pool("pglobex", globex)
	w.node("pacme", "n1", d(28), time.Time{}, now0)
	w.az.rows = []billed{{id: vmss("aks-pacme-vmss"), day: d(29), customer: globex, pool: "pglobex", currency: "eur", cost: 9}}
	if _, err := w.engine(nil).Sync(context.Background(), SyncOptions{Days: 2}); err != nil {
		t.Fatal(err)
	}
	a, _ := w.total(acme, metering.KindCloudCostActual, "eur", d(29), d(30))
	g, _ := w.total(globex, metering.KindCloudCostActual, "eur", d(29), d(30))
	if !near(a, 9) || g != 0 {
		t.Fatalf("acme %v, globex %v: the scale set the hub recorded acme's nodes on was billed by its tags", a, g)
	}
	lines, err := w.db.ListCloudCostLines(statedb.CloudPostingFilter{Provider: "azure"})
	if err != nil || len(lines) != 1 || lines[0].Attribution != AttrRecord {
		t.Fatalf("lines = %+v (%v), want one attributed by the record", lines, err)
	}
}

// TestAnEmptyAnswerKeepsTheDaysLines: a sync that found nothing for a day
// deleted the lines the last one had found.
func TestAnEmptyAnswerKeepsTheDaysLines(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	w.az.rows = standardBill(acme, "cus_bbbbbbbbbbbbbbbbbbbbbbbb")
	e := w.engine(nil)
	ctx := context.Background()
	if _, err := e.Sync(ctx, SyncOptions{Days: 3}); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		lines, err := w.db.ListCloudCostLines(statedb.CloudPostingFilter{Provider: "azure", From: d(29), To: d(30)})
		if err != nil {
			t.Fatal(err)
		}
		return len(lines)
	}
	n := count()
	w.az.rows = nil
	if _, err := e.Sync(ctx, SyncOptions{Days: 3}); err != nil {
		t.Fatal(err)
	}
	if count() != n || n == 0 {
		t.Fatalf("lines of the 29th: %d before an empty answer, %d after", n, count())
	}
}

// TestAMarkupNamedTwiceIsChargedNowhere: two keys naming one customer at two
// percentages picked one at random each pass.
func TestAMarkupNamedTwiceIsChargedNowhere(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	globex := w.customer("globex", "bbbbbbbbbbbbbbbbbbbbbbbb")
	for i := 0; i < 20; i++ {
		got, problems, err := ResolveMarkup(w.db, map[string]float64{"acme": 10, acme: 12, "ACME": 15, "globex": 5,
			globex: 5, "nobody": 1})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := got[acme]; ok || got[globex] != 5 || len(problems) != 2 {
			t.Fatalf("markup = %v, problems %v: want acme's dropped, globex's kept, two problems", got, problems)
		}
	}
}

// TestASignInTheCloudThrottlesIsAThrottle: Entra ID's 429 was reported as a
// plain error, and the next sync came an hour later whatever it asked.
func TestASignInTheCloudThrottlesIsAThrottle(t *testing.T) {
	w := newWorld(t)
	w.az.tokenThrottle, w.az.tokenRetryAfter = 1, "7200"
	_, err := w.engine(nil).Sync(context.Background(), SyncOptions{Days: 2})
	var th *ThrottledError
	if !errors.As(err, &th) || th.API != "token" {
		t.Fatalf("err = %v, want the sign-in's throttle", err)
	}
	st, _, _ := w.db.GetCloudCostSync("azure", fakeScope)
	if st.RetryAt.Sub(now0) < 2*time.Hour-time.Minute {
		t.Errorf("retry at %s, want two hours on, as Entra ID asked", st.RetryAt)
	}
}

// ── the second review ────────────────────────────────────────────────────────

// recNode records one node with the given provisioner and resource.
func (w *world) recNode(pool, uid, provisioner, resource string, created, seen time.Time) {
	w.t.Helper()
	n := statedb.PoolNodeRow{NodeUID: uid, NodeName: uid, Provisioner: provisioner, VMSize: "Standard_D4s_v5",
		Region: "westeurope", ResourceID: resource, CreatedAt: created}
	if _, err := w.db.RecordPoolNodes(statedb.PoolNodeReport{PoolID: pool, CredentialID: "c-" + pool,
		Nodes: []statedb.PoolNodeRow{n}, At: seen}); err != nil {
		w.t.Fatal(err)
	}
}

// TestASharedScaleSetIsNotOneCustomers: a node an operator labelled in a
// scale set that other workloads share put the whole scale set on the pool's
// customer.
func TestASharedScaleSetIsNotOneCustomers(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pstatic", acme)
	shared := vmss("aks-general-vmss")
	w.recNode("pstatic", "s1", "static", shared+"/virtualmachines/3", d(28), now0)
	w.az.rows = []billed{{id: shared, day: d(29), currency: "usd", cost: 50}}
	if _, err := w.engine(nil).Sync(context.Background(), SyncOptions{Days: 2}); err != nil {
		t.Fatal(err)
	}
	a, _ := w.total(acme, metering.KindCloudCostActual, "usd", d(29), d(30))
	o, _ := w.total(metering.OverheadBucket, metering.KindCloudCostActual, "usd", d(29), d(30))
	if a != 0 || !near(o, 50) {
		t.Fatalf("acme %v, overhead %v: a shared scale set was billed to the customer of one node in it", a, o)
	}
}

// TestNodesOutsideTheScopeKeepTheirEstimates: a pool's in-scope figures
// reversed its nodes' estimates outside the scope too, and the estimator then
// skipped their hours, so they were billed to nobody.
func TestNodesOutsideTheScopeKeepTheirEstimates(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	inside := "/subscriptions/" + fakeSub + "/resourceGroups/MC_rg_aks_westeurope/providers/Microsoft.Compute/" +
		"virtualMachineScaleSets/aks-pacme-vmss/virtualMachines/0"
	outside := "/subscriptions/00000000-0000-0000-0000-0000000000bb/resourceGroups/MC_other/providers/Microsoft.Compute/" +
		"virtualMachineScaleSets/aks-pacme-vmss/virtualMachines/0"
	w.recNode("pacme", "in", "aks", inside, d(29), now0)
	w.recNode("pacme", "out", "aks", outside, d(29), now0)
	e := w.engine(nil)
	ctx := context.Background()
	if _, err := e.Estimate(ctx); err != nil {
		t.Fatal(err)
	}
	w.az.rows = []billed{{id: vmss("aks-pacme-vmss"), day: d(29), customer: acme, pool: "pacme", currency: "usd", cost: 5}}
	if _, err := e.Sync(ctx, SyncOptions{Days: 2}); err != nil {
		t.Fatal(err)
	}
	h, _ := w.total(acme, metering.KindCloudComputeEstimate, metering.UnitNodeHours, d(29), d(30))
	wantNear(t, "the outside node's estimate of the 29th", h, 24)
	// A node reported late outside the scope is estimated, not skipped.
	w.recNode("pacme", "late", "aks", strings.Replace(outside, "/virtualMachines/0", "/virtualMachines/1", 1), d(29), now0)
	est, err := e.Estimate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if est.Billed != 0 || est.Hours < 24 {
		t.Fatalf("estimate = %+v: the late outside node's hours were taken for billed", est)
	}
}

// TestAMovedStaticPoolNeverBillsTheOldCustomer: nodes recorded for a pool's
// old customer, still live after the pool moved, made the record bill the old
// customer for a machine tagged for the new one.
func TestAMovedStaticPoolNeverBillsTheOldCustomer(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	globex := w.customer("globex", "bbbbbbbbbbbbbbbbbbbbbbbb")
	w.pool("pstatic", acme)
	vm := fakeScope + "/resourcegroups/static/providers/microsoft.compute/virtualmachines/s1"
	w.recNode("pstatic", "s1", "static", vm, d(20), now0)
	if _, err := w.db.AssignCustomer(statedb.CustomerResourcePool, "pstatic", globex, "test", d(22), nil); err != nil {
		t.Fatal(err)
	}
	w.az.rows = []billed{{id: vm, day: d(29), customer: globex, pool: "pstatic", currency: "usd", cost: 20}}
	if _, err := w.engine(nil).Sync(context.Background(), SyncOptions{Days: 2}); err != nil {
		t.Fatal(err)
	}
	if a, _ := w.total(acme, metering.KindCloudCostActual, "usd", d(29), d(30)); a != 0 {
		t.Fatalf("acme was billed %v for a machine of the pool it no longer owns", a)
	}
}

// TestADisjointScopeKeepsTheOldScopesFigures: a hub moved to a scope that
// holds none of the old one's resources withdrew the old figures.
func TestADisjointScopeKeepsTheOldScopesFigures(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	other := "/subscriptions/00000000-0000-0000-0000-0000000000bb"
	w.az.rows = []billed{
		{id: vmss("aks-pacme-vmss"), day: d(29), customer: acme, pool: "pacme", currency: "usd", cost: 50},
		{id: other + "/resourcegroups/b/providers/microsoft.network/loadbalancers/lb", day: d(29), currency: "usd", cost: 1},
	}
	ctx := context.Background()
	if _, err := w.engine(nil).Sync(ctx, SyncOptions{Days: 2}); err != nil {
		t.Fatal(err)
	}
	cfg := w.az.config(func() ([]byte, error) { return []byte(fakeSecret), nil })
	cfg.Scope, cfg.Now = other, w.clock.now
	b, err := NewAzure(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewEngine(w.db, b, "m", Settings{}).WithClock(w.clock.now).Sync(ctx, SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	a, _ := w.total(acme, metering.KindCloudCostActual, "usd", d(29), d(30))
	wantNear(t, "acme after a disjoint scope's sync", a, 50)
	o, _ := w.total(metering.OverheadBucket, metering.KindCloudCostActual, "usd", d(29), d(30))
	wantNear(t, "the new scope's overhead", o, 1)
}

// TestADayTheCloudNeverReportedKeepsItsEstimates: a day with no lines past
// the re-query window was taken for billed, and its estimates reversed.
func TestADayTheCloudNeverReportedKeepsItsEstimates(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	w.node("pacme", "n1", d(20), time.Time{}, now0)
	e := w.engine(nil)
	ctx := context.Background()
	if _, err := e.Estimate(ctx); err != nil {
		t.Fatal(err)
	}
	// Only the 29th is billed; the 24th to the 28th have no lines at all.
	w.az.rows = []billed{{id: vmss("aks-pacme-vmss"), day: d(29), customer: acme, pool: "pacme", currency: "usd", cost: 5}}
	if _, err := e.Sync(ctx, SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	h, _ := w.total(acme, metering.KindCloudComputeEstimate, metering.UnitNodeHours, d(24), d(29))
	wantNear(t, "the estimate of the days the cloud never reported", h, 5*24)
}

// TestTheReportsDayStatusIsTheCustomers: one customer's figures marked the
// whole day billed for another whose estimate still stood.
func TestTheReportsDayStatusIsTheCustomers(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	globex := w.customer("globex", "bbbbbbbbbbbbbbbbbbbbbbbb")
	w.pool("pacme", acme)
	w.pool("pglobex", globex)
	w.node("pacme", "a1", d(29), time.Time{}, now0)
	w.node("pglobex", "g1", d(29), time.Time{}, now0)
	e := w.engine(nil)
	ctx := context.Background()
	if _, err := e.Estimate(ctx); err != nil {
		t.Fatal(err)
	}
	w.az.rows = []billed{{id: vmss("aks-pacme-vmss"), day: d(29), customer: acme, pool: "pacme", currency: "usd", cost: 5}}
	if _, err := e.Sync(ctx, SyncOptions{Days: 2}); err != nil {
		t.Fatal(err)
	}
	rep, err := BuildReport(w.db, ReportQuery{From: d(29), To: d(30)}, now0)
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, c := range rep.Customers {
		for _, dd := range c.Days {
			status[c.CustomerID] = dd.Status
		}
	}
	if status[acme] != DayBilledRevisable || status[globex] != DayEstimated {
		t.Fatalf("statuses = %v, want acme billed (revisable) and globex estimated", status)
	}
}

// TestANarrowManualSyncDoesNotSkipALastRequery: `sync --days 1` moved the
// schedule so a day never got its last re-query, leaving an estimate no
// figure matched standing beside the overhead that billed it.
func TestANarrowManualSyncDoesNotSkipALastRequery(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	w.node("pacme", "n1", d(26), time.Time{}, now0)
	e := w.engine(nil)
	ctx := context.Background()
	if _, err := e.Estimate(ctx); err != nil {
		t.Fatal(err)
	}
	// The cloud bills each day, but under a tag the pool's record
	// contradicts: overhead, no figure of the pool's, so only the day's last
	// re-query replaces its estimate.
	for _, day := range []int{26, 27, 28, 29, 30} {
		w.az.rows = append(w.az.rows, billed{id: fakeScope + "/resourcegroups/x/providers/microsoft.compute/disks/d",
			day: d(day), currency: "usd", cost: 1})
	}
	if _, err := e.Sync(ctx, SyncOptions{}); err != nil { // the 30th: covers 26th-29th
		t.Fatal(err)
	}
	w.clock.set(now0.Add(24 * time.Hour))
	if _, err := e.Sync(ctx, SyncOptions{Days: 1}); err != nil { // a manual narrow sync on the 1st
		t.Fatal(err)
	}
	w.clock.set(now0.Add(48 * time.Hour))
	if _, err := e.Sync(ctx, SyncOptions{}); err != nil { // the leader on the 2nd
		t.Fatal(err)
	}
	for _, day := range []int{26, 27, 28, 29} {
		h, _ := w.total(acme, metering.KindCloudComputeEstimate, metering.UnitNodeHours, d(day), d(day+1))
		wantNear(t, "the estimate of "+d(day).Format("01-02")+" after its last re-query", h, 0)
	}
}
