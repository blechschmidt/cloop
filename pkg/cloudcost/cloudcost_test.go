package cloudcost

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// clock is a settable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

// world is a hub's control plane, its customers, pools and nodes, and the
// fake Azure billing them.
type world struct {
	t     *testing.T
	db    *statedb.DB
	az    *fakeAzure
	clock *clock

	mu          sync.Mutex
	sleeps      []time.Duration
	secretOpens int
	provider    *Azure
}

// now is the instant the tests stand at: 2026-11-30 09:17 UTC.
var now0 = time.Date(2026, 11, 30, 9, 17, 0, 0, time.UTC)

func d(day int) time.Time { return time.Date(2026, 11, day, 0, 0, 0, 0, time.UTC) }

func newWorld(t *testing.T) *world {
	t.Helper()
	db := statedbtest.Open(t)
	w := &world{t: t, db: db, az: newFakeAzure(t), clock: &clock{t: now0}}
	w.az.prices = []retailItem{linuxPrice("westeurope", "Standard_D4s_v5", 0.192)}
	cfg := w.az.config(func() ([]byte, error) {
		w.mu.Lock()
		w.secretOpens++
		w.mu.Unlock()
		return []byte(fakeSecret), nil
	})
	cfg.Now = w.clock.now
	cfg.Sleep = func(ctx context.Context, d time.Duration) error {
		w.mu.Lock()
		w.sleeps = append(w.sleeps, d)
		w.mu.Unlock()
		return ctx.Err()
	}
	p, err := NewAzure(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w.provider = p
	return w
}

func (w *world) engine(markup map[string]float64) *Engine {
	return NewEngine(w.db, w.provider, "member-a", Settings{Markup: markup}).WithClock(w.clock.now)
}

// customer creates a customer and returns its ID.
func (w *world) customer(slug, hex string) string {
	w.t.Helper()
	id := "cus_" + hex
	if _, err := w.db.CreateCustomer(statedb.CustomerRow{ID: id, Slug: slug, Name: strings.ToUpper(slug[:1]) + slug[1:]}, nil); err != nil {
		w.t.Fatal(err)
	}
	return id
}

// pool creates a pool owned by customer ("" for none).
func (w *world) pool(id, customer string) {
	w.t.Helper()
	if err := w.db.CreateExecutorPool(statedb.ExecutorPoolRow{ID: id, Name: id, MaxRunners: 5}); err != nil {
		w.t.Fatal(err)
	}
	if customer != "" {
		if _, err := w.db.AssignCustomer(statedb.CustomerResourcePool, id, customer, "test", now0.Add(-30*24*time.Hour), nil); err != nil {
			w.t.Fatal(err)
		}
	}
}

// vmss is the scale set the fake bills a pool's nodes under.
func vmss(name string) string {
	return fakeScope + "/resourcegroups/mc_rg_aks_westeurope/providers/microsoft.compute/virtualmachinescalesets/" + name
}

// node records a node of pool, reported at seen; deleted zero for a live one.
func (w *world) node(pool, uid string, created, deleted, seen time.Time) {
	w.t.Helper()
	n := statedb.PoolNodeRow{NodeUID: uid, NodeName: "aks-" + uid, Provisioner: "aks", NodePool: "cp" + pool,
		VMSize: "Standard_D4s_v5", Region: "westeurope", Zone: "westeurope-1",
		ResourceID: "/subscriptions/" + fakeSub + "/resourceGroups/MC_rg_aks_westeurope/providers/Microsoft.Compute/" +
			"virtualMachineScaleSets/aks-" + pool + "-vmss/virtualMachines/" + uid,
		CreatedAt: created, DeletedAt: deleted}
	if _, err := w.db.RecordPoolNodes(statedb.PoolNodeReport{PoolID: pool, CredentialID: "cred-" + pool,
		Nodes: []statedb.PoolNodeRow{n}, At: seen}); err != nil {
		w.t.Fatal(err)
	}
}

// total is customer's usage of kind in unit over [from, to), read as a report
// would read it.
func (w *world) total(customer, kind, unit string, from, to time.Time) (quantity, usd float64) {
	w.t.Helper()
	totals, err := w.db.UsageTotals(customer, from, to)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, x := range totals {
		if x.Kind == kind && x.Unit == unit {
			quantity += x.Quantity
			usd += x.AmountUSD
		}
	}
	return quantity, usd
}

// events counts the ledger's events.
func (w *world) events() int {
	w.t.Helper()
	evs, err := w.db.ListUsageEvents(statedb.UsageEventsFilter{Limit: 100000})
	if err != nil {
		w.t.Fatal(err)
	}
	return len(evs)
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

func wantNear(t *testing.T, what string, got, want float64) {
	t.Helper()
	if !near(got, want) {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

// standardBill is what the fake bills in the tests below: acme's pool's
// scale set, the cluster's load balancer (untagged), a disk of a pool this
// hub does not know, a public IP whose customer tag contradicts its pool's
// owner, the provider's own resource and one tagged with acme alone.
func standardBill(acme, globex string) []billed {
	return []billed{
		{id: vmss("aks-pacme-vmss"), day: d(28), customer: acme, pool: "pacme", currency: "eur", cost: 2.50, usd: 2.70},
		{id: vmss("aks-pacme-vmss"), day: d(29), customer: acme, pool: "pacme", currency: "eur", cost: 5.80, usd: 6.26},
		{id: fakeScope + "/resourcegroups/mc_rg/providers/microsoft.network/loadbalancers/kubernetes", day: d(28),
			currency: "eur", cost: 1.00, usd: 1.08},
		{id: fakeScope + "/resourcegroups/mc_rg/providers/microsoft.network/loadbalancers/kubernetes", day: d(29),
			currency: "eur", cost: 1.00, usd: 1.08},
		{id: fakeScope + "/resourcegroups/mc_rg/providers/microsoft.compute/disks/other", day: d(29), pool: "pother",
			currency: "eur", cost: 0.40, usd: 0.43},
		{id: fakeScope + "/resourcegroups/mc_rg/providers/microsoft.network/publicipaddresses/ip1", day: d(29),
			customer: globex, pool: "pacme", currency: "eur", cost: 0.30, usd: 0.32},
		{id: fakeScope + "/resourcegroups/ops/providers/microsoft.compute/virtualmachines/bastion", day: d(29),
			customer: TagCustomerProvider, currency: "eur", cost: 0.20, usd: 0.22},
		{id: fakeScope + "/resourcegroups/acme/providers/microsoft.storage/storageaccounts/acmelogs", day: d(29),
			customer: acme, currency: "eur", cost: 0.10, usd: 0.11},
	}
}

// TestEstimatesAreReplacedByTheBilledFiguresDayByDay walks a customer's
// dedicated nodes from their estimate to the cloud's bill: the estimate
// records each node-hour once, the sync replaces the estimates of the days it
// covers (and only those), a second sync of the same figures records nothing,
// and a figure the cloud revises later is reversed and posted again.
func TestEstimatesAreReplacedByTheBilledFiguresDayByDay(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	globex := w.customer("globex", "bbbbbbbbbbbbbbbbbbbbbbbb")
	w.pool("pacme", acme)
	w.pool("pglobex", globex)
	// N1 ran from 28 Nov 10:00 to 29 Nov 06:30; N2 from 29 Nov, live, last
	// seen at 09:10 today.
	w.node("pacme", "n1", d(28).Add(10*time.Hour), d(29).Add(6*time.Hour+30*time.Minute), d(29).Add(6*time.Hour+31*time.Minute))
	w.node("pacme", "n2", d(29), time.Time{}, d(30).Add(9*time.Hour+10*time.Minute))
	e := w.engine(map[string]float64{acme: 10})
	ctx := context.Background()

	est, err := e.Estimate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// 14 + 6.5 hours of N1, 24 + 9 of N2 (to the last whole hour before it
	// was last seen).
	wantNear(t, "estimated hours", est.Hours, 53.5)
	// One event per node per hour of the clock, partial hours included: N1's
	// 14 on the 28th and 6.5 (7 events) on the 29th, N2's 24 and 9.
	if est.Recorded != 14+7+24+9 {
		t.Errorf("estimate events = %d, want %d", est.Recorded, 14+7+24+9)
	}
	h, usd := w.total(acme, metering.KindCloudComputeEstimate, metering.UnitNodeHours, d(28), d(31))
	wantNear(t, "acme's estimated node-hours", h, 53.5)
	wantNear(t, "acme's estimated USD", usd, 53.5*0.192)
	before := w.events()
	if again, err := e.Estimate(ctx); err != nil || again.Recorded != 0 {
		t.Fatalf("a second estimate pass recorded %d events (%v); every hour is estimated once", again.Recorded, err)
	}
	if w.events() != before {
		t.Fatal("a second estimate pass wrote to the ledger")
	}

	w.az.rows = standardBill(acme, globex)
	res, err := e.Sync(ctx, SyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The first sync asks about the backfill, and never today.
	if !res.From.Equal(d(30).AddDate(0, 0, -DefaultBackfillDays)) || !res.To.Equal(d(30)) {
		t.Fatalf("first sync asked about %s to %s", res.From, res.To)
	}
	for _, q := range w.az.queries {
		if q.To != "2026-11-29T23:59:59Z" {
			t.Errorf("a query asked to %s: today's figures are never asked for", q.To)
		}
	}
	if len(w.az.queries) != 2 || w.az.queries[0].Tag != TagCustomer || w.az.queries[1].Tag != TagPool {
		t.Fatalf("queries = %+v, want one grouped by cloop-customer and one by cloop-pool", w.az.queries)
	}
	// The billed days' estimates are reversed; today's stand.
	h, usd = w.total(acme, metering.KindCloudComputeEstimate, metering.UnitNodeHours, d(28), d(30))
	wantNear(t, "acme's estimate of the billed days", h, 0)
	wantNear(t, "acme's estimated USD of the billed days", usd, 0)
	h, _ = w.total(acme, metering.KindCloudComputeEstimate, metering.UnitNodeHours, d(30), d(31))
	wantNear(t, "acme's estimate of today", h, 9)
	if res.Reversed != 14+7+24 {
		t.Errorf("estimates replaced = %d, want %d", res.Reversed, 14+7+24)
	}
	// The bill, in the currency billed, with the cloud's USD figure.
	eur, usd := w.total(acme, metering.KindCloudCostActual, "eur", d(28), d(30))
	wantNear(t, "acme billed EUR", eur, 2.50+5.80+0.10)
	wantNear(t, "acme billed USD", usd, 2.70+6.26+0.11)
	markup, _ := w.total(acme, metering.KindCloudCostMarkup, "eur", d(28), d(30))
	wantNear(t, "acme's markup, a line of its own", markup, (2.50+5.80+0.10)*0.10)
	overhead, _ := w.total(metering.OverheadBucket, metering.KindCloudCostActual, "eur", d(28), d(30))
	wantNear(t, "provider overhead", overhead, 1.00+1.00+0.40+0.30)
	wantNear(t, "sync's unattributed", res.Unattributed["eur"], 1.00+1.00+0.40+0.30)
	own, _ := w.total(metering.ProviderBucket, metering.KindCloudCostActual, "eur", d(28), d(30))
	wantNear(t, "the provider's own resource", own, 0.20)
	g, _ := w.total(globex, metering.KindCloudCostActual, "eur", d(28), d(30))
	wantNear(t, "globex, whose tag a public IP of acme's pool carried", g, 0)
	if m, _ := w.total(metering.OverheadBucket, metering.KindCloudCostMarkup, "eur", d(28), d(30)); m != 0 {
		t.Errorf("the overhead was charged a markup of %v", m)
	}

	// The same figures again: nothing is recorded twice.
	before = w.events()
	res2, err := e.Sync(ctx, SyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if w.events() != before || res2.Posted != 0 || res2.Withdrawn != 0 || res2.Reversed != 0 {
		t.Fatalf("a second sync of the same figures wrote %d events (posted %d, withdrawn %d, replaced %d)",
			w.events()-before, res2.Posted, res2.Withdrawn, res2.Reversed)
	}
	// The second sync asked only the requery window again.
	if !res2.From.Equal(d(30).AddDate(0, 0, -DefaultRequeryDays)) {
		t.Errorf("second sync asked from %s, want %s", res2.From, d(30).AddDate(0, 0, -DefaultRequeryDays))
	}

	// The cloud revises the 29th: the old figure is reversed, the new posted.
	for i := range w.az.rows {
		if w.az.rows[i].id == vmss("aks-pacme-vmss") && w.az.rows[i].day.Equal(d(29)) {
			w.az.rows[i].cost, w.az.rows[i].usd = 6.40, 6.91
		}
	}
	w.clock.set(now0.Add(24 * time.Hour))
	res3, err := e.Sync(ctx, SyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res3.Withdrawn != 2 || res3.Posted != 2 {
		t.Errorf("the revision withdrew %d and posted %d figures, want the actual and its markup each", res3.Withdrawn, res3.Posted)
	}
	eur, usd = w.total(acme, metering.KindCloudCostActual, "eur", d(28), d(30))
	wantNear(t, "acme billed EUR after the revision", eur, 2.50+6.40+0.10)
	wantNear(t, "acme billed USD after the revision", usd, 2.70+6.91+0.11)
	markup, _ = w.total(acme, metering.KindCloudCostMarkup, "eur", d(28), d(30))
	wantNear(t, "acme's markup after the revision", markup, (2.50+6.40+0.10)*0.10)

	// The rollups agree with the raw events, reversals and all.
	if _, err := metering.New(w.db, "member-a").RollUp(); err != nil {
		t.Fatal(err)
	}
	eur, _ = w.total(acme, metering.KindCloudCostActual, "eur", d(28), d(30))
	wantNear(t, "acme billed EUR from the rollups", eur, 2.50+6.40+0.10)
	h, _ = w.total(acme, metering.KindCloudComputeEstimate, metering.UnitNodeHours, d(28), d(30))
	wantNear(t, "acme's estimate of the billed days from the rollups", h, 0)

	// A node reported late for a billed day is not estimated for it.
	w.node("pacme", "n2", d(29), time.Time{}, now0.Add(24*time.Hour))
	w.node("pacme", "n3", d(29).Add(12*time.Hour), time.Time{}, now0.Add(24*time.Hour))
	est, err = e.Estimate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantNear(t, "n3's hours left out, their day billed", est.Billed, 12)
	// n2 from 09:00 on the 30th and n3 from midnight, both to 09:00 on the
	// 1st: the 30th is not billed yet.
	wantNear(t, "hours estimated after the late report", est.Hours, 24+(24+9))
}

// TestUnattributableCostGoesToTheProviderNeverToACustomer checks every way a
// billed line goes to nobody, and that the report names why.
func TestUnattributableCostGoesToTheProviderNeverToACustomer(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	globex := w.customer("globex", "bbbbbbbbbbbbbbbbbbbbbbbb")
	w.pool("pacme", acme)
	w.pool("pmoved", acme)
	// pmoved's nodes on the 29th belonged to two customers: it moved.
	w.node("pmoved", "m1", d(29), d(29).Add(2*time.Hour), d(29).Add(2*time.Hour))
	if _, err := w.db.AssignCustomer(statedb.CustomerResourcePool, "pmoved", globex, "test", d(29).Add(3*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	w.node("pmoved", "m2", d(29).Add(4*time.Hour), d(29).Add(5*time.Hour), d(29).Add(5*time.Hour))
	w.az.rows = []billed{
		{id: fakeScope + "/resourcegroups/x/providers/microsoft.network/loadbalancers/lb", day: d(29), currency: "eur", cost: 1, usd: 1.1},
		{id: fakeScope + "/resourcegroups/x/providers/microsoft.compute/disks/a", day: d(29), customer: "cus_cccccccccccccccccccccccc", currency: "eur", cost: 2},
		{id: fakeScope + "/resourcegroups/x/providers/microsoft.compute/disks/b", day: d(29), pool: "pnobody", currency: "eur", cost: 3},
		{id: fakeScope + "/resourcegroups/x/providers/microsoft.compute/disks/c", day: d(29), customer: globex, pool: "pacme", currency: "eur", cost: 4},
		{id: fakeScope + "/resourcegroups/x/providers/microsoft.compute/disks/d", day: d(29), pool: "pmoved", currency: "eur", cost: 5},
		// One resource whose tags changed during the day both ways: the
		// answer cannot say which part went with which.
		{id: fakeScope + "/resourcegroups/x/providers/microsoft.compute/disks/e", day: d(29), customer: acme, pool: "pacme", currency: "eur", cost: 6},
		{id: fakeScope + "/resourcegroups/x/providers/microsoft.compute/disks/e", day: d(29), customer: globex, pool: "pmoved", currency: "eur", cost: 7},
		// And acme's own, attributed.
		{id: fakeScope + "/resourcegroups/x/providers/microsoft.compute/disks/f", day: d(29), customer: acme, pool: "pacme", currency: "eur", cost: 8},
	}
	e := w.engine(nil)
	res, err := e.Sync(context.Background(), SyncOptions{Days: 2})
	if err != nil {
		t.Fatal(err)
	}
	wantNear(t, "unattributed", res.Unattributed["eur"], 1+2+3+4+5+6+7)
	a, _ := w.total(acme, metering.KindCloudCostActual, "eur", d(29), d(30))
	wantNear(t, "acme", a, 8)
	g, _ := w.total(globex, metering.KindCloudCostActual, "eur", d(29), d(30))
	wantNear(t, "globex", g, 0)

	rep, err := BuildReport(w.db, ReportQuery{From: d(29), To: d(30)}, now0)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Overhead == nil {
		t.Fatal("the report has no overhead")
	}
	reasons := map[string]float64{}
	for _, r := range rep.Overhead.ByReason {
		for _, m := range r.Billed {
			reasons[r.Reason] += m.Amount
		}
	}
	want := map[string]float64{AttrUntagged: 1, AttrUnknownCustomer: 2, AttrUnknownPool: 3, AttrTagMismatch: 4,
		AttrPoolMoved: 5, AttrAmbiguous: 6 + 7}
	for reason, amount := range want {
		wantNear(t, "overhead "+reason, reasons[reason], amount)
	}
	if len(rep.Overhead.Billed) != 1 || !near(rep.Overhead.Billed[0].Amount, 28) {
		t.Errorf("overhead billed = %+v, want 28 EUR", rep.Overhead.Billed)
	}
	for _, c := range rep.Customers {
		if c.CustomerID == metering.OverheadBucket {
			t.Errorf("the overhead is listed among the customers: %+v", c)
		}
	}
	// The largest overhead line first, with its resource.
	if len(rep.Overhead.Lines) == 0 || rep.Overhead.Lines[0].Reason != AttrAmbiguous {
		t.Errorf("overhead lines = %+v", rep.Overhead.Lines)
	}
}

// TestThrottledQueriesWaitWhatTheCloudSays checks Cost Management's 429s: the
// wait named in its headers is waited, and one past the hub's limit ends the
// sync for later instead of holding the leader.
func TestThrottledQueriesWaitWhatTheCloudSays(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	w.az.rows = standardBill(acme, "cus_bbbbbbbbbbbbbbbbbbbbbbbb")
	w.az.throttle, w.az.throttleHeader, w.az.throttleValue = 2, "x-ms-ratelimit-microsoft.costmanagement-qpu-retry-after", "3"
	e := w.engine(nil)
	res, err := e.Sync(context.Background(), SyncOptions{Days: 3})
	if err != nil {
		t.Fatal(err)
	}
	if res.Throttled != 2 {
		t.Errorf("throttled = %d, want 2", res.Throttled)
	}
	if len(w.sleeps) != 2 || w.sleeps[0] != 3*time.Second || w.sleeps[1] != 3*time.Second {
		t.Errorf("waited %v, want 3s twice, as the cloud asked", w.sleeps)
	}
	a, _ := w.total(acme, metering.KindCloudCostActual, "eur", d(27), d(30))
	wantNear(t, "acme after the waits", a, 2.50+5.80+0.10)

	// A wait of two hours is not waited out.
	w.az.throttle, w.az.throttleHeader, w.az.throttleValue = 1, "Retry-After", "7200"
	w.sleeps = nil
	_, err = e.Sync(context.Background(), SyncOptions{Days: 3})
	var th *ThrottledError
	if !errors.As(err, &th) || th.RetryAfter != 2*time.Hour {
		t.Fatalf("err = %v, want a ThrottledError asking for 2h", err)
	}
	if len(w.sleeps) != 0 {
		t.Errorf("the hub waited %v for a cloud that asked for two hours", w.sleeps)
	}
	st, ok, err := w.db.GetCloudCostSync("azure", fakeScope)
	if err != nil || !ok {
		t.Fatalf("sync state: %v %v", ok, err)
	}
	if !strings.Contains(st.LastError, "throttling") || st.LastSuccessAt.IsZero() {
		t.Errorf("sync state = %+v, want the throttle recorded beside the earlier success", st)
	}
}

// TestCostQueriesFollowTheirPagesWithTheSameBody checks pagination: each page
// is asked for with the same body, the lines of every page are recorded, and
// a next page elsewhere is never sent the hub's token.
func TestCostQueriesFollowTheirPagesWithTheSameBody(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	w.az.rows = standardBill(acme, "")
	w.az.pageSize = 2
	costs, err := w.provider.Costs(context.Background(), d(28), d(30))
	if err != nil {
		t.Fatal(err)
	}
	if costs.Pages < 6 {
		t.Errorf("pages = %d, want the answer read over several", costs.Pages)
	}
	bodies := map[string]map[string]bool{}
	for _, q := range w.az.queries {
		if bodies[q.Tag] == nil {
			bodies[q.Tag] = map[string]bool{}
		}
		bodies[q.Tag][q.Body] = true
	}
	for tag, b := range bodies {
		if len(b) != 1 {
			t.Errorf("the %s pages were asked for with %d different bodies", tag, len(b))
		}
	}
	var total float64
	for _, l := range costs.Lines {
		total += l.Cost
	}
	wantNear(t, "every page's cost", total, 2.50+5.80+1+1+0.40+0.30+0.20+0.10)

	// A nextLink to another host is refused, and that host sees nothing.
	other := newFakeAzure(t)
	w.az.nextHost = other.srv.URL
	w.az.queries = nil
	if _, err := w.provider.Costs(context.Background(), d(28), d(30)); err == nil || !strings.Contains(err.Error(), "is not on") {
		t.Fatalf("err = %v, want the foreign next page refused", err)
	}
	if len(other.queries) != 0 {
		t.Fatalf("the other host was asked %d queries", len(other.queries))
	}
}

// TestTheClientSecretIsOpenedOnlyToSignIn checks the credential: opened from
// the secret store once per token, the token reused, signed in again once
// after a 401, and a scope whose account reports no CostUSD read without it.
func TestTheClientSecretIsOpenedOnlyToSignIn(t *testing.T) {
	w := newWorld(t)
	w.az.rows = standardBill("cus_aaaaaaaaaaaaaaaaaaaaaaaa", "")
	ctx := context.Background()
	if _, err := w.provider.Costs(ctx, d(28), d(30)); err != nil {
		t.Fatal(err)
	}
	if w.secretOpens != 1 || w.az.tokens != 1 {
		t.Fatalf("secret opened %d times, %d tokens, for two queries; want one of each", w.secretOpens, w.az.tokens)
	}
	w.az.unauthorized = 1
	if _, err := w.provider.Costs(ctx, d(28), d(30)); err != nil {
		t.Fatal(err)
	}
	if w.az.tokens != 2 {
		t.Errorf("tokens = %d after a 401, want one more sign-in", w.az.tokens)
	}

	w.az.noUSD = true
	costs, err := w.provider.Costs(ctx, d(28), d(30))
	if err != nil {
		t.Fatal(err)
	}
	if len(costs.Notes) == 0 {
		t.Error("no note that the USD figures are missing")
	}
	for _, l := range costs.Lines {
		if l.USDKnown {
			t.Fatalf("line %+v claims a USD figure the scope did not report", l)
		}
	}
	// The rate is then unknown: recorded in EUR with no USD price.
	if r := usdRate("eur", 2, 0, false); r != 0 {
		t.Errorf("usd rate without a USD figure = %v, want 0", r)
	}
	if r := usdRate("usd", 2, 0, false); r != 1 {
		t.Errorf("usd rate of usd = %v, want 1", r)
	}

	// A wrong secret fails the sign-in, and says so without the secret.
	bad, err := NewAzure(AzureConfig{Scope: fakeScope, ARMEndpoint: w.az.srv.URL, AuthorityHost: w.az.srv.URL + "/",
		HTTPClient: w.az.srv.Client(), Auth: ClientSecretAuth{TenantID: fakeTenant, ClientID: fakeClientID,
			Secret: func() ([]byte, error) { return []byte("wrong~secret-value"), nil }}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = bad.Costs(ctx, d(28), d(30))
	if err == nil || !strings.Contains(err.Error(), "AADSTS7000215") || strings.Contains(err.Error(), "wrong~secret") {
		t.Fatalf("err = %v, want Entra's refusal without the secret", err)
	}
}

// TestWorkloadIdentityExchangesTheFederatedToken checks the other sign-in.
func TestWorkloadIdentityExchangesTheFederatedToken(t *testing.T) {
	w := newWorld(t)
	file := filepath.Join(t.TempDir(), "azure-identity-token")
	if err := writeFile(file, "eyJhbGciOiJSUzI1NiJ9.projected.token"); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"AZURE_TENANT_ID": fakeTenant, "AZURE_CLIENT_ID": fakeClientID, "AZURE_FEDERATED_TOKEN_FILE": file}
	p, err := NewAzure(AzureConfig{Scope: fakeScope, ARMEndpoint: w.az.srv.URL, AuthorityHost: w.az.srv.URL + "/",
		HTTPClient: w.az.srv.Client(), Auth: WorkloadIdentityAuth{Getenv: func(k string) string { return env[k] }}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Costs(context.Background(), d(28), d(30)); err != nil {
		t.Fatal(err)
	}
	if len(w.az.assertions) != 1 || w.az.assertions[0] != "eyJhbGciOiJSUzI1NiJ9.projected.token" {
		t.Fatalf("assertions = %v", w.az.assertions)
	}
	// Without a tenant, client or token file the sign-in cannot be made: the
	// billed cost says why, and prices, which need none, are still read.
	broken, err := NewAzure(AzureConfig{Scope: fakeScope, ARMEndpoint: w.az.srv.URL, AuthorityHost: w.az.srv.URL + "/",
		PricesEndpoint: w.az.srv.URL + "/api/retail/prices", HTTPClient: w.az.srv.Client(),
		Auth: WorkloadIdentityAuth{Getenv: func(string) string { return "" }}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broken.Costs(context.Background(), d(28), d(30)); err == nil || !strings.Contains(err.Error(), "needs a tenant") {
		t.Fatalf("billed cost without a sign-in: %v", err)
	}
	if _, err := broken.Price(context.Background(), "westeurope", "Standard_D4s_v5"); err != nil {
		t.Fatalf("a price without a sign-in: %v", err)
	}
}

// TestThePriceIsTheLinuxPayAsYouGoHour checks what the price list yields.
func TestThePriceIsTheLinuxPayAsYouGoHour(t *testing.T) {
	w := newWorld(t)
	primary, secondary := true, false
	base := linuxPrice("westeurope", "Standard_D4s_v5", 0.192)
	windows, spot, low, devtest, reservation, future, otherRegion, nonPrimary := base, base, base, base, base, base, base, base
	windows.ProductName, windows.RetailPrice = "Virtual Machines Dsv5 Series Windows", 0.376
	spot.SkuName, spot.MeterName, spot.RetailPrice = "D4s v5 Spot", "D4s v5 Spot", 0.038
	low.SkuName, low.MeterName, low.RetailPrice = "D4s v5 Low Priority", "D4s v5 Low Priority", 0.04
	devtest.Type, devtest.RetailPrice = "DevTestConsumption", 0.1
	reservation.Type, reservation.RetailPrice = "Reservation", 1000
	future.EffectiveStartDate, future.RetailPrice = "2027-06-01T00:00:00Z", 0.5
	otherRegion.ArmRegionName, otherRegion.RetailPrice = "eastus", 0.18
	nonPrimary.IsPrimaryMeterRegion, nonPrimary.RetailPrice = &secondary, 0.01
	base.IsPrimaryMeterRegion = &primary
	w.az.prices = []retailItem{windows, spot, low, devtest, reservation, future, otherRegion, nonPrimary, base}
	w.az.pricePage = 3
	w.az.priceThrottle = 1
	p, err := w.provider.Price(context.Background(), "WestEurope", "Standard_D4s_v5")
	if err != nil {
		t.Fatal(err)
	}
	wantNear(t, "the hour's price", p.USDPerHour, 0.192)
	if w.az.priceCalls < 4 {
		t.Errorf("price calls = %d, want a throttled one and the pages after it", w.az.priceCalls)
	}
	if f := w.az.priceFilters[0]; !strings.Contains(f, "armRegionName eq 'westeurope'") ||
		!strings.Contains(f, "armSkuName eq 'Standard_D4s_v5'") || !strings.Contains(f, "priceType eq 'Consumption'") {
		t.Errorf("filter = %q", f)
	}
	if _, err := w.provider.Price(context.Background(), "westeurope", "Standard_Nope"); !errors.Is(err, ErrNoPrice) {
		t.Errorf("an unknown size: %v, want ErrNoPrice", err)
	}
	if _, err := w.provider.Price(context.Background(), "westeurope", "x' or 'a' eq 'a"); !errors.Is(err, ErrNoPrice) {
		t.Errorf("a size that would close the filter's quotes: %v, want it refused", err)
	}
}

// TestPricesAreCachedForADay checks the estimate's price cache: one read a
// day, a size without a price cached too, and yesterday's price used when
// today's cannot be read.
func TestPricesAreCachedForADay(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	w.node("pacme", "n1", d(30), time.Time{}, now0)
	e := w.engine(nil)
	ctx := context.Background()
	if _, err := e.Estimate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Estimate(ctx); err != nil {
		t.Fatal(err)
	}
	if w.az.priceCalls != 1 {
		t.Errorf("price calls = %d over two passes of one day, want 1", w.az.priceCalls)
	}
	// The next day the price list is down: yesterday's price still prices.
	w.az.prices = nil
	w.az.priceThrottle = 100
	w.clock.set(now0.Add(24 * time.Hour))
	w.node("pacme", "n1", d(30), time.Time{}, now0.Add(24*time.Hour))
	est, err := e.Estimate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if est.Hours == 0 || est.Unpriced != 0 {
		t.Errorf("estimate = %+v, want hours priced at the cached price", est)
	}
}

// TestTheSyncWindow checks which days each sync asks about.
func TestTheSyncWindow(t *testing.T) {
	e := &Engine{settings: Settings{}}
	now := now0
	today := d(30)
	from, to := e.window(now, statedb.CloudCostSync{}, false, 0, time.Time{})
	if !from.Equal(today.AddDate(0, 0, -31)) || !to.Equal(today) {
		t.Errorf("first sync: %s to %s", from, to)
	}
	last := statedb.CloudCostSync{LastSuccessAt: now.Add(-24 * time.Hour), LastTo: today.AddDate(0, 0, -1)}
	from, _ = e.window(now, last, true, 0, time.Time{})
	if !from.Equal(today.AddDate(0, 0, -3)) {
		t.Errorf("after yesterday's sync: from %s, want the last three days", from)
	}
	// With a sync a day, each day is asked about three times.
	asked := map[time.Time]int{}
	last = statedb.CloudCostSync{LastSuccessAt: now, LastTo: d(10)}
	for day := d(11); day.Before(d(25)); day = day.AddDate(0, 0, 1) {
		f, to := e.window(day.Add(6*time.Hour), last, true, 0, time.Time{})
		for x := f; x.Before(to); x = x.AddDate(0, 0, 1) {
			asked[x]++
		}
		last.LastTo = to
	}
	for day := d(12); day.Before(d(20)); day = day.AddDate(0, 0, 1) {
		if asked[day] != DefaultRequeryDays {
			t.Errorf("%s was asked about %d times, want %d", day.Format("2006-01-02"), asked[day], DefaultRequeryDays)
		}
	}
	last.LastTo = today.AddDate(0, 0, -10)
	from, _ = e.window(now, last, true, 0, time.Time{})
	if !from.Equal(today.AddDate(0, 0, -12)) {
		t.Errorf("after a gap: from %s, want the last sync's last two days asked again", from)
	}
	from, _ = e.window(now, last, true, 500, time.Time{})
	if !from.Equal(today.AddDate(0, 0, -MaxBackfillDays)) {
		t.Errorf("--days 500: from %s, want it held to %d days", from, MaxBackfillDays)
	}
	if MaxBackfillDays*24*time.Hour+EstimateHorizon >= metering.CloudCostMinKeep {
		t.Errorf("the record kept (%s) does not outlast the furthest day a sync asks about", metering.CloudCostMinKeep)
	}
}

// TestADryRunWritesNothing checks --dry-run.
func TestADryRunWritesNothing(t *testing.T) {
	w := newWorld(t)
	acme := w.customer("acme", "aaaaaaaaaaaaaaaaaaaaaaaa")
	w.pool("pacme", acme)
	w.az.rows = standardBill(acme, "")
	before := w.events()
	res, err := w.engine(nil).Sync(context.Background(), SyncOptions{Days: 3, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if w.events() != before {
		t.Fatal("a dry run wrote to the ledger")
	}
	if _, ok, _ := w.db.GetCloudCostSync("azure", fakeScope); ok {
		t.Fatal("a dry run recorded a sync")
	}
	if res.Lines == 0 || len(res.Days) != 3 {
		t.Errorf("dry run = %+v", res)
	}
}

func writeFile(path, content string) error { return os.WriteFile(path, []byte(content), 0o600) }

// TestThePriceListsNextPageMayNameItsPort checks the Retail Prices API's own
// next-page links, which name port 443, are followed, and another host's are
// not.
func TestThePriceListsNextPageMayNameItsPort(t *testing.T) {
	base, _ := parseEndpoint("https://prices.azure.com/api/retail/prices")
	a := &Azure{}
	if _, err := a.samePlace(base, "https://prices.azure.com:443/api/retail/prices?$skip=1000"); err != nil {
		t.Errorf("the API's own next page: %v", err)
	}
	for _, next := range []string{"https://prices.azure.com:8443/x", "http://prices.azure.com/x", "https://evil.example/x"} {
		if _, err := a.samePlace(base, next); err == nil {
			t.Errorf("%s was followed", next)
		}
	}
}
