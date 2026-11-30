package ui

// The Billing tab's routes (Task 20530): who sees which customer's billing —
// a member of one customer is answered 404 for every billing route of another,
// whatever the route, and a customer's plain members see none of their own —
// what the figures are, the export, the markup, a pool made for a customer in
// one request, and what /api/me tells the dashboard.

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/executorpool"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// monthFixture is newCustomerAdminFixture — acme's plain member signed in
// among others — with a month of spend recorded: acme's models, executor time and the cloud
// cost of one dedicated node (estimated, and billed in euros with a markup),
// bolt's models, the provider's own spend, and a billed line nobody could be
// given.
type monthFixture struct {
	*customerFixture
	// at is when the spend happened: this month, a moment ago.
	at time.Time
}

const (
	billingNodeResource   = "/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/mc_rg/providers/Microsoft.Compute/virtualMachineScaleSets/aks-cloopacme-1/virtualMachines/0"
	billingScaleSet       = "/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/mc_rg/providers/Microsoft.Compute/virtualMachineScaleSets/aks-cloopacme-1"
	billingOrphanDisk     = "/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/mc_rg/providers/Microsoft.Compute/disks/orphan-1"
	billingScope          = "/subscriptions/00000000-1111-2222-3333-444444444444"
	billingHostileProject = "=HYPERLINK(\"http://evil.example\")"
)

func newMonthFixture(t *testing.T) *monthFixture {
	t.Helper()
	f := &monthFixture{customerFixture: newCustomerAdminFixture(t)}
	useControlPlaneDir(t, f.srv.WorkDir)

	now := time.Now().UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	f.at = now.Add(-2 * time.Minute)
	if f.at.Before(month) {
		f.at = month
	}
	f.seed(t)
	return f
}

func (f *monthFixture) seed(t *testing.T) {
	t.Helper()
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := f.at
	acme, bolt := f.acme.ID, f.bolt.ID
	acmePool := "pool:" + f.acmePool
	l := metering.New(db, "test").WithClock(func() time.Time { return at.Add(time.Second) })
	ev := func(id, customerID, project, executor, kind, unit string, qty, price float64, source string) metering.Event {
		return metering.Event{ID: metering.EventID("test", id), CustomerID: customerID, Project: project,
			ExecutorID: executor, Kind: kind, Unit: unit, Quantity: qty, UnitPrice: price, Source: source, OccurredAt: at}
	}
	if _, err := l.Record(
		ev("acme-model", acme, f.acmeProject, acmePool, metering.KindModelCostUSD, metering.UnitUSD, 3, 1, metering.SourceModelRelay),
		ev("acme-tokens", acme, f.acmeProject, acmePool, metering.KindModelTokens, metering.UnitTokens, 12000, 0, metering.SourceModelRelay),
		ev("acme-runtime", acme, f.acmeProject, acmePool, metering.KindExecutorSeconds, metering.UnitSeconds, 7200, 0.5/3600, metering.SourceRunMeter),
		ev("acme-hostile", acme, billingHostileProject, "edge-acme", metering.KindModelCostUSD, metering.UnitUSD, 0.5, 1, metering.SourceModelRelay),
		ev("bolt-model", bolt, f.boltProject, "", metering.KindModelCostUSD, metering.UnitUSD, 1, 1, metering.SourceModelRelay),
		ev("provider-model", "", "", "", metering.KindModelCostUSD, metering.UnitUSD, 2, 1, metering.SourceModelRelay),
	); err != nil {
		t.Fatal(err)
	}

	// acme's pool reports one live node of its own.
	if _, err := db.RecordPoolNodes(statedb.PoolNodeReport{PoolID: f.acmePool, CredentialID: "cred-acme", Complete: true,
		At: at, Nodes: []statedb.PoolNodeRow{{NodeUID: "uid-1", NodeName: "aks-cloopacme-1-vmss000000", Provisioner: "aks",
			NodePool: "cloopacme", VMSize: "Standard_D4s_v5", Region: "westeurope", Zone: "westeurope-1",
			ResourceID: billingNodeResource, CreatedAt: at.Add(-time.Hour), ReadyAt: at.Add(-50 * time.Minute)}}}); err != nil {
		t.Fatal(err)
	}
	// The hub's estimate of its hours: four node-hours at 25 cents.
	day := at.Truncate(24 * time.Hour)
	est := ev("acme-estimate", acme, "", acmePool, metering.KindCloudComputeEstimate, metering.UnitNodeHours, 4, 0.25,
		metering.SourceCloudEstimate)
	if _, err := db.AdvanceCloudEstimate("azure", f.acmePool, "uid-1", func(statedb.CloudNodeState) (statedb.CloudNodeWrite, bool) {
		return statedb.CloudNodeWrite{EstimatedTo: at, Estimates: []statedb.CloudEstimate{{EventID: est.ID, Provider: "azure",
			PoolID: f.acmePool, NodeUID: "uid-1", NodeName: "aks-cloopacme-1-vmss000000", CustomerID: acme,
			ResourceID: billingNodeResource, VMSize: "Standard_D4s_v5", Region: "westeurope", Day: day,
			From: at.Add(-4 * time.Hour), To: at, Hours: 4, UnitPrice: 0.25, Priced: true, RecordedAt: at}},
			Events: []statedb.UsageEvent{est.Row(at, "test")}}, true
	}); err != nil {
		t.Fatal(err)
	}
	// The cloud's bill: ten euros for acme's scale set with a ten per cent
	// markup, and two and a half for a disk nobody could be given.
	actual := ev("acme-actual", acme, "", acmePool, metering.KindCloudCostActual, "eur", 10, 1.1, metering.SourceCloudBilling)
	markup := ev("acme-markup", acme, "", acmePool, metering.KindCloudCostMarkup, "eur", 1, 1.1, metering.SourceCloudBilling)
	orphan := ev("orphan", metering.OverheadBucket, "", "", metering.KindCloudCostActual, "eur", 2.5, 1.1, metering.SourceCloudBilling)
	if _, err := db.ApplyCloudDay("azure", billingScope, day, func(statedb.CloudDayState) (statedb.CloudDayWrite, bool) {
		return statedb.CloudDayWrite{Day: statedb.CloudCostDay{SyncedAt: at, CoveredAt: at}, ReplaceLines: true,
			Lines: []statedb.CloudCostLine{
				{ResourceID: billingScaleSet, PoolTag: f.acmePool, Currency: "EUR", Cost: 10, CostUSD: 11, USDKnown: true,
					CustomerID: acme, PoolID: f.acmePool, Attribution: "record", SyncedAt: at},
				{ResourceID: billingOrphanDisk, Currency: "EUR", Cost: 2.5, CostUSD: 2.75, USDKnown: true,
					CustomerID: metering.OverheadBucket, Attribution: "untagged", SyncedAt: at},
			},
			Postings: []statedb.CloudPosting{
				{CustomerID: acme, PoolID: f.acmePool, Currency: "eur", Kind: metering.KindCloudCostActual, Revision: 1,
					Amount: 10, USDRate: 1.1, EventID: actual.ID, PostedAt: at},
				{CustomerID: acme, PoolID: f.acmePool, Currency: "eur", Kind: metering.KindCloudCostMarkup, Revision: 1,
					Amount: 1, USDRate: 1.1, MarkupPercent: 10, EventID: markup.ID, PostedAt: at},
				{CustomerID: metering.OverheadBucket, Currency: "eur", Kind: metering.KindCloudCostActual, Revision: 1,
					Amount: 2.5, USDRate: 1.1, EventID: orphan.ID, PostedAt: at},
			},
			Events: []statedb.UsageEvent{actual.Row(at, "test"), markup.Row(at, "test"), orphan.Row(at, "test")}}, true
	}); err != nil {
		t.Fatal(err)
	}
}

// customerBillingPatterns are the routes about one customer's billing,
// budget, credit and markup: every one of them is scoped to the customer.
func customerBillingRoutes(srv *Server) []routeSpec {
	var out []routeSpec
	for _, rs := range srv.routeTable() {
		_, path, _ := splitPattern(rs.Pattern)
		if !strings.HasPrefix(path, "/api/customers/{id}/") {
			continue
		}
		for _, word := range []string{"/billing", "/budget", "/credit", "/markup"} {
			if strings.Contains(path, word) {
				out = append(out, rs)
				break
			}
		}
	}
	return out
}

// TestBillingRoutesAnswerAnotherCustomersPeopleWithNotFound is the boundary
// the Billing tab stands on: a member of customer bolt — its administrator —
// is answered 404 for every billing route of acme, before the route's handler
// runs and before its permission is asked, so a 403 never tells them acme
// exists. acme's own plain member is refused all of it, acme's administrator
// reaches what is theirs, and the hub administrator everything.
func TestBillingRoutesAnswerAnotherCustomersPeopleWithNotFound(t *testing.T) {
	f := newMonthFixture(t)
	routes := customerBillingRoutes(f.srv)
	if len(routes) < 16 {
		t.Fatalf("found %d customer billing routes; there are at least 16, so the sweep has gone blind", len(routes))
	}
	for _, rs := range routes {
		if rs.Scope != scopeCustomer {
			t.Errorf("%s names a customer but is not scopeCustomer: the boundary does not answer for it", rs.Pattern)
		}
		for _, method := range rs.methods() {
			for _, who := range []string{boltEmail, staffEmail, strangerEmail} {
				req := f.gateRequest(t, who, rs, method, map[string]string{"id": f.acme.ID}, "")
				if code, reached := f.throughGate(rs, req); reached || code != http.StatusNotFound {
					t.Errorf("%s %s as %s: status %d, handler reached %v — want 404", method, req.URL.Path, who, code, reached)
				}
				// By slug as well as by ID.
				req = f.gateRequest(t, who, rs, method, map[string]string{"id": "acme"}, "")
				if code, reached := f.throughGate(rs, req); reached || code != http.StatusNotFound {
					t.Errorf("%s %s as %s: status %d, handler reached %v — want 404", method, req.URL.Path, who, code, reached)
				}
			}
			root := f.gateRequest(t, rootEmail, rs, method, map[string]string{"id": f.acme.ID}, "")
			if _, reached := f.throughGate(rs, root); !reached {
				t.Errorf("%s %s as the hub administrator: the handler was not reached", method, root.URL.Path)
			}
		}
	}

	// The handlers themselves, end to end: bolt's administrator and somebody
	// in no customer get the 404 of a customer that does not exist; acme's
	// plain member is refused; acme's administrator and the hub
	// administrator read acme's billing.
	reads := []string{
		"/api/customers/acme/billing/summary",
		"/api/customers/acme/billing/usage",
		"/api/customers/acme/billing/export?format=csv",
		"/api/customers/acme/billing/export?format=json",
		"/api/customers/acme/billing/account",
		"/api/customers/acme/billing/invoices",
		"/api/customers/acme/budget",
	}
	for _, path := range reads {
		for _, who := range []string{boltEmail, staffEmail} {
			if code, body := f.call(t, who, http.MethodGet, path, nil); code != http.StatusNotFound {
				t.Errorf("GET %s as %s: %d %v, want 404", path, who, code, body)
			}
		}
		if code, body := f.call(t, acmeMemberEmail, http.MethodGet, path, nil); code != http.StatusForbidden {
			t.Errorf("GET %s as acme's plain member: %d %v, want 403", path, code, body)
		}
	}
	for _, path := range reads[:4] {
		for _, who := range []string{acmeAdminEmail, rootEmail} {
			if code, body := f.call(t, who, http.MethodGet, path, nil); code != http.StatusOK {
				t.Errorf("GET %s as %s: %d %v, want 200", path, who, code, body)
			}
		}
	}
	writes := []struct{ method, path string }{
		{http.MethodPut, "/api/customers/acme/markup"},
		{http.MethodPut, "/api/customers/acme/budget"},
		{http.MethodDelete, "/api/customers/acme/budget"},
		{http.MethodPost, "/api/customers/acme/credit"},
		{http.MethodPut, "/api/customers/acme/billing"},
		{http.MethodPost, "/api/customers/acme/billing/account"},
		{http.MethodDelete, "/api/customers/acme/billing/account"},
		{http.MethodPost, "/api/customers/acme/billing/checkout"},
		{http.MethodPost, "/api/customers/acme/billing/portal"},
	}
	for _, w := range writes {
		if code, body := f.call(t, boltEmail, w.method, w.path, map[string]any{"percent": 5}); code != http.StatusNotFound {
			t.Errorf("%s %s as bolt's administrator: %d %v, want 404", w.method, w.path, code, body)
		}
	}
	// The overview is a hub administrator's alone.
	for _, who := range []string{acmeAdminEmail, boltEmail, acmeMemberEmail, staffEmail} {
		if code, _ := f.call(t, who, http.MethodGet, "/api/billing/overview", nil); code != http.StatusForbidden {
			t.Errorf("GET /api/billing/overview as %s: %d, want 403", who, code)
		}
	}
}

// TestBillingSummariesSplitEachCustomersMonth reads the overview a hub
// administrator's Customers view draws and the summary acme's administrator
// is shown, and checks each figure against what was recorded.
func TestBillingSummariesSplitEachCustomersMonth(t *testing.T) {
	f := newMonthFixture(t)
	code, body := f.call(t, rootEmail, http.MethodGet, "/api/billing/overview", nil)
	if code != http.StatusOK {
		t.Fatalf("overview: %d %v", code, body)
	}
	var ov BillingOverview
	remarshal(t, body, &ov)
	if len(ov.Customers) != 2 || ov.Customers[0].Customer.Slug != "acme" || ov.Customers[1].Customer.Slug != "bolt" {
		t.Fatalf("the customers: %+v", ov.Customers)
	}
	acme, bolt := ov.Customers[0], ov.Customers[1]
	s := acme.Spend
	approx := func(what string, got, want float64) {
		t.Helper()
		if got < want-1e-6 || got > want+1e-6 {
			t.Errorf("%s = %v, want %v", what, got, want)
		}
	}
	approx("acme models", s.ModelUSD, 3.5)
	approx("acme tokens", s.ModelTokens, 12000)
	approx("acme executor time", s.RuntimeUSD, 1)
	approx("acme cloud estimated", s.CloudEstimatedUSD, 1)
	approx("acme node-hours", s.NodeHours, 4)
	approx("acme cloud billed", s.CloudActualUSD, 11)
	approx("acme markup", s.CloudMarkupUSD, 1.1)
	approx("acme total", s.TotalUSD, 3.5+1+1+11+1.1)
	if len(s.CloudActual) != 1 || s.CloudActual[0].Currency != "EUR" || s.CloudActual[0].Amount != 10 {
		t.Errorf("acme's bill in the cloud's currency: %+v", s.CloudActual)
	}
	approx("bolt models", bolt.Spend.ModelUSD, 1)
	approx("bolt total", bolt.Spend.TotalUSD, 1)
	if ov.Provider == nil {
		t.Fatal("no provider spend in the overview")
	}
	approx("the provider's own", ov.Provider.TotalUSD, 2)
	if len(acme.Pools) != 1 || acme.Pools[0].ID != f.acmePool || acme.Pools[0].Nodes != 1 || acme.Pools[0].Ready != 1 ||
		acme.Pools[0].Provisioner != "aks" || strings.Join(acme.Pools[0].VMSizes, ",") != "Standard_D4s_v5" {
		t.Errorf("acme's pools: %+v", acme.Pools)
	}
	if len(bolt.Pools) != 1 || bolt.Pools[0].ID != f.boltPool || bolt.Pools[0].Nodes != 0 {
		t.Errorf("bolt's pools: %+v", bolt.Pools)
	}
	if u := ov.Unattributed; u == nil || len(u.Billed) != 1 || u.Billed[0].Amount != 2.5 || len(u.Lines) != 1 ||
		u.Lines[0].ResourceID != billingOrphanDisk || u.Lines[0].Reason != "untagged" {
		t.Errorf("the unattributed cost: %+v", ov.Unattributed)
	}

	// acme's administrator is shown acme alone, the same figures.
	code, body = f.call(t, acmeAdminEmail, http.MethodGet, "/api/customers/acme/billing/summary", nil)
	if code != http.StatusOK || body["manager"] != "customer" {
		t.Fatalf("acme's summary: %d %v", code, body)
	}
	var mine customerBillingSummaryView
	remarshal(t, body, &mine)
	approx("acme's own total", mine.Spend.TotalUSD, s.TotalUSD)
	raw, _ := json.Marshal(body)
	for _, other := range []string{f.bolt.ID, "bolt", f.boltPool, billingOrphanDisk} {
		if strings.Contains(string(raw), other) {
			t.Errorf("acme's summary names %q, which is not acme's", other)
		}
	}
}

// TestRoundBillingKeepsMillionthsAndHugeAmounts: figures are rounded to
// millionths, and one too large to have any, such as a month of egress in
// bytes, is shown as it is rather than wrapped into nonsense.
func TestRoundBillingKeepsMillionthsAndHugeAmounts(t *testing.T) {
	for _, c := range []struct{ in, want float64 }{
		{0.1234564, 0.123456}, {0.1234566, 0.123457}, {-2.5000004, -2.5}, {17.6, 17.6},
		{-0.0000001, 0}, {1e13 + 0.25, 1e13 + 0.25}, {9.3e18, 9.3e18}, {1e300, 1e300},
	} {
		got := roundBilling(c.in)
		if got != c.want || math.Signbit(got) != math.Signbit(c.want) {
			t.Errorf("roundBilling(%v) = %v, want %v", c.in, got, c.want)
		}
	}
	if got := roundBilling(math.NaN()); !math.IsNaN(got) {
		t.Errorf("roundBilling(NaN) = %v", got)
	}
}

// TestPoolMovedToAnotherCustomerLeavesItsNodesBehind: a pool given from acme
// to bolt is bolt's, but the nodes acme's controller reported in it stay
// acme's: bolt is shown none of them, in its summary or in the hub
// administrator's overview.
func TestPoolMovedToAnotherCustomerLeavesItsNodesBehind(t *testing.T) {
	f := newMonthFixture(t)
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.AssignCustomer(statedb.CustomerResourcePool, f.acmePool, f.bolt.ID, "test", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	for _, q := range []BillingSummaryQuery{{}, {CustomerID: f.bolt.ID}} {
		ov, err := BillingSummaries(db, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range ov.Customers {
			for _, p := range c.Pools {
				if p.Nodes != 0 || p.Ready != 0 || len(p.VMSizes) != 0 || len(p.Regions) != 0 || p.Provisioner != "" {
					t.Errorf("query %+v: %s's pool %s shows another customer's nodes: %+v", q, c.Customer.Slug, p.ID, p)
				}
			}
			if c.Customer.ID == f.acme.ID && len(c.Pools) != 0 {
				t.Errorf("acme still lists the pool it gave away: %+v", c.Pools)
			}
		}
	}
}

// TestBillingUsageSplitsThePeriodAndNamesTheCloudsReferences reads acme's
// period: each day split, by project and by pool, the node's hours with its
// Azure resource ID, and what the cloud billed for its scale set.
func TestBillingUsageSplitsThePeriodAndNamesTheCloudsReferences(t *testing.T) {
	f := newMonthFixture(t)
	code, body := f.call(t, acmeAdminEmail, http.MethodGet, "/api/customers/acme/billing/usage", nil)
	if code != http.StatusOK {
		t.Fatalf("usage: %d %v", code, body)
	}
	var u BillingUsage
	remarshal(t, body, &u)
	if len(u.Days) == 0 || u.Ledger != nil {
		t.Fatalf("days %d, ledger %v", len(u.Days), u.Ledger)
	}
	var today *BillingDay
	for i := range u.Days {
		if u.Days[i].Day.Equal(f.at.Truncate(24 * time.Hour)) {
			today = &u.Days[i]
		}
	}
	if today == nil || today.Spend.TotalUSD < 17.59 || today.Spend.TotalUSD > 17.61 {
		t.Fatalf("the day of the spend: %+v", today)
	}
	if today.Pools["pool:"+f.acmePool] < 17.09 || today.Projects[f.acmeProject] < 3.99 {
		t.Errorf("the day by pool and project: %+v %+v", today.Pools, today.Projects)
	}
	names := map[string]string{}
	for _, p := range u.Pools {
		names[p.Key] = p.Name
	}
	if names["pool:"+f.acmePool] != f.acmePool || names["other"] != "Not on a pool" {
		t.Errorf("the pools: %+v", u.Pools)
	}
	if len(u.Nodes) != 1 || u.Nodes[0].ResourceID != billingNodeResource || u.Nodes[0].Hours != 4 ||
		u.Nodes[0].EstimatedUSD != 1 || !u.Nodes[0].Live || u.Nodes[0].NodePool != "cloopacme" {
		t.Errorf("the nodes: %+v", u.Nodes)
	}
	if len(u.Billed) != 1 || u.Billed[0].ResourceID != billingScaleSet || u.Billed[0].Cost != 10 || u.Billed[0].Currency != "EUR" {
		t.Errorf("the billed lines: %+v", u.Billed)
	}

	// A period that is not one is refused, and so is one too long.
	for _, q := range []string{"from=2026-13-01", "from=yesterday", "from=2020-01-01&to=2020-12-31", "from=2030-01-02&to=2030-01-01"} {
		if code, body := f.call(t, acmeAdminEmail, http.MethodGet, "/api/customers/acme/billing/usage?"+q, nil); code != http.StatusBadRequest {
			t.Errorf("?%s: %d %v, want 400", q, code, body)
		}
	}
}

// TestBillingExportDownloadsTheLedgerAndKeepsFormulasOut downloads the CSV
// and the JSON. A project named like a spreadsheet formula is written as text.
func TestBillingExportDownloadsTheLedgerAndKeepsFormulasOut(t *testing.T) {
	f := newMonthFixture(t)
	get := func(format string) (*http.Response, []byte) {
		t.Helper()
		resp, err := f.clients[acmeAdminEmail].Get(f.ts.URL + "/api/customers/acme/billing/export?format=" + format)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp, raw
	}
	resp, raw := get("csv")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/csv") ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), `attachment; filename="cloop-billing-acme-`) {
		t.Fatalf("csv: %d %v %s", resp.StatusCode, resp.Header, raw)
	}
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil {
		t.Fatalf("the CSV does not parse: %v\n%s", err, raw)
	}
	if strings.Join(rows[0], ",") != "day,customer,project,executor,pool,kind,unit,quantity,amount_usd" {
		t.Fatalf("header: %v", rows[0])
	}
	sawHostile, sawActual := false, false
	for _, r := range rows[1:] {
		for _, cell := range r[:7] {
			if cell != "" && strings.ContainsRune("=+-@", rune(cell[0])) {
				t.Errorf("a text cell starts with a formula character: %q in %v", cell, r)
			}
		}
		if r[2] == "'"+billingHostileProject {
			sawHostile = true
		}
		if r[5] == metering.KindCloudCostActual && r[6] == "eur" && r[7] == "10" && r[8] == "11" {
			sawActual = true
		}
	}
	if !sawHostile || !sawActual {
		t.Errorf("the CSV lacks the hostile project (%v) or the cloud's bill (%v):\n%s", sawHostile, sawActual, raw)
	}
	resp, raw = get("json")
	var u BillingUsage
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &u) != nil || len(u.Ledger) < 6 || u.Customer.Slug != "acme" {
		t.Fatalf("json: %d %d lines %s", resp.StatusCode, len(u.Ledger), raw[:min(len(raw), 400)])
	}
	if code, _ := f.call(t, acmeAdminEmail, http.MethodGet, "/api/customers/acme/billing/export?format=xlsx", nil); code != http.StatusBadRequest {
		t.Errorf("an unknown format: %d, want 400", code)
	}
}

// TestCustomerMarkupIsWrittenWhereTheHubReadsIt sets acme's markup through
// the route: every key naming acme takes it, the audit trail records it, and
// only a hub administrator may.
func TestCustomerMarkupIsWrittenWhereTheHubReadsIt(t *testing.T) {
	f := newMonthFixture(t)
	path := filepath.Join(f.srv.WorkDir, ".cloop", "config.yaml")
	prev, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(prev, []byte("\ncloud_cost:\n  markup_percent:\n    acme: 5\n    bolt: 7\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.call(t, acmeAdminEmail, http.MethodPut, "/api/customers/acme/markup", map[string]any{"percent": 50}); code != http.StatusForbidden {
		t.Fatalf("acme's administrator sets its own markup: %d", code)
	}
	for _, bad := range []any{-1, 1001, "ten"} {
		if code, _ := f.call(t, rootEmail, http.MethodPut, "/api/customers/acme/markup", map[string]any{"percent": bad}); code != http.StatusBadRequest {
			t.Errorf("percent %v: %d, want 400", bad, code)
		}
	}
	code, body := f.call(t, rootEmail, http.MethodPut, "/api/customers/acme/markup", map[string]any{"percent": 12.5, "reason": "contract"})
	if code != http.StatusOK || body["percent"] != 12.5 || body["previous"] != float64(5) {
		t.Fatalf("set: %d %v", code, body)
	}
	cfg, err := config.Load(f.srv.WorkDir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CloudCost.MarkupPercent["acme"] != 12.5 || cfg.CloudCost.MarkupPercent["bolt"] != 7 {
		t.Fatalf("the configuration: %v", cfg.CloudCost.MarkupPercent)
	}
	if n := budgetAuditCount(t, f.srv.WorkDir, auditaction.ActionCustomerMarkupSet, f.acme.ID); n != 1 {
		t.Fatalf("%d audit rows, want 1", n)
	}
	_, body = f.call(t, rootEmail, http.MethodGet, "/api/customers/acme/billing/summary", nil)
	if body["markup_percent"] != 12.5 {
		t.Fatalf("the summary's markup: %v", body["markup_percent"])
	}
	if code, _ := f.call(t, rootEmail, http.MethodPut, "/api/customers/acme/markup", map[string]any{"percent": 0}); code != http.StatusOK {
		t.Fatalf("remove: %d", code)
	}
	if cfg, _ = config.Load(f.srv.WorkDir); len(cfg.CloudCost.MarkupPercent) != 1 || cfg.CloudCost.MarkupPercent["bolt"] != 7 {
		t.Fatalf("after removing acme's: %v", cfg.CloudCost.MarkupPercent)
	}
}

// TestCustomerMarkupInAnOverlayStatesOnlyThatCustomer: on a hub with an
// overlay, acme's markup is written there as acme's keys alone, so what
// config.yaml says of bolt, then or later, is still the hub's word on bolt.
func TestCustomerMarkupInAnOverlayStatesOnlyThatCustomer(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, ".cloop", "config.yaml")
	writeBase := func(bolt string) {
		t.Helper()
		if err := os.WriteFile(base, []byte("cloud_cost:\n  markup_percent:\n    acme: 5\n    bolt: "+bolt+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeBase("7")
	const port = 18099
	overlay := config.UIInstanceConfigPath(dir, port)
	if err := os.WriteFile(overlay, []byte("ui:\n  port: 18099\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	acme := statedb.CustomerRow{ID: "cus_aaaaaaaaaaaaaaaaaaaaaaaa", Slug: "acme"}
	markup := func() map[string]float64 {
		t.Helper()
		cfg, _, err := config.LoadUIInstance(dir, port)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.CloudCost.MarkupPercent
	}
	ch, err := SetCustomerMarkup(dir, port, acme, 12.5)
	if err != nil {
		t.Fatal(err)
	}
	if ch.File != overlay || ch.Previous != 5 || strings.Join(ch.Keys, ",") != "acme" {
		t.Fatalf("the change: %+v", ch)
	}
	raw, err := os.ReadFile(overlay)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "acme: 12.5") || strings.Contains(string(raw), "bolt") {
		t.Fatalf("the overlay:\n%s", raw)
	}
	writeBase("9")
	if got := markup(); got["acme"] != 12.5 || got["bolt"] != 9 {
		t.Fatalf("after config.yaml changed bolt: %v", got)
	}
	if _, err := SetCustomerMarkup(dir, port, acme, 0); err != nil {
		t.Fatal(err)
	}
	if got := markup(); got["acme"] != 0 || got["bolt"] != 9 {
		t.Fatalf("after removing acme's: %v", got)
	}
}

// TestCustomerMarkupWaitsForTheHubsConfigLock: `cloop customer billing
// markup` runs outside any hub, yet waits for the file lock a hub serving the
// same directory holds while it saves its settings.
func TestCustomerMarkupWaitsForTheHubsConfigLock(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "config.yaml"), []byte("cloud_cost:\n  markup_percent:\n    bolt: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	held, err := os.OpenFile(filepath.Join(dir, ".cloop", "config.yaml.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
		t.Skipf("no flock here: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := SetCustomerMarkup(dir, 0, statedb.CustomerRow{ID: "cus_aaaaaaaaaaaaaaaaaaaaaaaa", Slug: "acme"}, 3)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the markup was written while a hub held the lock (%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the markup was never written once the lock was free")
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.CloudCost.MarkupPercent; got["cus_aaaaaaaaaaaaaaaaaaaaaaaa"] != 3 || got["bolt"] != 7 {
		t.Fatalf("the markup: %v", got)
	}
}

// TestPoolMadeForACustomerIsItsBeforeItHasACredential: a hub administrator
// makes a pool for acme in one request, with nodes of its own; the pool is
// acme's in the commit that mints its credential, and the install commands
// name acme and the nodes. Nobody else may name a customer.
func TestPoolMadeForACustomerIsItsBeforeItHasACredential(t *testing.T) {
	f := newMonthFixture(t)
	nodes := map[string]any{"provisioner": "aks", "vm_size": "Standard_D8s_v5", "min_nodes": 1, "max_nodes": 3,
		"aks":   map[string]any{"subscription_id": "00000000-1111-2222-3333-444444444444", "resource_group": "rg-aks", "cluster_name": "shared"},
		"azure": map[string]any{"auth": "workload-identity", "client_id": "55555555-6666-7777-8888-999999999999"}}
	body := map[string]any{"name": "acme-gpu", "max_runners": 4, "credential": true, "customer": "acme",
		"kubernetes": map[string]any{"dedicated_nodes": nodes}}
	if code, out := f.call(t, acmeAdminEmail, http.MethodPost, "/api/executor-pools", body); code != http.StatusForbidden {
		t.Fatalf("acme's administrator makes a pool for acme: %d %v", code, out)
	}
	bad := map[string]any{"name": "acme-bad", "max_runners": 4, "credential": true, "customer": "acme",
		"kubernetes": map[string]any{"dedicated_nodes": map[string]any{"provisioner": "aks", "max_nodes": 0}}}
	if code, out := f.call(t, rootEmail, http.MethodPost, "/api/executor-pools", bad); code != http.StatusBadRequest {
		t.Fatalf("nodes asked for wrongly: %d %v", code, out)
	}
	if code, out := f.call(t, rootEmail, http.MethodPost, "/api/executor-pools", map[string]any{"name": "nobodys",
		"max_runners": 1, "customer": "cus_000000000000000000000000"}); code != http.StatusNotFound {
		t.Fatalf("a customer that does not exist: %d %v", code, out)
	}
	code, out := f.call(t, rootEmail, http.MethodPost, "/api/executor-pools", body)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	pool, _ := out["pool"].(map[string]any)
	id, _ := pool["id"].(string)
	if id == "" || out["token"] == nil {
		t.Fatalf("no pool or credential: %v", out)
	}
	if got := f.srv.poolCustomer(id); got != f.acme.ID {
		t.Fatalf("the pool belongs to %q, want acme (%s)", got, f.acme.ID)
	}
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	assigned := false
	for _, e := range auditRowsOf(t, f.srv.WorkDir, auditaction.ActionCustomerAssign) {
		if e.EntityID == id || strings.Contains(e.Payload, id) {
			assigned = true
		}
	}
	if !assigned {
		t.Fatal("no audit row gives the pool to acme")
	}
	row, err := db.GetExecutorPool(id)
	if err != nil || row.CustomerID != f.acme.ID {
		t.Fatalf("the pool's row: %+v %v", row, err)
	}
	creds, err := db.ListExecutorPoolCredentials(id)
	if err != nil || len(creds) != 1 || !creds[0].CreatedAt.Equal(row.CreatedAt) {
		t.Fatalf("credentials: %v %v: one, minted in the commit that made the pool acme's", creds, err)
	}
	// Over plain HTTP the install is unavailable; the plan is checked all the
	// same, and the customer is what a TLS hub would render.
	plan := f.srv.poolInstallPlan(httptestRequest(f), executorPoolSpecOf(t, pool), f.acme.ID, &poolInstallRequest{
		DedicatedNodes: &poolNodesRequest{Provisioner: "aks", VMSize: "Standard_D8s_v5", MinNodes: 1, MaxNodes: 3,
			AKS:   &poolAKSRequest{SubscriptionID: "00000000-1111-2222-3333-444444444444", ResourceGroup: "rg-aks", ClusterName: "shared"},
			Azure: &poolAzureRequest{ClientID: "55555555-6666-7777-8888-999999999999"}}})
	script := plan.Script("cloop_pool1_x.y")
	for _, want := range []string{"pool.customer=" + f.acme.ID, "dedicatedNodes.provisioner=aks", "pool.dedicatedNodes.maxNodes=3",
		"dedicatedNodes.azure.auth=workload-identity"} {
		if !strings.Contains(script, want) {
			t.Errorf("the install lacks %s:\n%s", want, script)
		}
	}
}

// TestMeSaysWhichFaceOfTheBillingTab: /api/me offers the tab to a hub
// administrator and to a customer's administrators, and to nobody else.
func TestMeSaysWhichFaceOfTheBillingTab(t *testing.T) {
	f := newMonthFixture(t)
	for who, want := range map[string]any{rootEmail: "hub", hubAdminEmail: "hub", acmeAdminEmail: "customer",
		boltEmail: "customer", acmeMemberEmail: nil, staffEmail: nil, strangerEmail: nil} {
		code, body := f.call(t, who, http.MethodGet, "/api/me", nil)
		if code != http.StatusOK || body["billing"] != want {
			t.Errorf("%s: %d billing=%v, want %v", who, code, body["billing"], want)
		}
	}
}

// remarshal decodes a decoded body into v.
func remarshal(t *testing.T, body map[string]any, v any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
}

// httptestRequest is a request to f's hub, for a plan's base URL.
func httptestRequest(f *monthFixture) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, f.ts.URL+"/", nil)
	r.Host = strings.TrimPrefix(f.ts.URL, "http://")
	return r
}

// executorPoolSpecOf is a pool view's spec.
func executorPoolSpecOf(t *testing.T, pool map[string]any) executorpool.Spec {
	t.Helper()
	var s executorpool.Spec
	remarshal(t, pool, &s)
	return s
}
