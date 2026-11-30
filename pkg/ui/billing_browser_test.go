package ui

// The Billing tab in a real browser (Task 20530). billing_dashboard_test.go
// and billing_push_test.go prove the hub's half; this proves the page's: who
// is offered which face of the tab, that a push redraws the figures with no
// read of the overview or the month — and that a page left alone asks the hub
// nothing — that the dialog that makes a customer changes what the hub holds,
// and that a customer's administrator's view fits a 360 px phone and exports
// its period. Skips without Chrome or node, like the other browser gates
// here. BILLING_SHOTS=<dir> keeps screenshots.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/customerbudget"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

type billingBrowserResult struct {
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
	Member struct {
		Tab     string `json:"tab"`
		Menu    string `json:"menu"`
		Scripts int    `json:"scripts"`
	} `json:"member"`
	Hub struct {
		Tab           string   `json:"tab"`
		OverviewReads int      `json:"overview_reads"`
		Text          string   `json:"text"`
		PushReads     []string `json:"push_reads"`
		IdleReads     []string `json:"idle_reads"`
	} `json:"hub"`
	View struct {
		Text       string   `json:"text"`
		Edit       bool     `json:"edit"`
		PushReads  []string `json:"push_reads"`
		UsageAfter string   `json:"usage_after"`
	} `json:"view"`
	Slug    string `json:"slug"`
	Created struct {
		Reads []string `json:"reads"`
		State struct {
			Exists   bool    `json:"exists"`
			TotalCap float64 `json:"total_cap"`
			Markup   float64 `json:"markup"`
		} `json:"state"`
	} `json:"created"`
	Admin struct {
		Text          string `json:"text"`
		Back          bool   `json:"back"`
		Edit          bool   `json:"edit"`
		OverviewReads int    `json:"overview_reads"`
		OverflowPx    int    `json:"overflow_px"`
		Width         int    `json:"width"`
		CSV           string `json:"csv"`
	} `json:"admin"`
	Moved struct {
		GrantReads  []string `json:"grant_reads"`
		DemoteReads []string `json:"demote_reads"`
		Text        string   `json:"text"`
	} `json:"moved"`
	Dialogs []string `json:"dialogs"`
	Thrown  []string `json:"thrown"`
}

func TestBillingTabInBrowser(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("no Chrome/Chromium installed")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the browser")
	}
	t.Setenv("HOME", t.TempDir())
	f := newMonthFixture(t)
	f.srv.billingPush.gap.Store(int64(50 * time.Millisecond))

	// What acme has spent, as the page renders it: 17.60 recorded by the
	// fixture, and five dollars more each time the driver asks.
	var mu sync.Mutex
	spent := 17.6
	control := http.NewServeMux()
	control.HandleFunc("POST /spend", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		spent += 5
		total, n := spent, int(spent)
		mu.Unlock()
		if err := recordBrowserSpend(f.srv.WorkDir, f.acme.ID, fmt.Sprintf("browser-%d", n), 5); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		f.srv.billingChanged(f.acme.ID)
		_ = json.NewEncoder(w).Encode(map[string]string{"total": fmt.Sprintf("$%.2f", total)})
	})
	control.HandleFunc("GET /state", func(w http.ResponseWriter, r *http.Request) {
		out := map[string]any{"exists": false}
		store := f.srv.customerStore()
		_ = store.Refresh()
		c, ok := store.Get("initech-corp")
		if ok {
			out["exists"] = true
			db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
			if err == nil {
				if row, found, err := db.GetCustomerBudget(c.ID); err == nil && found {
					out["total_cap"] = customerbudget.BudgetFromRow(row).Caps[customerbudget.ScopeTotal]
				}
				_ = db.Close()
			}
			if cfg, err := f.srv.loadHubConfig(); err == nil {
				out["markup"] = cfg.CloudCost.MarkupPercent[c.ID]
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	// What ada administers, as the driver changes it under the open page.
	control.HandleFunc("POST /member", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if _, _, err := f.srv.customerStore().PutMember(q.Get("customer"), acmeAdminEmail, q.Get("role"), "test", nil); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	ctl := httptest.NewServer(control)
	defer ctl.Close()

	cookies, _ := json.Marshal(map[string]string{
		"root": sessionCookie(t, f.clients[rootEmail], f.ts.URL),
		"ada":  sessionCookie(t, f.clients[acmeAdminEmail], f.ts.URL),
		"mo":   sessionCookie(t, f.clients[acmeMemberEmail], f.ts.URL),
	})
	cmd := exec.Command(node, mustAbs(t, "testdata/billing_browser.js"), chrome, f.ts.URL, ctl.URL, f.acme.ID)
	cmd.Env = append(os.Environ(), "BILLING_COOKIES="+string(cookies))
	out, err := cmd.Output()
	if os.Getenv("BILLING_BROWSER_DEBUG") != "" {
		t.Logf("driver output:\n%s", out)
	}
	if err != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("driving the browser failed: %v\nstdout:\n%s\nstderr:\n%s", err, out, stderr)
	}
	var got billingBrowserResult
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decoding results: %v\nraw:\n%s", err, out)
	}
	if got.Error != nil {
		t.Fatalf("driver: %s\npartial results:\n%s", got.Error.Message, out)
	}

	if got.Member.Tab != "none" || got.Member.Menu != "none" || got.Member.Scripts != 0 {
		t.Errorf("acme's plain member: tab %q, menu %q, billing.js fetched %d time(s) — want the tab hidden and no fetch",
			got.Member.Tab, got.Member.Menu, got.Member.Scripts)
	}
	if got.Hub.Tab == "none" || got.Hub.OverviewReads < 1 || !strings.Contains(got.Hub.Text, "Unattributed cloud cost") {
		t.Errorf("the hub administrator's Customers view: tab %q, %d overview reads:\n%s", got.Hub.Tab, got.Hub.OverviewReads, got.Hub.Text)
	}
	for _, u := range got.Hub.PushReads {
		if strings.HasPrefix(u, "/api/billing") || strings.HasPrefix(u, "/api/customers") {
			t.Errorf("after a push the Customers view read %s: the figures it redraws came with the push", u)
		}
	}
	if len(got.Hub.IdleReads) > 0 {
		t.Errorf("a page left alone for four seconds asked the hub %v: nothing on it is polled", got.Hub.IdleReads)
	}
	if !got.View.Edit || !strings.Contains(got.View.Text, "Dedicated nodes") || !strings.Contains(got.View.Text, billingNodeResource[:40]) {
		t.Errorf("acme's Billing view, opened from its row:\n%s", got.View.Text)
	}
	usageReads := 0
	for _, u := range got.View.PushReads {
		switch {
		case strings.Contains(u, "/billing/usage"):
			usageReads++
		case strings.HasPrefix(u, "/api/billing") || strings.Contains(u, "/billing/summary") || strings.Contains(u, "/billing/invoices"):
			t.Errorf("after a push acme's Billing view read %s: the month came with the push", u)
		}
	}
	if usageReads != 1 {
		t.Errorf("after a push the period reaching today was read %d time(s), want once: %v", usageReads, got.View.PushReads)
	}
	if got.Slug != "initech-corp" {
		t.Errorf("the slug the name suggested: %q", got.Slug)
	}
	st := got.Created.State
	if !st.Exists || st.TotalCap != 500 || st.Markup != 7.5 {
		t.Errorf("after the dialog the hub holds %+v, want initech-corp with a total cap of 500 and a 7.5%% markup", st)
	}
	for _, u := range got.Created.Reads {
		if strings.HasPrefix(u, "/api/billing/overview") {
			t.Errorf("the new customer was read with %s rather than pushed", u)
		}
	}
	a := got.Admin
	if a.Back || a.Edit || a.OverviewReads != 0 {
		t.Errorf("acme's administrator: back %v, edit %v, %d overview reads — want acme's view alone", a.Back, a.Edit, a.OverviewReads)
	}
	if strings.Contains(a.Text, "Bolt") || strings.Contains(a.Text, f.bolt.ID) || strings.Contains(a.Text, "Initech") ||
		!strings.Contains(a.Text, "Acme") || !strings.Contains(a.Text, "Budget and alerts") {
		t.Errorf("acme's administrator's view names another customer, or not acme:\n%s", a.Text)
	}
	if a.Width != 360 || a.OverflowPx > 0 {
		t.Errorf("acme's administrator's view at %d px overflows by %d px", a.Width, a.OverflowPx)
	}
	lines := strings.Split(strings.TrimSpace(a.CSV), "\n")
	if len(lines) < 5 || lines[0] != "day,customer,project,executor,pool,kind,unit,quantity,amount_usd" ||
		!strings.Contains(a.CSV, "'=HYPERLINK") {
		t.Errorf("the exported CSV:\n%s", a.CSV)
	}
	// Made bolt's administrator, the page re-read who it administers once;
	// no longer acme's, it read bolt's month and nothing of acme's.
	customerReads := 0
	for _, u := range got.Moved.GrantReads {
		if strings.HasPrefix(u, "/api/customers") && !strings.HasPrefix(u, "/api/customers/") {
			customerReads++
		}
		if strings.HasPrefix(u, "/api/billing/overview") {
			t.Errorf("made bolt's administrator, the page read %s", u)
		}
	}
	if customerReads != 1 {
		t.Errorf("made bolt's administrator, the page read its customers %d time(s), want once: %v", customerReads, got.Moved.GrantReads)
	}
	for _, u := range got.Moved.DemoteReads {
		if strings.Contains(u, "/api/customers/acme") || strings.Contains(u, f.acme.ID) {
			t.Errorf("no longer acme's administrator, the page read %s", u)
		}
	}
	if !strings.Contains(got.Moved.Text, "Bolt") || strings.Contains(got.Moved.Text, f.acme.ID) ||
		strings.Contains(got.Moved.Text, "aks-cloopacme") {
		t.Errorf("no longer acme's administrator, the page shows:\n%s", got.Moved.Text)
	}
	if len(got.Dialogs) > 0 || len(got.Thrown) > 0 {
		t.Errorf("dialogs %v, exceptions %v", got.Dialogs, got.Thrown)
	}
}

// recordBrowserSpend records amount USD of model spend for customerID a
// minute ago: recordSpend for a handler, which cannot fail the test itself.
func recordBrowserSpend(dir, customerID, id string, amount float64) error {
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		return err
	}
	defer db.Close()
	at := time.Now().UTC().Add(-time.Minute)
	l := metering.New(db, "test").WithClock(func() time.Time { return at.Add(time.Second) })
	_, err = l.Record(metering.Event{ID: metering.EventID("test", id), CustomerID: customerID, Kind: metering.KindModelCostUSD,
		Quantity: amount, Unit: metering.UnitUSD, UnitPrice: 1, Source: metering.SourceModelRelay, OccurredAt: at})
	return err
}
