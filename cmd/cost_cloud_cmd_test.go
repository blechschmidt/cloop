package cmd

// `cloop cost cloud` (Task 20526): the report reads the cloud cost record
// the hub's leader keeps, and sync says why it cannot run on a hub with the
// pass-through off.

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/cloudcost"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func costCloudRun(t *testing.T, src *cobra.Command, kind string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	c := &cobra.Command{Use: src.Use, Args: src.Args, RunE: src.RunE, SilenceErrors: true, SilenceUsage: true}
	registerCostCloudFlags(c, kind)
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetArgs(args)
	err := c.Execute()
	return out.String(), err
}

func TestCostCloudReport(t *testing.T) {
	dir := hubDir(t)
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	const acme = "cus_aaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := db.CreateCustomer(statedb.CustomerRow{ID: acme, Slug: "acme", Name: "Acme"}, nil); err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	at := day.Add(30 * time.Hour)
	if _, err := db.ApplyCloudDay("azure", "/subscriptions/s", day, func(statedb.CloudDayState) (statedb.CloudDayWrite, bool) {
		return statedb.CloudDayWrite{Day: statedb.CloudCostDay{SyncedAt: at, CoveredAt: at, Lines: 2}, ReplaceLines: true,
			Lines: []statedb.CloudCostLine{
				{ResourceID: "/subscriptions/s/x/vmss", Currency: "eur", Cost: 4, CustomerID: acme, PoolID: "p", Attribution: cloudcost.AttrTags},
				{ResourceID: "/subscriptions/s/x/lb", Currency: "eur", Cost: 1.5, CustomerID: metering.OverheadBucket, Attribution: cloudcost.AttrUntagged},
			},
			Postings: []statedb.CloudPosting{
				{CustomerID: acme, PoolID: "p", Currency: "eur", Kind: metering.KindCloudCostActual, Revision: 1, Amount: 4,
					USDRate: 1.08, EventID: "ue_a", PostedAt: at},
				{CustomerID: acme, PoolID: "p", Currency: "eur", Kind: metering.KindCloudCostMarkup, Revision: 1, Amount: 0.4,
					USDRate: 1.08, MarkupPercent: 10, EventID: "ue_m", PostedAt: at},
				{CustomerID: metering.OverheadBucket, Currency: "eur", Kind: metering.KindCloudCostActual, Revision: 1,
					Amount: 1.5, EventID: "ue_o", PostedAt: at},
			}}, true
	}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	out, err := costCloudRun(t, costCloudReportCmd, "report", "--workdir", dir, "--port", "0", "--customer", "acme",
		"--from", "2026-11-01", "--to", "2026-12-01", "--json")
	if err != nil {
		t.Fatalf("report: %v\n%s", err, out)
	}
	var rep cloudcost.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if len(rep.Customers) != 1 || rep.Customers[0].CustomerID != acme {
		t.Fatalf("customers = %+v", rep.Customers)
	}
	c := rep.Customers[0]
	if len(c.Billed) != 1 || c.Billed[0].Amount != 4 || len(c.Markup) != 1 || c.Markup[0].Amount != 0.4 || c.MarkupPercent != 10 {
		t.Fatalf("acme = %+v, want 4 EUR billed and 0.40 EUR markup apart from it", c)
	}
	if rep.Overhead != nil {
		t.Error("a report for one customer lists the provider's overhead")
	}

	out, err = costCloudRun(t, costCloudReportCmd, "report", "--workdir", dir, "--port", "0", "--from", "2026-11-01",
		"--to", "2026-12-01")
	if err != nil {
		t.Fatalf("report: %v\n%s", err, out)
	}
	for _, want := range []string{"acme", "€4.00", "markup 10%", "€0.40", "Provider overhead", "€1.50", "untagged", "/subscriptions/s/x/lb"} {
		if !strings.Contains(out, want) {
			t.Errorf("the report does not say %q:\n%s", want, out)
		}
	}
	if _, err := costCloudRun(t, costCloudReportCmd, "report", "--workdir", dir, "--port", "0", "--customer", "nobody"); err == nil {
		t.Error("an unknown customer was accepted")
	}
	if _, err := costCloudRun(t, costCloudSyncCmd, "sync", "--workdir", dir, "--port", "0"); err == nil ||
		!strings.Contains(err.Error(), "names no provider") {
		t.Errorf("sync with cloud_cost off: %v", err)
	}
}
