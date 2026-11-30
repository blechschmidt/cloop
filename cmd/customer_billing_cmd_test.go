package cmd

// `cloop customer billing` and `cloop customer nodes` (Task 20530): the
// operator reads what the dashboard's Billing tab shows from the hub's
// control plane, sets a customer's markup with its audit row, and is told
// plainly when the hub bills through no billing system.

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func billingSub(t *testing.T, src *cobra.Command, kind string, args ...string) error {
	t.Helper()
	return runHubSub(t, src, func(c *cobra.Command) { registerCustomerBillingFlags(c, kind) }, args...)
}

// billingHub is a hub directory with customer acme, a pool of acme's with a
// node up, and spend of acme's this month: models, and the node's estimate.
func billingHub(t *testing.T) (dir string, acme statedb.CustomerRow) {
	t.Helper()
	dir = hubDir(t)
	if err := customerSub(t, customerCreateCmd, "create", "acme", "--workdir", dir, "--name", "Acme", "--reason", "a contract"); err != nil {
		t.Fatal(err)
	}
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	all, err := db.ListCustomers()
	if err != nil || len(all) != 1 {
		t.Fatalf("customers: %v %v", all, err)
	}
	acme = all[0]
	if err := db.CreateExecutorPoolWith(statedb.ExecutorPoolRow{ID: "pool-acme", Name: "acme-gpu", MaxRunners: 2,
		CreatedBy: "test"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AssignCustomer("pool", "pool-acme", acme.ID, "test", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	at := now.Add(-2 * time.Minute)
	if month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC); at.Before(month) {
		at = month
	}
	if _, err := db.RecordPoolNodes(statedb.PoolNodeReport{PoolID: "pool-acme", CredentialID: "c", Complete: true, At: at,
		Nodes: []statedb.PoolNodeRow{{NodeUID: "u1", NodeName: "aks-acme-1", Provisioner: "aks", VMSize: "Standard_D4s_v5",
			Region: "westeurope", ResourceID: "/subscriptions/x/virtualMachines/1", CreatedAt: at.Add(-time.Hour),
			ReadyAt: at.Add(-50 * time.Minute)}}}); err != nil {
		t.Fatal(err)
	}
	l := metering.New(db, "test").WithClock(func() time.Time { return at.Add(time.Second) })
	if _, err := l.Record(
		metering.Event{ID: metering.EventID("cli", "model"), CustomerID: acme.ID, Project: "=cmd|' /C calc'!A0",
			ExecutorID: "pool:pool-acme", Kind: metering.KindModelCostUSD, Quantity: 4, Unit: metering.UnitUSD, UnitPrice: 1,
			Source: metering.SourceModelRelay, OccurredAt: at},
		metering.Event{ID: metering.EventID("cli", "nodes"), CustomerID: acme.ID, ExecutorID: "pool:pool-acme",
			Kind: metering.KindCloudComputeEstimate, Quantity: 2, Unit: metering.UnitNodeHours, UnitPrice: 0.5,
			Source: metering.SourceCloudEstimate, OccurredAt: at},
	); err != nil {
		t.Fatal(err)
	}
	return dir, acme
}

func TestCustomerBillingShowUsageAndNodes(t *testing.T) {
	dir, acme := billingHub(t)
	wd := []string{"--workdir", dir}

	out, err := captureStdout(t, func() error {
		return billingSub(t, customerBillingShowCmd, "show", append([]string{"acme", "--json"}, wd...)...)
	})
	if err != nil {
		t.Fatalf("show: %v\n%s", err, out)
	}
	var shown struct {
		Summary struct {
			Customer struct{ ID string } `json:"customer"`
			Spend    struct {
				ModelUSD          float64 `json:"model_usd"`
				CloudEstimatedUSD float64 `json:"cloud_estimated_usd"`
				TotalUSD          float64 `json:"total_usd"`
			} `json:"spend"`
			Pools []struct {
				ID    string `json:"id"`
				Nodes int    `json:"nodes"`
			} `json:"pools"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &shown); err != nil {
		t.Fatalf("show --json: %v\n%s", err, out)
	}
	if s := shown.Summary; s.Customer.ID != acme.ID || s.Spend.ModelUSD != 4 || s.Spend.CloudEstimatedUSD != 1 ||
		s.Spend.TotalUSD != 5 || len(s.Pools) != 1 || s.Pools[0].Nodes != 1 {
		t.Fatalf("show: %+v", s)
	}
	out, err = captureStdout(t, func() error { return billingSub(t, customerBillingShowCmd, "show", append([]string{"acme"}, wd...)...) })
	if err != nil || !strings.Contains(out, "Acme (acme)") || !strings.Contains(out, "$5.00") || !strings.Contains(out, "Budget: none") ||
		!strings.Contains(out, "Not billed through a billing system") || !strings.Contains(out, "Pool acme-gpu (pool:pool-acme): 1 node(s) up") {
		t.Fatalf("show: %v\n%s", err, out)
	}
	if err := billingSub(t, customerBillingShowCmd, "show", append([]string{"nobody"}, wd...)...); err == nil ||
		!strings.Contains(err.Error(), "no customer nobody") {
		t.Fatalf("show of a customer that does not exist: %v", err)
	}

	out, err = captureStdout(t, func() error {
		return billingSub(t, customerBillingUsageCmd, "usage", append([]string{"acme", "--csv"}, wd...)...)
	})
	if err != nil {
		t.Fatalf("usage --csv: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 3 || rows[0][0] != "day" {
		t.Fatalf("usage --csv: %v\n%s", err, out)
	}
	if !strings.Contains(out, "'=cmd|") {
		t.Errorf("a project named like a formula is not quoted in the CSV:\n%s", out)
	}
	if err := billingSub(t, customerBillingUsageCmd, "usage", append([]string{"acme", "--from", "2020-01-01", "--to", "2020-12-31"}, wd...)...); err == nil ||
		!strings.Contains(err.Error(), "days long") {
		t.Fatalf("a year's usage: %v", err)
	}

	out, err = captureStdout(t, func() error { return billingSub(t, customerNodesCmd, "nodes", append([]string{"acme"}, wd...)...) })
	if err != nil || !strings.Contains(out, "aks-acme-1") || !strings.Contains(out, "/subscriptions/x/virtualMachines/1") ||
		!strings.Contains(out, "Standard_D4s_v5") {
		t.Fatalf("nodes: %v\n%s", err, out)
	}
}

func TestCustomerBillingMarkupWritesTheConfigAndTheAudit(t *testing.T) {
	dir, acme := billingHub(t)
	wd := []string{"--workdir", dir}
	if err := billingSub(t, customerBillingMarkupCmd, "markup", append([]string{"acme", "12.5"}, wd...)...); err == nil ||
		!strings.Contains(err.Error(), "--reason") {
		t.Fatalf("markup without a reason: %v", err)
	}
	for _, bad := range []string{"-1", "1001", "a lot"} {
		if err := billingSub(t, customerBillingMarkupCmd, "markup", append([]string{"acme", bad, "--reason", "r"}, wd...)...); err == nil {
			t.Errorf("markup %q was accepted", bad)
		}
	}
	if _, err := captureStdout(t, func() error {
		return billingSub(t, customerBillingMarkupCmd, "markup", append([]string{"acme", "12.5%", "--reason", "contract"}, wd...)...)
	}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CloudCost.MarkupPercent[acme.ID] != 12.5 {
		t.Fatalf("the configuration's markup: %v", cfg.CloudCost.MarkupPercent)
	}
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, _, err := db.ListAuditEvents(statedb.AuditFilter{EventType: string(auditaction.ActionCustomerMarkupSet), Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].EntityID != acme.ID || !strings.Contains(rows[0].Payload, `"via":"cli"`) {
		t.Fatalf("the audit rows: %+v %v", rows, err)
	}
	// With the hub's overlay, the overlay is what is written.
	overlay := config.UIInstanceConfigPath(dir, 8081)
	if err := os.WriteFile(overlay, []byte("ui:\n  port: 8081\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := captureStdout(t, func() error {
		return billingSub(t, customerBillingMarkupCmd, "markup", append([]string{"acme", "0", "--port", "8081", "--reason", "waived"}, wd...)...)
	}); err != nil {
		t.Fatal(err)
	}
	merged, _, err := config.LoadUIInstance(dir, 8081)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := merged.CloudCost.MarkupPercent[acme.ID]; !ok || v != 0 {
		t.Fatalf("the overlay's markup: %v (config.yaml states 12.5, so the overlay must say 0)", merged.CloudCost.MarkupPercent)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, ".cloop", "config.yaml"))
	if !strings.Contains(string(raw), "12.5") {
		t.Fatalf("config.yaml was rewritten through the overlay's save:\n%s", raw)
	}
}

func TestCustomerBillingConnectSaysWhenTheHubBillsThroughNoSystem(t *testing.T) {
	dir, _ := billingHub(t)
	err := billingSub(t, customerBillingConnectCmd, "connect", "acme", "--workdir", dir, "--provider", "stripe")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "billing") {
		t.Fatalf("connect on a hub that bills through nothing: %v", err)
	}
	if err := billingSub(t, customerBillingInvoicesCmd, "invoices", "acme", "--workdir", dir); err == nil {
		t.Fatal("invoices on a hub that bills through nothing succeeded")
	}
	if err := billingSub(t, customerBillingConnectCmd, "connect", "acme", "--workdir", dir, "--report-from", "yesterday"); err == nil ||
		!strings.Contains(err.Error(), "RFC 3339") {
		t.Fatalf("connect with a report-from that is no time: %v", err)
	}
}
