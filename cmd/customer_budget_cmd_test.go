package cmd

// `cloop customer budget` (Task 20527): the operator sets a customer's caps,
// mode, thresholds, credit and billing status straight into the control
// plane, each change with its audit row and a bus announcement, and the
// customer's own caps stay at or below the provider's.

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func budgetSub(t *testing.T, src *cobra.Command, kind string, args ...string) error {
	t.Helper()
	return runHubSub(t, src, func(c *cobra.Command) { registerCustomerBudgetFlags(c, kind) }, args...)
}

func TestCustomerBudgetCommands(t *testing.T) {
	dir := hubDir(t)
	wd := []string{"--workdir", dir, "--port", "0"}
	reason := []string{"--reason", "the contract says so"}
	with := func(args ...string) []string { return append(append(args, wd...), reason...) }
	if err := customerSub(t, customerCreateCmd, "create", "acme", "--workdir", dir, "--reason", "a contract was signed"); err != nil {
		t.Fatal(err)
	}

	if err := budgetSub(t, customerBudgetSetCmd, "set", append([]string{"acme", "--total", "100"}, wd...)...); err == nil ||
		!strings.Contains(err.Error(), "--reason") {
		t.Fatalf("set without a reason: %v", err)
	}
	if err := budgetSub(t, customerBudgetSetCmd, "set", with("acme")...); err == nil || !strings.Contains(err.Error(), "nothing to set") {
		t.Fatalf("set with nothing to set: %v", err)
	}
	if err := budgetSub(t, customerBudgetSetCmd, "set", with("acme", "--total", "100", "--model", "50", "--thresholds", "80,50")...); err != nil {
		t.Fatalf("set: %v", err)
	}
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var c statedb.CustomerRow
	all, err := db.ListCustomers()
	if err != nil || len(all) != 1 {
		t.Fatalf("customers: %v %v", all, err)
	}
	c = all[0]
	row, ok, err := db.GetCustomerBudget(c.ID)
	if err != nil || !ok || row.Caps["total"] != 100 || row.Caps["model"] != 50 || row.Mode != "hard_stop" ||
		len(row.Thresholds) != 2 || row.Thresholds[0] != 50 || row.Currency != "usd" {
		t.Fatalf("the budget: %+v %v %v", row, ok, err)
	}

	for _, bad := range [][]string{
		{"acme", "--internal", "--model", "60"},                            // above the provider's model cap
		{"acme", "--internal", "--compute", "101"},                         // above the provider's total
		{"acme", "--internal", "--model", "10", "--mode", "allow_overage"}, // the mode is the provider's
		{"acme", "--mode", "sometimes"},
		{"acme", "--currency", "jpy"},
		{"acme", "--thresholds", "0"},
		{"acme", "--billing-status", "overdue"},
		{"acme", "--clear", "gpu"},
	} {
		if err := budgetSub(t, customerBudgetSetCmd, "set", with(bad...)...); err == nil {
			t.Errorf("set %v was accepted", bad)
		}
	}
	if err := budgetSub(t, customerBudgetSetCmd, "set", with("acme", "--internal", "--model", "40")...); err != nil {
		t.Fatalf("set the customer's own cap: %v", err)
	}
	if err := budgetSub(t, customerBudgetSetCmd, "set", with("acme", "--clear", "model", "--mode", "allow_overage")...); err != nil {
		t.Fatalf("clear a cap: %v", err)
	}
	if row, _, _ = db.GetCustomerBudget(c.ID); row.Caps["model"] != 0 || len(row.Caps) != 1 || row.InternalCaps["model"] != 40 ||
		row.Mode != "allow_overage" {
		t.Fatalf("after clearing the provider's model cap: %+v", row)
	}
	if err := budgetSub(t, customerBudgetSetCmd, "set", with("acme", "--credit-add", "25", "--credit-note", "PO 9")...); err != nil {
		t.Fatalf("credit: %v", err)
	}
	if grants, err := db.ListCustomerCreditGrants(c.ID); err != nil || len(grants) != 1 || grants[0].Amount != 25 || grants[0].Note != "PO 9" {
		t.Fatalf("the grants: %+v %v", grants, err)
	}
	for i := 0; i < 2; i++ { // the second time changes nothing
		if err := budgetSub(t, customerBudgetSetCmd, "set", with("acme", "--billing-status", "past_due")...); err != nil {
			t.Fatalf("billing status: %v", err)
		}
	}
	if b, _, err := db.GetCustomerBilling(c.ID); err != nil || b.Status != "past_due" || b.Source != "cli" {
		t.Fatalf("the billing status: %+v %v", b, err)
	}
	if err := budgetSub(t, customerBudgetShowCmd, "show", append([]string{"acme", "--json"}, wd...)...); err != nil {
		t.Fatalf("show: %v", err)
	}
	if err := budgetSub(t, customerBudgetShowCmd, "show", append([]string{"nobody"}, wd...)...); err == nil {
		t.Fatal("show of a customer that does not exist")
	}

	rows, _, err := db.ListAuditEvents(statedb.AuditFilter{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, r := range rows {
		if strings.HasPrefix(r.EventType, "customer.") && strings.Contains(r.Payload, `"via":"cli"`) {
			count[r.EventType]++
		}
	}
	for action, want := range map[auditaction.Action]int{auditaction.ActionCustomerBudgetSet: 2,
		auditaction.ActionCustomerBudgetInternalSet: 1, auditaction.ActionCustomerCreditGrant: 1,
		auditaction.ActionCustomerBillingSet: 1} {
		if count[string(action)] != want {
			t.Errorf("%s: %d rows, want %d (%v)", action, count[string(action)], want, count)
		}
	}
	events, err := db.HubEventsAfter(0, 100)
	if err != nil {
		t.Fatal(err)
	}
	announced := 0
	for _, e := range events {
		if e.Key == "customer_budgets" {
			announced++
		}
	}
	if announced == 0 {
		t.Fatal("running hubs were not told")
	}
}
