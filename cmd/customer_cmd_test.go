package cmd

// `cloop customer` (Task 20522): the operator's commands write the hub's
// control plane directly, each change with its audit row and a bus
// announcement, and refuse what the boundary refuses.

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func customerSub(t *testing.T, src *cobra.Command, kind string, args ...string) error {
	t.Helper()
	return runHubSub(t, src, func(c *cobra.Command) { registerCustomerFlags(c, kind) }, args...)
}

func TestCustomerCommands(t *testing.T) {
	dir := hubDir(t)
	wd := []string{"--workdir", dir}
	reason := []string{"--reason", "a contract was signed"}
	with := func(args ...string) []string { return append(append(args, wd...), reason...) }

	if err := customerSub(t, customerCreateCmd, "create", "acme"); err == nil || !strings.Contains(err.Error(), "--reason") {
		t.Fatalf("create without a reason: %v", err)
	}
	if err := customerSub(t, customerCreateCmd, "create", with("acme", "--name", "Acme", "--billing-contact", "ap@acme.test",
		"--idp-group", "acme-users")...); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := customerSub(t, customerCreateCmd, "create", with("acme")...); err == nil {
		t.Fatal("a second acme was created")
	}
	if err := customerSub(t, customerCreateCmd, "create", with("bolt")...); err != nil {
		t.Fatal(err)
	}
	if err := customerSub(t, customerMemberAddCmd, "member add", with("acme", "Alice@Acme.test", "--role", "customer.admin")...); err != nil {
		t.Fatalf("member add: %v", err)
	}

	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.UpsertExecutor(statedb.ExecutorRow{ID: "edge-1", Kind: "remote"}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertExecutor(statedb.ExecutorRow{ID: "edge-2", Kind: "remote"}); err != nil {
		t.Fatal(err)
	}
	if err := customerSub(t, customerAssignCmd, "assign", with("acme", "--executor", "edge-1")...); err != nil {
		t.Fatalf("assign: %v", err)
	}
	if err := customerSub(t, customerAssignCmd, "assign", with("bolt", "--executor", "edge-2")...); err != nil {
		t.Fatal(err)
	}
	// The hub's own directory is a project the CLI can assign.
	if err := customerSub(t, customerAssignCmd, "assign", with("acme", "--project", dir)...); err != nil {
		t.Fatalf("assign the hub's project: %v", err)
	}
	if err := customerSub(t, customerAssignCmd, "assign", with("acme", "--project", dir, "--executor", "edge-1")...); err == nil {
		t.Fatal("assign named two resources")
	}
	// A binding to bolt's executor is refused while the project is acme's...
	if err := db.BindProjectExecutor(dir, "edge-2", "op"); err == nil {
		t.Fatal("acme's project was bound to bolt's executor")
	}
	// ...and moving acme's executor to bolt while acme's project uses it is
	// refused, naming the pairing.
	if err := db.BindProjectExecutor(dir, "edge-1", "op"); err != nil {
		t.Fatal(err)
	}
	err = customerSub(t, customerAssignCmd, "assign", with("bolt", "--executor", "edge-1")...)
	if err == nil || !strings.Contains(err.Error(), "join two customers") || !strings.Contains(err.Error(), "edge-1") {
		t.Fatalf("move acme's executor to bolt: %v", err)
	}

	if err := customerSub(t, customerSuspendCmd, "suspend", with("acme")...); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if err := customerSub(t, customerSuspendCmd, "suspend", with("acme")...); err == nil {
		t.Fatal("suspended twice")
	}
	if err := customerSub(t, customerResumeCmd, "resume", with("acme")...); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if err := customerSub(t, customerCloseCmd, "close", with("bolt")...); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("close without --yes: %v", err)
	}
	if err := customerSub(t, customerCloseCmd, "close", with("bolt", "--yes")...); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := customerSub(t, customerListCmd, "list", "--workdir", dir, "--json"); err != nil {
		t.Fatalf("list: %v", err)
	}
	if err := customerSub(t, customerShowCmd, "show", "acme", "--workdir", dir); err != nil {
		t.Fatalf("show: %v", err)
	}

	store, err := customer.New(db)
	if err != nil {
		t.Fatal(err)
	}
	acme, _ := store.Get("acme")
	bolt, _ := store.Get("bolt")
	if acme.Status != customer.StatusActive || bolt.Status != customer.StatusClosed || len(acme.Members) != 1 ||
		acme.Members[0].Role != customer.RoleAdmin || acme.IdPGroup != "acme-users" {
		t.Fatalf("acme %+v, bolt %+v", acme, bolt)
	}
	if store.ProjectOwner(dir) != acme.ID {
		t.Fatalf("the hub's project belongs to %q", store.ProjectOwner(dir))
	}

	// Every change has its audit row, via the CLI, with the reason.
	rows, _, err := db.ListAuditEvents(statedb.AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, ev := range rows {
		if strings.HasPrefix(ev.EventType, "customer.") {
			seen[ev.EventType]++
			if !strings.Contains(ev.Payload, `"via":"cli"`) || !strings.Contains(ev.Payload, "a contract was signed") {
				t.Errorf("%s row %s lacks the channel or the reason", ev.EventType, ev.Payload)
			}
		}
	}
	for action, want := range map[auditaction.Action]int{
		auditaction.ActionCustomerCreate: 2, auditaction.ActionCustomerMemberAdd: 1, auditaction.ActionCustomerAssign: 3,
		auditaction.ActionCustomerSuspend: 1, auditaction.ActionCustomerResume: 1, auditaction.ActionCustomerClose: 1,
	} {
		if seen[string(action)] != want {
			t.Errorf("%s rows = %d, want %d (all: %v)", action, seen[string(action)], want, seen)
		}
	}
	// And the running hubs are told.
	events, err := db.HubEventsAfter(0, 100)
	if err != nil {
		t.Fatal(err)
	}
	announced := 0
	for _, ev := range events {
		if ev.Key == "customers" {
			announced++
		}
	}
	if announced < 8 {
		t.Errorf("only %d customer changes were announced on the bus", announced)
	}
}
