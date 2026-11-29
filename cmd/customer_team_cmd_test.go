package cmd

// `cloop customer team …` and `cloop customer member list|invite|invitations|
// uninvite` (Task 20523): what a customer's administrators do from Settings →
// Customer, for the operator at the hub host — with the same refusals and the
// same audit rows.

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/hubteam"
	"github.com/blechschmidt/cloop/pkg/projectmember"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func customerTeamSub(t *testing.T, src *cobra.Command, kind string, args ...string) error {
	t.Helper()
	return runHubSub(t, src, func(c *cobra.Command) { registerCustomerTeamFlags(c, kind) }, args...)
}

func TestCustomerTeamAndPeopleCommands(t *testing.T) {
	dir := hubDir(t)
	wd := []string{"--workdir", dir}
	reason := []string{"--reason", "squad formed"}
	with := func(args ...string) []string { return append(append(args, wd...), reason...) }
	for _, slug := range []string{"acme", "bolt"} {
		if err := customerSub(t, customerCreateCmd, "create", with(slug)...); err != nil {
			t.Fatal(err)
		}
	}
	if err := customerSub(t, customerMemberAddCmd, "member add", with("acme", "bob@acme.test")...); err != nil {
		t.Fatal(err)
	}
	if err := customerSub(t, customerAssignCmd, "assign", with("acme", "--project", dir)...); err != nil {
		t.Fatal(err)
	}

	// Teams.
	if err := customerTeamSub(t, customerTeamCreateCmd, "create", with("acme", "payments", "--name", "Payments")...); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := customerTeamSub(t, customerTeamCreateCmd, "create", with("bolt", "ops")...); err != nil {
		t.Fatal(err)
	}
	// Inside acme's own part of the hub's team names; "everyone" names
	// acme's built-in team, and a name taken is taken.
	for _, slug := range []string{"everyone", "a b", "payments", "acme.payments", "eu.ops"} {
		if err := customerTeamSub(t, customerTeamCreateCmd, "create", with("acme", slug)...); err == nil {
			t.Errorf("created a team called %s", slug)
		}
	}
	if err := customerTeamSub(t, customerTeamUpdateCmd, "update", with("acme", "payments", "--name", "Payments squad")...); err != nil {
		t.Fatalf("update: %v", err)
	}
	if err := customerTeamSub(t, customerTeamUpdateCmd, "update", with("acme", "ops", "--name", "mine")...); err == nil ||
		!strings.Contains(err.Error(), "no team ops") {
		t.Fatalf("acme updates bolt's team: %v", err)
	}
	add, remove := customerTeamMemberCmd(true), customerTeamMemberCmd(false)
	if err := customerTeamSub(t, add, "add", with("acme", "payments", "Bob@Acme.test")...); err != nil {
		t.Fatalf("add bob: %v", err)
	}
	if err := customerTeamSub(t, add, "add", with("acme", "payments", "eve@bolt.test")...); err == nil ||
		!strings.Contains(err.Error(), "not in acme") {
		t.Fatalf("add somebody outside acme: %v", err)
	}
	if err := customerTeamSub(t, add, "add", with("acme", "everyone", "bob@acme.test")...); err == nil {
		t.Fatal("gave everyone in acme a member by name")
	}

	// Shares, with the customer's team and with everyone in it.
	share, unshare := customerTeamShareCmd(true), customerTeamShareCmd(false)
	if err := customerTeamSub(t, share, "share", with("acme", "payments", dir, "--role", "operator")...); err != nil {
		t.Fatalf("share: %v", err)
	}
	if err := customerTeamSub(t, share, "share", with("acme", "everyone", dir)...); err != nil {
		t.Fatalf("share with everyone in acme: %v", err)
	}
	if err := customerTeamSub(t, share, "share", with("bolt", "ops", dir)...); err == nil ||
		!strings.Contains(err.Error(), "not bolt's project") {
		t.Fatalf("bolt shares acme's project: %v", err)
	}
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	customers, err := customer.New(db)
	if err != nil {
		t.Fatal(err)
	}
	acme, _ := customers.Get("acme")
	members, err := projectmember.New(db)
	if err != nil {
		t.Fatal(err)
	}
	path := projectmember.NormalizePath(dir)
	if role, ok := members.RoleFor(path, hubteam.ShareKey("acme.payments")); !ok || role != "operator" {
		t.Fatalf("payments on the project: %q %v", role, ok)
	}
	if _, ok := members.RoleFor(path, hubteam.ShareKey(acme.ID)); !ok {
		t.Fatal("everyone in acme is not on the project")
	}
	if err := customerTeamSub(t, unshare, "unshare", with("acme", "payments", dir)...); err != nil {
		t.Fatalf("unshare: %v", err)
	}
	if err := customerTeamSub(t, remove, "remove", with("acme", "payments", "bob@acme.test")...); err != nil {
		t.Fatalf("remove bob: %v", err)
	}
	if err := customerTeamSub(t, customerTeamListCmd, "list", "acme", "--workdir", dir, "--json"); err != nil {
		t.Fatalf("list: %v", err)
	}
	if err := customerTeamSub(t, customerTeamDeleteCmd, "delete", with("acme", "payments")...); err != nil {
		t.Fatalf("delete: %v", err)
	}

	// People and invitations.
	if err := customerTeamSub(t, customerMemberListCmd, "list", "acme", "--workdir", dir); err != nil {
		t.Fatalf("member list: %v", err)
	}
	for _, bad := range []string{"0d", "1m", "31d", "soon"} {
		if err := customerTeamSub(t, customerMemberInviteCmd, "invite", with("acme", "nia@acme.test", "--expires", bad)...); err == nil {
			t.Errorf("invited with --expires %s", bad)
		}
	}
	stdout := os.Stdout
	devnull, _ := os.Open(os.DevNull)
	os.Stdout = devnull
	err = customerTeamSub(t, customerMemberInviteCmd, "invite", with("acme", "nia@acme.test", "--expires", "2d",
		"--hub-url", "https://hub.example.com/")...)
	os.Stdout = stdout
	devnull.Close()
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	invs, err := customers.Invitations("acme", 0)
	if err != nil || len(invs) != 1 || invs[0].Email != "nia@acme.test" || invs[0].ExpiresAt.Sub(invs[0].CreatedAt) != 48*time.Hour {
		t.Fatalf("invitations: %+v %v", invs, err)
	}
	if got := invitationLink("https://hub.example.com/", "", "cloop_inv1_x"); got != "https://hub.example.com/invite#cloop_inv1_x" {
		t.Errorf("link = %q", got)
	}
	if err := customerTeamSub(t, customerMemberInvitationsCmd, "list", "acme", "--workdir", dir); err != nil {
		t.Fatalf("invitations: %v", err)
	}
	if err := customerTeamSub(t, customerMemberUninviteCmd, "uninvite", with("acme", invs[0].ID)...); err != nil {
		t.Fatalf("uninvite: %v", err)
	}
	if invs, _ := customers.Invitations("acme", 0); invs[0].Status != customer.InvitationRevoked {
		t.Fatalf("after uninvite: %+v", invs[0])
	}

	// Every change has its audit row, via the CLI, with the reason.
	rows, _, err := db.ListAuditEvents(statedb.AuditFilter{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, ev := range rows {
		switch {
		case strings.HasPrefix(ev.EventType, "team."), strings.HasPrefix(ev.EventType, "customer.invitation."),
			strings.HasPrefix(ev.EventType, "project.member."):
			seen[ev.EventType]++
			if !strings.Contains(ev.Payload, `"via":"cli"`) || !strings.Contains(ev.Payload, "squad formed") {
				t.Errorf("%s row %s lacks the channel or the reason", ev.EventType, ev.Payload)
			}
		}
	}
	for action, want := range map[string]int{"team.create": 2, "team.update": 1, "team.member.add": 1, "team.member.remove": 1,
		"team.delete": 1, "project.member.grant": 2, "project.member.revoke": 1,
		"customer.invitation.create": 1, "customer.invitation.revoke": 1} {
		if seen[action] != want {
			t.Errorf("%s rows = %d, want %d (all: %v)", action, seen[action], want, seen)
		}
	}
}
