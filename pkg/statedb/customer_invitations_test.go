package statedb

// Customer invitations and customer-owned teams (Task 20523, migration 0107).

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCustomerInvitationsMigrationIsAdditive(t *testing.T) {
	m := embeddedMigration(t, 107)
	if got := classifyMigration(m.SQL); got != CompatAdditive {
		t.Fatalf("0107 classifies as %q, want additive: every older build sharing this control plane must keep opening it", got)
	}
	for table := range rewrittenTables {
		if strings.Contains(m.SQL, table) {
			t.Fatalf("0107 touches %s, a table older builds rewrite", table)
		}
	}
}

func invite(t *testing.T, db *DB, id, customerID, email, role, hash string, at time.Time) CustomerInvitationRow {
	t.Helper()
	inv, _, err := db.CreateCustomerInvitation(CustomerInvitationRow{ID: id, CustomerID: customerID, Email: email, Role: role,
		TokenHash: hash, CreatedAt: at, CreatedBy: "ada@acme.test", ExpiresAt: at.Add(24 * time.Hour)}, 0, nil)
	if err != nil {
		t.Fatalf("invite %s: %v", email, err)
	}
	return inv
}

func TestCustomerInvitationIsUsedOnceByItsAddress(t *testing.T) {
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	var audited []CustomerInvitationChange
	audit := func(c CustomerInvitationChange) ([]*AuditEvent, error) {
		audited = append(audited, c)
		return nil, nil
	}
	inv, _, err := db.CreateCustomerInvitation(CustomerInvitationRow{ID: "inv_1", CustomerID: "cus_a", Email: " Bob@Acme.Test ",
		Role: CustomerRoleMember, TokenHash: "h1", CreatedAt: t0, CreatedBy: "ada@acme.test", ExpiresAt: t0.Add(time.Hour)}, 0, audit)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Email != "bob@acme.test" || inv.StatusAt(t0) != InvitationPending || len(audited) != 1 {
		t.Fatalf("stored %+v, audited %d", inv, len(audited))
	}

	// Somebody else, signed in as another address, holds the link: nothing.
	if _, _, _, err := db.AcceptCustomerInvitation("h1", "eve@evil.test", "eve@evil.test", t0, audit); !errors.Is(err, ErrInvitationForSomeoneElse) {
		t.Fatalf("another address accepted: %v", err)
	}
	if _, _, _, err := db.AcceptCustomerInvitation("nope", "bob@acme.test", "bob@acme.test", t0, audit); !errors.Is(err, ErrInvitationNotFound) {
		t.Fatalf("an unknown token: %v", err)
	}
	got, m, prev, err := db.AcceptCustomerInvitation("h1", "bob@acme.test", "BOB@acme.test", t0.Add(time.Minute), audit)
	if err != nil {
		t.Fatal(err)
	}
	if got.StatusAt(t0) != InvitationAccepted || got.AcceptedBy != "bob@acme.test" || prev != nil ||
		m.Role != CustomerRoleMember || m.AddedBy != "ada@acme.test" {
		t.Fatalf("accepted %+v, member %+v, prev %v", got, m, prev)
	}
	members, _ := db.ListCustomerMembers()
	if len(members) != 1 || members[0].IdentityKey != "bob@acme.test" {
		t.Fatalf("members after the acceptance: %+v", members)
	}
	last := audited[len(audited)-1]
	if last.MemberNext == nil || last.Invitation == nil || last.Invitation.AcceptedAt.IsZero() {
		t.Fatalf("the acceptance was audited as %+v", last)
	}

	// Single use: the same link again finds it used, and adds nobody.
	if _, _, _, err := db.AcceptCustomerInvitation("h1", "bob@acme.test", "bob@acme.test", t0.Add(2*time.Minute), audit); !errors.Is(err, ErrInvitationUsed) {
		t.Fatalf("a second use: %v", err)
	}
	if _, _, err := db.RevokeCustomerInvitation("cus_a", "inv_1", "ada@acme.test", t0, audit); !errors.Is(err, ErrInvitationUsed) {
		t.Fatalf("withdrawing a used invitation: %v", err)
	}
	// Somebody in the customer by name is not invited again.
	if _, _, err := db.CreateCustomerInvitation(CustomerInvitationRow{ID: "inv_2", CustomerID: "cus_a", Email: "bob@acme.test",
		Role: CustomerRoleAdmin, TokenHash: "h2", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}, 0, nil); !errors.Is(err, ErrCustomerMemberExists) {
		t.Fatalf("inviting a member: %v", err)
	}
}

func TestCustomerInvitationExpiresAndIsWithdrawn(t *testing.T) {
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	invite(t, db, "inv_old", "cus_a", "carol@acme.test", CustomerRoleMember, "h-old", t0)
	if _, _, _, err := db.AcceptCustomerInvitation("h-old", "carol@acme.test", "carol@acme.test", t0.Add(25*time.Hour), nil); !errors.Is(err, ErrInvitationExpired) {
		t.Fatalf("an expired invitation: %v", err)
	}

	// A second invitation to one address replaces the first.
	invite(t, db, "inv_a", "cus_a", "dan@acme.test", CustomerRoleMember, "h-a", t0)
	_, superseded, err := db.CreateCustomerInvitation(CustomerInvitationRow{ID: "inv_b", CustomerID: "cus_a", Email: "dan@acme.test",
		Role: CustomerRoleAdmin, TokenHash: "h-b", CreatedAt: t0.Add(time.Minute), CreatedBy: "ada@acme.test",
		ExpiresAt: t0.Add(2 * time.Hour)}, 0, nil)
	if err != nil || len(superseded) != 1 || superseded[0].ID != "inv_a" {
		t.Fatalf("superseded %+v, %v", superseded, err)
	}
	if _, _, _, err := db.AcceptCustomerInvitation("h-a", "dan@acme.test", "dan@acme.test", t0.Add(2*time.Minute), nil); !errors.Is(err, ErrInvitationRevoked) {
		t.Fatalf("the replaced link: %v", err)
	}
	got, changed, err := db.RevokeCustomerInvitation("cus_a", "inv_b", "ada@acme.test", t0.Add(3*time.Minute), nil)
	if err != nil || !changed || got.StatusAt(t0) != InvitationRevoked {
		t.Fatalf("withdraw: %+v changed=%v %v", got, changed, err)
	}
	if _, changed, err := db.RevokeCustomerInvitation("cus_a", "inv_b", "ada@acme.test", t0, nil); err != nil || changed {
		t.Fatalf("withdrawing twice: changed=%v %v", changed, err)
	}
	if _, _, err := db.RevokeCustomerInvitation("cus_other", "inv_b", "x", t0, nil); !errors.Is(err, ErrInvitationNotFound) {
		t.Fatalf("another customer's invitation: %v", err)
	}
	list, err := db.ListCustomerInvitations("cus_a", 0)
	if err != nil || len(list) != 3 || list[0].ID != "inv_b" {
		t.Fatalf("newest first: %+v %v", list, err)
	}
	if list, _ := db.ListCustomerInvitations("cus_a", 1); len(list) != 1 {
		t.Fatalf("limit: %d rows", len(list))
	}
}

func TestCustomerInvitationRespectsTheCustomersStatusAndBound(t *testing.T) {
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	invite(t, db, "inv_1", "cus_a", "erin@acme.test", CustomerRoleMember, "h1", t0)
	if _, _, err := db.CreateCustomerInvitation(CustomerInvitationRow{ID: "inv_2", CustomerID: "cus_a", Email: "fay@acme.test",
		Role: CustomerRoleMember, TokenHash: "h2", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}, 1, nil); !errors.Is(err, ErrTooManyInvitations) {
		t.Fatalf("past the bound: %v", err)
	}
	if _, _, err := db.SetCustomerStatus("cus_a", CustomerStatusSuspended, "root", "unpaid", t0, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := db.AcceptCustomerInvitation("h1", "erin@acme.test", "erin@acme.test", t0, nil); !errors.Is(err, ErrCustomerSuspended) {
		t.Fatalf("a suspended customer took somebody in: %v", err)
	}
	if _, _, err := db.CreateCustomerInvitation(CustomerInvitationRow{ID: "inv_3", CustomerID: "cus_a", Email: "gus@acme.test",
		Role: CustomerRoleMember, TokenHash: "h3", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}, 0, nil); !errors.Is(err, ErrCustomerSuspended) {
		t.Fatalf("a suspended customer sent an invitation: %v", err)
	}
	if _, _, err := db.SetCustomerStatus("cus_a", CustomerStatusClosed, "root", "gone", t0, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := db.AcceptCustomerInvitation("h1", "erin@acme.test", "erin@acme.test", t0, nil); !errors.Is(err, ErrCustomerClosed) {
		t.Fatalf("a closed customer took somebody in: %v", err)
	}
	if _, _, err := db.CreateCustomerInvitation(CustomerInvitationRow{ID: "inv_4", CustomerID: "cus_nope", Email: "x@y.test",
		Role: CustomerRoleMember, TokenHash: "h4", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}, 0, nil); !errors.Is(err, ErrCustomerNotFound) {
		t.Fatalf("no such customer: %v", err)
	}
}

func TestAnAdminInvitationPromotesAMemberAndNeverDemotes(t *testing.T) {
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	invite(t, db, "inv_1", "cus_a", "hal@acme.test", CustomerRoleAdmin, "h1", t0)
	invite(t, db, "inv_2", "cus_a", "ivy@acme.test", CustomerRoleMember, "h2", t0)
	// Both join by name before they follow their links.
	for _, m := range []CustomerMemberRow{{CustomerID: "cus_a", IdentityKey: "hal@acme.test", Role: CustomerRoleMember},
		{CustomerID: "cus_a", IdentityKey: "ivy@acme.test", Role: CustomerRoleAdmin}} {
		if _, _, err := db.PutCustomerMember(m, nil); err != nil {
			t.Fatal(err)
		}
	}
	_, m, prev, err := db.AcceptCustomerInvitation("h1", "hal@acme.test", "hal@acme.test", t0, nil)
	if err != nil || prev == nil || prev.Role != CustomerRoleMember || m.Role != CustomerRoleAdmin {
		t.Fatalf("promotion: %+v from %+v, %v", m, prev, err)
	}
	_, m, prev, err = db.AcceptCustomerInvitation("h2", "ivy@acme.test", "ivy@acme.test", t0, nil)
	if err != nil || prev == nil || m.Role != CustomerRoleAdmin {
		t.Fatalf("a member invitation demoted an admin: %+v from %+v, %v", m, prev, err)
	}
}

func TestCustomerTeamsAndTheBuiltinTeamOfEveryoneInACustomer(t *testing.T) {
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	newCustomer(t, db, "cus_b", "bolt")
	if _, err := db.CreateTeam(TeamRow{Slug: "payments", Name: "Payments", CustomerID: "cus_a"}, nil); err != nil {
		t.Fatal(err)
	}
	teams, err := db.ListTeams()
	if err != nil || len(teams) != 1 || teams[0].CustomerID != "cus_a" {
		t.Fatalf("the team's owner: %+v %v", teams, err)
	}
	own, err := db.CustomerOwnershipAll()
	if err != nil || own.Teams["payments"] != "cus_a" {
		t.Fatalf("ownership: %+v %v", own.Teams, err)
	}
	// An update leaves the owner alone.
	if _, _, err := db.UpdateTeam(TeamRow{Slug: "payments", Name: "Payments squad"}, nil); err != nil {
		t.Fatal(err)
	}
	if teams, _ := db.ListTeams(); teams[0].CustomerID != "cus_a" || teams[0].Name != "Payments squad" {
		t.Fatalf("after an update: %+v", teams[0])
	}
	for _, row := range []TeamRow{{Slug: "cus_a"}, {Slug: "cus_zzz"}} {
		if _, err := db.CreateTeam(row, nil); !errors.Is(err, ErrTeamExists) {
			t.Fatalf("a team under a customer's built-in slug %s: %v", row.Slug, err)
		}
	}
	if _, err := db.CreateTeam(TeamRow{Slug: "ghosts", CustomerID: "cus_nope"}, nil); !errors.Is(err, ErrCustomerNotFound) {
		t.Fatalf("a team for no such customer: %v", err)
	}

	acmeProject, boltProject, opProject := "/srv/acme", "/srv/bolt", "/srv/op"
	for _, a := range [][2]string{{acmeProject, "cus_a"}, {boltProject, "cus_b"}} {
		if _, err := db.AssignCustomer(CustomerResourceProject, a[0], a[1], "root", time.Time{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	share := func(project, key string) error {
		_, _, err := db.PutProjectMember(ProjectMemberRow{ProjectPath: project, IdentityKey: key, Role: "viewer", GrantedBy: "x"}, nil)
		return err
	}
	if err := share(acmeProject, "team:cus_a"); err != nil {
		t.Fatalf("acme's project with everyone in acme: %v", err)
	}
	if err := share(acmeProject, "team:payments"); err != nil {
		t.Fatalf("acme's project with acme's team: %v", err)
	}
	for _, key := range []string{"team:cus_a", "team:payments"} {
		if err := share(boltProject, key); !errors.Is(err, ErrCustomerBoundary) {
			t.Fatalf("bolt's project shared with %s: %v", key, err)
		}
	}
	if err := share(opProject, "team:cus_nope"); !errors.Is(err, ErrTeamNotFound) {
		t.Fatalf("a share with no such customer's team: %v", err)
	}
	// Moving acme's project to bolt would pair it with acme's teams.
	_, err = db.AssignCustomer(CustomerResourceProject, acmeProject, "cus_b", "root", time.Time{}, nil)
	var be *CustomerBoundaryError
	if !errors.As(err, &be) || len(be.Pairings) != 2 {
		t.Fatalf("moving acme's project to bolt: %v", err)
	}
	if _, err := db.AssignCustomer(CustomerResourceTeam, "cus_a", "cus_b", "root", time.Time{}, nil); !errors.Is(err, ErrTeamNotFound) {
		t.Fatalf("assigning a customer's built-in team: %v", err)
	}
	if _, _, err := db.SetCustomerStatus("cus_a", CustomerStatusClosed, "root", "gone", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := share(opProject, "team:cus_a"); !errors.Is(err, ErrCustomerClosed) {
		t.Fatalf("a closed customer's built-in team: %v", err)
	}
	if _, err := db.CreateTeam(TeamRow{Slug: "late", CustomerID: "cus_a"}, nil); !errors.Is(err, ErrCustomerClosed) {
		t.Fatalf("a team for a closed customer: %v", err)
	}
}

func TestChangingARoleNeverAddsAnybody(t *testing.T) {
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	if _, _, err := db.ChangeCustomerMemberRole("cus_a", "ghost@acme.test", CustomerRoleAdmin, nil); !errors.Is(err, ErrCustomerMemberNotFound) {
		t.Fatalf("a role change for somebody not named: %v", err)
	}
	if members, _ := db.ListCustomerMembers(); len(members) != 0 {
		t.Fatalf("a role change added %+v", members)
	}
	if _, _, err := db.PutCustomerMember(CustomerMemberRow{CustomerID: "cus_a", IdentityKey: "bob@acme.test", Role: CustomerRoleMember}, nil); err != nil {
		t.Fatal(err)
	}
	calls := 0
	audit := func(CustomerChange) ([]*AuditEvent, error) { calls++; return nil, nil }
	next, prev, err := db.ChangeCustomerMemberRole("cus_a", "bob@acme.test", CustomerRoleAdmin, audit)
	if err != nil || next.Role != CustomerRoleAdmin || prev.Role != CustomerRoleMember || calls != 1 {
		t.Fatalf("promote: %+v from %+v, %v, %d audited", next, prev, err, calls)
	}
	if _, _, err := db.ChangeCustomerMemberRole("cus_a", "bob@acme.test", CustomerRoleAdmin, audit); err != nil || calls != 1 {
		t.Fatalf("the same role again: %v, %d audited", err, calls)
	}
	if _, _, err := db.ChangeCustomerMemberRole("cus_a", "bob@acme.test", "owner", nil); err == nil {
		t.Fatal("an unknown role was set")
	}
}

func TestARemovalByACustomersAdministratorHoldsThePerson(t *testing.T) {
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	for _, key := range []string{"bob@acme.test", "eve@acme.test"} {
		if _, _, err := db.PutCustomerMember(CustomerMemberRow{CustomerID: "cus_a", IdentityKey: key, Role: CustomerRoleMember}, nil); err != nil {
			t.Fatal(err)
		}
	}
	var audited []CustomerChange
	audit := func(c CustomerChange) ([]*AuditEvent, error) {
		audited = append(audited, c)
		return nil, nil
	}
	if _, err := db.DepartCustomerMember("cus_a", "ghost@acme.test", "ada", time.Time{}, audit); !errors.Is(err, ErrCustomerMemberNotFound) {
		t.Fatalf("departing somebody not named: %v", err)
	}
	removed, err := db.DepartCustomerMember("cus_a", "bob@acme.test", "ada", time.Time{}, audit)
	if err != nil || removed.IdentityKey != "bob@acme.test" || len(audited) != 1 || !audited[0].Held {
		t.Fatalf("depart: %+v %v, audited %+v", removed, err, audited)
	}
	held, err := db.ListCustomerDepartures()
	if err != nil || len(held) != 1 || held[0].IdentityKey != "bob@acme.test" || held[0].DepartedBy != "ada" {
		t.Fatalf("holds: %+v %v", held, err)
	}
	if members, _ := db.ListCustomerMembers(); len(members) != 1 {
		t.Fatalf("members after the departure: %+v", members)
	}
	// Departing again after a re-join updates the one hold.
	if _, _, err := db.PutCustomerMember(CustomerMemberRow{CustomerID: "cus_a", IdentityKey: "bob@acme.test", Role: CustomerRoleMember}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DepartCustomerMember("cus_a", "bob@acme.test", "ada2", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if held, _ := db.ListCustomerDepartures(); len(held) != 1 || held[0].DepartedBy != "ada2" {
		t.Fatalf("holds after a second departure: %+v", held)
	}
	// A hub administrator lets go.
	released, err := db.ReleaseCustomerDeparture("cus_a", "bob@acme.test", audit)
	if err != nil || released == nil || audited[len(audited)-1].Released == nil {
		t.Fatalf("release: %+v %v", released, err)
	}
	if again, err := db.ReleaseCustomerDeparture("cus_a", "bob@acme.test", nil); err != nil || again != nil {
		t.Fatalf("releasing twice: %+v %v", again, err)
	}
	// And their removal of somebody held lets them go in the same commit.
	if _, err := db.DepartCustomerMember("cus_a", "eve@acme.test", "ada", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.PutCustomerMember(CustomerMemberRow{CustomerID: "cus_a", IdentityKey: "eve@acme.test", Role: CustomerRoleMember}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RemoveCustomerMember("cus_a", "eve@acme.test", nil); err != nil {
		t.Fatal(err)
	}
	if held, _ := db.ListCustomerDepartures(); len(held) != 0 {
		t.Fatalf("a hub administrator's removal left %+v held", held)
	}
}

func TestACustomersTeamIsSharedWithItsOwnProjectsAlone(t *testing.T) {
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	if _, err := db.CreateTeam(TeamRow{Slug: "acme.devs", CustomerID: "cus_a"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateTeam(TeamRow{Slug: "sre"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AssignCustomer(CustomerResourceProject, "/srv/acme", "cus_a", "root", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	share := func(project, key string) error {
		_, _, err := db.PutProjectMember(ProjectMemberRow{ProjectPath: project, IdentityKey: key, Role: "viewer"}, nil)
		return err
	}
	// Not on a project no customer owns: its people could not reach it, and
	// who is on it is decided inside the customer.
	for _, key := range []string{"team:acme.devs", "team:cus_a"} {
		if err := share("/srv/op", key); !errors.Is(err, ErrCustomerBoundary) {
			t.Fatalf("an unowned project shared with %s: %v", key, err)
		}
	}
	if err := share("/srv/acme", "team:acme.devs"); err != nil {
		t.Fatal(err)
	}
	if err := share("/srv/op", "team:sre"); err != nil {
		t.Fatal(err)
	}
	// Neither does an assignment leave such a pairing behind: the project
	// off its customer while its team holds it, or a team given to a
	// customer while it holds an unowned project.
	for _, move := range []struct{ kind, id, to string }{
		{CustomerResourceProject, "/srv/acme", ""}, {CustomerResourceTeam, "sre", "cus_a"},
	} {
		if _, err := db.AssignCustomer(move.kind, move.id, move.to, "root", time.Time{}, nil); !errors.Is(err, ErrCustomerBoundary) {
			t.Errorf("assign %s %s to %q: %v", move.kind, move.id, move.to, err)
		}
	}
}

// TestACustomersTeamsAreBoundedInStorage: the teams one customer owns, and the
// people named on one of them, stop at their bounds in the transaction that
// would pass them, whoever writes; a team no customer owns is not counted,
// and GetTeam reads a team, its owner and its people from their rows.
func TestACustomersTeamsAreBoundedInStorage(t *testing.T) {
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	newCustomer(t, db, "cus_b", "bolt")
	for i := 0; i < MaxCustomerTeams; i++ {
		if _, err := db.CreateTeam(TeamRow{Slug: fmt.Sprintf("acme.t%d", i), CustomerID: "cus_a"}, nil); err != nil {
			t.Fatalf("team %d: %v", i, err)
		}
	}
	if _, err := db.CreateTeam(TeamRow{Slug: "acme.one-more", CustomerID: "cus_a"}, nil); !errors.Is(err, ErrTeamLimit) {
		t.Fatalf("acme's team %d: %v", MaxCustomerTeams+1, err)
	}
	// Another customer's count, and the hub's own teams, are their own.
	for _, row := range []TeamRow{{Slug: "bolt.ops", CustomerID: "cus_b"}, {Slug: "sre"}} {
		if _, err := db.CreateTeam(row, nil); err != nil {
			t.Fatalf("%s: %v", row.Slug, err)
		}
	}
	add := func(slug, key string) (bool, error) {
		_, existed, err := db.AddTeamMember(TeamMemberRow{TeamSlug: slug, IdentityKey: key, AddedBy: "x"}, nil)
		return existed, err
	}
	for i := 0; i < MaxCustomerTeamMembers; i++ {
		if _, err := add("bolt.ops", fmt.Sprintf("p%d@bolt.test", i)); err != nil {
			t.Fatalf("person %d: %v", i, err)
		}
	}
	if _, err := add("bolt.ops", "late@bolt.test"); !errors.Is(err, ErrTeamLimit) {
		t.Fatalf("bolt.ops's person %d: %v", MaxCustomerTeamMembers+1, err)
	}
	// Adding somebody already there is no growth.
	if existed, err := add("bolt.ops", "p0@bolt.test"); err != nil || !existed {
		t.Fatalf("re-adding a person on the full team: %v %v", existed, err)
	}
	for i := 0; i <= MaxCustomerTeamMembers; i++ {
		if _, err := add("sre", fmt.Sprintf("p%d@op.test", i)); err != nil {
			t.Fatalf("the hub's own team, person %d: %v", i, err)
		}
	}

	for slug, want := range map[string]struct {
		owner  string
		people int
	}{"acme.t0": {"cus_a", 0}, "bolt.ops": {"cus_b", MaxCustomerTeamMembers}, "sre": {"", MaxCustomerTeamMembers + 1}} {
		row, people, found, err := db.GetTeam(slug)
		if err != nil || !found || row.CustomerID != want.owner || len(people) != want.people {
			t.Errorf("GetTeam(%s) = %q with %d people, %v %v; want %q with %d", slug, row.CustomerID, len(people), found, err, want.owner, want.people)
		}
	}
	if _, _, found, err := db.GetTeam("nope"); err != nil || found {
		t.Errorf("GetTeam of no team: %v %v", found, err)
	}
	if _, err := db.AssignCustomer(CustomerResourceTeam, "sre", "cus_b", "root", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if row, _, _, _ := db.GetTeam("sre"); row.CustomerID != "cus_b" {
		t.Errorf("GetTeam after the assignment: owner %q", row.CustomerID)
	}
}
