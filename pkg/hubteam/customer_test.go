package hubteam

// Teams a customer owns, and the built-in team of everyone in a customer
// (Task 20523).

import (
	"database/sql"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

// execRaw writes past every accessor, as an older build could.
func execRaw(t *testing.T, db *statedb.DB, query string) {
	t.Helper()
	raw, err := sql.Open("sqlite", db.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(query); err != nil {
		t.Fatal(err)
	}
}

func newCustomerRow(t *testing.T, db *statedb.DB, id, slug string) {
	t.Helper()
	if _, err := db.CreateCustomer(statedb.CustomerRow{ID: id, Slug: slug, Name: strings.ToUpper(slug)}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestACustomersTeamKnowsItsOwner(t *testing.T) {
	s, db := openStore(t)
	newCustomerRow(t, db, "cus_a", "acme")
	created, err := s.Create(Team{Slug: "payments", Name: "Payments", CustomerID: "cus_a"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if created.CustomerID != "cus_a" {
		t.Fatalf("created %+v", created)
	}
	if got, ok := s.Get("payments"); !ok || got.CustomerID != "cus_a" {
		t.Fatalf("Get = %+v %v", got, ok)
	}
	// An update keeps the owner; only an assignment moves it.
	updated, _, err := s.Update(Team{Slug: "payments", Name: "Payments squad"}, nil)
	if err != nil || updated.CustomerID != "cus_a" {
		t.Fatalf("after an update: %+v %v", updated, err)
	}
	for _, bad := range []Team{{Slug: "cus_a"}, {Slug: "cus_whatever"}, {Slug: "ok", CustomerID: "acme"}} {
		if _, err := s.Create(bad, nil); err == nil {
			t.Errorf("Create(%+v) accepted", bad)
		}
	}
	for _, slug := range []string{"cus_a", Everyone} {
		if _, _, err := s.Delete(slug, nil); err == nil {
			t.Errorf("deleted the built-in team %s", slug)
		}
		if _, _, err := s.Update(Team{Slug: slug, Name: "x"}, nil); err == nil {
			t.Errorf("changed the built-in team %s", slug)
		}
	}
	if _, _, err := s.AddMember("cus_a", "bob@acme.test", "x", nil); err == nil {
		t.Error("gave a customer's built-in team a member by name")
	}
}

func TestEveryoneInACustomerIsOnItsBuiltinTeam(t *testing.T) {
	s, db := openStore(t)
	newCustomerRow(t, db, "cus_a", "acme")
	if _, err := s.Create(Team{Slug: "payments", CustomerID: "cus_a"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddMember("payments", "bob@acme.test", "x", nil); err != nil {
		t.Fatal(err)
	}
	got := s.TeamsOf(Facts{Key: "bob@acme.test", Customers: []string{"cus_a"}})
	for _, want := range []string{Everyone, "cus_a", "payments"} {
		if !got[want] {
			t.Errorf("bob is not on %s: %v", want, got)
		}
	}
	if got := s.TeamsOf(Facts{Key: "eve@bolt.test", Customers: []string{"cus_b"}}); got["cus_a"] || got["payments"] || !got["cus_b"] {
		t.Errorf("eve's teams: %v", got)
	}
	// No identity is on no team, a customer's included.
	if got := s.TeamsOf(Facts{Customers: []string{"cus_a"}}); got != nil {
		t.Errorf("no identity is on %v", got)
	}
	if id, ok := CustomerOfBuiltin(" CUS_A "); !ok || id != "cus_a" {
		t.Errorf("CustomerOfBuiltin = %q %v", id, ok)
	}
	if _, ok := CustomerOfBuiltin("payments"); ok {
		t.Error("payments is not a customer's built-in team")
	}
	team := CustomerTeam("cus_a", "Acme")
	if !team.Builtin() || team.Name != "Everyone in Acme" || team.CustomerID != "cus_a" {
		t.Errorf("CustomerTeam = %+v", team)
	}
}

// TestWhoManagesATeam is the rule a customer's administrators are given
// their teams by: a hub administrator keeps every team, somebody holding
// user.manage outside any customer the teams no customer owns, a customer's
// administrator that customer's teams and nothing else, and nobody a built-in
// team's definition.
func TestWhoManagesATeam(t *testing.T) {
	acmeTeam := Team{Slug: "payments", CustomerID: "cus_a"}
	boltTeam := Team{Slug: "ops", CustomerID: "cus_b"}
	hubTeam := Team{Slug: "sre"}
	builtins := []Team{BuiltinTeam(), CustomerTeam("cus_a", "Acme")}
	cases := []struct {
		name string
		m    Manager
		want map[string]bool
	}{
		{"hub administrator", Manager{Hub: true}, map[string]bool{"payments": true, "ops": true, "sre": true}},
		{"user.manage outside any customer", Manager{Unowned: true}, map[string]bool{"sre": true}},
		{"acme's customer.admin", Manager{CustomerAdmin: map[string]bool{"cus_a": true}}, map[string]bool{"payments": true}},
		{"acme's customer.admin with user.manage", Manager{Unowned: false, CustomerAdmin: map[string]bool{"cus_a": true}},
			map[string]bool{"payments": true}},
		{"nobody", Manager{}, map[string]bool{}},
	}
	for _, c := range cases {
		for _, team := range []Team{acmeTeam, boltTeam, hubTeam} {
			if got := ManagedBy(team, c.m); got != c.want[team.Slug] {
				t.Errorf("%s manages %s = %v, want %v", c.name, team.Slug, got, c.want[team.Slug])
			}
		}
		for _, b := range builtins {
			if ManagedBy(b, c.m) {
				t.Errorf("%s manages the built-in team %s", c.name, b.Slug)
			}
		}
	}
}

func TestAnAssignmentOfATeamIsReportedAsAChange(t *testing.T) {
	var mu sync.Mutex
	var changes []Change
	done := make(chan struct{}, 8)
	s, db := openStore(t, WithOnChange(func(c Change) {
		mu.Lock()
		changes = append(changes, c)
		mu.Unlock()
		done <- struct{}{}
	}))
	newCustomerRow(t, db, "cus_a", "acme")
	if _, err := s.Create(Team{Slug: "payments"}, nil); err != nil {
		t.Fatal(err)
	}
	<-done
	if _, err := db.AssignCustomer(statedb.CustomerResourceTeam, "payments", "cus_a", "root", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("moving a team to a customer was not reported")
	}
	mu.Lock()
	defer mu.Unlock()
	last := changes[len(changes)-1]
	if len(last.Teams) != 1 || last.Teams[0] != "payments" {
		t.Fatalf("reported %+v", last)
	}
	if got, _ := s.Get("payments"); got.CustomerID != "cus_a" {
		t.Fatalf("after the assignment: %+v", got)
	}
}

func TestALegacyRowUnderACustomersSlugIsNobodysTeam(t *testing.T) {
	s, db := openStore(t)
	newCustomerRow(t, db, "cus_a", "acme")
	// Written past CreateTeam, as a build before the slugs were reserved could.
	execRaw(t, db, `INSERT INTO teams (slug, name) VALUES ('cus_a', 'old')`)
	execRaw(t, db, `INSERT INTO team_members (team_slug, identity_key) VALUES ('cus_a', 'mallory@evil.test')`)
	if err := s.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got := s.TeamsOf(Facts{Key: "mallory@evil.test"}); got["cus_a"] {
		t.Fatal("a person named on a legacy row passed for everyone in acme")
	}
	if _, ok := s.Get("cus_a"); ok {
		t.Fatal("a legacy row under a customer's slug was listed")
	}
}

// A customer's team holds that customer's people alone, whether they are on
// it by name or through the group it follows: a team that kept a project the
// customer no longer owns, or was re-pointed at somebody else's group, gives
// nobody outside the customer anything.
func TestACustomersTeamHoldsItsOwnPeopleAlone(t *testing.T) {
	s, db := openStore(t)
	newCustomerRow(t, db, "cus_a", "acme")
	if _, err := s.Create(Team{Slug: "acme.devs", CustomerID: "cus_a", IdPGroup: "devs"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(Team{Slug: "sre", IdPGroup: "devs"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"zed@elsewhere.test", "bob@acme.test"} {
		if _, _, err := s.AddMember("acme.devs", key, "x", nil); err != nil {
			t.Fatal(err)
		}
	}
	outsider := s.TeamsOf(Facts{Key: "zed@elsewhere.test", Groups: []string{"devs"}})
	if outsider["acme.devs"] || !outsider["sre"] {
		t.Fatalf("somebody in no customer, named on acme's team and in its group: %v", outsider)
	}
	if inside := s.TeamsOf(Facts{Key: "bob@acme.test", Customers: []string{"cus_a"}}); !inside["acme.devs"] {
		t.Fatalf("acme's own person: %v", inside)
	}
	if viaGroup := s.TeamsOf(Facts{Key: "cat@acme.test", Groups: []string{"devs"}, Customers: []string{"cus_a"}}); !viaGroup["acme.devs"] {
		t.Fatalf("acme's person through the group: %v", viaGroup)
	}
	if other := s.TeamsOf(Facts{Key: "bo@bolt.test", Groups: []string{"devs"}, Customers: []string{"cus_b"}}); other["acme.devs"] {
		t.Fatalf("another customer's person through the group: %v", other)
	}
}

// TestAStoreReadsOneTeamFromItsRows: Read goes past the snapshot to one
// team's rows, its owner and people included, for somebody about to change
// it; what the store would never list is not found.
func TestAStoreReadsOneTeamFromItsRows(t *testing.T) {
	s, db := openStore(t, WithTTL(time.Hour))
	newCustomerRow(t, db, "cus_a", "acme")
	if _, err := s.Create(Team{Slug: "acme.ops", Name: "Ops", CustomerID: "cus_a"}, nil); err != nil {
		t.Fatal(err)
	}
	// Written past the store, as another member of the hub would.
	if _, _, err := db.AddTeamMember(statedb.TeamMemberRow{TeamSlug: "acme.ops", IdentityKey: "bob@acme.test", AddedBy: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AssignCustomer(statedb.CustomerResourceTeam, "acme.ops", "", "root", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if cached, _ := s.Get("acme.ops"); cached.CustomerID != "cus_a" || len(cached.Members) != 0 {
		t.Fatalf("the snapshot already knows: %+v", cached)
	}
	got, found, err := s.Read(" ACME.ops ")
	if err != nil || !found || got.CustomerID != "" || len(got.Members) != 1 || got.Members[0].IdentityKey != "bob@acme.test" {
		t.Fatalf("Read = %+v %v %v", got, found, err)
	}
	execRaw(t, db, `INSERT INTO teams (slug, name, customer_id) VALUES ('cus_a', 'old', 'cus_a')`)
	for _, slug := range []string{"nope", "cus_a", Everyone, "", "a b"} {
		if got, found, err := s.Read(slug); found || err != nil {
			t.Errorf("Read(%q) = %+v %v %v", slug, got, found, err)
		}
	}
}
