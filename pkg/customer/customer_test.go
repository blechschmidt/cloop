package customer

import (
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func openStore(t *testing.T, opts ...Option) (*Store, *statedb.DB) {
	t.Helper()
	db := statedbtest.Open(t)
	s, err := New(db, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s, db
}

func mustCreate(t *testing.T, s *Store, c Customer) Customer {
	t.Helper()
	out, err := s.Create(c, nil)
	if err != nil {
		t.Fatalf("create %s: %v", c.Slug, err)
	}
	return out
}

func TestNames(t *testing.T) {
	for _, ok := range []string{"acme", "Acme", " acme-eu ", "a.b_c", strings.Repeat("x", MaxSlugLen)} {
		if _, err := ParseSlug(ok); err != nil {
			t.Errorf("ParseSlug(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-acme", "a b", "a/b", "cus_abc", "none", strings.Repeat("x", MaxSlugLen+1)} {
		if _, err := ParseSlug(bad); err == nil {
			t.Errorf("ParseSlug(%q) accepted", bad)
		}
	}
	for raw, want := range map[string]string{"": RoleMember, "member": RoleMember, "Admin": RoleAdmin,
		"customer.admin": RoleAdmin, "customer.member": RoleMember} {
		if got, err := ParseRole(raw); err != nil || got != want {
			t.Errorf("ParseRole(%q) = %q, %v", raw, got, err)
		}
	}
	if _, err := ParseRole("owner"); err == nil {
		t.Error("an unknown role was accepted")
	}
	if _, err := ParseMemberKey("team:payments"); err == nil {
		t.Error("a team was accepted as a customer's member")
	}
	if k, err := ParseMemberKey("Bob@Acme.test"); err != nil || k != "bob@acme.test" {
		t.Errorf("ParseMemberKey = %q, %v", k, err)
	}
	id, err := NewID()
	if err != nil || !strings.HasPrefix(id, IDPrefix) || len(id) != len(IDPrefix)+24 {
		t.Errorf("NewID = %q, %v", id, err)
	}
}

// A hub with no customers has no boundary: every tenancy is the zero value.
func TestNoCustomersNoBoundary(t *testing.T) {
	s, _ := openStore(t)
	if s.Any() {
		t.Fatal("an empty hub has customers")
	}
	if got := s.TenancyOf(Facts{Key: "bob@example.com", Groups: []string{"acme"}}, false); got.Active || got.Confined || got.HubWide {
		t.Fatalf("tenancy on a hub with no customers = %+v", got)
	}
	var nilStore *Store
	if nilStore.Any() || nilStore.ProjectOwner("/p") != "" || len(nilStore.MembershipsOf(Facts{Key: "x@y"})) != 0 {
		t.Fatal("a nil store knows something")
	}
	if !authz.CustomerAllows(s.TenancyOf(Facts{Key: "bob@example.com"}, false), "cus_anything") {
		t.Fatal("the boundary held on a hub with no customers")
	}
}

func TestMembershipByNameGroupAndDirectory(t *testing.T) {
	s, _ := openStore(t)
	acme := mustCreate(t, s, Customer{Slug: "acme", IdPGroup: "/Acme-Users"})
	bolt := mustCreate(t, s, Customer{Slug: "bolt", SCIMGroup: "bolt-staff"})
	mustCreate(t, s, Customer{Slug: "cogs"})
	if !s.NeedsDirectory() {
		t.Fatal("a customer follows a SCIM group but the directory is not needed")
	}
	if _, _, err := s.PutMember("acme", "Alice@Acme.test", "admin", "op", nil); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		f    Facts
		want map[string]string // customer id → via
	}{
		{Facts{Key: "alice@acme.test"}, map[string]string{acme.ID: "name"}},
		// Compared as a group role mapping compares it: case and a leading
		// slash do not matter.
		{Facts{Key: "dan@acme.test", Groups: []string{"acme-users"}}, map[string]string{acme.ID: "idp_group"}},
		{Facts{Key: "erin@bolt.test", SCIMGroups: []string{"Bolt-Staff"}}, map[string]string{bolt.ID: "scim_group"}},
		// Named and in the group: listed once, by name.
		{Facts{Key: "alice@acme.test", Groups: []string{"acme-users"}, SCIMGroups: []string{"bolt-staff"}},
			map[string]string{acme.ID: "name", bolt.ID: "scim_group"}},
		{Facts{Key: "frank@x.test", Groups: []string{"acme"}}, nil},
		{Facts{Key: "", Groups: []string{"acme-users"}}, nil},
		{Facts{Key: "team:acme", Groups: []string{"acme-users"}}, nil},
	}
	for _, c := range cases {
		got := s.MembershipsOf(c.f)
		if len(got) != len(c.want) {
			t.Errorf("MembershipsOf(%+v) = %+v, want %v", c.f, got, c.want)
			continue
		}
		for _, m := range got {
			if c.want[m.CustomerID] != m.Via {
				t.Errorf("MembershipsOf(%+v) = %+v, want %v", c.f, got, c.want)
			}
		}
	}
	if got := s.MembershipsOf(Facts{Key: "alice@acme.test"}); got[0].Role != RoleAdmin {
		t.Errorf("alice's role = %q", got[0].Role)
	}
	if got := s.MembershipsOf(Facts{Key: "dan@acme.test", Groups: []string{"acme-users"}}); got[0].Role != RoleMember {
		t.Errorf("a group member's role = %q", got[0].Role)
	}
}

func TestTenancyAndStatuses(t *testing.T) {
	s, _ := openStore(t)
	acme := mustCreate(t, s, Customer{Slug: "acme"})
	bolt := mustCreate(t, s, Customer{Slug: "bolt"})
	for _, m := range [][2]string{{"acme", "alice@acme.test"}, {"bolt", "bob@bolt.test"}, {"acme", "carol@both.test"}, {"bolt", "carol@both.test"}} {
		if _, _, err := s.PutMember(m[0], m[1], "", "op", nil); err != nil {
			t.Fatal(err)
		}
	}
	alice := s.TenancyOf(Facts{Key: "alice@acme.test"}, false)
	if !alice.Active || !alice.Confined || alice.HubWide || !alice.Customers[acme.ID] || alice.Customers[bolt.ID] {
		t.Fatalf("alice = %+v", alice)
	}
	if authz.CustomerAllows(alice, bolt.ID) || authz.CustomerAllows(alice, "") || !authz.CustomerAllows(alice, acme.ID) {
		t.Fatal("alice crossed the boundary")
	}
	nobody := s.TenancyOf(Facts{Key: "dave@provider.test"}, false)
	if !nobody.Active || nobody.Confined || nobody.HubWide || authz.CustomerAllows(nobody, acme.ID) || !authz.CustomerAllows(nobody, "") {
		t.Fatalf("a person in no customer = %+v", nobody)
	}
	// An operator — admin_emails, or no person — is never held, even when
	// listed on a customer.
	if op := s.TenancyOf(Facts{Key: "alice@acme.test"}, true); !op.HubWide || op.Confined {
		t.Fatalf("operator = %+v", op)
	}

	// Suspending acme shuts its people out of what it owns, without letting
	// them out of it.
	got, prev, err := s.Move("acme", "suspend", "op", "invoice overdue", nil)
	if err != nil || got.Status != StatusSuspended || prev.Status != StatusActive || got.StatusReason != "invoice overdue" {
		t.Fatalf("suspend: %+v %+v %v", got, prev, err)
	}
	alice = s.TenancyOf(Facts{Key: "alice@acme.test"}, false)
	if !alice.Confined || authz.CustomerAllows(alice, acme.ID) || authz.CustomerAllows(alice, "") {
		t.Fatalf("alice after the suspension = %+v", alice)
	}
	carol := s.TenancyOf(Facts{Key: "carol@both.test"}, false)
	if authz.CustomerAllows(carol, acme.ID) || !authz.CustomerAllows(carol, bolt.ID) {
		t.Fatalf("carol, in a suspended and an active customer = %+v", carol)
	}
	for _, bad := range []struct{ who, verb string }{{"acme", "suspend"}, {"bolt", "resume"}, {"acme", "delete"}} {
		if _, _, err := s.Move(bad.who, bad.verb, "op", "", nil); err == nil {
			t.Errorf("%s %s was allowed", bad.verb, bad.who)
		}
	}
	if _, _, err := s.Move("acme", "resume", "op", "", nil); err != nil {
		t.Fatal(err)
	}
	if !authz.CustomerAllows(s.TenancyOf(Facts{Key: "alice@acme.test"}, false), acme.ID) {
		t.Fatal("resuming did not let alice back in")
	}
	if _, _, err := s.Move(acme.ID, "close", "op", "contract ended", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Move("acme", "resume", "op", "", nil); !errors.Is(err, ErrTransition) {
		t.Fatalf("resume a closed customer: %v", err)
	}
	if c, _ := s.Get("acme"); c.Status != StatusClosed || c.ClosedAt.IsZero() {
		t.Fatalf("closed = %+v", c)
	}
	if _, _, err := s.Move("nope", "suspend", "op", "", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

func TestOwnershipAndAssign(t *testing.T) {
	s, db := openStore(t)
	acme := mustCreate(t, s, Customer{Slug: "acme"})
	if err := db.UpsertExecutor(statedb.ExecutorRow{ID: "edge-1", Kind: "remote"}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateExecutorPool(statedb.ExecutorPoolRow{ID: "pool-1", Name: "gpu", MaxRunners: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateTeam(statedb.TeamRow{Slug: "payments"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, a := range []struct{ kind, id string }{{ResourceProject, "/srv/p"}, {ResourceExecutor, "edge-1"},
		{ResourcePool, "pool-1"}, {ResourceTeam, "Payments"}} {
		got, err := s.Assign(a.kind, a.id, "acme", "op", nil)
		if err != nil || got.CustomerID != acme.ID {
			t.Fatalf("assign %s %s: %+v %v", a.kind, a.id, got, err)
		}
	}
	if s.ProjectOwner("/srv/p") != acme.ID || s.ProjectOwner("/srv/p/.cloop/features/f") != acme.ID ||
		s.PoolOwner("pool-1") != acme.ID || s.TeamOwner("payments") != acme.ID || s.ProjectOwner("/srv/q") != "" {
		t.Fatal("ownership not read back")
	}
	if owner, err := s.ExecutorOwner("edge-1"); err != nil || owner != acme.ID {
		t.Fatalf("ExecutorOwner = %q, %v", owner, err)
	}
	owned := s.Owned(acme.ID)
	if len(owned[ResourceProject]) != 1 || len(owned[ResourceExecutor]) != 1 || len(owned[ResourcePool]) != 1 || len(owned[ResourceTeam]) != 1 {
		t.Fatalf("Owned = %+v", owned)
	}
	if a, err := s.Assign(ResourceProject, "/srv/p", "", "op", nil); err != nil || a.PrevCustomerID != acme.ID || a.CustomerID != "" {
		t.Fatalf("unassign: %+v %v", a, err)
	}
	if s.ProjectOwner("/srv/p") != "" {
		t.Fatal("unassigned project still owned")
	}
	if _, err := s.Assign("secret", "x", "acme", "op", nil); err == nil {
		t.Fatal("a secret was assigned")
	}
	if _, err := s.Assign(ResourceProject, "/srv/p", "nope", "op", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("assign to a missing customer: %v", err)
	}
}

// A change made by another process reaches this one at the next refresh, and
// the callback hears about every access change — and nothing else.
func TestChangesReachTheCallback(t *testing.T) {
	var mu sync.Mutex
	var changes []Change
	done := make(chan struct{}, 16)
	s, db := openStore(t, WithOnChange(func(c Change) {
		mu.Lock()
		changes = append(changes, c)
		mu.Unlock()
		done <- struct{}{}
	}))
	other, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	wait := func(what string) Change {
		t.Helper()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("no change reported for %s", what)
		}
		mu.Lock()
		defer mu.Unlock()
		return changes[len(changes)-1]
	}
	acme := mustCreate(t, other, Customer{Slug: "acme"})
	if err := s.Refresh(); err != nil {
		t.Fatal(err)
	}
	if c := wait("a new customer"); len(c.Customers) != 1 || c.Customers[0] != acme.ID {
		t.Fatalf("change = %+v", c)
	}
	if _, _, err := other.Move("acme", "suspend", "op", "", nil); err != nil {
		t.Fatal(err)
	}
	_ = s.Refresh()
	if c := wait("a suspension"); len(c.Customers) != 1 {
		t.Fatalf("change = %+v", c)
	}
	if _, err := other.Assign(ResourceProject, "/srv/p", "acme", "op", nil); err != nil {
		t.Fatal(err)
	}
	_ = s.Refresh()
	if c := wait("an assignment"); !c.Ownership || len(c.Customers) != 0 {
		t.Fatalf("change = %+v", c)
	}
	// A display-only change is not an access change.
	if _, _, err := other.Update(Customer{ID: acme.ID, Name: "Acme Corp", BillingContact: "ap@acme.test"}, nil); err != nil {
		t.Fatal(err)
	}
	_ = s.Refresh()
	select {
	case <-done:
		t.Fatalf("a rename was reported as an access change: %+v", changes[len(changes)-1])
	case <-time.After(200 * time.Millisecond):
	}
	if c, _ := s.Get("acme"); c.Name != "Acme Corp" {
		t.Fatalf("rename not read back: %+v", c)
	}
}

// A refresh that fails keeps enforcing the last known set.
func TestFailedRefreshKeepsTheLastSet(t *testing.T) {
	var reported []error
	s, db := openStore(t, WithErrorHandler(func(err error) { reported = append(reported, err) }))
	acme := mustCreate(t, s, Customer{Slug: "acme"})
	if _, _, err := s.PutMember("acme", "alice@acme.test", "", "op", nil); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", db.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`ALTER TABLE customers RENAME TO customers_gone`); err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(); err == nil {
		t.Fatal("a refresh over a missing table succeeded")
	}
	if len(reported) == 0 || !s.Any() {
		t.Fatalf("after a failed refresh: reported=%v any=%v", reported, s.Any())
	}
	if ten := s.TenancyOf(Facts{Key: "alice@acme.test"}, false); !ten.Customers[acme.ID] {
		t.Fatalf("alice's standing was lost: %+v", ten)
	}
}

func TestUpdateValidates(t *testing.T) {
	s, _ := openStore(t)
	acme := mustCreate(t, s, Customer{Slug: "acme", Name: "Acme"})
	if _, err := s.Create(Customer{Slug: "acme"}, nil); err == nil {
		t.Fatal("a second acme was created")
	}
	if _, err := s.Create(Customer{Slug: "x", Name: "bad\x00name"}, nil); err == nil {
		t.Fatal("a control character was stored")
	}
	if _, err := s.Create(Customer{Slug: "y", ID: "abc"}, nil); err == nil {
		t.Fatal("an id without the prefix was stored")
	}
	got, prev, err := s.Update(Customer{ID: acme.ID, Slug: "renamed", Name: "Acme Ltd", IdPGroup: "/acme"}, nil)
	if err != nil || got.Slug != "acme" || got.Name != "Acme Ltd" || got.IdPGroup != "acme" || prev.Name != "Acme" {
		t.Fatalf("update: %+v %+v %v", got, prev, err)
	}
}
