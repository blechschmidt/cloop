package statedb

// Customer storage (Task 20522, migration 0106).

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
)

func TestCustomersMigrationIsAdditive(t *testing.T) {
	m := embeddedMigration(t, 106)
	if got := classifyMigration(m.SQL); got != CompatAdditive {
		t.Fatalf("0106 classifies as %q, want additive: every older build on the host — the stable UI "+
			"sharing this control plane among them — must keep opening the database", got)
	}
	for table := range rewrittenTables {
		if strings.Contains(m.SQL, table) {
			t.Fatalf("0106 touches %s, a table older builds rewrite", table)
		}
	}
}

func newCustomer(t *testing.T, db *DB, id, slug string) CustomerRow {
	t.Helper()
	c, err := db.CreateCustomer(CustomerRow{ID: id, Slug: slug, Name: strings.ToUpper(slug), CreatedBy: "admin@example.com"}, nil)
	if err != nil {
		t.Fatalf("create customer %s: %v", slug, err)
	}
	return c
}

func TestCustomerLifecycle(t *testing.T) {
	db := openFresh(t)
	var audited []CustomerChange
	audit := func(c CustomerChange) ([]*AuditEvent, error) {
		audited = append(audited, c)
		return nil, nil
	}
	c, err := db.CreateCustomer(CustomerRow{ID: "cus_a", Slug: "acme", Name: "Acme", BillingContact: "ap@acme.test"}, audit)
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != CustomerStatusActive || c.CreatedAt.IsZero() {
		t.Fatalf("created %+v", c)
	}
	if _, err := db.CreateCustomer(CustomerRow{ID: "cus_b", Slug: "acme"}, nil); !errors.Is(err, ErrCustomerExists) {
		t.Fatalf("a second acme: %v", err)
	}
	if _, err := db.CreateCustomer(CustomerRow{ID: "cus_a", Slug: "other"}, nil); !errors.Is(err, ErrCustomerExists) {
		t.Fatalf("a second cus_a: %v", err)
	}

	next, prev, err := db.SetCustomerStatus("cus_a", CustomerStatusSuspended, "admin", "unpaid", time.Time{}, audit)
	if err != nil || next.Status != CustomerStatusSuspended || prev.Status != CustomerStatusActive || next.StatusReason != "unpaid" {
		t.Fatalf("suspend: %+v %+v %v", next, prev, err)
	}
	if _, _, err := db.SetCustomerStatus("cus_a", CustomerStatusClosed, "admin", "gone", time.Time{}, audit); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetCustomer("cus_a")
	if err != nil || got.Status != CustomerStatusClosed || got.ClosedAt.IsZero() {
		t.Fatalf("closed: %+v %v", got, err)
	}
	// Closed is for good.
	if _, _, err := db.SetCustomerStatus("cus_a", CustomerStatusActive, "admin", "", time.Time{}, nil); !errors.Is(err, ErrCustomerClosed) {
		t.Fatalf("reopen: %v", err)
	}
	if _, _, err := db.UpdateCustomer(CustomerRow{ID: "cus_a", Name: "x"}, nil); !errors.Is(err, ErrCustomerClosed) {
		t.Fatalf("update a closed customer: %v", err)
	}
	if _, _, err := db.PutCustomerMember(CustomerMemberRow{CustomerID: "cus_a", IdentityKey: "bob@acme.test", Role: CustomerRoleMember}, nil); !errors.Is(err, ErrCustomerClosed) {
		t.Fatalf("add to a closed customer: %v", err)
	}
	if _, err := db.GetCustomer("cus_nope"); !errors.Is(err, ErrCustomerNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if len(audited) != 3 || audited[0].Next == nil || audited[0].Prev != nil {
		t.Fatalf("audited %+v", audited)
	}
}

func TestCustomerMembers(t *testing.T) {
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	calls := 0
	audit := func(CustomerChange) ([]*AuditEvent, error) { calls++; return nil, nil }
	m, prev, err := db.PutCustomerMember(CustomerMemberRow{CustomerID: "cus_a", IdentityKey: "bob@acme.test", Role: CustomerRoleMember, AddedBy: "admin"}, audit)
	if err != nil || prev != nil || m.Role != CustomerRoleMember {
		t.Fatalf("add: %+v %+v %v", m, prev, err)
	}
	// The same again writes nothing.
	if _, prev, err := db.PutCustomerMember(CustomerMemberRow{CustomerID: "cus_a", IdentityKey: "bob@acme.test", Role: CustomerRoleMember}, audit); err != nil || prev == nil || calls != 1 {
		t.Fatalf("re-add: %+v %v calls=%d", prev, err, calls)
	}
	if m, prev, err := db.PutCustomerMember(CustomerMemberRow{CustomerID: "cus_a", IdentityKey: "bob@acme.test", Role: CustomerRoleAdmin}, audit); err != nil ||
		prev == nil || prev.Role != CustomerRoleMember || m.Role != CustomerRoleAdmin || m.AddedBy != "admin" || calls != 2 {
		t.Fatalf("promote: %+v %+v %v", m, prev, err)
	}
	if _, _, err := db.PutCustomerMember(CustomerMemberRow{CustomerID: "cus_a", IdentityKey: "x@y", Role: "owner"}, nil); err == nil {
		t.Fatal("an unknown role was stored")
	}
	if _, _, err := db.PutCustomerMember(CustomerMemberRow{CustomerID: "cus_nope", IdentityKey: "x@y", Role: CustomerRoleMember}, nil); !errors.Is(err, ErrCustomerNotFound) {
		t.Fatalf("missing customer: %v", err)
	}
	all, err := db.ListCustomerMembers()
	if err != nil || len(all) != 1 {
		t.Fatalf("list: %+v %v", all, err)
	}
	removed, err := db.RemoveCustomerMember("cus_a", "bob@acme.test", audit)
	if err != nil || removed == nil || removed.Role != CustomerRoleAdmin {
		t.Fatalf("remove: %+v %v", removed, err)
	}
	if removed, err := db.RemoveCustomerMember("cus_a", "bob@acme.test", audit); err != nil || removed != nil {
		t.Fatalf("remove again: %+v %v", removed, err)
	}
}

// customerFixture is a hub with two customers, each owning a project, an
// executor (with a virtual executor), a pool and a team, and one of each
// owned by nobody.
func customerFixture(t *testing.T) *DB {
	t.Helper()
	db := openFresh(t)
	newCustomer(t, db, "cus_a", "acme")
	newCustomer(t, db, "cus_b", "bolt")
	for _, e := range []ExecutorRow{{ID: "ex-a", Kind: "remote"}, {ID: "ex-b", Kind: "remote"}, {ID: "ex-shared", Kind: "remote"},
		{ID: "local", Kind: "localprocess"},
		{ID: "runner-b", Kind: "remote"}} {
		if err := db.UpsertExecutor(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CreateVirtualExecutor(VirtualExecutor{ID: "ex-a-virt", ParentID: "ex-a", Name: "hsm",
		Spec: executor.VirtualSpec{Sandbox: executor.SandboxSettings{Mode: executor.SandboxModeContainer, Engine: "docker"}}}); err != nil {
		t.Fatal(err)
	}
	// What pkg/ui does after creating one: the registry's row, for bindings.
	if err := db.UpsertExecutor(ExecutorRow{ID: "ex-a-virt", Kind: executor.KindVirtual}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []ExecutorPoolRow{{ID: "pool-a", Name: "a"}, {ID: "pool-b", Name: "b"}, {ID: "pool-shared", Name: "shared"}} {
		p.MaxRunners = 2
		if err := db.CreateExecutorPool(p); err != nil {
			t.Fatal(err)
		}
	}
	for _, slug := range []string{"team-a", "team-b", "team-shared"} {
		if _, err := db.CreateTeam(TeamRow{Slug: slug}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []struct{ kind, id, customer string }{
		{CustomerResourceProject, "/p/a", "cus_a"}, {CustomerResourceProject, "/p/b", "cus_b"},
		{CustomerResourceExecutor, "ex-a", "cus_a"}, {CustomerResourceExecutor, "ex-b", "cus_b"},
		{CustomerResourcePool, "pool-a", "cus_a"}, {CustomerResourcePool, "pool-b", "cus_b"},
		{CustomerResourceTeam, "team-a", "cus_a"}, {CustomerResourceTeam, "team-b", "cus_b"},
	} {
		if _, err := db.AssignCustomer(a.kind, a.id, a.customer, "admin", time.Time{}, nil); err != nil {
			t.Fatalf("assign %s %s: %v", a.kind, a.id, err)
		}
	}
	// A runner of b's pool, minted once the pool was b's: a pool with a live
	// runner moves to no other customer.
	if _, err := db.conn.Exec(`INSERT INTO executor_pool_runners (enrollment_id, pool_id, name, executor_id, state, minted_at)
		VALUES ('enr-1', 'pool-b', 'r1', 'runner-b', 'idle', '2026-11-29T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestCustomerOwnershipAndInheritance(t *testing.T) {
	db := customerFixture(t)
	own, err := db.CustomerOwnershipAll()
	if err != nil {
		t.Fatal(err)
	}
	if own.Projects["/p/a"] != "cus_a" || own.Executors["ex-b"] != "cus_b" || own.Pools["pool-a"] != "cus_a" ||
		own.Teams["team-b"] != "cus_b" || len(own.Projects) != 2 || len(own.Executors) != 2 {
		t.Fatalf("ownership %+v", own)
	}
	for id, want := range map[string]string{
		"ex-a": "cus_a", "ex-a-virt": "cus_a", "runner-b": "cus_b", "ex-shared": "", "pool:pool-b": "cus_b", "": "", "nope": "",
	} {
		if got, err := db.ExecutorCustomer(id); err != nil || got != want {
			t.Errorf("ExecutorCustomer(%q) = %q, %v; want %q", id, got, err, want)
		}
	}
	for path, want := range map[string]string{
		"/p/a": "cus_a", "/p/a/.cloop/features/x": "cus_a", "/p/a/.cloop/features/x/.cloop/features/y": "cus_a",
		"/p/a/.cloop/worktrees/w": "cus_a", "/p/aa": "", "/p/b": "cus_b",
	} {
		if got, err := db.ProjectCustomer(path); err != nil || got != want {
			t.Errorf("ProjectCustomer(%q) = %q, %v; want %q", path, got, err, want)
		}
	}
	// Unassigning keeps the row and empties the column.
	if a, err := db.AssignCustomer(CustomerResourceProject, "/p/a", "", "admin", time.Time{}, nil); err != nil || a.PrevCustomerID != "cus_a" {
		t.Fatalf("unassign: %+v %v", a, err)
	}
	if got, _ := db.ProjectCustomer("/p/a"); got != "" {
		t.Fatalf("unassigned project still owned by %q", got)
	}
	if err := db.ForgetProjectCustomer("/p/b"); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.ProjectCustomer("/p/b"); got != "" {
		t.Fatalf("forgotten project still owned by %q", got)
	}
}

func TestAssignCustomerRefusals(t *testing.T) {
	db := customerFixture(t)
	calls := 0
	audit := func(CustomerChange) ([]*AuditEvent, error) { calls++; return nil, nil }
	for _, c := range []struct {
		kind, id, customer string
		want               error
		contains           string
	}{
		{CustomerResourceExecutor, "ex-a-virt", "cus_b", nil, "virtual executor"},
		{CustomerResourceExecutor, "runner-b", "cus_a", nil, "runner of executor pool"},
		{CustomerResourceExecutor, "ex-missing", "cus_a", ErrExecutorNotFound, ""},
		{CustomerResourceExecutor, "local", "cus_a", nil, "hub's own host"},
		{CustomerResourcePool, "pool-missing", "cus_a", ErrExecutorPoolNotFound, ""},
		{CustomerResourceTeam, "team-missing", "cus_a", ErrTeamNotFound, ""},
		{CustomerResourceTeam, EveryoneTeam, "cus_a", nil, "built-in team"},
		{CustomerResourceProject, "/p/a/.cloop/features/x", "cus_b", nil, "part of the project"},
		{CustomerResourceProject, "/p/c", "cus_missing", ErrCustomerNotFound, ""},
		{"secret", "s", "cus_a", nil, "not \"secret\""},
	} {
		_, err := db.AssignCustomer(c.kind, c.id, c.customer, "admin", time.Time{}, audit)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) || (c.contains != "" && !strings.Contains(err.Error(), c.contains)) {
			t.Errorf("assign %s %s to %s: %v", c.kind, c.id, c.customer, err)
		}
	}
	// Assigning what is already so writes nothing.
	if a, err := db.AssignCustomer(CustomerResourcePool, "pool-a", "cus_a", "admin", time.Time{}, audit); err != nil || a.PrevCustomerID != "cus_a" {
		t.Fatalf("no-op: %+v %v", a, err)
	}
	if calls != 0 {
		t.Fatalf("audit called %d times for refusals and a no-op", calls)
	}
	// Nothing new goes to a closed customer.
	if _, _, err := db.SetCustomerStatus("cus_b", CustomerStatusClosed, "admin", "", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AssignCustomer(CustomerResourceProject, "/p/c", "cus_b", "admin", time.Time{}, nil); !errors.Is(err, ErrCustomerClosed) {
		t.Fatalf("assign to a closed customer: %v", err)
	}
	// But what it owns can be moved off it.
	if _, err := db.AssignCustomer(CustomerResourceProject, "/p/b", "", "admin", time.Time{}, nil); err != nil {
		t.Fatalf("free a closed customer's project: %v", err)
	}
}

func TestPairingsNeverJoinTwoCustomers(t *testing.T) {
	db := customerFixture(t)
	boundary := func(t *testing.T, err error, what string) {
		t.Helper()
		var be *CustomerBoundaryError
		if !errors.As(err, &be) || !errors.Is(err, ErrCustomerBoundary) || len(be.Pairings) == 0 {
			t.Fatalf("%s: %v, want a customer boundary refusal", what, err)
		}
	}
	// Writes that would make a cross-customer pairing are refused.
	boundary(t, db.BindProjectExecutor("/p/a", "ex-b", "admin"), "bind a's project to b's executor")
	boundary(t, db.BindProjectExecutor("/p/a/.cloop/features/f", "ex-b", "admin"), "bind a's feature to b's executor")
	boundary(t, db.BindProjectExecutor("/p/b", "ex-a-virt", "admin"), "bind b's project to a's virtual executor")
	boundary(t, db.BindProjectPool("/p/a", "pool-b", "admin"), "bind a's project to b's pool")
	_, _, err := db.PutProjectMember(ProjectMemberRow{ProjectPath: "/p/a", IdentityKey: TeamShareKey("team-b"), Role: "viewer"}, nil)
	boundary(t, err, "share a's project with b's team")
	_, _, err = db.AddProjectReader(ProjectReaderRow{ProjectPath: "/p/a", ReaderPath: "/p/b"}, nil)
	boundary(t, err, "let b's project read a's")

	// A customer's executor runs its own customer's projects alone: not one
	// nobody owns either.
	boundary(t, db.BindProjectPool("/p/c", "pool-b", "admin"), "bind an unowned project to b's pool")
	boundary(t, db.BindProjectExecutor("/p/c", "ex-a", "admin"), "bind an unowned project to a's executor")

	// Within a customer, and onto what nobody owns, they are made.
	for _, ok := range []error{
		db.BindProjectExecutor("/p/a", "ex-a", "admin"), db.BindProjectExecutor("/p/a/.cloop/features/f", "ex-a-virt", "admin"),
		db.BindProjectExecutor("/p/b", "ex-shared", "admin"), db.BindProjectPool("/p/c", "pool-shared", "admin"),
	} {
		if ok != nil {
			t.Fatalf("a pairing within one customer was refused: %v", ok)
		}
	}
	for _, key := range []string{TeamShareKey("team-a"), TeamShareKey("team-shared"), TeamShareKey(EveryoneTeam), "carol@example.com"} {
		if _, _, err := db.PutProjectMember(ProjectMemberRow{ProjectPath: "/p/a", IdentityKey: key, Role: "viewer"}, nil); err != nil {
			t.Fatalf("share a's project with %s: %v", key, err)
		}
	}
	if _, _, err := db.AddProjectReader(ProjectReaderRow{ProjectPath: "/p/a", ReaderPath: "/p/c"}, nil); err != nil {
		t.Fatal(err)
	}

	// An assignment that would leave one behind is refused, naming each.
	_, err = db.AssignCustomer(CustomerResourceProject, "/p/a", "cus_b", "admin", time.Time{}, nil)
	var be *CustomerBoundaryError
	if !errors.As(err, &be) {
		t.Fatalf("move a's project to b: %v", err)
	}
	kinds := map[string]bool{}
	for _, p := range be.Pairings {
		kinds[p.Kind] = true
	}
	if !kinds["binding"] || !kinds["share"] || len(be.Pairings) != 3 {
		t.Fatalf("pairings named: %+v", be.Pairings)
	}
	boundary(t, func() error {
		_, err := db.AssignCustomer(CustomerResourceExecutor, "ex-a", "cus_b", "admin", time.Time{}, nil)
		return err
	}(), "move a's executor, which a's projects use, to b")
	boundary(t, func() error {
		_, err := db.AssignCustomer(CustomerResourceExecutor, "ex-shared", "cus_a", "admin", time.Time{}, nil)
		return err
	}(), "give a the shared executor b's project uses")
	boundary(t, func() error {
		_, err := db.AssignCustomer(CustomerResourceTeam, "team-a", "cus_b", "admin", time.Time{}, nil)
		return err
	}(), "move the team a's project is shared with to b")
	// A pool an unowned project uses stays unowned until the project moves.
	boundary(t, func() error {
		_, err := db.AssignCustomer(CustomerResourcePool, "pool-shared", "cus_a", "admin", time.Time{}, nil)
		return err
	}(), "give a the shared pool an unowned project uses")
	// And a project leaves its customer only once it is off its customer's
	// executors.
	boundary(t, func() error {
		_, err := db.AssignCustomer(CustomerResourceProject, "/p/a", "", "admin", time.Time{}, nil)
		return err
	}(), "free a's project while it runs on a's executor")
	// A pool nobody uses moves freely — once no runner minted for its
	// customer is live (Task 20525): its idle runner would be handed the new
	// customer's runs on the old customer's dedicated nodes.
	if _, err := db.AssignCustomer(CustomerResourcePool, "pool-b", "cus_a", "admin", time.Time{}, nil); !errors.Is(err, ErrExecutorPoolHasRunners) {
		t.Fatalf("move a pool with a live runner: %v", err)
	}
	if ok, err := db.RetireExecutorPoolRunner("runner-b", "test", time.Now(), PoolRunnerIdle); err != nil || !ok {
		t.Fatalf("retire the idle runner: %v, %v", ok, err)
	}
	if _, err := db.AssignCustomer(CustomerResourcePool, "pool-b", "cus_a", "admin", time.Time{}, nil); err != nil {
		t.Fatalf("move a pool nobody uses: %v", err)
	}
}
