package executorpool_test

// Customer-dedicated nodes on the hub's side (Task 20525): a customer's pool
// sees only that customer's runs, its controller is told whose the pool is by
// the hub, and the nodes it reports are recorded as the pool's customer's.

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executorpool"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// assignPool makes customer own pool, as statedb.AssignCustomer would.
func assignPool(t *testing.T, db *statedb.DB, poolID, customer string) {
	t.Helper()
	if _, err := db.CreateCustomer(statedb.CustomerRow{ID: customer, Slug: strings.ReplaceAll(customer, "_", "-")},
		nil); err != nil && !errors.Is(err, statedb.ErrCustomerExists) {
		t.Fatalf("create customer %s: %v", customer, err)
	}
	if _, err := db.AssignCustomer(statedb.CustomerResourcePool, poolID, customer, "admin", time.Time{}, nil); err != nil {
		t.Fatalf("assign pool %s to %s: %v", poolID, customer, err)
	}
}

func TestACustomersPoolSeesOnlyThatCustomersRuns(t *testing.T) {
	s, db, c := newStore(t)
	acme := mustCreate(t, s, executorpool.Spec{Name: "acme-nodes", MaxRunners: 10})
	shared := mustCreate(t, s, executorpool.Spec{Name: "shared", MaxRunners: 10})
	assignPool(t, db, acme.ID, "cus_aaaaaaaaaaaaaaaaaaaaaaaa")
	var err error
	if acme, err = s.Get(acme.ID); err != nil || acme.CustomerID != "cus_aaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("the pool reads its customer as %q, %v", acme.CustomerID, err)
	}

	acc := access{
		bindings: map[string]string{"/srv/acme": acme.Binding(), "/srv/globex": acme.Binding(),
			"/srv/nobody": acme.Binding(), "/srv/any": shared.Binding()},
		customers: map[string]string{"/srv/acme": "cus_aaaaaaaaaaaaaaaaaaaaaaaa",
			"/srv/globex": "cus_bbbbbbbbbbbbbbbbbbbbbbbb", "/srv/any": "cus_bbbbbbbbbbbbbbbbbbbbbbbb"},
	}
	for _, q := range []statedb.PoolQueueRow{
		{ID: "acme", PoolID: acme.ID, ProjectPath: "/srv/acme"},
		// Bound to Acme's pool and then moved to Globex (or never Acme's):
		// Acme's controller must never count it, let alone run it on Acme's
		// dedicated nodes.
		{ID: "globex", PoolID: acme.ID, ProjectPath: "/srv/globex"},
		// A project of no customer never runs on a customer's pool either.
		{ID: "nobody", PoolID: acme.ID, ProjectPath: "/srv/nobody"},
		// A pool of no customer runs anyone's.
		{ID: "any", PoolID: shared.ID, ProjectPath: "/srv/any"},
	} {
		if err := db.EnqueuePoolRun(q); err != nil {
			t.Fatal(err)
		}
		c.advance(time.Millisecond)
	}
	snap, verdicts, err := s.Snapshot(acme, acc)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Demand != 1 || !verdicts["acme"].Visible {
		t.Fatalf("Acme's pool counts %d runs (verdicts %+v); want Acme's own alone", snap.Demand, verdicts)
	}
	for _, id := range []string{"globex", "nobody"} {
		if v := verdicts[id]; v.Visible || !v.Final || !strings.Contains(v.Reason, "belongs to a customer") {
			t.Fatalf("run %s = %+v; want refused for good, naming the customer boundary", id, v)
		}
	}
	if snap.Owner == nil || snap.Owner.Customer != "cus_aaaaaaaaaaaaaaaaaaaaaaaa" || !strings.HasPrefix(snap.Owner.Hub, "hub-") {
		t.Fatalf("the feed's owner = %+v; want the pool's customer and the hub's id", snap.Owner)
	}
	if snap, _, err := s.Snapshot(shared, acc); err != nil || snap.Demand != 1 || snap.Owner == nil || snap.Owner.Customer != "" {
		t.Fatalf("the shared pool's snapshot = %+v, %v; want its one run and no customer", snap, err)
	}

	// A customer read that fails decides nothing: the run waits.
	acc.customerErr = true
	_, verdicts, err = s.Snapshot(acme, acc)
	if err != nil {
		t.Fatal(err)
	}
	if v := verdicts["acme"]; v.Visible || v.Final {
		t.Fatalf("with the customer unreadable the run = %+v; want hidden and still waiting", v)
	}
}

func TestTheFeedRevisionMovesWithThePoolsCustomer(t *testing.T) {
	s, db, _ := newStore(t)
	p := mustCreate(t, s, executorpool.Spec{Name: "p", MaxRunners: 2})
	before, _, err := s.Snapshot(p, access{})
	if err != nil {
		t.Fatal(err)
	}
	assignPool(t, db, p.ID, "cus_aaaaaaaaaaaaaaaaaaaaaaaa")
	p, _ = s.Get(p.ID)
	after, _, err := s.Snapshot(p, access{})
	if err != nil {
		t.Fatal(err)
	}
	if before.Revision == after.Revision {
		t.Fatal("the pool changed customer and its controller's feed did not move: a controller would keep the " +
			"old customer's nodes")
	}
}

func TestEveryMemberAgreesOnTheHubsID(t *testing.T) {
	s, db, _ := newStore(t)
	a, err := s.HubID()
	if err != nil || !strings.HasPrefix(a, "hub-") || len(a) != len("hub-")+16 {
		t.Fatalf("hub id = %q, %v", a, err)
	}
	other := executorpool.NewStore(db)
	if b, err := other.HubID(); err != nil || b != a {
		t.Fatalf("a second store reads %q, %v; want %q", b, err, a)
	}
}

func goodNode(uid string, created time.Time) executorpool.ReportedNode {
	return executorpool.ReportedNode{UID: uid, Name: "aks-cp1-12345-vmss00000" + uid[len(uid)-1:], Provisioner: "aks",
		NodePool: "cpabcdefghij", VMSize: "Standard_D4s_v5", Region: "westeurope", Zone: "westeurope-1",
		ResourceID: "/subscriptions/0000/resourceGroups/mc_rg/providers/Microsoft.Compute/virtualMachineScaleSets/x/virtualMachines/0",
		CreatedAt:  created}
}

func TestNodeReportsAreBoundedAndOrdered(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	ok := goodNode("u-1", now.Add(-time.Hour))
	if err := (executorpool.NodeReport{Nodes: []executorpool.ReportedNode{ok}}).Validate(now); err != nil {
		t.Fatalf("a good report: %v", err)
	}
	bad := map[string]func(n *executorpool.ReportedNode){
		"no uid":             func(n *executorpool.ReportedNode) { n.UID = "" },
		"uid with a space":   func(n *executorpool.ReportedNode) { n.UID = "u 1" },
		"no name":            func(n *executorpool.ReportedNode) { n.Name = "" },
		"name not a node's":  func(n *executorpool.ReportedNode) { n.Name = "Node_1" },
		"vm size injection":  func(n *executorpool.ReportedNode) { n.VMSize = "Standard_D4s_v5\nX: y" },
		"region with spaces": func(n *executorpool.ReportedNode) { n.Region = "west europe" },
		"resource id space":  func(n *executorpool.ReportedNode) { n.ResourceID = "/subscriptions/a b" },
		"provisioner":        func(n *executorpool.ReportedNode) { n.Provisioner = "AKS!" },
		"no created_at":      func(n *executorpool.ReportedNode) { n.CreatedAt = time.Time{} },
		"created tomorrow":   func(n *executorpool.ReportedNode) { n.CreatedAt = now.Add(24 * time.Hour) },
		"created in 1999":    func(n *executorpool.ReportedNode) { n.CreatedAt = time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC) },
		"ready before made":  func(n *executorpool.ReportedNode) { n.ReadyAt = n.CreatedAt.Add(-time.Hour) },
		"gone before made":   func(n *executorpool.ReportedNode) { n.DeletedAt = n.CreatedAt.Add(-time.Second) },
		"gone next week":     func(n *executorpool.ReportedNode) { n.DeletedAt = now.Add(7 * 24 * time.Hour) },
	}
	for name, mutate := range bad {
		n := ok
		mutate(&n)
		if err := (executorpool.NodeReport{Nodes: []executorpool.ReportedNode{n}}).Validate(now); !errors.Is(err, executorpool.ErrInvalidSpec) {
			t.Errorf("%s: %v; want refused", name, err)
		}
	}
	if err := (executorpool.NodeReport{Nodes: []executorpool.ReportedNode{ok, ok}}).Validate(now); err == nil {
		t.Error("a node reported twice was accepted")
	}
	many := make([]executorpool.ReportedNode, executorpool.MaxReportedNodes+1)
	if err := (executorpool.NodeReport{Nodes: many}).Validate(now); err == nil {
		t.Error("a report past the bound was accepted")
	}
}

func TestReportedNodesAreThePoolsCustomersAsTheHubRecordsIt(t *testing.T) {
	s, db, c := newStore(t)
	p := mustCreate(t, s, executorpool.Spec{Name: "acme-nodes", MaxRunners: 4})
	assignPool(t, db, p.ID, "cus_aaaaaaaaaaaaaaaaaaaaaaaa")
	created := c.now().Add(-10 * time.Minute)
	n := goodNode("u-1", created)
	n.ReadyAt = created.Add(2 * time.Minute)
	changes, err := s.RecordNodes(p.ID, "cred1", executorpool.NodeReport{Nodes: []executorpool.ReportedNode{n},
		Complete: true})
	if err != nil || changes.Recorded != 1 || changes.Ready != 1 {
		t.Fatalf("record = %+v, %v", changes, err)
	}
	rows, err := s.Nodes(p.ID, true)
	if err != nil || len(rows) != 1 {
		t.Fatalf("nodes = %+v, %v", rows, err)
	}
	r := rows[0]
	if r.CustomerID != "cus_aaaaaaaaaaaaaaaaaaaaaaaa" || r.CredentialID != "cred1" || r.VMSize != "Standard_D4s_v5" ||
		r.Region != "westeurope" || !r.CreatedAt.Equal(created) || !r.ReadyAt.Equal(created.Add(2*time.Minute)) {
		t.Fatalf("recorded %+v", r)
	}
	if _, err := s.RecordNodes(p.ID, "cred1", executorpool.NodeReport{Nodes: []executorpool.ReportedNode{{UID: "x"}}}); !errors.Is(err, executorpool.ErrInvalidSpec) {
		t.Fatalf("a bad report: %v", err)
	}
	if _, err := s.Revoke(p.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordNodes(p.ID, "cred1", executorpool.NodeReport{Complete: true}); !errors.Is(err, executorpool.ErrRevoked) {
		t.Fatalf("a revoked pool's report: %v", err)
	}
}

// heldAccess is access whose pools' customers are held (Task 20527).
type heldAccess struct {
	access
	hold *executorpool.PoolHold
	err  error
}

func (a heldAccess) CustomerHold(string) (*executorpool.PoolHold, error) { return a.hold, a.err }

// TestAHeldCustomersPoolIsToldNoDemandAndNoRoom (Task 20527): while the hub
// holds a pool's customer its feed carries the hold and asks for nothing —
// no demand, no spare room, nothing wanted — and its revision moves, so a
// long-polling controller hears of it; the runs still count as waiting. A
// hold the hub cannot read holds the pool too.
func TestAHeldCustomersPoolIsToldNoDemandAndNoRoom(t *testing.T) {
	s, db, _ := newStore(t)
	p := mustCreate(t, s, executorpool.Spec{Name: "acme-nodes", MaxRunners: 4})
	assignPool(t, db, p.ID, "cus_aaaaaaaaaaaaaaaaaaaaaaaa")
	p, _ = s.Get(p.ID)
	base := access{bindings: map[string]string{"/srv/acme": p.Binding()},
		customers: map[string]string{"/srv/acme": "cus_aaaaaaaaaaaaaaaaaaaaaaaa"}}
	if err := db.EnqueuePoolRun(statedb.PoolQueueRow{ID: "q1", PoolID: p.ID, ProjectPath: "/srv/acme"}); err != nil {
		t.Fatal(err)
	}
	free, _, err := s.Snapshot(p, heldAccess{access: base})
	if err != nil || free.Hold != nil || free.Demand != 1 || free.Wanted != 1 || free.Spare != 4 {
		t.Fatalf("not held: %+v, %v", free, err)
	}
	held, verdicts, err := s.Snapshot(p, heldAccess{access: base, hold: &executorpool.PoolHold{Code: "budget_cap",
		Reason: "acme reached its cap"}})
	if err != nil {
		t.Fatal(err)
	}
	if held.Hold == nil || held.Hold.Code != "budget_cap" || held.Demand != 0 || held.Wanted != 0 || held.Spare != 0 ||
		held.Waiting != 1 || len(held.QueuedProjects) != 0 {
		t.Fatalf("held: %+v", held)
	}
	if !verdicts["q1"].Visible {
		t.Fatalf("the waiting run is no longer the pool's: %+v", verdicts["q1"])
	}
	if held.Revision == free.Revision {
		t.Fatal("the revision did not move with the hold")
	}
	broken, _, err := s.Snapshot(p, heldAccess{access: base, err: errors.New("database is locked")})
	if err != nil || broken.Hold == nil || broken.Hold.Code != executorpool.HoldUnreadable || broken.Wanted != 0 {
		t.Fatalf("an unreadable hold: %+v, %v", broken, err)
	}
	// A pool no customer owns is never held.
	shared := mustCreate(t, s, executorpool.Spec{Name: "shared", MaxRunners: 1})
	if snap, _, err := s.Snapshot(shared, heldAccess{access: base, hold: &executorpool.PoolHold{Code: "budget_cap"}}); err != nil ||
		snap.Hold != nil {
		t.Fatalf("the shared pool: %+v, %v", snap.Hold, err)
	}
}
