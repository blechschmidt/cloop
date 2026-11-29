package statedb

// The node lifecycle record's storage (Task 20525, migration 0109).

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNodeLifecycleMigrationIsAdditive(t *testing.T) {
	m := embeddedMigration(t, 109)
	if got := classifyMigration(m.SQL); got != CompatAdditive {
		t.Fatalf("0109 classifies as %q, want additive: every older build sharing this control plane must keep opening it", got)
	}
	for table := range rewrittenTables {
		if strings.Contains(m.SQL, table) {
			t.Fatalf("0109 touches %s, a table older builds rewrite", table)
		}
	}
}

func liveNode(uid string, created time.Time) PoolNodeRow {
	return PoolNodeRow{NodeUID: uid, NodeName: "aks-" + uid, Provisioner: "aks", NodePool: "cpabc",
		VMSize: "Standard_D4s_v5", Region: "westeurope", Zone: "westeurope-1",
		ResourceID: "/subscriptions/s/resourceGroups/mc/providers/Microsoft.Compute/virtualMachineScaleSets/v/virtualMachines/" + uid,
		CreatedAt:  created}
}

// poolOf creates pool id owned by customer ("" for none), as AssignCustomer
// leaves it.
func poolOf(t *testing.T, db *DB, id, customer string) {
	t.Helper()
	if err := db.CreateExecutorPool(ExecutorPoolRow{ID: id, Name: id, MaxRunners: 5}); err != nil {
		t.Fatal(err)
	}
	if customer != "" {
		if _, err := db.conn.Exec(`UPDATE executor_pools SET customer_id = ? WHERE id = ?`, customer, id); err != nil {
			t.Fatal(err)
		}
	}
}

func nodesOf(t *testing.T, db *DB, pool string) map[string]PoolNodeRow {
	t.Helper()
	rows, err := db.ListNodeLifecycle(NodeLifecycleFilter{PoolID: pool})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]PoolNodeRow{}
	for _, r := range rows {
		out[r.NodeUID] = r
	}
	return out
}

func TestRecordPoolNodesKeepsTheHubsCustomerAndEachInstantOnce(t *testing.T) {
	db := openFresh(t)
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	poolOf(t, db, "pool-a", "cus_a")

	// First report: one node, created, not ready yet.
	n := liveNode("u1", t0)
	got, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "cred1",
		Nodes: []PoolNodeRow{n}, Complete: true, At: t0.Add(time.Minute)})
	if err != nil || got.Recorded != 1 || got.Ready != 0 {
		t.Fatalf("first report = %+v, %v", got, err)
	}
	// The pool moves to another customer (no runners live): a node already
	// recorded stays the customer's it was; a report naming a customer is
	// not even possible, and one from a later credential does not move the
	// creation time or the name.
	if _, err := db.conn.Exec(`UPDATE executor_pools SET customer_id = 'cus_b' WHERE id = 'pool-a'`); err != nil {
		t.Fatal(err)
	}
	n2 := n
	n2.ReadyAt = t0.Add(3 * time.Minute)
	n2.CreatedAt = t0.Add(-time.Hour)
	n2.CustomerID = "cus_b"
	n2.NodeName = "renamed"
	got, err = db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "cred2",
		Nodes: []PoolNodeRow{n2}, Complete: true, At: t0.Add(4 * time.Minute)})
	if err != nil || got.Ready != 1 || got.Recorded != 0 {
		t.Fatalf("ready report = %+v, %v", got, err)
	}
	row := nodesOf(t, db, "pool-a")["u1"]
	if row.CustomerID != "cus_a" || row.CredentialID != "cred2" {
		t.Fatalf("the node is now %q's, last reported by %q; want cus_a and cred2: a report never moves a node's customer",
			row.CustomerID, row.CredentialID)
	}
	if !row.CreatedAt.Equal(t0) || row.NodeName != "aks-u1" {
		t.Fatalf("created %v as %q; want %v as aks-u1: a recorded fact is never rewritten", row.CreatedAt, row.NodeName, t0)
	}
	if !row.ReadyAt.Equal(t0.Add(3*time.Minute)) || !row.LastSeenAt.Equal(t0.Add(4*time.Minute)) {
		t.Fatalf("ready %v, last seen %v", row.ReadyAt, row.LastSeenAt)
	}
	// A second ready time is ignored.
	n3 := n
	n3.ReadyAt = t0.Add(30 * time.Minute)
	if got, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "cred2", Nodes: []PoolNodeRow{n3},
		At: t0.Add(31 * time.Minute)}); err != nil || got.Ready != 0 {
		t.Fatalf("a second ready = %+v, %v", got, err)
	}
	if row := nodesOf(t, db, "pool-a")["u1"]; !row.ReadyAt.Equal(t0.Add(3 * time.Minute)) {
		t.Fatalf("ready moved to %v", row.ReadyAt)
	}

	// Deleted, as the controller saw it.
	gone := n
	gone.DeletedAt = t0.Add(time.Hour)
	if got, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "cred2", Nodes: []PoolNodeRow{gone},
		At: t0.Add(61 * time.Minute)}); err != nil || got.Observed != 1 {
		t.Fatalf("deleted report = %+v, %v", got, err)
	}
	row = nodesOf(t, db, "pool-a")["u1"]
	if !row.DeletedAt.Equal(t0.Add(time.Hour)) || row.Deletion != NodeDeletionObserved || row.Live() {
		t.Fatalf("closed %v (%s)", row.DeletedAt, row.Deletion)
	}
	// A closed node never comes back, and its close is never moved.
	if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "cred2", Nodes: []PoolNodeRow{n},
		Complete: true, At: t0.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	late := n
	late.DeletedAt = t0.Add(5 * time.Hour)
	if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "cred2", Nodes: []PoolNodeRow{late},
		At: t0.Add(5 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if row := nodesOf(t, db, "pool-a")["u1"]; !row.DeletedAt.Equal(t0.Add(time.Hour)) || row.Live() {
		t.Fatalf("a closed node reopened or moved: %+v", row)
	}
}

func TestACompleteReportClosesTheNodesItLeavesOutWhenTheyWereLastSeen(t *testing.T) {
	db := openFresh(t)
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	poolOf(t, db, "pool-a", "cus_a")
	poolOf(t, db, "pool-b", "cus_b")
	if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "c1",
		Nodes: []PoolNodeRow{liveNode("u1", t0), liveNode("u2", t0)}, Complete: true, At: t0.Add(10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	// Another pool's live node is never closed by this pool's report.
	if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-b", CredentialID: "c9",
		Nodes: []PoolNodeRow{liveNode("u9", t0)}, Complete: true, At: t0.Add(10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	// A partial report leaving u2 out closes nothing.
	got, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "c1",
		Nodes: []PoolNodeRow{liveNode("u1", t0)}, At: t0.Add(20 * time.Minute)})
	if err != nil || got.Inferred != 0 {
		t.Fatalf("partial report = %+v, %v", got, err)
	}
	// A complete one does, at the time u2 was last seen.
	got, err = db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "c1",
		Nodes: []PoolNodeRow{liveNode("u1", t0)}, Complete: true, At: t0.Add(3 * time.Hour)})
	if err != nil || got.Inferred != 1 {
		t.Fatalf("complete report = %+v, %v", got, err)
	}
	rows := nodesOf(t, db, "pool-a")
	if r := rows["u2"]; r.Deletion != NodeDeletionInferred || !r.DeletedAt.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("u2 closed %v (%s); want inferred at %v, when it was last seen", r.DeletedAt, r.Deletion,
			t0.Add(10*time.Minute))
	}
	if r := rows["u1"]; !r.Live() || !r.LastSeenAt.Equal(t0.Add(3*time.Hour)) {
		t.Fatalf("u1 = %+v", r)
	}
	if r := nodesOf(t, db, "pool-b")["u9"]; !r.Live() {
		t.Fatal("pool-a's report closed pool-b's node")
	}

	// Reads by customer and period.
	live, err := db.ListNodeLifecycle(NodeLifecycleFilter{CustomerID: "cus_a", LiveOnly: true})
	if err != nil || len(live) != 1 || live[0].NodeUID != "u1" {
		t.Fatalf("live nodes of cus_a = %+v, %v", live, err)
	}
	during, err := db.ListNodeLifecycle(NodeLifecycleFilter{CustomerID: "cus_a", From: t0.Add(time.Hour),
		To: t0.Add(2 * time.Hour)})
	if err != nil || len(during) != 1 || during[0].NodeUID != "u1" {
		t.Fatalf("nodes of cus_a live in the second hour = %+v, %v; u2 had gone", during, err)
	}

	// Retention takes gone nodes only.
	n, err := db.PruneNodeLifecycle(t0.Add(time.Hour), true)
	if err != nil || n != 1 {
		t.Fatalf("dry-run prune = %d, %v", n, err)
	}
	if n, err := db.PruneNodeLifecycle(t0.Add(time.Hour), false); err != nil || n != 1 {
		t.Fatalf("prune = %d, %v", n, err)
	}
	if rows := nodesOf(t, db, "pool-a"); len(rows) != 1 || !rows["u1"].Live() {
		t.Fatalf("after pruning: %+v", rows)
	}
}

func TestNodeHeardOfOnlyOnceGoneIsRecordedClosed(t *testing.T) {
	db := openFresh(t)
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	poolOf(t, db, "pool-a", "")
	n := liveNode("u1", t0)
	n.ReadyAt = t0.Add(2 * time.Minute)
	n.DeletedAt = t0.Add(20 * time.Minute)
	got, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "c1", Nodes: []PoolNodeRow{n},
		Complete: true, At: t0.Add(30 * time.Minute)})
	if err != nil || got.Recorded != 1 || got.Observed != 1 || got.Inferred != 0 {
		t.Fatalf("report = %+v, %v", got, err)
	}
	r := nodesOf(t, db, "pool-a")["u1"]
	if r.Live() || r.Deletion != NodeDeletionObserved || !r.LastSeenAt.Equal(n.DeletedAt) || r.CustomerID != "" {
		t.Fatalf("row = %+v", r)
	}
	if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", Nodes: []PoolNodeRow{{NodeUID: " "}}}); err == nil {
		t.Fatal("a node without a uid was recorded")
	}
	if _, err := db.RecordPoolNodes(PoolNodeReport{Nodes: []PoolNodeRow{n}}); err == nil {
		t.Fatal("a report without a pool was recorded")
	}
	if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-nowhere", Nodes: []PoolNodeRow{n}}); !errors.Is(err, ErrExecutorPoolNotFound) {
		t.Fatalf("a report for a pool that does not exist: %v", err)
	}
}

func TestAPoolReadsItsCustomer(t *testing.T) {
	db := openFresh(t)
	now := time.Now().UTC()
	if err := db.CreateExecutorPool(ExecutorPoolRow{ID: "pool-x", Name: "x", MaxRunners: 1, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if row, err := db.GetExecutorPool("pool-x"); err != nil || row.CustomerID != "" {
		t.Fatalf("unowned pool = %+v, %v", row, err)
	}
	if _, err := db.conn.Exec(`UPDATE executor_pools SET customer_id = 'cus_0123' WHERE id = 'pool-x'`); err != nil {
		t.Fatal(err)
	}
	row, err := db.GetExecutorPool("pool-x")
	if err != nil || row.CustomerID != "cus_0123" {
		t.Fatalf("owned pool = %+v, %v", row, err)
	}
	// An update of its definition leaves its owner alone.
	row.MaxRunners = 3
	if err := db.UpdateExecutorPool(row); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListExecutorPools()
	if err != nil || len(rows) != 1 || rows[0].CustomerID != "cus_0123" || rows[0].MaxRunners != 3 {
		t.Fatalf("listed = %+v, %v", rows, err)
	}
}

func TestRevokingAPoolEndsItsNodesRecord(t *testing.T) {
	db := openFresh(t)
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	for _, id := range []string{"pool-a", "pool-b"} {
		if err := db.CreateExecutorPool(ExecutorPoolRow{ID: id, Name: id, MaxRunners: 1, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: id, CredentialID: "c", Nodes: []PoolNodeRow{liveNode("u-"+id, now)},
			Complete: true, At: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	rev, err := db.RevokeExecutorPool("pool-a", "admin", now.Add(time.Hour))
	if err != nil || rev.Nodes != 1 {
		t.Fatalf("revocation = %+v, %v; want one node record closed", rev, err)
	}
	a := nodesOf(t, db, "pool-a")["u-pool-a"]
	if a.Live() || a.Deletion != NodeDeletionPoolRevoked || !a.DeletedAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("pool-a's node = %+v", a)
	}
	if b := nodesOf(t, db, "pool-b")["u-pool-b"]; !b.Live() {
		t.Fatal("revoking pool-a closed pool-b's node")
	}
}

func TestTwoControllersOfOnePoolNeverCloseEachOthersNodes(t *testing.T) {
	db := openFresh(t)
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	poolOf(t, db, "pool-a", "cus_a")
	for _, id := range []string{"east", "west"} {
		if err := db.PutExecutorPoolCredential(ExecutorPoolCredentialRow{ID: id, PoolID: "pool-a", SecretHash: "h-" + id,
			CreatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	// Two clusters, a credential each, each reporting what it sees.
	if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "east",
		Nodes: []PoolNodeRow{liveNode("e1", t0)}, Complete: true, At: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	got, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "west",
		Nodes: []PoolNodeRow{liveNode("w1", t0)}, Complete: true, At: t0.Add(2 * time.Minute)})
	if err != nil || got.Inferred != 0 {
		t.Fatalf("west's report = %+v, %v; it closed east's node", got, err)
	}
	if r := nodesOf(t, db, "pool-a")["e1"]; !r.Live() {
		t.Fatal("west's complete report closed east's node")
	}
	// East's credential is rotated out: its rows are anybody's to close, and
	// a row its successor lists becomes the successor's.
	if _, err := db.RevokeExecutorPoolCredential("east", "admin", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err = db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "west",
		Nodes: []PoolNodeRow{liveNode("w1", t0)}, Complete: true, At: t0.Add(2 * time.Hour)})
	if err != nil || got.Inferred != 1 {
		t.Fatalf("after east's rotation = %+v, %v", got, err)
	}
	if r := nodesOf(t, db, "pool-a")["e1"]; r.Live() || r.Deletion != NodeDeletionInferred {
		t.Fatalf("east's node = %+v", r)
	}
}

func TestARevokedPoolRecordsNoNodesAndAnOlderMembersRevocationIsCaughtUp(t *testing.T) {
	db := openFresh(t)
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	poolOf(t, db, "pool-a", "cus_a")
	poolOf(t, db, "pool-b", "cus_b")
	for _, id := range []string{"pool-a", "pool-b"} {
		if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: id, CredentialID: "c", Nodes: []PoolNodeRow{liveNode("n-"+id, t0)},
			Complete: true, At: t0.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	// An older hub process revokes pool-a: the pool row says so, and the
	// node rows are left open, as that build knows nothing of them.
	revokedAt := t0.Add(time.Hour)
	if _, err := db.conn.Exec(`UPDATE executor_pools SET revoked_at = ? WHERE id = 'pool-a'`, formatOptionalTime(revokedAt)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: "c", Nodes: []PoolNodeRow{liveNode("late", t0)},
		At: t0.Add(2 * time.Hour)}); !errors.Is(err, ErrExecutorPoolRevoked) {
		t.Fatalf("a revoked pool's report: %v", err)
	}
	n, err := db.CloseRevokedPoolNodes()
	if err != nil || n != 1 {
		t.Fatalf("closed %d, %v; want pool-a's one node", n, err)
	}
	if r := nodesOf(t, db, "pool-a")["n-pool-a"]; r.Live() || r.Deletion != NodeDeletionPoolRevoked || !r.DeletedAt.Equal(revokedAt) {
		t.Fatalf("pool-a's node = %+v", r)
	}
	if r := nodesOf(t, db, "pool-b")["n-pool-b"]; !r.Live() {
		t.Fatal("a live pool's node was closed")
	}
	if n, err := db.CloseRevokedPoolNodes(); err != nil || n != 0 {
		t.Fatalf("a second pass closed %d, %v", n, err)
	}
}

func TestAPoolWithLiveRunnersIsNotMovedToAnotherCustomerAndAMintForTheOldOneIsRefused(t *testing.T) {
	db := openFresh(t)
	now := time.Now().UTC()
	for _, c := range []string{"cus_aaaaaaaaaaaaaaaaaaaaaaaa", "cus_bbbbbbbbbbbbbbbbbbbbbbbb"} {
		if _, err := db.CreateCustomer(CustomerRow{ID: c, Slug: strings.ReplaceAll(c, "_", "-")}, nil); err != nil {
			t.Fatal(err)
		}
	}
	poolOf(t, db, "pool-a", "")
	if _, err := db.AssignCustomer(CustomerResourcePool, "pool-a", "cus_aaaaaaaaaaaaaaaaaaaaaaaa", "admin", now, nil); err != nil {
		t.Fatal(err)
	}
	mintIn := func(pool string, customer *string, id string) error {
		return db.MintExecutorPoolRunnersFor(pool, customer,
			[]EnrollmentTokenRow{{ID: id, Name: "r-" + id, SecretHash: "h" + id, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute)}},
			[]ExecutorPoolRunnerRow{{EnrollmentID: id, PoolID: pool, Name: "r-" + id, State: PoolRunnerPending,
				MintedAt: now, ExpiresAt: now.Add(10 * time.Minute)}}, now)
	}
	mint := func(customer *string, id string) error { return mintIn("pool-a", customer, id) }
	other := "cus_bbbbbbbbbbbbbbbbbbbbbbbb"
	if err := mint(&other, "tok1"); !errors.Is(err, ErrExecutorPoolCustomerChanged) {
		t.Fatalf("a mint placed for another customer: %v", err)
	}
	own := "cus_aaaaaaaaaaaaaaaaaaaaaaaa"
	if err := mint(&own, "tok2"); err != nil {
		t.Fatalf("a mint placed for the pool's customer: %v", err)
	}
	if _, err := db.AssignCustomer(CustomerResourcePool, "pool-a", other, "admin", now, nil); !errors.Is(err, ErrExecutorPoolHasRunners) {
		t.Fatalf("moving a pool with a live runner: %v", err)
	}
	if _, err := db.RetirePendingExecutorPoolRunner("tok2", "test", now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AssignCustomer(CustomerResourcePool, "pool-a", other, "admin", now, nil); err != nil {
		t.Fatalf("moving a pool with no live runner: %v", err)
	}
	// Nor is a pool no customer owns given to one while a runner it placed on
	// shared nodes is live.
	poolOf(t, db, "pool-free", "")
	none := ""
	if err := mintIn("pool-free", &none, "tok3"); err != nil {
		t.Fatalf("a mint placed for no customer: %v", err)
	}
	if _, err := db.AssignCustomer(CustomerResourcePool, "pool-free", own, "admin", now, nil); !errors.Is(err, ErrExecutorPoolHasRunners) {
		t.Fatalf("giving a pool with a live runner to a customer: %v", err)
	}
}

// TestAGuessIsCorrectedByALaterReport: a node a complete report left out is
// closed on the hub's guess; a later report that lists it live reopens it,
// one that says when it went puts that time in place of the guess, and a node
// recorded for another pool in between stays as it was closed.
func TestAGuessIsCorrectedByALaterReport(t *testing.T) {
	db := openFresh(t)
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	poolOf(t, db, "pool-a", "cus_a")
	poolOf(t, db, "pool-b", "cus_b")
	report := func(pool string, at time.Time, complete bool, nodes ...PoolNodeRow) PoolNodeChanges {
		t.Helper()
		got, err := db.RecordPoolNodes(PoolNodeReport{PoolID: pool, CredentialID: "c-" + pool, Nodes: nodes,
			Complete: complete, At: at})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	report("pool-a", t0.Add(time.Minute), true, liveNode("u1", t0), liveNode("u2", t0), liveNode("u3", t0))
	if got := report("pool-a", t0.Add(time.Hour), true); got.Inferred != 3 {
		t.Fatalf("a complete report of no node: %+v", got)
	}
	// u1 is live after all: it never went.
	if got := report("pool-a", t0.Add(2*time.Hour), false, liveNode("u1", t0)); got.Corrected != 1 {
		t.Fatalf("u1 listed live again: %+v", got)
	}
	if r := nodesOf(t, db, "pool-a")["u1"]; !r.Live() || r.Deletion != "" || !r.LastSeenAt.Equal(t0.Add(2*time.Hour)) ||
		r.CustomerID != "cus_a" {
		t.Fatalf("u1 = %+v; want it live again, as cus_a's", r)
	}
	// u2 went, and a report says when: that time replaces the guess.
	gone := liveNode("u2", t0)
	gone.DeletedAt = t0.Add(90 * time.Minute)
	if got := report("pool-a", t0.Add(2*time.Hour), false, gone); got.Corrected != 1 || got.Observed != 1 {
		t.Fatalf("u2's deletion reported: %+v", got)
	}
	if r := nodesOf(t, db, "pool-a")["u2"]; r.Deletion != NodeDeletionObserved || !r.DeletedAt.Equal(t0.Add(90*time.Minute)) {
		t.Fatalf("u2 = %+v", r)
	}
	// What a report said is final.
	if got := report("pool-a", t0.Add(3*time.Hour), false, liveNode("u2", t0)); got.Changed() {
		t.Fatalf("a node a report said went came back: %+v", got)
	}
	// u3 was pool-b's in between: that time is pool-b's record, not pool-a's.
	report("pool-b", t0.Add(2*time.Hour), true, liveNode("u3", t0))
	if got := report("pool-a", t0.Add(3*time.Hour), false, liveNode("u3", t0)); got.Changed() {
		t.Fatalf("a node another pool recorded since was reopened: %+v", got)
	}
	if r := nodesOf(t, db, "pool-a")["u3"]; r.Live() {
		t.Fatalf("u3 = %+v", r)
	}
}

// TestARotatedCredentialsNodesWaitOutTheGrace: the rows of a credential no
// longer live are closed by another credential's complete report only once
// they have gone unreported for notLiveReporterGrace, and the successor that
// reports them first takes them over.
func TestARotatedCredentialsNodesWaitOutTheGrace(t *testing.T) {
	db := openFresh(t)
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	poolOf(t, db, "pool-a", "cus_a")
	for _, id := range []string{"east", "east2", "west"} {
		if err := db.PutExecutorPoolCredential(ExecutorPoolCredentialRow{ID: id, PoolID: "pool-a", SecretHash: "h-" + id,
			CreatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	report := func(credential string, at time.Time, nodes ...PoolNodeRow) PoolNodeChanges {
		t.Helper()
		got, err := db.RecordPoolNodes(PoolNodeReport{PoolID: "pool-a", CredentialID: credential, Nodes: nodes,
			Complete: true, At: at})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	report("east", t0, liveNode("e1", t0))
	report("west", t0, liveNode("w1", t0))
	// East's credential is rotated out; its cluster has not reported over
	// the new one yet.
	if _, err := db.RevokeExecutorPoolCredential("east", "admin", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := report("west", t0.Add(10*time.Minute), liveNode("w1", t0)); got.Inferred != 0 {
		t.Fatalf("west closed east's node within the grace: %+v", got)
	}
	report("east2", t0.Add(15*time.Minute), liveNode("e1", t0))
	if r := nodesOf(t, db, "pool-a")["e1"]; !r.Live() || r.CredentialID != "east2" {
		t.Fatalf("e1 = %+v; want it live, east2's", r)
	}
	if got := report("west", t0.Add(3*time.Hour), liveNode("w1", t0)); got.Inferred != 0 {
		t.Fatalf("west closed a live credential's node: %+v", got)
	}
	// Once east2 is revoked as well, east's cluster is gone: its node is
	// closed when it was last seen.
	if _, err := db.RevokeExecutorPoolCredential("east2", "admin", t0.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := report("west", t0.Add(4*time.Hour+time.Minute), liveNode("w1", t0)); got.Inferred != 1 {
		t.Fatalf("west's report after the grace: %+v", got)
	}
	if r := nodesOf(t, db, "pool-a")["e1"]; r.Live() || r.Deletion != NodeDeletionInferred ||
		!r.DeletedAt.Equal(t0.Add(15*time.Minute)) {
		t.Fatalf("e1 = %+v; want it closed when it was last seen", r)
	}
}
