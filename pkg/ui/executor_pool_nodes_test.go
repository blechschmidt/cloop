package ui

// Customer-dedicated nodes on the hub (Task 20525): the controller is told
// whose its pool is, reports the pool's nodes, and is told in words of their
// own when the pool itself is revoked.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executorpool"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const nodesTestCustomer = "cus_aaaaaaaaaaaaaaaaaaaaaaaa"

// ownPool makes customer own the pool id.
func (r *poolRig) ownPool(id, customer, slug string) {
	r.t.Helper()
	store, err := r.srv.poolStore()
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := store.DB().CreateCustomer(statedb.CustomerRow{ID: customer, Slug: slug}, nil); err != nil {
		r.t.Fatal(err)
	}
	if _, err := store.DB().AssignCustomer(statedb.CustomerResourcePool, id, customer, "admin", time.Time{}, nil); err != nil {
		r.t.Fatal(err)
	}
	r.srv.customerStore().Invalidate()
}

func nodeReport(complete bool, nodes ...map[string]any) map[string]any {
	return map[string]any{"complete": complete, "nodes": nodes}
}

func reportedNode(uid string, created time.Time) map[string]any {
	return map[string]any{"uid": uid, "name": "aks-cpacme-1234-vmss00000" + uid[len(uid)-1:], "provisioner": "aks",
		"node_pool": "cpacme", "vm_size": "Standard_D4s_v5", "region": "westeurope", "zone": "westeurope-1",
		"resource_id": "/subscriptions/0000/resourceGroups/mc_rg/providers/Microsoft.Compute/virtualMachineScaleSets/aks-cpacme/virtualMachines/" + uid[len(uid)-1:],
		"created_at":  created.Format(time.RFC3339Nano)}
}

func TestThePoolControllerReportsItsNodesAsThePoolsCustomers(t *testing.T) {
	saved := poolNodeReportMinInterval
	poolNodeReportMinInterval = 0
	t.Cleanup(func() { poolNodeReportMinInterval = saved })
	r := newPoolRig(t)
	id, token := r.createPool(map[string]any{"name": "acme-nodes", "max_runners": 4})
	r.ownPool(id, nodesTestCustomer, "acme")

	// The feed says whose the pool is: the controller labels, taints and tags
	// the dedicated nodes with it, and with nothing an ExecutorPool claims.
	st, snap := r.feed(token, "", 0)
	if st != http.StatusOK || snap.Owner == nil || snap.Owner.Customer != nodesTestCustomer ||
		!strings.HasPrefix(snap.Owner.Hub, "hub-") {
		t.Fatalf("feed %d owner %+v; want the pool's customer and the hub's id", st, snap.Owner)
	}

	created := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)
	n1 := reportedNode("u-1", created)
	n1["ready_at"] = created.Add(2 * time.Minute).Format(time.RFC3339)
	// A field naming a customer is no part of a report: whose a node is,
	// the hub reads from its own record of the pool.
	n1["customer_id"] = "cus_bbbbbbbbbbbbbbbbbbbbbbbb"
	n2 := reportedNode("u-2", created)

	if st, _ := r.call(http.MethodPost, poolNodesPath, "", nodeReport(true, n1)); st != http.StatusUnauthorized {
		t.Fatalf("a report without the credential: %d", st)
	}
	st, body := r.call(http.MethodPost, poolNodesPath, token, nodeReport(true, n1, n2))
	if st != http.StatusOK || body["recorded"].(float64) != 2 || body["ready"].(float64) != 1 {
		t.Fatalf("report: %d %v", st, body)
	}
	bad := reportedNode("u-3", created)
	bad["vm_size"] = "Standard_D4s_v5\nmalicious: true"
	if st, body := r.call(http.MethodPost, poolNodesPath, token, nodeReport(false, bad)); st != http.StatusBadRequest {
		t.Fatalf("a report with a broken vm size: %d %v", st, body)
	}

	// The record, for the pool's administrators.
	st, body = r.call(http.MethodGet, "/api/executor-pools/"+id+"/nodes", "", nil)
	if st != http.StatusOK || body["customer_id"] != nodesTestCustomer || body["live"].(float64) != 2 {
		t.Fatalf("nodes: %d %v", st, body)
	}
	for _, raw := range body["nodes"].([]any) {
		n := raw.(map[string]any)
		if n["customer_id"] != nodesTestCustomer || n["vm_size"] != "Standard_D4s_v5" || n["region"] != "westeurope" ||
			!strings.HasPrefix(n["resource_id"].(string), "/subscriptions/") || n["seconds"].(float64) < 590 {
			t.Fatalf("node %v", n)
		}
	}

	// u-2 goes as the controller watches; u-1 is no longer listed by a
	// complete report, so it went while nobody looked.
	n2["deleted_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	if st, body := r.call(http.MethodPost, poolNodesPath, token, nodeReport(false, n2)); st != http.StatusOK ||
		body["closed"].(float64) != 1 {
		t.Fatalf("u-2 deleted: %d %v", st, body)
	}
	if st, body := r.call(http.MethodPost, poolNodesPath, token, nodeReport(true)); st != http.StatusOK ||
		body["closed"].(float64) != 1 {
		t.Fatalf("an empty complete report: %d %v", st, body)
	}
	st, body = r.call(http.MethodGet, "/api/executor-pools/"+id+"/nodes?live=1", "", nil)
	if st != http.StatusOK || len(body["nodes"].([]any)) != 0 {
		t.Fatalf("live nodes after both went: %d %v", st, body)
	}
	st, body = r.call(http.MethodGet, "/api/executor-pools/"+id+"/nodes", "", nil)
	if st != http.StatusOK || len(body["nodes"].([]any)) != 2 {
		t.Fatalf("every node: %d %v", st, body)
	}
	deletion := map[string]string{}
	for _, raw := range body["nodes"].([]any) {
		n := raw.(map[string]any)
		deletion[n["uid"].(string)] = n["deletion"].(string)
	}
	if deletion["u-1"] != statedb.NodeDeletionInferred || deletion["u-2"] != statedb.NodeDeletionObserved {
		t.Fatalf("deletions %v", deletion)
	}
}

func TestNodeReportsComeAtMostOnceASecondPerCredential(t *testing.T) {
	saved := poolNodeReportMinInterval
	poolNodeReportMinInterval = time.Hour
	t.Cleanup(func() { poolNodeReportMinInterval = saved })
	r := newPoolRig(t)
	_, token := r.createPool(map[string]any{"name": "chatty", "max_runners": 1})
	if st, body := r.call(http.MethodPost, poolNodesPath, token, nodeReport(true)); st != http.StatusOK {
		t.Fatalf("first report: %d %v", st, body)
	}
	if st, _ := r.call(http.MethodPost, poolNodesPath, token, nodeReport(true)); st != http.StatusTooManyRequests {
		t.Fatalf("second report at once: %d, want 429", st)
	}
}

func TestARevokedPoolsControllerIsToldThePoolWasRevoked(t *testing.T) {
	saved := poolNodeReportMinInterval
	poolNodeReportMinInterval = 0
	t.Cleanup(func() { poolNodeReportMinInterval = saved })
	r := newPoolRig(t)
	id, first := r.createPool(map[string]any{"name": "rotated", "max_runners": 2})
	st, body := r.call(http.MethodPost, "/api/executor-pools/"+id+"/credentials", "", map[string]any{})
	if st != http.StatusCreated {
		t.Fatalf("second credential: %d %v", st, body)
	}
	second := body["token"].(string)
	cid, _, err := executorpool.ParseCredential(first)
	if err != nil {
		t.Fatal(err)
	}
	// A rotation: the first credential is revoked on its own. Its holder is
	// refused like any credential, and never told the pool went — a
	// controller that took that for revocation would delete live nodes.
	if st, body := r.call(http.MethodDelete, "/api/executor-pools/"+id+"/credentials/"+cid, "", nil); st != http.StatusOK {
		t.Fatalf("revoke the first credential: %d %v", st, body)
	}
	if st, body := r.call(http.MethodGet, poolFeedPath+"?wait=0", first, nil); st != http.StatusUnauthorized ||
		body["code"] == poolRevokedCode {
		t.Fatalf("the rotated-out credential: %d %v", st, body)
	}
	if st, _ := r.feed(second, "", 0); st != http.StatusOK {
		t.Fatalf("the new credential: %d", st)
	}

	if st, body := r.call(http.MethodPost, "/api/executor-pools/"+id+"/revoke", "", map[string]any{}); st != http.StatusOK {
		t.Fatalf("revoke the pool: %d %v", st, body)
	}
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, poolFeedPath + "?wait=0", nil},
		{http.MethodPost, poolRunnersPath, map[string]any{"count": 1}},
		{http.MethodPost, poolRetirePath, map[string]any{"runners": []string{"x"}}},
		{http.MethodPost, poolStatusPath, map[string]any{"healthy": true}},
		{http.MethodPost, poolNodesPath, nodeReport(true)},
	} {
		st, body := r.call(c.method, c.path, second, c.body)
		if st != http.StatusUnauthorized || body["code"] != poolRevokedCode {
			t.Errorf("%s %s after the pool's revocation: %d %v; want 401 %s", c.method, c.path, st, body, poolRevokedCode)
		}
	}
	// A credential that never was gets no word of any pool.
	if st, body := r.call(http.MethodGet, poolFeedPath+"?wait=0", "cloop_pool1_AAAAAAAAAAAAAAAA.c2VjcmV0", nil); st != http.StatusUnauthorized ||
		body["code"] == poolRevokedCode {
		t.Fatalf("an unknown credential: %d %v", st, body)
	}
}
