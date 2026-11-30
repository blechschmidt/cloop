package ui

// executor_pool_nodes.go: the record of customer-dedicated nodes (Task
// 20525).
//
//	POST /api/pool-controller/nodes     a pool's controller reporting its
//	                                    pool's dedicated nodes:
//	                                    {"nodes": [...], "complete": true}
//	GET  /api/executor-pools/{id}/nodes the record, for the people who
//	                                    administer the pool: ?live=1 for the
//	                                    nodes that have not gone
//
// The controller is the only one who sees the nodes, so it reports them,
// over the pool credential it already holds. What it cannot do with that is
// say whose they are: the hub records each node against the customer that
// owns the pool, read from its own row when the node is first recorded
// (executorpool.Store.RecordNodes), so a controller can neither bill another
// customer for its nodes nor move its own off its customer's record.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/executorpool"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// poolNodesPath is the controller's node report.
const poolNodesPath = "/api/pool-controller/nodes"

// Bounds on node reports.
const (
	// maxPoolNodeReportBytes bounds a report's body: MaxReportedNodes nodes
	// of a few hundred bytes each, and room to spare.
	maxPoolNodeReportBytes = 2 << 20
)

// poolNodeReportMinInterval is how often one credential may report; a
// controller reports on a change and every few minutes.
var poolNodeReportMinInterval = time.Second

// poolNodeReportGate remembers when each credential last reported, on this
// member, so a controller gone wrong cannot turn the endpoint into a write
// per request.
var poolNodeReportGate = struct {
	sync.Mutex
	last map[string]time.Time
}{last: map[string]time.Time{}}

// admitPoolNodeReport reports whether credential may report now, and notes
// that it did.
func admitPoolNodeReport(credential string, now time.Time) bool {
	poolNodeReportGate.Lock()
	defer poolNodeReportGate.Unlock()
	if last, ok := poolNodeReportGate.last[credential]; ok && now.Sub(last) < poolNodeReportMinInterval {
		return false
	}
	poolNodeReportGate.last[credential] = now
	if len(poolNodeReportGate.last) > 4096 {
		// Forget the ones that could report again anyway.
		for k, t := range poolNodeReportGate.last {
			if now.Sub(t) >= poolNodeReportMinInterval {
				delete(poolNodeReportGate.last, k)
			}
		}
	}
	return true
}

// handlePoolControllerNodes serves POST /api/pool-controller/nodes.
func (s *Server) handlePoolControllerNodes(w http.ResponseWriter, r *http.Request) {
	store, pool, cred, _, ok := s.authenticatePoolController(w, r, false)
	if !ok {
		return
	}
	var rep executorpool.NodeReport
	if !jsonbody.Decode(w, r, &rep, jsonbody.Options{Limit: maxPoolNodeReportBytes}) {
		return
	}
	if !admitPoolNodeReport(cred.ID, time.Now()) {
		w.Header().Set("Retry-After", "1")
		jsonErr(w, "node reports come at most once a second", http.StatusTooManyRequests)
		return
	}
	changes, err := store.RecordNodes(pool.ID, cred.ID, rep)
	switch {
	case errors.Is(err, executorpool.ErrInvalidSpec):
		jsonErr(w, err.Error(), http.StatusBadRequest)
		return
	case errors.Is(err, executorpool.ErrRevoked):
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"error": "the executor pool was revoked",
			"code": poolRevokedCode, "pool_id": pool.ID})
		return
	case err != nil:
		fmt.Fprintf(os.Stderr, "ui: record the nodes of executor pool %s: %v\n", pool.ID, err)
		writePoolErr(w, err)
		return
	}
	if changes.Changed() {
		s.notePoolDashboard(pool.ID)
		// A customer's live nodes are on its Billing tab (Task 20530).
		if pool.CustomerID != "" {
			s.billingChanged(pool.CustomerID)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, map[string]any{"ok": true, "pool_id": pool.ID, "recorded": changes.Recorded, "ready": changes.Ready,
		"closed": changes.Observed + changes.Inferred})
}

// poolNodeView is one node of a pool's record.
type poolNodeView struct {
	UID         string    `json:"uid"`
	Name        string    `json:"name"`
	CustomerID  string    `json:"customer_id,omitempty"`
	Provisioner string    `json:"provisioner,omitempty"`
	NodePool    string    `json:"node_pool,omitempty"`
	VMSize      string    `json:"vm_size,omitempty"`
	Region      string    `json:"region,omitempty"`
	Zone        string    `json:"zone,omitempty"`
	ResourceID  string    `json:"resource_id,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitzero"`
	ReadyAt     time.Time `json:"ready_at,omitzero"`
	DeletedAt   time.Time `json:"deleted_at,omitzero"`
	Deletion    string    `json:"deletion,omitempty"`
	LastSeenAt  time.Time `json:"last_seen_at,omitzero"`
	// Seconds is how long the node has lived: to when it went, or to now.
	Seconds float64 `json:"seconds"`
}

func newPoolNodeView(n statedb.PoolNodeRow, now time.Time) poolNodeView {
	end := n.DeletedAt
	if end.IsZero() {
		end = now
	}
	secs := 0.0
	if !n.CreatedAt.IsZero() && end.After(n.CreatedAt) {
		secs = end.Sub(n.CreatedAt).Seconds()
	}
	return poolNodeView{UID: n.NodeUID, Name: n.NodeName, CustomerID: n.CustomerID, Provisioner: n.Provisioner,
		NodePool: n.NodePool, VMSize: n.VMSize, Region: n.Region, Zone: n.Zone, ResourceID: n.ResourceID,
		CreatedAt: n.CreatedAt, ReadyAt: n.ReadyAt, DeletedAt: n.DeletedAt, Deletion: n.Deletion,
		LastSeenAt: n.LastSeenAt, Seconds: secs}
}

// handleExecutorPoolNodes serves GET /api/executor-pools/{id}/nodes.
func (s *Server) handleExecutorPoolNodes(w http.ResponseWriter, r *http.Request) {
	store, p, ok := s.poolFromPath(w, r)
	if !ok {
		return
	}
	live := r.URL.Query().Get("live") == "1" || r.URL.Query().Get("live") == "true"
	rows, err := store.Nodes(p.ID, live)
	if err != nil {
		writePoolErr(w, err)
		return
	}
	now := time.Now().UTC()
	nodes := make([]poolNodeView, 0, len(rows))
	liveCount := 0
	for _, n := range rows {
		if n.Live() {
			liveCount++
		}
		nodes = append(nodes, newPoolNodeView(n, now))
	}
	jsonOK(w, map[string]any{"pool_id": p.ID, "customer_id": p.CustomerID, "nodes": nodes, "live": liveCount})
}
