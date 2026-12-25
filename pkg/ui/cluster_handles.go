package ui

// cluster_handles.go scopes durable workload handles to the hub member that
// dispatched them (Task 20354).
//
// executor_handles is how a restarted hub finds the containers, Pods and host
// processes its predecessor was running (Task 20191): every driver rehydrates
// from it at construction and adopts what it finds. With one hub that is
// exactly right. With several it is a hazard — a member starting up would
// adopt its peers' live workloads, and two members streaming, settling and
// (for Kubernetes) renewing leases for the same Pod is two owners for one
// run.
//
// So every row a member writes carries its member id, and the store a member's
// drivers read from hides rows a *live* peer wrote. Rows of a dead member stay
// visible, which is what makes adoption after a crash work: the member that
// re-attaches this store once the owner is judged dead finds them. Rows with
// no id — written before clustering — are visible to all, which is the
// pre-cluster behaviour.
//
// Remote-agent rows are never hidden. They belong to the agent, not to a
// member: the agent's workload is reachable from whichever member it is
// connected to, and the member it reconnects to after a move must adopt them
// or refuse the agent's resume offer and terminate a healthy run.

import (
	"fmt"
	"os"
	"strings"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executorstore"
	"github.com/blechschmidt/cloop/pkg/hubcluster"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// handleMetaInstance is the HandleRecord.Meta key naming the member that
// wrote the row. Meta is stored verbatim; the value is an opaque member id.
const handleMetaInstance = "hub_instance"

// clusterHandleStore is a member-scoped view of a HandleStore.
type clusterHandleStore struct {
	inner executor.HandleStore
	node  *hubcluster.Node
}

// scopeHandleStore wraps store for node, or returns it unchanged for a
// standalone hub.
func scopeHandleStore(store executor.HandleStore, node *hubcluster.Node) executor.HandleStore {
	if store == nil || node == nil {
		return store
	}
	if _, already := store.(*clusterHandleStore); already {
		return store
	}
	return &clusterHandleStore{inner: store, node: node}
}

// PutHandle stamps the row with this member.
func (c *clusterHandleStore) PutHandle(rec executor.HandleRecord) error {
	meta := make(map[string]string, len(rec.Meta)+1)
	for k, v := range rec.Meta {
		meta[k] = v
	}
	meta[handleMetaInstance] = c.node.ID()
	rec.Meta = meta
	return c.inner.PutHandle(rec)
}

// ListHandles returns the rows this member may adopt.
func (c *clusterHandleStore) ListHandles(executorID string) ([]executor.HandleRecord, error) {
	rows, err := c.inner.ListHandles(executorID)
	if err != nil {
		return nil, err
	}
	out := rows[:0:0]
	for _, r := range rows {
		if c.mayAdopt(r) {
			out = append(out, r)
		}
	}
	return out, nil
}

// ListForeignHandles returns the rows this member may not adopt: the ones a
// live peer tracks, and those of a stopped member that another member is to
// adopt. An orphan sweep spares them.
func (c *clusterHandleStore) ListForeignHandles(executorID string) ([]executor.HandleRecord, error) {
	rows, err := c.inner.ListHandles(executorID)
	if err != nil {
		return nil, err
	}
	var out []executor.HandleRecord
	for _, r := range rows {
		if !c.mayAdopt(r) {
			out = append(out, r)
		}
	}
	return out, nil
}

// mayAdopt reports whether this member may adopt r: its own, one written
// before clustering, an agent's — and one a stopped member left, when this
// member is the one that adopts what stopped members leave (Task 20419): the
// leader, or a member serving alone, which is a hub restarted in its own
// directory. Every other member leaving a stopped member's rows alone is what
// keeps one workload from being adopted by each member that starts after its
// owner died; ClaimHandle settles the race between two that may.
func (c *clusterHandleStore) mayAdopt(r executor.HandleRecord) bool {
	if strings.TrimSpace(r.Driver) == executor.KindRemoteAgent {
		return true
	}
	owner := strings.TrimSpace(r.Meta[handleMetaInstance])
	if owner == "" || owner == c.node.ID() {
		return true
	}
	if c.node.Serving(owner) {
		return false
	}
	return c.node.LeadsAdoption() || !c.servingPeers()
}

// servingPeers reports whether any other member serves now.
func (c *clusterHandleStore) servingPeers() bool {
	for _, m := range c.node.Peers() {
		if c.node.Responsive(m.ID) {
			return true
		}
	}
	return false
}

// ClaimHandle records this member as the one tracking rec, provided the row
// still names the owner rec was read with (Task 20419; see
// executor.HandleClaimer). An agent's rows belong to the agent and are not
// claimed.
func (c *clusterHandleStore) ClaimHandle(rec executor.HandleRecord) (bool, error) {
	if strings.TrimSpace(rec.Driver) == executor.KindRemoteAgent {
		return true, nil
	}
	claimer, ok := c.inner.(interface {
		ClaimHandleMeta(handleID, key, expect, value string) (bool, error)
	})
	if !ok {
		return true, nil
	}
	expect := strings.TrimSpace(rec.Meta[handleMetaInstance])
	if expect == c.node.ID() {
		return true, nil
	}
	return claimer.ClaimHandleMeta(rec.HandleID, handleMetaInstance, expect, c.node.ID())
}

// handleOwner returns the member recorded as tracking handleID's workload,
// and whether the row exists.
func handleOwner(handleID string) (string, bool) {
	dir := controlPlaneDir()
	if strings.TrimSpace(handleID) == "" || dir == "" {
		return "", false
	}
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		return "", false
	}
	defer db.Close()
	row, err := db.GetExecutorHandle(handleID)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(statedb.UnmarshalHandleMeta(row.MetaJSON)[handleMetaInstance]), true
}

// DeleteHandle removes a row. Only rows ListHandles returned ever reach a
// driver, so a member can only delete what it owns or adopted.
func (c *clusterHandleStore) DeleteHandle(handleID string) error {
	return c.inner.DeleteHandle(handleID)
}

// The reports a run's device sent (executor.HandleReportStore, Task 57) are the
// agent's, like its rows, and are never hidden: whichever member the agent is
// connected to writes them, and the member that follows the run next reads what
// the last one was told.
var _ executor.HandleReportStore = (*clusterHandleStore)(nil)

// PutHandleReport records what a workload's device last said of its project.
func (c *clusterHandleStore) PutHandleReport(rep executor.HandleReport) error {
	if rs, ok := c.inner.(executor.HandleReportStore); ok {
		return rs.PutHandleReport(rep)
	}
	return nil
}

// HandleReportFor returns it, whichever member it was sent to.
func (c *clusterHandleStore) HandleReportFor(executorID, handleID string) (executor.HandleReport, bool, error) {
	if rs, ok := c.inner.(executor.HandleReportStore); ok {
		return rs.HandleReportFor(executorID, handleID)
	}
	return executor.HandleReport{}, false, nil
}

// DeleteHandleReport forgets it.
func (c *clusterHandleStore) DeleteHandleReport(executorID, handleID string) error {
	if rs, ok := c.inner.(executor.HandleReportStore); ok {
		return rs.DeleteHandleReport(executorID, handleID)
	}
	return nil
}

// clusterScopedHandleStore returns the member-scoped handle store for the
// control plane at dir, or nil — the reconcile package's default — for a
// standalone hub. Opened for the process's life, like the default store.
func clusterScopedHandleStore(dir string, node *hubcluster.Node) executor.HandleStore {
	if node == nil || strings.TrimSpace(dir) == "" {
		return nil
	}
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		fmt.Fprintf(os.Stderr, "ui: open handle store for the hub cluster: %v\n", err)
		return nil
	}
	store, err := executorstore.NewHandles(db)
	if err != nil {
		_ = db.Close()
		fmt.Fprintf(os.Stderr, "ui: open handle store for the hub cluster: %v\n", err)
		return nil
	}
	return scopeHandleStore(store, node)
}

// clusterSweepGate decides which executor sweeps this process runs. The
// startup sweep only while no other member serves; the periodic orphan sweep
// only on the leader. See reconcile.Options.SweepGate.
func clusterSweepGate(node *hubcluster.Node) func(periodic bool) bool {
	if node == nil {
		return nil
	}
	return func(periodic bool) bool {
		if periodic {
			return node.IsLeader()
		}
		return !node.HasPeers()
	}
}

// clusterProbeFilter decides which executors this process's supervisor
// probes: an edge agent (or a sub-executor of one) by the member holding its
// socket — or by the leader when nobody does, which is when it really is
// unreachable — and every other executor by the leader alone. See
// executor.WithProbeFilter.
func clusterProbeFilter(node *hubcluster.Node) func(executor.Executor) bool {
	if node == nil {
		return nil
	}
	return func(ex executor.Executor) bool {
		agent := ""
		if v, ok := ex.(interface{ ParentID() string }); ok {
			agent = strings.TrimSpace(v.ParentID())
		} else if ex.Kind() == executor.KindRemoteAgent {
			agent = ex.ID()
		}
		if agent == "" {
			return node.IsLeader()
		}
		o, found, err := node.Lookup(ownerAgent, agent)
		if err == nil && found && o.Alive {
			return o.Self
		}
		return node.IsLeader()
	}
}
