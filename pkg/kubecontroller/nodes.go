package kubecontroller

// nodes.go is what the controller knows of dedicated nodes (Task 20525): the
// Node objects it watches — only those labelled cloop.io/pool, read only —
// which of them are ready to take a runner, and the record of each node's
// life it reports to the hub over the pool's credential.
//
// The record is the hub's, so the hub can say which nodes belonged to which
// customer and for how long; the controller is the only one who sees them.
// It reports, per hub pool, every node labelled for it — created, when it
// first went Ready, its VM size, region, zone and cloud resource ID — and the
// nodes it saw deleted since its last report, when a node appears, becomes
// ready or goes, and again every nodeReportRefresh so the hub knows the
// nodes are still there. Each report lists all the pool's live nodes
// ("complete"), so a node that went while no controller watched is closed by
// the next one, as gone since it was last seen.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/executorpool"
)

// Node is the part of a core/v1 Node the controller reads.
type Node struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     NodeSpec   `json:"spec"`
	Status   NodeStatus `json:"status"`
}

// NodeSpec is the part of a NodeSpec the controller reads.
type NodeSpec struct {
	ProviderID    string `json:"providerID,omitempty"`
	Unschedulable bool   `json:"unschedulable,omitempty"`
}

// NodeStatus is the part of a NodeStatus the controller reads.
type NodeStatus struct {
	Conditions []NodeCondition `json:"conditions,omitempty"`
}

// NodeCondition is one of a node's conditions.
type NodeCondition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	LastTransitionTime string `json:"lastTransitionTime,omitempty"`
}

func (n *Node) meta() ObjectMeta { return n.Metadata }

// resNodes are the cluster's nodes.
var resNodes = resource{coreV1, "nodes"}

// Well-known node labels.
const (
	labelInstanceType     = "node.kubernetes.io/instance-type"
	labelInstanceTypeBeta = "beta.kubernetes.io/instance-type"
	labelRegion           = "topology.kubernetes.io/region"
	labelZone             = "topology.kubernetes.io/zone"
	labelAgentPool        = "kubernetes.azure.com/agentpool"
	labelAgentPoolShort   = "agentpool"
	azureProviderIDPrefix = "azure://"
)

// maxNodeReportPerRequest bounds one report: the hub takes no more.
var maxNodeReportPerRequest = executorpool.MaxReportedNodes

// Node reporting timing.
var (
	// nodeReportRefresh re-sends an unchanged report, so the hub knows the
	// nodes are still there.
	nodeReportRefresh = 10 * time.Minute
	// nodeReportRetry is how long after a failed report the next is tried.
	nodeReportRetry = 30 * time.Second
	// nodeReportUnsupportedFor is how long a hub that does not take node
	// reports is left alone before it is asked again.
	nodeReportUnsupportedFor = 10 * time.Minute
)

// nodeReady reports whether a node is Ready and schedulable, and since when
// it first was as far as its conditions say.
func nodeReady(n *Node) (bool, time.Time) {
	for _, c := range n.Status.Conditions {
		if c.Type == "Ready" {
			at := parseTime(c.LastTransitionTime, time.Time{})
			return c.Status == ConditionTrue && !n.Spec.Unschedulable && n.Metadata.DeletionTimestamp == "", at
		}
	}
	return false, time.Time{}
}

// nodeGroupOf is the node pool a node belongs to, by its cloud's label.
func nodeGroupOf(n *Node) string {
	if v := n.Metadata.Labels[labelAgentPool]; v != "" {
		return v
	}
	return n.Metadata.Labels[labelAgentPoolShort]
}

// resourceIDOf is the cloud's ID of a node's machine: an Azure provider ID
// without its scheme, which is the scale set instance's resource ID; any
// other provider ID as it is.
func resourceIDOf(n *Node) string {
	id := strings.TrimSpace(n.Spec.ProviderID)
	if rest, ok := strings.CutPrefix(id, azureProviderIDPrefix); ok {
		return rest
	}
	return id
}

// reportedNodeOf is a node as the hub is told it; deleted is when it went,
// zero while it is live.
func reportedNodeOf(n *Node, provisioner string, deleted time.Time) executorpool.ReportedNode {
	l := n.Metadata.Labels
	vm := l[labelInstanceType]
	if vm == "" {
		vm = l[labelInstanceTypeBeta]
	}
	out := executorpool.ReportedNode{UID: n.Metadata.UID, Name: n.Metadata.Name, Provisioner: provisioner,
		NodePool: nodeGroupOf(n), VMSize: vm, Region: l[labelRegion], Zone: l[labelZone], ResourceID: resourceIDOf(n),
		CreatedAt: parseTime(n.Metadata.CreationTimestamp, time.Time{}), DeletedAt: deleted}
	// The first time it went Ready: a node that is Ready now has been since
	// its condition's last transition; one that is not and was before keeps
	// what the hub recorded, which a report never moves.
	for _, c := range n.Status.Conditions {
		if c.Type == "Ready" && c.Status == ConditionTrue {
			out.ReadyAt = parseTime(c.LastTransitionTime, time.Time{})
		}
	}
	if !out.ReadyAt.IsZero() && out.ReadyAt.Before(out.CreatedAt) {
		out.ReadyAt = out.CreatedAt
	}
	return out
}

// poolNodes are the nodes labelled for hub pool poolID, by name.
func (c *Controller) poolNodes(poolID string) []*Node {
	if c.nodes == nil || poolID == "" {
		return nil
	}
	var out []*Node
	for _, n := range c.nodes.list() {
		if n.Metadata.Labels[NodeLabelPool] == poolID {
			out = append(out, n)
		}
	}
	return out
}

// enqueueNodePool queues the pool a dedicated node is labelled for.
func (c *Controller) enqueueNodePool(old, cur *Node) {
	n := cur
	if n == nil {
		n = old
		if n != nil && c.servesHubPool(n.Metadata.Labels[NodeLabelPool]) {
			// Only the pools this controller reports for: another
			// namespace's controller reports its own.
			c.nodeLife.noteDeleted(n, c.provisionerName(), c.now())
		}
	}
	if n == nil {
		return
	}
	poolID := n.Metadata.Labels[NodeLabelPool]
	if old != nil && cur != nil && old.Metadata.Labels[NodeLabelPool] != poolID {
		// Relabelled away from a pool: that pool lost a node.
		c.enqueueHubPool(old.Metadata.Labels[NodeLabelPool])
	}
	c.enqueueHubPool(poolID)
}

// servesHubPool reports whether an ExecutorPool this controller serves is
// for hub pool poolID.
func (c *Controller) servesHubPool(poolID string) bool {
	if poolID == "" {
		return false
	}
	for _, p := range c.pools.list() {
		if p.Status.PoolID == poolID {
			return true
		}
	}
	return false
}

// enqueueHubPool queues the ExecutorPools serving hub pool poolID.
func (c *Controller) enqueueHubPool(poolID string) {
	if poolID == "" {
		return
	}
	for _, p := range c.pools.list() {
		if p.Status.PoolID == poolID {
			c.enqueue(p.Key())
		}
	}
}

// provisionerName is the node provisioner's name, "" for none.
func (c *Controller) provisionerName() string {
	if c.opts.NodeProvisioner == nil {
		return ""
	}
	return c.opts.NodeProvisioner.Name()
}

// nodeLifecycle remembers, per hub pool, the nodes seen deleted and not yet
// reported, and what was last reported.
type nodeLifecycle struct {
	mu sync.Mutex
	// gone are the nodes the controller saw deleted, by pool and UID.
	gone map[string]map[string]executorpool.ReportedNode
	// sent is the fingerprint of the last report each pool's hub accepted,
	// and when; failed when the last one failed.
	sent map[string]nodeReportState
}

type nodeReportState struct {
	fingerprint string
	at          time.Time
	retryAt     time.Time
	unsupported bool
}

func newNodeLifecycle() *nodeLifecycle {
	return &nodeLifecycle{gone: map[string]map[string]executorpool.ReportedNode{}, sent: map[string]nodeReportState{}}
}

// maxPendingDeletions bounds the deletions kept per pool until a report
// takes them; pendingDeletionMaxAge how long one is kept at all. A hub that
// never takes them does not make a replica keep them for ever.
const (
	maxPendingDeletions   = executorpool.MaxReportedNodes
	pendingDeletionMaxAge = 24 * time.Hour
)

// goneRecord is a node as the hub is told it went: when its deletion was
// asked for, as far as its object says, else now.
func goneRecord(n *Node, provisioner string, now time.Time) executorpool.ReportedNode {
	deleted := now.UTC()
	if t := parseTime(n.Metadata.DeletionTimestamp, time.Time{}); !t.IsZero() && t.Before(deleted) {
		deleted = t.UTC()
	}
	rec := reportedNodeOf(n, provisioner, deleted)
	if rec.CreatedAt.IsZero() || rec.DeletedAt.Before(rec.CreatedAt) {
		rec.DeletedAt = now.UTC()
	}
	return rec
}

// noteDeleted records a dedicated node's deletion, to report.
func (l *nodeLifecycle) noteDeleted(n *Node, provisioner string, now time.Time) {
	poolID := n.Metadata.Labels[NodeLabelPool]
	if poolID == "" || n.Metadata.UID == "" {
		return
	}
	rec := goneRecord(n, provisioner, now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.gone[poolID] == nil {
		l.gone[poolID] = map[string]executorpool.ReportedNode{}
	}
	if len(l.gone[poolID]) >= maxPendingDeletions {
		return
	}
	l.gone[poolID][n.Metadata.UID] = rec
}

// pending returns the nodes of poolID seen deleted and not reported, but for
// one whose UID is live again (a node relabelled away and back), which is
// dropped, and one older than pendingDeletionMaxAge.
func (l *nodeLifecycle) pending(poolID string, live map[string]bool, now time.Time) []executorpool.ReportedNode {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]executorpool.ReportedNode, 0, len(l.gone[poolID]))
	for uid, n := range l.gone[poolID] {
		if live[uid] || now.Sub(n.DeletedAt) > pendingDeletionMaxAge {
			delete(l.gone[poolID], uid)
			continue
		}
		out = append(out, n)
	}
	return out
}

// reported drops the deletions a report carried.
func (l *nodeLifecycle) reported(poolID string, nodes []executorpool.ReportedNode, st nodeReportState) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, n := range nodes {
		if !n.DeletedAt.IsZero() {
			delete(l.gone[poolID], n.UID)
		}
	}
	l.sent[poolID] = st
}

func (l *nodeLifecycle) state(poolID string) (nodeReportState, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.sent[poolID]
	return st, ok
}

func (l *nodeLifecycle) setState(poolID string, st nodeReportState) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sent[poolID] = st
}

// reset forgets what was reported, for a new leader term: another leader may
// have reported since. Deletions not reported yet are kept.
func (l *nodeLifecycle) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sent = map[string]nodeReportState{}
}

// reportNodes tells the hub about hub pool poolID's nodes when something
// changed since the last report the hub took, or when it is due again, and
// returns when to look again. always reports even a pool with no nodes now:
// one that keeps dedicated nodes, whose record the hub may hold open.
func (c *Controller) reportNodes(ctx context.Context, f *feed, poolID string, always bool, now time.Time) time.Duration {
	if c.nodes == nil || poolID == "" {
		return 0
	}
	if !c.nodes.HasSynced() {
		// An empty cache is no report: a complete one would close every live
		// node of the pool on the hub.
		return nodeReportRetry
	}
	prov := c.provisionerName()
	live := c.poolNodes(poolID)
	nodes := make([]executorpool.ReportedNode, 0, len(live))
	liveUIDs := map[string]bool{}
	for _, n := range live {
		switch {
		case n.Metadata.UID == "":
		case n.Metadata.DeletionTimestamp != "":
			// Going: gone since its deletion was asked for, which a report
			// that left it out would only guess.
			nodes = append(nodes, goneRecord(n, prov, now))
		default:
			liveUIDs[n.Metadata.UID] = true
			nodes = append(nodes, reportedNodeOf(n, prov, time.Time{}))
		}
	}
	nodes = append(nodes, c.nodeLife.pending(poolID, liveUIDs, now)...)
	prev, sentBefore := c.nodeLife.state(poolID)
	if len(nodes) == 0 && !always && !sentBefore {
		return 0
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].UID < nodes[j].UID })
	// A report that had to leave nodes out does not say it lists them all,
	// or the hub would close the ones it left out.
	complete := true
	if len(nodes) > maxNodeReportPerRequest {
		nodes, complete = nodes[:maxNodeReportPerRequest], false
	}
	fp := nodesFingerprint(nodes)
	switch {
	case now.Before(prev.retryAt):
		return prev.retryAt.Sub(now)
	case fp == prev.fingerprint && now.Sub(prev.at) < nodeReportRefresh:
		return nodeReportRefresh - now.Sub(prev.at)
	}
	err := f.client.ReportNodes(ctx, executorpool.NodeReport{Nodes: nodes, Complete: complete})
	var he *HubError
	switch {
	case err == nil:
		c.nodeLife.reported(poolID, nodes, nodeReportState{fingerprint: fp, at: now})
		return nodeReportRefresh
	case errors.As(err, &he) && he.Status == http.StatusNotFound:
		if !prev.unsupported {
			c.logf("the hub at %s does not record dedicated nodes (it is older than this controller); their lifecycle "+
				"is not reported until it is upgraded", f.cfg.URL)
		}
		c.nodeLife.setState(poolID, nodeReportState{fingerprint: prev.fingerprint, at: prev.at,
			retryAt: now.Add(nodeReportUnsupportedFor), unsupported: true})
		return nodeReportUnsupportedFor
	default:
		c.logf("report the dedicated nodes of hub pool %s: %v", poolID, err)
		c.nodeLife.setState(poolID, nodeReportState{fingerprint: prev.fingerprint, at: prev.at,
			retryAt: now.Add(nodeReportRetry)})
		return nodeReportRetry
	}
}

// nodesFingerprint condenses a report, so an unchanged one is not sent again
// before it is due.
func nodesFingerprint(nodes []executorpool.ReportedNode) string {
	b, _ := json.Marshal(nodes)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// nodeCounts counts a pool's labelled nodes and the ready ones.
func nodeCounts(nodes []*Node) (all, ready int) {
	for _, n := range nodes {
		if n.Metadata.DeletionTimestamp != "" {
			continue
		}
		all++
		if ok, _ := nodeReady(n); ok {
			ready++
		}
	}
	return all, ready
}

// describeNodes names a few nodes for a message.
func describeNodes(names []string) string {
	sort.Strings(names)
	if len(names) > 5 {
		return strings.Join(names[:5], ", ") + fmt.Sprintf(" and %d more", len(names)-5)
	}
	return strings.Join(names, ", ")
}
