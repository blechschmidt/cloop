package kubecontroller

// dedicated.go is a pass's dedicated-node step (Task 20525): whether the
// pool's runners go on nodes of its own, how many runners those nodes have
// room for, and the node group behind them — grown with the pool's demand,
// shrunk back to minNodes after its nodes have idled, replaced when what it
// is cannot change in place, and deleted when the pool no longer asks for it,
// its ExecutorPool goes, or the hub revokes the pool.
//
// The order is the point. Nodes come first and runners after: a pass starts
// no more runners than the pool's usable nodes have room for, and asks the
// provisioner for the nodes the demand wants, so a run waits for its node and
// then for its runner — never a runner Pod for a node that may take longer to
// come than the runner's token lasts. A node is removed only once no runner
// of the pool has stood on it for the node scale-down delay, never in a pass
// that starts runners or while one waits to be placed, and new runners are
// kept off a node being removed; a busy runner's node is never removed.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/executorpool"
)

// Dedicated-node timing.
var (
	// nodeGroupPoll re-checks a node group the cloud is still working on.
	nodeGroupPoll = 30 * time.Second
	// orphanNodeGroupGrace is how long a node group no ExecutorPool asks for
	// is left before the sweep deletes it: an object deleted and created
	// again by an upgrade finds its nodes where it left them.
	orphanNodeGroupGrace = 10 * time.Minute
	// ownershipFresh is how long a node group's ownership, once confirmed,
	// lets its nodes take runners while the cloud cannot be asked.
	ownershipFresh = 10 * time.Minute
	// removingFor is how long a node the provisioner was asked to remove is
	// kept from new runners, if it is still there.
	removingFor = 20 * time.Minute
	// unschedulableAfter is how long a runner Pod may wait for a node before
	// the pool says its nodes cannot take it.
	unschedulableAfter = time.Minute
)

// What the hub names a pool, its customer and itself with: anything else is
// not a hub's answer, and goes into no label, taint or tag.
var (
	hubPoolIDFormat   = regexp.MustCompile(`^pool-[a-z0-9]{16}$`)
	hubCustomerFormat = regexp.MustCompile(`^cus_[0-9a-f]{24}$`)
	hubIDFormat       = regexp.MustCompile(`^hub-[0-9a-f]{16}$`)
)

// nodePlan is what a pass decided about dedicated nodes.
type nodePlan struct {
	place placement
	// capacity bounds the runners the pass may start; -1 is no bound.
	capacity int
	// block starts no runner this pass.
	block bool
}

// nodeIdle is what this replica remembers of dedicated nodes, in memory: a
// new leader starts again, which only ever delays a removal or a start.
type nodeIdle struct {
	mu sync.Mutex
	// since is when each node (by UID) was first seen holding no runner.
	since map[string]time.Time
	// orphans is since when each node group has had no ExecutorPool asking
	// for it.
	orphans map[string]time.Time
	// removing are the nodes (by name) the provisioner was asked to remove,
	// and when.
	removing map[string]time.Time
	// confirmed is when each node group's ownership was last confirmed.
	confirmed map[string]time.Time
}

func newNodeIdle() *nodeIdle {
	return &nodeIdle{since: map[string]time.Time{}, orphans: map[string]time.Time{}, removing: map[string]time.Time{},
		confirmed: map[string]time.Time{}}
}

func (n *nodeIdle) emptySince(uid string, now time.Time) time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	if t, ok := n.since[uid]; ok {
		return t
	}
	n.since[uid] = now
	return now
}

func (n *nodeIdle) occupied(uid string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.since, uid)
}

func (n *nodeIdle) orphanSince(name string, now time.Time) time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	if t, ok := n.orphans[name]; ok {
		return t
	}
	n.orphans[name] = now
	return now
}

func (n *nodeIdle) claimed(name string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.orphans, name)
}

// markRemoving records nodes the provisioner was asked to remove.
func (n *nodeIdle) markRemoving(names []string, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, name := range names {
		n.removing[name] = now
	}
}

// beingRemoved returns, of the names given, those being removed, forgetting
// what is past removingFor or no longer there.
func (n *nodeIdle) beingRemoved(present map[string]bool, now time.Time) map[string]bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := map[string]bool{}
	for name, at := range n.removing {
		if now.Sub(at) > removingFor {
			delete(n.removing, name)
			continue
		}
		if present[name] {
			out[name] = true
		}
	}
	return out
}

// forgetRemoved drops the nodes no longer in the cluster at all.
func (n *nodeIdle) forgetRemoved(exists func(string) bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for name := range n.removing {
		if !exists(name) {
			delete(n.removing, name)
		}
	}
}

func (n *nodeIdle) confirm(group string, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.confirmed[group] = now
}

func (n *nodeIdle) confirmedRecently(group string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	t, ok := n.confirmed[group]
	return ok && now.Sub(t) <= ownershipFresh
}

func (n *nodeIdle) reset() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.since = map[string]time.Time{}
	n.orphans = map[string]time.Time{}
	n.removing = map[string]time.Time{}
	n.confirmed = map[string]time.Time{}
}

// liveOnNodes splits a pool's live runners by the nodes they stand on: the
// runners on each node, and how many are not on a node yet.
func liveOnNodes(live []*runnerView) (onNode map[string][]*runnerView, unscheduled int) {
	onNode = map[string][]*runnerView{}
	for _, v := range live {
		if name := v.pod.Spec.NodeName; name != "" {
			onNode[name] = append(onNode[name], v)
		} else {
			unscheduled++
		}
	}
	return onNode, unscheduled
}

// dedicatedRunners counts the live runners placed on the hub pool's nodes,
// and the ones this leader created that the cache does not show yet — every
// runner that holds, or will hold, a place on a dedicated node.
func dedicatedRunners(live []*runnerView, created map[string]bool, poolID string) int {
	n := len(created)
	for _, v := range live {
		if v.pod.Spec.NodeSelector[NodeLabelPool] == poolID {
			n++
		}
	}
	return n
}

// usableNodes are the pool's nodes a runner of it can be placed on: labelled
// as the placement selects — its pool, its customer, and every label of the
// template's own nodeSelector — Ready, schedulable, and not being removed.
func usableNodes(nodes []*Node, p placement, selector map[string]string, removing map[string]bool) []*Node {
	want := p.nodeLabels()
	for k, v := range selector {
		want[k] = v
	}
	var out []*Node
	for _, n := range nodes {
		if ok, _ := nodeReady(n); !ok || removing[n.Metadata.Name] {
			continue
		}
		match := true
		for k, v := range want {
			if n.Metadata.Labels[k] != v {
				match = false
				break
			}
		}
		if match {
			out = append(out, n)
		}
	}
	return out
}

// unschedulableRunner is the scheduler's word on a runner Pod of the pool
// that has waited for a node longer than unschedulableAfter, "" for none.
func unschedulableRunner(live []*runnerView, poolID string, now time.Time) string {
	for _, v := range live {
		if v.pod.Spec.NodeName != "" || v.pod.Spec.NodeSelector[NodeLabelPool] != poolID {
			continue
		}
		for _, c := range v.pod.Status.Conditions {
			if c.Type == "PodScheduled" && c.Status == ConditionFalse && c.Reason == "Unschedulable" &&
				now.Sub(parseTime(c.LastTransitionTime, now)) >= unschedulableAfter {
				return fmt.Sprintf("runner Pod %s cannot be placed on the pool's nodes: %s", v.pod.Metadata.Name,
					trimMessage(c.Message))
			}
		}
	}
	return ""
}

// ownerProblem says why the hub's word on a pool cannot label nodes, "" when
// it can.
func ownerProblem(snap *executorpool.Snapshot) string {
	switch {
	case !hubPoolIDFormat.MatchString(snap.PoolID):
		return fmt.Sprintf("the hub named its pool %q, which is not a hub pool's ID", snap.PoolID)
	case snap.Owner.Customer != "" && !hubCustomerFormat.MatchString(snap.Owner.Customer):
		return fmt.Sprintf("the hub named the pool's customer %q, which is not a customer's ID", snap.Owner.Customer)
	case !hubIDFormat.MatchString(snap.Owner.Hub):
		return fmt.Sprintf("the hub named itself %q, which is not a hub's ID", snap.Owner.Hub)
	}
	return ""
}

// planNodes is the pass's dedicated-node step. desired is the runners the
// demand wants, wantStarts whether the pass means to start any; live and
// created are the pool's runners.
func (c *Controller) planNodes(ctx context.Context, pool *ExecutorPool, f *feed, snap *executorpool.Snapshot, fresh bool,
	desired int, wantStarts bool, live []*runnerView, created map[string]bool, st *passState, now time.Time,
	res *result) nodePlan {
	out := nodePlan{capacity: -1}
	prov := c.opts.NodeProvisioner
	dn := pool.Spec.DedicatedNodes
	if dn == nil {
		// On no pool's dedicated nodes. A node group kept for the pool before
		// goes once none of its runners stand on it.
		if prov != nil && fresh && pool.Status.Nodes != nil && pool.Status.PoolID != "" {
			if c.retireNodeGroup(ctx, pool, pool.Status.PoolID, live, created, "the pool no longer asks for dedicated nodes", res) {
				st.nodes = nil
			}
		} else if prov == nil {
			st.nodes = nil
		}
		return out
	}
	out.block = true
	switch {
	case prov == nil:
		st.degrade(ReasonNodeProvisionerMissing, "the pool asks for dedicated nodes, and this controller has no node "+
			"provisioner: start it with --node-provisioner aks or static; no runner is started until it has one")
		return out
	case !fresh || snap == nil:
		return out
	case c.nodes == nil || !c.nodes.HasSynced():
		st.degrade(ReasonNodePoolUnavailable, "the controller cannot read the cluster's nodes yet: it needs list and "+
			"watch on nodes, which `cloop executor controller rbac` prints and the chart grants with a provisioner set")
		return out
	case snap.Owner == nil:
		st.degrade(ReasonHubTooOld, fmt.Sprintf("the hub at %s does not say whose its pools are; it is older than this "+
			"controller, which gives no pool dedicated nodes until the hub is upgraded", pool.Spec.HubURL))
		return out
	}
	if msg := ownerProblem(snap); msg != "" {
		st.degrade(ReasonOwnerUnrecognized, msg+"; no dedicated node is labelled, tagged or used with it")
		c.events.record(ctx, pool, EventWarning, ReasonOwnerUnrecognized, msg)
		return out
	}
	customer := snap.Owner.Customer
	st.customer = customer
	if pool.Spec.Customer != "" && pool.Spec.Customer != customer {
		hubSays := customer
		if hubSays == "" {
			hubSays = "no customer"
		}
		msg := fmt.Sprintf("spec.customer says %s, and the hub says its pool %s belongs to %s: runners and nodes are "+
			"placed by the hub's word, and this pool starts nothing until the two agree", pool.Spec.Customer,
			snap.Name, hubSays)
		st.degrade(ReasonCustomerMismatch, msg)
		c.events.record(ctx, pool, EventWarning, ReasonCustomerMismatch, msg)
		// Nothing starts on the pool's nodes meanwhile: the idle ones go.
		c.shrinkIdle(ctx, pool, snap.PoolID, live, res, now)
		return out
	}

	nodes := c.poolNodes(snap.PoolID)
	present := map[string]bool{}
	for _, n := range nodes {
		present[n.Metadata.Name] = true
	}
	c.nodeIdle.forgetRemoved(func(name string) bool { return c.nodeExists(name) })
	removing := c.nodeIdle.beingRemoved(present, now)
	place := placement{dedicated: true, poolID: snap.PoolID, customer: customer, onePerNode: dn.RunnersPerNode == 1}
	for name := range removing {
		place.exclude = append(place.exclude, name)
	}
	sort.Strings(place.exclude)
	group := NodeGroup{Name: nodeGroupName(snap.PoolID), PoolID: snap.PoolID, Customer: customer, Hub: snap.Owner.Hub,
		Namespace: pool.Metadata.Namespace, ExecutorPool: pool.Metadata.Name, VMSize: dn.VMSize,
		Zones: dn.Zones, Count: dn.NodesFor(desired)}
	// A held customer (Task 20527) is refused any scale-up: the group is
	// asked for no node — Ensure never shrinks one, so what stands stays
	// until it idles — and its floor is nothing, so idle nodes go below
	// minNodes too. Each would bill the customer for capacity it may not use.
	held := snap.Hold != nil
	shrinkSpec := dn
	if held {
		group.Count = 0
		cp := *dn
		cp.MinNodes = 0
		shrinkSpec = &cp
	}
	all, _ := nodeCounts(nodes)
	usable := usableNodes(nodes, place, pool.Spec.Template.NodeSelector, removing)
	status := &NodesStatus{Provisioner: prov.Name(), Desired: group.Count, Nodes: all, Ready: len(usable)}
	if prov.Scales() {
		status.NodePool = group.Name
	}
	st.nodes = status
	if prov.Scales() && dn.VMSize == "" {
		st.degrade(ReasonNodePoolUnavailable, fmt.Sprintf("dedicatedNodes.vmSize is required: the %s node provisioner "+
			"creates the pool's nodes with it", prov.Name()))
		return out
	}

	gs, err := prov.Ensure(ctx, group)
	if !errors.Is(err, errNotOurs) && gs.Exists && (ownedBy(gs.Tags, group) || !prov.Scales()) {
		// Read, and ours: whatever else failed, whose its nodes are is known.
		c.nodeIdle.confirm(group.Name, now)
	}
	switch {
	case errors.Is(err, errNotOurs):
		msg := fmt.Sprintf("node pool %s exists and its tags say it is not this ExecutorPool's; the controller never "+
			"changes a node pool it did not make: %v", group.Name, err)
		st.degrade(ReasonNodePoolNotOurs, msg)
		c.events.record(ctx, pool, EventWarning, ReasonNodePoolNotOurs, msg)
		return out
	case err != nil:
		msg := fmt.Sprintf("the %s node provisioner could not bring node pool %s to %d node(s): %v", prov.Name(),
			group.Name, group.Count, err)
		st.degrade(ReasonNodePoolUnavailable, msg)
		c.events.record(ctx, pool, EventWarning, ReasonNodePoolUnavailable, msg)
		res.sooner(nodeGroupPoll)
		if !c.nodeIdle.confirmedRecently(group.Name, now) {
			// Whose the nodes labelled for this pool are could not be
			// confirmed: none of them takes a runner.
			return out
		}
	case gs.Mismatch != "":
		status.ProvisioningState = gs.ProvisioningState
		c.replaceNodeGroup(ctx, pool, f, group, gs, nodes, live, created, st, res)
		return out
	default:
		status.ProvisioningState = gs.ProvisioningState
		if gs.Busy {
			res.sooner(nodeGroupPoll)
		}
	}
	if len(usable) == 0 {
		// Ready nodes of the pool that stay, none of which a runner selects:
		// labelled for the pool, and not as its runners ask.
		mislabelled := 0
		for _, n := range nodes {
			if ok, _ := nodeReady(n); ok && !removing[n.Metadata.Name] {
				mislabelled++
			}
		}
		switch {
		case mislabelled > 0:
			selects := place.nodeLabels()
			for k, v := range pool.Spec.Template.NodeSelector {
				selects[k] = v
			}
			st.degrade(ReasonNoDedicatedNodes, fmt.Sprintf("%d Ready node(s) are labelled %s=%s, and none carries every "+
				"label the pool's runners select (%s): no runner can be placed", mislabelled, NodeLabelPool, snap.PoolID,
				describeLabels(selects)))
		case !prov.Scales():
			st.degrade(ReasonNoDedicatedNodes, fmt.Sprintf("no Ready node is labelled %s for the pool: label and taint "+
				"the pool's nodes (%s) for its runners to start", describeLabels(place.nodeLabels()), describeTaints(group)))
		}
	}
	if msg := unschedulableRunner(live, snap.PoolID, now); msg != "" {
		st.degrade(ReasonRunnersUnschedulable, msg)
	}
	out.place, out.block = place, false
	used := dedicatedRunners(live, created, snap.PoolID)
	out.capacity = max(0, len(usable)*max(1, dn.RunnersPerNode)-used)
	if prov.Scales() && !wantStarts && len(created) == 0 {
		c.shrinkNodes(ctx, pool, group, gs, nodes, live, shrinkSpec, res, now)
	}
	if held {
		// Nothing starts on them meanwhile.
		out.capacity = 0
	}
	return out
}

// nodeExists reports whether the cache holds a node of that name.
func (c *Controller) nodeExists(name string) bool {
	if c.nodes == nil {
		return false
	}
	_, ok := c.nodes.get("/" + name)
	return ok
}

// describeLabels renders labels as k=v, sorted.
func describeLabels(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := ""
	for i, k := range keys {
		if i > 0 {
			out += ","
		}
		out += k + "=" + m[k]
	}
	return out
}

// describeTaints is the taints an operator puts on a static pool's nodes.
func describeTaints(g NodeGroup) string {
	return "NoSchedule taints " + fmt.Sprint(g.Taints())
}

// shrinkNodes removes nodes that have held no runner of the pool for the
// node scale-down delay, down to what the demand wants and never below
// minNodes, while no runner waits to be placed. The caller makes sure the
// pass starts no runner.
func (c *Controller) shrinkNodes(ctx context.Context, pool *ExecutorPool, g NodeGroup, gs NodeGroupState, nodes []*Node,
	live []*runnerView, dn *DedicatedNodes, res *result, now time.Time) {
	onNode, unscheduled := liveOnNodes(live)
	floor := max(dn.MinNodes, g.Count)
	delay := dn.ScaleDownDelayDuration()
	present := map[string]bool{}
	for _, n := range nodes {
		present[n.Metadata.Name] = true
	}
	removing := c.nodeIdle.beingRemoved(present, now)
	var idle []*Node
	// The nodes that stay: what counts against the floor. A node already
	// being removed, or deleted, is not one of them.
	stable := 0
	for _, n := range nodes {
		if removing[n.Metadata.Name] || n.Metadata.DeletionTimestamp != "" {
			continue
		}
		stable++
		if len(onNode[n.Metadata.Name]) > 0 {
			c.nodeIdle.occupied(n.Metadata.UID)
			continue
		}
		since := c.nodeIdle.emptySince(n.Metadata.UID, now)
		if wait := since.Add(delay).Sub(now); wait > 0 {
			res.sooner(wait)
			continue
		}
		idle = append(idle, n)
	}
	excess := stable - floor
	if excess <= 0 || len(idle) == 0 || gs.Busy || unscheduled > 0 {
		// A runner waiting for a node may be about to land on an idle one.
		return
	}
	// The newest go first: the oldest have the warmest image caches.
	sort.Slice(idle, func(i, j int) bool {
		return idle[i].Metadata.CreationTimestamp > idle[j].Metadata.CreationTimestamp
	})
	if len(idle) > excess {
		idle = idle[:excess]
	}
	names := make([]string, 0, len(idle))
	for _, n := range idle {
		names = append(names, n.Metadata.Name)
	}
	// Marked first: from now on no new runner is placed there, whatever
	// the cloud makes of the request.
	c.nodeIdle.markRemoving(names, now)
	if err := c.opts.NodeProvisioner.Shrink(ctx, g, names); err != nil {
		c.events.record(ctx, pool, EventWarning, ReasonNodePoolUnavailable, fmt.Sprintf(
			"could not remove idle node(s) %s from node pool %s: %v", describeNodes(names), g.Name, err))
		res.sooner(nodeGroupPoll)
		return
	}
	for _, n := range idle {
		c.nodeIdle.occupied(n.Metadata.UID)
	}
	c.events.record(ctx, pool, EventNormal, ReasonNodesScaledDown, fmt.Sprintf(
		"removing %d node(s) from node pool %s that held no runner for %s: %s", len(names), g.Name, delay,
		describeNodes(names)))
	res.sooner(nodeGroupPoll)
}

// replaceNodeGroup takes down a node group that cannot become what the pool
// asks in place — another VM size, other zones, another customer — once no
// runner of the pool stands on it or waits to: idle runners there are
// retired at once, busy ones finish first. The next pass creates it anew.
func (c *Controller) replaceNodeGroup(ctx context.Context, pool *ExecutorPool, f *feed, g NodeGroup, gs NodeGroupState,
	nodes []*Node, live []*runnerView, created map[string]bool, st *passState, res *result) {
	onNode, _ := liveOnNodes(live)
	var idleIDs []string
	waiting := 0
	for _, n := range nodes {
		for _, v := range onNode[n.Metadata.Name] {
			if classify(v) == runnerIdle && v.enrollmentID != "" {
				idleIDs = append(idleIDs, v.enrollmentID)
			} else {
				waiting++
			}
		}
	}
	// A runner of the old placement not on a node yet would land there.
	for _, v := range live {
		if v.pod.Spec.NodeName == "" && v.pod.Spec.NodeSelector[NodeLabelPool] == g.PoolID {
			if classify(v) == runnerIdle && v.enrollmentID != "" {
				idleIDs = append(idleIDs, v.enrollmentID)
			} else {
				waiting++
			}
		}
	}
	if len(idleIDs) > 0 {
		if _, err := f.client.Retire(ctx, idleIDs); err != nil {
			c.logf("retire idle runners on node pool %s, which is being replaced: %v", g.Name, err)
		}
	}
	msg := fmt.Sprintf("node pool %s cannot become what the pool asks in place (%s); it is replaced once no runner "+
		"stands on it", g.Name, gs.Mismatch)
	if waiting > 0 || len(idleIDs) > 0 || len(created) > 0 || gs.Busy {
		st.degrade(ReasonNodePoolReplacing, fmt.Sprintf("%s: waiting for %d runner(s) to leave it", msg, waiting+len(idleIDs)))
		c.events.record(ctx, pool, EventNormal, ReasonNodePoolReplacing, msg)
		res.sooner(nodeGroupPoll)
		return
	}
	if err := c.opts.NodeProvisioner.Delete(ctx, g); err != nil {
		st.degrade(ReasonNodePoolUnavailable, fmt.Sprintf("%s, and deleting it failed: %v", msg, err))
		res.sooner(nodeGroupPoll)
		return
	}
	c.events.record(ctx, pool, EventNormal, ReasonNodePoolDeleted, msg+": deleted it; it is created again as asked")
	st.degrade(ReasonNodePoolReplacing, msg+": deleting it")
	res.sooner(nodeGroupPoll)
}

// retireNodeGroup deletes the node group kept for hub pool poolID once none
// of the pool's runners stands on a dedicated node, and reports whether it
// is gone.
func (c *Controller) retireNodeGroup(ctx context.Context, pool *ExecutorPool, poolID string, live []*runnerView,
	created map[string]bool, why string, res *result) bool {
	prov := c.opts.NodeProvisioner
	if prov == nil || !prov.Scales() {
		return true
	}
	if n := dedicatedRunners(live, nil, poolID); n > 0 || len(created) > 0 {
		res.sooner(nodeGroupPoll)
		return false
	}
	g := NodeGroup{Name: nodeGroupName(poolID), PoolID: poolID, Namespace: pool.Metadata.Namespace,
		ExecutorPool: pool.Metadata.Name}
	if err := prov.Delete(ctx, g); err != nil {
		c.events.record(ctx, pool, EventWarning, ReasonNodePoolUnavailable, fmt.Sprintf(
			"could not delete node pool %s (%s): %v", g.Name, why, err))
		res.sooner(nodeGroupPoll)
		return false
	}
	c.events.record(ctx, pool, EventNormal, ReasonNodePoolDeleted, fmt.Sprintf("deleted node pool %s: %s", g.Name, why))
	return true
}

// shrinkInvalid is shrinkIdle for an Invalid pool, on the hub pool its
// status last named.
func (c *Controller) shrinkInvalid(ctx context.Context, pool *ExecutorPool, live []*runnerView, res *result, now time.Time) {
	if pool.Status.Nodes == nil {
		return
	}
	c.shrinkIdle(ctx, pool, pool.Status.PoolID, live, res, now)
}

// shrinkIdle removes, from the node group of hub pool poolID, the nodes that
// have held no runner for the pool's node scale-down delay (the default when
// it has none), down to none: nothing will be started on them while the pool
// is Invalid or contradicts the hub, and they cost money meanwhile.
func (c *Controller) shrinkIdle(ctx context.Context, pool *ExecutorPool, poolID string, live []*runnerView, res *result, now time.Time) {
	prov := c.opts.NodeProvisioner
	if prov == nil || !prov.Scales() || poolID == "" || c.nodes == nil || !c.nodes.HasSynced() {
		return
	}
	g := NodeGroup{Name: nodeGroupName(poolID), PoolID: poolID, Namespace: pool.Metadata.Namespace,
		ExecutorPool: pool.Metadata.Name}
	delay := DefaultNodeScaleDownDelay
	if d := pool.Spec.DedicatedNodes; d != nil && validDuration(d.ScaleDownDelay) {
		delay = d.ScaleDownDelay
	}
	c.shrinkNodes(ctx, pool, g, NodeGroupState{}, c.poolNodes(poolID), live, &DedicatedNodes{ScaleDownDelay: delay}, res, now)
}

// validDuration reports whether s is a duration between 0s and 24h.
func validDuration(s string) bool {
	d, err := time.ParseDuration(s)
	return err == nil && d >= 0 && d <= maxScaleDownDelay
}

// tearDownRevoked deletes a revoked pool's node group at once: the hub
// retired its runners and revoked their credentials with it, and nothing of
// the pool runs on those nodes again.
func (c *Controller) tearDownRevoked(ctx context.Context, pool *ExecutorPool, st *passState, res *result) {
	prov := c.opts.NodeProvisioner
	poolID := pool.Status.PoolID
	if prov == nil || poolID == "" || pool.Status.Nodes == nil {
		// No node group was kept, or it was deleted already.
		return
	}
	msg := fmt.Sprintf("the hub revoked pool %s; its runners were retired with it", poolID)
	if !prov.Scales() {
		st.nodes = nil
		return
	}
	g := NodeGroup{Name: nodeGroupName(poolID), PoolID: poolID, Namespace: pool.Metadata.Namespace,
		ExecutorPool: pool.Metadata.Name}
	if err := prov.Delete(ctx, g); err != nil {
		c.events.record(ctx, pool, EventWarning, ReasonNodePoolUnavailable, fmt.Sprintf(
			"%s, and its node pool %s could not be deleted: %v", msg, g.Name, err))
		res.sooner(nodeGroupPoll)
		return
	}
	c.events.record(ctx, pool, EventNormal, ReasonNodePoolDeleted, fmt.Sprintf("%s: deleted its node pool %s",
		msg, g.Name))
	st.nodes = nil
}

// sweepNodeGroups deletes the node groups this controller's namespace keeps
// that no ExecutorPool asks for any more — its object deleted, no longer
// asking for dedicated nodes, or serving another hub pool now — once they
// have been so for orphanNodeGroupGrace and no runner Pod in the namespace is
// placed for their pool: a run on one is never taken down by the sweep.
func (c *Controller) sweepNodeGroups(ctx context.Context) {
	prov := c.opts.NodeProvisioner
	if prov == nil || !prov.Scales() {
		return
	}
	groups, err := prov.List(ctx, c.opts.Namespace)
	if err != nil {
		c.logf("sweep: list the node pools: %v", err)
		return
	}
	now := c.now()
	placedFor := map[string]bool{}
	for _, p := range c.pods.list() {
		if p.Metadata.DeletionTimestamp == "" && p.Status.Phase != PodSucceeded && p.Status.Phase != PodFailed {
			if id := p.Spec.NodeSelector[NodeLabelPool]; id != "" {
				placedFor[p.Metadata.Namespace+"/"+id] = true
			}
		}
	}
	for _, gs := range groups {
		ns, name, poolID := gs.Tags[TagNamespace], gs.Tags[TagExecutorPool], gs.Tags[TagPool]
		if ns == "" || name == "" || poolID == "" || (c.opts.Namespace != "" && ns != c.opts.Namespace) {
			continue
		}
		if p, ok := c.pools.get(ns + "/" + name); ok && p.Metadata.DeletionTimestamp == "" && p.Spec.DedicatedNodes != nil &&
			(p.Status.PoolID == "" || p.Status.PoolID == poolID) {
			c.nodeIdle.claimed(gs.Name)
			continue
		}
		if placedFor[ns+"/"+poolID] {
			// A runner is placed for the pool: retireNodeGroup, or the
			// next sweep once it has gone.
			continue
		}
		if now.Sub(c.nodeIdle.orphanSince(gs.Name, now)) < orphanNodeGroupGrace {
			continue
		}
		g := NodeGroup{Name: gs.Name, PoolID: poolID, Namespace: ns, ExecutorPool: name}
		if err := prov.Delete(ctx, g); err != nil {
			c.logf("sweep: delete node pool %s, which ExecutorPool %s/%s no longer asks for: %v", gs.Name, ns, name, err)
			continue
		}
		c.nodeIdle.claimed(gs.Name)
		c.logf("sweep: deleted node pool %s, which ExecutorPool %s/%s no longer asks for", gs.Name, ns, name)
	}
}
