package kubecontroller

// dedicated_test.go drives a controller with a node provisioner against the
// fake API server and the fake hub (Task 20525): a dedicated pool's runners
// start only on its ready nodes and select and tolerate them, the node group
// follows the demand up and comes back down to minNodes after idling, the
// hub's customer decides and a contradicting object starts nothing, a revoked
// pool's node group goes at once, and every node's life is reported.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executorpool"
)

// fakeProvisioner is a NodeProvisioner in memory.
type fakeProvisioner struct {
	name   string
	scales bool

	mu       sync.Mutex
	groups   map[string]*NodeGroupState
	ensures  []NodeGroup
	shrinks  [][]string
	deletes  []string
	mismatch string
	notOurs  bool
	listed   []NodeGroupState
	// onEnsure runs, outside the lock, after a group is created or grown.
	onEnsure func(g NodeGroup, count int)
}

func newFakeProvisioner(scales bool) *fakeProvisioner {
	name := ProvisionerStatic
	if scales {
		name = ProvisionerAKS
	}
	return &fakeProvisioner{name: name, scales: scales, groups: map[string]*NodeGroupState{}}
}

func (p *fakeProvisioner) Name() string { return p.name }
func (p *fakeProvisioner) Scales() bool { return p.scales }

func (p *fakeProvisioner) Ensure(_ context.Context, g NodeGroup) (NodeGroupState, error) {
	p.mu.Lock()
	p.ensures = append(p.ensures, g)
	if p.notOurs {
		p.mu.Unlock()
		return NodeGroupState{Name: g.Name, Exists: true}, errNotOurs
	}
	if !p.scales {
		p.mu.Unlock()
		return NodeGroupState{Name: g.Name, Exists: true}, nil
	}
	st, ok := p.groups[g.Name]
	if p.mismatch != "" && ok {
		out := *st
		out.Mismatch = p.mismatch
		p.mu.Unlock()
		return out, nil
	}
	grew := false
	if !ok {
		if g.Count <= 0 {
			p.mu.Unlock()
			return NodeGroupState{Name: g.Name}, nil
		}
		st = &NodeGroupState{Name: g.Name, Exists: true, Tags: g.Tags(), VMSize: g.VMSize, ProvisioningState: "Succeeded"}
		p.groups[g.Name] = st
	}
	if g.Count > st.Count {
		st.Count, grew = g.Count, true
	}
	out := *st
	hook := p.onEnsure
	p.mu.Unlock()
	if grew && hook != nil {
		hook(g, out.Count)
	}
	return out, nil
}

func (p *fakeProvisioner) Shrink(_ context.Context, g NodeGroup, nodes []string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.shrinks = append(p.shrinks, append([]string(nil), nodes...))
	if st, ok := p.groups[g.Name]; ok {
		st.Count -= len(nodes)
	}
	return nil
}

func (p *fakeProvisioner) Delete(_ context.Context, g NodeGroup) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deletes = append(p.deletes, g.Name)
	delete(p.groups, g.Name)
	return nil
}

func (p *fakeProvisioner) List(context.Context, string) ([]NodeGroupState, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]NodeGroupState(nil), p.listed...), nil
}

func (p *fakeProvisioner) lastEnsure() (NodeGroup, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.ensures) == 0 {
		return NodeGroup{}, 0
	}
	return p.ensures[len(p.ensures)-1], len(p.ensures)
}

func (p *fakeProvisioner) count(name string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if st, ok := p.groups[name]; ok {
		return st.Count
	}
	return 0
}

func (p *fakeProvisioner) shrunk() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, s := range p.shrinks {
		out = append(out, s...)
	}
	sort.Strings(out)
	return out
}

func (p *fakeProvisioner) deleted() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.deletes...)
}

// node puts a node labelled for hub pool poolID in the fake cluster.
func (r *rig) node(name, poolID, customer string, ready bool) {
	r.t.Helper()
	labels := map[string]any{NodeLabelPool: poolID, labelInstanceType: "Standard_D4s_v5",
		labelRegion: "westeurope", labelZone: "westeurope-1", labelAgentPool: nodeGroupName(poolID)}
	if customer != "" {
		labels[NodeLabelCustomer] = customer
	}
	status := "False"
	if ready {
		status = "True"
	}
	created := time.Now().Add(-time.Minute).UTC()
	body := map[string]any{
		"metadata": map[string]any{"name": name, "uid": "node-uid-" + name, "labels": labels,
			"creationTimestamp": created.Format(time.RFC3339)},
		"spec": map[string]any{"providerID": "azure:///subscriptions/0000/resourceGroups/mc/providers/" +
			"Microsoft.Compute/virtualMachineScaleSets/aks-x/virtualMachines/" + name},
		"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": status,
			"lastTransitionTime": time.Now().UTC().Format(time.RFC3339)}}},
	}
	r.k8s.mu.Lock()
	defer r.k8s.mu.Unlock()
	typ := "ADDED"
	if _, ok := r.k8s.objs[objKey("nodes", "", name)]; ok {
		typ = "MODIFIED"
	}
	r.k8s.putLocked(&fakeObj{kind: "nodes", ns: "", name: name, body: body}, typ)
}

// placePod binds a runner Pod to a node, as the scheduler would.
func (r *rig) placePod(pod, node string) {
	r.t.Helper()
	r.k8s.mu.Lock()
	defer r.k8s.mu.Unlock()
	o, ok := r.k8s.objs[objKey("pods", testNS, pod)]
	if !ok {
		r.t.Fatalf("no Pod %s", pod)
	}
	next := deepCopyMap(o.body)
	next["spec"].(map[string]any)["nodeName"] = node
	r.k8s.putLocked(&fakeObj{kind: "pods", ns: testNS, name: pod, body: next}, "MODIFIED")
}

func (r *rig) dedicatedSpec(d DedicatedNodes) ExecutorPoolSpec {
	spec := r.spec()
	spec.DedicatedNodes = &d
	return spec
}

func withProvisioner(p NodeProvisioner) func(*Options) {
	return func(o *Options) { o.NodeProvisioner = p }
}

func TestADedicatedPoolsRunnersStartOnlyOnItsReadyNodes(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(false)
	r.hub.setDemand(2)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{MaxNodes: 4}))
	r.start(withProvisioner(prov))

	// No node labelled for the pool: nothing starts, and the pool says why.
	r.eventually("the pool says it has no nodes", func() bool {
		return r.condition("acme", ConditionDegraded).Reason == ReasonNoDedicatedNodes
	})
	r.never("a runner started with no node for it", 300*time.Millisecond, func() bool { return len(r.pods()) > 0 })

	// One ready node, a runner a node: one runner.
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.startedRunners(1)
	// A node that is not ready yet takes none.
	r.node("aks-acme-1", r.hub.poolID, acmeCustomer, false)
	r.never("a runner started for a node that is not ready", 300*time.Millisecond, func() bool { return len(r.pods()) > 1 })
	r.node("aks-acme-1", r.hub.poolID, acmeCustomer, true)
	pods := r.startedRunners(2)
	for name := range pods {
		p := r.pod(name)
		if p.Spec.NodeSelector[NodeLabelPool] != r.hub.poolID || p.Spec.NodeSelector[NodeLabelCustomer] != acmeCustomer {
			t.Fatalf("runner %s selects %v", name, p.Spec.NodeSelector)
		}
		tolerated := map[string]string{}
		for _, tol := range p.Spec.Tolerations {
			tolerated[tol.Key] = tol.Value
		}
		if tolerated[NodeLabelPool] != r.hub.poolID || tolerated[NodeLabelCustomer] != acmeCustomer {
			t.Fatalf("runner %s tolerates %+v", name, p.Spec.Tolerations)
		}
	}
	r.eventually("the status counts the nodes and names the customer", func() bool {
		st := r.status("acme")
		return st.Customer == acmeCustomer && st.Nodes != nil && st.Nodes.Ready == 2 && st.Nodes.Nodes == 2 &&
			st.Nodes.Provisioner == ProvisionerStatic
	})
	if g, _ := prov.lastEnsure(); g.PoolID != r.hub.poolID || g.Customer != acmeCustomer || g.Hub != r.hub.hubID {
		t.Fatalf("the provisioner was asked for %+v; want the hub's pool, customer and hub", g)
	}
}

func TestAPoolWithoutDedicatedNodesKeepsOffThem(t *testing.T) {
	r := newRig(t)
	r.hub.setDemand(1)
	spec := r.spec()
	spec.Template.Tolerations = []Toleration{{Operator: "Exists"}}
	r.pool("shared", spec)
	r.start(withProvisioner(newFakeProvisioner(false)))
	for name := range r.startedRunners(1) {
		terms := affinityTerms(t, r.pod(name).Spec.Affinity)
		if len(terms) != 1 || !keepsOffDedicatedNodes(terms[0]) {
			t.Fatalf("a shared pool's runner, which tolerates every taint, has terms %v", terms)
		}
	}
}

func TestTheHubsCustomerDecidesNotTheObjects(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	r.hub.setDemand(1)
	// The object claims Globex: on Acme's pool's feed it starts nothing, asks
	// for no node, and says so.
	spec := r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2})
	spec.Customer = globexCustomer
	r.pool("acme", spec)
	r.start(withProvisioner(prov))
	r.eventually("the mismatch is reported", func() bool {
		c := r.condition("acme", ConditionDegraded)
		return c.Reason == ReasonCustomerMismatch && strings.Contains(c.Message, acmeCustomer)
	})
	r.never("anything started for a contradicted customer", 300*time.Millisecond, func() bool {
		_, n := prov.lastEnsure()
		return len(r.pods()) > 0 || n > 0
	})
	// Saying nothing about the customer is fine: the hub's word is used.
	spec.Customer = ""
	r.pool("acme", spec)
	r.eventually("the node group asked for, as Acme's", func() bool {
		g, n := prov.lastEnsure()
		return n > 0 && g.Customer == acmeCustomer && g.Count == 1
	})
}

func TestAHubThatDoesNotSayWhoseThePoolIsGetsNoDedicatedNodes(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.noOwner = true })
	prov := newFakeProvisioner(true)
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2}))
	r.start(withProvisioner(prov))
	r.eventually("the old hub is named", func() bool {
		return r.condition("acme", ConditionDegraded).Reason == ReasonHubTooOld
	})
	if _, n := prov.lastEnsure(); n != 0 || len(r.pods()) != 0 {
		t.Fatalf("an old hub's pool got %d node group asks and %d runners", n, len(r.pods()))
	}
}

func TestAPoolAskingForDedicatedNodesWithoutAProvisionerStartsNothing(t *testing.T) {
	r := newRig(t)
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{MaxNodes: 2}))
	r.start()
	r.eventually("the missing provisioner is named", func() bool {
		return r.condition("acme", ConditionDegraded).Reason == ReasonNodeProvisionerMissing
	})
	r.never("a runner started", 300*time.Millisecond, func() bool { return len(r.pods()) > 0 })
}

func TestNodesFollowTheDemandUpAndComeBackDownAfterIdling(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	// The cloud makes the nodes the provisioner was asked for, ready.
	var made sync.Map
	prov.onEnsure = func(g NodeGroup, count int) {
		for i := 0; i < count; i++ {
			name := fmt.Sprintf("aks-%s-%d", g.Name, i)
			if _, dup := made.LoadOrStore(name, true); !dup {
				r.node(name, g.PoolID, g.Customer, true)
			}
		}
	}
	r.hub.setDemand(3)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MinNodes: 1, MaxNodes: 5,
		ScaleDownDelay: "200ms"}))
	r.start(withProvisioner(prov))
	group := nodeGroupName(r.hub.poolID)
	r.eventually("three nodes for three runs", func() bool { return prov.count(group) == 3 })
	pods := r.startedRunners(3)

	// Each runner lands on a node; one takes a run, the others are retired as
	// the demand goes, and their Pods go.
	var names []string
	for p := range pods {
		names = append(names, p)
	}
	sort.Strings(names)
	nodes := []string{fmt.Sprintf("aks-%s-0", group), fmt.Sprintf("aks-%s-1", group), fmt.Sprintf("aks-%s-2", group)}
	for i, p := range names {
		r.placePod(p, nodes[i])
		r.hub.enroll(pods[p], time.Now())
	}
	busyPod := names[0]
	r.hub.assign(pods[busyPod])
	r.hub.setDemand(0)
	for _, p := range names[1:] {
		r.eventually("an idle runner retired", func() bool {
			_, live := r.hub.runner(pods[p])
			return !live || contains(r.hub.retiredIDs(), pods[p])
		})
		r.k8s.setPodPhase(testNS, p, PodSucceeded, 0, `{"retired":true,"by":"hub","reason":"scaled down"}`)
	}
	// The two empty nodes go, back to what the busy runner and minNodes need;
	// the busy runner's node never.
	r.eventually("the idle nodes removed", func() bool { return len(prov.shrunk()) == 2 })
	for _, n := range prov.shrunk() {
		if n == nodes[0] {
			t.Fatalf("the node holding the busy runner was removed: %v", prov.shrunk())
		}
	}
	if c := prov.count(group); c != 1 {
		t.Fatalf("the group has %d nodes; want 1", c)
	}
	// The event is recorded after the provisioner was asked, so it may land
	// a moment after the shrink is seen.
	r.eventually("a "+ReasonNodesScaledDown+" event", func() bool {
		return contains(r.k8s.eventReasons(testNS), ReasonNodesScaledDown)
	})
}

// TestAHeldCustomersPoolGrowsNoNodeAndLetsItsNodesGo (Task 20527): while the
// hub holds the pool's customer — its budget, credit or billing stops its runs
// — the controller starts no runner and asks the provisioner for no node; the
// busy runner finishes on its node, and every node goes once it has idled for
// the delay, minNodes or not. Lifting the hold lets the pool grow again.
func TestAHeldCustomersPoolGrowsNoNodeAndLetsItsNodesGo(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	var made sync.Map
	prov.onEnsure = func(g NodeGroup, count int) {
		for i := 0; i < count; i++ {
			name := fmt.Sprintf("aks-%s-%d", g.Name, i)
			if _, dup := made.LoadOrStore(name, true); !dup {
				r.node(name, g.PoolID, g.Customer, true)
			}
		}
	}
	r.hub.setDemand(2)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MinNodes: 1, MaxNodes: 5,
		ScaleDownDelay: "200ms"}))
	r.start(withProvisioner(prov))
	group := nodeGroupName(r.hub.poolID)
	r.eventually("two nodes for two runs", func() bool { return prov.count(group) == 2 })
	pods := r.startedRunners(2)
	var names []string
	for p := range pods {
		names = append(names, p)
	}
	sort.Strings(names)
	nodes := []string{fmt.Sprintf("aks-%s-0", group), fmt.Sprintf("aks-%s-1", group)}
	for i, p := range names {
		r.placePod(p, nodes[i])
		r.hub.enroll(pods[p], time.Now())
	}
	busy, idle := names[0], names[1]
	r.hub.assign(pods[busy])

	// The customer reaches its cap; more runs wait than ever.
	r.hub.set(func(h *fakeHub) {
		h.demand = 5
		h.hold = &executorpool.PoolHold{Code: "budget_cap", Reason: "acme's runs are held: it reached its monthly total budget"}
	})
	r.eventually("the idle runner retired", func() bool {
		_, live := r.hub.runner(pods[idle])
		return !live || contains(r.hub.retiredIDs(), pods[idle])
	})
	r.k8s.setPodPhase(testNS, idle, PodSucceeded, 0, `{"retired":true,"by":"hub","reason":"scaled down"}`)
	r.eventually("the idle node removed", func() bool { return len(prov.shrunk()) == 1 })
	if c := prov.count(group); c != 1 {
		t.Fatalf("the held group has %d nodes; want the busy runner's alone", c)
	}
	r.never("a node asked for while held", 400*time.Millisecond, func() bool {
		g, _ := prov.lastEnsure()
		return g.Count > 0 || prov.count(group) > 1
	})
	r.eventually("a "+ReasonCustomerHeld+" event", func() bool {
		return contains(r.k8s.eventReasons(testNS), ReasonCustomerHeld)
	})
	if st := r.status("acme"); !strings.Contains(fmt.Sprint(st.Conditions), ReasonCustomerHeld) {
		t.Fatalf("the status does not say the customer is held: %+v", st.Conditions)
	}

	// The busy runner's run stops at its task boundary; its node goes too —
	// below minNodes, which a held customer does not pay for.
	r.k8s.setPodPhase(testNS, busy, PodSucceeded, 0, `{"retired":true,"by":"self","reason":"done"}`)
	r.hub.finish(pods[busy])
	r.eventually("the last node removed", func() bool { return prov.count(group) == 0 })

	// Lifted: the pool grows again.
	r.hub.set(func(h *fakeHub) { h.hold, h.demand = nil, 1 })
	r.eventually("a node asked for once the hold lifted", func() bool {
		g, _ := prov.lastEnsure()
		return g.Count >= 1
	})
}

func TestARevokedPoolsNodeGroupIsDeletedAndARotatedCredentialsIsNot(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2}))
	r.start(withProvisioner(prov))
	group := nodeGroupName(r.hub.poolID)
	r.eventually("the node group made", func() bool { return prov.count(group) == 1 })
	r.eventually("the status names it", func() bool {
		st := r.status("acme")
		return st.Nodes != nil && st.Nodes.NodePool == group && st.PoolID == r.hub.poolID
	})

	// A refused credential — rotated, say — leaves the nodes alone.
	r.hub.set(func(h *fakeHub) { h.refuse = true })
	r.eventually("the refusal seen", func() bool { return r.condition("acme", ConditionDegraded).Reason == ReasonHubRefused })
	r.never("a node group deleted for a refused credential", 400*time.Millisecond, func() bool { return len(prov.deleted()) > 0 })

	// The pool itself revoked: the node group goes, at once.
	r.hub.set(func(h *fakeHub) { h.refuse, h.revokedPool = false, true })
	r.eventually("the node group deleted", func() bool {
		d := prov.deleted()
		return len(d) > 0 && d[0] == group
	})
	r.eventually("the pool says it was revoked", func() bool {
		return r.condition("acme", ConditionDegraded).Reason == ReasonPoolRevoked && r.status("acme").Nodes == nil
	})
	// Once: the passes after it have no node group left to delete.
	r.never("the node group deleted again", 500*time.Millisecond, func() bool { return len(prov.deleted()) > 1 })
}

func TestNoLongerAskingForDedicatedNodesDeletesTheNodeGroupOnceNoRunnerIsOnIt(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	prov.onEnsure = func(g NodeGroup, count int) { r.node("aks-only", g.PoolID, g.Customer, true) }
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2}))
	r.start(withProvisioner(prov))
	pods := r.startedRunners(1)
	var pod string
	for p := range pods {
		pod = p
	}
	r.placePod(pod, "aks-only")
	r.hub.enroll(pods[pod], time.Now())
	r.hub.assign(pods[pod])
	r.eventually("the status names the node group", func() bool {
		st := r.status("acme")
		return st.Nodes != nil && st.Nodes.NodePool != ""
	})

	r.pool("acme", r.spec())
	r.never("the node group deleted under a busy runner", 400*time.Millisecond, func() bool { return len(prov.deleted()) > 0 })
	r.k8s.setPodPhase(testNS, pod, PodSucceeded, 0, `{"retired":true,"by":"self","reason":"done"}`)
	r.hub.finish(pods[pod])
	r.eventually("the node group deleted once the runner left", func() bool { return len(prov.deleted()) == 1 })
	r.eventually("the status forgets it", func() bool { return r.status("acme").Nodes == nil })
}

func TestANodeGroupThatCannotChangeInPlaceIsReplacedOnceIdle(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2}))
	r.start(withProvisioner(prov))
	group := nodeGroupName(r.hub.poolID)
	r.eventually("the node group made", func() bool { return prov.count(group) == 1 })
	prov.mu.Lock()
	prov.mismatch = "its VM size is Standard_D4s_v5, not Standard_D8s_v5"
	prov.mu.Unlock()
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D8s_v5", MaxNodes: 2}))
	r.eventually("the old node group deleted", func() bool {
		d := prov.deleted()
		return len(d) > 0 && d[0] == group
	})
}

func TestANodeGroupThatIsNotOursIsNeverTouched(t *testing.T) {
	r := newRig(t)
	prov := newFakeProvisioner(true)
	prov.notOurs = true
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2}))
	r.start(withProvisioner(prov))
	r.eventually("the foreign node group is named", func() bool {
		return r.condition("acme", ConditionDegraded).Reason == ReasonNodePoolNotOurs
	})
	if len(r.pods()) != 0 || len(prov.deleted()) != 0 {
		t.Fatalf("runners %v, deletes %v", r.pods(), prov.deleted())
	}
}

func TestTheSweepDeletesANodeGroupNoPoolAsksFor(t *testing.T) {
	saved := orphanNodeGroupGrace
	orphanNodeGroupGrace = 0
	t.Cleanup(func() { orphanNodeGroupGrace = saved })
	r := newRig(t)
	prov := newFakeProvisioner(true)
	tags := func(pool, xp string) map[string]string {
		return map[string]string{TagPool: pool, TagNamespace: testNS, TagExecutorPool: xp}
	}
	prov.listed = []NodeGroupState{
		{Name: "cpgone000000", Exists: true, Tags: tags("pool-gone", "deleted-pool")},
		{Name: "cpkept000000", Exists: true, Tags: tags(r.hub.poolID, "kept")},
		{Name: "cpother00000", Exists: true, Tags: map[string]string{TagPool: "pool-x", TagNamespace: "elsewhere",
			TagExecutorPool: "x"}},
	}
	r.pool("kept", r.dedicatedSpec(DedicatedNodes{MaxNodes: 1}))
	r.start(withProvisioner(prov))
	r.eventually("the orphaned node group deleted", func() bool { return contains(prov.deleted(), "cpgone000000") })
	for _, d := range prov.deleted() {
		if d == "cpkept000000" || d == "cpother00000" {
			t.Fatalf("the sweep deleted %s: %v", d, prov.deleted())
		}
	}
}

func TestEveryDedicatedNodesLifeIsReportedToTheHub(t *testing.T) {
	saved := nodeReportRefresh
	nodeReportRefresh = 200 * time.Millisecond
	t.Cleanup(func() { nodeReportRefresh = saved })
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(false)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{MaxNodes: 2}))
	r.start(withProvisioner(prov))
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, false)
	r.eventually("the node reported, not ready", func() bool {
		rep, _ := r.hub.lastNodeReport()
		return rep.Complete && len(rep.Nodes) == 1 && rep.Nodes[0].ReadyAt.IsZero()
	})
	rep, _ := r.hub.lastNodeReport()
	n := rep.Nodes[0]
	if n.UID != "node-uid-aks-acme-0" || n.VMSize != "Standard_D4s_v5" || n.Region != "westeurope" ||
		n.Zone != "westeurope-1" || n.Provisioner != ProvisionerStatic || n.NodePool != nodeGroupName(r.hub.poolID) ||
		!strings.HasPrefix(n.ResourceID, "/subscriptions/0000/") || n.CreatedAt.IsZero() {
		t.Fatalf("reported %+v", n)
	}
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.eventually("ready reported", func() bool {
		rep, _ := r.hub.lastNodeReport()
		return len(rep.Nodes) == 1 && !rep.Nodes[0].ReadyAt.IsZero()
	})
	// Another pool's node is never in this pool's report.
	r.node("aks-other-0", "pool-other", globexCustomer, true)
	r.k8s.removeObject("nodes", "", "aks-acme-0")
	r.eventually("the deletion reported", func() bool {
		r.hub.mu.Lock()
		defer r.hub.mu.Unlock()
		for _, rep := range r.hub.nodeReports {
			for _, n := range rep.Nodes {
				if n.UID == "node-uid-aks-acme-0" && !n.DeletedAt.IsZero() {
					return true
				}
			}
		}
		return false
	})
	r.eventually("an empty complete report once it was taken", func() bool {
		rep, _ := r.hub.lastNodeReport()
		return rep.Complete && len(rep.Nodes) == 0
	})
	r.hub.mu.Lock()
	for _, rep := range r.hub.nodeReports {
		for _, n := range rep.Nodes {
			if n.Name == "aks-other-0" {
				r.hub.mu.Unlock()
				t.Fatal("another pool's node was reported as this one's")
			}
		}
	}
	r.hub.mu.Unlock()
}

func TestAHubThatTakesNoNodeReportsIsNotAskedAgainAndAgain(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer, h.noNodes = acmeCustomer, true })
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{MaxNodes: 2}))
	r.start(withProvisioner(newFakeProvisioner(false)))
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.eventually("the old hub named in the log", func() bool {
		return strings.Contains(r.logs.all(), "does not record dedicated nodes")
	})
	if n := strings.Count(r.logs.all(), "does not record dedicated nodes"); n != 1 {
		t.Fatalf("logged %d times", n)
	}
}

func TestATemplateNamingAnotherPoolsNodePoolIsInvalidAtReconcile(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 1}))
	r.start(withProvisioner(newFakeProvisioner(true)))
	r.eventually("acme's status names its node pool", func() bool {
		st := r.status("acme")
		return st.PoolID != "" && st.Nodes != nil && st.Nodes.NodePool != ""
	})
	// Another ExecutorPool, same hub here, whose template names acme's node
	// pool by AKS's own label: refused, though the CRD's rules know no other
	// pool's names.
	spec := r.spec()
	spec.Template.NodeSelector = map[string]string{labelAgentPool: nodeGroupName(r.hub.poolID)}
	// It must be another pool's: give it another status pool by making it a
	// pool the controller has not seen serve this hub pool yet.
	r.pool("intruder", spec)
	r.eventually("the intruder is Invalid", func() bool {
		c := r.condition("intruder", ConditionInvalid)
		return c.Status == ConditionTrue && strings.Contains(c.Message, "another pool's dedicated nodes")
	})
}

// ── what the adversarial review found ─────────────────────────────────────

func TestTheSweepNeverDeletesANodeGroupARunnerIsPlacedFor(t *testing.T) {
	saved := orphanNodeGroupGrace
	orphanNodeGroupGrace = 0
	t.Cleanup(func() { orphanNodeGroupGrace = saved })
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	prov.onEnsure = func(g NodeGroup, count int) { r.node("aks-only", g.PoolID, g.Customer, true) }
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2}))
	rc := r.start(withProvisioner(prov))
	pods := r.startedRunners(1)
	var pod string
	for p := range pods {
		pod = p
	}
	r.placePod(pod, "aks-only")
	r.hub.enroll(pods[pod], time.Now())
	r.hub.assign(pods[pod])
	group := nodeGroupName(r.hub.poolID)
	r.eventually("the status names the node group", func() bool {
		st := r.status("acme")
		return st.Nodes != nil && st.Nodes.NodePool == group
	})
	// The pool stops asking for dedicated nodes while its run goes on, and
	// the cloud lists the group: the sweep leaves it, as the reconcile does.
	prov.mu.Lock()
	prov.listed = []NodeGroupState{{Name: group, Exists: true, Tags: map[string]string{TagPool: r.hub.poolID,
		TagNamespace: testNS, TagExecutorPool: "acme"}}}
	prov.mu.Unlock()
	r.pool("acme", r.spec())
	r.never("the node group deleted under a busy run", time.Second, func() bool { return len(prov.deleted()) > 0 })
	rc.stop(t)
}

func TestARevocationOfAnotherPoolTearsNothingDown(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2}))
	r.start(withProvisioner(prov))
	r.eventually("the node group made", func() bool { return prov.count(nodeGroupName(r.hub.poolID)) == 1 })
	r.eventually("the status names the pool", func() bool { return r.status("acme").PoolID == r.hub.poolID })
	// The Secret now holds the credential of some other, revoked, pool.
	r.hub.set(func(h *fakeHub) { h.revokedPool, h.revokedPoolID = true, "pool-zzzzzzzzzzzzzzzz" })
	r.eventually("the refusal seen", func() bool { return r.condition("acme", ConditionDegraded).Reason == ReasonPoolRevoked })
	r.never("this pool's node group deleted for another pool's revocation", 500*time.Millisecond,
		func() bool { return len(prov.deleted()) > 0 })
}

func TestAMintIsPlacedForTheHubsCustomerAndRefusedWhenThePoolMoved(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(false)
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{MaxNodes: 2}))
	r.start(withProvisioner(prov))
	pods := r.startedRunners(1)
	r.hub.mu.Lock()
	said := r.hub.mintCustomers[0]
	r.hub.mu.Unlock()
	if said == nil || *said != acmeCustomer {
		t.Fatalf("the mint said its runners were placed for %v; want %s", said, acmeCustomer)
	}
	// The pool moves to Globex after the feed the controller read: the hub
	// refuses runners placed for Acme, and none of them is left standing.
	r.hub.set(func(h *fakeHub) { h.refuseCustomer, h.mintCustomer = true, globexCustomer })
	for p, id := range pods {
		r.k8s.setPodPhase(testNS, p, PodSucceeded, 0, `{"retired":true,"by":"self","reason":"done"}`)
		r.hub.finish(id)
	}
	r.eventually("a mint refused", func() bool {
		r.hub.mu.Lock()
		defer r.hub.mu.Unlock()
		return r.hub.refusedMints > 0
	})
	r.never("a runner placed for the old customer left standing", 500*time.Millisecond, func() bool {
		for _, p := range r.pods() {
			if r.enrollmentOf(p) != "" {
				return true
			}
		}
		return false
	})
}

func TestNodesWhoseOwnershipCannotBeConfirmedTakeNoRunner(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := &erringProvisioner{fakeProvisioner: newFakeProvisioner(true)}
	prov.fail.Store(true)
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2}))
	r.start(withProvisioner(prov))
	r.eventually("the failure said", func() bool {
		return r.condition("acme", ConditionDegraded).Reason == ReasonNodePoolUnavailable
	})
	r.never("a runner on a node whose ownership was never confirmed", 500*time.Millisecond,
		func() bool { return len(r.pods()) > 0 })
	prov.fail.Store(false)
	r.startedRunners(1)
}

// erringProvisioner fails Ensure while fail is set.
type erringProvisioner struct {
	*fakeProvisioner
	fail atomic.Bool
}

func (e *erringProvisioner) Ensure(ctx context.Context, g NodeGroup) (NodeGroupState, error) {
	if e.fail.Load() {
		return NodeGroupState{Name: g.Name}, fmt.Errorf("Azure answered 429 (TooManyRequests): slow down")
	}
	return e.fakeProvisioner.Ensure(ctx, g)
}

func TestNodesBeingRemovedTakeNoNewRunner(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MinNodes: 1, MaxNodes: 3,
		ScaleDownDelay: "100ms"}))
	group := nodeGroupName(r.hub.poolID)
	prov.mu.Lock()
	prov.groups[group] = &NodeGroupState{Name: group, Exists: true, Count: 2, ProvisioningState: "Succeeded",
		Tags: NodeGroup{PoolID: r.hub.poolID, Customer: acmeCustomer, Namespace: testNS, ExecutorPool: "acme"}.Tags()}
	prov.mu.Unlock()
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.node("aks-acme-1", r.hub.poolID, acmeCustomer, true)
	r.start(withProvisioner(prov))
	r.eventually("an idle node removed", func() bool { return len(prov.shrunk()) > 0 })
	gone := prov.shrunk()
	// A run arrives before the cloud took the node: its runner keeps off it,
	// and the node does not count as room.
	r.hub.setDemand(1)
	pods := r.startedRunners(1)
	for p := range pods {
		raw := string(r.pod(p).Spec.Affinity)
		for _, n := range gone {
			if !strings.Contains(raw, `"metadata.name"`) || !strings.Contains(raw, n) || !strings.Contains(raw, "NotIn") {
				t.Fatalf("a runner started while %s is removed has affinity %s", n, raw)
			}
		}
	}
	// The pass that starts the runner writes the pool's status at its end,
	// after the Pod: read the moment the Pod appears, the status can still be
	// the previous pass's, from before the node was being removed. Wait for
	// the pass to finish rather than for a time; a status that never stops
	// counting the node fails here as before.
	r.eventually("the status to count no node being removed as room", func() bool {
		st := r.status("acme")
		return st.Nodes != nil && st.Nodes.Ready == 2-len(gone)
	})
}

func TestOneRunnerANodeIsHeldByTheScheduler(t *testing.T) {
	one := dedicatedPod(t, RunnerTemplate{})
	var aff struct {
		PodAntiAffinity struct {
			Required []struct {
				LabelSelector struct {
					MatchLabels map[string]string `json:"matchLabels"`
				} `json:"labelSelector"`
				TopologyKey string `json:"topologyKey"`
			} `json:"requiredDuringSchedulingIgnoredDuringExecution"`
		} `json:"podAntiAffinity"`
	}
	pool := templatePool(t)
	pod := buildRunnerPod(pool, "x", "img@"+fakeDigest, nil, placement{dedicated: true, poolID: "pool-acme", onePerNode: true})
	if err := json.Unmarshal(pod.Spec.Affinity, &aff); err != nil {
		t.Fatal(err)
	}
	req := aff.PodAntiAffinity.Required
	if len(req) != 1 || req[0].TopologyKey != "kubernetes.io/hostname" || req[0].LabelSelector.MatchLabels[NodeLabelPool] != "pool-acme" {
		t.Fatalf("one runner a node: anti-affinity %+v", req)
	}
	if strings.Contains(string(one.Spec.Affinity), "podAntiAffinity\":{\"requiredDuring") {
		t.Fatalf("a pool that shares nodes got an anti-affinity: %s", one.Spec.Affinity)
	}
}

func TestOnlyNodesARunnerCanLandOnAreRoom(t *testing.T) {
	ready := func(name string, labels map[string]string) *Node {
		return &Node{Metadata: ObjectMeta{Name: name, Labels: labels},
			Status: NodeStatus{Conditions: []NodeCondition{{Type: "Ready", Status: ConditionTrue}}}}
	}
	p := placement{dedicated: true, poolID: "pool-a", customer: acmeCustomer}
	nodes := []*Node{
		ready("good", map[string]string{NodeLabelPool: "pool-a", NodeLabelCustomer: acmeCustomer, "disk": "ssd"}),
		ready("other-customer", map[string]string{NodeLabelPool: "pool-a", NodeLabelCustomer: globexCustomer, "disk": "ssd"}),
		ready("no-disk", map[string]string{NodeLabelPool: "pool-a", NodeLabelCustomer: acmeCustomer}),
		ready("going", map[string]string{NodeLabelPool: "pool-a", NodeLabelCustomer: acmeCustomer, "disk": "ssd"}),
		{Metadata: ObjectMeta{Name: "not-ready", Labels: map[string]string{NodeLabelPool: "pool-a",
			NodeLabelCustomer: acmeCustomer, "disk": "ssd"}}},
	}
	got := usableNodes(nodes, p, map[string]string{"disk": "ssd"}, map[string]bool{"going": true})
	if len(got) != 1 || got[0].Metadata.Name != "good" {
		var names []string
		for _, n := range got {
			names = append(names, n.Metadata.Name)
		}
		t.Fatalf("usable nodes %v; want only the one a runner can be placed on", names)
	}
}

func TestADeletionOfANodeThatCameBackIsNotReported(t *testing.T) {
	l := newNodeLifecycle()
	now := time.Now()
	n := &Node{Metadata: ObjectMeta{Name: "n1", UID: "u1", Labels: map[string]string{NodeLabelPool: "pool-a"},
		CreationTimestamp: now.Add(-time.Hour).UTC().Format(time.RFC3339)}}
	l.noteDeleted(n, ProvisionerStatic, now)
	if got := l.pending("pool-a", map[string]bool{"u1": true}, now); len(got) != 0 {
		t.Fatalf("a node relabelled away and back is still pending as gone: %+v", got)
	}
	if got := l.pending("pool-a", nil, now); len(got) != 0 {
		t.Fatalf("a dropped deletion came back: %+v", got)
	}
	l.noteDeleted(n, ProvisionerStatic, now)
	if got := l.pending("pool-a", nil, now.Add(25*time.Hour)); len(got) != 0 {
		t.Fatal("a deletion a day old is still kept")
	}
}

func TestAReportThatLeavesNodesOutDoesNotSayItIsComplete(t *testing.T) {
	saved := maxNodeReportPerRequest
	maxNodeReportPerRequest = 1
	t.Cleanup(func() { maxNodeReportPerRequest = saved })
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.node("aks-acme-1", r.hub.poolID, acmeCustomer, true)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{MaxNodes: 2}))
	r.start(withProvisioner(newFakeProvisioner(false)))
	r.eventually("a report", func() bool { _, n := r.hub.lastNodeReport(); return n > 0 })
	if rep, _ := r.hub.lastNodeReport(); rep.Complete || len(rep.Nodes) != 1 {
		t.Fatalf("a report of 1 of 2 nodes: complete=%v, %d nodes", rep.Complete, len(rep.Nodes))
	}
}

func TestAHubThatNamesNoProperOwnerGetsNoNodes(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = "acme; rm -rf" })
	prov := newFakeProvisioner(true)
	r.hub.setDemand(1)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2}))
	r.start(withProvisioner(prov))
	r.eventually("the owner refused", func() bool {
		return r.condition("acme", ConditionDegraded).Reason == ReasonOwnerUnrecognized
	})
	if _, n := prov.lastEnsure(); n != 0 || len(r.pods()) != 0 {
		t.Fatalf("%d node group asks and %d runners for an owner that is no customer", n, len(r.pods()))
	}
}

func TestAControllerThatCannotReadNodesStillServesEveryOtherPool(t *testing.T) {
	r := newRig(t)
	r.k8s.mu.Lock()
	r.k8s.failures["GET /api/v1/nodes"] = 403
	r.k8s.mu.Unlock()
	r.hub.setDemand(1)
	r.pool("shared", r.spec())
	r.start(withProvisioner(newFakeProvisioner(false)))
	r.startedRunners(1)
}

func TestAnInvalidPoolsIdleNodesAreLetGo(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	spec := r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2, MinNodes: 1, ScaleDownDelay: "100ms"})
	r.pool("acme", spec)
	r.start(withProvisioner(prov))
	r.eventually("the status names the node group", func() bool {
		st := r.status("acme")
		return st.Nodes != nil && st.Nodes.NodePool != "" && st.PoolID != ""
	})
	// minNodes keeps the node while the pool is valid; once it is Invalid,
	// nothing will ever run there until it is fixed.
	spec.Template.NodeSelector = map[string]string{NodeLabelCustomer: globexCustomer}
	r.pool("acme", spec)
	r.eventually("the idle node let go", func() bool {
		s := prov.shrunk()
		return len(s) == 1 && s[0] == "aks-acme-0"
	})
}

func TestAMalformedTemplateAffinityIsNeverRewritten(t *testing.T) {
	raw := json.RawMessage(`{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":` +
		`{"matchExpressions":[{"key":"node-role","operator":"NotIn","values":["hub"]}]}}}}`)
	if out, ok := requireOnEveryTerm(raw, []map[string]any{{"key": NodeLabelPool, "operator": "DoesNotExist"}}, nil); ok ||
		string(out) != string(raw) {
		t.Fatalf("a nodeSelectorTerms written as an object was rewritten to %s", out)
	}
	spec := ExecutorPoolSpec{HubURL: "https://hub.example.com", PoolCredentialSecretRef: SecretKeyRef{Name: "c"},
		MaxRunners: 1, Template: RunnerTemplate{Affinity: raw}}.Normalize()
	if problems := spec.Validate(); len(problems) == 0 {
		t.Fatal("Validate accepted a node affinity the API server would refuse")
	}
}

// TestEachExcludedNodeIsARequirementOfItsOwn: Kubernetes takes one value in a
// node field selector's In or NotIn, so two nodes being removed are two
// requirements, not one with two values (which the API server refuses).
func TestEachExcludedNodeIsARequirementOfItsOwn(t *testing.T) {
	pool := templatePool(t)
	pod := buildRunnerPod(pool, "x", "img@"+fakeDigest, nil,
		placement{dedicated: true, poolID: "pool-a", exclude: []string{"n2", "n1"}})
	terms := affinityTerms(t, pod.Spec.Affinity)
	if len(terms) != 1 {
		t.Fatalf("terms %v", terms)
	}
	fields, _ := terms[0]["matchFields"].([]any)
	if len(fields) != 2 {
		t.Fatalf("matchFields %v; want one requirement per node", fields)
	}
	for _, f := range fields {
		m := f.(map[string]any)
		vals, _ := m["values"].([]any)
		if m["key"] != "metadata.name" || m["operator"] != "NotIn" || len(vals) != 1 {
			t.Fatalf("requirement %v takes more than one value", m)
		}
	}
}

// ownGroup puts the pool's node group in the fake provisioner, count nodes,
// as this ExecutorPool's.
func (r *rig) ownGroup(prov *fakeProvisioner, count int) string {
	r.t.Helper()
	group := nodeGroupName(r.hub.poolID)
	prov.mu.Lock()
	defer prov.mu.Unlock()
	prov.groups[group] = &NodeGroupState{Name: group, Exists: true, Count: count, ProvisioningState: "Succeeded",
		Tags: NodeGroup{PoolID: r.hub.poolID, Customer: acmeCustomer, Namespace: testNS, ExecutorPool: "acme"}.Tags()}
	return group
}

// TestNodeReportsWaitForTheNodeCache: a controller that has not listed the
// nodes yet reports none — a complete report of an empty cache would close
// every live node of the pool on the hub.
func TestNodeReportsWaitForTheNodeCache(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	r.k8s.mu.Lock()
	r.k8s.failures["GET /api/v1/nodes"] = 403
	r.k8s.mu.Unlock()
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{MaxNodes: 2}))
	r.start(withProvisioner(newFakeProvisioner(false)))
	r.eventually("the pool says it cannot read the nodes", func() bool {
		return r.condition("acme", ConditionDegraded).Reason == ReasonNodePoolUnavailable
	})
	r.never("a node report from a cache that never listed the nodes", 500*time.Millisecond, func() bool {
		_, n := r.hub.lastNodeReport()
		return n > 0
	})
	r.k8s.mu.Lock()
	delete(r.k8s.failures, "GET /api/v1/nodes")
	r.k8s.mu.Unlock()
	r.eventually("the node reported once the cache holds it", func() bool {
		rep, n := r.hub.lastNodeReport()
		return n > 0 && len(rep.Nodes) == 1
	})
	r.hub.mu.Lock()
	defer r.hub.mu.Unlock()
	for _, rep := range r.hub.nodeReports {
		if rep.Complete && len(rep.Nodes) == 0 {
			t.Fatal("a complete report without the pool's live node")
		}
	}
}

// TestANodeBeingDeletedIsReportedGoneWhenItsDeletionWasAsked: a node with a
// deletion timestamp is reported as gone then, not left out of a complete
// report for the hub to guess when it went.
func TestANodeBeingDeletedIsReportedGoneWhenItsDeletionWasAsked(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{MaxNodes: 2}))
	r.start(withProvisioner(newFakeProvisioner(false)))
	r.eventually("the node reported live", func() bool {
		rep, _ := r.hub.lastNodeReport()
		return len(rep.Nodes) == 1 && rep.Nodes[0].DeletedAt.IsZero()
	})
	asked := time.Now().Add(-30 * time.Second).UTC().Truncate(time.Second)
	r.k8s.mu.Lock()
	o := r.k8s.objs[objKey("nodes", "", "aks-acme-0")]
	next := deepCopyMap(o.body)
	next["metadata"].(map[string]any)["deletionTimestamp"] = asked.Format(time.RFC3339)
	r.k8s.putLocked(&fakeObj{kind: "nodes", ns: "", name: "aks-acme-0", body: next}, "MODIFIED")
	r.k8s.mu.Unlock()
	r.eventually("the node reported gone when its deletion was asked", func() bool {
		rep, _ := r.hub.lastNodeReport()
		return rep.Complete && len(rep.Nodes) == 1 && rep.Nodes[0].DeletedAt.Equal(asked)
	})
}

// TestScaleDownCountsOnlyTheNodesThatStay: nodes the provisioner was asked to
// remove, and the cloud has not taken yet, do not count against minNodes —
// the passes that follow remove nothing more.
func TestScaleDownCountsOnlyTheNodesThatStay(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MinNodes: 1, MaxNodes: 3,
		ScaleDownDelay: "100ms"}))
	r.ownGroup(prov, 3)
	for i := 0; i < 3; i++ {
		r.node(fmt.Sprintf("aks-acme-%d", i), r.hub.poolID, acmeCustomer, true)
	}
	r.start(withProvisioner(prov))
	r.eventually("two idle nodes removed", func() bool { return len(prov.shrunk()) == 2 })
	r.never("a node removed below minNodes, or asked twice", 600*time.Millisecond,
		func() bool { return len(prov.shrunk()) > 2 })
}

// TestReadyNodesNoRunnerSelectsAreSaidSo: a scaling pool whose Ready nodes
// carry none of what its runners select says so, rather than wait for nodes
// that are there; one whose last node is being removed says nothing.
func TestReadyNodesNoRunnerSelectsAreSaidSo(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	spec := r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2})
	spec.Template.NodeSelector = map[string]string{"disk": "ssd"}
	r.hub.setDemand(1)
	r.pool("acme", spec)
	r.start(withProvisioner(prov))
	r.eventually("the pool says no node is what its runners select", func() bool {
		c := r.condition("acme", ConditionDegraded)
		return c.Reason == ReasonNoDedicatedNodes && strings.Contains(c.Message, "disk=ssd")
	})
	if len(r.pods()) != 0 {
		t.Fatalf("runners %v with no node to land on", r.pods())
	}
}

func TestAPoolWhoseLastNodeIsGoingIsNotDegraded(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	r.ownGroup(prov, 1)
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2, ScaleDownDelay: "100ms"}))
	r.start(withProvisioner(prov))
	r.eventually("the idle node removed", func() bool { return len(prov.shrunk()) == 1 })
	r.never("the pool degraded while its last node goes", 500*time.Millisecond, func() bool {
		return r.condition("acme", ConditionDegraded).Reason == ReasonNoDedicatedNodes
	})
}

// quotaProvisioner reads its node groups as the fake does and refuses every
// change, as Azure refusing a scale-up for a quota.
type quotaProvisioner struct{ *fakeProvisioner }

func (p quotaProvisioner) Ensure(_ context.Context, g NodeGroup) (NodeGroupState, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensures = append(p.ensures, g)
	st, ok := p.groups[g.Name]
	if !ok {
		return NodeGroupState{Name: g.Name}, fmt.Errorf("Azure answered 400 (QuotaExceeded)")
	}
	if g.Count <= st.Count {
		return *st, nil
	}
	return *st, fmt.Errorf("Azure answered 400 (QuotaExceeded): no room for %d nodes", g.Count)
}

// TestAnOwnedNodeGroupThatCannotGrowStillTakesRunners: a scale-up the cloud
// refuses leaves the nodes already there to the pool's runners — the group
// was read, and is the pool's.
func TestAnOwnedNodeGroupThatCannotGrowStillTakesRunners(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := quotaProvisioner{newFakeProvisioner(true)}
	r.ownGroup(prov.fakeProvisioner, 1)
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	r.hub.setDemand(2)
	r.pool("acme", r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 3}))
	r.start(withProvisioner(prov))
	r.startedRunners(1)
	r.eventually("the refusal said", func() bool {
		c := r.condition("acme", ConditionDegraded)
		return c.Reason == ReasonNodePoolUnavailable && strings.Contains(c.Message, "QuotaExceeded")
	})
	r.never("a runner with no room for it", 400*time.Millisecond, func() bool { return len(r.pods()) > 1 })
}

// TestAPoolTheHubContradictsLetsItsIdleNodesGo: while spec.customer and the
// hub disagree nothing starts, so the pool's idle nodes go, minNodes or not.
func TestAPoolTheHubContradictsLetsItsIdleNodesGo(t *testing.T) {
	r := newRig(t)
	r.hub.set(func(h *fakeHub) { h.customer = acmeCustomer })
	prov := newFakeProvisioner(true)
	r.ownGroup(prov, 1)
	r.node("aks-acme-0", r.hub.poolID, acmeCustomer, true)
	spec := r.dedicatedSpec(DedicatedNodes{VMSize: "Standard_D4s_v5", MaxNodes: 2, MinNodes: 1, ScaleDownDelay: "100ms"})
	spec.Customer = acmeCustomer
	r.pool("acme", spec)
	r.start(withProvisioner(prov))
	r.eventually("the status names the node group", func() bool {
		st := r.status("acme")
		return st.Nodes != nil && st.Nodes.NodePool != "" && st.Customer == acmeCustomer
	})
	r.never("a node minNodes keeps removed", 300*time.Millisecond, func() bool { return len(prov.shrunk()) > 0 })
	spec.Customer = globexCustomer
	r.pool("acme", spec)
	r.eventually("the contradiction said", func() bool {
		return r.condition("acme", ConditionDegraded).Reason == ReasonCustomerMismatch
	})
	r.eventually("the idle node let go", func() bool {
		s := prov.shrunk()
		return len(s) == 1 && s[0] == "aks-acme-0"
	})
}
