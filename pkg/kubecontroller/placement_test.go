package kubecontroller

// placement_test.go holds the runner Pod's placement to placement.go: a
// dedicated pool's runners select and tolerate its nodes and nothing else, any
// other pool's keep off every dedicated node whatever their template says, and
// a template cannot name the controller's keys or another pool's nodes.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const (
	acmeCustomer   = "cus_aaaaaaaaaaaaaaaaaaaaaaaa"
	globexCustomer = "cus_bbbbbbbbbbbbbbbbbbbbbbbb"
)

func dedicatedPod(t *testing.T, tmpl RunnerTemplate) *Pod {
	t.Helper()
	pool := templatePool(t)
	pool.Spec.Template = tmpl
	return buildRunnerPod(pool, "build-abc123", "ghcr.io/blechschmidt/cloop-harness@"+fakeDigest, nil,
		placement{dedicated: true, poolID: "pool-acme", customer: acmeCustomer})
}

func TestADedicatedPoolsRunnerSelectsAndToleratesItsOwnNodesAlone(t *testing.T) {
	pod := dedicatedPod(t, RunnerTemplate{NodeSelector: map[string]string{"disk": "ssd"},
		Tolerations: []Toleration{{Key: "gpu", Operator: "Exists", Effect: "NoSchedule"}}})
	want := map[string]string{"disk": "ssd", NodeLabelCustomer: acmeCustomer, NodeLabelPool: "pool-acme"}
	if !reflect.DeepEqual(pod.Spec.NodeSelector, want) {
		t.Fatalf("nodeSelector = %v, want %v", pod.Spec.NodeSelector, want)
	}
	wantTols := []Toleration{{Key: "gpu", Operator: "Exists", Effect: "NoSchedule"},
		{Key: NodeLabelCustomer, Operator: "Equal", Value: acmeCustomer, Effect: "NoSchedule"},
		{Key: NodeLabelPool, Operator: "Equal", Value: "pool-acme", Effect: "NoSchedule"}}
	if !reflect.DeepEqual(pod.Spec.Tolerations, wantTols) {
		t.Fatalf("tolerations = %+v, want %+v", pod.Spec.Tolerations, wantTols)
	}
	if pod.Metadata.Labels[NodeLabelCustomer] != acmeCustomer || pod.Metadata.Labels[NodeLabelPool] != "pool-acme" {
		t.Fatalf("the Pod is labelled %v", pod.Metadata.Labels)
	}
	// Nothing about the confinement moves.
	if c := pod.Spec.Containers[0].SecurityContext; c == nil || *c.AllowPrivilegeEscalation || !*c.ReadOnlyRootFilesystem {
		t.Fatalf("the runner's security context changed: %+v", c)
	}
	// A pool no customer owns selects and tolerates the pool's key alone.
	pool := templatePool(t)
	unowned := buildRunnerPod(pool, "x", "img@"+fakeDigest, nil, placement{dedicated: true, poolID: "pool-p"})
	ours := 0
	for _, tol := range unowned.Spec.Tolerations {
		switch tol.Key {
		case NodeLabelCustomer:
			t.Fatalf("an unowned pool's Pod tolerates a customer's taint: %+v", tol)
		case NodeLabelPool:
			ours++
		}
	}
	if _, ok := unowned.Spec.NodeSelector[NodeLabelCustomer]; ok || unowned.Spec.NodeSelector[NodeLabelPool] != "pool-p" ||
		ours != 1 {
		t.Fatalf("an unowned pool's Pod: selector %v tolerations %+v", unowned.Spec.NodeSelector, unowned.Spec.Tolerations)
	}
}

// affinityTerms decodes the required node selector terms of an affinity.
func affinityTerms(t *testing.T, raw json.RawMessage) []map[string]any {
	t.Helper()
	var aff struct {
		NodeAffinity struct {
			Required struct {
				Terms []map[string]any `json:"nodeSelectorTerms"`
			} `json:"requiredDuringSchedulingIgnoredDuringExecution"`
		} `json:"nodeAffinity"`
	}
	if err := json.Unmarshal(raw, &aff); err != nil {
		t.Fatalf("the affinity %s does not decode: %v", raw, err)
	}
	return aff.NodeAffinity.Required.Terms
}

func keepsOffDedicatedNodes(term map[string]any) bool {
	exprs, _ := term["matchExpressions"].([]any)
	for _, e := range exprs {
		m, _ := e.(map[string]any)
		if m["key"] == NodeLabelPool && m["operator"] == "DoesNotExist" {
			return true
		}
	}
	return false
}

func TestEveryOtherRunnerKeepsOffEveryDedicatedNodeWhateverItTolerates(t *testing.T) {
	pool := templatePool(t)
	// A wildcard toleration tolerates every taint — every customer's
	// dedicated nodes' among them. The affinity is what keeps it off.
	pool.Spec.Template.Tolerations = []Toleration{{Operator: "Exists"}}
	pod := buildRunnerPod(pool, "x", "img@"+fakeDigest, nil, placement{})
	terms := affinityTerms(t, pod.Spec.Affinity)
	if len(terms) != 1 || !keepsOffDedicatedNodes(terms[0]) {
		t.Fatalf("a shared pool's runner Pod has terms %v; want one keeping it off %s nodes", terms, NodeLabelPool)
	}
	if _, ok := pod.Spec.NodeSelector[NodeLabelPool]; ok {
		t.Fatal("a shared pool's runner selects a dedicated node")
	}

	// A template affinity of its own: every alternative it offers gets the
	// requirement, and the rest of it is kept as written.
	pool.Spec.Template.Affinity = json.RawMessage(`{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":` +
		`{"nodeSelectorTerms":[{"matchExpressions":[{"key":"zone","operator":"In","values":["a"]}]},` +
		`{"matchFields":[{"key":"metadata.name","operator":"In","values":["n1"]}]}]},` +
		`"preferredDuringSchedulingIgnoredDuringExecution":[{"weight":5,"preference":{"matchExpressions":` +
		`[{"key":"disk","operator":"In","values":["ssd"]}]}}]},` +
		`"podAntiAffinity":{"preferredDuringSchedulingIgnoredDuringExecution":[]}}`)
	pod = buildRunnerPod(pool, "x", "img@"+fakeDigest, nil, placement{})
	terms = affinityTerms(t, pod.Spec.Affinity)
	if len(terms) != 2 || !keepsOffDedicatedNodes(terms[0]) || !keepsOffDedicatedNodes(terms[1]) {
		t.Fatalf("terms %v; want both alternatives kept off dedicated nodes", terms)
	}
	for _, keep := range []string{`"zone"`, `"metadata.name"`, `"preferredDuringSchedulingIgnoredDuringExecution"`,
		`"podAntiAffinity"`, `"weight":5`} {
		if !strings.Contains(string(pod.Spec.Affinity), keep) {
			t.Errorf("the template's %s was dropped: %s", keep, pod.Spec.Affinity)
		}
	}
	// And a dedicated pool's runner has no such requirement: it selects its
	// own nodes.
	if d := dedicatedPod(t, RunnerTemplate{}); len(d.Spec.Affinity) != 0 {
		t.Fatalf("a dedicated pool's runner carries %s", d.Spec.Affinity)
	}
}

func TestATemplateMayNotNameTheControllersPlacementKeys(t *testing.T) {
	base := func() ExecutorPoolSpec {
		return ExecutorPoolSpec{HubURL: "https://hub.example.com", PoolCredentialSecretRef: SecretKeyRef{Name: "c"},
			MaxRunners: 2}.Normalize()
	}
	for name, mutate := range map[string]func(s *ExecutorPoolSpec){
		"a nodeSelector on the customer key": func(s *ExecutorPoolSpec) {
			s.Template.NodeSelector = map[string]string{NodeLabelCustomer: globexCustomer}
		},
		"a nodeSelector on the pool key": func(s *ExecutorPoolSpec) {
			s.Template.NodeSelector = map[string]string{NodeLabelPool: "pool-globex"}
		},
		"a toleration of the customer taint": func(s *ExecutorPoolSpec) {
			s.Template.Tolerations = []Toleration{{Key: NodeLabelCustomer, Operator: "Exists"}}
		},
		"a toleration of the pool taint": func(s *ExecutorPoolSpec) {
			s.Template.Tolerations = []Toleration{{Key: NodeLabelPool, Operator: "Equal", Value: "pool-globex", Effect: "NoSchedule"}}
		},
		"a node affinity on the customer key": func(s *ExecutorPoolSpec) {
			s.Template.Affinity = json.RawMessage(`{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":` +
				`{"nodeSelectorTerms":[{"matchExpressions":[{"key":"cloop.io/customer","operator":"In","values":["` +
				globexCustomer + `"]}]}]}}}`)
		},
		"a pod affinity on the pool label": func(s *ExecutorPoolSpec) {
			s.Template.Affinity = json.RawMessage(`{"podAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":` +
				`[{"labelSelector":{"matchLabels":{"cloop.io/pool":"pool-globex"}},"topologyKey":"kubernetes.io/hostname"}]}}`)
		},
		"a runner label dressing it as a customer's": func(s *ExecutorPoolSpec) {
			s.RunnerLabels = map[string]string{NodeLabelCustomer: globexCustomer}
		},
		"a customer that is not an id": func(s *ExecutorPoolSpec) { s.Customer = "globex" },
	} {
		s := base()
		mutate(&s)
		if problems := s.Normalize().Validate(); len(problems) == 0 {
			t.Errorf("%s was accepted", name)
		}
	}
	ok := base()
	ok.Customer = acmeCustomer
	ok.Template.NodeSelector = map[string]string{"disk": "ssd"}
	ok.Template.Tolerations = []Toleration{{Operator: "Exists"}}
	if problems := ok.Normalize().Validate(); len(problems) != 0 {
		t.Fatalf("a pool with a customer and an ordinary template: %v", problems)
	}
}

func TestDedicatedNodesAreBoundedAndSizedFromTheDemand(t *testing.T) {
	spec := func(d DedicatedNodes) ExecutorPoolSpec {
		return ExecutorPoolSpec{HubURL: "https://hub.example.com", PoolCredentialSecretRef: SecretKeyRef{Name: "c"},
			MaxRunners: 4, DedicatedNodes: &d}.Normalize()
	}
	good := spec(DedicatedNodes{VMSize: "Standard_D4s_v5", MinNodes: 1, MaxNodes: 3, Zones: []string{"2", "1", "2"}})
	if p := good.Validate(); len(p) != 0 {
		t.Fatalf("a good node pool: %v", p)
	}
	dn := good.DedicatedNodes
	if dn.RunnersPerNode != 1 || dn.ScaleDownDelay != DefaultNodeScaleDownDelay || !reflect.DeepEqual(dn.Zones, []string{"1", "2"}) {
		t.Fatalf("defaults %+v", dn)
	}
	for _, c := range []struct{ runners, want int }{{0, 1}, {1, 1}, {3, 3}, {9, 3}} {
		if got := dn.NodesFor(c.runners); got != c.want {
			t.Errorf("NodesFor(%d) = %d, want %d", c.runners, got, c.want)
		}
	}
	pair := spec(DedicatedNodes{MaxNodes: 10, RunnersPerNode: 4}).DedicatedNodes
	if got := pair.NodesFor(9); got != 3 {
		t.Errorf("9 runners at 4 a node want %d nodes, not 3", got)
	}
	for name, d := range map[string]DedicatedNodes{
		"min over max":       {MinNodes: 4, MaxNodes: 2},
		"no max":             {},
		"max past ceiling":   {MaxNodes: 1001},
		"a VM size injected": {MaxNodes: 1, VMSize: "Standard D4"},
		"a zone injected":    {MaxNodes: 1, Zones: []string{"1;rm"}},
		"too many zones":     {MaxNodes: 1, Zones: []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}},
		"a day and a second": {MaxNodes: 1, ScaleDownDelay: "24h1s"},
		"runners per node":   {MaxNodes: 1, RunnersPerNode: 251},
	} {
		if p := spec(d).Validate(); len(p) == 0 {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestATemplateNamingAnotherPoolsNodesIsRefused(t *testing.T) {
	f := foreignNodes{pools: map[string]bool{"pool-globex": true}, customers: map[string]bool{globexCustomer: true},
		nodePools: map[string]bool{"cp0123456789": true, "cpacmeacme12": true}}
	own := "cpacmeacme12"
	for name, tmpl := range map[string]RunnerTemplate{
		"another pool's agent pool by AKS's label": {NodeSelector: map[string]string{labelAgentPool: "cp0123456789"}},
		"…by its short label":                      {NodeSelector: map[string]string{labelAgentPoolShort: "cp0123456789"}},
		"a toleration naming another pool":         {Tolerations: []Toleration{{Key: NodeLabelPool, Operator: "Equal", Value: "pool-globex"}}},
		"an affinity naming another customer": {Affinity: json.RawMessage(`{"nodeAffinity":{"preferredDuringSchedulingIgnoredDuringExecution":` +
			`[{"weight":1,"preference":{"matchExpressions":[{"key":"team","operator":"In","values":["` + globexCustomer + `"]}]}}]}}`)},
		"an affinity naming another agent pool": {Affinity: json.RawMessage(`{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":` +
			`{"nodeSelectorTerms":[{"matchExpressions":[{"key":"agentpool","operator":"In","values":["cp0123456789"]}]}]}}}`)},
	} {
		if p := foreignPlacement(tmpl, f, own); len(p) == 0 {
			t.Errorf("%s was not refused", name)
		}
	}
	for name, tmpl := range map[string]RunnerTemplate{
		"its own agent pool":   {NodeSelector: map[string]string{labelAgentPool: own}},
		"an ordinary selector": {NodeSelector: map[string]string{"disk": "ssd"}},
	} {
		if p := foreignPlacement(tmpl, f, own); len(p) != 0 {
			t.Errorf("%s was refused: %v", name, p)
		}
	}
}

func TestTheNodeGroupIsNamedAndTaggedForItsPool(t *testing.T) {
	name := nodeGroupName("pool-abcdefghijklmnop")
	if len(name) != 12 || !strings.HasPrefix(name, "cp") || name != nodeGroupName(" pool-abcdefghijklmnop ") {
		t.Fatalf("node group name %q", name)
	}
	if nodeGroupName("pool-a") == nodeGroupName("pool-b") {
		t.Fatal("two pools share a node group name")
	}
	g := NodeGroup{Name: name, PoolID: "pool-abcdefghijklmnop", Customer: acmeCustomer, Hub: "hub-0123456789abcdef",
		Namespace: "runners", ExecutorPool: "acme"}
	if got := g.Taints(); !reflect.DeepEqual(got, []string{"cloop.io/customer=" + acmeCustomer + ":NoSchedule",
		"cloop.io/pool=pool-abcdefghijklmnop:NoSchedule"}) {
		t.Fatalf("taints %v", got)
	}
	tags := g.Tags()
	if tags[TagCustomer] != acmeCustomer || tags[TagPool] != g.PoolID || tags[TagHub] != g.Hub ||
		tags[TagNamespace] != "runners" || tags[TagExecutorPool] != "acme" {
		t.Fatalf("tags %v", tags)
	}
	g.Customer = ""
	if g.Tags()[TagCustomer] != TagCustomerProvider || len(g.Taints()) != 1 {
		t.Fatalf("an unowned pool's group: tags %v taints %v", g.Tags(), g.Taints())
	}
	if !ownedBy(tags, NodeGroup{PoolID: "pool-abcdefghijklmnop", Namespace: "runners", ExecutorPool: "acme"}) ||
		ownedBy(tags, NodeGroup{PoolID: "pool-abcdefghijklmnop", Namespace: "runners", ExecutorPool: "other"}) ||
		ownedBy(map[string]string{}, NodeGroup{}) {
		t.Fatal("ownership by tags is wrong")
	}
}
