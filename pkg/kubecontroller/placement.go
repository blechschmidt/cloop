package kubecontroller

// placement.go decides which nodes a runner Pod may land on (Task 20525).
//
// A pool with dedicatedNodes has nodes of its own, labelled and tainted with
// two keys:
//
//	cloop.io/customer=<customer id>   the customer the hub says owns the pool
//	cloop.io/pool=<hub pool id>       the hub pool
//
// (a pool no customer owns gets the pool's alone). The taints are NoSchedule,
// so nothing lands there that does not tolerate both — and the only Pods the
// controller gives those tolerations are that pool's runners, which also
// select the two labels as a required nodeSelector. Every other runner Pod —
// of a pool without dedicated nodes — carries a required node affinity of
// cloop.io/pool DoesNotExist, so it lands on no pool's dedicated node
// whatever tolerations its template has. Between the two, a run of one
// customer's project is never placed on another customer's nodes: the hub
// hands a customer's pool that customer's runs alone (executorpool.Visible),
// and the controller keeps that pool's runners on that customer's nodes and
// everybody else's off them.
//
// The customer and the pool are the hub's word, from the demand feed the
// controller authenticates with the pool's credential — never the
// ExecutorPool object's. And a template may not name the two keys at all,
// nor a node pool the controller keeps for another pool: Validate refuses the
// keys anywhere in nodeSelector, tolerations or affinity, and the reconcile
// refuses a template naming another pool's node pool by its cloud label
// (foreignPlacement), so an object cannot borrow nodes it was not given.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// The node labels and taints of dedicated nodes, and the cloud tags of the
// node pools that make them.
const (
	NodeLabelCustomer = "cloop.io/customer"
	NodeLabelPool     = "cloop.io/pool"
	// TagCustomer, TagPool and TagHub attribute a node pool's cost: the
	// customer that owns the pool (TagCustomerProvider when none does), the
	// hub pool, and the hub (executorpool.Store.HubID). TagNamespace and
	// TagExecutorPool name the controller's object that keeps it: only a
	// controller serving that namespace ever changes or deletes it.
	TagCustomer         = "cloop-customer"
	TagPool             = "cloop-pool"
	TagHub              = "cloop-hub"
	TagNamespace        = "cloop-namespace"
	TagExecutorPool     = "cloop-executorpool"
	TagCustomerProvider = "provider"
	// taintEffect is the dedicated nodes' taints' effect.
	taintEffect = "NoSchedule"
)

// reservedPlacementKeys are the keys a template may not name in its
// nodeSelector, tolerations or affinity: they are the controller's to set.
var reservedPlacementKeys = []string{NodeLabelCustomer, NodeLabelPool}

// cloudNodePoolLabels are the labels a cloud puts on a node naming its node
// pool: a template naming another pool's node pool by one of them names that
// pool's dedicated nodes.
var cloudNodePoolLabels = []string{"kubernetes.azure.com/agentpool", "agentpool"}

// placement is where a pass's runner Pods go.
type placement struct {
	// dedicated: on the hub pool's own nodes; otherwise on no pool's.
	dedicated bool
	// poolID and customer are the hub's: the labels the Pods select and the
	// taints they tolerate.
	poolID   string
	customer string
	// onePerNode keeps two of the pool's runners off one node, for
	// runnersPerNode 1.
	onePerNode bool
	// exclude are dedicated nodes being removed: no new runner lands there.
	exclude []string
}

// nodeLabels are the labels and taints of a dedicated pool's nodes.
func (p placement) nodeLabels() map[string]string {
	out := map[string]string{NodeLabelPool: p.poolID}
	if p.customer != "" {
		out[NodeLabelCustomer] = p.customer
	}
	return out
}

// taints are the taints of a dedicated pool's nodes, in a fixed order.
func (p placement) taints() []Toleration {
	labels := p.nodeLabels()
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Toleration, 0, len(keys))
	for _, k := range keys {
		out = append(out, Toleration{Key: k, Operator: "Equal", Value: labels[k], Effect: taintEffect})
	}
	return out
}

// applyPlacement puts p on a runner Pod's spec: for a dedicated pool its
// nodes' labels as a required nodeSelector and their taints as tolerations,
// one runner a node when the pool asks for that, and none on a node being
// removed; for every other pool a required node affinity keeping it off
// every pool's dedicated nodes. A template affinity whose shape is not a
// core/v1 Affinity is left as written, for the API server to refuse, and the
// Pod with it: nothing is guessed about it.
func applyPlacement(spec *PodSpec, p placement) {
	if !p.dedicated {
		spec.Affinity, _ = requireOnEveryTerm(spec.Affinity,
			[]map[string]any{{"key": NodeLabelPool, "operator": "DoesNotExist"}}, nil)
		return
	}
	if spec.NodeSelector == nil {
		spec.NodeSelector = map[string]string{}
	}
	for k, v := range p.nodeLabels() {
		spec.NodeSelector[k] = v
	}
	spec.Tolerations = append(spec.Tolerations, p.taints()...)
	if len(p.exclude) > 0 {
		// One requirement per node: a node field selector takes one value
		// with In and NotIn, and the requirements of a term all hold.
		names := append([]string(nil), p.exclude...)
		sort.Strings(names)
		fields := make([]map[string]any, 0, len(names))
		for _, name := range names {
			fields = append(fields, map[string]any{"key": "metadata.name", "operator": "NotIn", "values": []string{name}})
		}
		spec.Affinity, _ = requireOnEveryTerm(spec.Affinity, nil, fields)
	}
	if p.onePerNode {
		spec.Affinity, _ = withPodAntiAffinity(spec.Affinity, map[string]any{
			"labelSelector": map[string]any{"matchLabels": map[string]any{NodeLabelPool: p.poolID}},
			"topologyKey":   "kubernetes.io/hostname"})
	}
}

// decodeAffinity reads an affinity into a map, nil for none; ok is false
// when it is not an object.
func decodeAffinity(affinity json.RawMessage) (map[string]any, bool) {
	root := map[string]any{}
	if len(affinity) == 0 || string(affinity) == "null" {
		return root, true
	}
	if err := json.Unmarshal(affinity, &root); err != nil || root == nil {
		return nil, false
	}
	return root, true
}

// objectAt returns m[key] as an object: a new one when it is absent or null,
// and ok false when it is anything else.
func objectAt(m map[string]any, key string) (map[string]any, bool) {
	switch v := m[key].(type) {
	case nil:
		return map[string]any{}, true
	case map[string]any:
		return v, true
	}
	return nil, false
}

// listAt returns m[key] as a list: empty when it is absent or null, and ok
// false when it is anything else.
func listAt(m map[string]any, key string) ([]any, bool) {
	switch v := m[key].(type) {
	case nil:
		return nil, true
	case []any:
		return v, true
	}
	return nil, false
}

// requireOnEveryTerm adds exprs to the matchExpressions and fields to the
// matchFields of every required node selector term of affinity — the terms
// are alternatives, so to each — or makes the one term it is when there is
// none. ok is false, and affinity returned as it was, when any level of it is
// not the type a core/v1 Affinity has there.
func requireOnEveryTerm(affinity json.RawMessage, exprs, fields []map[string]any) (json.RawMessage, bool) {
	root, ok := decodeAffinity(affinity)
	if !ok {
		return affinity, false
	}
	nodeAff, ok := objectAt(root, "nodeAffinity")
	if !ok {
		return affinity, false
	}
	required, ok := objectAt(nodeAff, "requiredDuringSchedulingIgnoredDuringExecution")
	if !ok {
		return affinity, false
	}
	terms, ok := listAt(required, "nodeSelectorTerms")
	if !ok {
		return affinity, false
	}
	if len(terms) == 0 {
		terms = []any{map[string]any{}}
	}
	for i, t := range terms {
		var term map[string]any
		switch v := t.(type) {
		case nil:
			term = map[string]any{}
		case map[string]any:
			term = v
		default:
			return affinity, false
		}
		if len(exprs) > 0 {
			have, ok := listAt(term, "matchExpressions")
			if !ok {
				return affinity, false
			}
			for _, e := range exprs {
				have = append(have, e)
			}
			term["matchExpressions"] = have
		}
		if len(fields) > 0 {
			have, ok := listAt(term, "matchFields")
			if !ok {
				return affinity, false
			}
			for _, f := range fields {
				have = append(have, f)
			}
			term["matchFields"] = have
		}
		terms[i] = term
	}
	required["nodeSelectorTerms"] = terms
	nodeAff["requiredDuringSchedulingIgnoredDuringExecution"] = required
	root["nodeAffinity"] = nodeAff
	out, err := json.Marshal(root)
	if err != nil {
		return affinity, false
	}
	return out, true
}

// withPodAntiAffinity adds term to affinity's required pod anti-affinity
// terms; ok is false, and affinity returned as it was, when its shape is not
// a core/v1 Affinity's.
func withPodAntiAffinity(affinity json.RawMessage, term map[string]any) (json.RawMessage, bool) {
	root, ok := decodeAffinity(affinity)
	if !ok {
		return affinity, false
	}
	anti, ok := objectAt(root, "podAntiAffinity")
	if !ok {
		return affinity, false
	}
	terms, ok := listAt(anti, "requiredDuringSchedulingIgnoredDuringExecution")
	if !ok {
		return affinity, false
	}
	anti["requiredDuringSchedulingIgnoredDuringExecution"] = append(terms, term)
	root["podAntiAffinity"] = anti
	out, err := json.Marshal(root)
	if err != nil {
		return affinity, false
	}
	return out, true
}

// affinityProblems checks the parts of a template affinity the controller
// adds to (Task 20525): its node affinity must be a core/v1 NodeAffinity,
// field for field, and its pod anti-affinity a pod anti-affinity's shape. The
// API server would refuse a Pod with anything else; this says so on the pool.
func affinityProblems(affinity json.RawMessage) []string {
	root, ok := decodeAffinity(affinity)
	if !ok {
		return nil // the top-level check in validate says so
	}
	var out []string
	if raw, has := root["nodeAffinity"]; has && raw != nil {
		b, _ := json.Marshal(raw)
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		var na nodeAffinityShape
		if err := dec.Decode(&na); err != nil {
			out = append(out, "spec.template.affinity.nodeAffinity: is not a node affinity: "+err.Error())
		}
	}
	if raw, has := root["podAntiAffinity"]; has && raw != nil {
		anti, ok := raw.(map[string]any)
		if !ok {
			out = append(out, "spec.template.affinity.podAntiAffinity: must be an object")
		} else if _, ok := listAt(anti, "requiredDuringSchedulingIgnoredDuringExecution"); !ok {
			out = append(out, "spec.template.affinity.podAntiAffinity.requiredDuringSchedulingIgnoredDuringExecution: must be a list")
		}
	}
	return out
}

// nodeSelectorRequirement, nodeSelectorTerm and nodeAffinityShape are
// core/v1's, for affinityProblems.
type nodeSelectorRequirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

type nodeSelectorTerm struct {
	MatchExpressions []nodeSelectorRequirement `json:"matchExpressions,omitempty"`
	MatchFields      []nodeSelectorRequirement `json:"matchFields,omitempty"`
}

type nodeAffinityShape struct {
	Required *struct {
		NodeSelectorTerms []nodeSelectorTerm `json:"nodeSelectorTerms"`
	} `json:"requiredDuringSchedulingIgnoredDuringExecution,omitempty"`
	Preferred []struct {
		Weight     int32            `json:"weight"`
		Preference nodeSelectorTerm `json:"preference"`
	} `json:"preferredDuringSchedulingIgnoredDuringExecution,omitempty"`
}

// templateNamesReserved reports where a template names one of the reserved
// keys: in its nodeSelector, a toleration, or anywhere in its affinity.
func templateNamesReserved(t RunnerTemplate) []string {
	var problems []string
	for _, key := range reservedPlacementKeys {
		if _, ok := t.NodeSelector[key]; ok {
			problems = append(problems, fmt.Sprintf("spec.template.nodeSelector: %q is the controller's: "+
				"it places a pool's runners on its dedicated nodes itself, and keeps every other pool's off them", key))
		}
	}
	for i, tol := range t.Tolerations {
		for _, key := range reservedPlacementKeys {
			if tol.Key == key {
				problems = append(problems, fmt.Sprintf("spec.template.tolerations[%d].key: %q is the controller's: "+
					"a pool's runners tolerate its own dedicated nodes' taints, and no other pool's", i, key))
			}
		}
	}
	if names := affinityNames(t.Affinity, func(s string) bool {
		for _, key := range reservedPlacementKeys {
			if s == key || strings.HasPrefix(s, key+"=") {
				return true
			}
		}
		return false
	}); len(names) > 0 {
		problems = append(problems, fmt.Sprintf("spec.template.affinity: names %s, the controller's: dedicated "+
			"nodes are placed by the controller alone", strings.Join(names, ", ")))
	}
	return problems
}

// affinityNames returns the strings in an affinity — keys and values, at any
// depth — that match, deduplicated and sorted.
func affinityNames(affinity json.RawMessage, match func(string) bool) []string {
	if len(affinity) == 0 || string(affinity) == "null" {
		return nil
	}
	var root any
	if err := json.Unmarshal(affinity, &root); err != nil {
		return nil
	}
	found := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				if match(k) {
					found[k] = true
				}
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		case string:
			if match(x) {
				found[x] = true
			}
		}
	}
	walk(root)
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, fmt.Sprintf("%q", k))
	}
	sort.Strings(out)
	return out
}

// foreignNodes is what marks other pools' dedicated nodes, as this
// controller knows them: their hub pools, their customers, and their node
// pools' names.
type foreignNodes struct {
	pools     map[string]bool
	customers map[string]bool
	nodePools map[string]bool
}

// foreignNodesOf collects what marks the dedicated nodes of every pool but
// self that the controller serves.
func (c *Controller) foreignNodesOf(self *ExecutorPool, customer string) foreignNodes {
	out := foreignNodes{pools: map[string]bool{}, customers: map[string]bool{}, nodePools: map[string]bool{}}
	if c.pools == nil {
		return out
	}
	for _, other := range c.pools.list() {
		if other.Metadata.UID == self.Metadata.UID {
			continue
		}
		st := other.Status
		if st.PoolID != "" && st.PoolID != self.Status.PoolID {
			out.pools[st.PoolID] = true
		}
		if st.Customer != "" && st.Customer != customer {
			out.customers[st.Customer] = true
		}
		if st.Nodes != nil && st.Nodes.NodePool != "" {
			out.nodePools[st.Nodes.NodePool] = true
		}
	}
	return out
}

// foreignPlacement reports where a template names another pool's dedicated
// nodes: another pool's or customer's value under a reserved key, or another
// pool's node pool under a cloud's node pool label — in its nodeSelector, its
// tolerations or its affinity. The reconcile refuses such a pool even when
// the CRD's rules did not, for an object written before they existed.
func foreignPlacement(t RunnerTemplate, f foreignNodes, ownNodePool string) []string {
	foreign := func(key, value string) bool {
		switch key {
		case NodeLabelPool:
			return f.pools[value]
		case NodeLabelCustomer:
			return f.customers[value]
		}
		for _, l := range cloudNodePoolLabels {
			if key == l {
				return value != ownNodePool && f.nodePools[value]
			}
		}
		return false
	}
	var problems []string
	keys := make([]string, 0, len(t.NodeSelector))
	for k := range t.NodeSelector {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if foreign(k, t.NodeSelector[k]) {
			problems = append(problems, fmt.Sprintf("spec.template.nodeSelector: %s=%s names another pool's dedicated "+
				"nodes", k, t.NodeSelector[k]))
		}
	}
	for i, tol := range t.Tolerations {
		if foreign(tol.Key, tol.Value) {
			problems = append(problems, fmt.Sprintf("spec.template.tolerations[%d]: tolerates another pool's dedicated "+
				"nodes (%s=%s)", i, tol.Key, tol.Value))
		}
	}
	values := map[string]bool{}
	for v := range f.pools {
		values[v] = true
	}
	for v := range f.customers {
		values[v] = true
	}
	for v := range f.nodePools {
		if v != ownNodePool {
			values[v] = true
		}
	}
	if names := affinityNames(t.Affinity, func(s string) bool { return values[s] }); len(names) > 0 {
		problems = append(problems, fmt.Sprintf("spec.template.affinity: names %s, which marks another pool's "+
			"dedicated nodes", strings.Join(names, ", ")))
	}
	return problems
}
