package kubecontroller

// dedicated_cluster_test.go runs customer-dedicated nodes on a real cluster
// (Task 20525), with the static node provisioner and node labels standing in
// for an AKS agent pool: the CRD refuses a template naming the controller's
// placement keys, the scheduler puts each customer's runners on that
// customer's nodes and no other's, an ordinary pool's runners on no dedicated
// node, and the controller reports the nodes' lifecycle to the hub.
//
// Opt-in, like cluster_test.go: CLOOP_KUBECONTROLLER_E2E=1 and KUBECONFIG
// naming a cluster where the caller may install a CRD, create a namespace and
// label and taint nodes — which the test undoes. Two nodes or more show both
// customers placed; a third shows the ordinary pool placed beside them.
// CLOOP_KUBECONTROLLER_E2E_IMAGE names a runner image whose `cloop` runs (any
// that stays up will do: the runners never reach the fake hubs); without it
// the runner Pods are pause containers that fail to start, which still shows
// where the scheduler put them.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/imagepolicy"
)

func TestDedicatedNodesOnARealCluster(t *testing.T) {
	kubeconfig, rc := clusterKubeconfig(t)
	fastTimings(t)
	if out, err := kubectlIn(t, kubeconfig, CRD(), "apply", "-f", "-"); err != nil {
		t.Fatalf("the API server refused the CRD: %v\n%s", err, out)
	}
	if out, err := kubectlIn(t, kubeconfig, nil, "wait", "--for=condition=Established", "--timeout=60s",
		"crd/"+CRDName); err != nil {
		t.Fatalf("the CRD was not established: %v\n%s", err, out)
	}
	ns := fmt.Sprintf("cloop-dedicated-%d", time.Now().UnixNano()%1e8)
	nsYAML := "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: " + ns + "\n  labels:\n" +
		"    pod-security.kubernetes.io/enforce: restricted\n    pod-security.kubernetes.io/enforce-version: latest\n"
	if out, err := kubectlIn(t, kubeconfig, []byte(nsYAML), "apply", "-f", "-"); err != nil {
		t.Fatalf("namespace: %v\n%s", err, out)
	}
	t.Cleanup(func() { _, _ = kubectlIn(t, kubeconfig, nil, "delete", "namespace", ns, "--wait=false") })
	for i := 0; ; i++ {
		if _, err := kubectlIn(t, kubeconfig, nil, "-n", ns, "get", "serviceaccount", "default"); err == nil {
			break
		}
		if i > 100 {
			t.Fatal("the namespace's default ServiceAccount never appeared")
		}
		time.Sleep(200 * time.Millisecond)
	}
	poolYAML := func(name string, spec map[string]any) []byte {
		b, _ := json.Marshal(map[string]any{"apiVersion": APIVersion, "kind": Kind,
			"metadata": map[string]any{"name": name, "namespace": ns}, "spec": spec})
		return b
	}
	base := func(hubURL string) map[string]any {
		return map[string]any{"hubURL": hubURL, "maxRunners": 1, "scaleDownDelay": "1h",
			"poolCredentialSecretRef": map[string]any{"name": "pool-cred"}}
	}

	// The CRD refuses a template naming the controller's placement keys, and
	// a node pool that is no node pool; Validate refuses the same.
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"selector-customer", func(s map[string]any) {
			s["template"] = map[string]any{"nodeSelector": map[string]any{NodeLabelCustomer: globexCustomer}}
		}, "cloop.io/customer and cloop.io/pool are the controller's"},
		{"toleration-pool", func(s map[string]any) {
			s["template"] = map[string]any{"tolerations": []any{map[string]any{"key": NodeLabelPool, "operator": "Exists"}}}
		}, "cloop.io/customer and cloop.io/pool are the controller's"},
		{"label-customer", func(s map[string]any) {
			s["runnerLabels"] = map[string]any{NodeLabelCustomer: globexCustomer}
		}, "controller's"},
		{"customer-name", func(s map[string]any) { s["customer"] = "globex" }, "customer"},
		{"nodes-min-over-max", func(s map[string]any) {
			s["dedicatedNodes"] = map[string]any{"minNodes": 3, "maxNodes": 1}
		}, "minNodes must not exceed maxNodes"},
		{"nodes-day-long", func(s map[string]any) {
			s["dedicatedNodes"] = map[string]any{"maxNodes": 1, "scaleDownDelay": "25h"}
		}, "scaleDownDelay"},
		{"nodes-zone", func(s map[string]any) {
			s["dedicatedNodes"] = map[string]any{"maxNodes": 1, "zones": []any{"1;x"}}
		}, "zones"},
		{"nodes-no-max", func(s map[string]any) { s["dedicatedNodes"] = map[string]any{"minNodes": 1} }, "maxNodes"},
	} {
		spec := base("https://cloop.example.com")
		tc.mutate(spec)
		out, err := kubectlIn(t, kubeconfig, poolYAML("bad-"+tc.name, spec), "apply", "-f", "-")
		if err == nil {
			t.Errorf("%s: the API server accepted a spec Validate refuses", tc.name)
			continue
		}
		if !strings.Contains(out, tc.want) {
			t.Errorf("%s: refused with %q, want it to name %q", tc.name, out, tc.want)
		}
		var s ExecutorPoolSpec
		b, _ := json.Marshal(spec)
		_ = json.Unmarshal(b, &s)
		if len(s.Normalize().Validate()) == 0 {
			t.Errorf("%s: the API server refuses it and Validate does not", tc.name)
		}
	}

	// The cluster's nodes: the first becomes Acme's, the second Globex's.
	out, err := kubectlIn(t, kubeconfig, nil, "get", "nodes", "-o", "jsonpath={.items[*].metadata.name}")
	if err != nil {
		t.Fatalf("list nodes: %v\n%s", err, out)
	}
	nodes := strings.Fields(out)
	sort.Strings(nodes)
	if len(nodes) == 0 {
		t.Fatal("the cluster has no nodes")
	}
	acme, globex := newFakeHub(t), newFakeHub(t)
	shared, intruder := newFakeHub(t), newFakeHub(t)
	acme.set(func(h *fakeHub) { h.poolID, h.poolName, h.customer = "pool-acmeacmeacmeacme", "acme", acmeCustomer })
	globex.set(func(h *fakeHub) { h.poolID, h.poolName, h.customer = "pool-globexglobexglob", "globex", globexCustomer })
	shared.set(func(h *fakeHub) { h.poolID, h.poolName = "pool-sharedsharedshar", "shared" })
	intruder.set(func(h *fakeHub) { h.poolID, h.poolName = "pool-intruderintruder", "intruder" })
	dedicate := func(node string, h *fakeHub) {
		t.Helper()
		if out, err := kubectlIn(t, kubeconfig, nil, "label", "node", node, "--overwrite",
			NodeLabelCustomer+"="+h.customer, NodeLabelPool+"="+h.poolID); err != nil {
			t.Fatalf("label %s: %v\n%s", node, err, out)
		}
		if out, err := kubectlIn(t, kubeconfig, nil, "taint", "node", node, "--overwrite",
			NodeLabelCustomer+"="+h.customer+":NoSchedule", NodeLabelPool+"="+h.poolID+":NoSchedule"); err != nil {
			t.Fatalf("taint %s: %v\n%s", node, err, out)
		}
		t.Cleanup(func() {
			_, _ = kubectlIn(t, kubeconfig, nil, "taint", "node", node, NodeLabelCustomer+"-", NodeLabelPool+"-")
			_, _ = kubectlIn(t, kubeconfig, nil, "label", "node", node, NodeLabelCustomer+"-", NodeLabelPool+"-")
		})
	}
	acmeNode, globexNode := nodes[0], ""
	dedicate(acmeNode, acme)
	if len(nodes) > 1 {
		globexNode = nodes[1]
		dedicate(globexNode, globex)
	}
	freeNodes := map[string]bool{}
	for _, n := range nodes[min(2, len(nodes)):] {
		freeNodes[n] = true
	}

	secretYAML := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: pool-cred\n  namespace: " + ns +
		"\nstringData:\n  credential: " + fakeCredential + "\n"
	if out, err := kubectlIn(t, kubeconfig, []byte(secretYAML), "apply", "-f", "-"); err != nil {
		t.Fatalf("credential Secret: %v\n%s", err, out)
	}
	image, pull := os.Getenv("CLOOP_KUBECONTROLLER_E2E_IMAGE"), "Never"
	if image == "" {
		image, pull = "registry.k8s.io/pause:3.9", "IfNotPresent"
	}
	template := map[string]any{"image": image, "imagePullPolicy": pull}
	for _, p := range []struct {
		name string
		hub  *fakeHub
		mut  func(map[string]any)
	}{
		{"acme", acme, func(s map[string]any) {
			s["customer"] = acmeCustomer
			s["dedicatedNodes"] = map[string]any{"maxNodes": 1}
		}},
		{"globex", globex, func(s map[string]any) { s["dedicatedNodes"] = map[string]any{"maxNodes": 1} }},
		// An ordinary pool whose runners tolerate every taint — every
		// customer's dedicated nodes' among them — and want three nodes'
		// worth of room: the controller's affinity alone keeps them off.
		{"shared", shared, func(s map[string]any) {
			s["maxRunners"] = 3
			s["template"].(map[string]any)["tolerations"] = []any{map[string]any{"operator": "Exists"}}
		}},
		// An object whose affinity names Acme's customer: the API server
		// takes it (the affinity is passed through), the controller refuses it.
		{"intruder", intruder, func(s map[string]any) {
			s["template"].(map[string]any)["affinity"] = map[string]any{"nodeAffinity": map[string]any{
				"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{"nodeSelectorTerms": []any{
					map[string]any{"matchExpressions": []any{map[string]any{"key": NodeLabelCustomer, "operator": "In",
						"values": []any{acmeCustomer}}}}}}}}
		}},
	} {
		spec := base(p.hub.url())
		tmpl := map[string]any{}
		for k, v := range template {
			tmpl[k] = v
		}
		spec["template"] = tmpl
		p.mut(spec)
		if out, err := kubectlIn(t, kubeconfig, poolYAML(p.name, spec), "apply", "-f", "-"); err != nil {
			t.Fatalf("pool %s: %v\n%s", p.name, err, out)
		}
		p.hub.setDemand(1)
	}
	shared.setDemand(3)

	logs := &logBuf{}
	c, err := New(Options{REST: rc, Namespace: ns, Resync: 5 * time.Second, Logf: logs.logf,
		HubTransport: acme.srv.Client().Transport, ImageResolver: fakeResolver{},
		ImageVerifier:   fakeVerifier{status: imagepolicy.ProvenanceVerified},
		NodeProvisioner: NewStaticProvisioner()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Minute)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s\n%s", what, logs.all())
	}

	// Where the scheduler put every runner Pod it ever placed, by pool.
	placed := map[string]map[string]bool{}
	unscheduled := map[string]string{}
	look := func() {
		t.Helper()
		out, err := kubectlIn(t, kubeconfig, nil, "-n", ns, "get", "pods", "-l", LabelManagedBy+"="+ManagedBy, "-o",
			`jsonpath={range .items[*]}{.metadata.labels.cloop\.dev/executor-pool} {.spec.nodeName} `+
				`{.status.conditions[?(@.type=="PodScheduled")].reason}{"\n"}{end}`)
		if err != nil {
			return
		}
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			f := strings.Fields(line)
			switch {
			case len(f) >= 2 && f[1] != "Unschedulable":
				if placed[f[0]] == nil {
					placed[f[0]] = map[string]bool{}
				}
				placed[f[0]][f[1]] = true
			case len(f) == 2 && f[1] == "Unschedulable":
				unscheduled[f[0]] = f[1]
			}
		}
	}
	waitFor("Acme's runner placed", func() bool { look(); return len(placed["acme"]) > 0 })
	if globexNode != "" {
		waitFor("Globex's runner placed", func() bool { look(); return len(placed["globex"]) > 0 })
	}
	if len(freeNodes) > 0 {
		waitFor("the ordinary pool's runners placed", func() bool {
			look()
			n := 0
			out, err := kubectlIn(t, kubeconfig, nil, "-n", ns, "get", "pods", "-l", LabelPool+"=shared", "-o",
				"jsonpath={range .items[*]}{.spec.nodeName}{\"\\n\"}{end}")
			for _, line := range strings.Fields(out) {
				if line != "" {
					n++
				}
			}
			return err == nil && n >= 3
		})
	} else {
		waitFor("the ordinary pool's runner held off the dedicated nodes", func() bool {
			look()
			return unscheduled["shared"] != "" || len(placed["shared"]) > 0
		})
	}
	// Watch a while longer: a runner placed wrong once is a failure.
	for i := 0; i < 10; i++ {
		look()
		time.Sleep(time.Second)
	}
	for node := range placed["acme"] {
		if node != acmeNode {
			t.Errorf("an Acme runner was placed on %s, not Acme's node %s", node, acmeNode)
		}
	}
	for node := range placed["globex"] {
		if node != globexNode {
			t.Errorf("a Globex runner was placed on %s, not Globex's node %q", node, globexNode)
		}
	}
	for node := range placed["shared"] {
		if node == acmeNode || node == globexNode || !freeNodes[node] {
			t.Errorf("the ordinary pool's runner was placed on %s, a dedicated node", node)
		}
	}
	if len(placed["intruder"]) > 0 {
		t.Errorf("the intruder's runners were placed: %v", placed["intruder"])
	}

	// The intruder is refused at reconcile; the API server let it in.
	waitFor("the intruder Invalid", func() bool {
		out, err := kubectlIn(t, kubeconfig, nil, "-n", ns, "get", Plural+"/intruder", "-o",
			`jsonpath={.status.conditions[?(@.type=="Invalid")].status}|{.status.conditions[?(@.type=="Invalid")].message}`)
		return err == nil && strings.HasPrefix(out, "True|") && strings.Contains(out, NodeLabelCustomer)
	})

	// Acme's status says whose it is and counts its node; its node's life is
	// reported to Acme's hub, and to nobody else's.
	waitFor("Acme's status", func() bool {
		out, err := kubectlIn(t, kubeconfig, nil, "-n", ns, "get", Plural+"/acme", "-o",
			`jsonpath={.status.customer} {.status.nodes.provisioner} {.status.nodes.nodes} {.status.nodes.ready}`)
		return err == nil && strings.TrimSpace(out) == acmeCustomer+" static 1 1"
	})
	waitFor("Acme's node reported to Acme's hub", func() bool {
		rep, n := acme.lastNodeReport()
		return n > 0 && rep.Complete && len(rep.Nodes) == 1 && rep.Nodes[0].Name == acmeNode &&
			!rep.Nodes[0].CreatedAt.IsZero() && !rep.Nodes[0].ReadyAt.IsZero() && rep.Nodes[0].Provisioner == ProvisionerStatic
	})
	if rep, _ := globex.lastNodeReport(); globexNode != "" {
		for _, n := range rep.Nodes {
			if n.Name == acmeNode {
				t.Errorf("Acme's node was reported to Globex's hub")
			}
		}
	}
	if _, n := shared.lastNodeReport(); n != 0 {
		t.Errorf("the ordinary pool reported %d node report(s)", n)
	}
	t.Logf("placed %v; nodes %v", placed, nodes)
}
