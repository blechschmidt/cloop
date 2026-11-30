package serviceprovider_test

// cluster_test.go: the Kubernetes cluster the suite runs on — k3s in docker,
// on a docker network of its own. The server node is the cluster's shared
// node: the executor controller and the cluster's own Pods run there. Every
// other node is a k3s agent the fake Azure starts when the controller asks
// Resource Manager for an AKS agent pool, or grows one, and stops when it
// asks for machines to be deleted: a node that comes and goes with its own
// creation time, its own readiness, and the scale set instance AKS would have
// made as its provider ID. kind cannot add a node to a running cluster, which
// is why this is k3s.
//
// Every node starts with the runner image already in its container store: the
// image's archive is mounted where k3s imports images from at start, as a
// node image would carry it, so a runner never waits for a pull.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// k3sImage is the k3s release the cluster runs, pinned.
const k3sImage = "rancher/k3s:v1.30.4-k3s1"

// k3s is the suite's cluster.
type k3s struct {
	t     *testing.T
	x     tool
	stamp string
	// network is the docker network every node is on; gateway is this
	// host's address on it.
	network, gateway string
	server           string
	token            string
	kubeconfig       string
	// dataDir keeps each node's /var/lib/rancher/k3s beneath it; "" leaves
	// them on anonymous volumes, removed with their containers.
	dataDir  string
	imageTar string

	mu     sync.Mutex
	agents map[string]string // node name → container
}

// agentSpec is one node the fake cloud brings up.
type agentSpec struct {
	Name       string
	ProviderID string
	Labels     map[string]string
	// Taints are key=value:Effect.
	Taints []string
}

// startCluster creates the network and the server node, and returns once the
// server node is Ready.
func startCluster(ctx context.Context, t *testing.T, stamp, dataDir, imageTar string) *k3s {
	t.Helper()
	k := &k3s{t: t, x: tool{t: t}, stamp: stamp, network: "cloop-sp-" + stamp, dataDir: dataDir, imageTar: imageTar,
		token: randomAlnum(t, 40), agents: map[string]string{}}
	k.server = k.network + "-server"
	k.x.run(ctx, nil, false, "docker", "network", "create", "--label", "cloop.e2e="+k.network, k.network)
	t.Cleanup(k.teardown)
	gw := strings.TrimSpace(k.dockerOut(ctx, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", k.network))
	k.gateway = clusterAddress(t, gw)

	args := []string{"run", "-d", "--privileged", "--name", k.server, "--hostname", k.server, "--network", k.network,
		"--label", "cloop.e2e=" + k.network, "--tmpfs", "/run", "--tmpfs", "/var/run",
		"-e", "K3S_TOKEN=" + k.token, "-p", "127.0.0.1::6443"}
	args = append(args, k.volumes(k.server)...)
	args = append(args, k3sImage, "server", "--disable", "traefik", "--disable", "metrics-server",
		"--tls-san", "127.0.0.1", "--node-name", k.server,
		"--kubelet-arg=eviction-hard=nodefs.available<500Mi,imagefs.available<500Mi")
	k.x.run(ctx, nil, false, "docker", args...)

	var port string
	waitFor(t, "the k3s server's API port", time.Minute, func() (bool, string) {
		out, err := k.x.run(ctx, nil, true, "docker", "port", k.server, "6443/tcp")
		if err != nil {
			return false, out
		}
		port = strings.TrimSpace(strings.Split(strings.TrimSpace(out), "\n")[0])
		return strings.HasPrefix(port, "127.0.0.1:"), out
	})
	var raw string
	waitFor(t, "the k3s server's kubeconfig", 2*time.Minute, func() (bool, string) {
		out, err := k.x.run(ctx, nil, true, "docker", "exec", k.server, "cat", "/etc/rancher/k3s/k3s.yaml")
		raw = out
		return err == nil && strings.Contains(out, "server: https://127.0.0.1:6443"), tail(out, 2)
	})
	k.kubeconfig = filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(k.kubeconfig, []byte(strings.Replace(raw, "https://127.0.0.1:6443", "https://"+port, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	k.x.kubeconfig = k.kubeconfig
	waitFor(t, "the server node Ready", 3*time.Minute, func() (bool, string) {
		return k.nodeReady(ctx, k.server), ""
	})
	waitFor(t, "the cluster's DNS", 3*time.Minute, func() (bool, string) {
		out, err := k.x.may(ctx, "-n", "kube-system", "get", "deploy", "coredns", "-o", "jsonpath={.status.readyReplicas}")
		return err == nil && out == "1", out
	})
	return k
}

// volumes are a node's data volume and the runner image archive k3s imports
// at start.
func (k *k3s) volumes(container string) []string {
	var out []string
	if k.dataDir != "" {
		dir := filepath.Join(k.dataDir, container)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			k.t.Fatal(err)
		}
		out = append(out, "-v", dir+":/var/lib/rancher/k3s")
	}
	return append(out, "-v", k.imageTar+":/var/lib/rancher/k3s/agent/images/cloop-sp-runner.tar:ro")
}

func (k *k3s) dockerOut(ctx context.Context, args ...string) string {
	k.t.Helper()
	out, _ := k.x.run(ctx, nil, false, "docker", args...)
	return out
}

// startAgent starts a node and returns at once; the node registers on its
// own. It returns the error rather than failing the test: it runs on the fake
// cloud's goroutines.
func (k *k3s) startAgent(ctx context.Context, a agentSpec) error {
	container := k.network + "-" + a.Name
	args := []string{"run", "-d", "--privileged", "--name", container, "--hostname", a.Name, "--network", k.network,
		"--label", "cloop.e2e=" + k.network, "--tmpfs", "/run", "--tmpfs", "/var/run",
		"-e", "K3S_TOKEN=" + k.token, "-e", "K3S_URL=https://" + k.server + ":6443"}
	args = append(args, k.volumes(container)...)
	args = append(args, k3sImage, "agent", "--node-name", a.Name,
		"--kubelet-arg=provider-id="+a.ProviderID,
		"--kubelet-arg=eviction-hard=nodefs.available<500Mi,imagefs.available<500Mi")
	keys := make([]string, 0, len(a.Labels))
	for key := range a.Labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		args = append(args, "--node-label", key+"="+a.Labels[key])
	}
	for _, taint := range a.Taints {
		args = append(args, "--node-taint", taint)
	}
	if _, stderr, err := k.x.capture(ctx, nil, "docker", args...); err != nil {
		return fmt.Errorf("start node %s: %v: %s", a.Name, err, stderr)
	}
	k.mu.Lock()
	k.agents[a.Name] = container
	k.mu.Unlock()
	return nil
}

// stopAgent removes a node: its machine, then its Node object, as the cloud's
// node lifecycle controller does once the machine is gone.
func (k *k3s) stopAgent(ctx context.Context, name string) error {
	k.mu.Lock()
	container, ok := k.agents[name]
	delete(k.agents, name)
	k.mu.Unlock()
	if !ok {
		return nil
	}
	if _, stderr, err := k.x.capture(ctx, nil, "docker", "rm", "-f", "-v", container); err != nil {
		return fmt.Errorf("remove node %s: %v: %s", name, err, stderr)
	}
	if k.dataDir != "" {
		_ = os.RemoveAll(filepath.Join(k.dataDir, container))
	}
	if _, stderr, err := k.x.capture(ctx, nil, "kubectl", "delete", "node", name, "--ignore-not-found", "--wait=false"); err != nil {
		return fmt.Errorf("delete Node %s: %v: %s", name, err, stderr)
	}
	return nil
}

// nodeReady reports whether node name is Ready.
func (k *k3s) nodeReady(ctx context.Context, name string) bool {
	out, err := k.x.may(ctx, "get", "node", name, "-o", `jsonpath={.status.conditions[?(@.type=="Ready")].status}`)
	return err == nil && out == "True"
}

// node is a Node as the suite reads it.
type node struct {
	Name       string
	UID        string
	ProviderID string
	Labels     map[string]string
	Taints     []string
	Created    time.Time
}

// nodes lists the cluster's nodes now.
func (k *k3s) nodes(ctx context.Context) (map[string]node, error) {
	out, err := k.x.may(ctx, "get", "nodes", "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("list nodes: %v: %s", err, out)
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				UID               string            `json:"uid"`
				Labels            map[string]string `json:"labels"`
				CreationTimestamp time.Time         `json:"creationTimestamp"`
			} `json:"metadata"`
			Spec struct {
				ProviderID string `json:"providerID"`
				Taints     []struct {
					Key, Value, Effect string
				} `json:"taints"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return nil, err
	}
	res := map[string]node{}
	for _, it := range list.Items {
		n := node{Name: it.Metadata.Name, UID: it.Metadata.UID, ProviderID: it.Spec.ProviderID, Labels: it.Metadata.Labels,
			Created: it.Metadata.CreationTimestamp}
		for _, tn := range it.Spec.Taints {
			n.Taints = append(n.Taints, tn.Key+"="+tn.Value+":"+tn.Effect)
		}
		res[n.Name] = n
	}
	return res, nil
}

// logsOf is the tail of a node container's log, for a failed run.
func (k *k3s) logsOf(name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	k.mu.Lock()
	container := k.agents[name]
	k.mu.Unlock()
	if container == "" {
		container = name
	}
	out, _, _ := k.x.capture(ctx, nil, "docker", "logs", "--tail", "40", container)
	return out
}

// teardown removes every container on the network, the network and the
// nodes' data.
func (k *k3s) teardown() {
	if os.Getenv(keepEnv) != "" {
		k.t.Logf("kept docker network %s and its nodes (kubeconfig %s)", k.network, k.kubeconfig)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, _, _ := k.x.capture(ctx, nil, "docker", "ps", "-aq", "--filter", "label=cloop.e2e="+k.network)
	if ids := strings.Fields(out); len(ids) > 0 {
		_, _, _ = k.x.capture(ctx, nil, "docker", append([]string{"rm", "-f", "-v"}, ids...)...)
	}
	_, _, _ = k.x.capture(ctx, nil, "docker", "network", "rm", k.network)
	if k.dataDir != "" {
		// k3s leaves root-owned files; the containers are gone, so a plain
		// removal suffices, and one it cannot finish is left for the
		// operator's own cleanup of the scratch directory.
		_ = os.RemoveAll(k.dataDir)
	}
}
