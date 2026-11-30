package kube_test

// autoscale_test.go: the hub chart's HorizontalPodAutoscaler on a real cluster
// (Task 20532).
//
// deploy/helm/hub_chart_test.go holds the rendered objects to what a hub
// cluster needs. What only a cluster shows is here: that turning the
// autoscaler on for a running release, every `helm upgrade` after, and a `helm
// rollback` to a release installed with it on, leave the replica count where
// the autoscaler put it, or at its floor, instead of dropping the hub to one
// replica; that the autoscaler can read the hub Pods' use with the requests the
// chart gives them; and that the replicas it adds and removes are members of
// one hub cluster with one leader.
//
// It needs the cluster's resource metrics API: CI installs metrics-server on
// its kind cluster for it; k3s serves one of its own.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// TestTheHubAutoscalesOnOneNode turns the chart's autoscaler on for the
// release, has it scale the hub out to its ceiling and back to its floor, and
// turns it off again, leaving the release with the replicas it had.
func TestTheHubAutoscalesOnOneNode(t *testing.T) {
	x := autoscaleTool(t)
	// The budget leaves room, inside `go test -timeout` (CI: 30m for two
	// tests), for the cleanup's own minutes: a test that overran it would be
	// killed before putting the release back.
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()

	release := envOr(releaseEnv, "cloop")
	ns := envOr(namespaceEnv, "cloop")
	fullname := hubFullname(release)
	selector := hubSelector(release)
	values := releaseValues(ctx, x, release, ns)
	if on, _ := dig(values, "autoscaling", "enabled").(bool); on {
		t.Fatalf("release %s already runs an autoscaler; this test turns one on and off again", release)
	}
	if on, _ := dig(values, "persistence", "enabled").(bool); !on {
		t.Fatalf("release %s keeps no volume; replicas need one to share", release)
	}
	before := deploymentReplicas(ctx, x, ns, fullname)
	// The ceiling is one above where the autoscaler takes over, so scaling out
	// adds a member rather than finding the hub there already.
	const floor = 2
	kept := max(before, floor)
	ceiling := kept + 1
	t.Logf("the hub runs %d replica(s) before the autoscaler; it will keep %d to %d", before, floor, ceiling)

	// Whatever happens below, the release ends as it began: no autoscaler, and
	// the replicaCount it had. The autoscaling values the test set stay in the
	// release's values (--reuse-values keeps everything a test sets), inert
	// while autoscaling.enabled is false.
	restored := false
	restore := func(ctx context.Context) {
		if restored {
			return
		}
		upgradeHub(ctx, t, x, release, ns, fullname, []string{"autoscaling.enabled=false"}, nil)
		// Helm updates the Deployment before it deletes the autoscaler, so an
		// autoscaler that acts in between leaves the count it chose (see
		// deploy/README.md). The same upgrade again puts replicaCount back.
		if !replicasSettle(ctx, x, ns, fullname, before, time.Minute) {
			t.Logf("the autoscaler acted between Helm's update of the Deployment and its own deletion; upgrading again")
			upgradeHub(ctx, t, x, release, ns, fullname, nil, nil)
		}
		restored = true
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		restore(ctx)
	})

	waitForMetrics(ctx, t, x, ns, selector)

	// ── Turning it on keeps the count ───────────────────────────────────────
	// A CPU target of 1% is one every hub exceeds idle, so the autoscaler
	// wants the ceiling; both directions are made fast, for the test.
	on := filepath.Join(t.TempDir(), "autoscaling.yaml")
	writeValues(t, on, map[string]any{"autoscaling": fastAutoscaler(floor, ceiling)})
	seen := watchReplicas(ctx, t, x, ns, fullname)
	upgradeHub(ctx, t, x, release, ns, fullname, nil, []string{on})
	if got := seen.stop(); got.lowest < kept {
		t.Fatalf("turning the autoscaler on took the hub from %d replicas down to %d (every count seen: %v); "+
			"the chart must render the count the Deployment has, within the autoscaler's bounds", before, got.lowest, got.all)
	}
	if got := renderedReplicas(ctx, t, x, release, ns); got != strconv.Itoa(kept) {
		t.Fatalf("the upgrade rendered replicas %q, want the live count %d held within %d..%d", got, kept, floor, ceiling)
	}
	t.Logf("turning the autoscaler on left the hub at %d replicas", kept)

	awaitCPUReading(ctx, t, x, ns, fullname)

	// ── Out to the ceiling, one cluster ─────────────────────────────────────
	awaitHubReplicas(ctx, t, x, ns, fullname, selector, ceiling)
	expectOneHubCluster(ctx, t, x, ns, fullname, selector, ceiling, "after scaling out")

	// ── A later upgrade leaves the autoscaler's count alone ─────────────────
	seen = watchReplicas(ctx, t, x, ns, fullname)
	upgradeHub(ctx, t, x, release, ns, fullname, nil, nil)
	if got := seen.stop(); got.lowest < ceiling {
		t.Fatalf("a helm upgrade took the autoscaled hub from %d replicas down to %d (every count seen: %v)",
			ceiling, got.lowest, got.all)
	}
	t.Logf("a helm upgrade left the autoscaled hub at %d replicas", ceiling)

	// ── Back in to the floor, handing over as it goes ───────────────────────
	// 10000% is a target nothing reaches, so the autoscaler wants the floor.
	upgradeHub(ctx, t, x, release, ns, fullname, []string{"autoscaling.targetCPUUtilizationPercentage=10000"}, nil)
	awaitHubReplicas(ctx, t, x, ns, fullname, selector, floor)
	expectOneHubCluster(ctx, t, x, ns, fullname, selector, floor, "after scaling in")

	// ── Off again: the release's own count ──────────────────────────────────
	restore(ctx)
	if _, err := x.kubectlMay(ctx, "get", "hpa", "-n", ns, fullname); err == nil {
		t.Fatal("turning the autoscaler off left its HorizontalPodAutoscaler behind")
	}
	awaitHubReplicas(ctx, t, x, ns, fullname, selector, before)
	t.Logf("turning the autoscaler off gave the hub its %d replica(s) back", before)
}

// TestRollingBackAnAutoscaledInstallKeepsItsFloor installs a second hub with
// the autoscaler on from the start, lets the autoscaler raise it, upgrades it,
// and rolls it back to the install. `helm rollback` applies the stored
// revision without rendering it again, so an install stored without a replica
// count would have Helm remove the field and drop the hub to one replica.
func TestRollingBackAnAutoscaledInstallKeepsItsFloor(t *testing.T) {
	x := autoscaleTool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	keep := os.Getenv(keepEnv) != ""

	// The image the installed release runs, which the nodes already hold.
	main := releaseValues(ctx, x, envOr(releaseEnv, "cloop"), envOr(namespaceEnv, "cloop"))
	image := map[string]any{}
	for _, k := range []string{"repository", "tag", "pullPolicy"} {
		if v, ok := dig(main, "image", k).(string); ok && v != "" {
			image[k] = v
		}
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	ns := "cloop-e2e-autoscale-" + stamp
	release := "e2e-as-" + stamp
	fullname := hubFullname(release)
	selector := hubSelector(release)
	const floor, ceiling = 2, 3

	x.kubectl(ctx, "create", "namespace", ns)
	if !keep {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			x.run(ctx, nil, true, "helm", "uninstall", release, "-n", ns, "--wait", "--timeout", "2m")
			x.run(ctx, nil, true, "kubectl", "delete", "namespace", ns, "--wait=false")
		})
	}
	values := filepath.Join(t.TempDir(), "install.yaml")
	writeValues(t, values, map[string]any{
		"image":   image,
		"secrets": map[string]any{"create": true, "secretKey": randomAlnum(t, 40), "uiToken": randomAlnum(t, 40)},
		// Workloads in the test's own namespace, so deleting it takes
		// everything this hub made with it.
		"executor":    map[string]any{"kubernetes": map[string]any{"enabled": true, "namespace": ns}},
		"autoscaling": fastAutoscaler(floor, ceiling),
	})
	x.run(ctx, nil, false, "helm", "install", release, filepath.Join(repoRoot(t), "deploy/helm/cloop-hub"),
		"--namespace", ns, "-f", values, "--wait", "--timeout", "5m")
	if got := renderedReplicas(ctx, t, x, release, ns); got != strconv.Itoa(floor) {
		t.Fatalf("the install rendered replicas %q; where Helm reaches the cluster a first install must render "+
			"minReplicas (%d), or a rollback to it removes the field", got, floor)
	}
	waitForMetrics(ctx, t, x, ns, selector)
	awaitHubReplicas(ctx, t, x, ns, fullname, selector, ceiling)

	upgradeHub(ctx, t, x, release, ns, fullname, nil, nil)
	if got := renderedReplicas(ctx, t, x, release, ns); got != strconv.Itoa(ceiling) {
		t.Fatalf("the upgrade rendered replicas %q, want the live count %d", got, ceiling)
	}

	seen := watchReplicas(ctx, t, x, ns, fullname)
	x.run(ctx, nil, false, "helm", "rollback", release, "1", "-n", ns, "--wait", "--timeout", "5m")
	got := seen.stop()
	if got.lowest < floor {
		t.Fatalf("rolling back to the install took the hub from %d replicas down to %d (every count seen: %v)",
			ceiling, got.lowest, got.all)
	}
	t.Logf("rolling back to the install kept the hub at %d or more (every count seen: %v)", floor, got.all)
	// The rollback restored the install's count; the autoscaler raises it again.
	awaitHubReplicas(ctx, t, x, ns, fullname, selector, ceiling)
	expectOneHubCluster(ctx, t, x, ns, fullname, selector, ceiling, "after the rollback")
}

// autoscaleTool skips without a cluster, and checks the tools these tests use.
func autoscaleTool(t *testing.T) tool {
	t.Helper()
	kubeconfig := os.Getenv(kubeconfigEnv)
	if kubeconfig == "" {
		t.Skipf("set %s to a throwaway cluster's kubeconfig to run this", kubeconfigEnv)
	}
	for _, bin := range []string{"kubectl", "helm"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Fatalf("%s is not on PATH: %v", bin, err)
		}
	}
	return tool{t: t, kubeconfig: kubeconfig}
}

func hubFullname(release string) string {
	if strings.Contains(release, "cloop-hub") {
		return release
	}
	return release + "-cloop-hub"
}

func hubSelector(release string) string {
	return "app.kubernetes.io/name=cloop-hub,app.kubernetes.io/instance=" + release
}

// fastAutoscaler is autoscaling values that want the ceiling (a CPU target of
// 1%, which every hub exceeds idle) and act at once in both directions.
func fastAutoscaler(floor, ceiling int) map[string]any {
	fast := map[string]any{"stabilizationWindowSeconds": 0,
		"policies": []any{map[string]any{"type": "Pods", "value": 3, "periodSeconds": 15}}}
	return map[string]any{
		"enabled": true, "minReplicas": floor, "maxReplicas": ceiling,
		"targetCPUUtilizationPercentage": 1,
		"behavior":                       map[string]any{"scaleUp": fast, "scaleDown": fast},
	}
}

// within is d, or what is left of ctx's time if that is less.
func within(ctx context.Context, d time.Duration) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left < d {
			return max(left, time.Second)
		}
	}
	return d
}

// waitForMetrics waits until the resource metrics API reports the hub's Pods,
// which is what the autoscaler reads.
func waitForMetrics(ctx context.Context, t *testing.T, x tool, ns, selector string) {
	t.Helper()
	waitFor(t, "the resource metrics API to report the hub's Pods (install metrics-server; on kind it "+
		"needs --kubelet-insecure-tls)", within(ctx, 5*time.Minute), func() (bool, string) {
		out, err := x.kubectlMay(ctx, "top", "pods", "-n", ns, "-l", selector, "--no-headers")
		return err == nil && strings.TrimSpace(out) != "", out
	})
}

// awaitCPUReading waits until the autoscaler is active and reads the hub Pods'
// CPU, which it can only do when every container in them requests CPU.
func awaitCPUReading(ctx context.Context, t *testing.T, x tool, ns, fullname string) {
	t.Helper()
	var hpa struct {
		Status struct {
			CurrentMetrics []struct {
				Resource struct {
					Name    string `json:"name"`
					Current struct {
						AverageUtilization *int `json:"averageUtilization"`
					} `json:"current"`
				} `json:"resource"`
			} `json:"currentMetrics"`
			Conditions []struct {
				Type, Status, Reason, Message string
			} `json:"conditions"`
		} `json:"status"`
	}
	waitFor(t, "the autoscaler to read the hub Pods' CPU", within(ctx, 4*time.Minute), func() (bool, string) {
		out, err := x.kubectlMay(ctx, "get", "hpa", "-n", ns, fullname, "-o", "json")
		if err != nil || json.Unmarshal([]byte(out), &hpa) != nil {
			return false, out
		}
		active := false
		var why []string
		for _, c := range hpa.Status.Conditions {
			why = append(why, c.Type+"="+c.Status+" ("+c.Reason+": "+c.Message+")")
			if c.Type == "ScalingActive" && c.Status == "True" {
				active = true
			}
		}
		for _, m := range hpa.Status.CurrentMetrics {
			if active && m.Resource.Name == "cpu" && m.Resource.Current.AverageUtilization != nil {
				t.Logf("the autoscaler reads %d%% CPU across the hub Pods", *m.Resource.Current.AverageUtilization)
				return true, ""
			}
		}
		return false, strings.Join(why, "; ")
	})
}

// replicasSettle reports whether the Deployment asks for want replicas within d.
func replicasSettle(ctx context.Context, x tool, ns, fullname string, want int, d time.Duration) bool {
	deadline := time.Now().Add(within(ctx, d))
	for {
		out, err := x.kubectlMay(ctx, "get", "deploy", "-n", ns, fullname, "-o", "jsonpath={.spec.replicas}")
		if err == nil && strings.TrimSpace(out) == strconv.Itoa(want) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(2 * time.Second)
	}
}

// upgradeHub is `helm upgrade --reuse-values --wait` of the release with sets
// and values files, then a wait for its rollout.
func upgradeHub(ctx context.Context, t *testing.T, x tool, release, ns, fullname string, sets, files []string) {
	t.Helper()
	args := []string{"upgrade", release, filepath.Join(repoRoot(t), "deploy/helm/cloop-hub"),
		"--namespace", ns, "--reuse-values", "--wait", "--timeout", "5m"}
	for _, f := range files {
		args = append(args, "-f", f)
	}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	x.run(ctx, nil, false, "helm", args...)
	x.kubectl(ctx, "rollout", "status", "-n", ns, "deploy/"+fullname, "--timeout=5m")
}

func writeValues(t *testing.T, path string, v any) {
	t.Helper()
	b, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func deploymentReplicas(ctx context.Context, x tool, ns, fullname string) int {
	x.t.Helper()
	out := x.out(ctx, "get", "deploy", "-n", ns, fullname, "-o", "jsonpath={.spec.replicas}")
	n, err := strconv.Atoi(out)
	if err != nil {
		x.t.Fatalf("the Deployment's replica count %q: %v", out, err)
	}
	return n
}

// renderedReplicas is the replica count the release's last upgrade rendered
// into the Deployment, "" for none.
func renderedReplicas(ctx context.Context, t *testing.T, x tool, release, ns string) string {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(x.stdout(ctx, "helm", "get", "manifest", release, "-n", ns)))
	for {
		var d struct {
			Kind string `yaml:"kind"`
			Spec struct {
				Replicas *int `yaml:"replicas"`
			} `yaml:"spec"`
		}
		if err := dec.Decode(&d); err != nil {
			t.Fatalf("the release's manifest holds no Deployment: %v", err)
		}
		if d.Kind == "Deployment" {
			if d.Spec.Replicas == nil {
				return ""
			}
			return strconv.Itoa(*d.Spec.Replicas)
		}
	}
}

// replicaWatch records every replica count the Deployment's spec passes
// through, from a `kubectl get --watch` started before what it observes.
type replicaWatch struct {
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	counts []int
}

type replicaCounts struct {
	lowest int
	all    []int
}

func watchReplicas(ctx context.Context, t *testing.T, x tool, ns, fullname string) *replicaWatch {
	t.Helper()
	wctx, cancel := context.WithCancel(ctx)
	w := &replicaWatch{cancel: cancel, done: make(chan struct{})}
	cmd := exec.CommandContext(wctx, "kubectl", "get", "deploy", "-n", ns, fullname, "--watch",
		"--output-watch-events=false", "-o", `jsonpath={.spec.replicas}{"\n"}`)
	cmd.Env = append(toolEnv(), "KUBECONFIG="+x.kubeconfig)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	first := make(chan struct{})
	go func() {
		defer close(w.done)
		defer func() { _ = cmd.Wait() }()
		var line []byte
		buf := make([]byte, 256)
		signalled := false
		for {
			n, err := out.Read(buf)
			for _, b := range buf[:n] {
				if b != '\n' {
					line = append(line, b)
					continue
				}
				if v, err := strconv.Atoi(strings.TrimSpace(string(line))); err == nil {
					w.mu.Lock()
					w.counts = append(w.counts, v)
					w.mu.Unlock()
					if !signalled {
						signalled = true
						close(first)
					}
				}
				line = line[:0]
			}
			if err != nil {
				if !signalled {
					close(first)
				}
				return
			}
		}
	}()
	// The watch's first line is the count as it stands, so once it is in, any
	// change from here on is seen.
	select {
	case <-first:
	case <-time.After(time.Minute):
		cancel()
		t.Fatal("kubectl get --watch printed nothing for a minute")
	}
	return w
}

// stop ends the watch a little after what it observed, so a change that
// follows the upgrade's return — a Deployment controller catching up — is in.
// lowest is the lowest count the spec took after the watch began, or the count
// it began at if the spec never changed: the count before the upgrade is not
// the upgrade's doing.
func (w *replicaWatch) stop() replicaCounts {
	time.Sleep(5 * time.Second)
	w.cancel()
	<-w.done
	w.mu.Lock()
	defer w.mu.Unlock()
	res := replicaCounts{all: append([]int(nil), w.counts...)}
	after := w.counts
	if len(after) > 1 {
		after = after[1:]
	}
	for i, c := range after {
		if i == 0 || c < res.lowest {
			res.lowest = c
		}
	}
	return res
}

// awaitHubReplicas waits until the Deployment asks for want replicas and
// exactly that many hub Pods are running and ready, none still terminating.
func awaitHubReplicas(ctx context.Context, t *testing.T, x tool, ns, fullname, selector string, want int) {
	t.Helper()
	waitFor(t, fmt.Sprintf("the hub to run %d ready replicas", want), within(ctx, 5*time.Minute), func() (bool, string) {
		spec, err := x.kubectlMay(ctx, "get", "deploy", "-n", ns, fullname, "-o",
			"jsonpath={.spec.replicas} {.status.readyReplicas}")
		if err != nil {
			return false, spec
		}
		pods, err := x.kubectlMay(ctx, "get", "pods", "-n", ns, "-l", selector, "-o",
			`jsonpath={range .items[*]}{.metadata.name} {.metadata.deletionTimestamp} {.status.phase}{"\n"}{end}`)
		if err != nil {
			return false, pods
		}
		running := 0
		for _, l := range strings.Split(strings.TrimSpace(pods), "\n") {
			if f := strings.Fields(l); len(f) == 2 && f[1] == "Running" {
				running++
			} else if l != "" {
				return false, fmt.Sprintf("spec/ready %s; a Pod is not plainly running: %q", spec, l)
			}
		}
		return strings.TrimSpace(spec) == fmt.Sprintf("%d %d", want, want) && running == want,
			fmt.Sprintf("spec/ready %s, %d running", spec, running)
	})
}

// expectOneHubCluster asserts that every running replica is a live member of
// one hub cluster with exactly one leader, and that they share one node, which
// proves something only on a cluster of more than one.
func expectOneHubCluster(ctx context.Context, t *testing.T, x tool, ns, fullname, selector string, want int, when string) {
	t.Helper()
	waitFor(t, fmt.Sprintf("%d live members and one leader %s", want, when), within(ctx, 2*time.Minute), func() (bool, string) {
		// Tolerant of a failed exec: it can land on a Pod still on its way out.
		out, err := x.kubectlMay(ctx, "exec", "-n", ns, "deploy/"+fullname, "--",
			"/usr/local/bin/cloop", "hub", "cluster", "status", "--json")
		if err != nil {
			return false, out
		}
		var status struct {
			Members []struct {
				ID     string `json:"id"`
				Alive  bool   `json:"alive"`
				Leader bool   `json:"leader"`
			} `json:"members"`
		}
		if err := json.Unmarshal([]byte(out), &status); err != nil {
			return false, out
		}
		live, leaders := 0, 0
		for _, m := range status.Members {
			if m.Alive {
				live++
				if m.Leader {
					leaders++
				}
			}
		}
		return live == want && leaders == 1, fmt.Sprintf("%d live, %d leading", live, leaders)
	})
	nodes := x.out(ctx, "get", "pods", "-n", ns, "-l", selector, "-o", `jsonpath={range .items[*]}{.spec.nodeName}{"\n"}{end}`)
	distinct := map[string]bool{}
	for _, n := range strings.Fields(nodes) {
		distinct[n] = true
	}
	if len(distinct) != 1 {
		t.Fatalf("the hub's replicas run on %d nodes %s (%v); they share one database and must share one node",
			len(distinct), when, distinct)
	}
	if n := strings.Fields(x.out(ctx, "get", "nodes", "-o", "name")); len(n) < 2 {
		// Nothing could have put them anywhere else; deploy/helm's
		// hub_chart_test.go is what checks the co-location term.
		t.Logf("%d live members and one leader %s (the cluster has one node, so the pinning is not tested here)", want, when)
		return
	}
	t.Logf("%d live members, one leader, one node %s", want, when)
}
