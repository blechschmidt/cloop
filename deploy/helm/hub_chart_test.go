package helm

// The hub chart's autoscaler (Task 20532), rendered with `helm template` and
// read back as objects.
//
// A HorizontalPodAutoscaler that cannot work fails quietly — it holds the
// Deployment where it is and says why only in its own events — and one the
// chart wires wrongly fights Helm over the replica count or scales replicas
// that are not a hub cluster. So these tests hold the rendered objects to what
// docs/architecture/hub-cluster.md needs of every replica, and every refusal to
// its reason: a refusal that fails for a typo proves nothing.
//
// What needs a cluster — the replica count kept across `helm upgrade`, the
// autoscaler reading metrics and the replicas forming one cluster as it scales
// them — is tests/kube's TestTheHubAutoscalesOnOneNode.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const hubRelease, hubNamespace, hubFullname = "cloop", "cloop", "cloop-cloop-hub"

// hubHelm returns helm, or skips the test; CLOOP_REQUIRE_HELM, which CI sets on
// the job that runs these on purpose, turns the skip into a failure.
func hubHelm(t *testing.T) string {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("CLOOP_REQUIRE_HELM") != "" {
			t.Fatalf("CLOOP_REQUIRE_HELM is set but helm is not on PATH: %v", err)
		}
		t.Skip("helm is not on PATH, so the hub chart cannot be rendered; install helm 3 to run this check (CI requires it)")
	}
	return helm
}

// hubChartDir is deploy/helm/cloop-hub, found from this source file rather than
// the working directory.
func hubChartDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller found no source file")
	}
	return filepath.Join(filepath.Dir(file), "cloop-hub")
}

// renderHub renders chart (the hub chart's directory) with the secrets and the
// executor every install of it needs, plus set, and returns the objects; or
// the render's error with what helm said. Helm's state directories point into a
// temporary directory, so nothing here writes to the developer's home.
func renderHub(t *testing.T, chart string, set ...string) ([]map[string]any, error) {
	t.Helper()
	args := []string{"template", hubRelease, chart, "--namespace", hubNamespace,
		"--set", "secrets.existingSecret=external", "--set", "executor.kubernetes.enabled=true"}
	for _, s := range set {
		args = append(args, "--set", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, hubHelm(t), args...)
	tmp := t.TempDir()
	cmd.Env = append(os.Environ(), "HELM_CACHE_HOME="+filepath.Join(tmp, "cache"),
		"HELM_CONFIG_HOME="+filepath.Join(tmp, "config"), "HELM_DATA_HOME="+filepath.Join(tmp, "data"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New(strings.TrimSpace(err.Error() + "\n" + stderr.String()))
	}
	var docs []map[string]any
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var d map[string]any
		err := dec.Decode(&d)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// Every object after a document that does not decode would be
			// missing, and an assertion that one is absent would pass for it.
			t.Fatalf("helm template's output does not decode: %v", err)
		}
		if d != nil {
			docs = append(docs, d)
		}
	}
	return docs, nil
}

func mustRenderHub(t *testing.T, set ...string) []map[string]any {
	t.Helper()
	docs, err := renderHub(t, hubChartDir(t), set...)
	if err != nil {
		t.Fatalf("helm template with %v: %v", set, err)
	}
	return docs
}

// objectOf returns the one object of kind, or nil.
func objectOf(t *testing.T, docs []map[string]any, kind string) map[string]any {
	t.Helper()
	var found map[string]any
	for _, d := range docs {
		if d["kind"] == kind {
			if found != nil {
				t.Fatalf("the chart rendered more than one %s", kind)
			}
			found = d
		}
	}
	return found
}

// at reads a path of map keys and list indexes.
func at(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[k]
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

// asYAML is v as YAML, for comparing a rendered section with the one expected
// regardless of how each was decoded.
func asYAML(t *testing.T, v any) string {
	t.Helper()
	b, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sameAs(t *testing.T, what string, got any, wantYAML string) {
	t.Helper()
	var want any
	if err := yaml.Unmarshal([]byte(wantYAML), &want); err != nil {
		t.Fatalf("%s: the expected YAML does not parse: %v", what, err)
	}
	if g, w := asYAML(t, got), asYAML(t, want); g != w {
		t.Errorf("%s is\n%s\nwant\n%s", what, g, w)
	}
}

// TestHubChartRunsAFixedReplicaCountWithoutAnAutoscaler: off by default, the
// chart is what it was — replicaCount replicas, no autoscaler.
func TestHubChartRunsAFixedReplicaCountWithoutAnAutoscaler(t *testing.T) {
	for _, tc := range []struct {
		set      []string
		replicas int
		strategy string
	}{
		{nil, 1, "Recreate"},
		{[]string{"replicaCount=3"}, 3, "RollingUpdate"},
	} {
		docs := mustRenderHub(t, tc.set...)
		if hpa := objectOf(t, docs, "HorizontalPodAutoscaler"); hpa != nil {
			t.Errorf("%v: the chart rendered an autoscaler with autoscaling off", tc.set)
		}
		dep := objectOf(t, docs, "Deployment")
		if got := at(dep, "spec", "replicas"); got != tc.replicas {
			t.Errorf("%v: the Deployment asks for %v replicas, want %d", tc.set, got, tc.replicas)
		}
		if got := at(dep, "spec", "strategy", "type"); got != tc.strategy {
			t.Errorf("%v: the Deployment's strategy is %v, want %s", tc.set, got, tc.strategy)
		}
	}
}

// TestHubChartAutoscalerScalesTheHubCluster: with autoscaling on, a v2
// HorizontalPodAutoscaler drives the hub Deployment on CPU, with the chart's
// slow scale-in; the Deployment leaves its replica count to it, whatever
// replicaCount says; and every replica it may add is a hub cluster member like
// any other — rolled, never recreated, and pinned to the node holding the
// volume.
func TestHubChartAutoscalerScalesTheHubCluster(t *testing.T) {
	docs := mustRenderHub(t, "autoscaling.enabled=true", "replicaCount=5")
	hpa := objectOf(t, docs, "HorizontalPodAutoscaler")
	if hpa == nil {
		t.Fatal("autoscaling.enabled rendered no HorizontalPodAutoscaler")
	}
	if hpa["apiVersion"] != "autoscaling/v2" {
		t.Errorf("the autoscaler is %v, want autoscaling/v2", hpa["apiVersion"])
	}
	if at(hpa, "metadata", "name") != hubFullname || at(hpa, "metadata", "namespace") != hubNamespace {
		t.Errorf("the autoscaler is %v in %v, want %s in %s", at(hpa, "metadata", "name"),
			at(hpa, "metadata", "namespace"), hubFullname, hubNamespace)
	}
	dep := objectOf(t, docs, "Deployment")
	sameAs(t, "the autoscaler's target", at(hpa, "spec", "scaleTargetRef"),
		"{apiVersion: apps/v1, kind: Deployment, name: "+at(dep, "metadata", "name").(string)+"}")
	if at(hpa, "spec", "minReplicas") != 2 || at(hpa, "spec", "maxReplicas") != 4 {
		t.Errorf("the autoscaler keeps %v to %v replicas, want values.yaml's 2 to 4",
			at(hpa, "spec", "minReplicas"), at(hpa, "spec", "maxReplicas"))
	}
	sameAs(t, "the autoscaler's metrics", at(hpa, "spec", "metrics"), `
- type: Resource
  resource: {name: cpu, target: {type: Utilization, averageUtilization: 75}}`)
	sameAs(t, "the autoscaler's behavior", at(hpa, "spec", "behavior"), `
scaleUp:
  stabilizationWindowSeconds: 60
  selectPolicy: Max
  policies: [{type: Pods, value: 2, periodSeconds: 60}]
scaleDown:
  stabilizationWindowSeconds: 600
  selectPolicy: Max
  policies: [{type: Pods, value: 1, periodSeconds: 300}]`)
	labels, _ := at(hpa, "metadata", "labels").(map[string]any)
	for k, v := range at(dep, "spec", "selector", "matchLabels").(map[string]any) {
		if labels[k] != v {
			t.Errorf("the autoscaler's label %s is %v, want the release's %v", k, labels[k], v)
		}
	}

	// The count is the autoscaler's. Rendered without a cluster — as helm
	// template, Argo CD or a first install renders it — the field is absent,
	// replicaCount=5 notwithstanding: a count here would be put back by every
	// sync and fight the autoscaler.
	if spec, _ := dep["spec"].(map[string]any); spec != nil {
		if r, ok := spec["replicas"]; ok {
			t.Errorf("an autoscaled Deployment rendered without a cluster asks for %v replicas; "+
				"the count must be left to the autoscaler", r)
		}
	}
	sameAs(t, "an autoscaled Deployment's strategy", at(dep, "spec", "strategy"),
		"{type: RollingUpdate, rollingUpdate: {maxSurge: 1, maxUnavailable: 0}}")
	terms, _ := at(dep, "spec", "template", "spec", "affinity", "podAffinity",
		"requiredDuringSchedulingIgnoredDuringExecution").([]any)
	pinned := false
	for _, term := range terms {
		if at(term, "topologyKey") == "kubernetes.io/hostname" &&
			reflect.DeepEqual(at(term, "labelSelector", "matchLabels"), at(dep, "spec", "selector", "matchLabels")) {
			pinned = true
		}
	}
	if !pinned {
		t.Errorf("the replicas an autoscaler adds are not pinned to one node; the affinity is %s",
			asYAML(t, at(dep, "spec", "template", "spec", "affinity")))
	}
}

// TestHubChartAutoscalerTakesTheTargetsMetricsAndBehaviorItIsGiven: a memory
// target and further metrics are added as given, a CPU target of 0 is none, and
// a behavior direction the values set replaces the chart's for that direction
// alone.
func TestHubChartAutoscalerTakesTheTargetsMetricsAndBehaviorItIsGiven(t *testing.T) {
	docs := mustRenderHub(t, "autoscaling.enabled=true", "autoscaling.minReplicas=1", "autoscaling.maxReplicas=3",
		"autoscaling.targetCPUUtilizationPercentage=0", "autoscaling.targetMemoryUtilizationPercentage=80",
		"autoscaling.metrics[0].type=Pods", "autoscaling.metrics[0].pods.metric.name=requests_per_second",
		"autoscaling.metrics[0].pods.target.type=AverageValue", "autoscaling.metrics[0].pods.target.averageValue=20",
		"autoscaling.behavior.scaleUp.stabilizationWindowSeconds=0",
		"autoscaling.behavior.scaleUp.policies[0].type=Percent", "autoscaling.behavior.scaleUp.policies[0].value=100",
		"autoscaling.behavior.scaleUp.policies[0].periodSeconds=15")
	hpa := objectOf(t, docs, "HorizontalPodAutoscaler")
	if hpa == nil {
		t.Fatal("no HorizontalPodAutoscaler")
	}
	if at(hpa, "spec", "minReplicas") != 1 || at(hpa, "spec", "maxReplicas") != 3 {
		t.Errorf("the autoscaler keeps %v to %v replicas, want 1 to 3",
			at(hpa, "spec", "minReplicas"), at(hpa, "spec", "maxReplicas"))
	}
	sameAs(t, "the autoscaler's metrics", at(hpa, "spec", "metrics"), `
- type: Resource
  resource: {name: memory, target: {type: Utilization, averageUtilization: 80}}
- type: Pods
  pods: {metric: {name: requests_per_second}, target: {type: AverageValue, averageValue: 20}}`)
	sameAs(t, "the autoscaler's behavior", at(hpa, "spec", "behavior"), `
scaleUp:
  stabilizationWindowSeconds: 0
  policies: [{type: Percent, value: 100, periodSeconds: 15}]
scaleDown:
  stabilizationWindowSeconds: 600
  selectPolicy: Max
  policies: [{type: Pods, value: 1, periodSeconds: 300}]`)
}

// TestHubChartAutoscalerOfOneReplicaIsOneHub: an autoscaler that may only
// ever keep one replica adds none, so the Deployment recreates and needs no
// shared volume, as a single replica's does.
func TestHubChartAutoscalerOfOneReplicaIsOneHub(t *testing.T) {
	docs := mustRenderHub(t, "autoscaling.enabled=true", "autoscaling.minReplicas=1",
		"autoscaling.maxReplicas=1", "persistence.enabled=false")
	dep := objectOf(t, docs, "Deployment")
	if got := at(dep, "spec", "strategy", "type"); got != "Recreate" {
		t.Errorf("a Deployment autoscaled to at most one replica has strategy %v, want Recreate", got)
	}
	if aff := at(dep, "spec", "template", "spec", "affinity"); aff != nil {
		t.Errorf("a single replica got a co-location term: %s", asYAML(t, aff))
	}
}

// TestHubChartRefusesAnAutoscalerThatCannotWork: each refusal, for its reason.
func TestHubChartRefusesAnAutoscalerThatCannotWork(t *testing.T) {
	on := func(more ...string) []string { return append([]string{"autoscaling.enabled=true"}, more...) }
	for _, tc := range []struct {
		what, reason string
		set          []string
	}{
		{"no replica at all", "autoscaling.minReplicas is 0", on("autoscaling.minReplicas=0")},
		{"a ceiling under the floor", "autoscaling.maxReplicas (2) is below autoscaling.minReplicas (3)",
			on("autoscaling.minReplicas=3", "autoscaling.maxReplicas=2")},
		{"nothing to scale on", "with nothing to scale on", on("autoscaling.targetCPUUtilizationPercentage=0")},
		{"a negative target", `autoscaling.targetCPUUtilizationPercentage is "-5"; it must be a whole number`,
			on("autoscaling.targetCPUUtilizationPercentage=-5")},
		{"a fractional target", `autoscaling.targetCPUUtilizationPercentage is "0.5"; it must be a whole number`,
			on("autoscaling.targetCPUUtilizationPercentage=0.5")},
		{"a target with a percent sign", `autoscaling.targetMemoryUtilizationPercentage is "80%"; it must be a whole number`,
			on("autoscaling.targetMemoryUtilizationPercentage=80%")},
		{"a fractional ceiling", `autoscaling.maxReplicas is "2.5"; it must be a whole number`,
			on("autoscaling.maxReplicas=2.5")},
		// Kubernetes takes a container's limit as its request when it sets
		// none, so only a container with neither is refused.
		{"a CPU target the hub requests no CPU for", "resources has neither requests.cpu nor limits.cpu",
			on("resources.requests.cpu=null", "resources.limits.cpu=null")},
		{"a memory target the hub requests no memory for", "resources has neither requests.memory nor limits.memory",
			on("autoscaling.targetMemoryUtilizationPercentage=80", "resources.requests.memory=null", "resources.limits.memory=null")},
		{"a CPU target the KMS plugin requests no CPU for", "kms.plugin.resources has neither requests.cpu nor limits.cpu",
			on("kms.enabled=true", "kms.plugin.image=example.com/kms-plugin:v1", "kms.plugin.resources=null")},
		{"a CPU target a further container requests no CPU for",
			"kms.plugin.extraContainers[0].resources has neither requests.cpu nor limits.cpu",
			on("kms.plugin.extraContainers[0].name=side", "kms.plugin.extraContainers[0].image=example.com/side:v1")},
		{"a utilization metric the hub requests nothing for",
			"autoscaling.metrics[0] targets memory utilization, and resources has neither requests.memory nor limits.memory",
			on("autoscaling.metrics[0].type=Resource", "autoscaling.metrics[0].resource.name=memory",
				"autoscaling.metrics[0].resource.target.type=Utilization",
				"autoscaling.metrics[0].resource.target.averageUtilization=70",
				"resources.requests.memory=null", "resources.limits.memory=null")},
		{"a utilization metric of a container the Pod does not run", `of container "sidecar", which the hub Pod does not run`,
			on("autoscaling.metrics[0].type=ContainerResource", "autoscaling.metrics[0].containerResource.name=cpu",
				"autoscaling.metrics[0].containerResource.container=sidecar",
				"autoscaling.metrics[0].containerResource.target.type=Utilization",
				"autoscaling.metrics[0].containerResource.target.averageUtilization=70")},
		{"a metric that is not one", "autoscaling.metrics[0] is not an autoscaling/v2 metric",
			on("autoscaling.metrics[0].kind=Pods")},
		{"a behavior that is no direction", "autoscaling.behavior.scaleSideways is not a direction",
			on("autoscaling.behavior.scaleSideways.stabilizationWindowSeconds=1")},
		{"a misspelt key", "autoscaling.maxReplica is not a setting of this chart", on("autoscaling.maxReplica=9")},
		{"settings that are no map", "autoscaling must be a map of settings", []string{"autoscaling=true"}},
		{"a misspelt key with autoscaling off", "autoscaling.minReplica is not a setting of this chart",
			[]string{"autoscaling.minReplica=1"}},
		// Replicas it may add are hub cluster members, refused as replicaCount's
		// would be.
		{"replicas on emptyDirs", "persistence.enabled is false", on("persistence.enabled=false")},
		{"replicas on a ReadWriteOncePod volume", "persistence.accessMode is ReadWriteOncePod",
			on("persistence.accessMode=ReadWriteOncePod")},
	} {
		t.Run(tc.what, func(t *testing.T) {
			_, err := renderHub(t, hubChartDir(t), tc.set...)
			if err == nil {
				t.Fatalf("the chart rendered %v; it must refuse %s", tc.set, tc.what)
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("the chart refused %v, but not for %q:\n%v", tc.set, tc.reason, err)
			}
		})
	}
	// And what each refusal's remedy says works.
	for _, set := range [][]string{
		on("autoscaling.minReplicas=1", "autoscaling.maxReplicas=1"),
		on("autoscaling.targetCPUUtilizationPercentage=0", "autoscaling.targetMemoryUtilizationPercentage=70"),
		on("kms.plugin.extraContainers[0].name=side", "kms.plugin.extraContainers[0].image=example.com/side:v1",
			"kms.plugin.extraContainers[0].resources.requests.cpu=10m"),
		// A limit with no request is a request.
		on("resources.requests.cpu=null"),
		on("kms.enabled=true", "kms.plugin.image=example.com/kms-plugin:v1", "kms.plugin.resources.requests=null"),
		on("kms.plugin.extraContainers[0].name=side", "kms.plugin.extraContainers[0].image=example.com/side:v1",
			"kms.plugin.extraContainers[0].resources.limits.cpu=10m"),
		// A container metric of the hub's own container.
		on("autoscaling.targetCPUUtilizationPercentage=0", "autoscaling.metrics[0].type=ContainerResource",
			"autoscaling.metrics[0].containerResource.name=cpu", "autoscaling.metrics[0].containerResource.container=hub",
			"autoscaling.metrics[0].containerResource.target.type=Utilization",
			"autoscaling.metrics[0].containerResource.target.averageUtilization=70"),
		on("resources.requests.cpu=null", "autoscaling.targetCPUUtilizationPercentage=0",
			"autoscaling.metrics[0].type=External", "autoscaling.metrics[0].external.metric.name=queue",
			"autoscaling.metrics[0].external.target.type=Value", "autoscaling.metrics[0].external.target.value=5"),
	} {
		if _, err := renderHub(t, hubChartDir(t), set...); err != nil {
			t.Errorf("the chart refused %v, which it should render: %v", set, err)
		}
	}
}

// TestHubChartAutoscalesAReleaseFromAnOlderChart: `helm upgrade --reuse-values`
// renders with the previous release's chart defaults, so a release installed
// from a chart before 0.7.0 has no autoscaling section at all. It must render
// as before, and `--set autoscaling.enabled=true` alone must give the
// autoscaler values.yaml describes — not a nil-pointer error, and not a refusal
// for a target the values never switched off.
func TestHubChartAutoscalesAReleaseFromAnOlderChart(t *testing.T) {
	old := filepath.Join(t.TempDir(), "cloop-hub")
	if err := copyTree(hubChartDir(t), old); err != nil {
		t.Fatal(err)
	}
	valuesFile := filepath.Join(old, "values.yaml")
	b, err := os.ReadFile(valuesFile)
	if err != nil {
		t.Fatal(err)
	}
	values := string(b)
	from := strings.Index(values, "# Let a HorizontalPodAutoscaler set the number of replicas")
	to := strings.Index(values, "# ── HTTP")
	if from < 0 || to < from {
		t.Fatal("the markers around values.yaml's autoscaling section moved; update this test with them")
	}
	values = values[:from] + values[to:]
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(values), &parsed); err != nil {
		t.Fatalf("values.yaml without its autoscaling section does not parse: %v", err)
	}
	if _, ok := parsed["autoscaling"]; ok {
		t.Fatal("values.yaml still has an autoscaling section after cutting it out")
	}
	if err := os.WriteFile(valuesFile, []byte(values), 0o644); err != nil {
		t.Fatal(err)
	}

	docs, err := renderHub(t, old)
	if err != nil {
		t.Fatalf("a release from an older chart no longer renders: %v", err)
	}
	if objectOf(t, docs, "HorizontalPodAutoscaler") != nil || at(objectOf(t, docs, "Deployment"), "spec", "replicas") != 1 {
		t.Error("a release from an older chart did not render as one fixed replica")
	}
	docs, err = renderHub(t, old, "autoscaling.enabled=true")
	if err != nil {
		t.Fatalf("--set autoscaling.enabled=true on a release from an older chart: %v", err)
	}
	hpa := objectOf(t, docs, "HorizontalPodAutoscaler")
	if hpa == nil {
		t.Fatal("no HorizontalPodAutoscaler")
	}
	if at(hpa, "spec", "minReplicas") != 2 || at(hpa, "spec", "maxReplicas") != 4 ||
		at(hpa, "spec", "metrics", 0, "resource", "target", "averageUtilization") != 75 {
		t.Errorf("the autoscaler of a release from an older chart is not values.yaml's:\n%s", asYAML(t, hpa["spec"]))
	}
}

// copyTree copies the directory from to to.
func copyTree(from, to string) error {
	return filepath.Walk(from, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(to, rel)
		if info.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
}
