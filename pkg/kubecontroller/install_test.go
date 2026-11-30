package kubecontroller

// Tests for the install commands the hub hands an administrator (Task 20486):
// the plan is validated as the controller would validate the pool it
// creates, its values reach the chart as written, and the credential never
// becomes a helm value.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func goodPlan() InstallPlan {
	return InstallPlan{Chart: "https://hub.example.com" + ChartArchivePath, PoolName: "gpu",
		HubURL: "https://hub.example.com", HubCAPin: "sha256:" + strings.Repeat("A", 43) + "=", ImageTag: "edge",
		MaxRunners: 4}.Normalize()
}

func TestInstallPlanDefaultsAndValidation(t *testing.T) {
	p := goodPlan()
	if p.Release != "gpu" || p.Namespace != "cloop-gpu" || p.CredentialSecret != "gpu-pool-credential" {
		t.Fatalf("defaults: %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("a good plan: %v", err)
	}
	long := strings.Repeat("a", 63)
	if got := (InstallPlan{PoolName: long}).Normalize(); len(got.Release) > 53 || len(got.Namespace) > 63 {
		t.Fatalf("a long pool's names: %q %q", got.Release, got.Namespace)
	}
	bad := map[string]func(*InstallPlan){
		"a plaintext hub":             func(p *InstallPlan) { p.HubURL = "http://hub.example.com" },
		"a namespace that is not one": func(p *InstallPlan) { p.Namespace = "Runners_1" },
		"a release that is too long":  func(p *InstallPlan) { p.Release = strings.Repeat("r", 54) },
		"min above max":               func(p *InstallPlan) { p.MinRunners = 5 },
		"no runners at all":           func(p *InstallPlan) { p.MaxRunners = 0 },
		"a pin that is not one":       func(p *InstallPlan) { p.HubCAPin = "sha256:short" },
		"a size that is no quantity":  func(p *InstallPlan) { p.Persistence = &InstallPersistence{Size: "big", ReclaimPolicy: ReclaimDelete} },
		"a volume under minFree":      func(p *InstallPlan) { p.Persistence = &InstallPersistence{Size: "1Gi", ReclaimPolicy: ReclaimDelete} },
		"an unknown reclaim policy":   func(p *InstallPlan) { p.Persistence = &InstallPersistence{Size: "20Gi", ReclaimPolicy: "Recycle"} },
		"a storage class that is not one": func(p *InstallPlan) {
			p.Persistence = &InstallPersistence{Size: "20Gi", StorageClass: "Fast SSD", ReclaimPolicy: ReclaimDelete}
		},
		"an image tag with a space": func(p *InstallPlan) { p.ImageTag = "v1 2" },
		"a chart of two words":      func(p *InstallPlan) { p.Chart = "a b" },
	}
	for name, mutate := range bad {
		p := goodPlan()
		mutate(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
}

func TestInstallScriptKeepsTheCredentialInASecret(t *testing.T) {
	p := goodPlan()
	p.HubCAPin = "sha256:" + strings.Repeat("A", 43) + "=,sha256:" + strings.Repeat("B", 43) + "="
	p.Persistence = &InstallPersistence{Size: "50Gi", StorageClass: "fast", ReclaimPolicy: ReclaimRetain}
	cred := "cloop_pool1_AAAAAAAAAAAAAAAA.it's-secret"
	script := p.Script(cred)
	for _, want := range []string{
		"kubectl apply --server-side -f - <<'EOF'\napiVersion: v1\nkind: Namespace\nmetadata:\n  name: cloop-gpu\n" +
			"  labels:\n    pod-security.kubernetes.io/enforce: restricted\nEOF\n",
		"--dry-run=client -o yaml | kubectl apply --server-side --force-conflicts -f -\n",
		"kubectl -n cloop-gpu create secret generic gpu-pool-credential",
		`--from-literal=credential='cloop_pool1_AAAAAAAAAAAAAAAA.it'\''s-secret'`,
		"helm install gpu https://hub.example.com/charts/cloop-executor-controller.tgz",
		// A comma in a pin list is escaped from --set's own list syntax, and
		// the backslash quoted from the shell.
		`--set-string 'pool.hubCAPin=sha256:` + strings.Repeat("A", 43) + `=\,sha256:`,
		"--set-string pool.persistence.reclaimPolicy=Retain",
		"--set-string image.tag=edge",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the script lacks %q:\n%s", want, script)
		}
	}
	if strings.Count(script, cred[:20]) != 1 || strings.Contains(script, "credential.value") {
		t.Errorf("the credential is somewhere besides the Secret:\n%s", script)
	}
	if rot := p.RotationScript(cred); !strings.Contains(rot, "create secret generic gpu-pool-credential") ||
		strings.Contains(rot, "helm") {
		t.Errorf("the rotation script:\n%s", rot)
	}
	if up := p.UpgradeCommand(); up != "helm upgrade gpu https://hub.example.com/charts/cloop-executor-controller.tgz "+
		"-n cloop-gpu --reuse-values --set-string image.tag=edge\n" {
		t.Errorf("the upgrade command: %q", up)
	}
}

func TestControllerImageTagFollowsTheHubsBuild(t *testing.T) {
	if tag, note := ControllerImageTag("v0.0.9"); tag != "0.0.9" || note != "" {
		t.Errorf("a release: %q %q", tag, note)
	}
	for _, v := range []string{"dev", "dev+g1a2b3c4", "", "v0.0.9+g1a2b3c4"} {
		if tag, note := ControllerImageTag(v); tag != "edge" || !strings.Contains(note, "edge") {
			t.Errorf("%q: %q %q", v, tag, note)
		}
	}
}

// TestInstallPlanRendersThePoolItSays renders the plan's own helm arguments
// with the chart and reads back the ExecutorPool: the values reach the chart
// as the plan says, and the pool is one the controller accepts.
func TestInstallPlanRendersThePoolItSays(t *testing.T) {
	helm := helmBinary(t)
	p := goodPlan()
	p.MinRunners = 1
	p.Persistence = &InstallPersistence{Size: "50Gi", StorageClass: "fast", ReclaimPolicy: ReclaimRetain}
	args := p.HelmArgs()
	var set []string
	for i := 0; i < len(args); i += 2 {
		switch args[i] {
		case "-n":
		case "--set", "--set-string":
			set = append(set, args[i]+"="+args[i+1])
		default:
			t.Fatalf("an argument the test cannot replay: %s", args[i])
		}
	}
	out, err := helmTemplateArgs(t, helm, set)
	if err != nil {
		t.Fatalf("the chart refused the plan's values: %v", err)
	}
	var pool *ExecutorPool
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var m map[string]any
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode the rendered chart: %v", err)
		}
		if chartObject(m).kind() == "ExecutorPool" {
			pool = &ExecutorPool{}
			chartObject(m).into(t, pool)
		}
	}
	if pool == nil {
		t.Fatalf("no ExecutorPool rendered:\n%s", out)
	}
	s := pool.Spec.Normalize()
	if pool.Metadata.Name != "gpu" || s.HubURL != p.HubURL || s.HubCAPin != p.HubCAPin ||
		s.PoolCredentialSecretRef.Name != "gpu-pool-credential" || s.MaxRunners != 4 || s.MinRunners != 1 {
		t.Errorf("the rendered pool: %+v", pool)
	}
	if s.Persistence == nil || !s.Persistence.Enabled || s.Persistence.Size != "50Gi" ||
		s.Persistence.StorageClassName != "fast" || s.Persistence.ReclaimPolicy != ReclaimRetain {
		t.Errorf("the rendered pool's volumes: %+v", s.Persistence)
	}
	if problems := s.Validate(); len(problems) > 0 {
		t.Errorf("the controller would refuse the rendered pool: %v", problems)
	}
	if !strings.Contains(string(out), ":edge") {
		t.Errorf("the controller's image is not the plan's tag")
	}
}

// helmTemplateArgs is helmTemplate for arguments given as flag=value, so a
// --set-string survives as one.
func helmTemplateArgs(t *testing.T, helm string, flags []string) ([]byte, error) {
	t.Helper()
	var set []string
	var str []string
	for _, f := range flags {
		switch {
		case strings.HasPrefix(f, "--set-string="):
			str = append(str, strings.TrimPrefix(f, "--set-string="))
		case strings.HasPrefix(f, "--set="):
			set = append(set, strings.TrimPrefix(f, "--set="))
		}
	}
	return helmTemplateStrings(t, helm, set, str)
}

// helmTemplateStrings renders the chart with --set and --set-string values,
// in Helm state directories of the test's own.
func helmTemplateStrings(t *testing.T, helm string, set, setString []string) ([]byte, error) {
	t.Helper()
	args := []string{"template", "ctl", chartDir(t), "--namespace", chartNamespace}
	for _, s := range set {
		args = append(args, "--set", s)
	}
	for _, s := range setString {
		args = append(args, "--set-string", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, helm, args...)
	tmp := t.TempDir()
	cmd.Env = append(os.Environ(), "HELM_CACHE_HOME="+filepath.Join(tmp, "cache"),
		"HELM_CONFIG_HOME="+filepath.Join(tmp, "config"), "HELM_DATA_HOME="+filepath.Join(tmp, "data"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New(strings.TrimSpace(err.Error() + "\n" + stderr.String()))
	}
	return out, nil
}

// TestAnInstallPlanRendersThePoolsCustomer (Task 20525): the hub's command
// sets spec.customer from its own record, and nothing that is not a customer
// ID gets that far.
func TestAnInstallPlanRendersThePoolsCustomer(t *testing.T) {
	plan := InstallPlan{Chart: "https://hub.example.com/charts/cloop-executor-controller.tgz", PoolName: "acme",
		HubURL: "https://hub.example.com", MaxRunners: 2, Customer: " " + acmeCustomer + " "}.Normalize()
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(plan.HelmArgs(), " "); !strings.Contains(got, "--set-string pool.customer="+acmeCustomer) {
		t.Fatalf("helm args %s", got)
	}
	if plan.Pool().Customer != acmeCustomer {
		t.Fatalf("the plan's pool says customer %q", plan.Pool().Customer)
	}
	plan.Customer = "acme"
	if err := plan.Validate(); err == nil || !strings.Contains(err.Error(), "spec.customer") {
		t.Fatalf("a customer that is not an id: %v", err)
	}
	none := InstallPlan{Chart: "c", PoolName: "p", HubURL: "https://hub.example.com", MaxRunners: 1}.Normalize()
	if strings.Contains(strings.Join(none.HelmArgs(), " "), "pool.customer") {
		t.Fatal("a pool of no customer renders one")
	}
}

// aksPlan is goodPlan for a customer's pool with an AKS agent pool of its
// own (Task 20530).
func aksPlan() InstallPlan {
	p := goodPlan()
	p.Customer = "cus_0123456789abcdef01234567"
	p.Nodes = &InstallNodes{Provisioner: "AKS", VMSize: "Standard_D4s_v5", MaxNodes: 3, Zones: []string{"2", "1", "2"},
		AKS: InstallAKS{SubscriptionID: "00000000-1111-2222-3333-444444444444", ResourceGroup: "rg-cloop(prod)_1",
			ClusterName: "aks-shared"},
		Azure: InstallAzure{ClientID: "55555555-6666-7777-8888-999999999999", TenantID: "contoso.onmicrosoft.com"}}
	return p.Normalize()
}

func TestInstallPlanDedicatedNodesDefaultsAndValidation(t *testing.T) {
	p := aksPlan()
	n := p.Nodes
	if n.Provisioner != ProvisionerAKS || n.Azure.Auth != AzureAuthWorkloadIdentity || n.RunnersPerNode != 1 ||
		n.ScaleDownDelay != DefaultNodeScaleDownDelay || strings.Join(n.Zones, ",") != "1,2" {
		t.Fatalf("defaults: %+v", n)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("a good plan: %v", err)
	}
	static := goodPlan()
	static.Nodes = &InstallNodes{Provisioner: ProvisionerStatic, MaxNodes: 2}
	if err := static.Normalize().Validate(); err != nil {
		t.Fatalf("a static plan of no customer's: %v", err)
	}
	bad := map[string]func(*InstallNodes){
		"no provisioner":                func(n *InstallNodes) { n.Provisioner = "" },
		"an unknown provisioner":        func(n *InstallNodes) { n.Provisioner = "gke" },
		"no subscription":               func(n *InstallNodes) { n.AKS.SubscriptionID = "" },
		"an AKS pool of no VM size":     func(n *InstallNodes) { n.VMSize = "" },
		"a subscription that is no ID":  func(n *InstallNodes) { n.AKS.SubscriptionID = "prod; rm -rf /" },
		"a resource group with a space": func(n *InstallNodes) { n.AKS.ResourceGroup = "rg prod" },
		"a resource group ending in .":  func(n *InstallNodes) { n.AKS.ResourceGroup = "rg." },
		"a cluster with a slash":        func(n *InstallNodes) { n.AKS.ClusterName = "a/b" },
		"an unknown sign-in":            func(n *InstallNodes) { n.Azure.Auth = "client-secret" },
		"a client ID that is no ID":     func(n *InstallNodes) { n.Azure.ClientID = "app" },
		"a managed identity unnamed": func(n *InstallNodes) {
			n.Azure.Auth, n.Azure.ClientID = AzureAuthManagedIdentity, ""
		},
		"a tenant with a space":      func(n *InstallNodes) { n.Azure.TenantID = "a b" },
		"no nodes at all":            func(n *InstallNodes) { n.MaxNodes = 0 },
		"min above max":              func(n *InstallNodes) { n.MinNodes = 4 },
		"a VM size that is not one":  func(n *InstallNodes) { n.VMSize = "big box" },
		"a zone that is not one":     func(n *InstallNodes) { n.Zones = []string{"eu west"} },
		"a delay that is no time":    func(n *InstallNodes) { n.ScaleDownDelay = "soon" },
		"too many runners on a node": func(n *InstallNodes) { n.RunnersPerNode = MaxRunnersPerNode + 1 },
		"a static pool with an AKS cluster": func(n *InstallNodes) {
			n.Provisioner = ProvisionerStatic
		},
	}
	for name, mutate := range bad {
		p := aksPlan()
		mutate(p.Nodes)
		if err := p.Normalize().Validate(); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
}

// TestInstallPlanRendersTheDedicatedNodesItSays renders a plan with an AKS
// agent pool of its own through the chart: the ExecutorPool asks for the
// nodes the plan says, and the controller is started with the provisioner,
// the cluster and the sign-in the plan names.
func TestInstallPlanRendersTheDedicatedNodesItSays(t *testing.T) {
	helm := helmBinary(t)
	p := aksPlan()
	p.Nodes.MinNodes = 1
	args := p.HelmArgs()
	var set []string
	for i := 0; i < len(args); i += 2 {
		switch args[i] {
		case "-n":
		case "--set", "--set-string":
			set = append(set, args[i]+"="+args[i+1])
		default:
			t.Fatalf("an argument the test cannot replay: %s", args[i])
		}
	}
	out, err := helmTemplateArgs(t, helm, set)
	if err != nil {
		t.Fatalf("the chart refused the plan's values: %v", err)
	}
	var pool *ExecutorPool
	var ctlArgs []string
	clusterRole := false
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var m map[string]any
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode the rendered chart: %v", err)
		}
		switch chartObject(m).kind() {
		case "ExecutorPool":
			pool = &ExecutorPool{}
			chartObject(m).into(t, pool)
		case "Deployment":
			var d struct {
				Spec struct {
					Template struct {
						Spec struct {
							Containers []struct {
								Args []string `json:"args"`
							} `json:"containers"`
						} `json:"spec"`
					} `json:"template"`
				} `json:"spec"`
			}
			chartObject(m).into(t, &d)
			for _, c := range d.Spec.Template.Spec.Containers {
				ctlArgs = append(ctlArgs, c.Args...)
			}
		case "ClusterRole":
			clusterRole = true
		}
	}
	if pool == nil {
		t.Fatalf("no ExecutorPool rendered:\n%s", out)
	}
	s := pool.Spec.Normalize()
	dn := s.DedicatedNodes
	if s.Customer != "cus_0123456789abcdef01234567" || dn == nil || dn.VMSize != "Standard_D4s_v5" || dn.MinNodes != 1 || dn.MaxNodes != 3 ||
		dn.RunnersPerNode != 1 || dn.ScaleDownDelay != "10m" || strings.Join(dn.Zones, ",") != "1,2" {
		t.Errorf("the rendered pool's nodes: %+v %+v", s, dn)
	}
	if problems := s.Validate(); len(problems) > 0 {
		t.Errorf("the controller would refuse the rendered pool: %v", problems)
	}
	joined := strings.Join(ctlArgs, " ")
	for _, want := range []string{"--node-provisioner=aks", "--aks-subscription-id=00000000-1111-2222-3333-444444444444",
		"--aks-resource-group=rg-cloop(prod)_1", "--aks-cluster=aks-shared", "--azure-auth=workload-identity",
		"--azure-client-id=55555555-6666-7777-8888-999999999999", "--azure-tenant-id=contoso.onmicrosoft.com"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the controller is not started with %s: %v", want, ctlArgs)
		}
	}
	if !clusterRole {
		t.Errorf("no ClusterRole to read the pool's nodes with")
	}
	if script := p.Script("cloop_pool1_x.y"); !strings.Contains(script, "--set-string 'dedicatedNodes.aks.resourceGroup=rg-cloop(prod)_1'") {
		t.Errorf("the resource group is not quoted for the shell:\n%s", script)
	}
}

func TestInstallNodesValidateAlone(t *testing.T) {
	var none *InstallNodes
	if err := none.Validate(); err != nil {
		t.Fatalf("no nodes: %v", err)
	}
	p := aksPlan()
	if err := p.Nodes.Validate(); err != nil {
		t.Fatalf("good nodes: %v", err)
	}
	p.Nodes.MinNodes, p.Nodes.MaxNodes = 5, 2
	if err := p.Nodes.Validate(); err == nil || !strings.Contains(err.Error(), "minNodes") {
		t.Fatalf("min above max: %v", err)
	}
	p = aksPlan()
	p.Nodes.AKS.SubscriptionID = "nope"
	if err := p.Nodes.Validate(); err == nil || !strings.Contains(err.Error(), "subscription") {
		t.Fatalf("a bad subscription: %v", err)
	}
}
