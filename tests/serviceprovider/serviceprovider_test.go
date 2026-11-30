package serviceprovider_test

// serviceprovider_test.go proves a hub one service provider runs for several
// customers, end to end: their isolation on dedicated cloud nodes, the cloud's
// bill passed through to them, their budgets, and their billing.
//
// The hub runs here as `cloop ui`, built from this repository (sphub: the
// whole CLI, whose billing may run ahead of the wall clock), over TLS on this
// host's address on the cluster's docker network. It serves two customers,
// Acme and Globex, each with a team, a project and an executor pool of its
// own. The executor controller runs in a k3s cluster, installed by its Helm
// chart with the aks node provisioner, and signs in to a fake Azure with the
// federated token of its ServiceAccount. Every customer pool asks for nodes of
// its own; the fake Azure brings each up as a k3s agent that joins the
// cluster labelled, tainted and named as AKS would make it, and takes it down
// again when the controller deletes its machine. The hub reads the fake
// Azure's Retail Prices and Cost Management APIs, bills Acme through a fake
// Stripe and Globex through a fake PayPal, and every fake listens on a private
// IPv4 address alone, over TLS from the suite's CA.
//
// The phases, each a subtest, in order:
//
//  1. placement: both customers' first runs land on their own tainted nodes —
//     Acme's on the node its pool keeps warm, Globex's on one its pool scales
//     up from none — and a watcher that sees every runner Pod for the rest of
//     the test finds none anywhere else.
//  2. budget-hold: a hard budget holds Acme: its new run is refused, its warm
//     node is removed and not replaced, while Globex's run scales its pool up
//     and finishes. Lifting the cap brings Acme's node back, and Acme's run
//     starts when its Start is pressed again.
//  3. past-due-and-paid: a signed past_due notification holds Acme while a run
//     is in flight: the run stops at its next task boundary. A paid one
//     releases it, and the hub resumes the run on its own.
//  4. forged-and-replayed-webhooks: forged, tampered and stale Stripe
//     notifications are refused and change nothing; a genuine one delivered
//     twice acts once; PayPal's forged and stale deliveries are refused, a
//     replayed one is not acted on again.
//  5. node-lifetimes: every node the fake cloud made and removed is in the
//     hub's record with its customer and its life, and the hub's estimate of
//     each customer's node-hours is those lives at the cloud's price.
//  6. actuals-replace-estimates: the cloud's billed figures for the day
//     replace each customer's estimates one for one, each customer is
//     charged what the cloud billed for its own scale set, with the markup
//     its contract names, and an untagged line is the provider's overhead.
//  7. exactly-once-across-restarts: while a run of Acme's is metered, the hub
//     is killed after Stripe applied a meter event and before the hub recorded
//     it, and again after PayPal made an invoice; restarted, the hub adopts
//     the run and reports Acme's usage and cloud cost to Stripe's meters and
//     invoice items, and Globex's to one PayPal invoice, each exactly once
//     and to the right customer.
//
// Opt in with CLOOP_SERVICEPROVIDER_E2E=1; README.md says what it needs.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/hometest"
	"github.com/blechschmidt/cloop/pkg/kubecontroller"
	"github.com/blechschmidt/cloop/pkg/secretbroker/secretbrokertest"
)

func TestMain(m *testing.M) {
	realHome = os.Getenv("HOME")
	os.Exit(hometest.Isolate(m))
}

// Environment the suite reads. Only the first is required: it opts in.
const (
	optInEnv = "CLOOP_SERVICEPROVIDER_E2E"
	// binEnv names a static build of ./tests/serviceprovider/sphub; unset,
	// one is built.
	binEnv = "CLOOP_SERVICEPROVIDER_E2E_BIN"
	// dataEnv is a directory for the nodes' data (their image stores); unset,
	// docker's anonymous volumes.
	dataEnv = "CLOOP_SERVICEPROVIDER_E2E_DATA_DIR"
	// keepEnv leaves the cluster and the hub's directory behind.
	keepEnv = "CLOOP_SERVICEPROVIDER_E2E_KEEP"
)

const (
	// alpineDigest is alpine:3.20 by digest, the base tests/kube pins.
	alpineDigest = "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
	imageRepo    = "cloop-sp-e2e"
	release      = "ctl"
	fullname     = "ctl-cloop-executor-controller"
	// nodeScaleDown is how long a dedicated node holds no runner before the
	// controller removes it.
	nodeScaleDown = "20s"
	// billingAhead is how far ahead of the wall clock the hub bills: past the
	// end of any hour the test's usage falls in, and the ten minutes the
	// journal lets an hour settle.
	billingAhead = 2 * time.Hour
	// claimLease is how long a hub process's claim on a journal row lasts
	// (billing.DefaultLease): a restart moves the billing clock past it, as
	// if the hub had been down that long.
	claimLease = 10 * time.Minute
)

// world is what the phases share.
type world struct {
	t, root *testing.T
	ctx     context.Context
	x       tool

	stamp, work, hubDir, hubLog string
	bin, image                  string
	ca                          *secretbrokertest.CA
	leaf                        secretbrokertest.Leaf
	cluster                     *k3s
	az                          *fakeAzure
	bill                        *billingFakes
	clock                       billingClock

	addr      string
	hubPort   int
	hubURL    string
	hubStarts int
	hub       *exec.Cmd
	hubDone   chan struct{}
	api       hubClient
	cliEnv    []string

	adminToken, secretKey string
	ns, controllerSA      string

	acme, globex *tenant
	watch        *placements
	began        time.Time
	// reportFrom is the hour both customers are billed from: the start of
	// the day before the test began.
	reportFrom time.Time
}

// tenant is one customer of the provider, and what the hub and the cluster
// keep for it.
type tenant struct {
	slug, name, contact string
	id                  string // the hub's customer ID, cus_…
	team, teamName      string
	dir                 string
	idx                 int
	poolID, poolName    string
	credential          string
	// object is the ExecutorPool; agentPool the AKS agent pool the
	// controller keeps for it.
	object, agentPool string
	minNodes          int
	provider          string
	stripeCustomer    string
	// markup is the percentage cloud_cost.markup_percent names for it.
	markup float64
	// estimated is the hub's estimate of its node-hours, yesterday and
	// today, before the cloud's figures arrived; billedToday what the cloud
	// then billed for today.
	estimated   cloudEstimate
	billedToday float64
}

func TestServiceProviderEndToEnd(t *testing.T) {
	if os.Getenv(optInEnv) == "" {
		t.Skipf("set %s=1 to run this: it needs docker (privileged containers), kubectl and helm", optInEnv)
	}
	for _, bin := range []string{"docker", "kubectl", "helm", "go"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Fatalf("%s is not on PATH: %v", bin, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()

	w := setUp(ctx, t)
	for _, ph := range []struct {
		name string
		run  func()
	}{
		{"placement", w.placement},
		{"budget-hold", w.budgetHold},
		{"past-due-and-paid", w.pastDueAndPaid},
		{"forged-and-replayed-webhooks", w.forgedAndReplayedWebhooks},
		{"node-lifetimes", w.nodeLifetimes},
		{"actuals-replace-estimates", w.actualsReplaceEstimates},
		{"exactly-once-across-restarts", w.exactlyOnceAcrossRestarts},
	} {
		began := time.Now()
		ok := t.Run(ph.name, func(t *testing.T) {
			w.use(t)
			defer w.use(w.root)
			ph.run()
			// Whatever the phase did, no runner was ever placed off its own
			// customer's nodes.
			w.watch.check(t)
		})
		t.Logf("phase %s: %s after %s", ph.name, map[bool]string{true: "passed", false: "FAILED"}[ok],
			fmtDuration(time.Since(began)))
		if !ok {
			// Every phase builds on the ones before it.
			t.FailNow()
		}
	}
	t.Logf("the runner Pods the watcher saw, by pool and node: %s", w.watch.summary())
}

// use points the world's helpers at t.
func (w *world) use(t *testing.T) {
	w.t = t
	w.x.t = t
	w.api.t = t
	if w.cluster != nil {
		w.cluster.x.t = t
	}
}

// ── set-up ─────────────────────────────────────────────────────────────────

func setUp(ctx context.Context, t *testing.T) *world {
	t.Helper()
	w := &world{t: t, root: t, ctx: ctx, x: tool{t: t}, began: time.Now()}
	w.stamp = randomAlnum(t, 6)
	keep := os.Getenv(keepEnv) != ""
	work, err := os.MkdirTemp("", "cloop-sp-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	if r, err := filepath.EvalSymlinks(work); err == nil {
		work = r
	}
	w.work = work
	t.Cleanup(func() {
		if keep {
			t.Logf("kept %s", work)
			return
		}
		_ = os.RemoveAll(work)
	})
	root := repoRoot(t)

	// ── the binary and the image ──────────────────────────────────────────
	w.bin = os.Getenv(binEnv)
	if w.bin == "" {
		w.bin = filepath.Join(work, "bin", "cloop")
		if err := os.MkdirAll(filepath.Dir(w.bin), 0o755); err != nil {
			t.Fatal(err)
		}
		goBuild(ctx, t, root, w.bin)
	}
	w.ca = secretbrokertest.NewCA(t)
	w.image = imageRepo + ":" + w.stamp
	buildCtx := filepath.Join(work, "image")
	if err := os.MkdirAll(buildCtx, 0o755); err != nil {
		t.Fatal(err)
	}
	copyFile(t, w.bin, filepath.Join(buildCtx, "cloop"), 0o755)
	copyFile(t, filepath.Join(root, "tests", "serviceprovider", "claude"), filepath.Join(buildCtx, "claude"), 0o755)
	copyFile(t, filepath.Join(root, "tests", "serviceprovider", "runner.Dockerfile"), filepath.Join(buildCtx, "Dockerfile"), 0o644)
	if err := os.WriteFile(filepath.Join(buildCtx, "ca.crt"), w.ca.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	w.x.run(ctx, nil, false, "docker", "build", "-q", "--build-arg", "BASE="+alpineDigest, "-t", w.image, buildCtx)
	platform, _, err := w.x.capture(ctx, nil, "docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
	if err != nil {
		t.Fatalf("docker version: %v", err)
	}
	imageTar := filepath.Join(work, "runner-image.tar")
	w.x.run(ctx, nil, false, "docker", "save", "--platform", strings.TrimSpace(platform), "-o", imageTar, w.image)
	// The nodes import the archive; the daemon's copy is disk nobody needs.
	w.x.run(ctx, nil, true, "docker", "rmi", w.image)
	if err := os.Chmod(imageTar, 0o644); err != nil {
		t.Fatal(err)
	}

	// ── the cluster, the fake cloud and the billing systems ───────────────
	dataDir := os.Getenv(dataEnv)
	if dataDir != "" {
		dataDir = filepath.Join(dataDir, "cloop-sp-"+w.stamp)
	}
	w.cluster = startCluster(ctx, t, w.stamp, dataDir, imageTar)
	w.x.kubeconfig = w.cluster.kubeconfig
	w.addr = w.cluster.gateway
	w.leaf = w.ca.Issue(t, w.addr)
	w.az = newFakeAzure(ctx, t, w.cluster, w.leaf)
	w.clock.set(billingAhead)
	w.bill = newBillingFakes(t, w.addr, w.leaf, &w.clock)
	t.Logf("cluster network %s; this host is %s on it; fake Azure %s, Stripe %s, PayPal %s", w.cluster.network,
		w.addr, w.az.base, w.bill.stripe.URL(), w.bill.paypal.URL())

	// ── the hub ────────────────────────────────────────────────────────────
	w.hubDir = filepath.Join(work, "hub")
	home := filepath.Join(work, "home")
	for _, d := range []string{w.hubDir, home} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w.adminToken = "sp-admin-" + randomAlnum(t, 32)
	w.secretKey = "sp-key-" + randomAlnum(t, 40)
	// The CLI on the hub host talks to the cloud and the billing systems as
	// the hub does (`cloop cost cloud sync` signs in to Azure itself), so it
	// trusts the same roots: the suite's CA, as a real host trusts Azure's.
	w.cliEnv = processEnv("HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"), "NO_COLOR=1",
		"CLOOP_SECRET_KEY="+w.secretKey, "KUBECONFIG=/nonexistent", "SSL_CERT_FILE="+w.ca.CertFile)
	w.hubPort = freePort(t, w.addr)
	w.hubURL = fmt.Sprintf("https://%s:%d", w.addr, w.hubPort)
	w.hubLog = filepath.Join(work, "hub.log")
	w.api = newHubClient(t, w.hubURL, w.adminToken, w.ca.Pool())
	w.cli("init", "--provider", "mock", "--skip-clarify", "service provider control plane")
	w.acme = &tenant{slug: "acme", name: "Acme Corporation", contact: "billing@acme.example", team: "acme.engineering",
		teamName: "Engineering", object: "acme", minNodes: 1, provider: "stripe", markup: 10}
	w.globex = &tenant{slug: "globex", name: "Globex", contact: "accounts@globex.example", team: "globex.platform",
		teamName: "Platform", object: "globex", minNodes: 0, provider: "paypal"}
	// The stand-in claude ignores it, but the hub dispatches a claudecode run
	// to a runner only with a Claude credential granted to the project. Made
	// of parts, so no literal here has a shape secret scanners refuse.
	harness := "sk-" + "ant-oat01-" + randomAlnum(t, 48) + "-sp"
	w.cli("secret", "mint", "sp-claude", "--kind", "env", "--value", `{"CLAUDE_CODE_OAUTH_TOKEN":"`+harness+`"}`)
	for _, tn := range w.tenantList() {
		tn.dir = filepath.Join(work, tn.slug+"-app")
		if err := os.MkdirAll(tn.dir, 0o755); err != nil {
			t.Fatal(err)
		}
		runIn(ctx, t, tn.dir, w.cliEnv, w.bin, "init", "--provider", "claudecode", "--skip-clarify",
			tn.name+"'s application")
		w.cli("secret", "grant", "sp-claude", "--to", "project:"+tn.dir, "--env-keys", "CLAUDE_CODE_OAUTH_TOKEN",
			"--ttl", "6h")
	}
	// The cloud's and the billing systems' credentials, in the hub's secret
	// store: the configuration names them, and never holds one.
	w.cli("secret", "mint", "azure-cost", "--kind", "env", "--value",
		`{"AZURE_CLIENT_SECRET":"`+w.az.hubSecret+`"}`)
	w.cli("secret", "mint", "billing-stripe", "--kind", "env", "--value", jsonOf(map[string]string{
		"STRIPE_SECRET_KEY": w.bill.stripe.SecretKey, "STRIPE_WEBHOOK_SECRET": string(w.bill.stripe.WebhookSecret)}))
	w.cli("secret", "mint", "billing-paypal", "--kind", "env", "--value", jsonOf(map[string]string{
		"PAYPAL_CLIENT_ID": w.bill.paypal.ClientID, "PAYPAL_CLIENT_SECRET": w.bill.paypal.ClientSecret}))
	w.setHubConfig(map[string]any{
		// The provider's people and its customers' sign in with Entra ID;
		// teams are sets of signed-in identities, so a hub without single
		// sign-on has none. Nobody signs in during the test: the suite drives
		// the hub with its static token.
		"ui": map[string]any{"external_url": w.hubURL, "oidc": map[string]any{
			"enabled": true, "issuer": w.az.issuer(), "client_id": azHubClient,
			"redirect_url": w.hubURL + "/auth/callback", "admin_emails": []string{"ops@provider.example"},
			"default_role": "none"}},
		// Executor time is metered by the minute, so a run's is in the
		// ledger by the time it ends, and priced as an hour of a GPU node
		// might be, so the seconds a run of the stand-in takes come to whole
		// cents on an invoice.
		"metering": map[string]any{"runtime_slice_seconds": 60,
			"prices": map[string]any{"executor_hour_usd": 12}},
		"billing": map[string]any{"currency": "usd", "provider": "stripe", "providers": []string{"stripe", "paypal"},
			"report_interval_minutes": 1,
			"stripe": map[string]any{"secret_key_ref": "billing-stripe#STRIPE_SECRET_KEY",
				"webhook_secret_ref": "billing-stripe#STRIPE_WEBHOOK_SECRET", "api_base": w.bill.stripe.URL(),
				"meters": []map[string]any{
					{"kind": "executor_seconds", "event_name": meterExecutorHours, "divide_by": 3600},
					{"kind": "model_cost_usd", "event_name": meterModelSpend},
					{"kind": "model_tokens", "event_name": meterModelTokens},
				}},
			"paypal": map[string]any{"environment": "sandbox", "api_base": w.bill.paypal.URL(),
				"client_id_ref": "billing-paypal#PAYPAL_CLIENT_ID", "client_secret_ref": "billing-paypal#PAYPAL_CLIENT_SECRET",
				"webhook_id": w.bill.paypal.WebhookID, "invoice_prefix": "SPE2E", "payment_term": "NET_15"},
		},
	})
	w.startHub(billingAhead)
	t.Cleanup(func() {
		w.stopHub()
		if t.Failed() {
			t.Logf("── hub log ──\n%s", w.hubLogTail(200))
			w.dumpCluster()
		}
	})
	// ── the customers ─────────────────────────────────────────────────────
	for _, tn := range w.tenantList() {
		var c struct {
			ID string `json:"id"`
		}
		w.api.must("POST", "/api/customers", map[string]any{"slug": tn.slug, "name": tn.name,
			"billing_contact": tn.contact}, &c)
		if !strings.HasPrefix(c.ID, "cus_") {
			t.Fatalf("the hub made customer %s with id %q", tn.slug, c.ID)
		}
		tn.id = c.ID
		tn.idx = w.projectIndex(tn.dir)
		w.api.must("POST", "/api/customers/assign", map[string]any{"customer": tn.id, "kind": "project",
			"resource": tn.dir}, nil)
		w.api.must("POST", "/api/customers/"+tn.id+"/teams", map[string]any{"slug": tn.team, "name": tn.teamName}, nil)
		w.api.must("POST", "/api/customers/"+tn.id+"/teams/"+tn.team+"/projects", map[string]any{"project": tn.dir,
			"role": "operator", "reason": "the team works on the customer's application"}, nil)
		var made struct {
			Pool struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"pool"`
			Token string `json:"token"`
		}
		w.api.must("POST", "/api/executor-pools", map[string]any{"name": tn.slug + "-pool", "max_runners": 2,
			"customer": tn.id, "credential": true}, &made)
		tn.poolID, tn.poolName, tn.credential = made.Pool.ID, made.Pool.Name, made.Token
		if !strings.HasPrefix(tn.credential, "cloop_pool1_") {
			t.Fatalf("the hub minted %s's pool credential in the wrong shape", tn.slug)
		}
		tn.agentPool = nodeGroupName(tn.poolID)
		w.api.must("POST", fmt.Sprintf("/api/projects/%d/executor", tn.idx), map[string]any{
			"executor_id": "pool:" + tn.poolID}, nil)
	}
	// A customer's project is shared with its own teams alone.
	if code, body := w.api.call("POST", "/api/customers/"+w.globex.id+"/teams/"+w.globex.team+"/projects",
		map[string]any{"project": w.acme.dir, "role": "viewer", "reason": "must be refused"}, nil); code < 400 {
		t.Fatalf("Acme's project was shared with Globex's team: %d %s", code, tail(body, 3))
	}

	// ── billing: Acme through Stripe, Globex through PayPal ───────────────
	// Linked from the start of yesterday, so yesterday's cloud cost is
	// theirs to be invoiced.
	w.reportFrom = dayOf(time.Now()).Add(-24 * time.Hour)
	reportFrom := w.reportFrom.Format(time.RFC3339)
	w.acme.stripeCustomer = w.bill.stripe.AddCustomer(w.acme.name, map[string]string{"source": "sp-e2e"})
	w.bill.stripe.SetSubscription(w.acme.stripeCustomer, "active")
	w.api.must("POST", "/api/customers/"+w.acme.id+"/billing/account", map[string]any{"provider": "stripe",
		"provider_customer_id": w.acme.stripeCustomer, "report_from": reportFrom}, nil)
	w.api.must("POST", "/api/customers/"+w.globex.id+"/billing/account", map[string]any{"provider": "paypal",
		"report_from": reportFrom}, nil)
	for _, tn := range w.tenantList() {
		waitFor(t, tn.slug+"'s billing account linked", 3*time.Minute, func() (bool, string) {
			a := w.account(tn)
			return a != nil && a.State == "linked" && a.Provider == tn.provider, jsonOf(a)
		})
		if a := w.account(tn); tn.provider == "stripe" && a.Status != "active" {
			t.Fatalf("%s's account reads %q at Stripe, want active", tn.slug, a.Status)
		}
	}

	// ── the cloud's bill ──────────────────────────────────────────────────
	// Read daily, a day at a time once the day is over: the hub's leader
	// keeps the wall clock, so it never asks about today, and the suite's own
	// syncs say when today is over (actualsReplaceEstimates).
	w.setHubConfig(map[string]any{"cloud_cost": map[string]any{
		"provider": "azure", "requery_days": 1, "backfill_days": 3,
		"markup_percent": map[string]any{w.acme.slug: w.acme.markup},
		"azure": map[string]any{"scope": azScope, "auth": "client-secret", "tenant_id": azTenant,
			"client_id": azHubClient, "client_secret_ref": "azure-cost#AZURE_CLIENT_SECRET",
			"arm_endpoint": w.az.base, "authority_host": w.az.base + "/",
			"prices_endpoint": w.az.base + "/api/retail/prices"},
	}})

	// ── the executor controller ───────────────────────────────────────────
	w.installController(root)
	w.watch = watchPlacements(w)
	for _, tn := range w.tenantList() {
		w.waitPoolReady(tn)
	}
	// Acme keeps a node warm: its pool asked for one before any run did.
	w.az.waitNodes(t, "Acme's warm node", 5*time.Minute, func(ns []azNode) (bool, string) {
		return liveReady(ns, w.acme.agentPool) == 1, fmt.Sprint(len(ns), " nodes")
	})
	t.Logf("set up in %s: hub %s, Acme %s on pool %s, Globex %s on pool %s", fmtDuration(time.Since(w.began)),
		w.hubURL, w.acme.id, w.acme.poolID, w.globex.id, w.globex.poolID)
	return w
}

// installController installs the executor controller with its Helm chart:
// the aks node provisioner against the fake Azure's Resource Manager, signed
// in with workload identity, and an ExecutorPool for each customer's pool.
func (w *world) installController(root string) {
	t := w.t
	ctx := w.ctx
	w.ns = "cloop-sp-" + w.stamp
	w.x.apply(ctx, map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{
		"name": w.ns, "labels": map[string]string{"pod-security.kubernetes.io/enforce": "restricted",
			"pod-security.kubernetes.io/enforce-version": "latest"}}})
	waitFor(t, "the namespace's default ServiceAccount", time.Minute, func() (bool, string) {
		_, err := w.x.may(ctx, "-n", w.ns, "get", "serviceaccount", "default")
		return err == nil, ""
	})
	tag := strings.TrimPrefix(w.image, imageRepo+":")
	sets := []string{
		"image.repository=" + imageRepo, "image.tag=" + tag, "image.pullPolicy=Never", "replicaCount=1",
		"controller.resync=30s",
		"dedicatedNodes.provisioner=aks",
		"dedicatedNodes.aks.subscriptionId=" + azSubscription, "dedicatedNodes.aks.resourceGroup=" + azGroup,
		"dedicatedNodes.aks.clusterName=" + azCluster, "dedicatedNodes.aks.armEndpoint=" + w.az.base,
		"dedicatedNodes.azure.auth=workload-identity", "dedicatedNodes.azure.clientId=" + azCtlClient,
		"dedicatedNodes.azure.tenantId=" + azTenant,
		`serviceAccount.annotations.azure\.workload\.identity/client-id=` + azCtlClient,
	}
	args := []string{"install", release, filepath.Join(root, "deploy", "helm", "cloop-executor-controller"),
		"--namespace", w.ns}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	w.x.run(ctx, nil, false, "helm", args...)
	w.controllerSA = w.x.out(ctx, "-n", w.ns, "get", "deployment", fullname, "-o",
		"jsonpath={.spec.template.spec.serviceAccountName}")

	// What the Azure Workload Identity webhook does to a Pod labelled for it,
	// done by hand: there is no webhook in this cluster. The ServiceAccount
	// token projected for Entra's audience, and the variables that name it
	// and the authority.
	patch := map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
		"volumes": []any{map[string]any{"name": "azure-identity-token", "projected": map[string]any{
			"defaultMode": 0o444, "sources": []any{map[string]any{"serviceAccountToken": map[string]any{
				"audience": tokenExchangeAudience, "expirationSeconds": 3600, "path": "azure-identity-token"}}}}}},
		"containers": []any{map[string]any{"name": "controller",
			"env": []any{
				map[string]any{"name": "AZURE_FEDERATED_TOKEN_FILE",
					"value": "/var/run/secrets/azure/tokens/azure-identity-token"},
				map[string]any{"name": "AZURE_AUTHORITY_HOST", "value": w.az.base + "/"},
			},
			"volumeMounts": []any{map[string]any{"name": "azure-identity-token",
				"mountPath": "/var/run/secrets/azure/tokens", "readOnly": true}}}},
	}}}}
	w.x.run(ctx, nil, false, "kubectl", "-n", w.ns, "patch", "deployment", fullname, "--type", "strategic", "-p",
		jsonOf(patch))

	// The federated identity credential on the controller's application:
	// Entra takes the cluster's tokens for this ServiceAccount, checked
	// against the keys the cluster publishes.
	var disc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal([]byte(w.x.out(ctx, "get", "--raw", "/.well-known/openid-configuration")), &disc); err != nil ||
		disc.Issuer == "" {
		t.Fatalf("the cluster publishes no ServiceAccount issuer: %v", err)
	}
	if err := w.az.clusterKeys([]byte(w.x.out(ctx, "get", "--raw", "/openid/v1/jwks"))); err != nil {
		t.Fatalf("the cluster's ServiceAccount keys: %v", err)
	}
	w.az.trust(azCtlClient, disc.Issuer, "system:serviceaccount:"+w.ns+":"+w.controllerSA)
	w.x.run(ctx, nil, false, "kubectl", "-n", w.ns, "rollout", "status", "deployment/"+fullname, "--timeout=5m")

	for _, tn := range w.tenantList() {
		w.x.apply(ctx, map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
			"metadata":   map[string]any{"name": tn.object + "-pool-credential", "namespace": w.ns},
			"stringData": map[string]string{"credential": tn.credential}})
		w.x.apply(ctx, map[string]any{"apiVersion": kubecontroller.APIVersion, "kind": kubecontroller.Kind,
			"metadata": map[string]any{"name": tn.object, "namespace": w.ns},
			"spec": map[string]any{
				"hubURL":                  w.hubURL,
				"poolCredentialSecretRef": map[string]any{"name": tn.object + "-pool-credential", "key": "credential"},
				"customer":                tn.id,
				"minRunners":              0, "maxRunners": 2, "scaleDownDelay": "0s",
				"template": map[string]any{"image": w.image, "imagePullPolicy": "Never"},
				"dedicatedNodes": map[string]any{"vmSize": azVMSize, "minNodes": tn.minNodes, "maxNodes": 2,
					"scaleDownDelay": nodeScaleDown},
			}})
	}
}

// waitPoolReady waits for tn's ExecutorPool to be served: the hub's pool, its
// customer, and Ready.
func (w *world) waitPoolReady(tn *tenant) {
	w.t.Helper()
	waitFor(w.t, tn.slug+"'s ExecutorPool served", 5*time.Minute, func() (bool, string) {
		out, err := w.x.may(w.ctx, "-n", w.ns, "get", kubecontroller.Plural, tn.object, "-o", "json")
		if err != nil {
			return false, out
		}
		var st struct {
			Status struct {
				PoolID     string `json:"poolID"`
				Customer   string `json:"customer"`
				Conditions []struct {
					Type, Status, Reason, Message string
				} `json:"conditions"`
			} `json:"status"`
		}
		if json.Unmarshal([]byte(out), &st) != nil {
			return false, out
		}
		ready := false
		var conds []string
		for _, c := range st.Status.Conditions {
			ready = ready || (c.Type == "Ready" && c.Status == "True")
			conds = append(conds, c.Type+"="+c.Status+" "+c.Reason+": "+c.Message)
		}
		return ready && st.Status.PoolID == tn.poolID && st.Status.Customer == tn.id,
			fmt.Sprintf("pool %q customer %q %v", st.Status.PoolID, st.Status.Customer, conds)
	})
}

// dumpCluster logs what the namespace holds, for a failed run.
func (w *world) dumpCluster() {
	if w.ns == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	t := w.root
	x := tool{t: t, kubeconfig: w.cluster.kubeconfig}
	out, _, _ := x.capture(ctx, nil, "kubectl", "get", "nodes", "-o", "wide", "--show-labels")
	t.Logf("── nodes ──\n%s", out)
	out, _, _ = x.capture(ctx, nil, "kubectl", "-n", w.ns, "get", "pods,secrets,executorpools", "-o", "wide")
	t.Logf("── namespace %s ──\n%s", w.ns, out)
	out, _, _ = x.capture(ctx, nil, "kubectl", "-n", w.ns, "get", "events", "--sort-by=.lastTimestamp")
	t.Logf("── events ──\n%s", tail(out, 60))
	out, _, _ = x.capture(ctx, nil, "kubectl", "-n", w.ns, "logs", "deployment/"+fullname, "--tail=120")
	t.Logf("── controller log ──\n%s", out)
	if w.az != nil {
		w.az.mu.Lock()
		var calls []string
		for _, c := range w.az.calls {
			calls = append(calls, fmt.Sprintf("%s %s %s %s → %d", c.At.UTC().Format("15:04:05"), c.Who, c.Method, c.Path, c.Status))
		}
		t.Logf("── fake Azure: agent pool calls ──\n%s\nexchanges: %s\ndenied: %v", tail(strings.Join(calls, "\n"), 60),
			jsonOf(w.az.exchanges), w.az.denied)
		w.az.mu.Unlock()
	}
}

// ── names ──────────────────────────────────────────────────────────────────

// sha256Hex is the hex SHA-256 of s.
func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// nodeGroupName is the AKS agent pool the controller keeps for hub pool
// poolID, as pkg/kubecontroller names it: "cp" and ten hex digits of the
// pool's SHA-256.
func nodeGroupName(poolID string) string {
	return "cp" + sha256Hex(strings.TrimSpace(poolID))[:10]
}

// scaleSetName is the scale set behind agent pool name, as the fake cloud
// names it.
func scaleSetName(agentPool string) string {
	return fmt.Sprintf("aks-%s-%s-vmss", agentPool, digitsOf(agentPool))
}

// scaleSetID is that scale set's resource ID.
func scaleSetID(agentPool string) string {
	return "/subscriptions/" + azSubscription + "/resourceGroups/" + azNodeGroup +
		"/providers/Microsoft.Compute/virtualMachineScaleSets/" + scaleSetName(agentPool)
}

// liveReady counts agent pool name's nodes that are up and not removed.
func liveReady(ns []azNode, name string) int {
	n := 0
	for _, x := range ns {
		if x.Pool == name && !x.Ready.IsZero() && x.Removed.IsZero() {
			n++
		}
	}
	return n
}

// live counts agent pool name's nodes not removed, ready or not.
func live(ns []azNode, name string) int {
	n := 0
	for _, x := range ns {
		if x.Pool == name && x.Removed.IsZero() && x.Failed == "" {
			n++
		}
	}
	return n
}

// ── the placement watcher ──────────────────────────────────────────────────

// placement is where one runner Pod was scheduled, and what that node was.
type placement struct {
	Pod, Pool, Node string
	NodeLabels      map[string]string
	NodeTaints      []string
	At              time.Time
}

// placements watches every runner Pod in the namespace from set-up to the end
// of the test, and remembers the node each was scheduled on as that node was
// labelled and tainted at the time.
type placements struct {
	w    *world
	mu   sync.Mutex
	seen map[string]placement // pod name → where
	stop chan struct{}
	done chan struct{}
}

func watchPlacements(w *world) *placements {
	p := &placements{w: w, seen: map[string]placement{}, stop: make(chan struct{}), done: make(chan struct{})}
	go p.loop()
	w.root.Cleanup(func() {
		close(p.stop)
		<-p.done
	})
	return p
}

func (p *placements) loop() {
	defer close(p.done)
	for {
		p.look()
		select {
		case <-p.stop:
			return
		case <-time.After(time.Second):
		}
	}
}

func (p *placements) look() {
	ctx, cancel := context.WithTimeout(p.w.ctx, 20*time.Second)
	defer cancel()
	pods, err := p.w.listRunnerPodsCtx(ctx)
	if err != nil {
		return
	}
	var fresh []runnerPod
	p.mu.Lock()
	for _, pod := range pods {
		if pod.Node == "" {
			continue
		}
		if _, ok := p.seen[pod.Name]; !ok {
			fresh = append(fresh, pod)
		}
	}
	p.mu.Unlock()
	if len(fresh) == 0 {
		return
	}
	nodes, err := p.w.cluster.nodes(ctx)
	if err != nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pod := range fresh {
		n, ok := nodes[pod.Node]
		if !ok {
			// Gone already: what the node was is in the fake cloud's record.
			n = node{Name: pod.Node}
		}
		p.seen[pod.Name] = placement{Pod: pod.Name, Pool: pod.Pool, Node: pod.Node, NodeLabels: n.Labels,
			NodeTaints: n.Taints, At: time.Now()}
	}
}

// check fails t for any runner Pod placed anywhere but a node of its own
// customer's pool, labelled and tainted for it and made by the fake cloud for
// its agent pool.
func (p *placements) check(t *testing.T) {
	t.Helper()
	p.look()
	byObject := map[string]*tenant{p.w.acme.object: p.w.acme, p.w.globex.object: p.w.globex}
	made := map[string]azNode{}
	for _, n := range p.w.az.allNodes() {
		made[n.Name] = n
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pl := range p.seen {
		tn := byObject[pl.Pool]
		if tn == nil {
			t.Errorf("runner Pod %s of an unknown pool %q ran on %s", pl.Pod, pl.Pool, pl.Node)
			continue
		}
		n, ok := made[pl.Node]
		switch {
		case !ok:
			t.Errorf("%s's runner Pod %s ran on %s, which is no node the cloud made for a customer", tn.slug, pl.Pod, pl.Node)
		case n.Pool != tn.agentPool:
			t.Errorf("%s's runner Pod %s ran on %s, a node of agent pool %s, not its own %s", tn.slug, pl.Pod,
				pl.Node, n.Pool, tn.agentPool)
		}
		if pl.NodeLabels != nil {
			if pl.NodeLabels[kubecontroller.NodeLabelCustomer] != tn.id || pl.NodeLabels[kubecontroller.NodeLabelPool] != tn.poolID {
				t.Errorf("%s's runner Pod %s ran on %s, labelled %s=%q %s=%q", tn.slug, pl.Pod, pl.Node,
					kubecontroller.NodeLabelCustomer, pl.NodeLabels[kubecontroller.NodeLabelCustomer],
					kubecontroller.NodeLabelPool, pl.NodeLabels[kubecontroller.NodeLabelPool])
			}
			want := map[string]bool{kubecontroller.NodeLabelCustomer + "=" + tn.id + ":NoSchedule": false,
				kubecontroller.NodeLabelPool + "=" + tn.poolID + ":NoSchedule": false}
			for _, taint := range pl.NodeTaints {
				if _, ok := want[taint]; ok {
					want[taint] = true
				}
			}
			for taint, found := range want {
				if !found {
					t.Errorf("%s's runner Pod %s ran on %s, which was not tainted %s", tn.slug, pl.Pod, pl.Node, taint)
				}
			}
		}
	}
}

// count is how many runner Pods of tn's pool the watcher saw placed.
func (p *placements) count(tn *tenant) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, pl := range p.seen {
		if pl.Pool == tn.object {
			n++
		}
	}
	return n
}

// summary is what the watcher saw, by pool and node.
func (p *placements) summary() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	by := map[string]map[string]int{}
	for _, pl := range p.seen {
		if by[pl.Pool] == nil {
			by[pl.Pool] = map[string]int{}
		}
		by[pl.Pool][pl.Node]++
	}
	var parts []string
	for pool, nodes := range by {
		var ns []string
		for n, c := range nodes {
			ns = append(ns, fmt.Sprintf("%s×%d", n, c))
		}
		sort.Strings(ns)
		parts = append(parts, pool+": "+strings.Join(ns, ", "))
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

// listRunnerPodsCtx is listRunnerPods for the watcher's own goroutine.
func (w *world) listRunnerPodsCtx(ctx context.Context) ([]runnerPod, error) {
	x := tool{t: w.root, kubeconfig: w.cluster.kubeconfig}
	stdout, stderr, err := x.capture(ctx, nil, "kubectl", "-n", w.ns, "get", "pods", "-l",
		"app.kubernetes.io/managed-by=cloop-executor-controller,app.kubernetes.io/name=cloop-runner", "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("%v: %s", err, stderr)
	}
	return decodeRunnerPods(stdout)
}
