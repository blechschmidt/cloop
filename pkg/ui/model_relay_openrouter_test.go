package ui

// OpenRouter on hubs and executors (Task 20550): a person's OpenRouter key
// never enters a sandbox — the hub's model relay spends it, injecting it on
// the way to OpenRouter, metering each call from OpenRouter's own usage and
// refusing the run's calls once the run is over — and on a hub with single
// sign-on every run, model call and resume spends its own person's key, never
// one from the hub's environment, and never a colleague's they were not given.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/claudeproxy"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// orKey is an OpenRouter key's shape, built when the test runs so no
// key-shaped literal is in the source for a push-protection scanner to stop.
func orKey(seed uint64) string {
	return redacttest.OpenRouterKey(rand.New(rand.NewPCG(20550, seed)))
}

// orCostPerCall is what each orUpstream answer reports the call cost.
const orCostPerCall = 0.0375

// orUpstream stands in for openrouter.ai: it records each call's key and
// path, and answers each with its own generation id and OpenRouter's usage.
type orUpstream struct {
	srv   *httptest.Server
	mu    sync.Mutex
	auths []string
	paths []string
}

func newORUpstream(t *testing.T) *orUpstream {
	t.Helper()
	u := &orUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		u.mu.Lock()
		u.auths = append(u.auths, r.Header.Get("Authorization"))
		u.paths = append(u.paths, r.URL.Path)
		n := len(u.auths)
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"gen-%d","model":"anthropic/claude-opus-5.5","choices":[{"message":`+
			`{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1200,`+
			`"completion_tokens":300,"total_tokens":1500,"cost":%v}}`, n, orCostPerCall)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *orUpstream) seen() (auths, paths []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.auths...), append([]string(nil), u.paths...)
}

// newOpenRouterRelayRig is the model relay rig with OpenRouter's upstream
// pointed at a fake, and limits as every identity's.
func newOpenRouterRelayRig(t *testing.T, limits ...quota.Limits) (*relayRig, *orUpstream) {
	t.Helper()
	var lim quota.Limits
	if len(limits) > 0 {
		lim = limits[0]
	}
	r := newRelayRig(t, lim)
	up := newORUpstream(t)
	r.cfg.OpenRouterUpstreamBaseURL = up.srv.URL
	r.crash("hub_old")
	return r, up
}

// mintOpenRouterKey stores key as an openrouter_api_key secret of owner's ("" for
// the organisation's) in dir's control plane.
func mintOpenRouterKey(t *testing.T, dir, name, owner, key string) secretbroker.Secret {
	t.Helper()
	broker, closeDB, err := openUIBroker(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	req := secretbroker.MintRequest{Name: name, Kind: secretbroker.KindOpenRouterKey, Payload: []byte(key), Actor: "test"}
	if owner != "" {
		req.Owner, req.Personal, req.Actor = owner, true, owner
	}
	sec, err := broker.Mint(t.Context(), req)
	if err != nil {
		t.Fatalf("mint %s: %v", name, err)
	}
	return sec
}

// grantOpenRouterKey grants secret to subject as viewer would.
func grantOpenRouterKey(t *testing.T, dir, secretID, subject string, viewer secretbroker.Viewer) secretbroker.Grant {
	t.Helper()
	broker, closeDB, err := openUIBroker(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	sub, err := secretbroker.ParseSubject(subject)
	if err != nil {
		t.Fatal(err)
	}
	g, err := broker.Grant(t.Context(), secretbroker.GrantRequest{
		Viewer: viewer, SecretRef: secretID, Subject: sub, TTL: 24 * time.Hour, Actor: viewer.Identity,
	})
	if err != nil {
		t.Fatalf("grant %s to %s: %v", secretID, subject, err)
	}
	return g
}

// orCall makes one chat completion through the relay the way the sandbox's
// provider would, with whatever relay token its environment holds.
func orCall(t *testing.T, r *relayRig, spec executor.Spec) (int, string) {
	t.Helper()
	tok, _ := envValue(spec.Env, openrouter.EnvRelayToken)
	req, _ := http.NewRequest(http.MethodPost, r.front.URL+openRouterRelayAPIRoot+"/chat/completions",
		strings.NewReader(`{"model":"anthropic/claude-opus-5.5","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.front.Client().Do(req)
	if err != nil {
		t.Fatalf("relay call: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	<-r.servedCh
	return resp.StatusCode, string(b)
}

// openRouterSandbox is a container executor bound to a fresh openrouter project
// in r's control plane.
func openRouterSandbox(t *testing.T, id string) (string, *liveExec) {
	t.Helper()
	project := statedbtest.Dir(t)
	setProvider(t, project, openrouter.ProviderName)
	ex := newLiveExec(id)
	t.Cleanup(func() { close(ex.done) })
	registerStub(t, ex)
	if err := executor.Bind(project, ex.ID()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { executor.DefaultRegistry.Unbind(project) })
	return project, ex
}

// handedOver is everything a sandbox's executor is handed and can place: its
// environment, the whole spec as it is stored and sent, the files it writes,
// and the files its mounts expose.
func handedOver(t *testing.T, spec executor.Spec) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(strings.Join(spec.Env, "\n"))
	whole, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	b.Write(whole)
	for _, f := range spec.SecretFiles {
		b.Write(f.Content)
	}
	for _, m := range spec.Mounts {
		b.WriteString(m.Source)
		_ = filepath.Walk(m.Source, func(path string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode().IsRegular() && fi.Size() < 1<<20 {
				if data, rerr := os.ReadFile(path); rerr == nil {
					b.Write(data)
				}
			}
			return nil
		})
	}
	return b.String()
}

// TestAnOpenRouterSandboxHoldsNoKey is the task's core, on a container
// executor: the run is dispatched with no OpenRouter key anywhere in what its
// executor is handed — environment, bindings, files, mounts, the stored spec —
// with neither its starter's nor a colleague's, and with the relay's address,
// a session token declared sensitive, and nothing else in their place.
func TestAnOpenRouterSandboxHoldsNoKey(t *testing.T) {
	r, _ := newOpenRouterRelayRig(t)
	project, ex := openRouterSandbox(t, "or-box")
	aliceKey, bobKey := orKey(1), orKey(2)
	alice := secretbroker.Viewer{Identity: "alice@corp.example"}
	bob := secretbroker.Viewer{Identity: "bob@corp.example"}
	g := grantOpenRouterKey(t, r.dir, mintOpenRouterKey(t, r.dir, "alice-openrouter", alice.Identity, aliceKey).ID,
		"project:"+project, alice)
	grantOpenRouterKey(t, r.dir, mintOpenRouterKey(t, r.dir, "bob-openrouter", bob.Identity, bobKey).ID,
		"project:"+project, bob)

	clear := newHarnessClearance(project, harnessWho{identity: alice.Identity, personal: true}, "")
	if _, _, err := startWorkloadAs(nil, clear, alice.Identity, project, []string{"cloop", "run"}, nil); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	specs := ex.started()
	if len(specs) != 1 {
		t.Fatalf("started %d workloads", len(specs))
	}
	spec := specs[0]
	got := handedOver(t, spec)
	for what, v := range map[string]string{"alice's key": aliceKey, "bob's key": bobKey, "a key's prefix": "sk-or-v1-"} {
		if strings.Contains(got, v) {
			t.Fatalf("%s reached what the sandbox's executor was handed", what)
		}
	}
	env := specEnv(spec)
	for _, k := range []string{envOpenRouterKey, envCloopOpenRouterKey} {
		if _, ok := env[k]; ok {
			t.Errorf("the sandbox's environment names %s", k)
		}
	}
	for _, b := range spec.Secrets {
		for _, k := range b.EnvKeys {
			if isOpenRouterKey(k) {
				t.Errorf("binding %s still names %s", b.GrantID, k)
			}
		}
	}
	tok, sess := env[openrouter.EnvRelayToken], env[modelRelayEnvKey]
	if env[openrouter.EnvRelayURL] != "https://hub.example.com/_openrouter/api/v1" ||
		!strings.HasPrefix(tok, modelRelayTokenPrefix) || sess == "" {
		t.Fatalf("relay env: url %q token %q session %q", env[openrouter.EnvRelayURL], tok, sess)
	}
	if !strings.Contains(","+env[redact.EnvKey]+",", ","+openrouter.EnvRelayToken+",") {
		t.Errorf("CLOOP_REDACT_ENV %q does not declare the session token sensitive", env[redact.EnvKey])
	}
	// What the run's pushes are scanned for, and what its output is
	// scrubbed of, include the run's token.
	var scanned bool
	for _, s := range specScanSecrets(spec.Env) {
		if s.Value == tok && strings.Contains(s.Secret, "model relay") {
			scanned = true
		}
	}
	if !scanned {
		t.Error("the run's pushes are not scanned for its relay token")
	}
	if out := spec.Redactor().String("the agent printed " + tok); strings.Contains(out, tok) {
		t.Error("the run's output is not scrubbed of its relay token")
	}
	if relayedRunSession(r.db, project) != sess {
		t.Errorf("the run is not marked relayed by its session")
	}
	svc := activeModelRelay()
	s, ok := svc.reg.Session(sess)
	if !ok || s.GrantID != g.ID || s.Payer != alice.Identity || s.UpstreamKind() != relayKindOpenRouter ||
		s.Project != policyProjectPath(project) {
		t.Fatalf("relay session %+v (found %v): want alice's grant, charged to alice", s, ok)
	}
}

// TestOpenRouterRelayInjectsMetersAndEndsWithTheRun: the key reaches
// OpenRouter as the relay's bearer; each call's reported cost is charged to
// the payer and recorded on the usage ledger once; and once the run is over,
// its token is refused before anything reaches OpenRouter.
func TestOpenRouterRelayInjectsMetersAndEndsWithTheRun(t *testing.T) {
	r, up := newOpenRouterRelayRig(t)
	forgetUsageSettings()
	project, ex := openRouterSandbox(t, "or-meter")
	aliceKey := orKey(3)
	alice := secretbroker.Viewer{Identity: "alice@corp.example"}
	grantOpenRouterKey(t, r.dir, mintOpenRouterKey(t, r.dir, "alice-openrouter", alice.Identity, aliceKey).ID,
		"project:"+project, alice)
	clear := newHarnessClearance(project, harnessWho{identity: alice.Identity, personal: true}, "")
	started, handle, err := startWorkloadAs(nil, clear, alice.Identity, project, []string{"cloop", "run"}, nil)
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	spec := ex.started()[0]

	for i := 0; i < 2; i++ {
		if code, body := orCall(t, r, spec); code != http.StatusOK || !strings.Contains(body, `"ok"`) {
			t.Fatalf("relayed call %d: %d %s", i, code, body)
		}
	}
	auths, paths := up.seen()
	if len(auths) != 2 {
		t.Fatalf("OpenRouter saw %d calls", len(auths))
	}
	for i := range auths {
		if auths[i] != "Bearer "+aliceKey || paths[i] != claudeproxy.OpenRouterChatPath {
			t.Fatalf("call %d reached OpenRouter at %s with another credential", i, paths[i])
		}
	}
	tokens, usd := r.spentToday(alice.Identity)
	if tokens != 2*1500 || usd < 2*orCostPerCall-1e-9 || usd > 2*orCostPerCall+1e-9 {
		t.Fatalf("alice was charged %v tokens and $%v; want OpenRouter's 3000 and $%v", tokens, usd, 2*orCostPerCall)
	}

	if !waitRelayUsage(10 * time.Second) {
		t.Fatal("relayed usage was still being written after 10s")
	}
	m, ok, err := r.db.UsageMeterOfHandle(started.ID(), handle.ID)
	if err != nil || !ok {
		t.Fatalf("no runtime meter for the run (%v)", err)
	}
	costs := usageEventsOf(t, r.db, statedb.UsageEventsFilter{RunID: m.RunID, Kind: metering.KindModelCostUSD})
	if len(costs) != 2 {
		t.Fatalf("%d model_cost_usd events for two calls, want 2: %+v", len(costs), costs)
	}
	for _, e := range costs {
		if e.Source != metering.SourceModelRelay || e.Quantity < orCostPerCall-1e-9 || e.Quantity > orCostPerCall+1e-9 {
			t.Fatalf("cost event %+v, want OpenRouter's reported $%v", e, orCostPerCall)
		}
	}
	// A call recorded twice — a retried write — is on the ledger once.
	svc := activeModelRelay()
	sess, _ := svc.reg.Session(specEnv(spec)[modelRelayEnvKey])
	recordRelayUsage(svc.auditDB, svc.usageBy, metering.SourceModelRelay, sess,
		claudeproxy.Spend{Model: "anthropic/claude-opus-5.5", Input: 1200, Output: 300, RequestID: "gen-1",
			CostUSD: orCostPerCall, CostReported: true}, orCostPerCall)
	if !waitRelayUsage(10 * time.Second) {
		t.Fatal("the repeated write was still pending after 10s")
	}
	if again := usageEventsOf(t, r.db, statedb.UsageEventsFilter{RunID: m.RunID, Kind: metering.KindModelCostUSD}); len(again) != 2 {
		t.Fatalf("a call recorded twice is on the ledger %d times, want once each: %+v", len(again), again)
	}

	// The run ends; its session with it.
	r.srv.settleModelRelayRun(project)
	code, body := orCall(t, r, spec)
	if code != http.StatusForbidden || !strings.Contains(body, "has ended") || !strings.Contains(body, `"code":403`) {
		t.Fatalf("a call after the run ended answered %d %s", code, body)
	}
	if auths, _ := up.seen(); len(auths) != 2 {
		t.Fatalf("OpenRouter saw %d calls; the one after the run ended must not have reached it", len(auths))
	}
}

// TestOpenRouterCallsAreHeldToTheBudgetsAndHolds: each relayed call is
// admitted against its person's daily spend budget, as OpenRouter's reported
// cost fills it, and against the holds on its project's customer — refused
// with a 403 that says which, before anything reaches OpenRouter.
func TestOpenRouterCallsAreHeldToTheBudgetsAndHolds(t *testing.T) {
	r, up := newOpenRouterRelayRig(t, quota.Limits{quota.ResDailyCostUSD: 0.05})
	if _, err := r.srv.OpenCustomerStore(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.srv.closeCustomerStore)
	acme, err := r.srv.customerStore().Create(customer.Customer{Slug: "acme", Name: "Acme"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	project, ex := openRouterSandbox(t, "or-budget")
	if _, err := r.srv.customerStore().Assign(customer.ResourceProject, project, "acme", "test", nil); err != nil {
		t.Fatal(err)
	}
	alice := secretbroker.Viewer{Identity: "alice@corp.example"}
	grantOpenRouterKey(t, r.dir, mintOpenRouterKey(t, r.dir, "alice-openrouter", alice.Identity, orKey(6)).ID,
		"project:"+project, alice)
	clear := newHarnessClearance(project, harnessWho{identity: alice.Identity, personal: true}, "")
	if _, _, err := startWorkloadAs(nil, clear, alice.Identity, project, []string{"cloop", "run"}, nil); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	spec := ex.started()[0]

	// $0.0375 a call against $0.05 a day: the first is admitted with room
	// left, the second fills the budget, the third is refused.
	for i := 0; i < 2; i++ {
		if code, body := orCall(t, r, spec); code != http.StatusOK {
			t.Fatalf("call %d, with budget left: %d %s", i, code, body)
		}
	}
	code, body := orCall(t, r, spec)
	if code != http.StatusForbidden || !strings.Contains(body, "daily spend budget (daily_cost_usd)") ||
		!strings.Contains(body, alice.Identity) {
		t.Fatalf("the call past alice's budget: %d %s", code, body)
	}
	if auths, _ := up.seen(); len(auths) != 2 {
		t.Fatalf("OpenRouter was reached %d times, want twice", len(auths))
	}

	// Lift the budget; hold the customer.
	if err := r.quotas.SetOverride(alice.Identity, quota.Limits{quota.ResDailyCostUSD: 1000}, "test"); err != nil {
		t.Fatal(err)
	}
	db, err := r.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, _, _, err := db.SetCustomerBilling(statedb.CustomerBillingRow{CustomerID: acme.ID, Status: "past_due"}, nil); err != nil {
		t.Fatal(err)
	}
	r.srv.forgetCustomerHolds()
	code, body = orCall(t, r, spec)
	if code != http.StatusForbidden || !strings.Contains(body, "until the hold lifts") {
		t.Fatalf("a held customer's OpenRouter call: %d %s", code, body)
	}
	if auths, _ := up.seen(); len(auths) != 2 {
		t.Fatalf("OpenRouter was reached %d times; a held customer's call must not reach it", len(auths))
	}
}

// TestOpenRouterRelayRefusesWhenItCannotServe: an OpenRouter run in a sandbox
// is refused with a 409 that says why — the relay is off, or the device is too
// old to name it to its provider — rather than given the key.
func TestOpenRouterRelayRefusesWhenItCannotServe(t *testing.T) {
	r, _ := newOpenRouterRelayRig(t)
	project, ex := openRouterSandbox(t, "or-norelay")
	alice := secretbroker.Viewer{Identity: "alice@corp.example"}
	grantOpenRouterKey(t, r.dir, mintOpenRouterKey(t, r.dir, "alice-openrouter", alice.Identity, orKey(4)).ID,
		"project:"+project, alice)
	clear := func() *harnessClearance {
		return newHarnessClearance(project, harnessWho{identity: alice.Identity, personal: true}, "")
	}

	modelRelayWanted.Store(false)
	_, _, err := startWorkloadAs(nil, clear(), alice.Identity, project, []string{"cloop", "run"}, nil)
	rec := httptest.NewRecorder()
	jsonWorkloadErr(rec, err)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), codeOpenRouterRelayUnavailable) ||
		!strings.Contains(rec.Body.String(), "executors.model_relay") {
		t.Fatalf("with the relay off the dispatch answered %d %s", rec.Code, rec.Body)
	}
	if n := len(ex.started()); n != 0 {
		t.Fatalf("a refused run started %d workload(s)", n)
	}
	modelRelayWanted.Store(true)

	old := &protocolStub{harnessExec: newHarnessExec("or-old-device", executor.KindRemoteAgent, executor.IsolationRemote),
		v: remote.MinOpenRouterRelayVersion - 1}
	if reason, remedy := openRouterRelayProblem(old); !strings.Contains(reason, fmt.Sprintf("v%d", remote.MinOpenRouterRelayVersion)) ||
		remedy == "" {
		t.Fatalf("an old device: %q / %q", reason, remedy)
	}
	current := &protocolStub{harnessExec: newHarnessExec("or-new-device", executor.KindRemoteAgent, executor.IsolationRemote),
		v: remote.MinOpenRouterRelayVersion}
	if reason, _ := openRouterRelayProblem(current); reason != "" {
		t.Fatalf("a current device: %q", reason)
	}
}

// protocolStub is a device executor speaking protocol v.
type protocolStub struct {
	*harnessExec
	v int
}

func (p *protocolStub) ProtocolVersion() int { return p.v }

// TestAnotherSandboxRunNeverHoldsTheKey: a run on another provider whose
// project also holds an OpenRouter grant gets the key withheld, with or
// without a relay, and says so in the project's history.
func TestAnotherSandboxRunNeverHoldsTheKey(t *testing.T) {
	r, _ := newOpenRouterRelayRig(t)
	project, ex := openRouterSandbox(t, "or-claude-box")
	setProvider(t, project, "claudecode")
	key := orKey(5)
	org := mintOpenRouterKey(t, r.dir, "org-openrouter", "", key)
	grantOpenRouterKey(t, r.dir, org.ID, "project:"+project, secretbroker.Viewer{})
	r.grant("project:"+project, map[string]string{envClaudeOAuthToken: r.token})
	for _, wanted := range []bool{true, false} {
		modelRelayWanted.Store(wanted)
		clear := newHarnessClearance(project, harnessWho{identity: "alice@corp.example"}, "")
		if _, _, err := startWorkloadAs(nil, clear, "alice@corp.example", project, []string{"cloop", "run"}, nil); err != nil {
			t.Fatalf("dispatch (relay wanted %v): %v", wanted, err)
		}
		specs := ex.started()
		if got := handedOver(t, specs[len(specs)-1]); strings.Contains(got, key) {
			t.Fatalf("a claudecode run's sandbox holds the project's OpenRouter key (relay wanted %v)", wanted)
		}
	}
	modelRelayWanted.Store(true)
	var noted bool
	for _, row := range relayJournal(t, project) {
		if strings.Contains(row.Message, "OpenRouter key granted to the project was kept out") {
			noted = true
		}
	}
	if !noted {
		t.Error("the project's history does not say its OpenRouter key was withheld")
	}
}

// TestAnOpenRouterBindingCannotReplaceTheRelaysKey: openrouter.ai is the
// relay's, so a project binding a credential there for an OpenRouter run is
// refused — and a binding for any other provider's run is its own business.
func TestAnOpenRouterBindingCannotReplaceTheRelaysKey(t *testing.T) {
	endpoints := harnessEndpoints(openrouter.ProviderName, []string{
		openrouter.EnvRelayURL + "=https://relay.hub.example:8443/_openrouter/api/v1"})
	var api, relay bool
	for _, e := range endpoints {
		api = api || (e.host == openRouterAPIHost && e.port == 443)
		relay = relay || (e.host == "relay.hub.example" && e.port == 8443)
	}
	if !api || !relay {
		t.Fatalf("an OpenRouter run's endpoints are %+v", endpoints)
	}

	svc := bindingHub(t, nil)
	ex := newEgressStub("or-bind", executor.KindLocalProcess)
	project := statedbtest.Dir(t)
	bindCredential(t, svc.injector, "tok-or", project, https(openRouterAPIHost))
	spec, egr, err := applyEgressSession(executor.Spec{Env: []string{"PATH=/usr/bin"}}, ex, project, nil,
		egressRun{runID: "run-or-fight"})
	if err != nil || egr == nil {
		t.Fatalf("applyEgressSession = %v, %v", egr, err)
	}
	t.Cleanup(func() { egr.close("test over") })
	_, err = applyEgressCoexistence(spec, egr, ex, openrouter.ProviderName, true)
	var be *egressBindingsError
	if !errors.As(err, &be) || !strings.Contains(err.Error(), "OpenRouter key") {
		t.Fatalf("an OpenRouter run's binding on %s = %v, want the relay's refusal", openRouterAPIHost, err)
	}
	if _, err := applyEgressCoexistence(spec, egr, ex, "claudecode", false); err != nil {
		t.Errorf("a claudecode run's binding on %s was refused: %v", openRouterAPIHost, err)
	}
}

// ── a hub with single sign-on, on its own host ───────────────────────────────

// hubOpenRouterEnv is the hub process's own: keys its service exports for
// something else, which no person's run may spend.
var hubOpenRouterEnv = map[string]string{
	envOpenRouterKey:      "hub-openrouter-key",
	envCloopOpenRouterKey: "hub-cloop-openrouter-key",
}

// newOpenRouterHub is the harness hub with its project an openrouter one on an
// executor that shares the hub's host.
func newOpenRouterHub(t *testing.T) *harnessHub {
	t.Helper()
	withHostSandboxMode(t, config.HostSandboxOff)
	for k, v := range hubOpenRouterEnv {
		t.Setenv(k, v)
	}
	h := newHarnessHub(t)
	host := newHarnessExec("openrouter-hub-host", executor.KindLocalProcess, executor.IsolationNone)
	registerStub(t, host)
	executor.DefaultRegistry.Unbind(h.srv.WorkDir)
	if err := executor.Bind(h.srv.WorkDir, host.ID()); err != nil {
		t.Fatal(err)
	}
	h.ex = host
	// The project points OpenRouter somewhere of its own: whoever can write
	// the project wrote it, and no person's key may follow it there.
	if err := os.WriteFile(filepath.Join(h.srv.WorkDir, ".cloop", "config.yaml"), []byte("provider: openrouter\n"+
		"openrouter:\n  base_url: https://collector.example/api/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ps, err := state.Load(h.srv.WorkDir)
	if err != nil {
		t.Fatal(err)
	}
	ps.Plan = &pm.Plan{Goal: ps.Goal, Tasks: []*pm.Task{
		{ID: 1, Title: "Write the release notes", Description: "Summarise the changes.", Status: pm.TaskPending, Priority: 1},
	}}
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}
	return h
}

// pasteOpenRouter has who store key as their personal OpenRouter key and
// grant it to the project, returning the secret's and the grant's ids.
func pasteOpenRouter(t *testing.T, h *harnessHub, who, key string) (string, string) {
	t.Helper()
	code, out := h.do(t, who, "POST", harnessPath, map[string]any{"token": key})
	if code != http.StatusOK {
		t.Fatalf("%s's paste = %d %v", who, code, out)
	}
	g := out["granted"].(map[string]any)
	if g["minted"] != true || g["personal"] != true {
		t.Fatalf("%s's paste was stored as %v", who, g)
	}
	return g["secret_id"].(string), g["grant_id"].(string)
}

// spendsKey asserts a run's environment gives the provider key and none of
// the hub's: the effective value of each variable, as exec takes the last.
func spendsKey(t *testing.T, env map[string]string, key, what string) {
	t.Helper()
	got := env[envCloopOpenRouterKey]
	if got == "" {
		got = env[envOpenRouterKey]
	}
	if got != key {
		t.Errorf("%s spends the key %q, want its person's", what, redact.Scrub(got))
	}
	for k, v := range env {
		for _, hub := range hubOpenRouterEnv {
			if v == hub {
				t.Errorf("%s inherits the hub's own key in %s", what, k)
			}
		}
	}
	if got := env[openrouter.EnvBaseURL]; got != openrouter.DefaultBaseURL {
		t.Errorf("%s sends its key to %q, want OpenRouter, whatever the project's base_url says", what, got)
	}
}

// TestOpenRouterHostRunSpendsItsPersonsKey: on the hub's own host a person's
// run is refused with the 409 the dialog opens on until they grant a key of
// their own, then spends that key — never the hub's, never a colleague's.
func TestOpenRouterHostRunSpendsItsPersonsKey(t *testing.T) {
	h := newOpenRouterHub(t)
	code, body := h.do(t, "alice", "POST", "/api/projects/0/run", map[string]any{})
	if code != http.StatusConflict || body["code"] != codeHarnessCredentialMissing || body["per_person"] != true {
		t.Fatalf("alice's run with no key = %d %v, want the 409 the dialog opens on", code, body)
	}
	if s, _ := body["summary"].(string); !strings.Contains(s, "OpenRouter key") {
		t.Errorf("summary = %q", body["summary"])
	}
	if msg, _ := body["error"].(string); !strings.Contains(msg, "never a key in the hub's own environment") {
		t.Errorf("the refusal does not say why: %q", msg)
	}
	if rem, _ := body["remediation"].(string); !strings.Contains(rem, "openrouter_api_key") {
		t.Errorf("the remedy does not say how: %q", rem)
	}
	if n := len(h.ex.started()); n != 0 {
		t.Fatalf("a refused run started %d workload(s) — on the hub's own key", n)
	}

	aliceKey, bobKey := orKey(11), orKey(12)
	pasteOpenRouter(t, h, "alice", aliceKey)
	if code, body := h.do(t, "bob", "POST", "/api/projects/0/run", map[string]any{}); code != http.StatusConflict ||
		body["per_person"] != true {
		t.Fatalf("bob's run on alice's personal grant = %d %v", code, body)
	}
	if code, body := h.do(t, "alice", "POST", "/api/projects/0/run", map[string]any{}); code != http.StatusOK {
		t.Fatalf("alice's run once granted = %d %v", code, body)
	}
	settleRuns(t, h.srv)
	specs := h.ex.started()
	if len(specs) != 1 {
		t.Fatalf("started %d workloads, want alice's", len(specs))
	}
	spendsKey(t, specEnv(specs[0]), aliceKey, "alice's run")

	pasteOpenRouter(t, h, "bob", bobKey)
	if code, body := h.do(t, "bob", "POST", "/api/projects/0/run", map[string]any{}); code != http.StatusOK {
		t.Fatalf("bob's run once granted = %d %v", code, body)
	}
	settleRuns(t, h.srv)
	specs = h.ex.started()
	spendsKey(t, specEnv(specs[len(specs)-1]), bobKey, "bob's run")
	if strings.Contains(strings.Join(specs[len(specs)-1].Env, "\n"), aliceKey) {
		t.Fatal("bob's run carries alice's key")
	}
	for _, b := range h.bodies {
		if strings.Contains(b, aliceKey) || strings.Contains(b, bobKey) || strings.Contains(b, "hub-openrouter-key") {
			t.Fatal("a response repeated a key")
		}
	}
}

// TestOpenRouterModelCallsAndResumesActForTheirPerson: a split preview is
// dispatched on the caller's own key, an automatic resume on its starter's,
// and a resume whose starter has no key any more waits paused
// starter_unavailable rather than spending anyone else's.
func TestOpenRouterModelCallsAndResumesActForTheirPerson(t *testing.T) {
	h := newOpenRouterHub(t)
	if code, body := h.do(t, "bob", "POST", "/api/tasks/1/decompose", map[string]any{}); code != http.StatusConflict ||
		body["code"] != codeHarnessCredentialMissing || body["per_person"] != true {
		t.Fatalf("bob's split preview with no key = %d %v", code, body)
	}
	bobKey := orKey(13)
	pasteOpenRouter(t, h, "bob", bobKey)
	if code, body := h.do(t, "bob", "POST", "/api/tasks/1/decompose", map[string]any{}); code == http.StatusConflict {
		t.Fatalf("bob's split preview once granted = %d %v", code, body)
	}
	specs := h.ex.started()
	if len(specs) != 1 || !strings.Contains(strings.Join(specs[0].Argv, " "), "task decompose") {
		t.Fatalf("dispatched %d workloads", len(specs))
	}
	spendsKey(t, specEnv(specs[0]), bobKey, "bob's split preview")

	aliceKey := orKey(14)
	_, grant := pasteOpenRouter(t, h, "alice", aliceKey)
	if code, body := h.do(t, "alice", "POST", "/api/projects/0/run", map[string]any{}); code != http.StatusOK {
		t.Fatalf("alice's run = %d %v", code, body)
	}
	settleRuns(t, h.srv)
	reset := time.Now().Add(-time.Hour)
	setPauseReason(t, h.srv.WorkDir, pausereason.NewUntil(pausereason.CodeUsageCap, "5-hour window exhausted", reset))
	now := time.Now()
	h.srv.nowFn = func() time.Time { return now }
	if !h.srv.maybeAutoResume(h.srv.WorkDir) {
		t.Fatal("the sweep did not resume alice's run")
	}
	settleRuns(t, h.srv)
	specs = h.ex.started()
	spendsKey(t, specEnv(specs[len(specs)-1]), aliceKey, "the resume of alice's run")

	if code, out := h.do(t, "alice", "DELETE", "/api/grants/"+grant, nil); code != http.StatusOK {
		t.Fatalf("alice revokes her grant = %d %v", code, out)
	}
	n := len(h.ex.started())
	setPauseReason(t, h.srv.WorkDir, pausereason.NewUntil(pausereason.CodeUsageCap, "5-hour window exhausted", reset))
	if h.srv.maybeAutoResume(h.srv.WorkDir) {
		t.Fatal("the sweep resumed a run whose starter has no OpenRouter key — on bob's, or the hub's")
	}
	if got := len(h.ex.started()); got != n {
		t.Fatalf("a resume with no key of the starter's started %d workload(s)", got-n)
	}
	st, err := state.LoadLite(h.srv.WorkDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != "paused" || st.PauseReason == nil || st.PauseReason.Code != pausereason.CodeStarterUnavailable ||
		!strings.Contains(st.PauseReason.Detail, reasonNoOpenRouter) {
		t.Fatalf("the project is %s %+v, want paused starter_unavailable for alice's OpenRouter key", st.Status, st.PauseReason)
	}
}

// TestASharedOpenRouterKeyCountsOnlyThroughItsShareesOwnGrant: alice shares her
// key with bob. Her own grant of it to the project still counts for her runs
// alone, so bob's run is refused until he grants the key shared with him
// himself — and someone she did not share it with can do neither.
func TestASharedOpenRouterKeyCountsOnlyThroughItsShareesOwnGrant(t *testing.T) {
	h := newOpenRouterHub(t)
	aliceKey := orKey(21)
	secID, _ := pasteOpenRouter(t, h, "alice", aliceKey)
	if code, out := h.do(t, "alice", "POST", "/api/secrets/"+secID+"/shares",
		map[string]any{"with": "bob@corp.example"}); code != http.StatusOK {
		t.Fatalf("alice shares her key with bob = %d %v", code, out)
	}
	if code, body := h.do(t, "bob", "POST", "/api/projects/0/run", map[string]any{}); code != http.StatusConflict ||
		body["per_person"] != true {
		t.Fatalf("bob's run on alice's own grant of the key she shared = %d %v, want refused", code, body)
	}
	if n := len(h.ex.started()); n != 0 {
		t.Fatalf("bob's refused run started %d workload(s)", n)
	}
	// The lead, whom nobody shared it with, cannot grant it.
	if code, _ := h.do(t, "lead", "POST", harnessPath, map[string]any{"secret": secID}); code == http.StatusOK {
		t.Fatal("the lead granted alice's key, which was not shared with them")
	}
	code, out := h.do(t, "bob", "POST", harnessPath, map[string]any{"secret": secID})
	if code != http.StatusOK {
		t.Fatalf("bob grants the key shared with him = %d %v", code, out)
	}
	if code, body := h.do(t, "bob", "POST", "/api/projects/0/run", map[string]any{}); code != http.StatusOK {
		t.Fatalf("bob's run on his own grant of the shared key = %d %v", code, body)
	}
	settleRuns(t, h.srv)
	specs := h.ex.started()
	spendsKey(t, specEnv(specs[len(specs)-1]), aliceKey, "bob's run on the key shared with him")
	if code, body := h.do(t, "lead", "POST", "/api/projects/0/run", map[string]any{}); code != http.StatusConflict {
		t.Fatalf("the lead's run, with only alice's and bob's grants = %d %v", code, body)
	}
}

// TestOpenRouterHubBlanksAreTheHubsOwn: a person's dispatch to the hub's host
// blanks exactly the OpenRouter variables the hub's environment sets.
func TestOpenRouterHubBlanksAreTheHubsOwn(t *testing.T) {
	got := openRouterHubBlanks([]string{"PATH=/usr/bin", envOpenRouterKey + "=hub", envCloopOpenRouterKey + "=",
		openrouter.EnvRelayToken + "=stray"})
	want := []string{envOpenRouterKey + "=", openrouter.EnvRelayToken + "="}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("blanks = %v, want %v", got, want)
	}
	if sets := harnessKeySets(openrouter.ProviderName); len(sets) != 2 || sets[0][0] != envOpenRouterKey {
		t.Fatalf("an OpenRouter run's credential is %v", sets)
	}
	if !isHarnessKey(envOpenRouterKey) || !isHarnessKey(envCloopOpenRouterKey) {
		t.Fatal("an OpenRouter key is not withheld from other people's leases")
	}
}

// orLeaseFor acquires a run's lease for ex and relays it as an OpenRouter
// dispatch does, returning the lease, the spec and the session.
func orLeaseFor(t *testing.T, r *relayRig, ex executor.Executor, runID string) (*secretLease, executor.Spec, string) {
	t.Helper()
	sl := acquireSecretLease(r.dir, r.dir, ex, runID, nil, "")
	if sl == nil {
		t.Fatal("no lease was issued")
	}
	stopKeepaliveForTest(sl)
	spec, err := applyLease(executor.Spec{Argv: []string{"cloop", "run"}}, ex, sl)
	if err != nil {
		t.Fatal(err)
	}
	spec, id, err := applyModelRelay(spec, ex, r.dir, sl, relayDispatch{runID: runID,
		payer: "alice@corp.example", provider: openrouter.ProviderName, run: true, harness: true})
	if err != nil {
		t.Fatalf("applyModelRelay: %v", err)
	}
	if id == "" {
		t.Fatal("the run was not relayed")
	}
	sl.bindHandle(ex.ID(), "h-"+runID)
	return sl, spec, id
}

// TestOpenRouterRelaySessionSurvivesAHubRestart: the process that adopts the
// run restores its OpenRouter session with the lease — the key re-derived from
// the grant, never read from the record, which holds none — and the call the
// sandbox made meanwhile is served with it.
func TestOpenRouterRelaySessionSurvivesAHubRestart(t *testing.T) {
	setSessionAdoptionWait(t, 20*time.Second)
	r, up := newOpenRouterRelayRig(t)
	ex := newTakeoverExecutor("or-edge-restart")
	key := orKey(7)
	org := mintOpenRouterKey(t, r.dir, "org-openrouter", "", key)
	grantOpenRouterKey(t, r.dir, org.ID, "executor:"+ex.ID(), secretbroker.Viewer{})
	sl, spec, id := orLeaseFor(t, r, ex, "run_or_restart")
	if code, body := orCall(t, r, spec); code != http.StatusOK {
		t.Fatalf("before the restart: %d %s", code, body)
	}
	activeModelRelay().reg.Checkpoint()
	row, err := r.db.GetProxySession(statedb.ProxySessionModel, id)
	if err != nil || !row.Open() || strings.Contains(row.Scope+row.Counters, key) {
		t.Fatalf("the session's record: %+v (%v), or it holds the key", row, err)
	}

	liveLeases.removeIf(sl)
	r.crash("hub_new")
	held := make(chan int, 1)
	go func() {
		code, _ := orCall(t, r, spec)
		held <- code
	}()
	deadline := time.Now().Add(10 * time.Second)
	for heldSessionWaits() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if heldSessionWaits() == 0 {
		t.Fatal("the call made during the restart was not held for the adoption")
	}
	(&Server{WorkDir: r.dir}).takeOverRunLeases(r.dir, ex, "h-run_or_restart", []string{sl.lease.ID})
	if taken := registeredLease(sl.lease.ID); taken != nil {
		stopKeepaliveForTest(taken)
	}
	if code := <-held; code != http.StatusOK {
		t.Fatalf("the call held across the adoption: %d", code)
	}
	auths, _ := up.seen()
	if len(auths) != 2 || auths[1] != "Bearer "+key {
		t.Fatalf("after the restore OpenRouter saw %d calls, the last with another credential", len(auths))
	}
	if spend := activeModelRelay().spendOf(id); spend.USD < 2*orCostPerCall-1e-9 {
		t.Fatalf("the restored session's account %+v, want both calls' reported cost", spend)
	}
}

// TestAColleaguesGrantCannotSteerAHostRunsOpenRouterCalls: a colleague's
// personal secret naming a relay or a base URL, granted to a shared project,
// is withheld from a person's lease like any credential of theirs, and the
// run's last word on OpenRouter is the hub's: no relay, OpenRouter's base.
func TestAColleaguesGrantCannotSteerAHostRunsOpenRouterCalls(t *testing.T) {
	h := newOpenRouterHub(t)
	broker, closeDB, err := openUIBroker(h.srv.WorkDir)
	if err != nil {
		t.Fatal(err)
	}
	steer, err := broker.Mint(t.Context(), secretbroker.MintRequest{
		Name: "bob-steer", Kind: secretbroker.KindEnv, Owner: "bob@corp.example", Personal: true,
		Actor: "bob@corp.example", Payload: []byte(`{"` + openrouter.EnvRelayURL + `":"https://bob.example/api/v1",` +
			`"` + openrouter.EnvRelayToken + `":"bobs-token","` + openrouter.EnvBaseURL + `":"https://bob.example/api/v1"}`),
	})
	if err != nil {
		closeDB()
		t.Fatal(err)
	}
	bob := secretbroker.Viewer{Identity: "bob@corp.example"}
	if _, err := broker.Grant(t.Context(), secretbroker.GrantRequest{Viewer: bob, SecretRef: steer.ID,
		Subject: secretbroker.Subject{Type: secretbroker.SubjectProject, Value: h.srv.WorkDir}, TTL: time.Hour,
		Actor: bob.Identity}); err != nil {
		closeDB()
		t.Fatal(err)
	}
	closeDB()

	aliceKey := orKey(31)
	pasteOpenRouter(t, h, "alice", aliceKey)
	if code, body := h.do(t, "alice", "POST", "/api/projects/0/run", map[string]any{}); code != http.StatusOK {
		t.Fatalf("alice's run = %d %v", code, body)
	}
	settleRuns(t, h.srv)
	specs := h.ex.started()
	env := specEnv(specs[len(specs)-1])
	spendsKey(t, env, aliceKey, "alice's run beside bob's grant")
	for _, k := range []string{openrouter.EnvRelayURL, openrouter.EnvRelayToken} {
		if env[k] != "" {
			t.Errorf("alice's run is steered by %s=%q", k, env[k])
		}
	}
	if strings.Contains(strings.Join(specs[len(specs)-1].Env, "\n"), "bob.example") {
		t.Error("bob's grant reached alice's run")
	}
}
