package ui

// Tests for wiring proxy-only credentials into runs (Task 20541): what a run of
// a project with credential bindings is given at dispatch, where it is refused
// instead, how its session gets along with the hub's other proxies, and how
// the process adopting the run after a restart restores it.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// boundToken is the value of the credential the tests bind: it must reach no
// spec, environment, journal row or record.
const boundToken = "bound-egress-token-20541-ZQ7xR2"

// bindingHub starts the hub's egress proxy with a sealing key, so it presents
// proxy-only credentials, and returns it.
func bindingHub(t *testing.T, mutate func(*config.EgressConfig)) *egressProxyService {
	t.Helper()
	t.Setenv("CLOOP_SECRET_KEY", "egress-bindings-test-passphrase")
	_, svc := hostEgress(t, mutate)
	if svc.injector == nil {
		t.Fatal("the hosted proxy presents no credentials")
	}
	return svc
}

// bindCredential mints a bearer egress_credential and binds it to project's
// destinations through b.
func bindCredential(t *testing.T, b *secretbroker.Broker, name, project string, dests ...secretbroker.Destination) secretbroker.InjectionBinding {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": boundToken}})
	if _, err := b.Mint(context.Background(), secretbroker.MintRequest{Name: name,
		Kind: secretbroker.KindEgressCredential, Payload: raw, Actor: "op"}); err != nil {
		t.Fatalf("mint: %v", err)
	}
	ib, err := b.Bind(context.Background(), secretbroker.BindRequest{SecretRef: name, ProjectID: project,
		Destinations: dests, Actor: "op", Viewer: secretbroker.PrivilegedViewer("op"),
		Authority: secretbroker.ProjectAuthorityFunc(func(string, secretbroker.Secret) error { return nil }),
		Reach:     secretbroker.ProjectReach{ProjectID: project, Unfiltered: true}})
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	return ib
}

func https(host string) secretbroker.Destination {
	return secretbroker.Destination{Scheme: secretbroker.ProtocolHTTPS, Host: host, Port: 443}
}

// noBoundToken fails the test when the bound credential's value is in any of
// texts.
func noBoundToken(t *testing.T, where string, texts ...string) {
	t.Helper()
	for _, s := range texts {
		if strings.Contains(s, boundToken) {
			t.Fatalf("the bound credential is in %s", where)
		}
	}
}

func TestARunOfABindingProjectGetsOnlyWhatItNeedsToUseTheProxy(t *testing.T) {
	svc := bindingHub(t, nil)
	project := statedbtest.Dir(t)
	bindCredential(t, svc.injector, "api-token", project, https("api.example.com"))

	ex := newEgressStub("bind-local", executor.KindLocalProcess)
	spec, egr, err := applyEgressSession(executor.Spec{Argv: []string{"cloop", "run"}, Env: []string{"PATH=/usr/bin"}},
		ex, project, nil, egressRun{runID: "run-bound", identity: "alice@example.com"})
	if err != nil || egr == nil {
		t.Fatalf("applyEgressSession = %v, %v", egr, err)
	}
	t.Cleanup(func() { egr.close("test over") })
	if !egr.bindingsOnly || egr.sess.GrantID != "" || !egr.sess.BindingsOnly() {
		t.Fatalf("session grant %q, bindings-only %v", egr.sess.GrantID, egr.bindingsOnly)
	}
	tr := spec.EgressTrust
	if tr == nil || len(tr.CA) == 0 || len(tr.HTTPSHosts) != 1 || tr.HTTPSHosts[0] != "api.example.com:443" {
		t.Fatalf("trust = %+v", tr)
	}
	if spec.EgressProxy == nil {
		t.Fatal("no route to the proxy")
	}
	if err := spec.Validate(); err != nil {
		t.Fatalf("the dispatched spec does not validate: %v", err)
	}
	proxyURL, _ := envOf(spec.Env, "HTTPS_PROXY")
	if !strings.Contains(proxyURL, egr.sess.ID) {
		t.Fatalf("HTTPS_PROXY = %q", proxyURL)
	}
	if redacted, _ := envOf(spec.Env, "CLOOP_REDACT_ENV"); !strings.Contains(redacted, "HTTPS_PROXY") {
		t.Errorf("the session's credential is not declared sensitive: %q", redacted)
	}
	stored, _ := json.Marshal(spec)
	noBoundToken(t, "the dispatched spec", string(stored), strings.Join(spec.Env, "\n"))
	row := waitEgressRow(t, project, "to present the credentials this project binds")
	if !strings.Contains(row, "No credential is in the sandbox") || !strings.Contains(row, "api.example.com:443") {
		t.Errorf("journal row = %q", row)
	}
	for _, r := range egressRows(t, project) {
		noBoundToken(t, "the journal", r)
	}

	// After the relay: the harness's model API stays off a proxy that would
	// refuse it, since the run's own network reaches it.
	spec, err = applyEgressCoexistence(spec, egr, ex, "claudecode", false)
	if err != nil {
		t.Fatalf("coexistence: %v", err)
	}
	if np, _ := envOf(spec.Env, "NO_PROXY"); !strings.Contains(np, anthropicAPIHost) {
		t.Errorf("NO_PROXY = %q, want the model API host for a bindings-only session", np)
	}

	// The proxy reads the session as the bindings': reach is the bound host.
	if got := egr.sess.BoundReach(); len(got) != 1 || got[0].Host != "api.example.com" {
		t.Errorf("bound reach = %+v", got)
	}
}

func TestABindingRunIsRefusedWhereItCannotBeGivenThem(t *testing.T) {
	svc := bindingHub(t, func(e *config.EgressConfig) { e.AdvertiseAddr = "203.0.113.5" })
	project := statedbtest.Dir(t)
	bindCredential(t, svc.injector, "api-token", project, https("api.example.com"))

	device := func(protocol int, own *executor.FirewallRules) executor.Executor {
		s := newEgressStub("bind-device", executor.KindRemoteAgent)
		s.protocol = protocol
		if own != nil {
			s.posture = &executor.EgressPosture{DeviceID: s.id, Own: own, OwnName: "device bind-device's sandbox network",
				Enforceable: true, RemovesNetwork: true}
		}
		return postured{s}
	}
	cases := []struct {
		name string
		ex   executor.Executor
		spec executor.Spec
		want string
	}{
		{"an agent older than v33", device(remote.MinEgressTrustVersion-1, nil), executor.Spec{},
			"needs v33"},
		{"a host outside the executor's firewall superset", device(remote.ProtocolVersion,
			&executor.FirewallRules{AllowCIDRs: []string{"198.51.100.0/24"}, AllowPorts: []int{443}}),
			executor.Spec{EgressRules: &executor.FirewallRules{AllowCIDRs: []string{"198.51.100.0/24"},
				AllowPorts: []int{443}}},
			"outside executor bind-device's firewall superset"},
		{"a run with no network", newEgressStub("bind-local", executor.KindLocalProcess),
			executor.Spec{DisableNetwork: true}, "no route to the proxy"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.spec.Env = []string{"PATH=/usr/bin"}
			_, egr, err := applyEgressSession(c.spec, c.ex, project, nil, egressRun{runID: "run-refused"})
			var refused *egressBindingsError
			if !errors.As(err, &refused) || egr != nil {
				t.Fatalf("applyEgressSession = %v, %v; want a refusal", egr, err)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("refusal = %v\nwant it to say %q", err, c.want)
			}
			if refused.Remediation() == "" {
				t.Error("the refusal names no remedy")
			}
			noBoundToken(t, "the refusal", err.Error())
		})
	}
	// Nothing was issued for any of them.
	for _, s := range svc.broker.Sessions() {
		if s.ProjectID == secretbroker.NormalizeProjectID(project) {
			t.Errorf("a refused run left session %s live", s.ID)
		}
	}
}

func TestABindingThatWouldFightAnotherProxyIsRefused(t *testing.T) {
	svc := bindingHub(t, nil)
	ex := newEgressStub("bind-local", executor.KindLocalProcess)
	issue := func(t *testing.T, dest secretbroker.Destination) (executor.Spec, *runEgress) {
		t.Helper()
		project := statedbtest.Dir(t)
		name := strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
		bindCredential(t, svc.injector, "tok-"+name, project, dest)
		spec, egr, err := applyEgressSession(executor.Spec{Env: []string{"PATH=/usr/bin"}}, ex, project, nil,
			egressRun{runID: "run-fight"})
		if err != nil || egr == nil {
			t.Fatalf("applyEgressSession = %v, %v", egr, err)
		}
		t.Cleanup(func() { egr.close("test over") })
		return spec, egr
	}
	refused := func(t *testing.T, err error, want string) {
		t.Helper()
		var be *egressBindingsError
		if !errors.As(err, &be) || !strings.Contains(err.Error(), want) {
			t.Fatalf("coexistence = %v, want a refusal saying %q", err, want)
		}
	}

	t.Run("the model API the harness authenticates to itself", func(t *testing.T) {
		spec, egr := issue(t, https(anthropicAPIHost))
		spec.Env = append(spec.Env, "CLAUDE_CODE_OAUTH_TOKEN=lease-delivered")
		_, err := applyEgressCoexistence(spec, egr, ex, "claudecode", false)
		refused(t, err, "extra-usage hold")
		// Not a Claude harness: the binding is the project's own business.
		if _, err := applyEgressCoexistence(spec, egr, ex, "openai", false); err != nil {
			t.Errorf("an OpenAI harness's run was refused a binding on %s: %v", anthropicAPIHost, err)
		}
	})
	t.Run("the model API the relay serves", func(t *testing.T) {
		spec, egr := issue(t, https(anthropicAPIHost))
		spec.Env = append(spec.Env, "ANTHROPIC_BASE_URL=https://hub.example.com:8443/_anthropic")
		_, err := applyEgressCoexistence(spec, egr, ex, "claudecode", true)
		refused(t, err, "model relay")
	})
	t.Run("a forge the git proxy serves", func(t *testing.T) {
		spec, egr := issue(t, https("github.com"))
		spec.Env = append(spec.Env, "CLOOP_GIT_PROXY_URL=https://hub.example.com:8443",
			"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=url.https://hub.example.com:8443/github.com/.insteadOf",
			"GIT_CONFIG_VALUE_0=https://github.com/")
		_, err := applyEgressCoexistence(spec, egr, ex, "openai", false)
		refused(t, err, "git proxy")
	})
	t.Run("a host nobody else serves", func(t *testing.T) {
		spec, egr := issue(t, https("tracker.example.com"))
		spec.Env = append(spec.Env, "CLOOP_GIT_PROXY_URL=https://hub.example.com:8443",
			"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=url.https://hub.example.com:8443/github.com/.insteadOf",
			"GIT_CONFIG_VALUE_0=https://github.com/")
		if _, err := applyEgressCoexistence(spec, egr, ex, "claudecode", true); err != nil {
			t.Fatalf("refused: %v", err)
		}
	})
}

func TestABindingProjectIsRefusedOnAHubWithoutTheProxy(t *testing.T) {
	t.Setenv("CLOOP_SECRET_KEY", "egress-bindings-test-passphrase")
	dir := statedbtest.Dir(t)
	withControlPlaneDir(t, dir)
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := secretstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	b, err := secretbroker.New(store, brokerOptions(secretstore.NewAuditor(db))...)
	if err != nil {
		t.Fatal(err)
	}
	project := statedbtest.Dir(t)
	bindCredential(t, b, "api-token", project, https("api.example.com"))
	if activeEgressProxy() != nil {
		t.Fatal("a proxy is running")
	}
	_, egr, err := applyEgressSession(executor.Spec{}, newEgressStub("bind-local", executor.KindLocalProcess),
		project, nil, egressRun{runID: "run-no-proxy"})
	var refused *egressBindingsError
	if !errors.As(err, &refused) || egr != nil || !strings.Contains(err.Error(), "executors.egress") {
		t.Fatalf("applyEgressSession = %v, %v; want a refusal naming executors.egress", egr, err)
	}
	// A project with no bindings is not affected.
	if _, egr, err := applyEgressSession(executor.Spec{}, newEgressStub("bind-local", executor.KindLocalProcess),
		statedbtest.Dir(t), nil, egressRun{runID: "run-unbound"}); err != nil || egr != nil {
		t.Fatalf("a project without bindings: %v, %v", egr, err)
	}
}

func TestABindingSessionIsAdoptedWithTheCAItsWorkloadTrusts(t *testing.T) {
	prevHolder := leaseHolderID
	var holder atomic.Value
	holder.Store("hub_old")
	leaseHolderID = func() string { return holder.Load().(string) }
	t.Cleanup(func() { leaseHolderID = prevHolder })
	svc := bindingHub(t, nil)
	project := statedbtest.Dir(t)
	bindCredential(t, svc.injector, "api-token", project, https("api.example.com"))

	ex := newEgressStub("bind-adopt", executor.KindLocalProcess)
	spec, egr, err := applyEgressSession(executor.Spec{Env: []string{}}, ex, project, nil, egressRun{runID: "run-adopt"})
	if err != nil || egr == nil {
		t.Fatalf("applyEgressSession = %v, %v", egr, err)
	}
	egr.bindHandle(ex, "h-adopt")
	id := egr.sess.ID

	suspendAllRunEgress("the hub is shutting down")
	row, err := svc.db.GetProxySession(statedb.ProxySessionEgress, id)
	if err != nil || !row.Open() {
		t.Fatalf("the suspended session's record = %+v, %v", row, err)
	}
	if !strings.Contains(row.Scope, `"intercept_ca"`) || !strings.Contains(row.Scope, `"bound"`) {
		t.Errorf("the record does not keep the CA and the bound reach: %s", row.Scope)
	}
	raw, _ := json.Marshal(row)
	noBoundToken(t, "the session's record", string(raw))
	if proxyURL, _ := envOf(spec.Env, "HTTPS_PROXY"); strings.Contains(string(raw), strings.TrimPrefix(proxyURL, "http://")) {
		t.Fatal("the record holds the session credential")
	}

	holder.Store("hub_new")
	(&Server{WorkDir: project}).restoreRunEgress(project, ex, "h-adopt", []string{id})
	restored := liveEgress.byHandle("h-adopt")
	if restored == nil || restored.sess.ID != id {
		t.Fatalf("restored = %+v", restored)
	}
	t.Cleanup(func() { restored.close("test over") })
	if !restored.bindingsOnly || !restored.sess.BindingsOnly() || len(restored.bound) != 1 {
		t.Errorf("the restored session lost its bindings: %+v", restored.bound)
	}
	if !restored.sess.Intercepts() || string(restored.sess.InterceptCertPEM()) != string(spec.EgressTrust.CA) {
		t.Error("the restored session does not hold the CA its workload trusts")
	}
	if err := svc.broker.RecheckSession(id); err != nil {
		t.Errorf("the hub's recheck of a restored bindings session: %v", err)
	}
	waitEgressRow(t, project, "restored by the hub process that adopted this run")
}

// TestACleartextOnlyBindingRunsOnAnOlderDevice: a project binding only
// cleartext http needs no trust in the sandbox, so a device of any protocol
// runs it.
func TestACleartextOnlyBindingRunsOnAnOlderDevice(t *testing.T) {
	svc := bindingHub(t, func(e *config.EgressConfig) { e.AdvertiseAddr = "203.0.113.5" })
	project := statedbtest.Dir(t)
	bindCredential(t, svc.injector, "plain-token", project, secretbroker.Destination{
		Scheme: secretbroker.ProtocolHTTP, Host: "legacy.example.com", Port: 80, Cleartext: true})
	s := newEgressStub("bind-old-device", executor.KindRemoteAgent)
	s.protocol = remote.MinEgressTrustVersion - 1
	spec, egr, err := applyEgressSession(executor.Spec{Env: []string{}}, postured{s}, project, nil,
		egressRun{runID: "run-cleartext"})
	if err != nil || egr == nil {
		t.Fatalf("applyEgressSession = %v, %v", egr, err)
	}
	t.Cleanup(func() { egr.close("test over") })
	if spec.EgressTrust != nil {
		t.Errorf("a cleartext-only session carried trust: %+v", spec.EgressTrust)
	}
}

// TestABindingsOnlySessionLeavesTheHarnessItsDirectPath: the harness's own
// hosts go into NO_PROXY — on their ports, the relay's included — and a host a
// binding names never does.
func TestABindingsOnlySessionLeavesTheHarnessItsDirectPath(t *testing.T) {
	svc := bindingHub(t, nil)
	ex := newEgressStub("bind-local", executor.KindLocalProcess)
	issue := func(t *testing.T, dest secretbroker.Destination) (executor.Spec, *runEgress) {
		t.Helper()
		project := statedbtest.Dir(t)
		name := strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
		bindCredential(t, svc.injector, "tok-"+name, project, dest)
		spec, egr, err := applyEgressSession(executor.Spec{Env: []string{"PATH=/usr/bin"}}, ex, project, nil,
			egressRun{runID: "run-direct"})
		if err != nil || egr == nil {
			t.Fatalf("applyEgressSession = %v, %v", egr, err)
		}
		t.Cleanup(func() { egr.close("test over") })
		return spec, egr
	}
	t.Run("claude through the relay", func(t *testing.T) {
		spec, egr := issue(t, https("tracker.example.com"))
		spec.Env = append(spec.Env, "ANTHROPIC_BASE_URL=https://hub.example.com:8443/_anthropic")
		spec, err := applyEgressCoexistence(spec, egr, ex, "claudecode", true)
		if err != nil {
			t.Fatal(err)
		}
		np, _ := envOf(spec.Env, "NO_PROXY")
		for _, h := range []string{"api.anthropic.com", "platform.claude.com", "console.anthropic.com", "hub.example.com"} {
			if !strings.Contains(np, h) {
				t.Errorf("NO_PROXY = %q lacks %s", np, h)
			}
		}
		if lower, _ := envOf(spec.Env, "no_proxy"); lower != np {
			t.Errorf("no_proxy = %q, NO_PROXY = %q", lower, np)
		}
	})
	t.Run("copilot", func(t *testing.T) {
		spec, egr := issue(t, https("tracker.example.com"))
		spec, err := applyEgressCoexistence(spec, egr, ex, "copilot", false)
		if err != nil {
			t.Fatal(err)
		}
		if np, _ := envOf(spec.Env, "NO_PROXY"); !strings.Contains(np, ".githubcopilot.com") ||
			strings.Contains(np, "api.anthropic.com") {
			t.Errorf("NO_PROXY = %q", np)
		}
	})
	t.Run("a bound host stays on the proxy", func(t *testing.T) {
		spec, egr := issue(t, https("api.openai.com"))
		spec, err := applyEgressCoexistence(spec, egr, ex, "openai", false)
		if err != nil {
			t.Fatalf("an OpenAI run binding the OpenAI API was refused: %v", err)
		}
		if np, _ := envOf(spec.Env, "NO_PROXY"); strings.Contains(np, "api.openai.com") {
			t.Errorf("a bound host went into NO_PROXY: %q", np)
		}
	})
}
