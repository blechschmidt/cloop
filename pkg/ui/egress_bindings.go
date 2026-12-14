package ui

// egress_bindings.go wires the proxy-only credentials a project binds into
// each of its runs (Task 20541).
//
// A project binds an egress_credential to destinations (pkg/secretbroker,
// Task 20537), and the hub's egress proxy presents it on the run's requests to
// them (Tasks 20538–20540). Here, at dispatch, a run of a project with active
// bindings is given only what it needs to use the proxy:
//
//   - a proxy session — under the project's egress grant when it holds one,
//     for its bindings alone otherwise — whose credential goes into
//     HTTPS_PROXY and friends, declared sensitive (withEgressEnv);
//   - the session's interception CA, name-constrained to the bound https
//     hosts, and the SSH relay's known_hosts line for the bound ssh hosts, in
//     Spec.EgressTrust, which every driver writes into the sandbox with the
//     ssh_config that sends OpenSSH through the relay.
//
// No credential material goes in: the proxy opens each credential per request
// and keeps it.
//
// What may stop it, each a refusal naming the remedy rather than a run that
// silently reaches the bound hosts with nothing presented:
//
//   - the hub hosts no egress proxy, or one that cannot open the secrets;
//   - the run has no route to the proxy;
//   - the run lands on a device whose agent predates placing the trust
//     (protocol v33);
//   - a bound destination is outside the firewall superset of the executor
//     the run lands on, and no egress grant of the project names it — the
//     proxy would take the run where the executor's operator did not let it
//     go; a private address needs the grant whatever the firewall says, since
//     the proxy dials from the hub's network, not the run's;
//   - a bound https destination is a host another of the hub's proxies
//     already authenticates for the run (applyEgressCoexistence).

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/egressbroker"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/fwpolicy"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
	"github.com/blechschmidt/cloop/pkg/sandbox"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// egressBindingsError refuses a dispatch whose project binds proxy-only
// credentials the hub cannot present to this run. Rendered as a 409 by
// jsonWorkloadErr: the request is well formed, and what conflicts is the
// project's bindings with what the hub can deliver where the run would go.
type egressBindingsError struct {
	ProjectPath string
	ExecutorID  string
	Reason      string
	Remedy      string
}

// Error implements error.
func (e *egressBindingsError) Error() string {
	return fmt.Sprintf("egress: %s binds proxy-only credentials for the hub's egress proxy to present, and a run "+
		"on executor %s cannot be given them: %s. %s", e.ProjectPath, e.ExecutorID, e.Reason, e.Remediation())
}

// Remediation is the "what to do about it" half.
func (e *egressBindingsError) Remediation() string {
	if e.Remedy != "" {
		return e.Remedy
	}
	return "Fix what is named, or unbind the project's proxy-only credentials to run it without them."
}

// activeProjectBindings returns the active injection bindings of the policy
// project a run at workDir belongs to — a feature's parent's. Read through the
// store's index of a project's standing bindings, on the hosted proxy's
// database handle when there is one and the process-wide handle otherwise,
// so a dispatch on a hub that binds nothing costs one indexed query. Listing
// bindings opens no payload, so no key is needed. A control plane with no
// database yet has none.
func activeProjectBindings(svc *egressProxyService, workDir string) ([]secretbroker.InjectionBinding, error) {
	project := secretbroker.NormalizeProjectID(policyProjectPath(workDir))
	if project == "" {
		return nil, nil
	}
	var db *statedb.DB
	if svc != nil && svc.db != nil {
		db = svc.db
	} else {
		dir := controlPlaneDir()
		if strings.TrimSpace(dir) == "" {
			return nil, nil
		}
		path := state.DBPath(dir)
		if _, err := os.Stat(path); err != nil {
			return nil, nil
		}
		h, err := longLivedDB(path)
		if err != nil {
			return nil, err
		}
		db = h
	}
	store, err := secretstore.New(db)
	if err != nil {
		return nil, err
	}
	standing, err := store.ListProjectInjectionBindings(project)
	if err != nil {
		return nil, err
	}
	out := standing[:0]
	for _, ib := range standing {
		if ib.ProjectID == project && ib.Active() {
			out = append(out, ib)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// bindingDestinations flattens bindings into their destinations, each with
// the binding that names it.
type boundDestination struct {
	binding string
	dest    secretbroker.Destination
}

func bindingDestinations(bindings []secretbroker.InjectionBinding) []boundDestination {
	var out []boundDestination
	for _, ib := range bindings {
		for _, d := range ib.Destinations {
			out = append(out, boundDestination{binding: ib.ID, dest: d})
		}
	}
	return out
}

// applyBindingEgress is applyEgressSession for a run whose project has active
// bindings; see the file comment. named is the grant the project's sandbox
// spec names, if any.
func applyBindingEgress(spec executor.Spec, ex executor.Executor, workDir string, run egressRun,
	requester secretbroker.Requester, named string, bindings []secretbroker.InjectionBinding) (executor.Spec, *runEgress, error) {
	refuse := func(reason, remedy string) (executor.Spec, *runEgress, error) {
		logEgress(workDir, "egress: this run was refused: "+reason)
		return spec, nil, &egressBindingsError{ProjectPath: workDir, ExecutorID: ex.ID(), Reason: reason, Remedy: remedy}
	}
	svc := activeEgressProxy()
	if svc == nil {
		return refuse(egressProxyUnavailable(), egressProxyRemedy())
	}
	if svc.injector == nil {
		return refuse("the hub's egress proxy cannot open the project's secrets, so it presents no credentials",
			"Start the hub with its sealing key (CLOOP_SECRET_KEY or its key file), then start the run again.")
	}

	// The grant, when the project holds one: the run's reach through the proxy
	// beyond the bound destinations, as before. One the sandbox spec names
	// and that is spent is a refusal, as it is without bindings.
	match, err := matchingEgressGrant(svc, requester, named)
	if err != nil {
		return refuse("its egress grants could not be read: "+err.Error(), "")
	}
	grant := match.active
	if named != "" && grant == nil {
		why := "no grant by that ID is issued to this run"
		if match.inactive != nil {
			why = "it is no longer active — " + match.inactive.DenyReason(time.Now())
		}
		return refuse(fmt.Sprintf("%s names the egress grant %s, and %s", sandbox.FileName, named, why),
			"Ask an operator to issue it again, or remove capabilities.network from "+sandbox.FileName+".")
	}

	// A route to the proxy from where the run goes.
	if spec.DisableNetwork {
		return refuse("the run has no network — its "+sandbox.FileName+" names no egress grant, or the firewall "+
			"rules that apply to it reach nothing — so there is no route to the proxy that presents them",
			"Name an egress grant in capabilities.network, or let the firewall rules reach something.")
	}
	if !ex.Capabilities().NetworkEgress {
		return refuse("the executor gives its sandboxes no network, so there is no route to the proxy",
			"Bind the project to an executor whose sandboxes have a network (an --internal bridge is enough).")
	}
	route, why, remedy := svc.routeFor(ex, spec)
	if why != "" {
		return refuse(why, remedy)
	}
	// What the run reaches through the proxy because of the bindings: each
	// destination inside the executor's firewall superset, or named by the
	// grant.
	reach, refusals := bindingReach(ex, grant, bindings)
	if len(refusals) > 0 {
		return refuse(strings.Join(refusals, "; "),
			"Open the destination in the executor's firewall (Settings → Executors → Firewall), issue the project "+
				"an egress grant naming it, or unbind it.")
	}
	var https, ssh bool
	for _, d := range reach {
		switch d.Scheme {
		case secretbroker.ProtocolHTTPS:
			https = true
		case secretbroker.ProtocolSSH:
			ssh = true
		}
	}
	// A driver that places the trust where the workload reads it — needed
	// only when there is trust to place: a project binding cleartext http
	// alone needs the proxy variables, which every agent sets.
	if https || ssh {
		if why, remedy := egressTrustUndeliverable(ex); why != "" {
			return refuse(why, remedy)
		}
	}

	req := egressbroker.RedeemRequest{
		Requester: requester,
		TaskID:    run.runID,
		RunID:     run.runID,
		Actor:     egressActor(run),
		Endpoint:  route.String(),
		NoProxy:   hubEndpointHosts(),
		Durable:   leaseHolderID() != "",
		Intercept: https,
		SSHRelay:  ssh,
		Reach:     reach,
	}
	if grant != nil {
		req.GrantID = grant.ID
	} else {
		req.BindingsOnly = true
	}
	ctx, cancel := egressProxyContext()
	red, err := svc.broker.Redeem(ctx, req)
	cancel()
	if err != nil {
		return refuse("the egress broker refused a session: "+secretbroker.RedactString(err.Error()), "")
	}
	// What the workload trusts, checked against what the bindings need: a
	// session that could not mint its CA, or derive its relay's, would run
	// without presenting what the project bound.
	if https && len(red.InterceptCA) == 0 {
		svc.broker.CloseSession(red.Session.ID, "it could not terminate TLS to the bound hosts")
		return refuse("the egress proxy could not mint the interception CA the bound https destinations need", "")
	}
	if ssh && red.SSHKnownHosts == "" {
		svc.broker.CloseSession(red.Session.ID, "it could not relay SSH to the bound hosts")
		return refuse("the egress proxy could not set up the SSH relay the bound ssh destinations need", "")
	}

	spec = withEgressEnv(spec, ex, red)
	r := route
	spec.EgressProxy = &r
	spec.EgressTrust = red.Trust()

	grantID := ""
	if grant != nil {
		grantID = grant.ID
	}
	egr := &runEgress{
		svc: svc, sess: red.Session, grantID: grantID, workDir: workDir,
		executorID: ex.ID(), route: route, bound: reach, bindingsOnly: grant == nil,
		bindings: bindingIDs(bindings),
	}
	liveEgress.add(egr)
	egr.startKeepalive()
	logEgress(workDir, describeBindingSession(red, grant, reach, ex, route, run))
	return spec, egr, nil
}

// egressTrustUndeliverable says why the driver ex runs a workload with cannot
// place the egress trust, and what to do — "" when it can. A device's agent
// places it from protocol v33; every driver in this process does.
func egressTrustUndeliverable(ex executor.Executor) (string, string) {
	switch ex.Kind() {
	case executor.KindRemoteAgent, executor.KindVirtual:
		v := agentProtocolOf(ex)
		if v > 0 && !remote.SupportsEgressTrust(v) {
			return executor.ProtocolShortfall("The device's agent", v, remote.MinEgressTrustVersion,
					"to place the trust a run needs to use the credentials its project binds"),
				executor.AgentUpgradePath(v, remote.MinEgressTrustVersion) +
					" Or unbind the project's proxy-only credentials to run it there without them."
		}
	}
	return "", ""
}

// bindingReach checks each bound destination against what the run may reach
// through the proxy — the project's egress grant, or the firewall superset of
// the executor the run lands on — and returns the destinations to give the
// session, or why some cannot be.
func bindingReach(ex executor.Executor, grant *egressbroker.Grant,
	bindings []secretbroker.InjectionBinding) ([]secretbroker.Destination, []string) {
	if ex == nil {
		return nil, []string{"no executor resolves for the run"}
	}
	viaGrant, direct, supersetName, err := bindingReachInputs(ex, grant)
	if err != nil {
		return nil, []string{"the executor's firewall superset could not be read: " + err.Error()}
	}
	var out []secretbroker.Destination
	var refusals []string
	seen := map[string]bool{}
	for _, bd := range bindingDestinations(bindings) {
		d := bd.dest
		key := d.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		v := boundDestinationReach(d, viaGrant, direct)
		if v.ok {
			out = append(out, d)
			continue
		}
		if a, err := netip.ParseAddr(d.Host); err == nil {
			if why := egressbroker.BlockReason(a); why != "" {
				refusals = append(refusals, fmt.Sprintf("binding %s names %s, a %s address: the egress proxy "+
					"presents credentials from the hub's network, not the run's, and reaches such an address "+
					"only where the project's egress grant names its CIDR", bd.binding, d, why))
				continue
			}
		}
		bound := supersetName
		if bound == "" {
			bound = "its configuration"
		}
		refusals = append(refusals, fmt.Sprintf("binding %s names %s, which is outside executor %s's "+
			"firewall superset (%s) and no egress grant of the project names: %s", bd.binding, d, ex.ID(),
			bound, v.why))
	}
	return out, refusals
}

// bindingIDs lists bindings' ids, sorted.
func bindingIDs(bindings []secretbroker.InjectionBinding) []string {
	out := make([]string, 0, len(bindings))
	for _, ib := range bindings {
		out = append(out, ib.ID)
	}
	sort.Strings(out)
	return out
}

// describeBindingSession is the journal row a binding session is issued with.
func describeBindingSession(red *egressbroker.Redemption, grant *egressbroker.Grant, reach []secretbroker.Destination,
	ex executor.Executor, route executor.EgressProxyRoute, run egressRun) string {
	dests := make([]string, 0, len(reach))
	for _, d := range reach {
		dests = append(dests, d.Scheme+"://"+executor.EgressHostPort(d.Host, d.Port))
	}
	under := "with no egress grant: through the proxy the run reaches the bound destinations and nothing else"
	if grant != nil {
		under = fmt.Sprintf("under the grant %s (%s), and the bound destinations beside it", grant.ID, grant.Summary())
	}
	msg := fmt.Sprintf("egress: proxy session %s issued for run %s on executor %s to present the credentials this "+
		"project binds for %s, %s; the sandbox reaches the proxy at %s", red.Session.ID, run.runID, ex.ID(),
		strings.Join(dests, ", "), under, route)
	if len(red.InterceptHosts) > 0 {
		msg += "; it trusts the session's interception CA for " + strings.Join(red.InterceptHosts, ", ") + " alone"
	}
	if len(red.SSHHosts) > 0 {
		msg += "; its ssh reaches " + strings.Join(red.SSHHosts, ", ") + " through the proxy's SSH relay"
	}
	return msg + ". No credential is in the sandbox."
}

// ── coexistence with the hub's other proxies ─────────────────────────────────

// claudeProviders are the providers whose harness talks to Anthropic's model
// API with a credential of its own.
var claudeProviders = map[string]bool{"": true, "claudecode": true, "anthropic": true}

// anthropicAPIHost is the host the claudecode harness and cloop's usage reads
// (the extra-usage hold) talk to when no base URL says otherwise.
const anthropicAPIHost = "api.anthropic.com"

// claudeAccountHosts are where a Claude harness and cloop's usage check renew
// an OAuth sign-in, beside the model API itself.
var claudeAccountHosts = []string{"platform.claude.com", "console.anthropic.com"}

// openRouterAPIHost is where the openrouter provider sends its calls when no
// base URL says otherwise (Task 20550). An OpenRouter run in a sandbox reaches
// it through the hub's model relay, which holds the key; a binding there would
// present a credential of the project's in the relay's place.
const openRouterAPIHost = "openrouter.ai"

// harnessEndpoint is a host a run's harness reaches with a credential of its
// own, and the port it reaches it on.
type harnessEndpoint struct {
	host string
	port int
}

// harnessEndpoints are the hosts the provider's harness — or cloop itself, for
// the provider — reaches on its own credential: the model API, a base URL the
// run's environment sets for it, and where a Claude sign-in is renewed. A
// "." prefix names a domain and everything beneath it, as NO_PROXY does.
func harnessEndpoints(provider string, env []string) []harnessEndpoint {
	var out []harnessEndpoint
	add := func(host string, port int) {
		if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
			out = append(out, harnessEndpoint{host: host, port: port})
		}
	}
	addURL := func(raw string) {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Hostname() == "" {
			return
		}
		port := 443
		if u.Scheme == "http" {
			port = 80
		}
		if p := u.Port(); p != "" {
			if n, err := strconv.Atoi(p); err == nil {
				port = n
			}
		}
		add(u.Hostname(), port)
	}
	switch p := strings.TrimSpace(provider); {
	case claudeProviders[p]:
		add(anthropicAPIHost, 443)
		for _, h := range claudeAccountHosts {
			add(h, 443)
		}
		if base := envText(env, "ANTHROPIC_BASE_URL"); base != "" {
			addURL(base)
		}
	case p == "copilot":
		add(".githubcopilot.com", 443)
		if base := envText(env, "COPILOT_PROVIDER_BASE_URL"); base != "" {
			addURL(base)
		}
	case p == "openai":
		add("api.openai.com", 443)
		if base := envText(env, "OPENAI_BASE_URL"); base != "" {
			addURL(base)
		}
	case p == openrouter.ProviderName:
		add(openRouterAPIHost, 443)
		if base := envText(env, openrouter.EnvRelayURL); base != "" {
			addURL(base)
		}
	}
	return out
}

// applyEgressCoexistence is the second half of a binding session's dispatch,
// after the lease, the git proxy's trust and the model relay have shaped the
// spec (Task 20541): a bound https destination may not be a host another of
// the hub's mechanisms already authenticates the run to, or the two would
// fight over it —
//
//   - the model API and the sign-in hosts of a Claude harness, which
//     authenticates there itself (its own credential, which cloop's
//     extra-usage hold also reads usage with) or through the hub's model
//     relay: the proxy would replace that credential, or let spend past the
//     relay's meter;
//   - a forge host the run's repository grants rewrite to the hub's git
//     proxy: git goes to the git proxy and every other tool would take the
//     binding's credential there, around the git proxy's policy and push scan;
//   - one of the hub's own endpoints, which the run reaches directly and never
//     through the egress proxy.
//
// It also keeps a session for bindings alone from taking the harness off a
// network that reaches its endpoints directly: the relay's host and the
// harness's model and sign-in hosts go into NO_PROXY, each when the run's own
// network reaches it on its port and no binding names it. A session under a
// grant is left as before — its grant must name them, as it always had to.
func applyEgressCoexistence(spec executor.Spec, egr *runEgress, ex executor.Executor, provider string,
	relayed bool) (executor.Spec, error) {
	if egr == nil || len(egr.bound) == 0 {
		return spec, nil
	}
	type claim struct{ host, why string }
	var claims []claim
	endpoints := harnessEndpoints(provider, spec.Env)
	switch p := strings.TrimSpace(provider); {
	case claudeProviders[p]:
		why := "this run's harness authenticates there with its own Claude credential, which cloop's extra-usage " +
			"hold also reads usage with, and the proxy would replace it"
		if relayed {
			why = "the hub's model relay serves this run's harness for it, and a credential presented there " +
				"would let spend past the relay's meter"
		}
		for _, e := range endpoints {
			claims = append(claims, claim{e.host, why})
		}
	case strings.EqualFold(p, openrouter.ProviderName):
		// The relay presents the person's key upstream (Task 20550): a
		// binding on OpenRouter would present the project's instead, or let
		// the run spend past the relay's meter and its person's budget.
		why := "the hub's model relay presents this run's OpenRouter key for it, and a credential the proxy " +
			"presented there would replace it and let spend past the relay's meter"
		for _, e := range endpoints {
			claims = append(claims, claim{e.host, why})
		}
	}
	for _, h := range gitProxyForgeHosts(spec.Env) {
		claims = append(claims, claim{h, "this run's repository grants reach it through the hub's git proxy, " +
			"which holds its own credential and policy for it"})
	}
	for _, h := range hubEndpointHosts() {
		claims = append(claims, claim{h, "it is the hub's own endpoint, which the run reaches directly"})
	}
	var fights []string
	for _, d := range egr.bound {
		if d.Scheme == secretbroker.ProtocolSSH {
			// The SSH relay holds a push to the git proxy's policy and scan
			// itself (Task 20540); ssh and the git proxy's https do not meet.
			continue
		}
		for _, c := range claims {
			if bindingNamesHost(d, c.host) {
				fights = append(fights, fmt.Sprintf("%s names %s: %s", d, c.host, c.why))
			}
		}
	}
	if len(fights) > 0 {
		reason := "a bound destination is a host another of the hub's proxies already authenticates this run to — " +
			strings.Join(fights, "; ")
		logEgress(egr.workDir, "egress: this run was refused: "+reason)
		return spec, &egressBindingsError{ProjectPath: egr.workDir, ExecutorID: ex.ID(), Reason: reason,
			Remedy: "Unbind that destination: one host, one credential. The git proxy and the model relay already " +
				"present theirs."}
	}
	if egr.bindingsOnly {
		var direct []string
		for _, e := range endpoints {
			bound := false
			for _, d := range egr.bound {
				if bindingNamesHost(d, e.host) {
					bound = true
				}
			}
			if bound {
				continue
			}
			probe := e.host
			if strings.HasPrefix(probe, ".") {
				probe = "api" + probe
			}
			if runReachesDirectly(spec, ex, probe, e.port) {
				direct = append(direct, e.host)
			}
		}
		spec.Env = withNoProxy(spec.Env, direct...)
	}
	return spec, nil
}

// bindingNamesHost reports whether a bound destination and host — a name, or
// a "." domain as NO_PROXY writes one — could be the same host.
func bindingNamesHost(d secretbroker.Destination, host string) bool {
	if base, ok := strings.CutPrefix(host, "."); ok {
		h := strings.TrimPrefix(d.Host, "*.")
		return h == base || strings.HasSuffix(h, "."+base)
	}
	return d.NamesHost(host)
}

// runReachesDirectly reports whether a run's own network reaches host:port:
// the firewall rules composed for it, or the executor's superset when none
// were, or the network unfiltered.
func runReachesDirectly(spec executor.Spec, ex executor.Executor, host string, port int) bool {
	if spec.DisableNetwork {
		return false
	}
	rules := spec.EgressRules
	if rules == nil {
		superset, _, err := fwpolicy.Superset(ex)
		if err != nil {
			return false
		}
		rules = superset
	}
	reach := secretbroker.ProjectReach{Unfiltered: rules == nil, Firewall: rules}
	ok, _ := reach.Reaches(secretbroker.Destination{Scheme: secretbroker.ProtocolHTTPS, Host: host, Port: port})
	return ok
}

// gitProxyForgeHosts are the hosts a run's git config rewrites to the hub's
// git proxy (url.<proxy>.insteadOf = https://<forge>/), read from its
// GIT_CONFIG_COUNT block.
func gitProxyForgeHosts(env []string) []string {
	proxy := envText(env, "CLOOP_GIT_PROXY_URL")
	if proxy == "" {
		return nil
	}
	keys := map[string]string{}
	values := map[string]string{}
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if n, ok := strings.CutPrefix(name, "GIT_CONFIG_KEY_"); ok {
			keys[n] = value
		} else if n, ok := strings.CutPrefix(name, "GIT_CONFIG_VALUE_"); ok {
			values[n] = value
		}
	}
	seen := map[string]bool{}
	var out []string
	for n, key := range keys {
		base, ok := strings.CutPrefix(key, "url.")
		if !ok || !strings.HasSuffix(strings.ToLower(key), ".insteadof") {
			continue
		}
		base = base[:len(base)-len(".insteadOf")]
		if !strings.HasPrefix(base, strings.TrimSuffix(proxy, "/")) {
			continue
		}
		u, err := url.Parse(values[n])
		if err != nil || u.Hostname() == "" || !strings.EqualFold(u.Scheme, "https") {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// envText returns the value env (K=V strings) gives name, "" when none.
func envText(env []string, name string) string {
	v, _ := envValue(env, name)
	return v
}

// withNoProxy adds hosts to the NO_PROXY and no_proxy env (K=V strings) set.
func withNoProxy(env []string, hosts ...string) []string {
	if len(hosts) == 0 {
		return env
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if name != "NO_PROXY" && name != "no_proxy" {
			out = append(out, kv)
			continue
		}
		have := map[string]bool{}
		for _, h := range strings.Split(value, ",") {
			have[strings.TrimSpace(h)] = true
		}
		for _, h := range hosts {
			if !have[h] {
				value += "," + h
				have[h] = true
			}
		}
		out = append(out, name+"="+value)
	}
	return out
}

// kickEgressBindings asks the hosted egress proxy to check at once whether the
// bindings its open connections hold still stand, rather than within its
// watch's period: the hub has just ended one, deleted a secret or removed a
// project.
func kickEgressBindings() {
	if svc := activeEgressProxy(); svc != nil && svc.proxy != nil {
		svc.proxy.RecheckBindings()
	}
}
