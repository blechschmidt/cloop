package ui

// model_relay_openrouter.go: OpenRouter runs on executors that isolate from
// the hub (Task 20550).
//
// The openrouter provider is cloop itself calling OpenRouter's API with a key,
// so a run that held the key would hold it in its own environment — and on a
// container, a Pod, an enrolled device or a pool runner, that is the sandbox's.
// It never does. The key is a person's (secretbroker.KindOpenRouterKey, or an
// env secret holding OPENROUTER_API_KEY), granted to the project, and the lease
// that would deliver it is the hub's: applyOpenRouterRelay takes it out of
// what the sandbox is given and mints a model relay session that spends it,
// standing on the run's lease exactly as a Claude run's relay session does
// (model_relay_dispatch.go). The sandbox gets the relay's address and a
// session token worth only its run's calls, in the provider's relay variables
// (openrouter.EnvRelayURL, EnvRelayToken and, when the hub issued the relay's
// certificate itself, EnvRelayCA). The relay injects the key, meters every
// response from OpenRouter's own usage — its reported cost included — charges
// it to the identity the dispatch resolved, holds that identity to its daily
// budget and its customer to its holds, and refuses the run's calls the moment
// its lease ends.
//
// There is no other route and no fallback: an OpenRouter run on an isolating
// executor that the relay cannot serve — off, not running, no listener the
// sandbox reaches, a device too old to name the relay to its provider — is
// refused with a 409 that says which, and no workload starts. And a dispatch
// on such an executor that is not an OpenRouter run has any OpenRouter key its
// lease carried taken out of its environment all the same: the key enters no
// sandbox.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/claudeproxy"
	"github.com/blechschmidt/cloop/pkg/cost"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
	"github.com/blechschmidt/cloop/pkg/redact"
)

const (
	// openRouterRelayMount is where the relay serves OpenRouter's API, on
	// the same listener as the Anthropic relay. The provider in the sandbox
	// is pointed at openRouterRelayAPIRoot under it.
	openRouterRelayMount = "/_openrouter"
	// openRouterRelayAPIRoot is OpenRouter's API root as the relay serves it:
	// the provider appends /chat/completions, and the relay forwards
	// /api/v1/chat/completions upstream.
	openRouterRelayAPIRoot = openRouterRelayMount + "/api/v1"

	// relayKindOpenRouter is the relay's kind for an OpenRouter key.
	relayKindOpenRouter = claudeproxy.OpenRouterKeyKind

	// codeOpenRouterRelayUnavailable is the 409's code for an OpenRouter run
	// on an isolating executor that the relay cannot serve.
	codeOpenRouterRelayUnavailable = "openrouter_relay_unavailable"
)

// The variables an OpenRouter key reaches a run in, and the relay's.
const (
	envOpenRouterKey      = openrouter.EnvAPIKey      // OPENROUTER_API_KEY
	envCloopOpenRouterKey = openrouter.EnvCloopAPIKey // CLOOP_OPENROUTER_API_KEY
)

// openRouterRelayKeys are the variables the relay takes custody of, in the
// order the provider prefers them.
var openRouterRelayKeys = []relayKey{
	{envCloopOpenRouterKey, relayKindOpenRouter},
	{envOpenRouterKey, relayKindOpenRouter},
}

// openRouterEnvKeys are every variable that hands the openrouter provider a
// key or points it somewhere for one: none reaches a sandbox from its lease or
// its spec, and on the hub's own host none is inherited from the hub's
// environment by a person's run on a hub with single sign-on.
var openRouterEnvKeys = []string{
	envOpenRouterKey, envCloopOpenRouterKey, openrouter.EnvBaseURL,
	openrouter.EnvRelayURL, openrouter.EnvRelayToken, openrouter.EnvRelayCA,
}

// isOpenRouterKey reports whether k hands the provider a key.
func isOpenRouterKey(k string) bool { return k == envOpenRouterKey || k == envCloopOpenRouterKey }

// isOpenRouterVar reports whether k is any variable the provider takes its
// key, its relay or its base URL from: a grant's value for one is a person's
// say over where a run's calls go, as much as a key is.
func isOpenRouterVar(k string) bool {
	for _, v := range openRouterEnvKeys {
		if k == v {
			return true
		}
	}
	return false
}

// openRouterRelayError refuses an OpenRouter run on an isolating executor that
// the relay cannot serve. jsonWorkloadErr renders it as a 409.
type openRouterRelayError struct {
	Project    string
	ExecutorID string
	Reason     string
	Remedy     string
}

func (e *openRouterRelayError) Error() string {
	return fmt.Sprintf("%s's OpenRouter run on executor %s was not started: an OpenRouter run in a sandbox "+
		"reaches OpenRouter only through the hub's model relay, which keeps the key on the hub, and %s",
		e.Project, e.ExecutorID, e.Reason)
}

// Remediation is the "what to do about it" half.
func (e *openRouterRelayError) Remediation() string { return e.Remedy }

// writeOpenRouterRelayRefusal renders the refusal: a 409 with its code, the
// executor and the remedy.
func writeOpenRouterRelayRefusal(w http.ResponseWriter, e *openRouterRelayError) {
	writeJSONStatus(w, http.StatusConflict, map[string]any{
		"error":       e.Error(),
		"code":        codeOpenRouterRelayUnavailable,
		"remediation": e.Remediation(),
		"executor_id": e.ExecutorID,
		"provider":    openrouter.ProviderName,
		"summary":     "Refused: OpenRouter runs in this sandbox need the hub's model relay",
	})
}

// asOpenRouterRelayRefusal unwraps an openRouterRelayError from err.
func asOpenRouterRelayRefusal(err error) (*openRouterRelayError, bool) {
	var e *openRouterRelayError
	if errors.As(err, &e) && e != nil {
		return e, true
	}
	return nil, false
}

// openRouterRelayRefusal builds the refusal for workDir on ex.
func openRouterRelayRefusal(workDir string, ex executor.Executor, reason, remedy string) *openRouterRelayError {
	id := ""
	if ex != nil {
		id = ex.ID()
	}
	return &openRouterRelayError{Project: projectDisplayName(workDir), ExecutorID: id, Reason: reason, Remedy: remedy}
}

// projectDisplayName is how a refusal names a project.
func projectDisplayName(workDir string) string {
	if p := strings.TrimSpace(policyProjectPath(workDir)); p != "" {
		return p
	}
	return workDir
}

// openRouterRelayProblem is why the relay cannot serve an OpenRouter run on
// ex, with the remedy, or "" when it can. The preflight asks it before
// anything is minted; applyOpenRouterRelay asks it again where it counts.
func openRouterRelayProblem(ex executor.Executor) (reason, remedy string) {
	if !modelRelayWanted.Load() {
		return "this hub runs no model relay (executors.model_relay is off)",
			"An administrator turns the relay on in the hub's configuration (executors.model_relay.enabled: true, " +
				"served beside the git proxy or on the dashboard's https address) — or bind the project to an " +
				"executor on the hub's own host, where the run spends your key itself."
	}
	svc := activeModelRelay()
	if svc == nil {
		return "the relay is not running: " + modelRelayUnavailableReason(),
			"An administrator fixes executors.model_relay so the relay starts; the hub's log says why it did not."
	}
	if _, err := svc.routeFor(ex, openRouterRelayMount); err != nil {
		return "the relay has no address a sandbox reaches: " + err.Error(),
			"An administrator gives the relay a listener sandboxes reach (executors.model_relay.listener)."
	}
	if isDeviceExecutor(ex) {
		if v := agentProtocolOf(ex); v > 0 && !remote.SupportsOpenRouterRelay(v) {
			return executor.ProtocolShortfall(deviceSubject(ex), v, remote.MinOpenRouterRelayVersion,
					"to name the relay to an OpenRouter run's provider"),
				executor.AgentUpgradePath(v, remote.MinOpenRouterRelayVersion)
		}
	}
	return "", ""
}

// applyOpenRouterRelay keeps an OpenRouter run's key on the hub; see the
// file's comment. It returns the spec the sandbox gets and the relay
// session's id, or the refusal.
func applyOpenRouterRelay(spec executor.Spec, ex executor.Executor, workDir string, lease *secretLease,
	d relayDispatch) (executor.Spec, string, error) {
	cred, found := relayCredentialIn(spec, openRouterRelayKeys)
	if !found {
		if harnessExempt(ex.ID()) {
			// The executor brings a key of its own, as the hub's
			// configuration says it does: nothing of anyone's is in the
			// spec for the relay to keep.
			return spec, "", nil
		}
		return spec, "", openRouterRelayRefusal(workDir, ex, "no OpenRouter key granted to the project counts "+
			"for this run, so there is nothing for the relay to spend for it",
			"Store your OpenRouter key as a personal secret and grant it to the project from the project's "+
				"Overview: cloop secret mint <name> --kind openrouter_api_key, then cloop secret grant <name> "+
				"--to project:"+policyProjectPath(workDir)+".")
	}
	if reason, remedy := openRouterRelayProblem(ex); reason != "" {
		if harnessExempt(ex.ID()) {
			// An executor that brings its own key runs on that one; the
			// person's granted key stays out of it all the same.
			return withholdOpenRouterKeys(spec, workDir), "", nil
		}
		return spec, "", openRouterRelayRefusal(workDir, ex, reason, remedy)
	}
	svc := activeModelRelay()
	if svc == nil {
		// Stopped since it was asked about: the hub is shutting down.
		return spec, "", openRouterRelayRefusal(workDir, ex, "the relay has just stopped", "Start the run again.")
	}
	if lease == nil || lease.lease == nil {
		return spec, "", openRouterRelayRefusal(workDir, ex, "the run holds no secret lease for its relay "+
			"session to stand on", "Grant the project its OpenRouter key.")
	}
	route, err := svc.routeFor(ex, openRouterRelayMount)
	if err != nil {
		return spec, "", openRouterRelayRefusal(workDir, ex, err.Error(),
			"An administrator gives the relay a listener sandboxes reach.")
	}
	pol, err := svc.openRouterPolicy()
	if err != nil {
		return spec, "", openRouterRelayRefusal(workDir, ex, err.Error(), "An administrator fixes executors.model_relay.")
	}
	binding := modelRelayBinding{WorkDir: workDir, Provider: openrouter.ProviderName, Key: cred.Key, Run: d.run}
	if d.run {
		binding.LedgerFrom = projectLedgerEnd(workDir)
	}
	claims, _ := json.Marshal(binding)
	ttl := time.Until(lease.ExpiresAt())
	if ttl < claudeproxy.MinTTL {
		ttl = claudeproxy.MinTTL
	}
	up := svc.openRouterUpstream(cred.value)
	payer := d.payer
	if payer == "" {
		payer = cost.IdentityLocal
	}
	m, err := svc.reg.Mint(claudeproxy.MintRequest{
		Policy:     pol,
		Project:    policyProjectPath(workDir),
		RunID:      d.runID,
		Actor:      payer,
		Subject:    payer,
		LeaseID:    lease.lease.ID,
		GrantID:    cred.GrantID,
		ExecutorID: ex.ID(),
		Payer:      payer,
		TTL:        ttl,
		Claims:     claims,
		Upstream:   &up,
	})
	if err != nil {
		return spec, "", openRouterRelayRefusal(workDir, ex, "a relay session could not be minted: "+err.Error(),
			"Try again; the hub's log says what failed.")
	}

	caPEM := ""
	if route.ca != nil {
		caPEM = string(route.ca.PEM)
		// Recorded on the spec as the hub's CA the run trusts, so a rotation of
		// it can tell whether activating would cut the run off (Task 20438) —
		// and given to the run's git for the listener the relay shares with
		// the git proxy, which is the one place that CA vouches for.
		ca := route.ca
		if spec.GitCA != nil {
			ca = spec.GitCA.Clone()
		}
		spec.GitCA = ca
	}
	spec = withOpenRouterRelayEnv(spec, route.base, m.Token, m.Session.ID, caPEM)
	logModelRelay(workDir, fmt.Sprintf("OpenRouter calls go through the hub's relay (session %s): the OpenRouter "+
		"key stays on the hub, and what OpenRouter reports each call cost is charged to the identity %q. Models: %s.",
		m.Session.ID, payer, strings.Join(pol.Models, ", ")))
	return spec, m.Session.ID, nil
}

// withOpenRouterRelayEnv points spec's provider at the relay: every OpenRouter
// key the lease delivered, and any relay variable already there, is taken out
// of its environment and out of the lease's attribution, and the relay's
// address, the session's token and — when the hub issued the relay's
// certificate — the CA go in. The token is declared sensitive, so the run's
// output is scrubbed of it and its pushes are refused for carrying it.
func withOpenRouterRelayEnv(spec executor.Spec, base, token, sessionID, caPEM string) executor.Spec {
	spec = withoutEnvKeys(spec, append(append([]string(nil), openRouterEnvKeys...), modelRelayEnvKey))
	env := make([]string, 0, len(spec.Env)+5)
	var redactKeys []string
	for _, kv := range spec.Env {
		k, v, _ := strings.Cut(kv, "=")
		if k == redact.EnvKey {
			redactKeys = append(redactKeys, strings.Split(v, ",")...)
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		openrouter.EnvRelayURL+"="+strings.TrimSuffix(base, "/")+"/api/v1",
		openrouter.EnvRelayToken+"="+token,
		modelRelayEnvKey+"="+sessionID)
	if caPEM != "" {
		env = append(env, openrouter.EnvRelayCA+"="+caPEM)
	}
	redactKeys = append(redactKeys, openrouter.EnvRelayToken)
	env = append(env, redact.EnvKey+"="+strings.Join(dedupeNonEmpty(redactKeys), ","))
	spec.Env = env
	return spec
}

// withoutEnvKeys takes keys out of spec's environment and out of the lease's
// attribution: what is withheld was never delivered, and a driver taking a
// lease's credentials back must not look for it.
func withoutEnvKeys(spec executor.Spec, keys []string) executor.Spec {
	drop := make(map[string]bool, len(keys))
	for _, k := range keys {
		drop[k] = true
	}
	if len(spec.Env) > 0 {
		env := make([]string, 0, len(spec.Env))
		for _, kv := range spec.Env {
			if k, _, _ := strings.Cut(kv, "="); drop[k] {
				continue
			}
			env = append(env, kv)
		}
		spec.Env = env
	}
	if len(spec.Secrets) > 0 {
		bindings := make([]executor.SecretBinding, len(spec.Secrets))
		for i, b := range spec.Secrets {
			kept := make([]string, 0, len(b.EnvKeys))
			for _, k := range b.EnvKeys {
				if !drop[k] {
					kept = append(kept, k)
				}
			}
			b.EnvKeys = kept
			bindings[i] = b
		}
		spec.Secrets = bindings
	}
	return spec
}

// withholdOpenRouterKeys is what a dispatch to an isolating executor that is
// not an OpenRouter run does with an OpenRouter key its lease carried: takes
// it out, so it enters no sandbox, and says so in the project's history — and
// with it any relay or base URL a grant names, which would point a reviewer on
// OpenRouter somewhere nobody chose. A key the spec holds from anywhere but a
// grant — the executor's own — is left.
func withholdOpenRouterKeys(spec executor.Spec, workDir string) executor.Spec {
	granted := map[string]bool{}
	for _, b := range spec.Secrets {
		for _, k := range b.EnvKeys {
			if isOpenRouterVar(k) {
				granted[k] = true
			}
		}
	}
	if len(granted) == 0 {
		return spec
	}
	keys := make([]string, 0, len(granted))
	for k := range granted {
		keys = append(keys, k)
	}
	logModelRelay(workDir, "An OpenRouter key granted to the project was kept out of this sandbox: a key enters "+
		"no sandbox, and only an OpenRouter run is given the hub's relay to spend it through.")
	return withoutEnvKeys(spec, keys)
}

// openRouterHubBlanks are the hub's own OpenRouter variables blanked, for a
// person's dispatch to the hub's host on a hub with single sign-on: such a run
// spends the key its lease delivers for its person, and never one the hub's
// service happens to export. Only the variables the hub's environment sets.
func openRouterHubBlanks(environ []string) []string {
	var out []string
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		for _, name := range openRouterEnvKeys {
			if k == name && strings.TrimSpace(v) != "" {
				out = append(out, k+"=")
			}
		}
	}
	return out
}

// personOpenRouterBaseURL is where a person's OpenRouter key is sent from the
// hub's own host on a hub with single sign-on: OpenRouter, or the gateway the
// hub's configuration names in front of it — never a base URL a project's
// config.yaml names, which whoever can write the project writes.
func personOpenRouterBaseURL() string {
	if cfg, err := controlPlaneConfig(); err == nil && cfg != nil {
		if up := strings.TrimSpace(cfg.Executors.ModelRelay.OpenRouterUpstreamBaseURL); up != "" {
			return strings.TrimSuffix(up, "/") + "/api/v1"
		}
	}
	return openrouter.DefaultBaseURL
}

// openRouterPins are the last word of a person's run on the hub's host about
// OpenRouter: its base URL, personOpenRouterBaseURL, and no relay — a relay is
// a sandbox's, and one a grant named would send the run's calls wherever the
// grant's owner pointed them, whatever the base URL says.
func openRouterPins() []string {
	return []string{
		openrouter.EnvBaseURL + "=" + personOpenRouterBaseURL(),
		openrouter.EnvRelayURL + "=", openrouter.EnvRelayToken + "=", openrouter.EnvRelayCA + "=",
	}
}

// noteUnmetered records an OpenRouter answer whose cost could not be read:
// on the hub's log, and in the project's history.
func noteUnmetered(s *claudeproxy.Session, requestID, why string) {
	if s == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "ui: model relay: the cost of OpenRouter generation %s (session %s, payer %s) could not "+
		"be read: %s\n", requestID, s.ID, s.Payer, why)
	if s.Project != "" {
		logModelRelay(s.Project, fmt.Sprintf("The cost of OpenRouter generation %s could not be read, so it was "+
			"charged nothing: %s.", requestID, why))
	}
}

// openRouterPolicy is the model policy an OpenRouter session gets: the hub's
// OpenRouter allowlist and output clamp, as its configuration states them now.
func (svc *modelRelayService) openRouterPolicy() (claudeproxy.Policy, error) {
	cfg, _ := controlPlaneConfig()
	mr, err := svc.settingsFrom(cfg)
	if err != nil {
		return claudeproxy.Policy{}, err
	}
	return claudeproxy.Policy{Models: mr.EffectiveOpenRouterModels(), MaxOutputTokens: mr.MaxOutputTokens}, nil
}

// openRouterUpstream is what an OpenRouter session relays with: the key, to
// OpenRouter or the gateway the hub's configuration names in front of it.
func (svc *modelRelayService) openRouterUpstream(key string) claudeproxy.Upstream {
	return claudeproxy.Upstream{
		API:       claudeproxy.APIOpenRouter,
		AuthToken: strings.TrimSpace(key),
		BaseURL:   strings.TrimSpace(svc.cfg.OpenRouterUpstreamBaseURL),
	}
}

// openRouterCredential re-derives the key a restored session spends
// from the lease that took the run over: the grant's own variable, of the kind
// it is granted in.
func (sl *secretLease) openRouterCredential(grantID, key string) (relayCredential, error) {
	if !isOpenRouterKey(key) {
		return relayCredential{}, refusedf("its record names %s for an OpenRouter key", key)
	}
	v, err := sl.broker.EnvUpstream(sl.lease.ID, grantID, key)
	if err != nil {
		return relayCredential{}, err
	}
	return relayCredential{Key: key, Kind: relayKindOpenRouter, GrantID: grantID, value: v}, nil
}
