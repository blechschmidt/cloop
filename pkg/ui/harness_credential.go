package ui

// The Claude credential a sandboxed harness needs, checked before dispatch
// (Task 20379).
//
// A claudecode project bound to an executor that isolates from the host — a
// container, a Pod, an enrolled device, a virtual executor — gets no Claude
// login from the hub: claudeEnvFor hands such executors no CLAUDE_CONFIG_DIR,
// and per-user logins (Task 20241) live in directories on the hub's own disk.
// The only way a credential reaches the sandbox is a secret grant of an `env`
// secret holding CLAUDE_CODE_OAUTH_TOKEN (or an API key), leased into the run.
//
// Nothing used to check for that grant before dispatch. The sandbox started —
// a device may first install claude, which takes a minute — and the first task
// failed auth_refused, in a transcript that said "Not logged in" and nothing
// about grants. Expired grants failed the same way: by 2026-10-03 every grant
// of :8888's test project had lapsed, and the symptom was indistinguishable
// from a broken device.
//
// So every dispatch settles a harnessClearance first. For a harness on an
// isolating executor it is a check: a run whose lease would carry no
// credential — or one whose lease would end within harnessExpiryMargin — is
// refused with a 409 that names the executor and the remedy, and no workload
// starts. tests/arch pins that every dispatch path builds one.
//
// What counts is decided the way the lease decides, because the point is to
// predict the lease: the same requester (executor, and the policy project — a
// feature's parent), the same grants, the same env-key narrowing, the same
// .cloop/sandbox.yaml env allowlist applied after it, and the same deadline —
// a lease ends with the first of its grants, whatever kind that grant is.
//
// One rule is added, and the lease is told about it so the two cannot
// disagree: on a hub with single sign-on a *personal* Claude credential counts
// only for runs its owner starts, and is withheld from every other dispatch's
// lease (Requester.Withhold) — on any executor, for any subcommand. That is
// Task 20241's per-user Claude account carried into the lease: without it,
// granting your own token to a shared project would quietly bill your
// subscription for every member's runs, and a project holding two people's
// tokens would run on whichever the lease happened to render last.
//
// And one executor that shares the hub's host is checked as a sandbox is: the
// Copilot CLI's, on a hub with single sign-on (Task 20449). Claude Code there
// signs in with its person's own login home (claudeEnvFor); the Copilot CLI
// signed in with whatever the hub's environment held — the operator's `copilot
// login`, a GH_TOKEN the service keeps for something else — for everyone. So a
// copilot dispatch to the hub's host acting for a person must find a grant
// that counts for them, exactly as a sandbox must: their own personal one, or
// one an administrator shared with the project; a run the hub carries on by
// itself that cannot find one waits paused starter_unavailable. And every
// harness dispatch to the hub's host on such a hub, whatever its provider — a
// claudecode run may start the Copilot CLI as its review gate's reviewer —
// inherits the hub's environment with the Copilot CLI's own variables blanked
// before the lease and is pinned to its person's Copilot home after it
// (copilotEnv, pkg/copilotauth), as every one is pinned to their Claude home.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/copilotauth"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/provider/anthropic"
	"github.com/blechschmidt/cloop/pkg/provider/claudecode"
	"github.com/blechschmidt/cloop/pkg/provider/copilot"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
	"github.com/blechschmidt/cloop/pkg/sandbox"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// The variables a sandboxed harness can authenticate with.
const (
	envClaudeOAuthToken = "CLAUDE_CODE_OAUTH_TOKEN"
	envAnthropicAPIKey  = "ANTHROPIC_API_KEY"
	envAnthropicAuth    = "ANTHROPIC_AUTH_TOKEN"
	envAnthropicBaseURL = "ANTHROPIC_BASE_URL"
	// Claude Code on a cloud platform: the flag selects it, and the cloud's
	// own credentials — AWS keys, a role, a service account — come with it.
	envClaudeUseBedrock = "CLAUDE_CODE_USE_BEDROCK"
	envClaudeUseVertex  = "CLAUDE_CODE_USE_VERTEX"
	// cloop's own spelling of the anthropic provider's key (cmd/run.go,
	// applyEnvOverrides).
	envCloopAnthropicKey = "CLOOP_ANTHROPIC_API_KEY"
	// The Copilot CLI (Task 20447): a GitHub token for a Copilot seat — the
	// one variable the CLI reads before GH_TOKEN and GITHUB_TOKEN, which a
	// repository grant may fill with a token that has no Copilot access — or
	// a model provider of the project's own, with its key or bearer token.
	envCopilotGitHubToken  = copilot.EnvGitHubToken
	envCopilotProviderURL  = copilot.EnvProviderBaseURL
	envCopilotProviderKey  = "COPILOT_PROVIDER_API_KEY"
	envCopilotProviderAuth = "COPILOT_PROVIDER_BEARER_TOKEN"
)

// Refusal codes, carried on the 409 so a client can tell this refusal from the
// others a dispatch can meet and open the dialog that fixes it.
const (
	codeHarnessCredentialMissing  = "harness_credential_missing"
	codeHarnessCredentialExpiring = "harness_credential_expiring"
)

// harnessExpiryMargin is how long the credential must outlive the dispatch. A
// grant that ends inside it ends before a run could finish its first task: the
// lease is clamped to the grant, the device scrubs the token when it lapses, and
// the next turn reaches claude logged out — the failure this file exists to
// move in front of the run.
const harnessExpiryMargin = 10 * time.Minute

// harnessGrantDefaultTTL is how long a credential granted from the dialog lasts
// when the caller does not say. Long enough that a project does not lapse in
// the middle of a week's work; still bounded, by the same 90-day ceiling every
// grant the panel creates is (secretGrantTTLMaxMinutes).
const harnessGrantDefaultTTL = 30 * 24 * time.Hour

// harnessNow is the preflight's clock, replaced in tests that need a grant to
// have lapsed without waiting for it.
var harnessNow = time.Now

// harnessKeySets returns the alternative sets of variables, any one of which
// authenticates provider's harness inside a sandbox, in order of preference.
// Nil means the provider is not checked: it either needs no credential (mock)
// or brings its own the hub knows nothing about (openai, ollama).
func harnessKeySets(provider string) [][]string {
	switch provider {
	case claudecode.ProviderName:
		return [][]string{
			{envClaudeOAuthToken},
			{envAnthropicAPIKey},
			// A relay or gateway: a bearer token for a base URL that is not
			// Anthropic's. Neither half authenticates on its own.
			{envAnthropicAuth, envAnthropicBaseURL},
			// The cloud platforms. The flag is what the hub can see; the
			// credentials beside it may be in the same secret or be the
			// machine's role, and are the platform's to check.
			{envClaudeUseBedrock},
			{envClaudeUseVertex},
		}
	case anthropic.ProviderName:
		return [][]string{{envAnthropicAPIKey}, {envCloopAnthropicKey}}
	case copilot.ProviderName:
		return [][]string{
			{envCopilotGitHubToken},
			// Bring your own provider: the base URL selects it, and a local
			// one needs no key, so the URL is the part the hub can check.
			{envCopilotProviderURL},
		}
	case openrouter.ProviderName:
		// A person's OpenRouter key (Task 20550): an openrouter_api_key
		// secret delivers the first, an env secret either.
		return [][]string{{envOpenRouterKey}, {envCloopOpenRouterKey}}
	}
	return nil
}

// harnessGrantableSets are the alternatives the dialog grants by narrowing a
// secret to the keys named: every one but the cloud platforms, whose secret
// carries its platform credentials beside the flag and has to be granted
// whole — from the Secrets panel or the CLI, where that choice is explicit —
// and, for the same reason, Copilot's own model provider, whose key, type and
// model travel beside its URL.
func harnessGrantableSets(provider string) [][]string {
	var out [][]string
	for _, set := range harnessKeySets(provider) {
		switch set[0] {
		case envClaudeUseBedrock, envClaudeUseVertex, envCopilotProviderURL:
			continue
		}
		out = append(out, set)
	}
	return out
}

// harnessCredentialNoun names what provider's harness signs in with, for the
// preflight's sentences: a Claude credential for claudecode and anthropic,
// a Copilot one for copilot.
func harnessCredentialNoun(provider string) string {
	switch provider {
	case copilot.ProviderName:
		return "Copilot credential"
	case openrouter.ProviderName:
		return "OpenRouter key"
	}
	return "Claude credential"
}

// harnessLoginNoun names what a sandbox lacks without one.
func harnessLoginNoun(provider string) string {
	switch provider {
	case copilot.ProviderName:
		return "Copilot sign-in"
	case openrouter.ProviderName:
		return "OpenRouter key"
	}
	return "Claude login"
}

// harnessPasteHint says what the dialog takes as a pasted token.
func harnessPasteHint(provider string) string {
	switch provider {
	case copilot.ProviderName:
		return "a fine-grained GitHub token with the Copilot Requests permission"
	case openrouter.ProviderName:
		return "an OpenRouter API key (sk-or-v1-…, from https://openrouter.ai/settings/keys)"
	}
	return "a token from `claude setup-token`"
}

// isHarnessKey reports whether k is one of the variables any provider's
// harness authenticates with. These are the keys a personal credential is
// withheld for — for the Copilot CLI, every variable its person-pinned mode
// passes on (copilotauth.CredentialVars): a personal grant carrying only a
// provider's headers, which may hold its key, is a credential too.
func isHarnessKey(k string) bool {
	switch k {
	case envClaudeOAuthToken, envAnthropicAPIKey, envAnthropicAuth, envAnthropicBaseURL,
		envClaudeUseBedrock, envClaudeUseVertex, envCloopAnthropicKey,
		envCopilotGitHubToken, envCopilotProviderURL, envCopilotProviderKey, envCopilotProviderAuth:
		return true
	}
	// A person's OpenRouter key (Task 20550) is withheld from everyone else's
	// lease exactly as their Claude credential is.
	return isOpenRouterVar(k) || slices.Contains(copilotauth.CredentialVars, k)
}

// describeKeySets renders alternatives for a sentence:
// "CLAUDE_CODE_OAUTH_TOKEN, ANTHROPIC_API_KEY, or ANTHROPIC_AUTH_TOKEN with ANTHROPIC_BASE_URL".
func describeKeySets(sets [][]string) string {
	parts := make([]string, 0, len(sets))
	for _, set := range sets {
		parts = append(parts, strings.Join(set, " with "))
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	case 2:
		return parts[0] + " or " + parts[1]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + ", or " + parts[len(parts)-1]
}

// leaseRequester is who a lease for workDir on ex is issued to. One function
// for the lease and for the preflight that predicts it, so they cannot come to
// match grants differently: a feature holds its parent project's grants
// (features.go), wherever in the project its work happens; and ex is judged as
// the hub records it, labels included, so a label grant reaches the run (Task
// 20432). db is the control plane's database when the caller holds it.
func leaseRequester(db *statedb.DB, workDir string, ex executor.Executor, runID string,
	withhold map[string]string, actsFor string) (secretbroker.Requester, error) {
	rec, err := recordedExecutor(db, ex)
	if err != nil {
		var none secretbroker.Requester
		return none, err
	}
	return secretbroker.NewRequester(rec, secretbroker.RequestScope{
		ProjectID: policyProjectPath(workDir),
		RunID:     runID,
		Withhold:  withhold,
		ActsFor:   actsFor,
	}), nil
}

// sandboxProviderName is the provider the `cloop run` inside an isolating
// sandbox will choose (cmd/run.go, preferProjectChoice), judged from what
// reaches the sandbox rather than from the hub's own view of the project.
//
// A sandbox on the hub's own tree — the container driver's bind mount — reads
// the project's configuration as written and none of the hub's environment:
// its config, then the provider its state records, then the default.
//
// A sandbox on a fetched tree — a device, a Pod — reads the config.yaml the
// repository commits, if it commits one, and otherwise the provider its seed
// carries, which is the hub's own resolution: projectSeedFor writes
// resolveProviderName into the seeded state (Task 20339), the hub's
// CLOOP_PROVIDER included. Without that variable the two agree. With it they
// can differ where the project has a config.yaml, and which one the sandbox
// reads turns on whether that file is committed, which the hub does not know —
// so a provider that needs no credential wins: a refusal has to be right, and
// a run let through on a guess fails as it did before there was a check.
func sandboxProviderName(workDir string, ex executor.Executor) string {
	doc, explicit := readProjectConfigFile(workDir)
	written := strings.TrimSpace(doc.Provider)
	if written == "" {
		written = claudecode.ProviderName // Default()'s, for a config that names none
	}
	if ex != nil && ex.Capabilities().SharesHostFilesystem {
		if explicit {
			return written
		}
		if st, err := state.LoadLite(workDir); err == nil && st != nil {
			if p := strings.TrimSpace(st.Provider); p != "" {
				return p
			}
		}
		return claudecode.ProviderName
	}
	seeded := resolveProviderName(workDir)
	if written != seeded && len(harnessKeySets(written)) == 0 {
		if _, err := os.Stat(config.ConfigPath(workDir)); err == nil {
			return written // the file, should the repository commit it
		}
	}
	return seeded
}

// projectConfigFile is the part of a project's configuration the preflight
// reads, as written — without the environment overlay config.Load applies,
// which is the hub's environment and reaches no sandbox.
type projectConfigFile struct {
	Provider  string `yaml:"provider"`
	Anthropic struct {
		APIKey string `yaml:"api_key"`
	} `yaml:"anthropic"`
}

// readProjectConfigFile parses workDir's own configuration — its
// .cloop/config.yaml, else the database mirror config.Load falls back to —
// reporting whether there is any to read (config.Explicit).
func readProjectConfigFile(workDir string) (projectConfigFile, bool) {
	var doc projectConfigFile
	data, ok := config.WrittenYAML(workDir)
	if !ok {
		return doc, false
	}
	if yaml.Unmarshal(data, &doc) != nil {
		return projectConfigFile{}, true
	}
	return doc, true
}

// harnessExempt reports whether the hub's own configuration names executorID
// as supplying its harness credential itself (executors.harness_credential_exempt).
// Never a project's config.yaml, which whoever can push to the project writes.
func harnessExempt(executorID string) bool {
	cfg, err := controlPlaneConfig()
	if err != nil || cfg == nil {
		return false
	}
	return slices.Contains(cfg.Executors.HarnessCredentialExempt, executorID)
}

// harnessWho is whom a dispatch acts for, as far as personal credentials care.
type harnessWho struct {
	// identity is the OwnerKey a personal secret's owner is compared with,
	// normalised the same way; "" when the dispatch acts for nobody (the
	// static bearer token, a service token minted on nobody's behalf).
	identity string
	// personal says personal credentials follow identity, which is true on a
	// hub with single sign-on. Without it there is one person and every grant
	// is theirs, so the rule has nothing to say.
	personal bool
	// hubAdmin says identity administers the hub, whose runs on its own host
	// are not put in the host sandbox under executors.host_sandbox.mode auto
	// (Task 20480).
	hubAdmin bool
	// pipeline is the CI/CD pipeline rule the dispatch acts for (Task 20548),
	// "" for every other: a run a pipeline started acts for no person, so
	// identity is "" and every personal credential is withheld from it, and
	// it may land only on an isolating executor whose access list names the
	// rule (checkPipelineReservation).
	pipeline string
}

// harnessWhoForPipeline is a dispatch acting for CI/CD pipeline rule ruleID
// and no person.
func (s *Server) harnessWhoForPipeline(ruleID string) harnessWho {
	return harnessWho{personal: s.oidcEnabled(), pipeline: ruleID}
}

// harnessWhoFor resolves whom r's dispatch acts for while the request is still
// in hand — a run outlives its handler, and r must not.
func (s *Server) harnessWhoFor(r *http.Request) harnessWho {
	id := s.recipientIdentity(r)
	return harnessWho{
		identity: secretbroker.NormalizeOwner(id.OwnerKey()),
		personal: s.oidcEnabled(),
		hubAdmin: id != nil && s.identityIsHubAdmin(id),
	}
}

// harnessWhoForNobody is a dispatch acting for no one: an automatic one the
// hub makes of its own accord. Every personal credential is withheld from it.
func (s *Server) harnessWhoForNobody() harnessWho {
	return harnessWho{personal: s.oidcEnabled()}
}

// harnessInitiatorKey is the control-plane metadata key holding whom workDir's
// last run was started for — whom an automatic resume or a failover of it acts
// for (resumeAccountFor). In the hub's database, never the project's: the
// project's tree is the sandbox's to write, and a run that could rewrite whom
// its resume acts for could pick whose personal credential — or, on the hub's
// own host, whose Claude home — it gets.
//
// It holds the bare identity, which is what builds before Task 20443 read and
// write. harnessInitiatorRunKey holds the whole record beside it.
func harnessInitiatorKey(workDir string) string { return "harness.initiator:" + workDir }

// harnessInitiatorRunKey holds the record of whom workDir's last run was
// started for, with the run it describes (Task 20443): a harnessInitiator as
// JSON. Read in preference to harnessInitiatorKey, and written with it in one
// transaction, so the two disagree only when an older build rewrote the bare
// identity since.
func harnessInitiatorRunKey(workDir string) string { return "harness.initiator.run:" + workDir }

// harnessInitiator is whom a dispatch of a project's run was started for.
type harnessInitiator struct {
	// Identity is the owner key it acts for; "" for no one.
	Identity string `json:"identity"`
	// Basis is how Identity was decided: actedForStarter for a run a caller
	// started — a person, or a token that acts for no one — and, for a run
	// the hub carried on by itself, the basis that dispatch had, carried
	// forward so a guess is never promoted to a fact (newResumeClearance).
	Basis string `json:"basis"`
	// Pipeline is the CI/CD pipeline rule the run was started for (Task
	// 20548), with Identity "": what its resume acts for, and the rule the
	// executor's access list must still name. A build that predates it reads
	// a run started acting for no one, which a restricted executor refuses.
	Pipeline string `json:"pipeline,omitempty"`
	// RunID is the run the record describes; At, when it was dispatched.
	RunID string    `json:"run_id,omitempty"`
	At    time.Time `json:"at,omitempty"`
	// Stale, never stored, says the bare identity beside the record names
	// somebody else: a build before Task 20443 dispatched a run since, and
	// rewrote only that.
	Stale bool `json:"-"`
}

// errInitiatorUnreadable is a record of whom a run was started for that is
// there and cannot be decoded: reading it again will not help.
var errInitiatorUnreadable = errors.New("the record of whom the run was started for is unreadable")

// recordHarnessInitiator remembers whom a run of workDir was started for.
// Best effort: a resume that finds no record acts for the project's owner.
// An Identity of "" records a run started acting for no one — the static
// bearer token, a service token — which its resume carries on acting for,
// on the hub's own login as it started.
func recordHarnessInitiator(workDir string, rec harnessInitiator) {
	dir := controlPlaneDir()
	if dir == "" || workDir == "" {
		return
	}
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		return
	}
	defer db.Close()
	if rec.Basis == "" {
		rec.Basis = actedForStarter
	}
	blob, err := json.Marshal(rec)
	if err == nil {
		// Both at once: a reader comparing them must never see one rewritten
		// and not the other (readHarnessInitiator's Stale).
		err = db.SetHubMetas(map[string]string{
			harnessInitiatorRunKey(workDir): string(blob),
			harnessInitiatorKey(workDir):    rec.Identity,
		})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ui: record whom the run of %s acts for: %v\n", workDir, err)
	}
}

// readHarnessInitiator reads what recordHarnessInitiator wrote: the whole
// record, or — from a build before Task 20443 — the bare identity, which
// names its starter and no run.
func readHarnessInitiator(db *statedb.DB, workDir string) (harnessInitiator, bool, error) {
	var rec harnessInitiator
	// One read of both, as they were written together.
	values, err := db.HubMetas(harnessInitiatorRunKey(workDir), harnessInitiatorKey(workDir))
	if err != nil {
		return rec, false, err
	}
	blob, ok := values[harnessInitiatorRunKey(workDir)]
	identity, hasIdentity := values[harnessInitiatorKey(workDir)]
	if ok {
		if err := json.Unmarshal([]byte(blob), &rec); err != nil {
			return harnessInitiator{}, false, fmt.Errorf("%w (%s): %v", errInitiatorUnreadable, workDir, err)
		}
		if rec.Basis == "" {
			rec.Basis = actedForStarter
		}
		// This build writes both in one transaction; a different identity
		// beside the record was written later, by an older build that knows
		// only that key.
		rec.Stale = hasIdentity && secretbroker.NormalizeOwner(identity) != secretbroker.NormalizeOwner(rec.Identity)
		return rec, true, nil
	}
	if !hasIdentity {
		return rec, false, nil
	}
	return harnessInitiator{Identity: identity, Basis: actedForStarter}, true, nil
}

// recordedHarnessInitiator is the identity readHarnessInitiator reads.
func recordedHarnessInitiator(workDir string) (string, bool) {
	dir := controlPlaneDir()
	if dir == "" || workDir == "" {
		return "", false
	}
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		return "", false
	}
	defer db.Close()
	rec, ok, err := readHarnessInitiator(db, workDir)
	if err != nil {
		return "", false
	}
	return rec.Identity, ok
}

// counts reports whether a grant over a secret owned by owner may stand in for
// the harness credential of a run acting for w, judged on the owner alone.
// countsSecret is the full rule, which a caller holding the secret uses.
func (w harnessWho) counts(owner string) bool {
	if !w.personal || strings.TrimSpace(owner) == "" {
		return true
	}
	return w.identity != "" && secretbroker.NormalizeOwner(owner) == w.identity
}

// countsGrant reports whether grant g, over sec, may stand in for the harness
// credential of a run acting for w. A secret's owner's runs count every grant
// of it, as they always have. Since Task 20533 a person the owner shared it
// with has it counted too, but only through the grants they made of it
// themselves (g.Delegate), and only while its owner is in good standing on the
// hub: a share lets its person spend the credential where they choose, and
// nobody else — the owner included — chooses for them. A grant the owner makes
// of it to a colleague's project still counts for the owner alone, so sharing
// never changes what a colleague's runs authenticate with, or where their
// model traffic goes, without the colleague granting it.
//
// sec is the secret g points at, as the store returned it (with SharedWith);
// the zero Secret, for one that could not be read, is judged on the owner
// alone. standing answers whether a secret's owner is in good standing;
// without one, no share counts.
func (w harnessWho) countsGrant(g secretbroker.Grant, sec secretbroker.Secret, standing func(secretbroker.Secret) bool) bool {
	if w.counts(g.Owner) {
		return true
	}
	if !w.personal || w.identity == "" || sec.ID == "" || sec.ID != g.SecretID {
		return false
	}
	// The grant's owner is denormalised from its secret, and the two agree;
	// a row that disagrees is judged on the stricter of them.
	if secretbroker.NormalizeOwner(sec.Owner) != secretbroker.NormalizeOwner(g.Owner) {
		return false
	}
	if secretbroker.NormalizeOwner(g.Delegate) != w.identity || !sec.SharedWithIdentity(w.identity) {
		return false
	}
	return standing != nil && standing(sec)
}

// countsOffer is countsGrant for an offer the broker previewed.
func (w harnessWho) countsOffer(o secretbroker.EnvOffer, standing func(secretbroker.Secret) bool) bool {
	return w.countsGrant(o.Grant, o.Secret, standing)
}

// ownerStandingIn answers, from the control plane's database, whether a
// personal secret's owner is in good standing on the hub: not denied hub-wide
// — an offboarding writes that deny, a legal hold included — and not
// deactivated at the identity provider (kubeShareOwnerDenied, Task 20533). A
// person a credential is shared with spends it only while the owner could. The
// answer is kept per owner for the life of the returned function — one
// preflight, or one lease — and a store that cannot answer answers no.
func ownerStandingIn(db *statedb.DB) func(secretbroker.Secret) bool {
	memo := map[string]bool{}
	return func(sec secretbroker.Secret) bool {
		owner := secretbroker.NormalizeOwner(sec.Owner)
		if ok, seen := memo[owner]; seen {
			return ok
		}
		ok := db != nil && kubeShareOwnerDenied(db, sec) == ""
		memo[owner] = ok
		return ok
	}
}

// actsFor is whom a lease for w's dispatch acts for, as the lease records it
// (secretbroker.Requester.ActsFor): the person, on a hub where personal
// credentials follow the person, and "" elsewhere.
func (w harnessWho) actsFor() string {
	if !w.personal {
		return ""
	}
	return w.identity
}

// harnessGrantRef is one grant the preflight relied on or reports about.
type harnessGrantRef struct {
	GrantID    string
	SecretID   string
	SecretName string
	Owner      string
	ExpiresAt  time.Time // zero: never
	Keys       []string  // the harness keys it supplies
	// Foreign marks another person's personal grant, which is named to no one
	// but its owner.
	Foreign bool
}

// harnessReport is what the preflight found for one project on one executor.
type harnessReport struct {
	// HubRelay: no grant satisfies the run, and the model relay will spend
	// the hub's own key for it, as an administrator allowed (Task 20435).
	HubRelay bool

	WorkDir      string
	Provider     string
	ExecutorID   string
	ExecutorKind string
	Isolates     bool
	// PerPerson says the dispatch runs the Copilot CLI on an executor that
	// shares the hub's host, on a hub with single sign-on (Task 20449): it is
	// checked as a sandbox is, since what it would otherwise sign in with is
	// the hub's own.
	PerPerson bool
	// RelayProblem is why the hub's model relay cannot serve an OpenRouter
	// run on the executor (Task 20550), with RelayRemedy what fixes it: such
	// a run reaches OpenRouter only through the relay, so it is refused.
	RelayProblem string
	RelayRemedy  string
	// PinCopilot says the dispatch runs a harness on an executor that shares
	// the hub's host, on a hub with single sign-on, whatever its provider: a
	// Copilot CLI it starts — the project's harness, or a review gate's
	// reviewer — is pinned to its person's Copilot home, with the hub's own
	// Copilot variables blanked (copilotEnv). PerPerson implies it.
	PinCopilot bool
	// Nobody says the dispatch acts for no one — the static token, a service
	// token minted on nobody's behalf — so no personal credential counts.
	Nobody bool
	// Personal says personal credentials follow the person the dispatch acts
	// for: single sign-on is on.
	Personal bool
	// Exempt says the hub's configuration lists the executor as supplying its
	// own credential (executors.harness_credential_exempt).
	Exempt bool
	// Applies is true when anything was checked: the executor isolates, the
	// provider needs a credential, the dispatch runs a harness, and the
	// executor is not exempt — or the dispatch is PerPerson. When false the
	// dispatch is not refused — though other people's personal credentials are
	// still withheld from it.
	Applies bool
	Needed  [][]string
	// State is "not_needed", "ok", "expiring" or "missing".
	State string
	// Satisfied is the grant set the run will authenticate with: one grant,
	// or two when a relay's token and base URL come from different grants.
	Satisfied []harnessGrantRef
	// ExpiresAt is when the run would lose the credential: the earliest
	// expiry in Satisfied, or the lease's own end if that comes first. Zero
	// means never.
	ExpiresAt time.Time
	// EndedBy is the grant whose expiry ends the run's lease, when that comes
	// before the credential's own: a lease ends with the first of its grants.
	EndedBy *harnessGrantRef
	// FromConfig says the anthropic provider's key is in the project's own
	// config.yaml, on an executor that works on the hub's tree and so reads it.
	FromConfig bool
	// Lapsed are grants that would have counted had they not expired.
	Lapsed []harnessGrantRef
	// Foreign counts other people's personal credentials that would have
	// counted for their owner. Never reported to the caller: whether a
	// colleague granted one is not theirs to learn.
	Foreign int
	// Withhold is what the lease must not deliver: those same credentials,
	// keyed by grant ID, with the reason the denial row records.
	Withhold map[string]string
	// Filtered are harness keys a grant supplies that the project's
	// .cloop/sandbox.yaml env allowlist does not forward.
	Filtered []string
	// Unreadable names secrets granted for this whose payload would not
	// open, by name — the same name a lease's denial row would carry.
	Unreadable []string
	// BrokerProblem is why no grant could be read at all.
	BrokerProblem string
	// BrokerUnset says the reason is the one an operator fixes by setting
	// CLOOP_SECRET_KEY.
	BrokerUnset bool
	// NoControlPlane says the process is not a hub — the CLI's `cloop task
	// reproduce` — and so leases nothing at all.
	NoControlPlane bool
}

// harnessPreflight decides, before anything is dispatched, what the lease a
// dispatch to ex would get must withhold, and — for a harness (check) on an
// executor that isolates — whether that lease carries a credential the harness
// can authenticate with. It is the one shared helper every dispatch path
// reaches through harnessClearance.settle; the GET endpoint renders the same
// report.
//
// provider overrides the project's own provider when non-empty — a
// reproduction runs under the provider its provenance recorded.
func harnessPreflight(workDir string, ex executor.Executor, who harnessWho, provider string, check bool) harnessReport {
	rep := harnessReport{WorkDir: workDir, Provider: provider, State: "not_needed"}
	if ex == nil {
		if rep.Provider == "" {
			rep.Provider = resolveProviderName(workDir)
		}
		return rep
	}
	rep.ExecutorID, rep.ExecutorKind = ex.ID(), string(ex.Kind())
	rep.Isolates = executor.IsolatesFromHost(ex)
	if rep.Provider == "" {
		if rep.Isolates {
			rep.Provider = sandboxProviderName(workDir, ex)
		} else {
			rep.Provider = resolveProviderName(workDir)
		}
	}
	// As the provider factory reads it, which pays case no attention: a
	// project that recorded "Copilot" runs the Copilot CLI all the same.
	rep.Provider = strings.ToLower(strings.TrimSpace(rep.Provider))
	rep.Needed = harnessKeySets(rep.Provider)
	rep.Exempt = rep.Isolates && len(rep.Needed) > 0 && harnessExempt(ex.ID())
	// A host-sharing executor runs the harness on the hub, under the hub's or
	// the user's own login (claudeEnvFor), and is never refused here — but for
	// the Copilot CLI on a hub with single sign-on, which has no login of the
	// person's own there and must never use the hub's (Task 20449). No
	// executor exemption applies to it: the credential an exempt executor
	// brings is, on the hub's own host, the hub's.
	rep.PinCopilot = check && !rep.Isolates && who.personal
	// An OpenRouter run there spends its person's own key, granted to the
	// project, and never one in the hub's environment (Task 20550).
	rep.PerPerson = rep.PinCopilot && (rep.Provider == copilot.ProviderName || rep.Provider == openrouter.ProviderName)
	rep.Nobody = who.personal && who.identity == ""
	rep.Personal = who.personal
	rep.Applies = check && len(rep.Needed) > 0 && ((rep.Isolates && !rep.Exempt) || rep.PerPerson)
	// And in a sandbox it reaches OpenRouter only through the relay, whose
	// absence no grant makes up for (Task 20550).
	if rep.Applies && rep.Isolates && rep.Provider == openrouter.ProviderName {
		rep.RelayProblem, rep.RelayRemedy = openRouterRelayProblem(ex)
	}
	if !rep.Applies && !who.personal {
		return rep // nothing to check, and nobody's credential to withhold
	}

	// The anthropic provider also reads anthropic.api_key from the project's
	// config.yaml, which a sandbox on the hub's own tree reads too.
	if rep.Applies && rep.Provider == anthropic.ProviderName && ex.Capabilities().SharesHostFilesystem {
		if doc, ok := readProjectConfigFile(workDir); ok && strings.TrimSpace(doc.Anthropic.APIKey) != "" {
			rep.State, rep.FromConfig = "ok", true
		}
	}

	dir := controlPlaneDir()
	if dir == "" {
		// The CLI's `cloop task reproduce`, or a Server never bootstrapped:
		// acquireSecretLease leases nothing without a control plane either, so
		// there is nothing to withhold.
		if rep.Applies && !rep.FromConfig {
			rep.State, rep.BrokerProblem = "missing", "this process holds no control plane, so it has no grants to lease"
			rep.NoControlPlane = true
		}
		return rep
	}
	broker, brokerDB, closeBroker, err := openUIBrokerDB(dir)
	if err != nil {
		// A broker this process cannot open is one acquireSecretLease cannot
		// open either: the lease will carry nothing, anyone's or not.
		if rep.Applies && !rep.FromConfig {
			rep.State = "missing"
			switch {
			case errors.Is(err, secretbroker.ErrNoKey):
				rep.BrokerUnset = true
				rep.BrokerProblem = "this hub's secret broker is not configured (CLOOP_SECRET_KEY is not set), " +
					"so nothing can be granted to a sandbox"
			case isBrokerUnconfigured(err):
				rep.BrokerProblem = "the control plane has no state database yet, so it holds no grants"
			default:
				rep.BrokerProblem = "the hub could not open its secret broker: " + err.Error()
			}
		}
		return rep
	}
	defer closeBroker()
	requester, err := leaseRequester(brokerDB, workDir, ex, "", nil, "")
	if err != nil {
		if rep.Applies && !rep.FromConfig {
			rep.State, rep.BrokerProblem = "missing", "the hub could not read its record of the executor: "+err.Error()
		}
		return rep
	}
	offers, err := broker.EnvOffers(requester)
	if err != nil {
		if rep.Applies && !rep.FromConfig {
			rep.State, rep.BrokerProblem = "missing", "the hub could not read the grants: "+err.Error()
		}
		// Withholding cannot be computed, and the lease would read the same
		// store: it fails too, or delivers what a moment ago could not be read.
		// Neither leaks a colleague's credential any further than refusing here
		// would prevent, so a non-checked dispatch proceeds.
		return rep
	}
	now := harnessNow()
	standing := ownerStandingIn(brokerDB)
	rep.withholdForeign(offers, who, standing, now)
	if !rep.Applies || rep.FromConfig {
		return rep
	}
	rep.judge(offers, who, standing, sandboxEnvAllowlist(workDir), now)
	if rep.State != "ok" {
		// The hub's own key, spent by the model relay where an administrator
		// allowed it for this project or executor (Task 20435): the sandbox
		// never holds it, and the relay spends it only for a credential kind
		// proven through it against the real API.
		if len(offers) > 0 && hubRelaySatisfies(workDir, ex, rep.Provider) {
			rep.State, rep.HubRelay = "ok", true
		}
		return rep
	}
	withheld := requester
	withheld.Withhold = rep.Withhold
	first, ok, err := broker.LeaseHorizon(withheld)
	if err == nil && ok {
		rep.applyHorizon(first, who, standing, now, func(id string) secretbroker.Secret {
			if sec, derr := broker.DescribeSecret(id); derr == nil {
				return sec
			}
			return secretbroker.Secret{}
		})
	}
	return rep
}

// sandboxEnvAllowlist returns the project's .cloop/sandbox.yaml env allowlist,
// or nil when it forwards every leased variable — no file, no env list, or a
// file the dispatch will refuse for its own reasons in applySandbox.
func sandboxEnvAllowlist(workDir string) map[string]bool {
	resolved, err := sandbox.Resolve(workDir)
	if err != nil || resolved == nil || !resolved.Present() || len(resolved.Spec.Env) == 0 {
		return nil
	}
	allow := make(map[string]bool, len(resolved.Spec.Env))
	for _, name := range resolved.Spec.Env {
		allow[name] = true
	}
	return allow
}

// harnessKeysOf keeps the harness keys of an offer.
func harnessKeysOf(o secretbroker.EnvOffer) []string {
	var out []string
	for _, k := range o.Keys {
		if isHarnessKey(k) {
			out = append(out, k)
		}
	}
	return out
}

// offerNoun names the credential an offer carries: a Copilot one when every
// harness key in it is the Copilot CLI's, an OpenRouter key when every one is
// OpenRouter's, a Claude one otherwise.
func offerNoun(o secretbroker.EnvOffer) string {
	copilotOnly, openRouterOnly := true, true
	for _, k := range harnessKeysOf(o) {
		switch {
		case k == envCopilotGitHubToken || k == envCopilotProviderURL || k == envCopilotProviderKey ||
			k == envCopilotProviderAuth:
			openRouterOnly = false
		case isOpenRouterVar(k):
			copilotOnly = false
		default:
			return harnessCredentialNoun(claudecode.ProviderName)
		}
	}
	if openRouterOnly && !copilotOnly {
		return harnessCredentialNoun(openrouter.ProviderName)
	}
	return harnessCredentialNoun(copilot.ProviderName)
}

// withholdForeign decides which grants the lease must not deliver: every
// active personal grant carrying a harness key whose owner the dispatch does
// not act for. Withheld whether or not the dispatch runs a harness — a test
// suite or a pull request has no business holding a colleague's Claude token
// either — and recorded on every lease that meets one.
func (rep *harnessReport) withholdForeign(offers []secretbroker.EnvOffer, who harnessWho,
	standing func(secretbroker.Secret) bool, now time.Time) {
	for _, o := range offers {
		if who.countsOffer(o, standing) || !o.Grant.Active(now) || len(harnessKeysOf(o)) == 0 {
			continue
		}
		if rep.Withhold == nil {
			rep.Withhold = map[string]string{}
		}
		rep.Withhold[o.Grant.ID] = fmt.Sprintf(
			"personal %s of %s, which is spent only on runs its owner starts, and on the runs of a person they "+
				"shared it with where that person granted it", offerNoun(o), o.Grant.Owner)
		rep.Foreign++
	}
}

// personalFollows says personal credentials follow the person a dispatch acts
// for on this hub — single sign-on is on — so whose grant it is matters.
func (rep harnessReport) personalFollows() bool { return rep.Personal }

// judge is the decision, separated from the I/O so it can be read whole.
func (rep *harnessReport) judge(offers []secretbroker.EnvOffer, who harnessWho, standing func(secretbroker.Secret) bool,
	allow map[string]bool, now time.Time) {
	type usable struct {
		ref    harnessGrantRef
		keys   map[string]bool
		expiry time.Time // zero: never
	}
	var pool []usable
	filtered := map[string]bool{}
	for _, o := range offers {
		harness := harnessKeysOf(o)
		if len(harness) == 0 && o.Err == nil {
			continue // a grant about something else entirely
		}
		if !who.countsOffer(o, standing) {
			continue // another person's credential; withheld above
		}
		ref := harnessGrantRef{
			GrantID: o.Grant.ID, SecretID: o.Grant.SecretID, SecretName: o.Secret.Name,
			Owner: o.Grant.Owner, ExpiresAt: o.Grant.ExpiresAt, Keys: harness,
		}
		if o.Err != nil {
			rep.Unreadable = append(rep.Unreadable, o.Secret.Name)
			continue
		}
		if !o.Grant.Active(now) {
			rep.Lapsed = append(rep.Lapsed, ref)
			continue
		}
		keys := map[string]bool{}
		for _, k := range harness {
			if allow != nil && !allow[k] {
				filtered[k] = true
				continue
			}
			keys[k] = true
		}
		if len(keys) == 0 {
			continue
		}
		pool = append(pool, usable{ref: ref, keys: keys, expiry: o.Grant.ExpiresAt})
	}
	for k := range filtered {
		rep.Filtered = append(rep.Filtered, k)
	}
	sort.Strings(rep.Filtered)
	sort.Strings(rep.Unreadable)

	// For each alternative, the longest-lived grant for each of its keys; the
	// alternative lasts as long as its shortest-lived part. The best
	// alternative is the one that lasts longest — any one of them is enough.
	found := false
	var best []harnessGrantRef
	var bestExpiry time.Time
	for _, set := range rep.Needed {
		var refs []harnessGrantRef
		var setExpiry time.Time
		complete := true
		for i, k := range set {
			pick := -1
			for j, u := range pool {
				if u.keys[k] && (pick < 0 || outlasts(u.expiry, pool[pick].expiry)) {
					pick = j
				}
			}
			if pick < 0 {
				complete = false
				break
			}
			if i == 0 || outlasts(setExpiry, pool[pick].expiry) {
				setExpiry = pool[pick].expiry
			}
			if !containsGrant(refs, pool[pick].ref.GrantID) {
				refs = append(refs, pool[pick].ref)
			}
		}
		if complete && (!found || outlasts(setExpiry, bestExpiry)) {
			found, best, bestExpiry = true, refs, setExpiry
		}
	}
	if !found {
		rep.State = "missing"
		return
	}
	rep.Satisfied, rep.ExpiresAt = best, bestExpiry
	rep.State = "ok"
	if !bestExpiry.IsZero() && bestExpiry.Before(now.Add(harnessExpiryMargin)) {
		rep.State = "expiring"
	}
}

// applyHorizon brings the credential's end forward to the lease's, when a grant
// beside it expires first: the lease is issued only until its earliest grant
// ends and cannot be extended past it, so a five-minute GitHub grant takes a
// thirty-day Claude credential out of the sandbox with it.
func (rep *harnessReport) applyHorizon(first secretbroker.Grant, who harnessWho, standing func(secretbroker.Secret) bool,
	now time.Time, secretOf func(string) secretbroker.Secret) {
	if first.ExpiresAt.IsZero() || (!rep.ExpiresAt.IsZero() && !first.ExpiresAt.Before(rep.ExpiresAt)) {
		return
	}
	rep.ExpiresAt = first.ExpiresAt
	if !containsGrant(rep.Satisfied, first.ID) {
		ref := harnessGrantRef{GrantID: first.ID, SecretID: first.SecretID, Owner: first.Owner, ExpiresAt: first.ExpiresAt}
		sec := secretOf(first.SecretID)
		if who.countsGrant(first, sec, standing) {
			ref.SecretName = sec.Name
			if ref.SecretName == "" {
				ref.SecretName = first.SecretID
			}
		} else {
			ref.Foreign = true
		}
		rep.EndedBy = &ref
	}
	if first.ExpiresAt.Before(now.Add(harnessExpiryMargin)) {
		rep.State = "expiring"
	}
}

// outlasts reports whether expiry a ends after b, zero being never.
func outlasts(a, b time.Time) bool {
	switch {
	case a.IsZero():
		return !b.IsZero()
	case b.IsZero():
		return false
	}
	return a.After(b)
}

func containsGrant(refs []harnessGrantRef, id string) bool {
	for _, r := range refs {
		if r.GrantID == id {
			return true
		}
	}
	return false
}

// harnessCredentialError is the refusal a dispatch meets when its sandbox would
// get no credential. jsonWorkloadErr renders it as a 409 carrying Code.
type harnessCredentialError struct {
	Code         string
	ExecutorID   string
	ExecutorKind string
	Project      string
	Provider     string
	Needed       [][]string
	ExpiresAt    time.Time
	// PerPerson says the run would have gone to the hub's own host, where a
	// Copilot run acts for its person (harnessReport.PerPerson).
	PerPerson bool
	message   string
	remedy    string
}

func (e *harnessCredentialError) Error() string { return e.message }

// Remediation is the "what to do about it" half, rendered apart from the cause.
func (e *harnessCredentialError) Remediation() string { return e.remedy }

// Summary is the refusal in a few words, for a toast over the dialog that
// says the rest.
func (e *harnessCredentialError) Summary() string {
	noun := harnessCredentialNoun(e.Provider)
	if e.PerPerson {
		return "Refused: you have no usable " + noun + " for this project"
	}
	return "Refused: this sandbox has no usable " + noun
}

// refusal returns the error the dispatch must stop on, or nil.
func (rep harnessReport) refusal() error {
	if rep.Applies && rep.RelayProblem != "" {
		// First: no grant the person can make fixes a hub with no relay.
		return &openRouterRelayError{Project: projectDisplayName(rep.WorkDir), ExecutorID: rep.ExecutorID,
			Reason: rep.RelayProblem, Remedy: rep.RelayRemedy}
	}
	if !rep.Applies || rep.State == "ok" {
		return nil
	}
	e := &harnessCredentialError{
		Code:         codeHarnessCredentialMissing,
		ExecutorID:   rep.ExecutorID,
		ExecutorKind: rep.ExecutorKind,
		Project:      filepath.Base(rep.WorkDir),
		Provider:     rep.Provider,
		Needed:       rep.Needed,
		PerPerson:    rep.PerPerson,
	}
	if rep.State == "expiring" {
		e.Code, e.ExpiresAt = codeHarnessCredentialExpiring, rep.ExpiresAt
	}
	e.message, e.remedy = rep.explain()
	return e
}

// explain renders the report as a cause and a remedy, for the 409 and for the
// dialog. Other people's credentials are never named.
func (rep harnessReport) explain() (cause, remedy string) {
	if rep.PerPerson {
		return rep.explainPerPerson()
	}
	project := filepath.Base(rep.WorkDir)
	where := fmt.Sprintf("executor %s (%s)", rep.ExecutorID, rep.ExecutorKind)
	needs := describeKeySets(rep.Needed)
	noun, login := harnessCredentialNoun(rep.Provider), harnessLoginNoun(rep.Provider)
	grantStep := "Open the project's Overview and use " + noun + " to grant an env secret holding " +
		describeKeySets(harnessGrantableSets(rep.Provider)) + ", or paste " + harnessPasteHint(rep.Provider) +
		" there. From a shell on the hub: cloop secret grant <secret> --to project:" +
		policyProjectPath(rep.WorkDir) + " --env-keys " + rep.Needed[0][0] + "."
	if rep.Provider == openrouter.ProviderName {
		grantStep = openRouterGrantStep(rep.WorkDir)
	}
	switch {
	case rep.State == "expiring" && rep.EndedBy != nil:
		ended := "a grant of another user's personal secret"
		if !rep.EndedBy.Foreign {
			ended = rep.EndedBy.SecretName
		}
		cause = fmt.Sprintf("%s's sandbox on %s would lose its %s at %s, in under %d minutes: "+
			"a lease ends with the first of the project's grants to expire, and that is %s (grant %s).",
			project, where, noun, rep.ExpiresAt.UTC().Format(time.RFC3339), int(harnessExpiryMargin/time.Minute),
			ended, rep.EndedBy.GrantID)
		remedy = "Grant " + rep.EndedBy.GrantID + " again for longer, or revoke it, before starting the run."
		return cause, remedy
	case rep.State == "expiring":
		s := rep.Satisfied[0]
		cause = fmt.Sprintf("The only %s granted to %s for %s (%s, grant %s) expires at %s — "+
			"in under %d minutes, before a run could finish its first task.",
			noun, project, where, s.SecretName, s.GrantID,
			rep.ExpiresAt.UTC().Format(time.RFC3339), int(harnessExpiryMargin/time.Minute))
		remedy = "Grant it again for longer, or grant another credential, before starting the run. " + grantStep
		return cause, remedy
	case rep.BrokerProblem != "":
		cause = fmt.Sprintf("%s runs %s's harness in a sandbox, which gets a %s only through a "+
			"secret grant — and %s.", where, project, login, rep.BrokerProblem)
		remedy = "Fix the secret broker, then grant the project an env secret holding " + needs + "."
		switch {
		case rep.NoControlPlane:
			remedy = "Start it from the hub's dashboard or API instead, which lease the project's grants; " +
				"this command runs outside the hub and has none to give the sandbox."
		case rep.BrokerUnset:
			remedy = "Configure the broker by setting CLOOP_SECRET_KEY in the hub's environment, then grant " +
				"the project an env secret holding " + needs + "."
		}
		return cause, remedy
	}
	var b strings.Builder
	fmt.Fprintf(&b, "No active grant gives %s's sandbox on %s a %s (%s): a sandbox has no "+
		"%s but what is granted to its project.", project, where, noun, needs, login)
	for _, l := range rep.Lapsed {
		fmt.Fprintf(&b, " The grant of %s (%s) expired at %s.", l.SecretName, l.GrantID,
			l.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if len(rep.Unreadable) > 0 {
		fmt.Fprintf(&b, " %s would not open with this hub's key, so a lease would deny it too.",
			strings.Join(rep.Unreadable, ", "))
	}
	cause = b.String()
	remedy = grantStep + " An executor that supplies its own credential can be listed in the hub's " +
		"executors.harness_credential_exempt."
	if len(rep.Filtered) > 0 {
		cause += fmt.Sprintf(" %s is granted but not forwarded: the project's %s lists the variables a "+
			"sandbox receives, and it does not name it.", strings.Join(rep.Filtered, ", "), sandbox.FileName)
		remedy = "Add " + strings.Join(rep.Filtered, ", ") + " to the env list in .cloop/" + sandbox.FileName +
			", or grant a credential it already names."
	}
	return cause, remedy
}

// explainPerPerson is explain for a Copilot run on the hub's own host on a hub
// with single sign-on (Task 20449), whose credential is the person's to grant —
// there is no sandbox to speak of.
func (rep harnessReport) explainPerPerson() (cause, remedy string) {
	project := filepath.Base(rep.WorkDir)
	where := fmt.Sprintf("the hub's own host (executor %s)", rep.ExecutorID)
	noun := harnessCredentialNoun(rep.Provider)
	rule := "On this hub with single sign-on a Copilot run on " + where + " signs in as the person it acts for, " +
		"with a Copilot credential granted to its project — never with the hub's own Copilot sign-in, GH_TOKEN or " +
		"GITHUB_TOKEN"
	grantStep := "Open the project's Overview and use Copilot credential to paste " +
		harnessPasteHint(copilot.ProviderName) + " — stored as your personal secret, it is spent only on runs you " +
		"start — or to grant one you have. From a shell on the hub: cloop secret grant <secret> --to project:" +
		policyProjectPath(rep.WorkDir) + " --env-keys " + envCopilotGitHubToken + "."
	nobodyStep := "Start it signed in as yourself, or have an administrator grant the project a Copilot " +
		"credential shared with it: cloop secret grant <secret> --to project:" + policyProjectPath(rep.WorkDir) +
		" --env-keys " + envCopilotGitHubToken + "."
	if rep.Provider == openrouter.ProviderName {
		// Task 20550: the person's own OpenRouter key, never the hub's.
		rule = "On this hub with single sign-on an OpenRouter run on " + where + " spends the OpenRouter key of the " +
			"person it acts for, granted to its project — never a key in the hub's own environment"
		grantStep = openRouterGrantStep(rep.WorkDir)
		nobodyStep = "Start it signed in as yourself, or have an administrator grant the project an OpenRouter key " +
			"shared with it: cloop secret grant <secret> --to project:" + policyProjectPath(rep.WorkDir) + "."
	}
	if rep.Nobody {
		grantStep = nobodyStep
	}
	switch {
	case rep.State == "expiring" && rep.EndedBy != nil:
		ended := "a grant of another user's personal secret"
		if !rep.EndedBy.Foreign {
			ended = rep.EndedBy.SecretName
		}
		cause = fmt.Sprintf("%s's runs on %s would lose their %s at %s, in under %d minutes: a "+
			"lease ends with the first of the project's grants to expire, and that is %s (grant %s).",
			project, where, noun, rep.ExpiresAt.UTC().Format(time.RFC3339), int(harnessExpiryMargin/time.Minute),
			ended, rep.EndedBy.GrantID)
		return cause, "Grant " + rep.EndedBy.GrantID + " again for longer, or revoke it, before starting the run."
	case rep.State == "expiring":
		sat := rep.Satisfied[0]
		cause = fmt.Sprintf("The only %s granted to %s that counts for this run (%s, grant %s) "+
			"expires at %s — in under %d minutes, before a run could finish its first task.", noun, project,
			sat.SecretName, sat.GrantID, rep.ExpiresAt.UTC().Format(time.RFC3339), int(harnessExpiryMargin/time.Minute))
		return cause, "Grant it again for longer, or grant another credential, before starting the run. " + grantStep
	case rep.BrokerProblem != "":
		cause = rule + " — and " + rep.BrokerProblem + "."
		remedy = "Fix the secret broker, then grant the project your " + noun + "."
		if rep.BrokerUnset {
			remedy = "Configure the broker by setting CLOOP_SECRET_KEY in the hub's environment, then grant the " +
				"project your " + noun + "."
		}
		return cause, remedy
	}
	var b strings.Builder
	if rep.Nobody {
		fmt.Fprintf(&b, "%s. This request acts for no one — the hub's static token, or an API token minted on "+
			"nobody's behalf — so only a %s an administrator shared with %s could stand in for it "+
			"(%s), and none is granted.", rule, noun, project, describeKeySets(rep.Needed))
	} else {
		fmt.Fprintf(&b, "%s. No active grant gives %s a %s that counts for this run (%s): one of "+
			"your own, or one an administrator shared with the project.", rule, project, noun, describeKeySets(rep.Needed))
	}
	for _, l := range rep.Lapsed {
		fmt.Fprintf(&b, " The grant of %s (%s) expired at %s.", l.SecretName, l.GrantID,
			l.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if len(rep.Unreadable) > 0 {
		fmt.Fprintf(&b, " %s would not open with this hub's key, so a lease would deny it too.",
			strings.Join(rep.Unreadable, ", "))
	}
	return b.String(), grantStep
}

// openRouterGrantStep is how a person gives a project their OpenRouter key
// (Task 20550): pasted into the project's card, which stores it as their own
// personal secret, or minted and granted from a shell.
func openRouterGrantStep(workDir string) string {
	return "Open the project's Overview and use OpenRouter key to paste " + harnessPasteHint(openrouter.ProviderName) +
		" — stored as your personal secret, it is spent only on runs you start — or to grant one you have. From a " +
		"shell on the hub: cloop secret mint <name> --kind openrouter_api_key, then cloop secret grant <name> " +
		"--to project:" + policyProjectPath(workDir) + "."
}

// harnessClearance carries a dispatch's preflight from the handler that knows
// who asked to the primitive that resolves the executor, and from there to the
// lease. Every dispatch carries one — tests/arch refuses a nil — built by the
// handler: harnessClearanceFor / newHarnessClearance for a workload that runs a
// harness, which it also checks; leaseClearanceFor / newLeaseClearance for one
// that runs none, which only withholds.
type harnessClearance struct {
	workDir  string
	who      harnessWho
	provider string
	// check says the workload runs a harness, so a sandbox that would get no
	// credential is refused rather than only kept from other people's.
	check bool
	// account, for a run the hub carries on by itself — an automatic resume,
	// a failover's replacement — is whom it acts for, with no request to ask
	// (Task 20443). A dispatch it cannot act for is refused here, against the
	// executor resolved, before anything is minted: a host-sharing one when
	// its starter's Claude home is gone, any one when they are denied.
	account *resumeAccount
	// basis is how who was decided, for the record started leaves: "" — a
	// caller asked, so they are the starter — or, for a run the hub carries
	// on by itself, the account's, carried forward.
	basis string

	mu     sync.Mutex
	report *harnessReport
	// copilotHome is the Copilot home a PerPerson dispatch settled with report
	// is pinned to (Task 20449), and copilotErr why it has none.
	copilotHome string
	copilotErr  error
}

// actsFor is whom the lease of a dispatch c clears acts for (harnessWho.actsFor).
func (c *harnessClearance) actsFor() string {
	if c == nil {
		return ""
	}
	return c.who.actsFor()
}

// runsHarness reports whether dispatch c runs the project's provider: a
// clearance built to check, rather than only to withhold.
func (c *harnessClearance) runsHarness() bool { return c != nil && c.check }

// pipeline is the CI/CD pipeline rule dispatch c acts for, "" for none (Task
// 20548).
func (c *harnessClearance) pipeline() string {
	if c == nil {
		return ""
	}
	return c.who.pipeline
}

// newHarnessClearance prepares the preflight for a harness dispatched to
// workDir acting for who. provider is "" for the project's own.
func newHarnessClearance(workDir string, who harnessWho, provider string) *harnessClearance {
	return &harnessClearance{workDir: workDir, who: who, provider: provider, check: true}
}

// newLeaseClearance prepares the preflight for a workload that runs no
// harness — a git operation, a test suite: nothing is checked, and other
// people's personal Claude credentials are withheld from its lease all the same.
func newLeaseClearance(workDir string, who harnessWho) *harnessClearance {
	return &harnessClearance{workDir: workDir, who: who}
}

// harnessClearanceFor is newHarnessClearance for a request's dispatch.
func (s *Server) harnessClearanceFor(r *http.Request, workDir string) *harnessClearance {
	return newHarnessClearance(workDir, s.harnessWhoFor(r), "")
}

// leaseClearanceFor is newLeaseClearance for a request's dispatch.
func (s *Server) leaseClearanceFor(r *http.Request, workDir string) *harnessClearance {
	return newLeaseClearance(workDir, s.harnessWhoFor(r))
}

// settle runs the preflight for a dispatch of workDir to ex — once per
// executor, so a handler that checked early and the primitive that dispatches
// share one answer unless the binding moved in between — and returns the
// grants the lease must withhold, or the refusal the dispatch must stop on.
//
// workDir is the dispatch's own, and a clearance built for another project is
// refused: its identity and its answer were about a different lease.
func (c *harnessClearance) settle(ex executor.Executor, workDir string) (map[string]string, error) {
	if c == nil || ex == nil {
		return nil, nil
	}
	if workDir != c.workDir {
		return nil, fmt.Errorf("ui: a harness clearance built for %q was settled for %q", c.workDir, workDir)
	}
	if err := c.account.check(ex); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.report == nil || c.report.ExecutorID != ex.ID() {
		rep := harnessPreflight(c.workDir, ex, c.who, c.provider, c.check)
		c.report, c.copilotHome, c.copilotErr = &rep, "", nil
		if rep.PinCopilot && rep.refusal() == nil {
			c.copilotHome, c.copilotErr = c.resolveCopilotHome()
		}
	}
	if err := c.report.refusal(); err != nil {
		// A run the hub carries on by itself, for a person with no Copilot
		// credential it may use: held for them, as for a Claude home that is
		// gone, rather than tried again every sweep (Task 20449).
		if c.account != nil && c.report.PerPerson {
			return nil, c.account.noPersonalCredential(*c.report, err)
		}
		return c.report.Withhold, err
	}
	if c.copilotErr != nil {
		return nil, c.copilotErr
	}
	return c.report.Withhold, nil
}

// resolveCopilotHome finds the Copilot home a PinCopilot dispatch is pinned to
// (Task 20449): for a dispatch a person asked for, theirs, made if need be; for
// one the hub makes by itself acting for them, theirs only where their identity
// home is still there — never recreating the home of someone offboarded; and
// for a dispatch acting for no one, the unattributed home. A copilot run with
// none is refused; any other harness dispatch is pinned to a home that never
// exists instead, so a Copilot CLI it might start — a review gate's reviewer —
// is refused there rather than the dispatch. Called with c.mu held.
func (c *harnessClearance) resolveCopilotHome() (string, error) {
	var home string
	var err error
	switch {
	case c.who.identity == "":
		home, err = copilotauth.UnattributedHome()
	case c.account == nil:
		home, err = copilotauth.HomeFor(c.who.identity)
	default:
		home, err = copilotauth.HomeIfKnown(c.who.identity)
	}
	switch {
	case err == nil:
		return home, nil
	case !c.report.PerPerson || c.report.Provider != copilot.ProviderName:
		// Not a Copilot run: a Copilot CLI it might start is pinned where it
		// is refused, and the dispatch goes on.
		return noCopilotHomePath, nil
	case c.account != nil:
		return "", c.account.noCopilot(*c.report, err)
	}
	return "", err
}

// noCopilotHomePath is where a dispatch whose Copilot home could not be
// resolved is pinned: under a file, so it never exists, and the provider
// refuses to start the CLI there.
const noCopilotHomePath = "/dev/null/cloop-no-copilot-home"

// copilotEnv is the Copilot half of pinning a dispatch to ex to whom it acts
// for (Task 20449). For a PinCopilot dispatch settled against ex it returns the
// hub's own Copilot variables blanked — for the environment before the lease,
// whose grants then supply the person's credential — and the pin naming their
// Copilot home, for after everything else (pinCopilotHome). Nil for any other
// dispatch, which inherits what it always did.
func (c *harnessClearance) copilotEnv(ex executor.Executor) (blanks, pin []string) {
	if c == nil || ex == nil {
		return nil, nil
	}
	c.mu.Lock()
	rep, home := c.report, c.copilotHome
	c.mu.Unlock()
	switch {
	case rep != nil && rep.ExecutorID == ex.ID():
		if !rep.PinCopilot {
			return nil, nil
		}
	case c.check && c.who.personal && !executor.IsolatesFromHost(ex):
		// Not settled against this executor, which no primitive does: a
		// dispatch that would be pinned is pinned to nobody's home rather
		// than left to the hub's sign-in.
		home = ""
	default:
		return nil, nil
	}
	if home == "" {
		home = noCopilotHomePath
	}
	// The hub's OpenRouter variables too (Task 20550): a person's run here
	// spends the key its lease delivers for them, and never the service's —
	// and sends it where the hub says, never where the project's own
	// configuration points it.
	blanks = append(copilotauth.HubBlanks(os.Environ()), openRouterHubBlanks(os.Environ())...)
	return blanks, append(openRouterPins(), copilotauth.Pin(home))
}

// pinCopilotHome makes pin, from copilotEnv, the last word of spec's
// environment: after the lease's grants and everything else a dispatch adds,
// so that no grant can point a person's run at another person's home.
func pinCopilotHome(spec executor.Spec, pin []string) executor.Spec {
	if len(pin) == 0 {
		return spec
	}
	if spec.Env == nil {
		spec.Env = os.Environ()
	}
	spec.Env = append(spec.Env, pin...)
	return spec
}

// started records, once run runID is under way, whom it was started for —
// what an automatic resume or a failover of it acts for (resumeAccountFor).
// Only a harness run on a hub with single sign-on has an answer worth
// keeping. A run the hub carried on by itself records the basis it acted on
// (newResumeClearance), never more: an owner fallback stays one, and nobody
// nameable stays unknown.
func (c *harnessClearance) started(runID string) {
	if c == nil || !c.check {
		return
	}
	// A pipeline's run is recorded on any hub (Task 20548): its resume must
	// act for the pipeline, or the executor reserved for it refuses it.
	if !c.who.personal && c.who.pipeline == "" {
		return
	}
	recordHarnessInitiator(c.workDir, harnessInitiator{
		Identity: c.who.identity, Basis: c.basis, Pipeline: c.who.pipeline, RunID: runID, At: time.Now().UTC(),
	})
}

// refuseWithoutHarnessCredential answers a 409 before anything is claimed,
// reserved or started when the executor c's project resolves to would get no
// credential, and reports whether it did.
//
// Early on purpose: the dispatch primitive settles the same clearance and is
// the guarantee, but by then a run has taken a cluster claim and a quota slot,
// and a suggest job has already been announced. A project that cannot resolve
// an executor, or whose feature cannot run on it, is left for the dispatch to
// refuse — those are the more fundamental answers, and they name their own fix.
func (s *Server) refuseWithoutHarnessCredential(w http.ResponseWriter, c *harnessClearance) bool {
	registerBuiltinExecutors()
	ex, err := executor.Resolve(c.workDir)
	if err != nil || ex == nil || checkFeatureExecutor(c.workDir, ex) != nil {
		return false
	}
	if _, err := c.settle(ex, c.workDir); err != nil {
		jsonWorkloadErr(w, err)
		return true
	}
	return false
}

// writeHarnessRefusal renders a harnessCredentialError: a 409 with the code,
// the executor, what the provider needs, and the remedy.
func writeHarnessRefusal(w http.ResponseWriter, e *harnessCredentialError) {
	body := map[string]any{
		"error":         e.Error(),
		"code":          e.Code,
		"remediation":   e.Remediation(),
		"executor_id":   e.ExecutorID,
		"executor_kind": e.ExecutorKind,
		"provider":      e.Provider,
		"needed":        e.Needed,
		"summary":       e.Summary(),
	}
	if e.PerPerson {
		body["per_person"] = true
	}
	if !e.ExpiresAt.IsZero() {
		body["expires_at"] = e.ExpiresAt.UTC().Format(time.RFC3339)
	}
	writeJSONStatus(w, http.StatusConflict, body)
}

// asHarnessRefusal unwraps a harnessCredentialError from err.
func asHarnessRefusal(err error) (*harnessCredentialError, bool) {
	var e *harnessCredentialError
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}
