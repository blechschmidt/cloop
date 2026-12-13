package ui

// CI/CD pipeline federation endpoints (Task 20278).
//
// Two of these are reached by a pipeline and carry their own credential:
//
//	POST /api/ci/token          exchange a forge OIDC assertion for a session
//	ANY  /api/ci/anthropic/…    relay to the Anthropic API under that session
//
// The rest are ordinary RBAC-gated configuration, reached by an operator:
//
//	GET/PUT /api/ci/config      the deployment switch and its shape
//	GET     /api/ci/rules       the pipeline allowlist
//	POST    /api/ci/rules       add a rule
//	PUT     /api/ci/rules/{id}  edit one
//	DELETE  /api/ci/rules/{id}  remove one, revoking its live sessions
//	POST    /api/ci/rules/test  dry-run a rule against a claim set
//	GET     /api/ci/sessions    live sessions and their spend
//	DELETE  /api/ci/sessions/{id}  revoke one now
//	GET     /api/ci/exchanges   recent federation attempts, accepted and not
//
// # Why the exchange tells the pipeline so little
//
// A refused exchange answers 403 with one sentence and no detail about which
// rule nearly matched or what the allowlist contains. The caller is
// unauthenticated by construction, so every word of explanation is a word an
// attacker enumerating the hub gets for free. The detail exists — it is in
// /api/ci/exchanges, behind RBAC, where the operator who can act on it is.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/ciauth"
	"github.com/blechschmidt/cloop/pkg/claudeproxy"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// maxCIAssertionBytes bounds the exchange request body. The assertion inside
// is bounded again by pkg/ciauth; this is the outer guard on an endpoint that
// answers before authentication.
const maxCIAssertionBytes = 64 << 10

// ---------------------------------------------------------------------------
// The exchange
// ---------------------------------------------------------------------------

type ciExchangeRequest struct {
	// Token is the forge's OIDC assertion. `id_token` is accepted as an
	// alias because that is what the OIDC specification calls it and what
	// several CI helper actions name their output.
	Token   string `json:"token"`
	IDToken string `json:"id_token"`
	// Runs asks for a session that starts runs in the cloop sandboxes the
	// pipeline's rule names (Task 20548) rather than one that relays to
	// Anthropic. Each kind of rule mints only its own kind, and refuses the
	// other with a sentence saying which the pipeline should ask for.
	Runs bool `json:"runs"`
}

type ciExchangeResponse struct {
	Token     string    `json:"token"`
	BaseURL   string    `json:"base_url,omitempty"`
	SessionID string    `json:"session_id"`
	ExpiresAt time.Time `json:"expires_at"`
	ExpiresIn int       `json:"expires_in"`

	Models      []string `json:"models"`
	MaxRequests int      `json:"max_requests"`
	Rule        string   `json:"rule"`
	Pipeline    string   `json:"pipeline"`

	// Env is the exact environment a pipeline needs, so a workflow step is a
	// loop over a map rather than a list of names the author has to know.
	// None for a runs session, which relays nothing.
	Env map[string]string `json:"env,omitempty"`

	// RunsURL is where a runs session starts runs (Task 20548), and
	// Sandboxes the executors they may land on.
	RunsURL   string   `json:"runs_url,omitempty"`
	Sandboxes []string `json:"sandboxes,omitempty"`
}

// handleCIExchange serves POST /api/ci/token.
//
// It is reached without a hub session: the assertion is the credential. Every
// refusal is recorded with the claims that were actually presented, because
// the operator debugging "my pipeline gets a 403" cannot decode the token and
// has nowhere else to look.
func (s *Server) handleCIExchange(w http.ResponseWriter, r *http.Request) {
	svc, err := s.ciSvc()
	if err != nil {
		if errors.Is(err, ciauth.ErrDisabled) {
			s.recordCIExchange(r, statedb.CIExchangeRow{
				Reason: "disabled", Detail: "CI federation is not enabled on this hub"}, nil)
			apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
				"CI federation is not enabled on this hub"))
			return
		}
		s.log().Error(logger.EventAuthz, 0, "ci: build federation service",
			map[string]interface{}{"error": err.Error()})
		s.recordCIExchange(r, statedb.CIExchangeRow{
			Reason: "misconfigured", Detail: err.Error()}, nil)
		// The operator's problem, not the pipeline's, and the pipeline is not
		// told what it is.
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
			"CI federation is not available on this hub"))
		return
	}

	var req ciExchangeRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCIAssertionBytes}) {
		return
	}
	assertion := strings.TrimSpace(req.Token)
	if assertion == "" {
		assertion = strings.TrimSpace(req.IDToken)
	}
	if assertion == "" {
		// Also accept the bearer form, which is what a bare `curl -H
		// "Authorization: Bearer $ID_TOKEN"` sends and what several CI
		// examples reach for first.
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			assertion = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
	}
	if assertion == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"send the pipeline's OIDC token as {\"token\": \"…\"}"))
		return
	}

	claims, err := svc.verifier.Verify(r.Context(), assertion)
	if err != nil {
		s.recordCIExchange(r, statedb.CIExchangeRow{
			Issuer: svc.verifier.Issuer(),
			Reason: "unverified", Detail: err.Error()}, nil)
		apierror.WriteError(w, apierror.New(apierror.CodeUnauthorized,
			"the pipeline's OIDC token was not accepted"))
		return
	}

	rules, err := s.ciRuleSet()
	if err != nil {
		s.log().Error(logger.EventAuthz, 0, "ci: load rules",
			map[string]interface{}{"error": err.Error()})
		s.recordCIExchange(r, statedb.CIExchangeRow{Reason: "rules_unavailable",
			Detail: err.Error()}, claims)
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
			"CI federation is not available on this hub"))
		return
	}
	res := rules.Match(claims)
	if res.Rule == nil {
		detail := fmt.Sprintf("no rule admits this pipeline (%d considered)", res.Considered)
		if len(res.Errors) > 0 {
			// The single most useful line in this whole file. A rule reading
			// a claim the token does not carry looks exactly like "no rule
			// matched" from the pipeline's side, and an operator who cannot
			// tell them apart will rewrite a rule that was nearly right.
			var parts []string
			for id, msg := range res.Errors {
				parts = append(parts, id+": "+msg)
			}
			sort.Strings(parts)
			detail += "; undecidable rules: " + strings.Join(parts, "; ")
		}
		s.recordCIExchange(r, statedb.CIExchangeRow{Reason: "no_rule", Detail: detail}, claims)
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"this pipeline is not on the hub's CI allowlist"))
		return
	}

	// The rule's project's customer may be held (Task 20527): no session is
	// minted for spend its budget, credit or billing stops.
	if hold, herr := s.cachedProjectHold(res.Rule.Project); herr != nil || hold != nil {
		detail := "the customer's standing could not be read: "
		if hold != nil {
			detail = hold.Detail
		} else {
			detail += herr.Error()
		}
		s.recordCIExchange(r, statedb.CIExchangeRow{RuleID: res.Rule.ID, RuleName: res.Rule.Name,
			Reason: "customer_held", Detail: detail}, claims)
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": "this pipeline's project's customer is held: " +
			detail, "code": "customer_budget"})
		return
	}

	// Whether the rule's pipelines run their agent in cloop sandboxes (Task
	// 20548) decides which kind of session it mints, and the pipeline must
	// have asked for that kind: a relay workflow pointed at a sandboxed rule,
	// or a runs workflow at one with no sandbox, is told so here rather than
	// failing one step later with an error about something else.
	if sandboxed := res.Rule.Sandboxed; sandboxed != req.Runs {
		msg := "this pipeline's rule runs its agent in a cloop sandbox: exchange with {\"runs\": true} and start " +
			"a run at " + s.ciRunsURL(r) + " instead of relaying"
		reason := "wants_relay"
		if !sandboxed {
			msg = "this pipeline's rule relays: exchange without \"runs\" and call Anthropic through " +
				"ANTHROPIC_BASE_URL; the rule starts no runs"
			reason = "wants_runs"
		}
		s.recordCIExchange(r, statedb.CIExchangeRow{RuleID: res.Rule.ID, RuleName: res.Rule.Name,
			Reason: reason, Detail: msg}, claims)
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": msg, "code": "ci_session_kind"})
		return
	}

	if !req.Runs && svc.proxy == nil {
		// The operator's problem, not the pipeline's, as a build failure was
		// before the service could run without a relay.
		s.recordCIExchange(r, statedb.CIExchangeRow{RuleID: res.Rule.ID, RuleName: res.Rule.Name,
			Reason: "misconfigured", Detail: svc.noRelay}, claims)
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "CI federation is not available on this hub"))
		return
	}

	models := res.Rule.Policy.Models
	if len(models) == 0 {
		models = svc.models
	}
	policy := claudeproxy.Policy{
		Models:          models,
		MaxOutputTokens: res.Rule.Policy.MaxOutputTokens,
		MaxRequests:     res.Rule.Policy.Requests(),
	}
	if req.Runs {
		// Relays nothing; no models either, so a build that predates RunsOnly
		// refuses its messages as well.
		models = nil
		policy = claudeproxy.Policy{RunsOnly: true, MaxRequests: res.Rule.Policy.Requests()}
	}
	// The verified claims are recorded with the session (Task 20390), so a
	// hub process that restores it after this one stops can hold it to its
	// rule as the rule stands then. The token's signature is not kept.
	claimsDoc, err := json.Marshal(claims.All)
	if err != nil {
		claimsDoc = nil
	}
	minted, err := svc.reg.Mint(claudeproxy.MintRequest{
		Policy:     policy,
		RuleID:     res.Rule.ID,
		RuleName:   res.Rule.Name,
		Project:    res.Rule.Project,
		Subject:    claims.Subject,
		Repository: claims.Repository,
		Ref:        claims.Ref,
		Workflow:   claims.Workflow,
		Actor:      claims.Actor,
		RunID:      claims.RunID,
		RunURL:     claims.RunURL(""),
		TTL:        res.Rule.Policy.TTL(),
		Claims:     claimsDoc,
	})
	if err != nil {
		s.log().Error(logger.EventAuthz, 0, "ci: mint session",
			map[string]interface{}{"error": err.Error()})
		s.recordCIExchange(r, statedb.CIExchangeRow{
			RuleID: res.Rule.ID, RuleName: res.Rule.Name,
			Reason: "mint_failed", Detail: err.Error()}, claims)
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
			"the hub could not issue a CI session"))
		return
	}

	kind := "session"
	if req.Runs {
		kind = "runs session"
	}
	s.recordCIExchange(r, statedb.CIExchangeRow{
		Accepted: true, RuleID: res.Rule.ID, RuleName: res.Rule.Name,
		SessionID: minted.Session.ID,
		Detail: fmt.Sprintf("%s for %s, %d requests, expires %s", kind,
			claims.Label(), minted.Session.Policy.MaxRequests,
			minted.Session.ExpiresAt.UTC().Format(time.RFC3339))}, claims)
	s.touchCIRule(res.Rule.ID)

	// The one place the session token is written out. It is returned over the
	// same TLS connection the assertion arrived on and is never stored.
	resp := ciExchangeResponse{
		Token:       minted.Token,
		SessionID:   minted.Session.ID,
		ExpiresAt:   minted.Session.ExpiresAt,
		ExpiresIn:   int(time.Until(minted.Session.ExpiresAt).Seconds()),
		Models:      models,
		MaxRequests: minted.Session.Policy.MaxRequests,
		Rule:        res.Rule.Name,
		Pipeline:    claims.Label(),
	}
	if req.Runs {
		resp.RunsURL, resp.Models = s.ciRunsURL(r), []string{}
		// Where its runs may land, for the job's log; a read error leaves it
		// out and decides nothing.
		if ids, err := s.ciRuleSandboxIDs(res.Rule.ID); err == nil {
			resp.Sandboxes = ids
		}
	} else {
		baseURL := s.ciBaseURL(r)
		resp.BaseURL = baseURL
		resp.Env = map[string]string{
			"ANTHROPIC_BASE_URL":   baseURL,
			"ANTHROPIC_AUTH_TOKEN": minted.Token,
		}
	}
	jsonOK(w, resp)
}

// handleCIRelay serves the Anthropic relay subtree.
//
// It is reached without a hub session: the session token minted above is the
// credential, and pkg/claudeproxy authenticates it.
func (s *Server) handleCIRelay(w http.ResponseWriter, r *http.Request) {
	svc, err := s.ciSvc()
	if err != nil {
		// Shaped as an Anthropic API error so an SDK surfaces the sentence
		// rather than "unexpected response body".
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "api_error",
				"message": "CI federation is not available on this hub",
			},
		})
		return
	}
	if svc.proxy == nil {
		// No credential to relay with (Task 20548: the service runs for the
		// pipelines whose rule names sandboxes). Said as the exchange says it.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type":  "error",
			"error": map[string]any{"type": "api_error", "message": "CI federation is not available on this hub"},
		})
		return
	}
	svc.proxy.ServeHTTP(w, r)
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

// ciRuleSet loads and prepares the stored allowlist.
func (s *Server) ciRuleSet() (*ciauth.RuleSet, error) {
	rows, err := s.listCIRuleRows()
	if err != nil {
		return nil, err
	}
	rules := make([]ciauth.Rule, 0, len(rows))
	for _, row := range rows {
		rules = append(rules, ciRuleFromRow(row))
	}
	return ciauth.NewRuleSet(rules), nil
}

func (s *Server) listCIRuleRows() ([]statedb.CIPipelineRuleRow, error) {
	db, err := s.controlPlaneDB()
	if err != nil {
		return nil, err
	}
	defer db.Close() //nolint:errcheck // read-only
	return db.ListCIPipelineRules()
}

func ciRuleFromRow(row statedb.CIPipelineRuleRow) ciauth.Rule {
	return ciauth.Rule{
		ID:      row.ID,
		Name:    row.Name,
		Enabled: row.Enabled,
		Match: ciauth.Matcher{
			Repository:  row.Repository,
			Ref:         row.Ref,
			Workflow:    row.Workflow,
			Environment: row.Environment,
			Actor:       row.Actor,
			EventName:   row.EventName,
			Condition:   row.Condition,
		},
		Policy: ciauth.GrantPolicy{
			Models:          row.Models,
			MaxRequests:     row.MaxRequests,
			MaxOutputTokens: row.MaxOutputTokens,
			TTLSeconds:      row.TTLSeconds,
		},
		Project:       row.Project,
		Sandboxed:     row.Sandboxed,
		CreatedBy:     row.CreatedBy,
		CreatedAt:     row.CreatedAt,
		UpdatedAt:     row.UpdatedAt,
		LastMatchedAt: row.LastMatchedAt,
	}
}

func ciRowFromRule(r ciauth.Rule) statedb.CIPipelineRuleRow {
	return statedb.CIPipelineRuleRow{
		ID:              r.ID,
		Name:            r.Name,
		Enabled:         r.Enabled,
		Repository:      r.Match.Repository,
		Ref:             r.Match.Ref,
		Workflow:        r.Match.Workflow,
		Environment:     r.Match.Environment,
		Actor:           r.Match.Actor,
		EventName:       r.Match.EventName,
		Condition:       r.Match.Condition,
		Models:          r.Policy.Models,
		MaxRequests:     r.Policy.MaxRequests,
		MaxOutputTokens: r.Policy.MaxOutputTokens,
		TTLSeconds:      r.Policy.TTLSeconds,
		Project:         r.Project,
		Sandboxed:       r.Sandboxed,
		CreatedBy:       r.CreatedBy,
		CreatedAt:       r.CreatedAt,
		UpdatedAt:       r.UpdatedAt,
		LastMatchedAt:   r.LastMatchedAt,
	}
}

// ciRuleView is a rule as the panel sees it.
type ciRuleView struct {
	statedb.CIPipelineRuleRow
	// Broken reports why a stored rule is not in force. Empty means it is.
	Broken string `json:"broken,omitempty"`
	// EffectiveModels is what this rule actually grants once the hub default
	// has been applied, so the panel does not have to reimplement the rule.
	EffectiveModels []string `json:"effective_models"`
	EffectiveTTL    int      `json:"effective_ttl_seconds"`
	EffectiveMax    int      `json:"effective_max_requests"`
	// LiveSessions counts sessions currently minted under this rule.
	LiveSessions int `json:"live_sessions"`
	// Sandboxes are the executors whose access list names the rule (Task
	// 20548): its pipelines run their payload there and get no relay of their
	// own.
	Sandboxes []ciSandboxView `json:"sandboxes"`
}

type ciRulesResponse struct {
	Rules []ciRuleView `json:"rules"`
	// DefaultModels is what a rule naming no models inherits.
	DefaultModels []string `json:"default_models"`
	Enabled       bool     `json:"enabled"`
}

// handleCIRulesList serves GET /api/ci/rules.
func (s *Server) handleCIRulesList(w http.ResponseWriter, r *http.Request) {
	rows, err := s.listCIRuleRows()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	// Prepared here as well as at exchange time so the panel can show which
	// stored rules are inert. A rule that stopped compiling — because a claim
	// was renamed, or because the row was hand-edited — is invisible
	// otherwise, and its absence reads as "someone deleted my rule".
	set := ciauth.NewRuleSet(func() []ciauth.Rule {
		out := make([]ciauth.Rule, 0, len(rows))
		for _, row := range rows {
			out = append(out, ciRuleFromRow(row))
		}
		return out
	}())
	broken := set.Broken()

	live := map[string]int{}
	if svc := s.ci.svc.Load(); svc != nil {
		for _, sess := range svc.reg.Sessions() {
			live[sess.RuleID]++
		}
	}

	defaults := config.DefaultCIModels
	enabled := false
	if cfg, err := s.loadHubConfig(); err == nil && cfg != nil {
		defaults = cfg.UI.CI.Models()
		enabled = cfg.UI.CI.Enabled
	}

	// A rule's sandboxes are read or the list is refused: an empty list in
	// their place would read as "none", and a form saved from it would take
	// the rule off every executor (Task 20548).
	cp, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	defer cp.Close() //nolint:errcheck
	sandboxes, err := cp.AllPipelineSandboxes()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "read the rules' sandboxes: "+err.Error()))
		return
	}
	views := make([]ciRuleView, 0, len(rows))
	for _, row := range rows {
		rule := ciRuleFromRow(row)
		models := rule.Policy.Models
		if len(models) == 0 {
			models = defaults
		}
		views = append(views, ciRuleView{
			CIPipelineRuleRow: row,
			Broken:            broken[row.ID],
			EffectiveModels:   models,
			EffectiveTTL:      int(rule.Policy.TTL().Seconds()),
			EffectiveMax:      rule.Policy.Requests(),
			LiveSessions:      live[row.ID],
			Sandboxes:         ciSandboxViews(cp, sandboxes[row.ID]),
		})
	}
	jsonOK(w, ciRulesResponse{Rules: views, DefaultModels: defaults, Enabled: enabled})
}

// ciRuleRequest is the wire shape of a create or edit.
type ciRuleRequest struct {
	Name    string `json:"name"`
	Enabled *bool  `json:"enabled"`

	Repository  string `json:"repository"`
	Ref         string `json:"ref"`
	Workflow    string `json:"workflow"`
	Environment string `json:"environment"`
	Actor       string `json:"actor"`
	EventName   string `json:"event_name"`
	Condition   string `json:"condition"`

	Models          []string `json:"models"`
	MaxRequests     int      `json:"max_requests"`
	MaxOutputTokens int      `json:"max_output_tokens"`
	TTLSeconds      int      `json:"ttl_seconds"`
	Project         string   `json:"project"`

	// Sandboxes are the executors the rule's pipelines run their payload in
	// (Task 20548): absent leaves them as they are, empty takes the rule off
	// every executor's access list.
	Sandboxes *[]string `json:"sandboxes"`
	// ConfirmReserve confirms reserving, for CI/CD pipelines, an executor
	// nobody had restricted; ConfirmOpen, opening to everyone one whose only
	// entry the rule was.
	ConfirmReserve bool `json:"confirm_reserve"`
	ConfirmOpen    bool `json:"confirm_open"`
}

func (req ciRuleRequest) toRule(id string) ciauth.Rule {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	models := make([]string, 0, len(req.Models))
	for _, m := range req.Models {
		if t := strings.TrimSpace(m); t != "" {
			models = append(models, t)
		}
	}
	return ciauth.Rule{
		ID:      id,
		Name:    req.Name,
		Enabled: enabled,
		Match: ciauth.Matcher{
			Repository:  req.Repository,
			Ref:         req.Ref,
			Workflow:    req.Workflow,
			Environment: req.Environment,
			Actor:       req.Actor,
			EventName:   req.EventName,
			Condition:   req.Condition,
		},
		Policy: ciauth.GrantPolicy{
			Models:          models,
			MaxRequests:     req.MaxRequests,
			MaxOutputTokens: req.MaxOutputTokens,
			TTLSeconds:      req.TTLSeconds,
		},
		Project: req.Project,
	}
}

// handleCIRuleCreate serves POST /api/ci/rules.
func (s *Server) handleCIRuleCreate(w http.ResponseWriter, r *http.Request) {
	var req ciRuleRequest
	if !decodeSecretsBody(w, r, &req) {
		return
	}
	id, err := newCIRuleID()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, err.Error()))
		return
	}
	rule := req.toRule(id)
	// Validation is pkg/ciauth's, not this layer's. Every refusal it produces
	// is a rule that would have admitted more pipelines than the author meant.
	if err := rule.Validate(); err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}
	now := time.Now().UTC()
	rule.CreatedAt, rule.UpdatedAt = now, now
	rule.CreatedBy = s.grantFor(r).subjectLabel()

	change, ok := s.writeCIRule(w, r, &rule, req, false)
	if !ok {
		return
	}
	s.auditCIRule(r, auditaction.ActionCIRuleCreated, rule, ciSandboxNote(change))
	jsonOK(w, map[string]any{"ok": true, "id": id, "sandboxes": change})
}

// writeCIRule stores rule and, when req names them, its sandboxes (Task
// 20548), in one transaction, having answered the request itself when it is
// refused. The access lists it changed are audited and announced as an edit
// from each executor's Access dialog would be.
func (s *Server) writeCIRule(w http.ResponseWriter, r *http.Request, rule *ciauth.Rule, req ciRuleRequest,
	wasSandboxed bool) (statedb.PipelineSandboxChange, bool) {
	var change statedb.PipelineSandboxChange
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return change, false
	}
	defer db.Close() //nolint:errcheck
	sandboxes, ok := s.planCIRuleSandboxes(w, r, db, rule, ciSandboxPlan{requested: req.Sandboxes,
		wasSandboxed: wasSandboxed, confirmReserve: req.ConfirmReserve, confirmOpen: req.ConfirmOpen})
	if !ok {
		return change, false
	}
	change, err = db.PutCIPipelineRuleSandboxes(ciRowFromRule(*rule), sandboxes, s.auditActor(r))
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return change, false
	}
	s.announcePipelineSandboxChange(r, db, rule.ID, rule.Name, change)
	return change, true
}

// announcePipelineSandboxChange audits and broadcasts each executor whose
// access list a rule write changed.
func (s *Server) announcePipelineSandboxChange(r *http.Request, db *statedb.DB, ruleID, ruleName string, change statedb.PipelineSandboxChange) {
	for _, step := range []struct {
		action string
		ids    []string
	}{{"admit", change.Added}, {"withdraw", change.Removed}} {
		for _, id := range step.ids {
			after, _ := db.ExecutorAudience(id)
			s.auditExecutorAction(r, "audience", id, map[string]any{
				"action":          step.action,
				"principal_kind":  "pipeline",
				"principal_value": ruleID,
				"rule_name":       ruleName,
				"restricted":      len(after) > 0,
				"members":         len(after),
				"pipelines_only":  pipelineOnly(audienceMembers(after)),
				"via":             "ci_rule",
			})
			s.broadcastExecutorUpdate("audience", id)
		}
	}
}

// ciSandboxNote is the audit detail of a rule write's sandboxes.
func ciSandboxNote(change statedb.PipelineSandboxChange) string {
	var parts []string
	if len(change.Added) > 0 {
		parts = append(parts, "reserved for its pipelines: "+strings.Join(change.Added, ", "))
	}
	if len(change.Removed) > 0 {
		parts = append(parts, "no longer theirs: "+strings.Join(change.Removed, ", "))
	}
	return strings.Join(parts, "; ")
}

// handleCIRuleUpdate serves PUT /api/ci/rules/{id}.
func (s *Server) handleCIRuleUpdate(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "rule id is required"))
		return
	}
	var req ciRuleRequest
	if !decodeSecretsBody(w, r, &req) {
		return
	}
	existing, err := s.getCIRule(id)
	if err != nil {
		if errors.Is(err, statedb.ErrCIPipelineRuleNotFound) {
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "no such rule"))
			return
		}
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	rule := req.toRule(id)
	if err := rule.Validate(); err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}
	rule.CreatedAt = existing.CreatedAt
	rule.CreatedBy = existing.CreatedBy
	rule.UpdatedAt = time.Now().UTC()

	change, ok := s.writeCIRule(w, r, &rule, req, existing.Sandboxed)
	if !ok {
		return
	}
	// An edit narrows as often as it widens, and a session minted under the
	// old text would keep spending under a policy that no longer exists. The
	// pipeline re-federates on its next run at the cost of one request. That
	// includes its sandboxes (Task 20548): they decide whether it may relay
	// from the runner at all.
	closed := s.closeCISessionsForRule(id, "rule edited")
	note := fmt.Sprintf("%d live sessions revoked", closed)
	if sb := ciSandboxNote(change); sb != "" {
		note += "; " + sb
	}
	s.auditCIRule(r, auditaction.ActionCIRuleUpdated, rule, note)
	jsonOK(w, map[string]any{"ok": true, "revoked_sessions": closed, "sandboxes": change})
}

// handleCIRuleDelete serves DELETE /api/ci/rules/{id}.
func (s *Server) handleCIRuleDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "rule id is required"))
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	defer db.Close() //nolint:errcheck
	removed, err := db.DeleteCIPipelineRule(id)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	if !removed {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "no such rule"))
		return
	}
	closed := s.closeCISessionsForRule(id, "rule deleted")
	s.auditCIRule(r, auditaction.ActionCIRuleDeleted, ciauth.Rule{ID: id},
		fmt.Sprintf("%d live sessions revoked", closed))
	jsonOK(w, map[string]any{"ok": true, "revoked_sessions": closed})
}

// ciRuleTestRequest dry-runs a rule against a claim set.
type ciRuleTestRequest struct {
	ciRuleRequest
	// Claims is the token payload to test against. Empty uses a
	// representative GitHub Actions claim set, so the common case — "does my
	// condition parse, and does it do roughly what I meant" — needs no input.
	Claims map[string]any `json:"claims"`
}

type ciRuleTestResponse struct {
	Valid   bool     `json:"valid"`
	Error   string   `json:"error,omitempty"`
	Matched bool     `json:"matched"`
	Reason  string   `json:"reason,omitempty"`
	Claims  []string `json:"condition_reads,omitempty"`
}

// handleCIRuleTest serves POST /api/ci/rules/test.
//
// A rule is a security policy typed into a form, and the two questions its
// author has — "will this compile" and "would it admit the pipeline I am
// thinking of" — are otherwise answerable only by pushing a commit and
// watching a workflow fail. This is the cheap answer to both.
func (s *Server) handleCIRuleTest(w http.ResponseWriter, r *http.Request) {
	var req ciRuleTestRequest
	if !decodeSecretsBody(w, r, &req) {
		return
	}
	rule := req.ciRuleRequest.toRule("test")
	rule.Enabled = true
	if err := rule.Validate(); err != nil {
		jsonOK(w, ciRuleTestResponse{Valid: false, Error: err.Error()})
		return
	}
	claims := req.Claims
	if len(claims) == 0 {
		claims = sampleCIClaims()
	}
	probe := &ciauth.Claims{All: claims}
	probe.Repository, _ = claims["repository"].(string)
	probe.Ref, _ = claims["ref"].(string)
	probe.Workflow, _ = claims["workflow"].(string)
	probe.WorkflowRef, _ = claims["workflow_ref"].(string)
	probe.Environment, _ = claims["environment"].(string)
	probe.Actor, _ = claims["actor"].(string)
	probe.EventName, _ = claims["event_name"].(string)
	probe.Subject, _ = claims["sub"].(string)

	matched, err := rule.Matches(probe)
	resp := ciRuleTestResponse{Valid: true, Matched: matched}
	if err != nil {
		// Undecidable, which is neither a match nor a clean decline. Naming
		// it here is what stops an operator shipping a rule that will refuse
		// every real token for a reason they cannot see.
		resp.Matched = false
		resp.Reason = err.Error()
	} else if !matched {
		resp.Reason = "the claim set does not satisfy this rule"
	}
	jsonOK(w, resp)
}

// sampleCIClaims is a representative GitHub Actions payload for the rule
// tester. It is a fixture, not a default: nothing outside the tester reads it.
func sampleCIClaims() map[string]any {
	return map[string]any{
		"iss":                   ciauth.GitHubActionsIssuer,
		"aud":                   ciauth.DefaultAudience,
		"sub":                   "repo:acme/tool:ref:refs/heads/main",
		"repository":            "acme/tool",
		"repository_owner":      "acme",
		"repository_visibility": "private",
		"ref":                   "refs/heads/main",
		"ref_type":              "branch",
		"workflow":              "release",
		"workflow_ref":          "acme/tool/.github/workflows/release.yml@refs/heads/main",
		"actor":                 "dana",
		"event_name":            "push",
		"run_id":                "1234567890",
		"runner_environment":    "github-hosted",
	}
}

func (s *Server) getCIRule(id string) (statedb.CIPipelineRuleRow, error) {
	db, err := s.controlPlaneDB()
	if err != nil {
		return statedb.CIPipelineRuleRow{}, err
	}
	defer db.Close() //nolint:errcheck
	return db.GetCIPipelineRule(id)
}

func (s *Server) touchCIRule(id string) {
	db, err := s.controlPlaneDB()
	if err != nil {
		return
	}
	defer db.Close() //nolint:errcheck
	// Advisory. A federation that succeeded must not be reported as failed
	// because a bookkeeping write lost a race with a delete.
	_ = db.TouchCIPipelineRule(id, time.Now().UTC())
}

// closeCISessionsForRule revokes the sessions a rule minted: the live ones
// here, and the records of the ones no process serves right now (Task 20390),
// which would otherwise be restored later under a rule that no longer stands.
// It returns how many it ended.
func (s *Server) closeCISessionsForRule(id, reason string) int {
	n := 0
	if svc := s.ci.svc.Load(); svc != nil {
		n = svc.reg.CloseByRule(id, reason)
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		return n
	}
	defer db.Close() //nolint:errcheck
	return n + closeCISessionRecordsForRule(db, id, reason)
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

type ciSessionView struct {
	ID         string    `json:"id"`
	RuleID     string    `json:"rule_id,omitempty"`
	RuleName   string    `json:"rule_name,omitempty"`
	Project    string    `json:"project,omitempty"`
	Repository string    `json:"repository,omitempty"`
	Ref        string    `json:"ref,omitempty"`
	Workflow   string    `json:"workflow,omitempty"`
	Actor      string    `json:"actor,omitempty"`
	RunURL     string    `json:"run_url,omitempty"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastUsedAt time.Time `json:"last_used_at,omitempty"`
	Models     []string  `json:"models"`

	Remaining int               `json:"remaining_requests"`
	Usage     claudeproxy.Usage `json:"usage"`

	// Suspended marks a recorded session no live hub process serves right
	// now — its holder stopped — which its job's next call restores
	// (Task 20390).
	Suspended bool `json:"suspended,omitempty"`
}

// handleCISessionsList serves GET /api/ci/sessions: the sessions this member
// serves, and the recorded ones no live member serves.
func (s *Server) handleCISessionsList(w http.ResponseWriter, r *http.Request) {
	out := []ciSessionView{}
	served := map[string]bool{}
	if svc := s.ci.svc.Load(); svc != nil {
		for _, sess := range svc.reg.Sessions() {
			served[sess.ID] = true
			out = append(out, ciSessionView{
				ID: sess.ID, RuleID: sess.RuleID, RuleName: sess.RuleName,
				Project: sess.Project, Repository: sess.Repository, Ref: sess.Ref,
				Workflow: sess.Workflow, Actor: sess.Actor, RunURL: sess.RunURL,
				IssuedAt: sess.IssuedAt, ExpiresAt: sess.ExpiresAt,
				LastUsedAt: sess.LastUsed(), Models: sess.Policy.Models,
				Remaining: int(sess.RemainingRequests()), Usage: sess.Usage(),
			})
		}
	}
	out = append(out, s.suspendedCISessionViews(served)...)
	jsonOK(w, map[string]any{"sessions": out})
}

// suspendedCISessionViews renders the open, unexpired session records whose
// holder is not a live hub process.
func (s *Server) suspendedCISessionViews(served map[string]bool) []ciSessionView {
	db, err := s.controlPlaneDB()
	if err != nil {
		return nil
	}
	defer db.Close() //nolint:errcheck
	rows, err := db.ListCISessions(statedb.CISessionFilter{OpenOnly: true})
	if err != nil {
		return nil
	}
	self := leaseHolderID()
	now := time.Now()
	var out []ciSessionView
	for _, row := range rows {
		if served[row.SessionID] || !now.Before(row.ExpiresAt) {
			continue
		}
		if row.Holder != "" && row.Holder != self && ciHolderAlive(row.Holder) {
			continue // served by a live member, which lists it
		}
		rec, _, err := ciRecordOf(row)
		if err != nil {
			continue
		}
		remaining := -1
		if rec.Policy.MaxRequests > 0 {
			remaining = max(rec.Policy.MaxRequests-int(rec.Usage.Requests), 0)
		}
		out = append(out, ciSessionView{
			ID: rec.ID, RuleID: rec.RuleID, RuleName: rec.RuleName, Project: rec.Project,
			Repository: rec.Repository, Ref: rec.Ref, Workflow: rec.Workflow, Actor: rec.Actor,
			RunURL: rec.RunURL, IssuedAt: rec.IssuedAt, ExpiresAt: rec.ExpiresAt, LastUsedAt: rec.LastUsed,
			Models: rec.Policy.Models, Remaining: remaining, Usage: rec.Usage, Suspended: true,
		})
	}
	return out
}

// handleCISessionRevoke serves DELETE /api/ci/sessions/{id}: a session this
// member serves is closed here; one a live peer serves is closed there; one no
// live process serves has its record ended, so its job's next call is refused
// rather than restored (Task 20390).
func (s *Server) handleCISessionRevoke(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	const reason = "revoked by operator"
	if svc := s.ci.svc.Load(); svc != nil && svc.reg.Close(id, reason) == nil {
		// Closed here, and never restored here. Its record is closed too,
		// whoever it names — a close that did not land would leave the
		// session restorable by the next process to receive its job's call.
		if _, err := s.closeCISessionRecord(id, reason, true); err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
				"the session was revoked on this hub process, but its record could not be closed, so "+
					"another process could still restore it: "+err.Error()))
			return
		}
		s.auditCIRule(r, auditaction.ActionCISessionRevoked, ciauth.Rule{ID: id}, reason)
		jsonOK(w, map[string]any{"ok": true})
		return
	}
	if n := s.clusterNode(); n != nil {
		if _, forwarded := peerCallFrom(r); !forwarded {
			if o, found, err := n.Lookup(ownerCISession, id); err == nil && found && !o.Self && o.Alive {
				s.forwardTo(w, r, o.Member)
				return
			}
		}
	}
	// No live process claims to serve it: end its record, whoever it names.
	// A process that holds the record without serving the session — one whose
	// restore failed part-way — finds it closed when it tries again.
	closed, err := s.closeCISessionRecord(id, reason, false)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	if !closed {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "no such session"))
		return
	}
	s.auditCIRule(r, auditaction.ActionCISessionRevoked, ciauth.Rule{ID: id},
		"revoked by operator while no hub process served it")
	jsonOK(w, map[string]any{"ok": true})
}

// closeCISessionRecord ends session id's record whoever holds it, writes the
// close row no registry will — closedHere: this process's registry just
// closed the session, and wrote its own — and reports whether an open record
// was closed. A holder still serving it stops at its next checkpoint, finding
// the record gone.
func (s *Server) closeCISessionRecord(id, reason string, closedHere bool) (bool, error) {
	db, err := s.controlPlaneDB()
	if err != nil {
		return false, err
	}
	defer db.Close() //nolint:errcheck
	row, err := db.GetCISession(id)
	if errors.Is(err, statedb.ErrCISessionNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !row.Open() {
		return false, nil
	}
	ok, err := db.CloseCISessionAny(id, time.Now().UTC(), reason)
	if err != nil || !ok {
		return false, err
	}
	if !closedHere {
		appendCIRecordEnd(db, row, reason)
	}
	return true, nil
}

// handleCIExchanges serves GET /api/ci/exchanges.
func (s *Server) handleCIExchanges(w http.ResponseWriter, r *http.Request) {
	db, err := s.controlPlaneDB()
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	defer db.Close() //nolint:errcheck
	rows, err := db.ListCIExchanges(100)
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, err.Error()))
		return
	}
	if rows == nil {
		rows = []statedb.CIExchangeRow{}
	}
	jsonOK(w, map[string]any{"exchanges": rows})
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

type ciSettingsView struct {
	Enabled          bool     `json:"enabled"`
	Issuer           string   `json:"issuer"`
	Audience         string   `json:"audience"`
	ClockSkewSeconds int      `json:"clock_skew_seconds"`
	DefaultModels    []string `json:"default_models"`
	UpstreamBaseURL  string   `json:"upstream_base_url,omitempty"`

	// Upstream describes the credential without revealing it, and
	// UpstreamReady is what the panel needs to warn before a pipeline finds
	// out: a hub with federation on and nothing to relay with answers every
	// exchange with a 503.
	Upstream      string `json:"upstream"`
	UpstreamReady bool   `json:"upstream_ready"`

	// BaseURL is what a pipeline should set ANTHROPIC_BASE_URL to.
	BaseURL string `json:"base_url"`

	// Error is the most recent build failure, if the service will not start.
	Error string `json:"error,omitempty"`

	// Snippet is a ready-to-paste workflow step.
	Snippet string `json:"snippet"`
	// RunsSnippet is the workflow for a rule with sandboxes (Task 20548): the
	// job hands the hub a task to run in the sandbox and waits for it.
	RunsSnippet string `json:"runs_snippet"`
}

// handleCISettings serves GET /api/ci/config.
func (s *Server) handleCISettings(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, s.ciSettings(r))
}

func (s *Server) ciSettings(r *http.Request) ciSettingsView {
	view := ciSettingsView{
		Issuer:           ciauth.GitHubActionsIssuer,
		Audience:         ciauth.DefaultAudience,
		ClockSkewSeconds: config.CIClockSkewDefault,
		DefaultModels:    config.DefaultCIModels,
		BaseURL:          s.ciBaseURL(r),
	}
	cfg, err := s.loadHubConfig()
	if err == nil && cfg != nil {
		c := cfg.UI.CI
		view.Enabled = c.Enabled
		if v := strings.TrimSpace(c.Issuer); v != "" {
			view.Issuer = v
		}
		if v := strings.TrimSpace(c.Audience); v != "" {
			view.Audience = v
		}
		view.ClockSkewSeconds = c.ClockSkew()
		view.DefaultModels = c.Models()
		view.UpstreamBaseURL = c.UpstreamBaseURL

		up := claudeproxy.Upstream{BaseURL: c.UpstreamBaseURL}
		if tok := strings.TrimSpace(c.UpstreamAuthToken); tok != "" {
			up.AuthToken = tok
		} else {
			up.APIKey = strings.TrimSpace(cfg.Anthropic.APIKey)
		}
		view.Upstream = up.Redacted()
		view.UpstreamReady = up.Validate() == nil
	}
	if p := s.ci.lastErr.Load(); p != nil {
		view.Error = *p
	} else if svc := s.ci.svc.Load(); svc != nil && svc.noRelay != "" {
		view.Error = svc.noRelay
	}
	view.Snippet = ciWorkflowSnippet(view.BaseURL, view.Audience)
	view.RunsSnippet = ciRunsWorkflowSnippet(view.BaseURL, view.Audience)
	return view
}

type ciSettingsRequest struct {
	Enabled          *bool    `json:"enabled"`
	Issuer           *string  `json:"issuer"`
	Audience         *string  `json:"audience"`
	ClockSkewSeconds *int     `json:"clock_skew_seconds"`
	DefaultModels    []string `json:"default_models"`
	UpstreamBaseURL  *string  `json:"upstream_base_url"`
}

// handleCISettingsSave serves PUT /api/ci/config.
func (s *Server) handleCISettingsSave(w http.ResponseWriter, r *http.Request) {
	var req ciSettingsRequest
	if !decodeSecretsBody(w, r, &req) {
		return
	}

	hubConfigMu.Lock()
	// Write where this hub reads (Task 20364). ciEnabled and the relay read
	// the hub's effective configuration, so with an overlay a save into
	// config.yaml would be shadowed by it, and the panel would report a
	// change the hub is not running under. It would also hand the setting
	// to any other dashboard sharing the directory. The destination is
	// chosen before loading, so config.yaml is only ever rewritten from
	// itself.
	save, err := s.beginHubSettingsSave()
	if err != nil {
		hubConfigMu.Unlock()
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "load hub config"))
		return
	}
	cfg := save.Config
	was := cfg.UI.CI.Enabled
	if req.Enabled != nil {
		cfg.UI.CI.Enabled = *req.Enabled
	}
	if req.Issuer != nil {
		cfg.UI.CI.Issuer = strings.TrimSpace(*req.Issuer)
	}
	if req.Audience != nil {
		cfg.UI.CI.Audience = strings.TrimSpace(*req.Audience)
	}
	if req.ClockSkewSeconds != nil {
		cfg.UI.CI.ClockSkewSeconds = *req.ClockSkewSeconds
	}
	if req.DefaultModels != nil {
		models := make([]string, 0, len(req.DefaultModels))
		for _, m := range req.DefaultModels {
			if t := strings.TrimSpace(m); t != "" {
				models = append(models, t)
			}
		}
		cfg.UI.CI.DefaultModels = models
	}
	if req.UpstreamBaseURL != nil {
		cfg.UI.CI.UpstreamBaseURL = strings.TrimSpace(*req.UpstreamBaseURL)
	}

	// Refuse a configuration that could not work, rather than saving it and
	// letting the first pipeline discover it. The verifier's own constructor
	// is the check: it is the one that will run at exchange time.
	if cfg.UI.CI.Enabled {
		issuer := strings.TrimSpace(cfg.UI.CI.Issuer)
		if issuer == "" {
			issuer = ciauth.GitHubActionsIssuer
		}
		audience := strings.TrimSpace(cfg.UI.CI.Audience)
		if audience == "" {
			audience = ciauth.DefaultAudience
		}
		if _, err := ciauth.NewVerifier(ciauth.VerifierConfig{
			Issuer: issuer, Audience: audience,
		}); err != nil {
			hubConfigMu.Unlock()
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
			return
		}
	}

	if err := save.commit(func(overlay string) error {
		return config.SaveUIInstanceCI(overlay, cfg.UI.CI)
	}); err != nil {
		hubConfigMu.Unlock()
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, err.Error()))
		return
	}
	hubConfigMu.Unlock()

	// Turning the feature off must stop the pipelines already federated, not
	// just the ones that have not asked yet. Any other setting change is
	// picked up by the fingerprint on the next exchange.
	if was && !cfg.UI.CI.Enabled {
		s.ci.mu.Lock()
		if old := s.ci.svc.Swap(nil); old != nil {
			old.shutdown("CI federation disabled", s.ciSessionServed)
		}
		s.ci.mu.Unlock()
		// And this instance's recorded sessions no live hub process serves
		// (Task 20390) — its predecessor's suspended ones — so turning
		// federation back on brings none back. Another instance keeps to its
		// own ui.ci.enabled: one reading this configuration ends its own as
		// soon as the notice below reaches it, one whose overlay sets it
		// otherwise does not.
		if db, err := s.controlPlaneDB(); err == nil {
			closeDormantCISessionRecords(db, s.ciInstance(), "CI federation disabled", s.ciSessionServed)
			_ = db.Close()
		}
	}
	// The other members re-read their own configuration now rather than at
	// their next checkpoint tick.
	s.publishInvalidate(invalidateCIConfig, nil)
	s.auditCIRule(r, auditaction.ActionCIConfigUpdated, ciauth.Rule{},
		fmt.Sprintf("enabled=%v issuer=%q audience=%q",
			cfg.UI.CI.Enabled, cfg.UI.CI.Issuer, cfg.UI.CI.Audience))
	jsonOK(w, s.ciSettings(r))
}

// ciWorkflowSnippet renders the GitHub Actions step an operator pastes.
//
// Generated rather than documented because the two values that vary — this
// hub's URL and its audience — are exactly the two an operator gets wrong, and
// a snippet they can copy is the difference between the feature working on the
// first try and a support conversation about 401s.
//
// The federation step fails on every way federation can fail (Task 20353). A
// step run with GitHub's default `bash -e` ignores a failing curl on the left of
// a pipe, and `jq -r` prints "null" for a field an error body does not have, so
// the first version of this snippet turned a refused exchange — or a job
// without `id-token: write` — into a green step that exported
// ANTHROPIC_BASE_URL=null, and the job failed at the agent step with Claude
// Code's "Invalid URL", which names neither cause. Values are also assigned
// before they are echoed, because a command substitution inside echo's
// arguments cannot fail the step.
//
// The agent step names its model because Claude Code's own default moves
// between releases, and `npx -y` always runs the newest: 2.1.81 asked for
// claude-sonnet-4-6, which the hub's default allowlist admits, and 2.1.282 asks
// for claude-opus-5-5, which the relay refuses on the first call.
// tests/ciworkflow runs this snippet, verbatim, on a played runner against a
// real hub and a real Claude Code.
func ciWorkflowSnippet(baseURL, audience string) string {
	hub := strings.TrimSuffix(baseURL, ciMountPath)
	return `permissions:
  id-token: write   # required: lets the job mint an OIDC token
  contents: read

steps:
  - uses: actions/checkout@v5
  - name: Federate with cloop
    run: |
      set -euo pipefail
      : "${ACTIONS_ID_TOKEN_REQUEST_URL:?the job needs permissions: id-token: write}"
      ID_TOKEN=$(curl -fsS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=` + audience + `" | jq -er .value)
      RESP=$(curl -sS --fail-with-body -X POST ` + hub + `/api/ci/token \
        -H 'content-type: application/json' \
        -d "{\"token\":\"$ID_TOKEN\"}") || {
        echo "::error::cloop issued no session: $(jq -r '.error | .message? // .' <<<"$RESP" 2>/dev/null)"
        exit 1
      }
      TOKEN=$(jq -er .token <<<"$RESP")
      BASE_URL=$(jq -er .base_url <<<"$RESP")
      echo "::add-mask::$TOKEN"
      echo "ANTHROPIC_BASE_URL=$BASE_URL" >> "$GITHUB_ENV"
      echo "ANTHROPIC_AUTH_TOKEN=$TOKEN" >> "$GITHUB_ENV"
  - name: Run the agent
    # a model the rule admits: Claude Code's own default can be one the allowlist refuses
    run: npx -y @anthropic-ai/claude-code --model sonnet -p "review the diff and fix any bug you find"`
}

// ciRunsWorkflowSnippet renders the GitHub Actions job for a rule with
// sandboxes (Task 20548): the job federates for a runs session, hands the hub
// the agent's task, and waits for it to finish in the sandbox. It holds no
// Anthropic credential and runs no agent itself.
//
// Each step fails the way the relay snippet's does (ciWorkflowSnippet): a
// refused exchange or run prints the hub's sentence, and the job fails unless
// the task ends done. The wait polls the task's status every fifteen seconds;
// it ends when the task does, or when the session's lifetime runs out and the
// hub stops answering it.
func ciRunsWorkflowSnippet(baseURL, audience string) string {
	hub := strings.TrimSuffix(baseURL, ciMountPath)
	return `permissions:
  id-token: write   # required: lets the job mint an OIDC token
  contents: read

steps:
  - name: Run the agent in a cloop sandbox
    run: |
      set -euo pipefail
      : "${ACTIONS_ID_TOKEN_REQUEST_URL:?the job needs permissions: id-token: write}"
      ID_TOKEN=$(curl -fsS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=` + audience + `" | jq -er .value)
      RESP=$(curl -sS --fail-with-body -X POST ` + hub + `/api/ci/token \
        -H 'content-type: application/json' \
        -d "{\"token\":\"$ID_TOKEN\",\"runs\":true}") || {
        echo "::error::cloop issued no session: $(jq -r '.error | .message? // .' <<<"$RESP" 2>/dev/null)"
        exit 1
      }
      TOKEN=$(jq -er .token <<<"$RESP")
      echo "::add-mask::$TOKEN"
      TASK=$(jq -n --arg title "Review $GITHUB_SHA" \
        --arg description "review the diff and fix any bug you find" '{title: $title, description: $description}')
      RUN=$(curl -sS --fail-with-body -X POST ` + hub + `/api/ci/runs \
        -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' -d "$TASK") || {
        echo "::error::cloop started no run: $(jq -r '.error | .message? // .' <<<"$RUN" 2>/dev/null)"
        exit 1
      }
      echo "cloop: $(jq -r '.run + " on " + (.executor_id // "?") + (if .reason then ": " + .reason else "" end)' <<<"$RUN")"
      STATUS_URL=$(jq -er .status_url <<<"$RUN")
      while :; do
        VIEW=$(curl -fsS --retry 3 -H "Authorization: Bearer $TOKEN" "$STATUS_URL")
        [ "$(jq -r .finished <<<"$VIEW")" = true ] && break
        sleep 15
      done
      jq -r '.result // ""' <<<"$VIEW"
      [ "$(jq -r .status <<<"$VIEW")" = done ] || { echo "::error::the task ended $(jq -r .status <<<"$VIEW")"; exit 1; }`
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

// recordCIExchange stores a federation attempt and mirrors it into the audit
// trail.
//
// Storage failures are logged, never returned: an exchange that succeeded must
// not be reported as failed because the debugging log could not be written.
func (s *Server) recordCIExchange(r *http.Request, row statedb.CIExchangeRow, claims *ciauth.Claims) {
	id, err := newCIRuleID()
	if err != nil {
		return
	}
	row.ID = id
	row.At = time.Now().UTC()
	row.RemoteAddr = s.clientIP(r)
	if claims != nil {
		row.Issuer = claims.Issuer
		row.Subject = claims.Subject
		row.Repository = claims.Repository
		row.Ref = claims.Ref
		row.Workflow = claims.Workflow
		row.Actor = claims.Actor
		row.EventName = claims.EventName
		row.RunID = claims.RunID
		row.Claims = claims.All
	}

	db, err := s.controlPlaneDB()
	if err != nil {
		s.log().Warn(logger.EventAuthz, 0, "ci: record exchange",
			map[string]interface{}{"error": err.Error()})
		return
	}
	defer db.Close() //nolint:errcheck
	if err := db.PutCIExchange(row); err != nil {
		s.log().Warn(logger.EventAuthz, 0, "ci: record exchange",
			map[string]interface{}{"error": err.Error()})
		return
	}
	keep := config.CIExchangeKeepDefault
	if cfg, cerr := s.loadHubConfig(); cerr == nil && cfg != nil {
		keep = cfg.UI.CI.ExchangeKeep()
	}
	_, _ = db.PruneCIExchanges(keep)

	kind := claudeproxy.EventExchangeRejected
	if row.Accepted {
		kind = claudeproxy.EventExchangeAccepted
	}
	// Written through the same connection this function already holds, rather
	// than opening a second one: two handles on the SQLite file this process
	// has open contend, and the loser is an audit row nobody notices missing.
	_ = appendCIAuditEvent(db, claudeproxy.Event{
		Kind: kind, SessionID: row.SessionID, RuleID: row.RuleID, RuleName: row.RuleName,
		Subject: row.Subject, Repository: row.Repository, Ref: row.Ref,
		Workflow: row.Workflow, Actor: row.Actor, RunID: row.RunID,
		Reason: claudeproxy.DenyReason(row.Reason), Detail: row.Detail, At: row.At,
	})
}

// auditCIRule records an operator's change to the allowlist.
func (s *Server) auditCIRule(r *http.Request, eventType auditaction.Action, rule ciauth.Rule, detail string) {
	payload, err := json.Marshal(map[string]any{
		"rule_id":    rule.ID,
		"rule_name":  rule.Name,
		"repository": rule.Match.Repository,
		"ref":        rule.Match.Ref,
		"condition":  rule.Match.Condition,
		"models":     rule.Policy.Models,
		"detail":     detail,
	})
	if err != nil {
		payload = []byte(`{}`)
	}
	db, err := statedb.Open(state.DBPath(s.WorkDir))
	if err != nil {
		s.log().Warn(logger.EventAuthz, 0, "ci: audit rule change",
			map[string]interface{}{"error": err.Error()})
		return
	}
	defer db.Close() //nolint:errcheck
	if err := db.AppendAuditEvent(&statedb.AuditEvent{
		Timestamp:  time.Now().UTC(),
		Actor:      s.grantFor(r).subjectLabel(),
		EventType:  string(eventType),
		EntityType: "ci_rule",
		EntityID:   rule.ID,
		Payload:    string(payload),
	}); err != nil {
		s.log().Warn(logger.EventAuthz, 0, "ci: audit rule change",
			map[string]interface{}{"error": err.Error()})
	}
}
