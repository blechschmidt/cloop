package ui

// OIDC single sign-on and per-user project scoping for the web dashboard
// (Task 20152). Everything in this file is inert unless Server.OIDC is set,
// which only happens when ui.oidc.enabled is true in .cloop/config.yaml —
// with OIDC disabled the dashboard behaves exactly as before.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/apitoken"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
)

// oidcEnabled reports whether OIDC authentication is active on this server.
func (s *Server) oidcEnabled() bool {
	return s.OIDC.Enabled()
}

// oidcCallbackPath is the route the authorization-code flow returns to,
// taken from the configured redirect_url. One accessor so the route table
// and any test that walks it cannot disagree about where the callback lives.
func (s *Server) oidcCallbackPath() string {
	return s.OIDC.CallbackPath()
}

// sessionIdentity returns the authenticated dashboard user for the request,
// or nil when OIDC is disabled, the request has no session, or it
// authenticated via the static bearer token instead.
func (s *Server) sessionIdentity(r *http.Request) *oidcauth.Identity {
	return s.OIDC.IdentityFromRequest(r)
}

// identityFromOwner reconstructs the minting user from a token's owner
// binding, so an owner-bound token is filtered by exactly the rules its
// owner's browser session is filtered by — including admin_emails, which is
// read from the live config rather than frozen at mint time.
func identityFromOwner(o *apitoken.Owner) *oidcauth.Identity {
	if o == nil {
		return nil
	}
	return &oidcauth.Identity{
		Sub:    o.Sub,
		Email:  o.Email,
		Name:   o.Name,
		Groups: o.Groups,
		Roles:  o.Roles,
		// What a SCIM directory matches a person by, so a team following a
		// provisioned group finds the link's owner too (Task 20478).
		Username: o.Username,
		OID:      o.OID,
	}
}

// recipientIdentity is the user a request (or a long-lived stream) acts as:
// the session user, or — for a token minted on someone's behalf — that
// someone.
//
// Every per-user filter goes through this rather than sessionIdentity, because
// a delegated token has no session and would otherwise read as nil, which is
// the *unfiltered* case: a display-glasses link would see every tenant's
// projects. Returning the owner instead makes the link show exactly what its
// owner's own dashboard shows.
func (s *Server) recipientIdentity(r *http.Request) *oidcauth.Identity {
	if id := s.sessionIdentity(r); id != nil {
		return id
	}
	return identityFromOwner(tokenFromRequest(r).OwnerBinding())
}

// localViewer is the viewer key for a deployment with no OIDC: one dashboard,
// one person, so their view preferences need a stable name to be stored under.
//
// It cannot collide with a real OwnerKey, which is always either an email
// (contains "@") or "sub:"-prefixed.
const localViewer = "local"

// viewerKey names whose dashboard preferences a request acts on — currently
// which projects to hide. It is the recipient identity's OwnerKey, so a
// delegated token adjusts its owner's view rather than a view of its own,
// and localViewer when OIDC is off.
//
// Distinct from the authorization identity on purpose: preferences are about
// whose screen this is, not what they are allowed to reach. An admin who
// hides a noisy project hides it from their own dashboard only, and hiding
// grants nobody sight of a project they could not already see.
func (s *Server) viewerKey(r *http.Request) string {
	return viewerKeyFor(s.recipientIdentity(r))
}

// viewerKeyFor is viewerKey for a resolved identity, used by the broadcast
// fan-out where recipients are stored rather than re-derived per request.
//
// An identity carrying neither an email nor a subject is treated as no
// identity at all. OwnerKey renders that case as the bare prefix "sub:",
// which is a *shared* key: two unrelated malformed identities would land in
// the same preference bucket and see each other's hidden projects. A
// validated ID token always carries a subject, so this is a guard against
// an identity assembled somewhere other than the token path rather than
// against a real IdP.
func viewerKeyFor(user *oidcauth.Identity) string {
	if user == nil || (user.Email == "" && user.Sub == "") {
		return localViewer
	}
	if key := user.OwnerKey(); key != "" {
		return key
	}
	return localViewer
}

// oidcGate is the authentication path used by authMiddleware when OIDC is
// enabled. Order of acceptance:
//
//  1. /auth/* (the login machinery itself) and static assets pass through.
//  2. A valid session cookie passes.
//  3. The static bearer token (--token / CLOOP_UI_TOKEN) passes — API
//     automation keeps working without a browser session — unless it was
//     retired, which is refused with when, by whom and what to use instead,
//     and not counted as a guess (Task 20406). A *supplied but wrong* token
//     counts toward the per-IP auth-failure lockout exactly like in
//     token-only mode. checkStaticToken decides, for both gates.
//  4. Everything else: browser navigations are redirected to /auth/login,
//     carrying where they were going; API/XHR/WebSocket requests receive 401
//     JSON with the sign-in hint (see signInHintHeader). Requests without
//     credentials do NOT count as auth failures — a fresh browser hitting
//     "/" is the normal login entry point, not an attack.
func (s *Server) oidcGate(next http.Handler, w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if strings.HasPrefix(p, "/auth/") || strings.HasPrefix(p, "/assets/") {
		next.ServeHTTP(w, r)
		return
	}
	if id := s.sessionIdentity(r); id != nil {
		next.ServeHTTP(w, r)
		return
	}
	// A terminal's session credential that no longer resolves (Task 20412) is
	// answered here, as an ended session. Letting it fall through would
	// compare it against the static token — a constant-time compare of a
	// value that was never a guess at it, counted toward the address's
	// lockout, which on a shared NAT locks out the browser beside it too.
	if oidcauth.PresentsCLICredential(r) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		apierror.WriteError(w, apierror.New(apierror.CodeUnauthorized,
			"this terminal's session has ended — it was signed out, revoked, offboarded, or it expired or went "+
				"unused too long. Run `cloop login` again."))
		return
	}
	// A scoped API token authenticates before the static one is considered,
	// so a deployment can migrate to PATs without turning --token off first
	// (Task 20175). authenticateAPIToken writes its own 401 on a supplied
	// but bad token and reports handled=true.
	if r2, ok, handled := s.authenticateAPIToken(w, r); handled {
		return
	} else if ok {
		next.ServeHTTP(w, r2)
		return
	}
	if v := s.checkStaticToken(r); v.presented {
		ip := s.clientIP(r)
		switch {
		case v.admitted && !s.authLockoutActive(ip):
			// Marked as the static token's on admission: a stream opened
			// this way records it, and is never re-authorized as the static
			// token for any other reason (Task 20398).
			s.noteStaticTokenUse(ip)
			next.ServeHTTP(w, admitStaticToken(r))
			return
		case v.retired != nil || v.unverifiable:
			s.refuseStaticToken(w, v, ip)
			return
		case s.staticTokenConfigured():
			s.recordAuthFailure(ip)
			setSignInHint(w)
			jsonErr(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	if wantsHTMLNavigation(r) {
		// Carry where they were going, so a session that lapsed under somebody
		// mid-task — or a bookmark into a project — does not land them back on
		// the project list (Task 20359). oidcauth vets the value before it
		// becomes a redirect.
		http.Redirect(w, r, oidcauth.LoginPath+"?return="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	setSignInHint(w)
	jsonErr(w, "authentication required", http.StatusUnauthorized)
}

// signInHintHeader rides on every 401 an SSO hub sends, naming where a browser
// signs in again (Task 20359).
//
// It is how the dashboard tells "this hub wants an access token" from "this
// session has lapsed, go back through the identity provider" — and it has to
// be on the refusal itself. Asking /api/me instead does not work at the one
// moment it matters: on an SSO hub /api/me needs a session too, so a lapsed
// session cannot ask it anything, and the dashboard fell back to the token
// prompt — a box asking an SSO user for a credential no identity provider
// issues (Task 20330). Nothing new is disclosed: an unauthenticated browser
// navigation to "/" is already redirected to the same path.
const signInHintHeader = "X-Cloop-Sign-In"

// setSignInHint marks a 401 as one a browser answers by signing in again.
func setSignInHint(w http.ResponseWriter) {
	w.Header().Set(signInHintHeader, oidcauth.LoginPath)
}

// wantsHTMLNavigation distinguishes a browser page navigation (redirect to
// the login flow) from API/XHR/EventSource/WebSocket traffic (401 JSON so
// clients fail fast instead of parsing a login page).
func wantsHTMLNavigation(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		!strings.HasPrefix(r.URL.Path, "/api/") &&
		strings.Contains(r.Header.Get("Accept"), "text/html")
}

// ── /auth/* + /api/me handlers ──────────────────────────────────────────────

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !s.oidcEnabled() {
		jsonErr(w, "OIDC authentication is not enabled on this server", http.StatusNotFound)
		return
	}
	recordLoginOutcome(s.OIDC.BeginLogin(w, r))
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.oidcEnabled() {
		jsonErr(w, "OIDC authentication is not enabled on this server", http.StatusNotFound)
		return
	}
	// The login's secrets are in the memory of the hub member that began it
	// (Task 20354).
	if s.routeOIDCCallback(w, r) {
		return
	}
	recordLoginOutcome(s.OIDC.HandleCallback(w, r))
}

// handleOIDCRenew serves the hidden frame that re-asserts a session's claims at
// the identity provider without the user seeing anything (Task 20359).
//
// It writes no JSON, even when OIDC is off: the caller is a frame, and the only
// channel out of one is the document it loads. BeginRenew renders that document
// for every outcome — a nil authenticator included — so the dashboard always
// learns why.
func (s *Server) handleOIDCRenew(w http.ResponseWriter, r *http.Request) {
	s.OIDC.BeginRenew(w, r)
}

// RecordRenewOutcome counts one silent renewal that reached a verdict. Wired
// into the authenticator as Config.RenewObserver by cmd/ui_cmd.go; a function
// rather than a method because it reads nothing from a server.
func RecordRenewOutcome(outcome oidcauth.RenewOutcome) {
	if outcome.Recorded() {
		hubmetrics.OIDCRenewals.Inc(string(outcome))
	}
}

// recordLoginOutcome counts one sign-in attempt that reached a verdict.
//
// Sessions were the only credential path the hub could not graph: a token
// rejection has had two counters since Task 20175, while a hub where every
// human sign-in failed looked identical in a scrape to one where nobody had
// tried. A redirect to the provider is not a verdict and is not counted —
// counting it would make the success ratio depend on how many people opened
// the login page and wandered off.
func recordLoginOutcome(outcome oidcauth.LoginOutcome) {
	if !outcome.Recorded() {
		return
	}
	hubmetrics.OIDCLogins.Inc(string(outcome))
	if outcome == oidcauth.LoginDiscoveryFailed {
		hubmetrics.OIDCDiscoveryFailures.Inc()
	}
}

// ── Identity provider preflight ─────────────────────────────────────────────

// PreflightIdP resolves the identity provider before the listener binds.
//
// Discovery is otherwise lazy, which means a hub pointed at an unreachable,
// misspelled, or wrongly-registered issuer starts green, reports healthy, and
// fails for the first human who tries to sign in — with an error page written
// in the provider's words about a value the provider was never shown. This
// turns that into one line in the hub's own log at the moment an operator is
// watching, naming the issuer and the HTTP status.
//
// It returns an error only when the deployment declared the provider mandatory
// (RequireIdP). Otherwise a failure degrades readiness and nothing more: the
// lazy path is still the retry mechanism, so an IdP that is down for a minute
// recovers on its own, and a hub holding live sessions keeps serving them
// rather than refusing to start over an outage it will outlive.
func (s *Server) PreflightIdP(ctx context.Context) error {
	if !s.oidcEnabled() {
		return nil
	}
	res, err := s.OIDC.Preflight(ctx)
	if err != nil {
		hubmetrics.OIDCDiscoveryFailures.Inc()

		remediation := ""
		var pe *oidcauth.PreflightError
		if errors.As(err, &pe) {
			remediation = pe.Remediation()
		}
		if s.RequireIdP {
			return fmt.Errorf("%w\n  → %s\n  (ui.oidc.require_idp is set, so this is fatal; "+
				"unset it to start anyway and retry on the first sign-in)", err, remediation)
		}
		s.log().Warn(logger.EventAuthz, 0,
			"identity provider preflight failed: nobody will be able to sign in until it resolves",
			map[string]interface{}{
				"issuer":      s.OIDC.Issuer(),
				"error":       err.Error(),
				"remediation": remediation,
			})
		return nil
	}
	s.log().Info(logger.EventAuthz, 0, "identity provider resolved",
		map[string]interface{}{
			"issuer":                 res.Issuer,
			"authorization_endpoint": res.AuthorizationEndpoint,
			"token_endpoint":         res.TokenEndpoint,
			"jwks_uri":               res.JWKSURI,
			"signing_keys":           res.SigningKeys,
		})
	return nil
}

// idpReady is the readiness gate for the identity path: nil once the issuer
// has ever resolved, the last failure until then.
//
// Deliberately one-way. A hub that has resolved its issuer once is configured
// correctly, and a later outage is a different condition: existing sessions
// still authenticate, so flapping the whole hub out of its Service on the
// provider's availability would convert a login outage into a total one.
func (s *Server) idpReady() error {
	if !s.oidcEnabled() {
		return nil
	}
	return s.OIDC.IdPReady()
}

// handleOIDCLogout ends the caller's session here and tells the browser where
// to finish the job at the identity provider.
//
// Returning a redirect target rather than issuing a 302 keeps this callable
// from fetch(): the frontend clears its own state and then navigates. An empty
// "redirect" means the provider advertises no end_session_endpoint, in which
// case the browser's session at the IdP outlives cloop's — the next sign-in
// completes without a prompt, which is worth knowing but is the provider's
// behaviour to change, not something the hub can paper over.
func (s *Server) handleOIDCLogout(w http.ResponseWriter, r *http.Request) {
	if !s.oidcEnabled() {
		jsonErr(w, "OIDC authentication is not enabled on this server", http.StatusNotFound)
		return
	}
	ended := s.OIDC.Logout(w, r)
	jsonOK(w, map[string]interface{}{
		"ok":       true,
		"redirect": s.OIDC.EndSessionURL(),
		// Whether a session ended here, for `cloop logout` (Task 20412): a
		// terminal revokes its own session through this route, and false
		// means there was none left to end.
		"ended": ended != nil,
	})
}

// handleMe reports the caller's authentication status and effective
// permissions so the frontend can decide what to render. With OIDC disabled
// it reports oidc_enabled=false and a full permission set, so the UI gates
// on the same field in every deployment instead of special-casing.
//
// Permissions are resolved for the scope the request names (?project_idx=N)
// so a user who is maintainer on one project and viewer on another sees the
// right controls as they switch tabs.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	scope := s.projectScope(r)
	decision := s.permissionsFor(r, scope)
	body := map[string]interface{}{
		"oidc_enabled": s.oidcEnabled(),
		// Whether a role policy decides what callers may do, or — with SSO on
		// and no policy — every signed-in identity holds everything but
		// executor administration (Task 20395). The request gate's own answer.
		"rbac_enforced": s.authzActive(),
		"role":          string(decision.Role),
		"permissions":   permissionStrings(decision.Permissions()),
		// Global permissions gate the fleet-wide tabs (executors, global
		// budget), which are not about the selected project.
		"global_permissions": permissionStrings(s.permissionsFor(r, authz.GlobalScope).Permissions()),
		// The key this caller's personal secrets are owned under, and the
		// one the hub records as a Kubernetes share's owner: `cloop remote
		// kube share` annotates the objects it creates with it, and revoke
		// deletes only objects so annotated (Task 20420). The caller's own
		// identity; empty where there is none.
		"identity": s.secretViewer(r).Identity,
	}
	// Whether the dashboard offers the Billing tab, and which face (Task
	// 20530): "hub" for a hub administrator's Customers view, "customer" for
	// a customer administrator's own Billing view; absent for everybody else.
	if v := s.billingViewFor(r); v != "" {
		body["billing"] = v
	}
	// The hub's state volume below its free-space floor (Task 20381), for the
	// admin banner. Only for callers who may manage the hub: what it says is
	// for the people who can act on it.
	if v := s.hubDiskBanner(r); v != nil {
		body["hub_disk"] = v
	}
	if !s.oidcEnabled() {
		body["authenticated"] = true
		jsonOK(w, body)
		return
	}
	rec, ok := s.OIDC.SessionFromRequest(r)
	if !ok {
		// Reached with the static bearer token (automation clients).
		body["authenticated"] = false
		jsonOK(w, body)
		return
	}
	id := &rec.Identity
	body["authenticated"] = true
	body["sub"] = id.Sub
	body["email"] = id.Email
	body["name"] = id.Name
	body["admin"] = s.OIDC.IsAdmin(id)
	// browser or cli (Task 20412): `cloop whoami` says which, and a terminal
	// session's idle window is its own.
	body["session_kind"] = rec.KindName()
	if rec.IsCLI() {
		if idle := s.OIDC.CLIIdleTimeout(); idle > 0 {
			body["idle_timeout_seconds"] = int64(idle / time.Second)
		}
		if rec.Client != "" {
			body["client"] = rec.Client
		}
	}
	addSessionSchedule(body, s.OIDC, rec)
	// Sudo mode (Task 20448): whether this session may take the actions that
	// ask for a recent sign-in, and for how long — absent when the hub asks
	// for none.
	if st := s.OIDC.RecentSignIn(rec); st.Required {
		body["recent_sign_in"] = map[string]any{
			"max_age_seconds":   int64(st.MaxAge / time.Second),
			"remaining_seconds": int64(st.Remaining / time.Second),
		}
	}
	jsonOK(w, body)
}

// addSessionSchedule tells the browser how long this session's authority has
// left, so it can act before that rather than meet it as a refused click
// (Task 20359).
//
//	renew_in_seconds            when to re-assert the claims through
//	                            /auth/renew; present only when the browser
//	                            has to, i.e. the hub holds no refresh token
//	                            for this session (oidcauth.BrowserRenewIn)
//	claim_age_seconds,
//	max_claim_age_seconds       the clock behind it, when the bound is on
//	session_expires_in_seconds  the absolute ceiling, which no renewal lifts
//
// Durations rather than instants: both clocks are the hub's, and a browser
// whose own clock is a few minutes out would schedule against the wrong time.
func addSessionSchedule(body map[string]interface{}, a *oidcauth.Authenticator, rec oidcauth.SessionRecord) {
	c := a.SessionClock(rec)
	if c.MaxClaimAge > 0 {
		body["claim_age_seconds"] = int64(c.ClaimAge / time.Second)
		body["max_claim_age_seconds"] = int64(c.MaxClaimAge / time.Second)
	}
	if c.Renew {
		body["renew_in_seconds"] = int64(c.RenewIn / time.Second)
	}
	if c.HasExpiry {
		body["session_expires_in_seconds"] = int64(c.ExpiresIn / time.Second)
	}
}

// permissionStrings renders a permission slice for JSON. It returns an empty
// (non-nil) slice for the deny case so the frontend always receives an array
// and can call .includes() without a null guard.
func permissionStrings(perms []authz.Permission) []string {
	out := make([]string, 0, len(perms))
	for _, p := range perms {
		out = append(out, string(p))
	}
	return out
}

// ── Per-user project scoping ────────────────────────────────────────────────

// identityCanSeeEntry reports whether user may see entry (Task 20478,
// access.go). A project somebody owns is private: visible to its owner, the
// hub's administrators, the people and teams it was shared with, and whoever a
// binding naming it admits. A project nobody owns is visible to everyone, and
// the role policy decides what each may do there. A nil user means either OIDC
// is off or the caller authenticated via the static bearer token — both see
// everything.
func (s *Server) identityCanSeeEntry(user *oidcauth.Identity, entry multiui.ProjectEntry) bool {
	return s.viewerSees(s.viewerFor(user), entry, nil)
}

// filterEntriesForIdentity returns the subset of entries visible to user,
// preserving order. The returned slice is freshly allocated only when
// filtering actually removes something.
func (s *Server) filterEntriesForIdentity(user *oidcauth.Identity, entries []multiui.ProjectEntry) []multiui.ProjectEntry {
	if !s.oidcEnabled() || user == nil {
		return entries
	}
	v := s.viewerFor(user)
	if v.all || v.admin {
		return entries
	}
	names := projectNamesByPath(entries)
	visible := entries[:0:0]
	for _, e := range entries {
		if s.viewerSees(v, e, names) {
			visible = append(visible, e)
		}
	}
	return visible
}

// visibleProjectEntries is the request-scoped project list: with OIDC
// enabled the entries (and therefore the project_idx namespace used by the
// frontend) are filtered to what the session user may see. resolveWorkDir
// and every /api/projects/{idx} handler resolve indices through this, so
// list rendering and index resolution always agree per user and one user
// can never address another user's project by index.
func (s *Server) visibleProjectEntries(r *http.Request) []multiui.ProjectEntry {
	entries := s.allProjectEntries()
	// A project-scoped API token is filtered regardless of whether OIDC is
	// on: its scope is a property of the credential, not of the deployment's
	// identity configuration (Task 20175). Applied here rather than in each
	// handler because this list *is* the ?project_idx index space that
	// resolveWorkDir maps through — so an out-of-scope project is not merely
	// hidden from the list, it has no index the token could name.
	entries = filterEntriesForToken(tokenFromRequest(r), entries)
	if !s.oidcEnabled() {
		return entries
	}
	// A caller with no project.read hub-wide sees the projects they can read
	// and no others (narrowToReadable, members.go) — and, on a hub with
	// customers, none across the boundary, whatever credential they hold
	// (Task 20522).
	return s.reachableEntries(s.requestTenancy(r),
		s.narrowToReadable(s.grantFor(r), s.filterEntriesForIdentity(s.recipientIdentity(r), entries)))
}

// filterEntriesForToken narrows entries to a token's ProjectScope. A nil token
// or an unscoped one passes everything through untouched.
func filterEntriesForToken(tok *apitoken.Token, entries []multiui.ProjectEntry) []multiui.ProjectEntry {
	if tok == nil || len(tok.ProjectScope) == 0 {
		return entries
	}
	// A feature is in scope when its parent is (features.go): a token scoped
	// to a project is scoped to all of that project's work. Features are
	// listed after every project, so the parents are decided first.
	allowed := make(map[string]bool, len(entries))
	visible := entries[:0:0]
	for _, e := range entries {
		ok := false
		if e.IsFeature() {
			ok = allowed[e.Parent]
		} else {
			ok = tok.AllowsProject(e.Name, e.Path)
			allowed[e.Path] = ok
		}
		if ok {
			visible = append(visible, e)
		}
	}
	return visible
}

// visibilityKey groups broadcast recipients that see the same project list:
// "" for the unfiltered view (OIDC off, static-token clients, admins),
// otherwise a key derived from whatever narrows this recipient. Used to
// marshal each distinct filtered payload once per broadcast instead of once
// per client.
//
// A project-scoped API token contributes its scope to the key, because two
// recipients with different scopes must not share a payload — which is what
// would happen if the key considered only the OIDC identity, since a token
// client has none (Task 20175).
// A token minted on a user's behalf contributes its *owner* here, because
// callers resolve it through recipientIdentity: two links owned by different
// users must not share a payload any more than two browser sessions would.
//
// The key carries the identity's group claims too (Task 20478): a team that
// follows an identity-provider group, or a role mapping on a group that names a
// project, makes what one identity sees depend on its groups, and two sessions
// that disagree about them must not share a payload.
func (s *Server) visibilityKey(user *oidcauth.Identity, tok *apitoken.Token) string {
	key := ""
	if s.oidcEnabled() && user != nil && !s.identityIsHubAdmin(user) {
		key = user.OwnerKey()
		if len(user.Groups) > 0 {
			groups := append([]string(nil), user.Groups...)
			sort.Strings(groups)
			key += "\x00groups:" + strings.Join(groups, "\x00")
		}
	}
	if tok != nil && len(tok.ProjectScope) > 0 {
		key += "\x00tok:" + tok.ID
	}
	return key
}

// projectsPayloadKey is visibilityKey extended with whose *preferences* shape
// the payload, for the broadcast fan-out's marshal-once cache.
//
// visibilityKey alone is not enough once projects can be hidden. It collapses
// every admin, every unscoped-token client and — with OIDC off — every
// browser onto the key "", because authorization gives them all the same
// list. Hiding does not: two admins who hid different projects need different
// payloads, and keying on authorization alone would serve whichever of them
// broadcast first to both.
//
// anyHidden keeps the collapse when nobody has hidden anything, which is the
// overwhelmingly common case and the one the cache exists for.
func (s *Server) projectsPayloadKey(user *oidcauth.Identity, tok *apitoken.Token, anyHidden bool) string {
	key := s.visibilityKey(user, tok)
	if anyHidden {
		key += "\x00view:" + viewerKeyFor(user)
	}
	return key
}

// entriesHaveHidden reports whether any registered project is hidden by
// anyone, i.e. whether per-viewer payloads are needed at all.
func entriesHaveHidden(entries []multiui.ProjectEntry) bool {
	for _, e := range entries {
		if len(e.HiddenFor) > 0 {
			return true
		}
	}
	return false
}

// filterStatusesForRecipient narrows project statuses to what one recipient
// may see, applying both the API-token scope and the OIDC ownership rule, and
// recomputes the aggregate stats over the surviving subset.
//
// Both filters are applied here rather than at each call site because there
// are four of them — the REST list, the SSE stream, the WebSocket stream, and
// the broadcast fan-out — and a project list that leaks is a project list that
// leaked from whichever one was forgotten.
func (s *Server) filterStatusesForRecipient(user *oidcauth.Identity, tok *apitoken.Token, entries []multiui.ProjectEntry, statuses []multiui.ProjectStatus) ([]multiui.ProjectStatus, multiui.AggregateStats) {
	if tok != nil && len(tok.ProjectScope) > 0 {
		// Features follow their parent into or out of scope, as in
		// filterEntriesForToken; they are listed after every project.
		allowed := make(map[string]bool, len(statuses))
		scoped := make([]multiui.ProjectStatus, 0, len(statuses))
		for _, st := range statuses {
			ok := false
			if st.Parent != "" {
				ok = allowed[st.Parent]
			} else {
				ok = tok.AllowsProject(st.Name, st.Path)
				allowed[st.Path] = ok
			}
			if ok {
				scoped = append(scoped, st)
			}
		}
		statuses = scoped
	}
	statuses, stats := s.filterStatusesForIdentity(user, entries, statuses)
	// The same narrowing visibleProjectEntries applies, so the list a
	// recipient is pushed has the indices their requests resolve against.
	if s.oidcEnabled() {
		if narrowed, changed := s.narrowStatusesToReadable(s.recipientGrant(user, tok), entries, statuses); changed {
			statuses, stats = narrowed, multiui.Aggregate(narrowed)
		}
		if narrowed, changed := s.reachableStatuses(s.recipientTenancy(user, tok), statuses); changed {
			statuses, stats = narrowed, multiui.Aggregate(narrowed)
		}
	}
	// Marking runs last, over the set this recipient may actually see, and
	// re-derives the stats because Aggregate discounts hidden projects.
	marked, changed := markHiddenFor(viewerKeyFor(user), entries, statuses)
	if !changed {
		marked = statuses
	} else {
		stats = multiui.Aggregate(marked)
	}
	// Never nil: a recipient who sees no project is sent an empty list, not a
	// null the dashboard cannot read as one (Task 20523).
	if marked == nil {
		marked = []multiui.ProjectStatus{}
	}
	return marked, stats
}

// markHiddenFor returns statuses with Hidden stamped for the projects viewer
// has hidden, reporting whether anything was marked.
//
// It copies before writing rather than stamping in place: statuses aliases
// the server's shared status cache, which every connected client reads. One
// recipient's preference written into it would be served to all of them, and
// concurrently at that.
func markHiddenFor(viewer string, entries []multiui.ProjectEntry, statuses []multiui.ProjectStatus) ([]multiui.ProjectStatus, bool) {
	hidden := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.HiddenForViewer(viewer) {
			hidden[e.Path] = true
		}
	}
	if len(hidden) == 0 {
		return statuses, false
	}
	marked := make([]multiui.ProjectStatus, len(statuses))
	copy(marked, statuses)
	any := false
	for i := range marked {
		if hidden[marked[i].Path] {
			marked[i].Hidden = true
			any = true
		}
	}
	return marked, any
}

// filterStatusesForIdentity returns the project statuses visible to user
// plus the aggregate stats recomputed over that subset. entries supplies
// the ownership metadata (statuses themselves don't carry Owner).
func (s *Server) filterStatusesForIdentity(user *oidcauth.Identity, entries []multiui.ProjectEntry, statuses []multiui.ProjectStatus) ([]multiui.ProjectStatus, multiui.AggregateStats) {
	if !s.oidcEnabled() || user == nil {
		return statuses, multiui.Aggregate(statuses)
	}
	v := s.viewerFor(user)
	if v.all || v.admin {
		return statuses, multiui.Aggregate(statuses)
	}
	names := projectNamesByPath(entries)
	visiblePaths := make(map[string]bool, len(entries))
	for _, e := range entries {
		if s.viewerSees(v, e, names) {
			visiblePaths[e.Path] = true
		}
	}
	filtered := make([]multiui.ProjectStatus, 0, len(statuses))
	for _, st := range statuses {
		if visiblePaths[st.Path] {
			filtered = append(filtered, st)
		}
	}
	return filtered, multiui.Aggregate(filtered)
}
