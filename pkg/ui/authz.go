package ui

// Claim-based RBAC enforcement for the dashboard (Task 20164).
//
// Three pieces live here:
//
//   - authzMiddleware resolves the request's identity into an authz.Subject
//     once and parks it on the request context, so a handler chain that
//     checks several permissions pays for claim extraction once.
//   - require(perm, scope) is the single enforcement point. Route
//     registration supplies the permission (see routes.go), so a route
//     cannot be wired up without stating what it requires.
//   - auditAuthz appends an audit record for every denial and every
//     privileged grant.
//
// Behavior with OIDC disabled is unchanged from before RBAC existed: every
// request is granted everything. Single-tenant local use stays frictionless
// and no existing deployment changes behavior by upgrading.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/apitoken"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/eventlog"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
)

// authzActive reports whether RBAC is in force on this hub: authz.Enforced
// over the running single sign-on switch and resolver, and nothing else
// (Task 20395). Every pkg/ui reporter — /api/me, the Settings panel — asks
// this, so what the hub says about RBAC is what its request gate does;
// tests/arch fails a second copy of the rule.
//
// When RBAC is inactive every request is granted everything, which is
// exactly the pre-RBAC behavior — including the admin_emails check that
// requireExecutorAdmin still applies on top.
func (s *Server) authzActive() bool {
	return authz.Enforced(s.oidcEnabled(), s.Authz)
}

// authzActiveFor is authzActive plus the per-request case that has no
// deployment-wide switch: the caller presented an API token (Task 20175).
//
// A PAT carries its own roles, so enforcing them is not optional the way the
// OIDC-derived policy is. Without this, a scoped token presented to a hub with
// OIDC disabled would hit gate()'s `!authzActive()` short-circuit and be
// granted everything — turning the narrowest credential cloop can issue into
// the broadest one, on exactly the single-tenant deployments most likely to
// hand a token to CI.
//
// The check is a context lookup on a value authMiddleware already resolved, so
// it costs nothing on the request paths that carry no token.
func (s *Server) authzActiveFor(r *http.Request) bool {
	return s.authzActive() || tokenFromRequest(r) != nil
}

// authzGateFor reports whether gate() must run the full permission path for
// this request. It is authzActiveFor plus the runtime binding layer.
//
// Deliberately a *separate* predicate rather than a third clause inside
// authzActiveFor, and the distinction is load-bearing. authzActiveFor answers
// "did a real authorization decision get made for this caller", and callers
// rely on that meaning: requireExecutorAdmin short-circuits on it precisely
// because a true answer means the route gate already required
// executor.manage. A runtime binding does not make that true — a caller the
// binding does not name still resolves through the allow-all bypass — so
// folding it in there would turn writing one deny into fleet-admin for every
// signed-in user on an admin_emails-only hub. It has to mean only what it says.
//
// Here the weaker statement is the right one: once any runtime binding exists,
// "this deployment did not ask cloop to make authorization decisions" is no
// longer true, so the gate must reach require() and let decide() consult the
// deny. Without it the gate returns first and a demotion has no effect on any
// request, which is how the emergency lever would end up attached to nothing
// on exactly the deployments that most need it.
//
// The cost the short-circuit avoids — scope derivation stat-ing every
// registered project — is therefore paid on hubs that have runtime bindings
// and only on those. A hub with a live deny is mid-incident; correctness there
// is worth a stat.
//
// Memberships (Task 20366) join for the same reason and with the same limit:
// once a project has been shared, "nobody asked cloop to decide" is no longer
// true of the identity it was shared with, so the gate has to reach decide()
// and let it apply the granted role. authzActiveFor keeps its narrower meaning.
func (s *Server) authzGateFor(r *http.Request) bool {
	return s.authzActiveFor(r) || s.runtimeBindingsExist() || s.membersExist() || s.customersExist()
}

// runtimeBindingsExist reports whether an operator has written any runtime role
// binding (Task 20248). A slice length behind the source's mutex, served from a
// cache, so a hub with none pays nothing.
func (s *Server) runtimeBindingsExist() bool {
	return s.Authz.HasRuntimeBindings()
}

// subjectFromIdentity converts a validated OIDC identity into the claim
// bundle pkg/authz resolves against.
func subjectFromIdentity(id *oidcauth.Identity) *authz.Subject {
	if id == nil {
		return nil
	}
	return &authz.Subject{
		Sub:      id.Sub,
		Email:    id.Email,
		Groups:   id.Groups,
		Roles:    id.Roles,
		Username: id.Username,
		OID:      id.OID,
	}
}

// subjectFromOwner converts a token's owner binding into the claim bundle
// pkg/authz resolves against. Same shape as subjectFromIdentity — the owner
// binding *is* a stored copy of those claims — so a delegated token and its
// owner's browser session resolve through exactly one code path.
func subjectFromOwner(o *apitoken.Owner) *authz.Subject {
	if o == nil {
		return nil
	}
	return &authz.Subject{
		Sub:      o.Sub,
		Email:    o.Email,
		Groups:   o.Groups,
		Roles:    o.Roles,
		Username: o.Username,
		OID:      o.OID,
	}
}

// grant is the per-request authorization context: the resolved subject plus
// a memo table of decisions keyed by scope. Building it is cheap; resolving
// a scope walks the binding list, so the memo keeps a handler that checks
// several permissions against one project from re-walking it each time.
//
// A grant is created per request and normally used by one goroutine, but
// the WebSocket and SSE handlers fan out, so the memo is mutex-guarded.
type grant struct {
	server  *Server
	subject *authz.Subject

	// token is set when the caller authenticated with an API token. It takes
	// precedence over subject and bypass: a PAT is a self-contained identity
	// and resolves from its own roles, never from the binding table.
	token *apitoken.Token

	// bypass is non-empty when RBAC does not apply to this caller:
	// authz_disabled (OIDC off) or static_token (deployment credential).
	bypass authz.Source

	mu    sync.Mutex
	cache map[authz.Scope]authz.Decision

	// tenancy is where the caller stands at the customer boundary (Task
	// 20522, customers.go), worked out once per grant.
	tenancyOnce sync.Once
	ten         authz.Tenancy
}

// tenancy is where the caller stands at the customer boundary: a token acts
// for its owner, a token nobody owns and every bypass for the operator, and a
// grant with neither a subject nor a bypass — a session that stopped
// resolving — for nobody, who reaches nothing.
func (g *grant) tenancy() authz.Tenancy {
	if g == nil || g.server == nil {
		return authz.Tenancy{Active: true, Confined: true}
	}
	g.tenancyOnce.Do(func() {
		s := g.server
		switch {
		case !s.customersExist():
			g.ten = authz.Tenancy{}
		case g.token != nil && g.token.Owner != nil:
			g.ten = s.subjectTenancy(subjectFromOwner(g.token.Owner))
		case g.token != nil:
			// A token nobody owns is a service credential the operator had
			// minted — or, on a hub without a role policy, anyone in no
			// customer could. It stands where they do: with what no customer
			// owns. Reaching every customer takes a person who administers
			// the hub, or the static token.
			g.ten = authz.Tenancy{Active: true}
		case g.subject != nil:
			g.ten = s.subjectTenancy(g.subject)
		case g.bypass != "":
			g.ten = authz.Tenancy{Active: true, HubWide: true}
		default:
			g.ten = authz.Tenancy{Active: true, Confined: true}
		}
	})
	return g.ten
}

// decide returns the caller's decision for scope: what the role policy,
// project access and the caller's credential give them there, within the
// customer boundary (Task 20522) — nothing on another customer's project or
// executor, and for somebody inside a customer no hub-wide authority beyond
// authz.CustomerCeiling.
func (g *grant) decide(scope authz.Scope) authz.Decision {
	if g == nil {
		// Fail closed: a missing grant must never read as "allowed".
		return authz.Deny(authz.SourceUnauthenticated, "", scope)
	}
	return g.server.customerBound(g.tenancy(), scope, g.decideAccess(scope))
}

// decideAccess is decide without the customer boundary, memoized.
func (g *grant) decideAccess(scope authz.Scope) authz.Decision {
	if g.token != nil {
		// Checked before bypass so that presenting a PAT to a hub with OIDC
		// disabled resolves to the token's own roles rather than to the
		// allow-all local decision. Not memoized: Token.Decision is a slice
		// walk over at most a handful of roles, and skipping the cache keeps
		// the one path that must never read stale authority off a mutex.
		d := g.token.Decision(scope, time.Now())
		// A token minted on a user's behalf — a display-glasses link
		// (Task 20194) — carries roles only as a *ceiling*. What it may
		// actually do is that ceiling intersected with whatever its owner may
		// currently do, resolved from the current policy on every request. So
		// narrowing a user's role narrows every link they hold, immediately,
		// and a delegated credential can never outrank the person it was
		// delegated from. With RBAC inactive there is no policy to resolve
		// against and every identity holds everything, so the intersection
		// would be a no-op — skipped rather than computed.
		//
		// The owner's authority includes their project memberships (Task
		// 20366): a link minted by a member reaches the shared project, and
		// stops reaching it the moment the membership is revoked. Where RBAC
		// is off the owner holds everything they can see, so only a project
		// they reach by membership alone bounds the link.
		if owner := g.token.Owner; owner != nil && g.server.authzActive() {
			d = authz.Intersect(d, g.server.subjectAuthority(subjectFromOwner(owner), scope))
		} else if owner != nil {
			if m, ok := g.server.membershipBinds(subjectFromOwner(owner), scope); ok {
				d = authz.Intersect(d, m)
			}
		}
		// A delegated token outlives the demotion of the person it was minted
		// for unless this is checked outside the authzActive guard above.
		// Intersection already handles it where RBAC is on; where it is off
		// there is no policy to intersect with, and a glasses link held by an
		// account somebody just revoked would keep working. Task 20248.
		if owner := g.token.Owner; owner != nil {
			if b := g.server.Authz.DeniedBy(subjectFromOwner(owner), scope); b != nil {
				return runtimeDenyDecision(b, g.subjectLabel(), scope)
			}
		}
		return d
	}
	// Runtime deny bindings are enforced ahead of every bypass, and this is
	// the only authority check that is. A bypass says "this deployment has not
	// asked cloop to make authorization decisions" — which is a statement
	// about policy, and a deny is not policy, it is containment written by an
	// operator about one account during an incident. Honouring it only on
	// hubs that had already adopted RBAC would leave the emergency demotion
	// missing from exactly the deployments still running on an admin_emails
	// list. See Resolver.DeniedBy.
	if g.subject != nil {
		if b := g.server.Authz.DeniedBy(g.subject, scope); b != nil {
			return runtimeDenyDecision(b, g.subjectLabel(), scope)
		}
	}
	if g.bypass != "" {
		// A project is private (Task 20478): on a hub without a role policy the
		// bypass is everything only on the projects the identity owns or
		// administers as a hub admin, and on anybody else's it is what their
		// shares grant — or nothing. Consulted ahead of the bypass for the
		// deny's reason turned around: the bypass says this deployment has not
		// asked cloop to decide, and for this identity on this project somebody
		// did — by creating it, or by writing down who else may reach it.
		if g.subject != nil {
			if m, ok := g.server.membershipBinds(g.subject, scope); ok {
				return m
			}
		}
		return authz.AllowAll(g.bypass, g.subjectLabel())
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if d, ok := g.cache[scope]; ok {
		return d
	}
	// The policy's answer, unioned with any membership: never a demotion.
	d := g.server.subjectAuthority(g.subject, scope)
	if g.cache == nil {
		g.cache = make(map[authz.Scope]authz.Decision, 4)
	}
	g.cache[scope] = d
	return d
}

// runtimeDenyDecision builds the decision a runtime deny produces: nothing
// granted, with the binding attached so auditAuthz records which one did it
// and require()'s 403 can name a cause an operator can look up.
func runtimeDenyDecision(b *authz.Binding, label string, scope authz.Scope) authz.Decision {
	d := authz.Deny(authz.SourceRuntimeDeny, label, scope)
	d.Binding = b
	return d
}

func (g *grant) subjectLabel() string {
	if g == nil {
		return "anonymous"
	}
	if g.token != nil {
		return g.token.Label()
	}
	if g.bypass == authz.SourceStaticToken {
		return "static-token"
	}
	if g.bypass == authz.SourceAuthzDisabled {
		return "local"
	}
	return g.subject.Label()
}

type authzCtxKey struct{}

// authzMiddleware attaches a grant to every request that reaches the mux.
// It runs immediately below authMiddleware, so by the time it executes the
// caller has already been authenticated (or the request rejected).
func (s *Server) authzMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), authzCtxKey{}, s.newGrant(r))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// newGrant builds the authorization context for r.
func (s *Server) newGrant(r *http.Request) *grant {
	// An API token is checked first and unconditionally: it is the one
	// credential that carries its own authority, so it must not be able to
	// fall through to a bypass on a hub where RBAC is otherwise inactive.
	if tok := tokenFromRequest(r); tok != nil {
		return &grant{server: s, token: tok}
	}
	if !s.authzActive() {
		g := &grant{server: s, bypass: authz.SourceAuthzDisabled}
		// Resolve the caller anyway when runtime bindings exist, so a deny has
		// a subject to match against on a hub that never turned RBAC on. The
		// guard is a slice length behind a mutex, so the overwhelmingly common
		// case — no incident has ever happened here — pays nothing, and the
		// session lookup it gates is itself served from pkg/oidcauth's cache.
		//
		// Memberships need the subject for the same reason (Task 20366):
		// decide() looks one up before taking the bypass. Same cost profile —
		// a cached slice length. So does the customer boundary (Task 20522):
		// who the caller is decides which customer they are held in.
		if s.Authz.HasRuntimeBindings() || s.membersExist() || s.customersExist() {
			if id := s.sessionIdentity(r); id != nil {
				g.subject = subjectFromIdentity(id)
			} else if s.customersExist() && presentsSessionCredential(r) && !admittedByStaticToken(r) {
				// A session that stopped resolving is nobody — not the
				// operator the bypass would otherwise stand for, who reaches
				// every customer (Task 20522).
				return &grant{server: s}
			}
		}
		return g
	}
	id := s.sessionIdentity(r)
	if id == nil {
		// A session credential that no longer resolves got past the gate
		// while it still did — it expired, idled out or was revoked in the
		// moment between. It is not the static token and must never be read
		// as it: nothing is granted (Task 20412: a terminal knows its
		// session's expiry to the second, and could aim at that moment).
		if presentsSessionCredential(r) && !admittedByStaticToken(r) {
			return &grant{server: s}
		}
		// OIDC is on but there is no session: the request got past
		// authMiddleware on the static bearer token, which is the
		// deployment's own secret and therefore an operator credential.
		// This matches the pre-RBAC behavior of requireExecutorAdmin.
		return &grant{server: s, bypass: authz.SourceStaticToken}
	}
	subject := subjectFromIdentity(id)
	s.warnUnsatisfiableBindings(subject)
	return &grant{server: s, subject: subject}
}

// presentsSessionCredential reports whether r carries a sign-in session's
// credential — a browser's cookie or a terminal's bearer — live or not.
func presentsSessionCredential(r *http.Request) bool {
	if c, err := r.Cookie(oidcauth.SessionCookieName); err == nil && c.Value != "" {
		return true
	}
	return oidcauth.PresentsCLICredential(r)
}

// warnUnsatisfiableBindings reports, once per hub, every role mapping that the
// identity provider's claims cannot possibly satisfy (Task 20247).
//
// authz.New already refuses a binding that is malformed. It cannot see the
// other half of the contract — whether the provider releases the claim the
// binding reads — because at startup no token has been seen. So a hub whose
// `groups` scope was never granted on the client, or whose provider maps
// groups under another claim, accepts its role_mappings without complaint and
// then resolves every user to default_role. Nothing in the request path says
// why: from resolution's point of view nothing went wrong, no binding matched,
// which is an entirely ordinary outcome.
//
// The trigger is the first authenticated identity rather than the first
// sign-in, because sessions outlive the process: a hub restarted at 3am may
// not see a fresh login for hours, and the diagnosis is wanted at startup, not
// at the next working day. Both reach here through the same door.
//
// Latched with a sync.Once and not repeated. This is a configuration
// diagnosis, and configuration does not change between requests — repeating it
// would put a line in the log for every request of every user for as long as
// the typo lived, which is how an operator learns to filter it out.
func (s *Server) warnUnsatisfiableBindings(subject *authz.Subject) {
	if subject == nil || !s.authzActive() {
		return
	}
	s.claimGapOnce.Do(func() {
		gaps := s.Authz.UnsatisfiableBindings(subject)
		if len(gaps) == 0 {
			return
		}
		present := make([]string, 0, len(authz.AllClaimKinds))
		for _, kind := range subject.PresentClaims() {
			present = append(present, string(kind))
		}
		for _, b := range gaps {
			data := map[string]interface{}{
				"claim":          string(b.Claim),
				"value":          b.Value,
				"role":           string(b.Role),
				"claims_present": present,
				"default_role":   string(s.Authz.DefaultRole()),
			}
			// The released group and role values are the actionable half:
			// they are what turns "no groups claim" into "you wrote
			// cloop-admins and the token carries platform-admins". Email and
			// sub are not echoed — they identify a person and would not help
			// fix a group binding.
			if len(subject.Groups) > 0 {
				data["groups_released"] = subject.Groups
			}
			if len(subject.Roles) > 0 {
				data["roles_released"] = subject.Roles
			}
			s.log().Warn(logger.EventAuthz, 0,
				"role mapping can never match: the identity provider released no "+
					string(b.Claim)+" claim, so this binding is inert and its users fall back to default_role",
				data)
		}
	})
}

// grantFor returns the request's grant, computing it on demand when the
// request did not pass through authzMiddleware. The context entry is a pure
// memoization — recomputing yields the same answer — so handlers invoked
// directly in tests behave identically to handlers reached through the
// middleware chain.
func (s *Server) grantFor(r *http.Request) *grant {
	if g, ok := r.Context().Value(authzCtxKey{}).(*grant); ok && g != nil {
		return g
	}
	return s.newGrant(r)
}

// permissionsFor returns the caller's permission list for scope, for the
// /api/me payload the frontend gates its UI on.
func (s *Server) permissionsFor(r *http.Request, scope authz.Scope) authz.Decision {
	return s.grantFor(r).decide(scope)
}

// ── Scope construction ──────────────────────────────────────────────────────

// projectScope builds the authz scope for a project-scoped request. The
// project is identified by both its registry name and its filesystem path so
// operators may bind either in config.
func (s *Server) projectScope(r *http.Request) authz.Scope {
	return s.workDirScope(s.resolveWorkDir(r))
}

// workDirScope is the scope a request on project directory dir is authorized
// in.
func (s *Server) workDirScope(dir string) authz.Scope {
	// A feature is authorized as its parent project (features.go): a role on
	// a project is a role on all of its work, and a feature has no bindings of
	// its own for a role to have been granted on.
	path := policyProjectPath(dir)
	return authz.Scope{
		Project:     s.projectNameForPath(path),
		ProjectPath: path,
	}
}

// projectNameForPath looks up a project's registry name. Returns "" when the
// path is not registered (single-project mode), in which case only
// path-based and unscoped bindings can match.
func (s *Server) projectNameForPath(path string) string {
	if path == "" {
		return ""
	}
	for _, e := range s.allProjectEntries() {
		if e.Path == path {
			return e.Name
		}
	}
	return ""
}

// executorScope builds the scope for an executor-scoped request, reading the
// executor ID from the {id} path segment. Executor actions are also fleet
// actions, so the project fields stay empty: a project-scoped binding must
// not confer fleet management.
func executorScope(r *http.Request) authz.Scope {
	return authz.Scope{Executor: strings.TrimSpace(r.PathValue("id"))}
}

// ── Enforcement ─────────────────────────────────────────────────────────────

// require enforces perm within scope. It returns true when the caller may
// proceed; otherwise it has already written the response and the handler
// must return immediately.
//
// Denials distinguish two cases so an unauthorized caller cannot use error
// codes as an existence oracle:
//
//   - The caller cannot even read the scope → 404 NOT_FOUND, the same
//     answer they would get for a project that does not exist.
//   - The caller can read the scope but not perform this action → 403
//     FORBIDDEN, naming the permission so the UI can explain it.
func (s *Server) require(w http.ResponseWriter, r *http.Request, perm authz.Permission, scope authz.Scope) bool {
	_, ok := s.authorize(w, r, perm, scope)
	return ok
}

// authorize is require, also returning the grant the decision was made with:
// the request's own, or — for a permission above operator whose claims the
// provider has just re-asserted — one re-derived from them. The route gate
// hands that grant to the handler, so a check the handler makes after the
// gate (the membership ceiling, Task 20366) is made on the same claims and
// cannot read authority the provider has already withdrawn.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, perm authz.Permission, scope authz.Scope) (*grant, bool) {
	if perm == authz.PermPublic {
		return s.grantFor(r), true
	}
	g := s.grantFor(r)
	// Above the operator tier, the claims this decision is about to be made
	// from must be ones the identity provider has confirmed recently — see
	// claimfreshness.go. Returns nil for everything else, including every read,
	// so the authenticated hot path is untouched (Task 20273).
	if fresh, err := s.freshClaimGrant(r, perm); err != nil {
		s.auditAuthz(r, g.decide(scope), perm, scope, false)
		s.writeClaimFreshnessError(w, r, perm, err)
		return nil, false
	} else if fresh != nil {
		g = fresh
	}
	d := g.decide(scope)
	if d.Allows(perm) {
		s.auditAuthz(r, d, perm, scope, true)
		return g, true
	}
	s.auditAuthz(r, d, perm, scope, false)

	// Withhold existence for scopes the caller may not read at all.
	if !scope.IsGlobal() && !d.Allows(authz.PermProjectRead) {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound,
			"the requested resource does not exist"))
		return nil, false
	}
	apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
		"your role does not permit this action").
		WithDetails(map[string]any{
			"required_permission": string(perm),
			"role":                string(d.Role),
			"scope":               scope.String(),
		}))
	return nil, false
}

// requireVisibleProject rejects a request that names a project index the
// caller cannot see. Without this an out-of-range index silently falls back
// to the server's own workdir, which under multi-tenancy would let one user
// address another tenant's data by supplying a wild index.
//
// Only enforced when RBAC is active; with OIDC disabled the historical
// fallback behavior is preserved exactly. (Without a policy the index falls
// back to the hub's own project, which nobody owns and every signed-in user
// may act on there; an owned project is reached only through an index the
// caller can see.)
func (s *Server) requireVisibleProject(w http.ResponseWriter, r *http.Request) bool {
	if !s.authzActiveFor(r) {
		return true
	}
	raw := r.URL.Query().Get("project_idx")
	if raw == "" {
		return true
	}
	i, err := strconv.Atoi(raw)
	if err != nil || i < 0 || i >= len(s.visibleProjectEntries(r)) {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound,
			"the requested resource does not exist"))
		return false
	}
	return true
}

// ── Audit ───────────────────────────────────────────────────────────────────

// projectAccessSource reports whether d was decided by project access — a
// share, a team, or the project being private (Tasks 20366, 20478). Such a
// decision is recorded on every hub with sign-on: on one without a role policy
// it is the only decision there is, and "a viewer member tried to start a run"
// or "a signed-in user reached for a project nobody shared with them" is
// exactly the event worth keeping.
func projectAccessSource(src authz.Source) bool {
	switch src {
	case authz.SourceProjectMember, authz.SourceProjectTeam, authz.SourceProjectPrivate:
		return true
	}
	return false
}

// isPrivileged reports whether granting perm is worth an audit record.
// Reads are excluded: every dashboard poll would otherwise append a row and
// bury the events an auditor actually cares about. Denials are always
// recorded regardless of permission.
//
// PermAuditRead is excluded for a sharper version of the same reason. It is a
// read, but it is also a read *of this table*, so recording it makes the
// Audit panel feed itself: opening the tab appends a row, the WebSocket
// refresh re-reads and appends another, and an auditor's own browsing becomes
// the bulk of the trail they are trying to read. Denied attempts to read it
// are still recorded — an unauthorized reach for the audit log is exactly the
// event worth keeping.
func isPrivileged(perm authz.Permission) bool {
	switch perm {
	case authz.PermProjectRead, authz.PermExecutorRead, authz.PermAuditRead, authz.PermPublic:
		return false
	}
	return true
}

// auditAuthz appends an authorization record naming the acting subject.
//
// Best-effort by design, matching pkg/eventlog's contract: a wedged or
// missing database must not block user work or turn an authorization check
// into an error path. Failures are logged, not surfaced. Write volume is
// bounded by the per-IP rate limiter that sits above this layer.
func (s *Server) auditAuthz(r *http.Request, d authz.Decision, perm authz.Permission, scope authz.Scope, allowed bool) {
	// Only record decisions when RBAC is actually in force. With OIDC
	// disabled there is no acting subject and no decision was made — every
	// request is granted everything — so a record would say nothing beyond
	// "a request happened", while costing a SQLite open on the mutation
	// hot path. The mutations themselves are already journalled by
	// pkg/statedb; this log is specifically about who was allowed to ask.
	//
	// API-token callers are recorded whether or not RBAC is configured: a
	// non-interactive credential acting on the hub is exactly the thing an
	// auditor cannot reconstruct from anywhere else.
	//
	// A decision a project membership made is recorded on every hub (Task
	// 20366): on one without role mappings it is the only decision there is,
	// and "a viewer member tried to start a run" is exactly the event worth
	// keeping.
	if !s.authzActiveFor(r) && !projectAccessSource(d.Source) {
		return
	}
	if allowed && !isPrivileged(perm) {
		return
	}

	// Project-scoped events land in that project's journal; global events
	// in the hub's own. A workdir without a state.db yields ErrNoProject
	// and the record is skipped.
	workDir := scope.ProjectPath
	if workDir == "" {
		workDir = s.WorkDir
	}

	outcome := "denied"
	if allowed {
		outcome = "granted"
	}
	payload := map[string]any{
		"outcome":    outcome,
		"permission": string(perm),
		"role":       string(d.Role),
		"source":     string(d.Source),
		"scope":      scope.String(),
		"subject":    d.SubjectLabel,
		"method":     r.Method,
		"path":       r.URL.Path,
	}
	if d.Binding != nil {
		payload["binding"] = map[string]any{
			"claim": string(d.Binding.Claim),
			"value": d.Binding.Value,
			"role":  string(d.Binding.Role),
		}
	}
	blob, err := json.Marshal(payload)
	if err != nil {
		s.log().Warn(logger.EventAuthz, 0, "authz audit: marshal payload",
			map[string]interface{}{"error": err.Error()})
		return
	}

	actor := d.SubjectLabel
	if actor == "" {
		actor = "anonymous"
	}
	log, err := eventlog.Open(workDir)
	if err != nil {
		// ErrNoProject is routine (uninitialized workdir); anything else
		// is worth a line so a broken journal is visible to operators.
		if err != eventlog.ErrNoProject {
			s.log().Warn(logger.EventAuthz, 0, "authz audit: open event log",
				map[string]interface{}{"error": err.Error(), "workdir": workDir})
		}
		return
	}
	defer log.Close()
	if err := log.Append(&eventlog.AuditEvent{
		Actor:      actor,
		EventType:  string(auditaction.AuthzOutcome(outcome)),
		EntityType: "permission",
		EntityID:   string(perm),
		Payload:    string(blob),
	}); err != nil {
		s.log().Warn(logger.EventAuthz, 0, "authz audit: append",
			map[string]interface{}{"error": err.Error()})
	}
}
