package ui

// The dashboard's route table (Task 20164).
//
// Every route is declared as a routeSpec carrying the permission required to
// reach it. registerRoutes wires the table onto the mux through gate(), which
// enforces that permission before the handler runs. Because the spec struct
// has no usable zero value for Perm — an empty permission is rejected at
// registration time by validate(), and by TestEveryRouteDeclaresAPermission
// at build time — a new route cannot quietly ship without an access
// decision. Adding `mux.HandleFunc` directly bypasses the gate, so
// TestRegisterRoutesUsesTheRouteTable fails if anyone does.
//
// Routes that must stay reachable before authorization can be evaluated (the
// login flow, the SPA shell, static assets, /api/me) declare authz.PermPublic
// — an explicit, greppable opt-out rather than an omission.

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/kubecontroller"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
)

// scopeKind selects how a route's authz.Scope is derived from the request.
type scopeKind int

const (
	// scopeGlobal is for actions that are not about one project or one
	// executor: the project registry, the executor fleet, global budget.
	scopeGlobal scopeKind = iota

	// scopeProject derives the project from ?project_idx=N via
	// resolveWorkDir — the convention for per-project API calls.
	scopeProject

	// scopeProjectIdx derives the project from the {idx} path segment,
	// used by /api/projects/{idx}/….
	scopeProjectIdx

	// scopeExecutor derives the executor from the {id} path segment.
	scopeExecutor

	// scopeProjectList is for the routes that list the caller's own projects
	// (Task 20366). Their permission is project.read hub-wide, or, for a
	// caller who holds it on no more than some projects — a member on a hub
	// whose default role is "none" — project.read on the first project they
	// can read. The list itself is then only the projects they can read
	// (narrowToReadable), so passing this gate discloses nothing else, and a
	// signed-in caller who can read nothing is answered with an empty list
	// rather than refused: there is nothing in it to withhold, and a member
	// who just lost their last project needs a list that says so. Declared
	// only on project.read routes; validate() enforces it.
	scopeProjectList

	// scopeStream is for the realtime streams: scopeProject, unless the client
	// asks for ?scope=global — the projects landing page — in which case the
	// stream carries no project and is authorized like scopeProjectList.
	scopeStream

	// scopePool is for the routes about one executor pool, named by the {id}
	// path segment. The role policy decides them in the global scope, as it
	// does every pool route — pools are administered hub-wide — and the
	// customer boundary checks the pool (Task 20522): another customer's pool
	// is answered as one that does not exist.
	scopePool

	// scopeCustomer is for the routes about one customer's people, teams and
	// invitations, named by the {id} path segment (an id or a slug) (Task
	// 20523). The role policy decides them in the global scope, and the
	// customer boundary checks the customer itself: one the caller does not
	// act in — another customer, a suspended one, or any for somebody in no
	// customer — is answered as one that does not exist. Who among a
	// customer's people may change it is the handler's to decide
	// (customerManagement).
	scopeCustomer
)

// isGlobalStream reports whether a realtime stream asked for no project.
func isGlobalStream(r *http.Request) bool {
	return r.URL.Query().Get("scope") == globalStreamScope
}

// projectScoped reports whether this request is authorized against the
// project ?project_idx names.
func (k scopeKind) projectScoped(r *http.Request) bool {
	return k == scopeProject || (k == scopeStream && !isGlobalStream(r))
}

// routeSpec declares one route and the permission needed to reach it.
type routeSpec struct {
	// Pattern is the http.ServeMux pattern, optionally method-prefixed.
	Pattern string

	// Handler runs only after the permission check passes.
	Handler http.HandlerFunc

	// Perm is required for every method the route accepts, unless
	// MethodPerms overrides it for a specific method.
	Perm authz.Permission

	// MethodPerms overrides Perm per HTTP method. Needed for the handful
	// of legacy routes registered without a method prefix that multiplex
	// a read and a write behind one pattern (/api/config, /api/goal,
	// /api/instructions): the read must stay available to viewers while
	// the write requires more.
	MethodPerms map[string]authz.Permission

	// Methods names the verbs this route actually serves, and is required
	// for — and only meaningful on — a pattern registered without a method
	// prefix (Task 20257).
	//
	// http.ServeMux hands such a pattern every verb, so the pattern alone
	// says nothing about what the route answers: 31 of them are registered
	// this way, most so the handler's own method check stays reachable
	// rather than falling through to "/" and answering a JSON client with
	// an HTML page. That left the route table unable to describe its own
	// surface — a machine-readable description could recover the path and
	// the permission but had to guess the verb, and a guess in a generated
	// document is worse than no document.
	//
	// This field is documentation, not enforcement: it does not narrow what
	// the mux accepts, and the handler still performs its own check. What
	// it does is make the omission impossible to ship — validate() rejects
	// a method-less route that does not declare it, the way it already
	// rejects one that declares no permission.
	Methods []string

	// Scope selects how the request's authz scope is derived.
	Scope scopeKind

	// Sudo is what the route asks of the session's last interactive sign-in
	// (Task 20448, sudo.go): nothing, or one within
	// ui.oidc.sudo_max_age_minutes — on the route's writes (sudoWrites), on
	// every method (sudoAll), or where its handler finds the request is the
	// privileged case (sudoHandler). gate() enforces the first two after the
	// permission, so a handler cannot forget them;
	// TestPrivilegedRoutesAskForARecentSignIn fails a route whose permission
	// asks for one and which neither declares it nor is exempted by name.
	Sudo sudoRule
}

// methods returns the verbs this route serves. For a method-prefixed pattern
// that is the prefix; otherwise it is the declared Methods.
func (rs routeSpec) methods() []string {
	if m, _, ok := splitPattern(rs.Pattern); ok {
		return []string{m}
	}
	return rs.Methods
}

// splitPattern separates an optional method prefix from a ServeMux pattern.
// ok is false when the pattern carries no method, in which case the mux
// routes every verb to it.
func splitPattern(pattern string) (method, path string, ok bool) {
	method, path, found := strings.Cut(pattern, " ")
	if !found {
		return "", pattern, false
	}
	return method, strings.TrimSpace(path), true
}

// permFor returns the permission required for this request's method.
func (rs routeSpec) permFor(method string) authz.Permission {
	if p, ok := rs.MethodPerms[method]; ok {
		return p
	}
	return rs.Perm
}

// validate rejects a spec that would register an unenforceable route. Called
// from registerRoutes so a malformed entry fails at startup rather than
// serving unguarded traffic.
func (rs routeSpec) validate() error {
	if rs.Pattern == "" {
		return fmt.Errorf("route has an empty pattern")
	}
	if rs.Handler == nil {
		return fmt.Errorf("route %q has a nil handler", rs.Pattern)
	}
	if rs.Perm == "" && len(rs.MethodPerms) == 0 {
		return fmt.Errorf("route %q declares no permission (use authz.PermPublic to opt out explicitly)", rs.Pattern)
	}
	if rs.Perm != "" && rs.Perm != authz.PermPublic && !rs.Perm.Valid() {
		return fmt.Errorf("route %q declares unknown permission %q", rs.Pattern, rs.Perm)
	}
	for method, p := range rs.MethodPerms {
		if p == "" {
			return fmt.Errorf("route %q declares an empty permission for %s", rs.Pattern, method)
		}
		if p != authz.PermPublic && !p.Valid() {
			return fmt.Errorf("route %q declares unknown permission %q for %s", rs.Pattern, p, method)
		}
	}
	if (rs.Scope == scopeProjectList || rs.Scope == scopeStream) &&
		(rs.Perm != authz.PermProjectRead || len(rs.MethodPerms) > 0) {
		// The project-list scope admits a caller by the projects they can
		// read, which only says something about project.read.
		return fmt.Errorf("route %q uses a project-list scope with a permission other than project.read", rs.Pattern)
	}
	if err := rs.validateSudo(); err != nil {
		return err
	}
	if method, _, ok := splitPattern(rs.Pattern); ok {
		if len(rs.Methods) > 0 {
			return fmt.Errorf("route %q carries the method prefix %s and must not also declare Methods", rs.Pattern, method)
		}
	} else {
		// A pattern with no method prefix accepts every verb from the
		// mux, so it has to say which ones it answers or it cannot be
		// described. See the Methods field comment.
		if len(rs.Methods) == 0 {
			return fmt.Errorf("route %q is registered without a method prefix and must declare Methods", rs.Pattern)
		}
		for _, m := range rs.Methods {
			if m != strings.ToUpper(m) || strings.TrimSpace(m) != m || m == "" {
				return fmt.Errorf("route %q declares malformed method %q", rs.Pattern, m)
			}
			// Declaring a verb the gate refuses would document an
			// endpoint that answers 405 to every caller.
			if !methodAllowed(rs.permFor(m), m) {
				return fmt.Errorf("route %q declares method %s, but that verb resolves to %q and is refused as read-only",
					rs.Pattern, m, rs.permFor(m))
			}
		}
	}
	return nil
}

// scopeFor builds the authz scope this request is evaluated against. ok is
// false when the request names a resource that does not resolve, which the
// caller must treat as a refusal rather than falling back to a broader scope.
func (s *Server) scopeFor(kind scopeKind, r *http.Request) (authz.Scope, bool) {
	switch kind {
	case scopeProject:
		return s.projectScope(r), true
	case scopeProjectIdx:
		return s.projectScopeFromIdx(r)
	case scopeExecutor:
		return executorScope(r), true
	case scopeProjectList:
		scope, _ := s.projectListScope(r)
		return scope, true
	case scopeStream:
		if isGlobalStream(r) {
			scope, _ := s.projectListScope(r)
			return scope, true
		}
		return s.projectScope(r), true
	}
	return authz.GlobalScope, true
}

// projectListScope is the scope a request for the caller's own project list is
// authorized in: the global scope when they may read projects hub-wide, and
// otherwise the first project they can read. readable is false when there is
// neither; the scope is then the global one, which such a caller is refused on.
func (s *Server) projectListScope(r *http.Request) (scope authz.Scope, readable bool) {
	if s.grantFor(r).decide(authz.GlobalScope).Allows(authz.PermProjectRead) {
		return authz.GlobalScope, true
	}
	// Already narrowed to the projects this caller can read.
	if entries := s.visibleProjectEntries(r); len(entries) > 0 {
		return s.entryScope(entries[0]), true
	}
	return authz.GlobalScope, false
}

// projectScopeFromIdx resolves the {idx} path segment against the caller's
// visible project list. ok is false when the index does not resolve.
//
// Callers must not substitute the zero Scope for an unresolved index: the
// zero Scope *is* the global scope, so an unresolvable index would be
// evaluated against the caller's fleet-wide authority and a user holding
// global run.start could pass the gate for a project they cannot see. gate()
// therefore refuses the request outright instead.
func (s *Server) projectScopeFromIdx(r *http.Request) (authz.Scope, bool) {
	e, ok := s.entryAtIdx(r)
	if !ok {
		return authz.Scope{}, false
	}
	return s.entryScope(e), true
}

// entryAtIdx resolves the {idx} path segment against the caller's visible
// project list. Inside a handler it does not resolve when the index has come
// to name a project other than the one the gate authorized (see pinProject).
func (s *Server) entryAtIdx(r *http.Request) (multiui.ProjectEntry, bool) {
	if e, ok, forwarded := s.peerEntry(r); forwarded {
		return e, ok
	}
	i, err := strconv.Atoi(strings.TrimSpace(r.PathValue("idx")))
	if err != nil {
		return multiui.ProjectEntry{}, false
	}
	entries := s.visibleProjectEntries(r)
	if i < 0 || i >= len(entries) {
		return multiui.ProjectEntry{}, false
	}
	if pinned, ok := r.Context().Value(pinnedEntryKey{}).(string); ok && pinned != entries[i].Path {
		return multiui.ProjectEntry{}, false
	}
	return entries[i], true
}

// entryScope is the scope a request on project e is authorized in.
func (s *Server) entryScope(e multiui.ProjectEntry) authz.Scope {
	if e.IsFeature() {
		// Authorized as its parent, like projectScope does for ?project_idx.
		return authz.Scope{Project: s.projectNameForPath(e.Parent), ProjectPath: e.Parent}
	}
	return authz.Scope{Project: e.Name, ProjectPath: e.Path}
}

// safeMethod reports whether m is read-only by HTTP semantics (RFC 9110 §9.2.1).
func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// methodAllowed rejects a mutating verb on a route whose permission for that
// verb is only `read` (Task 20188).
//
// Ten routes are registered without a method prefix — /api/state, /api/steps,
// /api/projects and friends — so http.ServeMux hands them every verb, and
// none of their handlers checked r.Method. DELETE /api/state returned 200 and
// the full state; DELETE /api/projects returned 200 and the project list,
// which is the sharp one, because DELETE /api/projects/{idx} really does
// delete and a client that drops the trailing index got a cheerful 200 from a
// listing instead of an error.
//
// Expressing the rule in terms of the declared permission rather than a list
// of patterns means it also holds for routes added later, and it states the
// real invariant: a mutating verb must never be authorized by `read`. Routes
// that legitimately multiplex a read and a write behind one pattern
// (/api/config, /api/goal, /api/instructions) declare MethodPerms, so their
// writes resolve to a write permission and pass this check.
func methodAllowed(perm authz.Permission, method string) bool {
	if safeMethod(method) {
		return true
	}
	switch perm {
	case authz.PermProjectRead, authz.PermExecutorRead, authz.PermAuditRead:
		return false
	}
	return true
}

// gate wraps a spec's handler with its permission check.
func (s *Server) gate(rs routeSpec) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Ahead of the authzActiveFor short-circuit below: this is a
		// contract check on the route, not an identity check, so it must
		// hold in single-tenant deployments too — which is exactly where
		// the 200-from-DELETE behaviour was observed.
		if !methodAllowed(rs.permFor(r.Method), r.Method) {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			apierror.WriteError(w, apierror.New(apierror.CodeMethodNotAllowed,
				r.Method+" is not supported by this read-only endpoint"))
			return
		}

		// With RBAC inactive every request is granted everything, so the
		// entire layer collapses to one boolean. This is not just an
		// optimization: deriving a scope calls allProjectEntries(), which
		// resolves and stats every registered project. Paying that on each
		// request would be a real regression for the single-tenant local
		// use this feature promises to leave untouched.
		//
		// authzGateFor, not authzActive: an API token brings its own roles, so
		// this short-circuit must not swallow them on a hub where the
		// deployment-wide policy is off (Task 20175) — and neither must it
		// swallow a runtime deny binding (Task 20248).
		if !s.authzGateFor(r) {
			// Nothing to authorize, but a session is still asked how recently
			// its owner signed in: on a hub with single sign-on and no role
			// policy every identity holds every privileged permission, which
			// is where a stolen cookie is worth most.
			if !s.sudoGate(w, r, rs) {
				return
			}
			rs.Handler(w, r)
			return
		}

		perm := rs.permFor(r.Method)
		if perm == "" {
			// A method the route did not anticipate. Fail closed rather
			// than guess, and make the gap loud enough to fix.
			s.log().Error(logger.EventAuthz, 0, "route declares no permission for method",
				map[string]interface{}{"pattern": rs.Pattern, "method": r.Method})
			apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
				"your role does not permit this action"))
			return
		}
		if perm == authz.PermPublic {
			rs.Handler(w, r)
			return
		}
		// The caller's own project list, when they can read no project at
		// all: an empty list is theirs to have (see scopeProjectList). The
		// refusal behind it is still recorded, and the handler answers it
		// without the work a real list costs — a signed-in identity with no
		// role must not be able to make the hub reload every project.
		if rs.Scope == scopeProjectList {
			if _, readable := s.projectListScope(r); !readable {
				s.auditAuthz(r, s.grantFor(r).decide(authz.GlobalScope), perm, authz.GlobalScope, false)
				rs.Handler(w, r.WithContext(context.WithValue(r.Context(), emptyListKey{}, true)))
				return
			}
		}
		// A project_idx the caller cannot see is indistinguishable from a
		// project that does not exist.
		if rs.Scope.projectScoped(r) && !s.requireVisibleProject(w, r) {
			return
		}
		pinned, scope, ok := s.pinProject(rs.Scope, r)
		if !ok {
			// The request names a resource that does not resolve for this
			// caller. Refuse here rather than evaluating the permission
			// against a broader scope — see projectScopeFromIdx.
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound,
				"the requested resource does not exist"))
			return
		}
		// An executor or a pool across the customer boundary does not exist
		// for this caller, whatever their role (Task 20522): answered before
		// the permission is asked, so a 403 never says it does.
		if !s.customerGate(w, r, rs, perm) {
			return
		}
		g, ok := s.authorize(w, r, perm, scope)
		if !ok {
			return
		}
		// Authorized, so the caller may do this; now whether the session
		// behind it was signed in to recently enough (Task 20448). After the
		// permission, so somebody who may not do it at all is told that
		// rather than sent to sign in for nothing.
		if !s.sudoGate(w, pinned, rs) {
			return
		}
		// The handler decides on the claims the gate did: when they were
		// just re-asserted, that grant replaces the request's.
		if g != nil && g != s.grantFor(pinned) {
			pinned = pinned.WithContext(context.WithValue(pinned.Context(), authzCtxKey{}, g))
		}
		rs.Handler(w, pinned)
	}
}

// Context keys under which the gate records the project it authorized.
type (
	pinnedWorkDirKey struct{}
	pinnedEntryKey   struct{}
	// emptyListKey marks a list request from a caller who can read no
	// project (scopeProjectList): the handler answers with nothing.
	emptyListKey struct{}
)

// emptyList reports whether the gate admitted r only to an empty list.
func emptyList(r *http.Request) bool {
	v, _ := r.Context().Value(emptyListKey{}).(bool)
	return v
}

// pinProject resolves the project a request names — once — and returns the
// request carrying that resolution along with the scope it is authorized in.
//
// Resolving once is the point. The gate and the handler used to resolve
// ?project_idx and {idx} separately, against a project list that features
// (Task 20341) now change often: removing one renumbers every feature after
// it. A request authorized against one project could then be served on the
// project that had moved into its index, or — an explicit ?project_idx that no
// longer resolves falls back to the primary project — on the primary project,
// under the first one's authority. With the resolution pinned, resolveWorkDir
// answers with the project that was authorized, and projectAtIdx refuses a
// request whose index now names a different project.
func (s *Server) pinProject(kind scopeKind, r *http.Request) (*http.Request, authz.Scope, bool) {
	if kind.projectScoped(r) {
		dir := s.resolveWorkDir(r)
		return r.WithContext(context.WithValue(r.Context(), pinnedWorkDirKey{}, dir)), s.workDirScope(dir), true
	}
	switch kind {
	case scopeProjectIdx:
		e, ok := s.entryAtIdx(r)
		if !ok {
			return r, authz.Scope{}, false
		}
		return r.WithContext(context.WithValue(r.Context(), pinnedEntryKey{}, e.Path)), s.entryScope(e), true
	}
	scope, ok := s.scopeFor(kind, r)
	return r, scope, ok
}

// projectAtIdx resolves the {idx} path segment to a project in the caller's
// list — the one way every /api/projects/{idx}/… handler does — and refuses
// when the gate authorized a different project for this index a moment ago.
func (s *Server) projectAtIdx(w http.ResponseWriter, r *http.Request) (multiui.ProjectEntry, bool) {
	// Forwarded by another hub member: by path, for the reason resolveWorkDir
	// gives (Task 20354).
	if e, ok, forwarded := s.peerEntry(r); forwarded {
		if !ok {
			jsonErr(w, "project index out of range", http.StatusBadRequest)
		}
		return e, ok
	}
	idx, err := strconv.Atoi(r.PathValue("idx"))
	if err != nil {
		jsonErr(w, "invalid project index", http.StatusBadRequest)
		return multiui.ProjectEntry{}, false
	}
	entries := s.visibleProjectEntries(r)
	if idx < 0 || idx >= len(entries) {
		jsonErr(w, "project index out of range", http.StatusBadRequest)
		return multiui.ProjectEntry{}, false
	}
	e := entries[idx]
	if pinned, ok := r.Context().Value(pinnedEntryKey{}).(string); ok && pinned != e.Path {
		jsonErr(w, "the project list changed while this request was being handled — reload and try again", http.StatusConflict)
		return multiui.ProjectEntry{}, false
	}
	return e, true
}

// registerRoutes wires every route in routeTable onto mux, gated by the
// permission each one declares.
func (s *Server) registerRoutes(mux *http.ServeMux) {
	for _, rs := range s.routeTable() {
		if err := rs.validate(); err != nil {
			// Registration happens once at startup with a table that is
			// fixed at compile time, so this is a programming error, not
			// an operator error: refuse to serve a route we cannot
			// enforce rather than serve it unguarded.
			panic("ui: invalid route registration: " + err.Error())
		}
		mux.HandleFunc(rs.Pattern, s.gate(rs))
	}

	// Render the API description from the same table, once, here rather
	// than per request — see renderedOpenAPI in openapi_api.go.
	s.buildOpenAPI()
}

// routeTable is the complete set of dashboard routes with their access
// requirements. It is a method (not a package var) because the handlers are
// Server methods; tests walk the same table the server registers, so a route
// cannot be covered by tests and unenforced in production.
func (s *Server) routeTable() []routeSpec {
	// Shorthands keep the table scannable: the permission and scope of
	// each row should be readable at a glance.
	const (
		read       = authz.PermProjectRead
		write      = authz.PermProjectWrite
		share      = authz.PermProjectShare
		readers    = authz.PermProjectReaders
		task       = authz.PermTaskMutate
		start      = authz.PermRunStart
		stop       = authz.PermRunStop
		cfgWrite   = authz.PermConfigWrite
		execRead   = authz.PermExecutorRead
		execMgmt   = authz.PermExecutorManage
		auditRead  = authz.PermAuditRead
		secGrant   = authz.PermSecretGrant
		secRevoke  = authz.PermSecretRevoke
		secRequest = authz.PermSecretRequest
		secOwn     = authz.PermSecretOwn
		tokenAdmin = authz.PermTokenAdmin
		sessAdmin  = authz.PermSessionAdmin
		userMgmt   = authz.PermUserManage
		viewPrefs  = authz.PermViewPrefs
		attach     = authz.PermSandboxAttach
		public     = authz.PermPublic
	)

	table := []routeSpec{
		// ── Unauthenticated surface ──────────────────────────────────
		// The SPA shell and its assets: authMiddleware already decided
		// whether this caller may load the dashboard at all, and the app
		// renders only what /api/me says the user can do.
		{Pattern: "/", Handler: s.handleDashboard, Methods: []string{"GET"}, Perm: public},
		// The dashboard's CSS, JS and vendored Chart.js, addressed by
		// content hash. A subtree pattern rather than one route per file
		// because the paths change with their contents (see static.go).
		{Pattern: "/assets/", Handler: s.handleAsset, Methods: []string{"GET"}, Perm: public},

		// The display-glasses shell (Task 20194). Public for the same
		// reason "/" is: authMiddleware has already decided whether this
		// caller may load anything — the wearable's token travels in the
		// query string, which is the only channel the device has — and
		// the document itself carries no project data. Everything it
		// draws comes from the gated /api/glasses/* routes below.
		{Pattern: "GET /glasses", Handler: s.handleGlassesPage, Perm: public},

		// OIDC login machinery. Gating these on a permission would make
		// signing in require being signed in.
		{Pattern: "GET " + oidcauth.LoginPath, Handler: s.handleOIDCLogin, Perm: public},
		// Not a fixed path: the IdP decides where the browser comes back,
		// and the app registration is often created by somebody else with a
		// path of their choosing. Serving a hardcoded /auth/callback against
		// a redirect_url of /auth/oidc authenticates the user and then drops
		// them into the SPA shell with no session — an endless login loop
		// and nothing logged. oidcauth.New constrains this to a clean path
		// under /auth/ that is none of the routes beside it, so the route
		// cannot shadow "/" or an /api path, cannot panic this table, and
		// oidcGate lets the whole /auth/ subtree through unauthenticated.
		{Pattern: "GET " + s.oidcCallbackPath(), Handler: s.handleOIDCCallback, Perm: public},
		{Pattern: "POST " + oidcauth.LogoutPath, Handler: s.handleOIDCLogout, Perm: public},
		// Silent claim renewal (Task 20359). Public like the rest of /auth/,
		// and it has to be: it runs in a hidden frame whose callback leg
		// carries no cookie. It authenticates itself — BeginRenew refuses
		// without a valid session — and answers with a document rather than a
		// status, because a frame cannot surface one.
		{Pattern: "GET " + oidcauth.RenewPath, Handler: s.handleOIDCRenew, Perm: public},
		// The two sign-in documents' script (Task 20408): the landing page
		// after sign-in and the renewal result carry their values as data,
		// and this reads them — the hub's policy runs no inline script.
		// Static, and public like the rest of /auth/.
		{Pattern: "GET " + oidcauth.ScriptPath, Handler: oidcauth.ServeScript, Perm: public},

		// Self-service "sign out everywhere" (Task 20176). Ungated on
		// purpose: the handler scopes the deletion to the caller's own
		// subject and takes no id, so there is nothing here that could end
		// somebody else's session. Requiring a permission would put an
		// operator in the path of the one action a user should be able to
		// take immediately after losing a laptop.
		{Pattern: "POST /api/session/logout-all", Handler: s.handleLogoutAll, Perm: public},

		// Reports the caller's own identity and permission set; the
		// frontend cannot decide what to render without it.
		{Pattern: "GET /api/me", Handler: s.handleMe, Perm: public},

		// Browser error reports. Writes no state, and the error boundary
		// must keep working for a user whose role grants nothing.
		{Pattern: "POST /api/client-error", Handler: s.handleClientError, Perm: public},

		// What the Content-Security-Policy blocked, as the browser reports
		// it (Task 20408). Public and served before authentication
		// (isCSPReport): the browser sends a report with no credential the
		// glasses page or a sign-in document has. It counts, and records a
		// bounded amount — see csp.go.
		{Pattern: "POST " + cspReportPath, Handler: s.handleCSPReport, Perm: public},

		// Browser telemetry ingest (Task 20251). Public for the same reason
		// the line above is, and on the same reasoning: an instrument that
		// records only while the page is healthy records nothing about the
		// failures worth investigating. Bounded rather than gated — see
		// telemetry_api.go for what holds it in place. Reading a trail back
		// is a different matter and takes audit.read; those routes are below.
		{Pattern: "POST /api/telemetry", Handler: s.handleTelemetryIngest, Perm: public},

		// Whether this hub wants that trail at all (Task 20311). Public
		// for the same reason the ingest route is, and answering it is
		// what lets a page send nothing on a hub that collects nothing —
		// posting first and reading a 404 would already have sent it.
		// Discloses one boolean about the asking page.
		{Pattern: "GET /api/telemetry/config", Handler: s.handleTelemetryClientConfig, Perm: public},

		// The hub's own build (Task 20249). Read-only, carries no project,
		// tenant or user data, and every authenticated user needs it: the
		// dashboard compares it on reconnect to notice it is running stale
		// JavaScript after a redeploy.
		{Pattern: "GET /api/version", Handler: s.handleVersion, Perm: public},

		// ── Project state (read) ─────────────────────────────────────
		{Pattern: "/api/state", Handler: s.handleState, Methods: []string{"GET"}, Perm: read, Scope: scopeProject},
		{Pattern: "/api/steps", Handler: s.handleSteps, Methods: []string{"GET"}, Perm: read, Scope: scopeProject},
		// The realtime streams. scopeStream, because the projects landing page
		// opens one with ?scope=global and no project: a member whose only
		// authority is a shared project must still get its live list.
		{Pattern: "/api/ws", Handler: s.handleWS, Methods: []string{"GET"}, Perm: read, Scope: scopeStream},

		// ── Live sandbox attach (Task 20265) ─────────────────────────
		// Both routes carry sandbox.attach, which no default role below
		// admin holds. Deliberately NOT project.read: reading a task's
		// transcript and opening a shell in the machine running it are
		// different authorities, and reusing the weaker one would promote
		// every viewer on the hub the day this shipped.
		//
		// The info route is gated identically to the socket rather than at
		// project.read, because its answer — which executor, how many
		// sessions are open on it — is fleet reconnaissance for a caller
		// who could never open one.
		//
		// Writing is a *second* permission (sandbox.attach.write) and is
		// therefore not expressible in this table, which carries one
		// permission per route. The handler checks it and downgrades the
		// session to read-only when it is absent; see attach_api.go.
		//
		// Opening the terminal asks for a recent sign-in (Task 20448): sudoAll,
		// because the socket is a GET. The info route does not — the task
		// details modal reads it whenever it opens, and asking there would
		// send people to their identity provider for looking at a task — and
		// instead says whether the socket would ask, so the Attach button can.
		{Pattern: "GET /api/tasks/{id}/attach/info", Handler: s.handleAttachInfo, Perm: attach, Scope: scopeProject},
		{Pattern: "/api/tasks/{id}/attach", Handler: s.handleAttachWS, Methods: []string{"GET"}, Perm: attach, Scope: scopeProject, Sudo: sudoAll},
		{Pattern: "/api/events", Handler: s.handleEvents, Methods: []string{"GET"}, Perm: read, Scope: scopeStream},
		{Pattern: "/api/event-history", Handler: s.handleEventHistory, Methods: []string{"GET"}, Perm: read, Scope: scopeProject},
		{Pattern: "/api/livelog", Handler: s.handleLiveLog, Methods: []string{"GET"}, Perm: read, Scope: scopeProject},
		{Pattern: "/api/timeline", Handler: s.handleTimeline, Methods: []string{"GET"}, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/deps", Handler: s.handleDeps, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/risk-matrix", Handler: s.handleRiskMatrix, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/analytics", Handler: s.handleAnalytics, Perm: read, Scope: scopeProject},
		// Disk usage and retention policy for the selected project
		// (Task 20229). `read`, not an admin permission: it reports how much
		// space a project occupies and when the janitor will next reclaim
		// some, which is the same class of operational fact as its analytics.
		// See retention_api.go.
		{Pattern: "GET /api/disk-usage", Handler: s.handleDiskUsage, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/epics", Handler: s.handleEpics, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/queue", Handler: s.handleQueue, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/queue/stats", Handler: s.handleQueueStats, Perm: read, Scope: scopeProject},
		{Pattern: "/api/chat/history", Handler: s.handleChatHistory, Methods: []string{"GET"}, Perm: read, Scope: scopeProject},
		{Pattern: "/api/suggest/status", Handler: s.handleSuggestStatus, Methods: []string{"GET"}, Perm: read, Scope: scopeProject},

		// ── Run controls ─────────────────────────────────────────────
		// Starting a run spends the token budget; stopping one is a
		// safety action, so the two are separate permissions and an
		// operator who cannot start can still halt a runaway plan.
		{Pattern: "/api/run", Handler: s.handleRun, Methods: []string{"POST"}, Perm: start, Scope: scopeProject},
		{Pattern: "/api/stop", Handler: s.handleStop, Methods: []string{"POST"}, Perm: stop, Scope: scopeProject},
		// Ask the running run to adopt this hub's build at its next task
		// boundary (Task 20389). `start`, like starting a run: it decides
		// which code the run executes from then on. See adopt_api.go.
		{Pattern: "POST /api/run/adopt-build", Handler: s.handleAdoptBuild, Perm: start, Scope: scopeProject},

		// ── Task management (legacy endpoints) ───────────────────────
		{Pattern: "/api/task/add", Handler: s.handleTaskAdd, Methods: []string{"POST"}, Perm: task, Scope: scopeProject},
		{Pattern: "/api/task/status", Handler: s.handleTaskStatus, Methods: []string{"POST"}, Perm: task, Scope: scopeProject},
		{Pattern: "/api/task/move", Handler: s.handleTaskMove, Methods: []string{"POST"}, Perm: task, Scope: scopeProject},
		{Pattern: "/api/task/edit", Handler: s.handleTaskEdit, Methods: []string{"POST"}, Perm: task, Scope: scopeProject},
		{Pattern: "/api/task/remove", Handler: s.handleTaskRemove, Methods: []string{"POST"}, Perm: task, Scope: scopeProject},

		// ── Task management (RESTful) ────────────────────────────────
		{Pattern: "GET /api/tasks", Handler: s.handleGetTasks, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/tasks", Handler: s.handlePostTasks, Perm: task, Scope: scopeProject},
		{Pattern: "POST /api/tasks/reorder", Handler: s.handleReorderTasks, Perm: task, Scope: scopeProject},
		// Human review gates (Task 20477). Adding one and approving one are
		// task mutations like any other: whoever may edit or delete a gate
		// may approve it. Restarting the run after an approval is /api/run,
		// under `start`. See humangate_api.go.
		{Pattern: "POST /api/tasks/gate", Handler: s.handleTaskGateCreate, Perm: task, Scope: scopeProject},
		{Pattern: "POST /api/tasks/{id}/approve", Handler: s.handleTaskApprove, Perm: task, Scope: scopeProject},
		{Pattern: "PUT /api/tasks/{id}", Handler: s.handlePutTask, Perm: task, Scope: scopeProject},
		{Pattern: "PATCH /api/tasks/{id}", Handler: s.handlePutTask, Perm: task, Scope: scopeProject},
		{Pattern: "DELETE /api/tasks/{id}", Handler: s.handleDeleteTask, Perm: task, Scope: scopeProject},
		// Detecting a blocker reads the plan; analysing one spends a model call
		// on the project's executor and may annotate the task, so it is
		// `task`, like the Split preview below (Task 20442).
		{Pattern: "GET /api/tasks/{id}/blocker", Handler: s.handleTaskBlocker, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/tasks/{id}/blocker", Handler: s.handleTaskBlockerAnalyze, Perm: task, Scope: scopeProject},
		{Pattern: "GET /api/tasks/{id}/details", Handler: s.handleTaskDetails, Perm: read, Scope: scopeProject},
		// What the task's runs' firewalls and the egress proxy refused (Task
		// 20437): its details' Network section.
		{Pattern: "GET /api/tasks/{id}/network", Handler: s.handleTaskNetwork, Perm: read, Scope: scopeProject},
		// Attachments (Task 20428): the files a run attached to a task. Reading
		// one is `read` — it is the run's output, beside the transcript a
		// viewer already sees; deleting one is `task`. See attachments_api.go
		// for how the bytes are served.
		{Pattern: "GET /api/tasks/{id}/attachments", Handler: s.handleTaskAttachments, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/tasks/{id}/attachments/{aid}", Handler: s.handleTaskAttachmentGet, Perm: read, Scope: scopeProject},
		{Pattern: "DELETE /api/tasks/{id}/attachments/{aid}", Handler: s.handleTaskAttachmentDelete, Perm: task, Scope: scopeProject},
		// A person uploading an input file for the task's agent (Task 20511):
		// the body is the file, the one octet-stream route (originguard.go).
		{Pattern: "POST /api/tasks/{id}/attachments", Handler: s.handleTaskAttachmentUpload, Perm: task, Scope: scopeProject},
		// Aborted-outcome verdicts (Task 20224). Both change what the plan
		// believes about itself — clearing one is what allows the plan to be
		// counted complete — so they are `task`, not `read`. Neither spends a
		// provider call, so neither is `start`. See ledger_api.go.
		{Pattern: "POST /api/tasks/{id}/reopen-aborted", Handler: s.handleTaskReopenAborted, Perm: task, Scope: scopeProject},
		{Pattern: "POST /api/tasks/{id}/clear-aborted", Handler: s.handleTaskClearAborted, Perm: task, Scope: scopeProject},
		// Reproduction (Task 20221). The reads are `read` because a verdict is
		// a statement about code the caller can already see; the POST is
		// `start` because it makes the fleet execute a model and a test suite.
		// See the permissions note in reproduce_api.go.
		{Pattern: "GET /api/tasks/{id}/provenance", Handler: s.handleTaskProvenance, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/tasks/{id}/reproductions", Handler: s.handleTaskReproductions, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/tasks/{id}/reproduce", Handler: s.handleTaskReproduce, Perm: start, Scope: scopeProject},
		{Pattern: "GET /api/reproductions/{id}", Handler: s.handleReproductionGet, Perm: read, Scope: scopeProject},
		// Decomposition previews mutate nothing, but they call a provider
		// and therefore spend the project's budget — gated at the same
		// level as the mutation they precede rather than as a read.
		{Pattern: "POST /api/tasks/{id}/decompose", Handler: s.handleTaskDecompose, Perm: task, Scope: scopeProject},
		{Pattern: "POST /api/tasks/{id}/decompose/apply", Handler: s.handleTaskDecomposeApply, Perm: task, Scope: scopeProject},
		// Applying a dictated instruction to a task's details (Task 20302).
		// Writes nothing — it hands a revision back for the editor to accept
		// or discard — but it spends a provider call, so it is gated exactly
		// like the decomposition preview above rather than as a read. See
		// revise_api.go.
		{Pattern: "POST /api/tasks/{id}/revise", Handler: s.handleTaskRevise, Perm: task, Scope: scopeProject},

		// ── Suggestions, chat, voice ─────────────────────────────────
		// All three spend provider budget and feed the plan, so viewers
		// cannot invoke them.
		{Pattern: "/api/suggest/generate", Handler: s.handleSuggestGenerate, Methods: []string{"POST"}, Perm: task, Scope: scopeProject},
		{Pattern: "/api/suggest/add", Handler: s.handleSuggestAdd, Methods: []string{"POST"}, Perm: task, Scope: scopeProject},
		{Pattern: "/api/chat", Handler: s.handleChat, Methods: []string{"POST"}, Perm: task, Scope: scopeProject},
		// Clear starts the conversation again (Task 20536): the earlier
		// turns are what the next reply is given, so a cleared screen with a
		// remembered conversation would answer in the light of what is gone.
		{Pattern: "DELETE /api/chat/history", Handler: s.handleChatHistoryClear, Perm: task, Scope: scopeProject},
		{Pattern: "POST /api/chat/plan", Handler: s.handlePlanChat, Perm: task, Scope: scopeProject},
		{Pattern: "/api/voice", Handler: s.handleVoice, Methods: []string{"POST"}, Perm: task, Scope: scopeProject},

		// Dictated tasks (Task 20238). Transcription only — no intent
		// classification, no subprocess — so the microphone beside the
		// task field puts the spoken words in it and nothing else. It
		// spends a provider's quota and is the first half of creating a
		// task, so it is gated with the second half rather than with
		// reading. The status row is a read: it reports only whether a
		// backend is configured, which is what lets the button stay
		// hidden instead of failing after someone has spoken into it.
		//
		// scopeProject, not scopeGlobal, and that has to match the task
		// creation this feeds. A project-scoped operator binding does not
		// apply to a global-scope request (see Binding.appliesTo), so a
		// global gate here would advertise the microphone via
		// can_add_tasks — resolved per project — and then refuse the
		// upload, which is the exact "find out by trying" failure that
		// field exists to prevent.
		{Pattern: "GET /api/dictate", Handler: s.handleDictateStatus, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/transcribe", Handler: s.handleTranscribe, Perm: task, Scope: scopeProject},

		// ── Knowledge base ───────────────────────────────────────────
		{Pattern: "GET /api/kb", Handler: s.handleKBList, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/kb/search", Handler: s.handleKBSearch, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/kb", Handler: s.handleKBAdd, Perm: task, Scope: scopeProject},
		{Pattern: "DELETE /api/kb/{id}", Handler: s.handleKBDelete, Perm: task, Scope: scopeProject},

		// ── Requirements (Task 20458) ────────────────────────────────
		// Writing one — its tests included — is `task`: a test is a command
		// for the project's sandbox, which a task already is. Checking is
		// `start`, as a reproduction is: the fleet executes the tests and,
		// asked to assess, a model. Stopping a check is `stop`. The check
		// itself runs on the project's executor. See requirements_api.go.
		{Pattern: "GET /api/requirements", Handler: s.handleRequirementsList, Perm: read, Scope: scopeProject},
		// The traceability matrix and the spec coverage (Task 20465): read
		// only, a SQL keyset page at a time. See requirements_trace_api.go.
		{Pattern: "GET /api/requirements/trace", Handler: s.handleRequirementsTrace, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/requirements", Handler: s.handleRequirementCreate, Perm: task, Scope: scopeProject},
		{Pattern: "PUT /api/requirements/{id}", Handler: s.handleRequirementUpdate, Perm: task, Scope: scopeProject},
		{Pattern: "DELETE /api/requirements/{id}", Handler: s.handleRequirementDelete, Perm: task, Scope: scopeProject},
		{Pattern: "GET /api/requirements/{id}/checks", Handler: s.handleRequirementChecks, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/requirements/{id}/verdict", Handler: s.handleRequirementVerdict, Perm: task, Scope: scopeProject},
		{Pattern: "POST /api/requirements/{id}/task", Handler: s.handleRequirementTask, Perm: task, Scope: scopeProject},
		// A red-green proof of its tests (Task 20464): run.start, like a check,
		// and dispatched like one. See requirements_prove_api.go.
		{Pattern: "POST /api/requirements/{id}/prove", Handler: s.handleRequirementProve, Perm: start, Scope: scopeProject},
		{Pattern: "POST /api/requirement-runs", Handler: s.handleRequirementRunStart, Perm: start, Scope: scopeProject},
		{Pattern: "GET /api/requirement-runs/{run}", Handler: s.handleRequirementRunGet, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/requirement-runs/{run}/cancel", Handler: s.handleRequirementRunCancel, Perm: stop, Scope: scopeProject},
		// Requirements as code (Task 20459): the spec file is read on the
		// project's executor, never here, and reading it again starts a
		// workload there — `task`, as the import is, since the file can add
		// tests. See requirements_spec_api.go.
		{Pattern: "GET /api/requirements/spec", Handler: s.handleRequirementSpec, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/requirements/spec/read", Handler: s.handleRequirementSpecRead, Perm: task, Scope: scopeProject},
		{Pattern: "POST /api/requirements/import", Handler: s.handleRequirementSpecImport, Perm: task, Scope: scopeProject},
		{Pattern: "GET /api/requirements/export", Handler: s.handleRequirementSpecExport, Perm: read, Scope: scopeProject},
		// Drafting with the model (Task 20462): the draft and the model's
		// lint run on the project's executor with the caller's account, and
		// both spend a model call and the draft writes requirements, so both
		// are `task`, as the Split preview is. Approving a draft is what lets
		// its tests run: `task`, as writing a test is. The rules' lint reads
		// words only. See requirements_draft_api.go.
		{Pattern: "POST /api/requirements/draft", Handler: s.handleRequirementsDraft, Perm: task, Scope: scopeProject},
		{Pattern: "POST /api/requirements/approve", Handler: s.handleRequirementsApprove, Perm: task, Scope: scopeProject},
		{Pattern: "GET /api/requirements/lint", Handler: s.handleRequirementsLint, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/requirements/lint", Handler: s.handleRequirementsLintModel, Perm: task, Scope: scopeProject},
		// Planning from the requirements (Task 20463): a suggest job whose
		// model call runs on the project's executor with the caller's
		// account, reviewed in the suggestions panel — `task`, as the
		// panel's Generate is. See requirements_plan_api.go.
		{Pattern: "POST /api/requirements/plan", Handler: s.handleRequirementsPlan, Perm: task, Scope: scopeProject},

		// ── Replay ───────────────────────────────────────────────────
		{Pattern: "GET /api/replay-runs", Handler: s.handleReplayRunsList, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/replay-runs/{id}", Handler: s.handleReplayRunGet, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/replay-runs", Handler: s.handleReplayRunCreate, Perm: task, Scope: scopeProject},

		// ── Provider call inspector ──────────────────────────────────
		{Pattern: "GET /api/provider-calls", Handler: s.handleProviderCallsList, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/provider-calls/{id}", Handler: s.handleProviderCallDetail, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/provider-calls/{id}/replay", Handler: s.handleProviderCallReplay, Perm: task, Scope: scopeProject},

		// ── Project identity and lifecycle ───────────────────────────
		{Pattern: "/api/init", Handler: s.handleInit, Methods: []string{"POST"}, Perm: write, Scope: scopeProject},
		{Pattern: "/api/reset", Handler: s.handleReset, Methods: []string{"POST"}, Perm: write, Scope: scopeProject},
		// GET returns the current value and must stay available to
		// viewers; the writes require project.write.
		{
			Pattern: "/api/goal", Handler: s.handleGoal, Methods: []string{"GET", "POST", "PUT"}, Perm: write, Scope: scopeProject,
			MethodPerms: map[string]authz.Permission{http.MethodGet: read},
		},
		{
			Pattern: "/api/instructions", Handler: s.handleInstructions, Methods: []string{"GET", "POST", "PUT"}, Perm: write, Scope: scopeProject,
			MethodPerms: map[string]authz.Permission{http.MethodGet: read},
		},

		// ── Configuration ────────────────────────────────────────────
		{
			Pattern: "/api/config", Handler: s.handleConfig, Methods: []string{"GET"}, Perm: cfgWrite, Scope: scopeProject,
			MethodPerms: map[string]authz.Permission{http.MethodGet: read},
		},
		// A provider's API key or base URL asks for a recent sign-in; the model
		// and the effort do not (Task 20448, handleConfigSet).
		{Pattern: "/api/config/set", Handler: s.handleConfigSet, Methods: []string{"POST"}, Perm: cfgWrite, Scope: scopeProject, Sudo: sudoHandler},

		// The two writes ask for a recent sign-in though config.write does not
		// (Task 20448): the key is a credential, and whose account dictations
		// go to is not a project setting.
		//
		// The dictation credential is hub-wide, not per project: /api/dictate
		// and /api/transcribe are called with no project index, so they resolve
		// against s.WorkDir alone. scopeGlobal puts the write where the read
		// already looks — see dictate_api.go (Task 20250).
		{Pattern: "GET /api/config/stt", Handler: s.handleSTTSettings, Perm: read, Scope: scopeGlobal},
		{Pattern: "PUT /api/config/stt", Handler: s.handleSTTSettingsSave, Perm: cfgWrite, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/config/stt", Handler: s.handleSTTSettingsClear, Perm: cfgWrite, Scope: scopeGlobal, Sudo: sudoWrites},

		// Single sign-on (Task 20308). userMgmt, not cfgWrite, on all three
		// including the read: this block decides who may sign in and what
		// authority they arrive with, so writing it is equivalent to granting
		// a role — and cfgWrite is held by maintainers, who must not be able
		// to promote themselves by editing a role mapping. The read is gated
		// just as tightly because the issuer, client id and redirect URL
		// together are most of what an attacker needs to stand up a
		// convincing fake login for this hub.
		{Pattern: "GET /api/config/oidc", Handler: s.handleOIDCSettings, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "PUT /api/config/oidc", Handler: s.handleOIDCSettingsSave, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/config/oidc/test", Handler: s.handleOIDCTest, Perm: userMgmt, Scope: scopeGlobal},
		// Deny-by-default in one step for an SSO hub without a role policy
		// (Task 20395): default_role none plus an admin mapping for the caller.
		{Pattern: "POST /api/config/oidc/enforce", Handler: s.handleOIDCEnforce, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},

		// Teams (Task 20478): named groups of people a project can be shared
		// with. userMgmt on all of them, the read included: whoever decides
		// who is on a team decides who reaches every project shared with it,
		// and the list says who is on which. A project's administrator picks
		// teams from the Members card, which lists their names. Taking one
		// person off a team withdraws access and does not ask for a recent
		// sign-in; every other write does. See teams_api.go.
		{Pattern: "GET /api/teams", Handler: s.handleTeams, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "POST /api/teams", Handler: s.handleTeamCreate, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "PATCH /api/teams/{slug}", Handler: s.handleTeamUpdate, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/teams/{slug}", Handler: s.handleTeamDelete, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/teams/{slug}/members", Handler: s.handleTeamMemberAdd, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/teams/{slug}/members", Handler: s.handleTeamMemberRemove, Perm: userMgmt, Scope: scopeGlobal},

		{Pattern: "POST /api/options/toggle", Handler: s.handleOptionsToggle, Perm: cfgWrite, Scope: scopeProject},
		{Pattern: "POST /api/options/max-parallel", Handler: s.handleMaxParallelSet, Perm: cfgWrite, Scope: scopeProject},
		{Pattern: "POST /api/options/step-timeout", Handler: s.handleStepTimeoutSet, Perm: cfgWrite, Scope: scopeProject},
		{Pattern: "POST /api/options/task-timeout", Handler: s.handleTaskTimeoutSet, Perm: cfgWrite, Scope: scopeProject},
		{Pattern: "POST /api/options/provider", Handler: s.handleProviderModelSet, Perm: cfgWrite, Scope: scopeProject},
		// Requirement-gated completion (Task 20461).
		{Pattern: "POST /api/options/requirements-gate", Handler: s.handleRequirementsGateSet, Perm: cfgWrite, Scope: scopeProject},

		// ── Budgets and usage ────────────────────────────────────────
		{Pattern: "GET /api/budget", Handler: s.handleBudgetGet, Perm: read, Scope: scopeProject},
		{Pattern: "PUT /api/budget/project", Handler: s.handleBudgetProjectSave, Perm: cfgWrite, Scope: scopeProject},
		{Pattern: "PUT /api/budget/global", Handler: s.handleBudgetGlobalSave, Perm: cfgWrite, Scope: scopeGlobal},
		// A person's daily budget, shared with named colleagues (Task
		// 20535): budget_shares.go. The view answers for the caller alone.
		// Making or widening a share is for someone whose runs spend a
		// budget, signed in (the handler refuses an API token), and asks a
		// recent sign-in: a stolen cookie must not hand its thief the
		// victim's budget. Ending one — the owner stopping it, or the
		// colleague giving it back — needs nothing but being one of its two
		// people.
		{Pattern: "GET /api/budget/shares", Handler: s.handleBudgetShares, Perm: public, Scope: scopeGlobal},
		{Pattern: "PUT /api/budget/shares/{identity}", Handler: s.handleBudgetShareSet, Perm: start, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/budget/shares/{identity}", Handler: s.handleBudgetShareStop, Perm: public, Scope: scopeGlobal},
		{Pattern: "DELETE /api/budget/shared-with-me/{owner}", Handler: s.handleBudgetShareGiveBack, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /api/ratelimits", Handler: s.handleRateLimits, Perm: read, Scope: scopeGlobal},
		{Pattern: "GET /api/claude-usage", Handler: s.handleClaudeUsage, Perm: read, Scope: scopeGlobal},
		{Pattern: "GET /api/claudecode-limits", Handler: s.handleClaudeCodeLimitsGet, Perm: read, Scope: scopeProject},
		{Pattern: "PUT /api/claudecode-limits", Handler: s.handleClaudeCodeLimitsSave, Perm: cfgWrite, Scope: scopeProject},

		// ── Claude Code authentication ───────────────────────────────
		// secret.own, because since Task 20241 a Claude login is custody of
		// the caller's own credential and nothing else: claudeScopeFor
		// resolves a per-identity CLAUDE_CONFIG_DIR whenever OIDC is on, so
		// signing in writes only to the caller's own home and the blast
		// radius of misusing it is their own Anthropic account. It is the
		// same shape as minting a personal secret, which is what that
		// permission exists for.
		//
		// These rows read config.write until Task 20320, from when the hub
		// had exactly one Claude account and logging in really did rebind
		// what every project executed with. That reasoning did not survive
		// per-user logins, and leaving it behind cost more than tidiness:
		// config.write is above the operator tier, and pkg/authz requires
		// IdP-confirmed claims for everything up there. A hub with no
		// CLOOP_SECRET_KEY seals no refresh token, so those claims can never
		// be confirmed — which made "Sign in with Claude.ai" fail for every
		// role including admin, five minutes after sign-in, permanently. It
		// also locked out the operator tier entirely, which is the tier that
		// runs the tasks a Claude credential is for.
		//
		// Still gated: secret.own is held from operator up, so a viewer is
		// refused. A viewer cannot start a run, so a credential stored under
		// their name is one nothing they can do would ever spend.
		{Pattern: "GET /api/claudecode/auth/status", Handler: s.handleClaudeCodeAuthStatus, Perm: read, Scope: scopeGlobal},
		{Pattern: "POST /api/claudecode/auth/login", Handler: s.handleClaudeCodeAuthLoginStart, Perm: secOwn, Scope: scopeGlobal},
		{Pattern: "POST /api/claudecode/auth/login/code", Handler: s.handleClaudeCodeAuthLoginCode, Perm: secOwn, Scope: scopeGlobal},
		{Pattern: "POST /api/claudecode/auth/login/cancel", Handler: s.handleClaudeCodeAuthLoginCancel, Perm: secOwn, Scope: scopeGlobal},
		{Pattern: "POST /api/claudecode/auth/logout", Handler: s.handleClaudeCodeAuthLogout, Perm: secOwn, Scope: scopeGlobal},

		// ── Multi-project registry ───────────────────────────────────
		// The list itself is already filtered per identity by
		// visibleProjectEntries; project.read gates seeing the tab at all —
		// hub-wide, or on a project shared with the caller (scopeProjectList).
		{Pattern: "/api/projects", Handler: s.handleProjects, Methods: []string{"GET"}, Perm: read, Scope: scopeProjectList},
		{Pattern: "GET /api/projects/events", Handler: s.handleProjectsEvents, Perm: read, Scope: scopeProjectList},
		{Pattern: "POST /api/projects/new", Handler: s.handleProjectNew, Perm: write, Scope: scopeGlobal},
		{Pattern: "POST /api/projects/{idx}/run", Handler: s.handleProjectRun, Perm: start, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/stop", Handler: s.handleProjectStop, Perm: stop, Scope: scopeProjectIdx},
		{Pattern: "DELETE /api/projects/{idx}", Handler: s.handleProjectDelete, Perm: write, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/hidden", Handler: s.handleProjectHidden, Perm: viewPrefs, Scope: scopeProjectIdx},
		// Who besides its owner may reach a project (Task 20366). The roster
		// is a read: everyone on a project may see who else is. Changing it
		// takes project.share, a maintainer's permission, on *this* project,
		// and the handler also caps every grant at the caller's own role
		// there. Leaving is the one change a member makes about themselves,
		// so it sits at view.prefs, the weakest permission a member holds.
		// See members_api.go.
		{Pattern: "GET /api/projects/{idx}/members", Handler: s.handleProjectMembers, Perm: read, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/members", Handler: s.handleProjectMemberAdd, Perm: share, Scope: scopeProjectIdx, Sudo: sudoHandler},
		{Pattern: "PATCH /api/projects/{idx}/members", Handler: s.handleProjectMemberChange, Perm: share, Scope: scopeProjectIdx, Sudo: sudoHandler},
		{Pattern: "DELETE /api/projects/{idx}/members", Handler: s.handleProjectMemberRemove, Perm: share, Scope: scopeProjectIdx},
		{Pattern: "DELETE /api/projects/{idx}/members/self", Handler: s.handleProjectMemberLeave, Perm: viewPrefs, Scope: scopeProjectIdx},
		// Which other projects may read this one (Task 20498). Reading the
		// list is a read: everyone on a project may see it, narrowed to the
		// projects they can see themselves. Changing it takes
		// project.readers, which only the project's administrators hold: an
		// entry hands this project's source to every run of another project,
		// and nobody there is bounded by a role here. Both writes ask for a
		// recent sign-in. See readers_api.go.
		{Pattern: "GET /api/projects/{idx}/readers", Handler: s.handleProjectReaders, Perm: read, Scope: scopeProjectIdx},
		{Pattern: "PUT /api/projects/{idx}/readers", Handler: s.handleProjectReaderAdd, Perm: readers, Scope: scopeProjectIdx, Sudo: sudoWrites},
		{Pattern: "DELETE /api/projects/{idx}/readers", Handler: s.handleProjectReaderRemove, Perm: readers, Scope: scopeProjectIdx, Sudo: sudoWrites},
		// A project's schedules (Task 20546). Reading them is a read:
		// everyone on a project may see them, whom each acts for and why a
		// firing was skipped. Changing them takes project.write, a
		// maintainer's. Adding or deleting one asks for a recent sign-in, and
		// so does taking one over by an edit or a resume — it then acts for
		// the person taking it, as a new one would — which its handler asks.
		// Firing one now starts a run, so its handler asks run.start as well.
		// See schedules_api.go.
		{Pattern: "GET /api/projects/{idx}/schedules", Handler: s.handleSchedules, Perm: read, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/schedules", Handler: s.handleScheduleCreate, Perm: write, Scope: scopeProjectIdx, Sudo: sudoWrites},
		{Pattern: "GET /api/projects/{idx}/schedules/preview", Handler: s.handleSchedulePreview, Perm: read, Scope: scopeProjectIdx},
		{Pattern: "GET /api/projects/{idx}/schedules/{id}", Handler: s.handleSchedule, Perm: read, Scope: scopeProjectIdx},
		{Pattern: "PUT /api/projects/{idx}/schedules/{id}", Handler: s.handleScheduleUpdate, Perm: write, Scope: scopeProjectIdx, Sudo: sudoHandler},
		{Pattern: "DELETE /api/projects/{idx}/schedules/{id}", Handler: s.handleScheduleDelete, Perm: write, Scope: scopeProjectIdx, Sudo: sudoWrites},
		{Pattern: "POST /api/projects/{idx}/schedules/{id}/enable", Handler: s.handleScheduleEnable, Perm: write, Scope: scopeProjectIdx, Sudo: sudoHandler},
		{Pattern: "POST /api/projects/{idx}/schedules/{id}/disable", Handler: s.handleScheduleDisable, Perm: write, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/schedules/{id}/run", Handler: s.handleScheduleRunNow, Perm: write, Scope: scopeProjectIdx},
		{Pattern: "GET /api/projects/{idx}/schedules/{id}/history", Handler: s.handleScheduleHistory, Perm: read, Scope: scopeProjectIdx},
		// A project's egress proxy configuration (Task 20542): the proxy and
		// how the project's runs use it, the proxy-only credentials it binds
		// and what each destination reaches, its live sessions and the newest
		// credentials presented and refused. Reading it is a read: the handler
		// leaves out the names of credentials the caller may not see, and the
		// firewall detail of a caller below config.write. Binding takes
		// secret.own on the project — the floor, for one's own credential —
		// and the handler asks secret.grant there and on the hub for a shared
		// one, as a grant of it is held (holdsSharedSecretWrite). Ending a
		// binding is its credential's owner's, or secret.revoke's on the
		// project. Binding asks for a recent sign-in; ending one takes access
		// away and does not. Never a value, in any answer or push. See
		// egress_config_api.go.
		{Pattern: "GET /api/projects/{idx}/egress", Handler: s.handleProjectEgress, Perm: read, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/egress/bindings", Handler: s.handleProjectEgressBind, Perm: secOwn, Scope: scopeProjectIdx, Sudo: sudoWrites},
		{Pattern: "DELETE /api/projects/{idx}/egress/bindings/{id}", Handler: s.handleProjectEgressUnbind, Perm: secOwn, Scope: scopeProjectIdx},
		// Parallel features (Task 20341): git worktrees of the project, each
		// with its own task list and run settings. Addressed through the
		// parent project, so each is authorized against it; see
		// features_api.go. Creating, removing and publishing reshape the
		// project and push to its forge, so they take project.write.
		{Pattern: "GET /api/projects/{idx}/features", Handler: s.handleProjectFeatures, Perm: read, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/features", Handler: s.handleProjectFeatureCreate, Perm: write, Scope: scopeProjectIdx},
		{Pattern: "DELETE /api/projects/{idx}/features/{slug}", Handler: s.handleProjectFeatureDelete, Perm: write, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/features/{slug}/pr", Handler: s.handleProjectFeaturePR, Perm: write, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/features/{slug}/pr/refresh", Handler: s.handleProjectFeaturePRRefresh, Perm: write, Scope: scopeProjectIdx},
		// Choosing where a project's code runs is a fleet decision, not a
		// project one.
		{Pattern: "POST /api/projects/{idx}/executor", Handler: s.handleProjectExecutorBind, Perm: execMgmt, Scope: scopeProjectIdx, Sudo: sudoWrites},
		// What moving the project onto another executor or pool would lose
		// or break (Task 20493). It changes nothing, but it is a
		// maintainer's question: it reads the project's trees, grants and
		// policy, and describes where its code would run. The handler also
		// requires the caller to be on the target's access list, as a bind
		// does, so it cannot be used to look into an executor the caller may
		// not use. See projectmove_api.go.
		{Pattern: "GET /api/projects/{idx}/move/preflight", Handler: s.handleProjectMovePreflight, Perm: write, Scope: scopeProjectIdx},
		// Moving the project (Task 20494): its runs stopped, its source
		// captured, its binding switched and its target seeded and checked.
		// It changes where the project's code runs, so it takes what binding
		// does — and a recent sign-in — and the handler also requires the
		// target's access list. See projectmove_engine.go.
		{Pattern: "POST /api/projects/{idx}/move", Handler: s.handleProjectMoveStart, Perm: execMgmt, Scope: scopeProjectIdx, Sudo: sudoWrites},
		{Pattern: "GET /api/projects/{idx}/moves", Handler: s.handleProjectMoves, Perm: read, Scope: scopeProjectIdx},
		// One move, with what cleaning up after it removes, is the project's
		// to read; cleaning up takes what moving does, since after a
		// verified move it removes the source's own copy — and the handler
		// also requires that executor's access list and the caller's
		// confirmation (Task 20496). See projectmove_view.go.
		{Pattern: "GET /api/projects/{idx}/move/{id}", Handler: s.handleProjectMove, Perm: read, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/move/{id}/cleanup", Handler: s.handleProjectMoveCleanup, Perm: execMgmt, Scope: scopeProjectIdx, Sudo: sudoWrites},
		// Which repositories a project may work on (Task 20306). Reading the
		// list needs only project.read — it names repositories, not
		// credentials — while granting and withdrawing carry the same
		// authority as any other credential write. All three are evaluated
		// against *this* project's scope, so holding secret.grant on one
		// project does not let its maintainer widen another's access.
		{Pattern: "GET /api/projects/{idx}/repositories", Handler: s.handleProjectRepositories, Perm: read, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/repositories", Handler: s.handleProjectRepositoriesAssign, Perm: secGrant, Scope: scopeProjectIdx, Sudo: sudoWrites},
		{Pattern: "DELETE /api/projects/{idx}/repositories", Handler: s.handleProjectRepositoriesRevoke, Perm: secRevoke, Scope: scopeProjectIdx, Sudo: sudoWrites},
		// The installation's own inventory, for the picker. Project-scoped
		// rather than global despite describing a hub-wide App: it is read by
		// whoever is about to grant from it, and a project-pinned binding never
		// satisfies a global request.
		{Pattern: "GET /api/projects/{idx}/repositories/available", Handler: s.handleGitHubAppRepositories, Perm: secGrant, Scope: scopeProjectIdx},
		// The Claude credential a sandboxed run would authenticate with (Task
		// 20379). Reading it is project.read, like the repositories list: it
		// names a grant and key names, never a value, and the chip on the
		// Overview is for everyone who can start the run it describes. Granting
		// is secret.own here, the floor POST /api/grants has, narrowed in the
		// handler exactly as that route narrows: a shared secret also needs
		// secret.grant on this project, a personal one may be granted by its
		// owner alone. See harness_credential_api.go.
		{Pattern: "GET /api/projects/{idx}/harness-credential", Handler: s.handleProjectHarnessCredential, Perm: read, Scope: scopeProjectIdx},
		{Pattern: "POST /api/projects/{idx}/harness-credential", Handler: s.handleProjectHarnessCredentialGrant, Perm: secOwn, Scope: scopeProjectIdx, Sudo: sudoWrites},
		// The models the project's relayed runs may use (Task 20435): a
		// narrowing of the hub's allowlist, which is the project's to choose
		// and so project.write, as its other settings are.
		{Pattern: "PUT /api/projects/{idx}/model-relay", Handler: s.handleProjectModelRelay, Perm: write, Scope: scopeProjectIdx},
		// OpenRouter's model catalog for the dashboard's pickers (Task 20551),
		// fetched with the caller's own key and kept an hour per hub member.
		// Gated as the picker's write is: a project's model is config.write on
		// it, and the New project dialog's is creating a project, project.write
		// hub-wide, as POST /api/projects/new is. See openrouter_api.go.
		{Pattern: "GET /api/openrouter/models", Handler: s.handleOpenRouterModels, Perm: cfgWrite, Scope: scopeProject},
		{Pattern: "GET /api/projects/new/openrouter-models", Handler: s.handleOpenRouterModels, Perm: write, Scope: scopeGlobal},
		// The credit and rate limit of the caller's own OpenRouter key (Task
		// 20551): secret.own, whoever may keep a key of their own; the answer
		// is about theirs alone, and never carries it.
		{Pattern: "GET /api/openrouter/key", Handler: s.handleOpenRouterKey, Perm: secOwn, Scope: scopeGlobal},

		// ── Executor fleet ───────────────────────────────────────────
		// Registered without a method prefix so the handler's own method
		// check stays reachable: with `GET /api/executors`, any other verb
		// falls through to "/" and answers a JSON client with an HTML page.
		{Pattern: "/api/executors", Handler: s.handleExecutorsList, Methods: []string{"GET"}, Perm: execRead, Scope: scopeGlobal},
		{Pattern: "POST /api/executors/enroll", Handler: s.handleExecutorEnroll, Perm: execMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		// Which hub processes serve this control plane, which one leads, and
		// what each holds (Task 20354). Admin-only: member addresses are the
		// deployment's internal network topology.
		s.clusterStatusRoute(),
		// The edge-device bootstrap script (Task 20172), as an operator reads
		// it. Same permission as minting a token, because it is the other half
		// of the same action: it discloses the hub's URL, certificate pin and
		// build. The handler additionally refuses to answer over plaintext
		// HTTP.
		//
		// Written as a literal, like every other row: the table is also read
		// by the authz drift tests, which parse it as source. The literal is
		// checked against installScriptPath by
		// TestInstallScriptRouteMatchesTheConstant.
		{Pattern: "/install.sh", Handler: s.handleInstallScript, Methods: []string{"GET", "HEAD"}, Perm: execMgmt, Scope: scopeGlobal},
		// The same script as a device fetches it (Task 20521): by the ID of
		// the enrollment it was handed, while that enrollment could still
		// enroll it. Public because the device holds no hub credential and
		// never will — the bundle it carries is redeemed at the agent
		// endpoint, not here — so the handler is what decides, and
		// servedBeforeAuth carries the path past the hub's own authentication
		// (isDeviceInstallScript). Over plaintext it refuses too.
		{Pattern: "GET /install.sh/{enrollment}", Handler: s.handleDeviceInstallScript, Perm: public, Scope: scopeGlobal},
		// One executor, plus what it has actually run (Task 20244). execRead
		// rather than execMgmt: this is the read half of the fleet view, and
		// gating "what ran on the host" behind the permission to *change* the
		// fleet would put the audit out of reach of whoever is meant to
		// perform it.
		{Pattern: "GET /api/executors/{id}", Handler: s.handleExecutorDetail, Perm: execRead, Scope: scopeExecutor},
		{Pattern: "DELETE /api/executors/{id}", Handler: s.handleExecutorDelete, Perm: execMgmt, Scope: scopeExecutor, Sudo: sudoWrites},
		{Pattern: "POST /api/executors/{id}/cordon", Handler: s.handleExecutorCordon, Perm: execMgmt, Scope: scopeExecutor},
		{Pattern: "POST /api/executors/{id}/uncordon", Handler: s.handleExecutorUncordon, Perm: execMgmt, Scope: scopeExecutor, Sudo: sudoWrites},
		{Pattern: "POST /api/executors/{id}/drain", Handler: s.handleExecutorDrain, Perm: execMgmt, Scope: scopeExecutor},
		// Where this executor's payloads run: on the device's host, or in a
		// container on it, and under which engine, runtime and image (Task
		// 20307). Registered without a method prefix because one handler serves
		// both the read and the write — see handleExecutorSandbox for why they
		// are not two routes — and its own method check answers anything else.
		//
		// execMgmt for the GET as well as the write, which is stricter than the
		// executor detail route above. Deliberately: this response describes a
		// containment boundary and the precise reasons it might not hold on a
		// given device — an agent too old to honour it, an engine missing from
		// its PATH. That is reconnaissance rather than status, so reading it is
		// an administrative act.
		{Pattern: "/api/executors/{id}/sandbox", Handler: s.handleExecutorSandbox, Methods: []string{"GET", "PUT", "POST"}, Perm: execMgmt, Scope: scopeExecutor, Sudo: sudoWrites},
		// Run the isolation probe under the executor's runtime now (Task 20439).
		{Pattern: "POST /api/executors/{id}/isolation-probe", Handler: s.handleExecutorIsolationProbe, Perm: execMgmt, Scope: scopeExecutor},

		// The other two policies a hub holds about an executor (Task 20310).
		// Same shape and same reasoning as the sandbox route above, including
		// execMgmt on the GET: a ceiling describes what this device will and
		// will not hold a workload to, and an access list names the people and
		// groups who may reach it. Both are reconnaissance in the hands of
		// someone deciding where to put a payload.
		{Pattern: "/api/executors/{id}/limits", Handler: s.handleExecutorLimits, Methods: []string{"GET", "PUT", "POST"}, Perm: execMgmt, Scope: scopeExecutor, Sudo: sudoWrites},
		{Pattern: "/api/executors/{id}/audience", Handler: s.handleExecutorAudience, Methods: []string{"GET", "POST", "DELETE"}, Perm: execMgmt, Scope: scopeExecutor, Sudo: sudoWrites},
		// A device's labels: what a label grant reaching it is matched against
		// (Task 20432). The permission enrolling one takes.
		{Pattern: "/api/executors/{id}/labels", Handler: s.handleExecutorLabels, Methods: []string{"GET", "PUT"}, Perm: execMgmt, Scope: scopeExecutor, Sudo: sudoWrites},

		// Virtual executors (Task 20345): sub-executors of an enrolled device
		// with their own engine, runtime, firewall and host devices. {id} is
		// the device on …/virtuals and the virtual executor on …/virtual, so
		// the gate authorizes each request against the executor it is about.
		// execMgmt on the reads for the sandbox route's reason: a device's
		// hardware inventory and why its firewall would not hold are
		// reconnaissance.
		{Pattern: "/api/executors/{id}/virtuals", Handler: s.handleVirtualExecutors, Methods: []string{"GET", "POST"}, Perm: execMgmt, Scope: scopeExecutor, Sudo: sudoWrites},
		{Pattern: "/api/executors/{id}/virtual", Handler: s.handleVirtualExecutor, Methods: []string{"GET", "PUT", "DELETE"}, Perm: execMgmt, Scope: scopeExecutor, Sudo: sudoWrites},
		// A device's firewall rule set (Task 20363): the superset every sandbox
		// on it must fit inside, its virtual executors' included. execMgmt on
		// the read for the sandbox route's reason — it says what the fleet's
		// sandboxes can reach and why a rule set would not hold on a device.
		{Pattern: "/api/executors/{id}/firewall", Handler: s.handleExecutorFirewall, Methods: []string{"GET", "PUT", "POST"}, Perm: execMgmt, Scope: scopeExecutor, Sudo: sudoWrites},
		// A project's own rule set, which may only narrow its executor's.
		// config.write — a project's maintainers — evaluated against this
		// project, so a maintainer of one project cannot reach another's. The
		// read is open to the project's readers so the Overview's card can ask
		// without drawing a refusal, but the handler answers anyone below
		// config.write with nothing: the view shows the governing device's
		// rules, which is fleet reconnaissance for whoever cannot change them.
		{Pattern: "/api/firewall", Handler: s.handleProjectFirewall, Methods: []string{"GET", "PUT", "POST"},
			Perm: cfgWrite, MethodPerms: map[string]authz.Permission{http.MethodGet: read}, Scope: scopeProject},
		// The card's recently blocked list (Task 20437), answered like the
		// card: to config.write, and to anyone else with visible:false.
		{Pattern: "GET /api/firewall/blocked", Handler: s.handleFirewallBlocked, Perm: read, Scope: scopeProject},

		// ── Compliance audit trail ───────────────────────────────────
		// Admin-only, and global: the trail records the actions of every
		// role including those above the reader, so it is not something a
		// project-scoped grant should ever confer. See authz.PermAuditRead.
		{Pattern: "GET /api/audit", Handler: s.handleAuditList, Perm: auditRead, Scope: scopeGlobal},
		{Pattern: "GET /api/audit/verify", Handler: s.handleAuditVerify, Perm: auditRead, Scope: scopeGlobal},

		// ── Browser telemetry, read side (Task 20251) ────────────────
		// Same permission and scope as the audit trail above, on the same
		// reasoning: a trail carries URLs, view names, user agents and
		// error text from other people's sessions, which is the same class
		// of cross-tenant operational record. Writing one is public (see
		// the ingest rows); reading one is not.
		{Pattern: "GET /api/telemetry", Handler: s.handleTelemetryList, Perm: auditRead, Scope: scopeGlobal},
		{Pattern: "GET /api/telemetry/sessions", Handler: s.handleTelemetrySessions, Perm: auditRead, Scope: scopeGlobal},

		// ── Browser telemetry, the policy itself (Task 20311) ────────
		// user.manage rather than the config.write every other Settings
		// route uses. This is the switch that decides whether the hub
		// records what other people's browsers did — the URLs they
		// opened, their user agent, their address — and that decision
		// belongs to the role that may also read the result. Granting it
		// to maintainer would produce a role able to start collecting and
		// unable to look. See telemetry_config_api.go.
		{Pattern: "GET /api/config/telemetry", Handler: s.handleTelemetrySettings, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "PUT /api/config/telemetry", Handler: s.handleTelemetrySettingsSave, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		// Approval notifications (Task 20427): the webhooks the hub tells
		// approvers through. Admin-only, for the reason telemetry is: a
		// webhook decides where a stream of who-asked-for-what and
		// which-token-waits leaves the hub for, and giving that to the role
		// that brokers credentials would let it route its own oversight. The
		// test sends one fixed message to a configured webhook, nowhere else.
		{Pattern: "GET /api/config/notifications", Handler: s.handleNotificationsSettings, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "PUT /api/config/notifications", Handler: s.handleNotificationsSettingsSave, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/config/notifications/test", Handler: s.handleNotificationsTest, Perm: userMgmt, Scope: scopeGlobal},
		// The hub's free-space floor (Task 20381): admin only, like every
		// other hub-scope setting the panel writes.
		{Pattern: "GET /api/config/disk", Handler: s.handleDiskFloorSettings, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "PUT /api/config/disk", Handler: s.handleDiskFloorSave, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},

		// ── Secrets, grants, and leases ──────────────────────────────
		// Global, and never below maintainer. Reads are gated on
		// secret.grant rather than project.read because the list of which
		// credentials exist, which executor holds them, and what each one
		// may reach is reconnaissance: the roles that cannot broker access
		// have no reason to enumerate it. Deletions and lease revocations
		// take secret.revoke, so an operator can be given the ability to
		// pull a leaked credential without the ability to issue one.
		//
		// The first six are declared at secret.own, which sits at operator,
		// and narrowed inside each handler (Task 20275). The permission on the
		// route is a floor, not the whole answer: a caller holding only
		// secret.own sees and manages the secrets they personally own, while
		// the shared inventory above still requires secret.grant/secret.revoke
		// exactly as it did before. That narrowing is written once in
		// secrets_owner.go and pinned by
		// TestSecretsRoutesNarrowOperatorsToTheirOwn, because a floor that is
		// lower than the real rule is only safe while every handler above it
		// remembers to apply the rule.
		{Pattern: "GET /api/secrets", Handler: s.handleSecretsList, Perm: secOwn, Scope: scopeGlobal},
		{Pattern: "POST /api/secrets", Handler: s.handleSecretCreate, Perm: secOwn, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/secrets/{id}", Handler: s.handleSecretDelete, Perm: secOwn, Scope: scopeGlobal, Sudo: sudoWrites},
		// A Kubernetes share's next token (Task 20416): renewed by the hub
		// now, or taken from its owner's terminal. Narrowed in the handler
		// exactly as the DELETE above is — a personal share by its owner, a
		// shared one by secret.grant — see kubeshare.go.
		{Pattern: "POST /api/secrets/{id}/renew", Handler: s.handleSecretRenew, Perm: secOwn, Scope: scopeGlobal, Sudo: sudoWrites},
		// Whether the caller may delete a secret, or renew a share, asked by
		// `cloop remote kube revoke` and `renew` before they touch the
		// cluster with the caller's own credentials (Task 20420). Narrowed in
		// the handler by the predicates the DELETE and the renewal apply.
		{Pattern: "GET /api/secrets/{id}/authorize", Handler: s.handleSecretAuthorize, Perm: secOwn, Scope: scopeGlobal},
		// Sharing a personal Claude credential with named people (Task 20533).
		// Narrowed in the handler and in the broker to the secret's owner, and,
		// to give a share back, to the person it names; see secret_shares.go.
		// Sharing asks for a recent sign-in; stopping a share takes access
		// away, and is exempt for the reason a revocation is.
		{Pattern: "POST /api/secrets/{id}/shares", Handler: s.handleSecretShare, Perm: secOwn, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/secrets/{id}/shares/{identity}", Handler: s.handleSecretUnshare, Perm: secOwn, Scope: scopeGlobal},
		{Pattern: "GET /api/grants", Handler: s.handleGrantsList, Perm: secOwn, Scope: scopeGlobal},
		// Which executors a subject reaches now, for the grant dialog (Task
		// 20432). Names executors only to a caller who may list them.
		{Pattern: "GET /api/grants/matches", Handler: s.handleGrantSubjectMatches, Perm: secOwn, Scope: scopeGlobal},
		{Pattern: "POST /api/grants", Handler: s.handleGrantCreate, Perm: secOwn, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/grants/{id}", Handler: s.handleGrantDelete, Perm: secOwn, Scope: scopeGlobal, Sudo: sudoWrites},
		// Which running workloads hold a grant, for the revoke confirmation
		// (Task 20403): narrowed in the handler to grants the caller may
		// revoke, as the DELETE above is.
		{Pattern: "GET /api/grants/{id}/holders", Handler: s.handleGrantHolders, Perm: secOwn, Scope: scopeGlobal},
		// An administrator's acknowledgement that a kubeconfig grant may be
		// delivered without the Kubernetes access monitor (Task 20420), and
		// its withdrawal. Admin-only — user.manage, the permission that
		// administers access itself — because it decides that a grant's
		// holders get more than the grant says: without the monitor its
		// namespaces and verbs are not enforced. See unguarded_api.go.
		{Pattern: "POST /api/grants/{id}/unguarded", Handler: s.handleGrantUnguardedAck, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/grants/{id}/unguarded", Handler: s.handleGrantUnguardedWithdraw, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "GET /api/leases", Handler: s.handleLeasesList, Perm: secGrant, Scope: scopeGlobal},
		{Pattern: "POST /api/leases/{id}/revoke", Handler: s.handleLeaseRevoke, Perm: secRevoke, Scope: scopeGlobal},
		// Connecting a GitHub App (Task 20306). Discovery takes a private key
		// in the request body and stores nothing, but it is gated at secGrant
		// rather than read: it is the first step of minting a credential, and
		// it makes the hub sign an assertion of this hub's identity to a host
		// the caller names. Global, because connecting an App is hub-wide —
		// the per-project half of the feature lives on the project routes
		// above.
		{Pattern: "POST /api/github-app/installations", Handler: s.handleGitHubAppInstallations, Perm: secGrant, Scope: scopeGlobal},
		// Self-service access requests (Task 20271). The split permission is
		// the feature: filing, listing and withdrawing take secRequest, which
		// sits at operator, while deciding takes secGrant at maintainer.
		// Asking confers nothing — a request is a row with a justification on
		// it — and an operator who can ask is one who no longer has to
		// negotiate access out of band, which is where over-broad standing
		// grants come from.
		//
		// The list route is gated at the lower permission and narrowed inside
		// the handler: a caller who cannot decide sees only their own
		// requests, because the full queue names which credentials exist and
		// who has been asking for them.
		// The name-and-kind catalogue a requester needs to name a secret.
		// Strictly less than GET /api/secrets, which stays at secGrant — see
		// handleSecretCatalog for what is left out and why.
		{Pattern: "GET /api/secrets/catalog", Handler: s.handleSecretCatalog, Perm: secRequest, Scope: scopeGlobal},
		// An SSH server's host keys, for a proxy-only SSH credential's pin
		// (Task 20542): the hub connects to the server as its egress proxy's
		// SSH relay would, reads the keys it offers and stores nothing — the
		// person confirms a fingerprint and the credential's mint, which asks
		// for a recent sign-in, stores the pin. secret.own, the floor of
		// minting one's own credential. A private address is fetched for a
		// hub administrator alone. See egress_keyscan.go.
		{Pattern: "POST /api/egress/ssh-host-keys", Handler: s.handleSSHHostKeys, Perm: secOwn, Scope: scopeGlobal},
		{Pattern: "GET /api/grant-requests", Handler: s.handleGrantRequestsList, Perm: secRequest, Scope: scopeGlobal},
		{Pattern: "POST /api/grant-requests", Handler: s.handleGrantRequestCreate, Perm: secRequest, Scope: scopeGlobal},
		{Pattern: "POST /api/grant-requests/{id}/withdraw", Handler: s.handleGrantRequestWithdraw, Perm: secRequest, Scope: scopeGlobal},
		{Pattern: "POST /api/grant-requests/{id}/approve", Handler: s.handleGrantRequestApprove, Perm: secGrant, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/grant-requests/{id}/deny", Handler: s.handleGrantRequestDeny, Perm: secGrant, Scope: scopeGlobal},
		{Pattern: "GET /api/grant-requests/{id}/uses", Handler: s.handleGrantRequestUses, Perm: secGrant, Scope: scopeGlobal},
		// The approvals inbox (Task 20427): the grant requests and API tokens
		// waiting on the caller, and how many, for the navigation badge.
		// Ungated like /api/me, and for its reason: the answer is computed
		// from the caller's own authority — the decision routes' rules,
		// applied per item — so a caller who may decide nothing gets an empty
		// inbox rather than a 403 and an audit row on every broadcast.
		{Pattern: "GET /api/approvals", Handler: s.handleApprovals, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /api/approvals/count", Handler: s.handleApprovalsCount, Perm: public, Scope: scopeGlobal},

		// ── CI/CD federation (Task 20278) ────────────────────────────
		// Two of these are public and the rest are not, and the split is
		// the whole design.
		//
		// The exchange and the relay are reached by a GitHub Actions
		// runner, which has no cloop session and never will: its credential
		// is a forge-signed OIDC assertion, and then a session token this
		// hub minted for it. Declaring them public here is not a gap — it
		// says the route gate has nothing to add, because the handler does
		// the authenticating. servedBeforeAuth carries the same two paths
		// past the hub's own auth for the same reason, and both refuse
		// outright when ui.ci.enabled is false.
		//
		// Everything else is an operator editing a policy that hands out
		// the hub's Anthropic credential, which is the authority secGrant
		// already names: writing a rule is materially minting a credential
		// for a repository. Reading the allowlist takes the same permission
		// rather than a lower one, because the list of repositories a hub
		// will act for is itself a map of what to compromise to reach it.
		{Pattern: "POST /api/ci/token", Handler: s.handleCIExchange, Perm: public, Scope: scopeGlobal},
		// A subtree pattern, because the path is whichever Anthropic endpoint
		// the SDK inside the runner chose to call. The verbs listed are the
		// ones the relay's own allowlist admits (pkg/claudeproxy/policy.go);
		// anything else is refused by the mux before the handler runs, which
		// is one fewer place the API surface is decided.
		{Pattern: "/api/ci/anthropic/", Handler: s.handleCIRelay, Methods: []string{"GET", "POST"}, Perm: public, Scope: scopeGlobal},
		// The model relay for sandboxed runs (Task 20435), when
		// executors.model_relay.listener is dashboard: public for the reason
		// the CI relay is — the sandbox presents a session token this hub
		// minted for its run, and holds no hub session by design — and
		// answering 404 on any other configuration.
		{Pattern: modelRelayMount + "/", Handler: s.handleModelRelay, Methods: []string{"GET", "POST"}, Perm: public, Scope: scopeGlobal},
		// OpenRouter's API through the same relay (Task 20550): authenticated
		// by the run's relay session token, as the Anthropic mount is.
		{Pattern: openRouterRelayMount + "/", Handler: s.handleModelRelay, Methods: []string{"GET", "POST"}, Perm: public, Scope: scopeGlobal},
		// The relay's settings ask for a recent sign-in (Task 20448): its
		// upstream URL is where the hub's Anthropic key is sent, and its issuer
		// decides whose tokens the rules are matched against.
		{Pattern: "GET /api/ci/config", Handler: s.handleCISettings, Perm: secGrant, Scope: scopeGlobal},
		{Pattern: "PUT /api/ci/config", Handler: s.handleCISettingsSave, Perm: cfgWrite, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "GET /api/ci/rules", Handler: s.handleCIRulesList, Perm: secGrant, Scope: scopeGlobal},
		{Pattern: "POST /api/ci/rules", Handler: s.handleCIRuleCreate, Perm: secGrant, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/ci/rules/test", Handler: s.handleCIRuleTest, Perm: secGrant, Scope: scopeGlobal},
		{Pattern: "PUT /api/ci/rules/{id}", Handler: s.handleCIRuleUpdate, Perm: secGrant, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/ci/rules/{id}", Handler: s.handleCIRuleDelete, Perm: secGrant, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "GET /api/ci/sessions", Handler: s.handleCISessionsList, Perm: secGrant, Scope: scopeGlobal},
		{Pattern: "DELETE /api/ci/sessions/{id}", Handler: s.handleCISessionRevoke, Perm: secRevoke, Scope: scopeGlobal},
		{Pattern: "GET /api/ci/exchanges", Handler: s.handleCIExchanges, Perm: secGrant, Scope: scopeGlobal},
		// A pipeline whose rule names sandboxes runs its agent there (Task
		// 20548): it hands the hub a task with its runs session and reads the
		// outcome back. Public for the relay's reason — the session token is
		// the credential, and the handlers authenticate it (ciRunSession);
		// servedBeforeAuth carries both past the hub's own auth.
		{Pattern: "POST /api/ci/runs", Handler: s.handleCIRunCreate, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /api/ci/runs/{id}", Handler: s.handleCIRunStatus, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /api/ci/pipeline-runs", Handler: s.handleCIPipelineRuns, Perm: secGrant, Scope: scopeGlobal},

		// ── Executor pools (Task 20482) ──────────────────────────────
		// Administering a pool is an administrator's: it decides which
		// machines run which projects, and its credential starts runners.
		// executor.manage on every route, a recent sign-in on the writes.
		{Pattern: "GET /api/executor-pools", Handler: s.handleExecutorPoolsList, Perm: execMgmt, Scope: scopeGlobal},
		{Pattern: "POST /api/executor-pools", Handler: s.handleExecutorPoolCreate, Perm: execMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "GET /api/executor-pools/{id}", Handler: s.handleExecutorPoolDetail, Perm: execMgmt, Scope: scopePool},
		{Pattern: "PUT /api/executor-pools/{id}", Handler: s.handleExecutorPoolUpdate, Perm: execMgmt, Scope: scopePool, Sudo: sudoWrites},
		{Pattern: "POST /api/executor-pools/{id}/revoke", Handler: s.handleExecutorPoolRevoke, Perm: execMgmt, Scope: scopePool, Sudo: sudoWrites},
		{Pattern: "POST /api/executor-pools/{id}/credentials", Handler: s.handleExecutorPoolCredentialMint, Perm: execMgmt, Scope: scopePool, Sudo: sudoWrites},
		{Pattern: "DELETE /api/executor-pools/{id}/credentials/{cid}", Handler: s.handleExecutorPoolCredentialRevoke, Perm: execMgmt, Scope: scopePool, Sudo: sudoWrites},
		{Pattern: "GET /api/executor-pools/{id}/audience", Handler: s.handleExecutorPoolAudience, Perm: execMgmt, Scope: scopePool},
		{Pattern: "POST /api/executor-pools/{id}/audience", Handler: s.handleExecutorPoolAudience, Perm: execMgmt, Scope: scopePool, Sudo: sudoWrites},
		{Pattern: "DELETE /api/executor-pools/{id}/audience", Handler: s.handleExecutorPoolAudience, Perm: execMgmt, Scope: scopePool, Sudo: sudoWrites},
		// Holding a pool and releasing it (Task 20486).
		{Pattern: "POST /api/executor-pools/{id}/cordon", Handler: s.handleExecutorPoolCordon, Perm: execMgmt, Scope: scopePool, Sudo: sudoWrites},
		{Pattern: "POST /api/executor-pools/{id}/uncordon", Handler: s.handleExecutorPoolUncordon, Perm: execMgmt, Scope: scopePool, Sudo: sudoWrites},
		// The record of a pool's dedicated nodes (Task 20525).
		{Pattern: "GET /api/executor-pools/{id}/nodes", Handler: s.handleExecutorPoolNodes, Perm: execMgmt, Scope: scopePool},
		// The executor controller's chart, which `helm install` fetches by
		// URL with no credential (Task 20486): a file of this build that holds
		// nothing of anyone's. servedBeforeAuth carries it past the hub's auth.
		{Pattern: kubecontroller.ChartArchivePath, Handler: s.handleExecutorControllerChart, Methods: []string{"GET", "HEAD"}, Perm: public, Scope: scopeGlobal},
		// A pool's controller: public for the reason the CI relay is — the
		// controller presents the cloop_pool1_ credential minted for its pool,
		// which the handlers check, and holds no hub session by design.
		// servedBeforeAuth carries the five paths past the hub's own auth.
		{Pattern: "GET /api/pool-controller/feed", Handler: s.handlePoolControllerFeed, Perm: public, Scope: scopeGlobal},
		{Pattern: "POST /api/pool-controller/runners", Handler: s.handlePoolControllerRunners, Perm: public, Scope: scopeGlobal},
		{Pattern: "POST /api/pool-controller/runners/retire", Handler: s.handlePoolControllerRetire, Perm: public, Scope: scopeGlobal},
		{Pattern: "POST /api/pool-controller/status", Handler: s.handlePoolControllerStatus, Perm: public, Scope: scopeGlobal},
		{Pattern: "POST /api/pool-controller/nodes", Handler: s.handlePoolControllerNodes, Perm: public, Scope: scopeGlobal},

		// ── SCIM 2.0 provisioning (Task 20415) ───────────────────────
		// The identity provider's routes are public for the reason the CI
		// exchange is: the handler authenticates — a cloop_scim_ credential,
		// and nothing else of the hub's — so the route gate has nothing to
		// add, and servedBeforeAuth carries /scim/v2 past the hub's own
		// authentication. Every one of them refuses without the credential,
		// and refuses outright on a hub without single sign-on.
		{Pattern: "GET /scim/v2/ServiceProviderConfig", Handler: s.handleSCIMServiceProviderConfig, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /scim/v2/ResourceTypes", Handler: s.handleSCIMResourceTypes, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /scim/v2/ResourceTypes/{id}", Handler: s.handleSCIMResourceType, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /scim/v2/Schemas", Handler: s.handleSCIMSchemas, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /scim/v2/Schemas/{id}", Handler: s.handleSCIMSchema, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /scim/v2/Users", Handler: s.handleSCIMUsersList, Perm: public, Scope: scopeGlobal},
		{Pattern: "POST /scim/v2/Users", Handler: s.handleSCIMUserCreate, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /scim/v2/Users/{id}", Handler: s.handleSCIMUserGet, Perm: public, Scope: scopeGlobal},
		{Pattern: "PUT /scim/v2/Users/{id}", Handler: s.handleSCIMUserReplace, Perm: public, Scope: scopeGlobal},
		{Pattern: "PATCH /scim/v2/Users/{id}", Handler: s.handleSCIMUserPatch, Perm: public, Scope: scopeGlobal},
		{Pattern: "DELETE /scim/v2/Users/{id}", Handler: s.handleSCIMUserDelete, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /scim/v2/Groups", Handler: s.handleSCIMGroupsList, Perm: public, Scope: scopeGlobal},
		{Pattern: "POST /scim/v2/Groups", Handler: s.handleSCIMGroupCreate, Perm: public, Scope: scopeGlobal},
		{Pattern: "GET /scim/v2/Groups/{id}", Handler: s.handleSCIMGroupGet, Perm: public, Scope: scopeGlobal},
		{Pattern: "PUT /scim/v2/Groups/{id}", Handler: s.handleSCIMGroupReplace, Perm: public, Scope: scopeGlobal},
		{Pattern: "PATCH /scim/v2/Groups/{id}", Handler: s.handleSCIMGroupPatch, Perm: public, Scope: scopeGlobal},
		{Pattern: "DELETE /scim/v2/Groups/{id}", Handler: s.handleSCIMGroupDelete, Perm: public, Scope: scopeGlobal},
		// Everything else under /scim/v2 — bulk, /Me, a mistyped path — is
		// a SCIM error, never the dashboard's page.
		{Pattern: "/scim/v2/", Handler: s.handleSCIMFallback, Methods: []string{"GET", "POST", "PUT", "PATCH", "DELETE"},
			Perm: public, Scope: scopeGlobal},
		// The credential and the legal holds, administered from Settings.
		// user.manage: a credential that can deactivate every account is
		// access administration, and so is deciding whose stored
		// credentials an offboarding must keep.
		{Pattern: "GET /api/scim", Handler: s.handleSCIMStatus, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "POST /api/scim/credentials", Handler: s.handleSCIMCredentialCreate, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/scim/credentials/{id}/rotate", Handler: s.handleSCIMCredentialRotate, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/scim/credentials/{id}/revoke", Handler: s.handleSCIMCredentialRevoke, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "GET /api/users/holds", Handler: s.handleLegalHolds, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "POST /api/users/holds", Handler: s.handleLegalHoldPlace, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/users/holds/release", Handler: s.handleLegalHoldRelease, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},

		// ── API tokens ───────────────────────────────────────────────
		// Global and admin-only. Minting a token provisions an identity
		// that acts without a browser or an IdP session, which is the same
		// class of action as managing role bindings — hence token.admin
		// rather than a maintainer-level permission.
		//
		// Reads are gated identically to writes on purpose. The list names
		// every non-interactive credential on the hub, its roles, and which
		// projects it reaches: a map of where to aim, useful to nobody who
		// cannot already mint one. Note that holding this permission is
		// necessary but not sufficient to create a token — the handler also
		// refuses to issue roles the caller does not hold (Task 20175).
		{Pattern: "GET /api/tokens", Handler: s.handleTokensList, Perm: tokenAdmin, Scope: scopeGlobal},
		{Pattern: "POST /api/tokens", Handler: s.handleTokenCreate, Perm: tokenAdmin, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/tokens/{id}", Handler: s.handleTokenRevoke, Perm: tokenAdmin, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/tokens/{id}/approve", Handler: s.handleTokenApprove, Perm: tokenAdmin, Scope: scopeGlobal, Sudo: sudoWrites},
		// The static admin token (Task 20406): whether one is configured,
		// its fingerprint and last use, and retiring it on every member
		// without a restart. token.admin like the rows above — it is the
		// credential they replace — and held by the static token itself,
		// which may retire itself.
		{Pattern: "GET /api/static-token", Handler: s.handleStaticToken, Perm: tokenAdmin, Scope: scopeGlobal},
		{Pattern: "POST /api/static-token/retire", Handler: s.handleStaticTokenRetire, Perm: tokenAdmin, Scope: scopeGlobal, Sudo: sudoWrites},

		// ── Active sessions ──────────────────────────────────────────
		// Global, and gated on session.admin rather than user.manage:
		// terminating a session is containment and changes nobody's
		// standing rights, so the on-call operator who needs it should
		// not also need the ability to rewrite role bindings. Reading is
		// gated at the same level as revoking because the list itself —
		// who is signed in, from where, on what — is reconnaissance.
		{Pattern: "GET /api/sessions", Handler: s.handleSessionsList, Perm: sessAdmin, Scope: scopeGlobal},
		{Pattern: "DELETE /api/sessions/{id}", Handler: s.handleSessionRevoke, Perm: sessAdmin, Scope: scopeGlobal, Sudo: sudoHandler},

		// ── Display glasses (Task 20194) ─────────────────────────────
		// The wearable's own surface. Ordinary project reads: the link
		// authenticates as a role-ceilinged token bound to the user who
		// generated it, so these rows say nothing special — which is the
		// point. The credential is narrow; the endpoints are not
		// privileged. Since Task 20238 a default link also carries
		// task.mutate, reachable only on the two dictation rows below.
		{Pattern: "GET /api/glasses/projects", Handler: s.handleGlassesProjects, Perm: read, Scope: scopeProjectList},
		{Pattern: "GET /api/glasses/tasks", Handler: s.handleGlassesTasks, Perm: read, Scope: scopeProject},
		{Pattern: "GET /api/glasses/tasks/{id}", Handler: s.handleGlassesTaskDetail, Perm: read, Scope: scopeProject},

		// Dictated tasks from the wearable (Task 20238). Duplicated onto
		// the /api/glasses/ prefix rather than shared with the dashboard's
		// rows below, because that prefix is the entire surface a link may
		// reach (see tokenKindAdmitted) — a glasses token calling
		// /api/transcribe is refused by path before its role is consulted.
		//
		// The handler for task creation is the dashboard's own, so the
		// wearable cannot drift into a second ID-assignment path: reusing
		// it is what keeps "externally added tasks overwrite each other"
		// from having a third place to come back in.
		//
		// These are the only two task.mutate rows under this prefix, and
		// TestGlassesSurface_GrantsNoMoreThanTaskMutate holds that line:
		// the link's role ceiling is operator, so anything stronger added
		// here would silently widen every link already in a user's phone.
		{Pattern: "GET /api/glasses/dictate", Handler: s.handleDictateStatus, Perm: read, Scope: scopeProject},
		{Pattern: "POST /api/glasses/transcribe", Handler: s.handleTranscribe, Perm: task, Scope: scopeProject},
		{Pattern: "POST /api/glasses/tasks", Handler: s.handleTaskAdd, Perm: task, Scope: scopeProject},

		// Link management, scoped to the caller's own identity by
		// construction: no parameter names a user, the owner is read off
		// the session, and glassesSelfService refuses any caller holding
		// a token — so a leaked link cannot mint its own successor.
		// Public for the same reason logout-all is: a user whose role was
		// never bound still needs to be able to revoke their own
		// credential, and gating that would put an operator in the path.
		{Pattern: "GET /api/glasses/link", Handler: s.handleGlassesLinkGet, Perm: public},
		// Minting a link asks for a recent sign-in, in the handler (Task 20448).
		{Pattern: "POST /api/glasses/link", Handler: s.handleGlassesLinkCreate, Perm: public, Sudo: sudoHandler},
		{Pattern: "DELETE /api/glasses/link", Handler: s.handleGlassesLinkRevoke, Perm: public},

		// The wearable's diagnostic trail (Task 20251). Duplicated onto this
		// prefix for the same reason the dictation rows above are, and here
		// the reason is the whole point of the row: the glasses are the front
		// end with no console, no network inspector and no way for a wearer to
		// report more than a sentence, so they are the surface telemetry was
		// built for — and tokenKindAdmitted would refuse them at
		// /api/telemetry by path. Public, like the dashboard's ingest: a link
		// in its terminal dead state is exactly the condition worth recording.
		{Pattern: "POST /api/glasses/telemetry", Handler: s.handleGlassesTelemetryIngest, Perm: public},

		// And the wearable's half of the may-I-send question (Task 20311),
		// on this prefix for the same pinning reason as the row above.
		{Pattern: "GET /api/glasses/telemetry/config", Handler: s.handleGlassesTelemetryClientConfig, Perm: public},

		// ── Per-identity quotas (Task 20182) ─────────────────────────
		// Global and admin-only. A quota is the ceiling on what an
		// identity may consume, so the ability to edit one is the ability
		// to grant yourself unlimited compute and unlimited spend — the
		// same class of authority as rewriting role bindings, which is
		// what user.manage already names. Anything weaker would make the
		// cap advisory: a tenant who can raise their own limit does not
		// have one.
		//
		// The read is gated identically. It names every tenant on the hub
		// and what each one is spending, which is both a roster and a map
		// of who is worth compromising.
		{Pattern: "GET /api/quotas", Handler: s.handleQuotasList, Perm: userMgmt, Scope: scopeGlobal},
		{Pattern: "PUT /api/quotas/{identity}", Handler: s.handleQuotaSet, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/quotas/{identity}", Handler: s.handleQuotaClear, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},

		// Offboarding (Task 20261). PermUserManage because it is the most
		// consequential access change the hub offers: it ends every session
		// and credential one identity holds and writes a deny binding.
		//
		// The dry-run preview shares the route, and therefore the gate.
		// Enumerating somebody's entire credential footprint is exactly the
		// read a stolen operator cookie would want, and putting it behind a
		// cheaper permission is how the two drift apart.
		{Pattern: "POST /api/users/offboard", Handler: s.handleUserOffboard, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},

		// The caller's own quota. Ungated for the same reason as
		// /api/session/logout-all: it is scoped to the caller by
		// construction — the handler takes no identity and reads the one
		// on the request — and a tenant who cannot see why a run was
		// refused files a ticket instead of waiting for a counter to fall.
		{Pattern: "GET /api/quota/me", Handler: s.handleQuotaMe, Perm: public},

		// Per-identity spend (Task 20264). `read` rather than userMgmt, and
		// deliberately so: the handler returns the caller's own row and
		// nothing else unless they hold user.manage, so the narrow case needs
		// a permission every bound role has. It takes no identity parameter —
		// the subject comes off the request — which is what makes "a
		// non-admin cannot read another identity's spend" true by
		// construction rather than by a check.
		//
		// Still deny-by-default: `read` is a real permission, so an
		// authenticated-but-unbound identity is refused at the gate and sees
		// nothing, not even its own figure.
		{Pattern: "GET /api/cost/identities", Handler: s.handleCostIdentities, Perm: read, Scope: scopeGlobal},

		// ── The hub's own description (Task 20257) ───────────────────
		// An OpenAPI 3 document generated from this table, so an
		// integrator does not have to read Go source to find out what the
		// hub exposes or what each endpoint costs in permissions.
		//
		// project.read — the weakest real permission — rather than public,
		// and the reasoning runs both ways. It is not secret: the surface
		// is fixed by the build, identical on every hub of this version,
		// and published at docs/reference/http-api.md, so gating it
		// protects nothing an attacker could not read from the repository.
		// But nothing needs it before authenticating either — the
		// dashboard never fetches it, and the machine clients that do hold
		// an API token — so leaving it open would widen the unauthenticated
		// surface to buy exactly nothing. scopeGlobal because the document
		// describes the hub, not a project; see /api/projects for the same
		// pairing.
		{Pattern: "GET /api/openapi.json", Handler: s.handleOpenAPI, Perm: read, Scope: scopeGlobal},

		// Prometheus scrape endpoint. `cloop ui` served no metrics at all
		// before this. Gated on audit.read because the payload names every
		// identity and what each one spends — oversight-grade data of the
		// same class as the audit trail, and on a hosted hub a wide-open
		// /metrics is a tenant roster for anyone who can reach the port.
		// A scraper authenticates with an API token holding the role.
		{Pattern: "GET /metrics", Handler: s.handleMetrics, Perm: auditRead, Scope: scopeGlobal},
	}

	// The favicon set and the web app manifest (Task 20228), spliced in from
	// their own table so that serving an icon and registering it cannot drift
	// apart. Public, and additionally exempt from authentication: nothing that
	// fetches an icon — a browser probing /favicon.ico, a display-glasses
	// launcher rendering a saved app — sends a credential. See icons.go.
	table = append(table, s.executorUpgradeRoutes()...)
	table = append(table, s.forwarderRoutes()...)
	table = append(table, s.knowledgeRoutes()...)
	// Customer accounts (Task 20522): customers_api.go; a customer's own
	// people, teams and invitations (Task 20523): customer_admin_api.go; and
	// accepting an invitation: invite_api.go.
	table = append(table, s.customerRoutes()...)
	table = append(table, s.customerAdminRoutes()...)
	// A customer's budget, credit and billing status (Task 20527):
	// customer_budget_api.go.
	table = append(table, s.customerBudgetRoutes()...)
	// Billing through a billing system (Task 20528): billing_api.go. Its
	// webhook is public to the gate and authenticates Stripe's signature.
	table = append(table, s.billingRoutes()...)
	// The Billing tab's reads, its export and the markup (Task 20530):
	// billing_dashboard.go.
	table = append(table, s.billingDashboardRoutes()...)
	table = append(table, s.inviteRoutes()...)
	// The run-scoped knowledge search (Task 20472): public to the gate, the
	// handlers authenticating a run's knowledge session token.
	table = append(table, s.knowledgeRunRoutes()...)
	// Terminal sign-in (Task 20412): `cloop login`'s two endpoints and the
	// approval page a signed-in browser decides on.
	table = append(table, s.deviceRoutes()...)
	// The review gate's settings (Task 20357), beside the other per-project
	// run options under /api/options.
	table = append(table, s.reviewGateRoutes()...)
	// The hub doctor's checks, run by the hub on itself (Task 20434).
	table = append(table, s.hubHealthRoutes()...)
	table = append(table, s.hubCARoutes()...)
	return append(table, s.iconRoutes()...)
}
