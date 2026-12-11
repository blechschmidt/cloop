package ui

// The customer boundary in the dashboard (Task 20522).
//
// pkg/customer keeps the hub's customers and works out where a person stands;
// authz.CustomerAllows decides, from that standing, whether they may reach a
// resource owned by a customer. This file is where the hub asks: it opens the
// store, works out a caller's authz.Tenancy, looks up who owns a project, an
// executor, a pool or a team, and closes what a change shut somebody out of.
//
// # Where the boundary is enforced
//
//   - grant.decide (authz.go) applies it to every decision about a project or
//     an executor — deny, under authz.SourceCustomer — and caps a confined
//     caller's global-scope decision at authz.CustomerCeiling. Every route's
//     permission, every handler's require(), narrowToReadable and the stream
//     re-checks go through it.
//   - viewerSees (access.go) applies it to visibility first, before owners,
//     shares and teams: the project list, the ?project_idx and {idx} index
//     spaces, and every per-recipient push.
//   - gate (routes.go) refuses a request naming a project, an executor or a
//     pool the caller's tenancy does not reach with 404 before the permission
//     is asked (customerGate), so another customer's resource is
//     indistinguishable from one that does not exist.
//   - statedb refuses any stored pairing — a binding, a team share, a
//     readers-list entry — that joins two customers, and an assignment that
//     would leave one.
//   - the hub-wide pushes (executor, pool, secrets, audit) reach a confined
//     dashboard only for what its tenancy reaches (customerMayReceive).
//
// A hub with no customers pays one atomic load and a slice length per
// question, and behaves exactly as before.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/apitoken"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hubteam"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// invalidateCustomers is the bus invalidation a customer change publishes.
const invalidateCustomers = "customers"

type customerStoreState struct {
	mu    sync.Mutex
	store *customer.Store
	db    *statedb.DB
	opts  []customer.Option
}

// OpenCustomerStore returns the customer store backed by the hub's
// control-plane database, opening it on first call. Fatal to `cloop ui` on
// error, like the team store: a hub that could not read the customers table
// would come up with every customer's resources open to every other
// customer's people, and its suspended customers running.
func (s *Server) OpenCustomerStore() (*customer.Store, error) {
	s.customers.mu.Lock()
	defer s.customers.mu.Unlock()
	if s.customers.store != nil {
		return s.customers.store, nil
	}
	db, err := statedb.Open(state.DBPath(s.WorkDir))
	if err != nil {
		return nil, fmt.Errorf("open control-plane database: %w", err)
	}
	db = db.AsControlPlane()
	opts := append([]customer.Option{
		customer.WithErrorHandler(func(err error) {
			s.log().Warn(logger.EventAuthz, 0, "customers: still enforcing the last known set",
				map[string]interface{}{"error": err.Error()})
		}),
		customer.WithOnChange(s.onCustomersChange),
	}, s.customers.opts...)
	store, err := customer.New(db, opts...)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	s.customers.db, s.customers.store = db, store
	dispatchCustomers.Store(store)
	dispatchBudgetHub.Store(s)
	return store, nil
}

// customerStore returns the open store, or nil on a hub without one — which
// has no customers.
func (s *Server) customerStore() *customer.Store {
	if s == nil {
		return nil
	}
	s.customers.mu.Lock()
	defer s.customers.mu.Unlock()
	return s.customers.store
}

func (s *Server) closeCustomerStore() {
	s.customers.mu.Lock()
	db, store := s.customers.db, s.customers.store
	s.customers.db, s.customers.store = nil, nil
	s.customers.mu.Unlock()
	if store != nil {
		dispatchCustomers.CompareAndSwap(store, nil)
	}
	if db != nil {
		_ = db.Close()
	}
}

// customersExist reports whether the hub has any customer, i.e. whether the
// boundary exists: a slice length behind the store's cache.
func (s *Server) customersExist() bool {
	return s.customerStore().Any()
}

// onCustomersChange runs whenever a reload finds the customers or what they
// own different — a customer created, suspended, resumed or closed, its people
// or groups changed, a resource assigned — wherever the change came from. The
// way a team change does: every live stream and sandbox terminal is re-checked
// and closed where its person can no longer read its project, and every
// project list may have changed.
func (s *Server) onCustomersChange(c customer.Change) {
	defer recoverGoroutine("customer change")
	s.evictWithdrawnStreams()
	s.kickWithdrawnTerminals()
	s.broadcastProjectsUpdate()
	if raw, err := json.Marshal(map[string]any{"event": "changed", "customers": c.Customers, "ownership": c.Ownership}); err == nil {
		s.deliverToAll(wsMessage{Type: "customers_update", Data: raw})
	}
	s.readersRefreshAll()
	s.egressRefreshAll()
	// Who administers which customer, and which pools each owns, are what
	// the Billing tab shows and to whom (Task 20530). Every member hears of a
	// customer change itself, so this is not announced on the bus.
	s.oweBilling(nil)
}

// announceCustomersChange tells the other hub members the customers changed.
func (s *Server) announceCustomersChange(id string) {
	s.publishInvalidate(invalidateCustomers, map[string]string{"customer": id})
}

// onBusCustomersInvalidate handles another member's (or the CLI's)
// announcement.
func (s *Server) onBusCustomersInvalidate() {
	store := s.customerStore()
	if store == nil {
		return
	}
	store.Invalidate()
	go func() {
		defer recoverGoroutine("customer reload")
		_ = store.Refresh()
	}()
}

// AnnounceCustomersChange posts the bus event a hub member would publish after
// changing the customers, for a writer that is not a member — `cloop customer`.
func AnnounceCustomersChange(db *statedb.DB, origin, id string) error {
	if db == nil {
		return fmt.Errorf("no database")
	}
	payload, err := json.Marshal(map[string]string{"customer": id})
	if err != nil {
		return err
	}
	_, err = db.AppendHubEvents([]statedb.HubEventRow{{
		Origin: origin, Topic: busTopicInvalidate, Key: invalidateCustomers,
		Payload: string(payload), CreatedAt: time.Now(),
	}})
	return err
}

// watchCustomers re-reads the customers every memberWatchInterval, for the
// reason watchTeams re-reads the teams: a change made where no bus reaches —
// the CLI on a hub with no cluster — still closes a suspended customer's
// streams within seconds.
func (s *Server) watchCustomers(ctx context.Context) {
	defer recoverGoroutine("customer watcher")
	t := time.NewTicker(memberWatchInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if store := s.customerStore(); store != nil {
				_ = store.Refresh()
			}
		}
	}
}

// ── where a caller stands ────────────────────────────────────────────────────

// subjectTenancy is where sub stands at the customer boundary. A hub without
// customers has none; a caller that is no person — no single sign-on, the
// static token — and a person named in oidc.admin_emails stand above it; a
// person in a customer is confined to it; and a person in no customer who
// holds the admin role hub-wide administers every customer's resources.
func (s *Server) subjectTenancy(sub *authz.Subject) authz.Tenancy {
	store := s.customerStore()
	if !store.Any() {
		return authz.Tenancy{}
	}
	if sub == nil || !s.oidcEnabled() {
		return authz.Tenancy{Active: true, HubWide: true}
	}
	denied := s.Authz.DeniedBy(sub, authz.GlobalScope) != nil
	operator := !denied && s.OIDC.IsAdmin(identityFromSubject(sub))
	f := customer.Facts{Key: subjectMemberKey(sub), Groups: sub.Groups}
	if store.NeedsDirectory() {
		f.SCIMGroups = s.Authz.DirectoryGroups(sub)
	}
	t := store.TenancyOf(f, operator)
	if !t.HubWide && !t.Confined && !denied && s.authzActive() &&
		s.Authz.Resolve(sub, authz.GlobalScope).Role == authz.RoleAdmin {
		t.HubWide = true
	}
	return t
}

// customerFloor adds to d, a person's decision outside any one project, what
// belonging to an active customer gives them (Task 20523): authz.CustomerFloor,
// so somebody the role policy names nowhere — a person an invitation just let
// in, on a hub whose default role is none — can still use the dashboard and,
// as the customer's administrator, keep the customer. What they see of
// projects comes from what is shared with them; nothing of the hub's own
// reads or telemetry comes with the floor.
func (s *Server) customerFloor(sub *authz.Subject, scope authz.Scope, d authz.Decision) authz.Decision {
	store := s.customerStore()
	if sub == nil || !s.oidcEnabled() || !store.Any() {
		return d
	}
	f := customer.Facts{Key: subjectMemberKey(sub), Groups: sub.Groups}
	if store.NeedsDirectory() {
		f.SCIMGroups = s.Authz.DirectoryGroups(sub)
	}
	for _, m := range store.MembershipsOf(f) {
		if m.Status == customer.StatusActive {
			floor := authz.CustomerFloor(sub.Label(), scope)
			if len(d.Permissions()) == 0 {
				// The floor is all they hold: say so, rather than name the
				// default role that granted nothing.
				return floor
			}
			return authz.Union(d, floor)
		}
	}
	return d
}

// identityTenancy is subjectTenancy for an identity; nil is no person.
func (s *Server) identityTenancy(user *oidcauth.Identity) authz.Tenancy {
	if user == nil {
		return s.subjectTenancy(nil)
	}
	return s.subjectTenancy(subjectFromIdentity(user))
}

// recipientTenancy is where a stream's credential stands: a token acts for its
// owner, and a token nobody owns — and the static token — for the operator.
func (s *Server) recipientTenancy(user *oidcauth.Identity, tok *apitoken.Token) authz.Tenancy {
	if !s.customersExist() {
		return authz.Tenancy{}
	}
	if user == nil && tok != nil {
		if tok.Owner != nil {
			return s.subjectTenancy(subjectFromOwner(tok.Owner))
		}
		// A token nobody owns stands with what no customer owns (grant.tenancy).
		return authz.Tenancy{Active: true}
	}
	return s.identityTenancy(user)
}

// reachableEntries drops the projects a caller standing at t does not reach:
// the last narrowing of every project list, whatever narrowed it before, so
// that no kind of credential lists another customer's project.
func (s *Server) reachableEntries(t authz.Tenancy, entries []multiui.ProjectEntry) []multiui.ProjectEntry {
	if !t.Active || t.HubWide {
		return entries
	}
	out := entries[:0:0]
	for _, e := range entries {
		if authz.CustomerAllows(t, s.projectCustomer(e.Path)) {
			out = append(out, e)
		}
	}
	return out
}

// reachableStatuses is reachableEntries for a status list.
func (s *Server) reachableStatuses(t authz.Tenancy, statuses []multiui.ProjectStatus) ([]multiui.ProjectStatus, bool) {
	if !t.Active || t.HubWide {
		return statuses, false
	}
	out := statuses[:0:0]
	for _, st := range statuses {
		path := st.Path
		if st.Parent != "" {
			path = st.Parent
		}
		if authz.CustomerAllows(t, s.projectCustomer(path)) {
			out = append(out, st)
		}
	}
	return out, len(out) != len(statuses)
}

// requestTenancy is where the caller of r stands.
func (s *Server) requestTenancy(r *http.Request) authz.Tenancy {
	return s.grantFor(r).tenancy()
}

// subjectConfined reports whether sub belongs to a customer, which keeps them
// inside it whatever role a mapping gives them.
func (s *Server) subjectConfined(sub *authz.Subject) bool {
	return sub != nil && s.customersExist() && s.subjectTenancy(sub).Confined
}

// ── who owns what ────────────────────────────────────────────────────────────

// projectCustomer is the customer that owns the project at path — a
// feature's is its project's — or "".
func (s *Server) projectCustomer(path string) string {
	store := s.customerStore()
	if !store.Any() {
		return ""
	}
	return store.ProjectOwner(policyProjectPath(path))
}

// executorCustomer is the customer that owns an executor — a virtual
// executor's is its device's, a pool runner's its pool's, and a binding value
// "pool:<id>" names the pool — or "". A lookup that fails answers with a
// customer nobody acts in, so the boundary fails closed for everyone it holds.
func (s *Server) executorCustomer(id string) string {
	store := s.customerStore()
	if !store.Any() || strings.TrimSpace(id) == "" {
		return ""
	}
	owner, err := store.ExecutorOwner(id)
	if err != nil {
		s.log().Warn(logger.EventAuthz, 0, "customers: cannot read an executor's owner; refusing it to everyone the boundary holds",
			map[string]interface{}{"executor": id, "error": err.Error()})
		return unreadableOwner
	}
	return owner
}

// unreadableOwner stands for an owner a failed lookup could not read: no
// tenancy ever acts in it.
const unreadableOwner = "cus_\x00unreadable"

// poolCustomer is the customer that owns an executor pool, or "".
func (s *Server) poolCustomer(id string) string {
	store := s.customerStore()
	if !store.Any() {
		return ""
	}
	return store.PoolOwner(id)
}

// teamCustomer is the customer that owns a team, or "".
func (s *Server) teamCustomer(slug string) string {
	store := s.customerStore()
	if !store.Any() {
		return ""
	}
	return store.TeamOwner(slug)
}

// customerBound applies the boundary to d, a decision about scope for a
// caller standing at t: nothing on a project or executor the caller's tenancy
// does not reach, and, for a confined caller, no more than the ceiling where
// no one resource is in question.
func (s *Server) customerBound(t authz.Tenancy, scope authz.Scope, d authz.Decision) authz.Decision {
	if !t.Active || t.HubWide {
		return d
	}
	if scope.ProjectPath != "" && !authz.CustomerAllows(t, s.projectCustomer(scope.ProjectPath)) {
		return authz.Deny(authz.SourceCustomer, d.SubjectLabel, scope)
	}
	if scope.Executor != "" && !authz.CustomerAllows(t, s.executorCustomer(scope.Executor)) {
		return authz.Deny(authz.SourceCustomer, d.SubjectLabel, scope)
	}
	if !t.Confined {
		return d
	}
	switch {
	case scope.IsGlobal(), scope.Executor != "":
		// Nothing of the hub or its fleet to administer.
		return authz.CustomerCeiling(d)
	case scope.ProjectPath != "":
		// Their own project, without the organisation's credentials.
		return authz.CustomerProjectCeiling(d)
	}
	return d
}

// kickWithdrawnTerminals ends every sandbox terminal whose person can no
// longer attach in its project: the re-check each terminal makes on its own
// tick, made now, so a suspension closes them at once.
func (s *Server) kickWithdrawnTerminals() {
	for _, t := range s.attachStreamsMatching(func(streamCredential) bool { return true }) {
		end, ok := s.attachRecheck(attachOpen{cred: t.cred, workDir: t.workDir})
		if ok {
			continue
		}
		if end.code == "" && end.message == "" {
			end = streamEnd{message: "access to this project was withdrawn"}
		}
		select {
		case t.kick <- end:
		default:
		}
	}
}

// customerGate refuses a request naming an executor ({id} on an executor
// route), an executor pool ({id} on a pool route) or a customer ({id} on a
// customer route) that the caller's tenancy does not reach, with the 404 a
// resource that does not exist gets, and records the refusal. Projects need no step here: the index a request names is
// resolved against the caller's own project list, which the boundary already
// filtered, and an index-less one is refused by decide on the project it
// falls back to.
func (s *Server) customerGate(w http.ResponseWriter, r *http.Request, rs routeSpec, perm authz.Permission) bool {
	t := s.requestTenancy(r)
	if !t.Active || t.HubWide {
		return true
	}
	var owner string
	var scope authz.Scope
	switch rs.Scope {
	case scopeExecutor:
		scope = executorScope(r)
		owner = s.executorCustomer(scope.Executor)
	case scopePool:
		owner = s.poolCustomer(r.PathValue("id"))
	case scopeCustomer:
		// The customer is its own owner (Task 20523); one that does not
		// exist is nobody's to reach.
		owner = unreadableOwner
		if c, ok := s.customerStore().Get(r.PathValue("id")); ok {
			owner = c.ID
		}
	default:
		return true
	}
	if authz.CustomerAllows(t, owner) {
		return true
	}
	g := s.grantFor(r)
	s.auditAuthz(r, authz.Deny(authz.SourceCustomer, g.subjectLabel(), scope), perm, scope, false)
	apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "the requested resource does not exist"))
	return false
}

// callerReachesExecutor reports whether r's caller may reach an executor — an
// executor ID, or "pool:<id>" — across the customer boundary.
func (s *Server) callerReachesExecutor(r *http.Request, id string) bool {
	t := s.requestTenancy(r)
	if !t.Active || t.HubWide {
		return true
	}
	return authz.CustomerAllows(t, s.executorCustomer(id))
}

// callerReachesProject reports whether r's caller may reach the project at
// path across the customer boundary.
func (s *Server) callerReachesProject(r *http.Request, path string) bool {
	t := s.requestTenancy(r)
	if !t.Active || t.HubWide {
		return true
	}
	return authz.CustomerAllows(t, s.projectCustomer(path))
}

// writeCustomerBoundary answers a write statedb refused because it would have
// joined two customers — a binding, a share, a readers-list entry, an
// assignment — with a 409 naming each pairing, and reports whether it did.
func writeCustomerBoundary(w http.ResponseWriter, err error) bool {
	var be *statedb.CustomerBoundaryError
	if !errors.As(err, &be) {
		return false
	}
	pairings := make([]string, 0, len(be.Pairings))
	for _, p := range be.Pairings {
		pairings = append(pairings, p.String())
	}
	writeJSONStatus(w, http.StatusConflict, map[string]any{
		"error":    "that would join two customers: " + strings.Join(pairings, "; "),
		"code":     "customer_boundary",
		"pairings": pairings,
	})
	return true
}

// refuseGrantSubject answers a grant, or a request for one, whose subject
// crosses the customer boundary for r's caller, and reports whether it did.
// A caller the boundary holds names one project or one executor their
// tenancy reaches: a wildcard, a label selector and "any" each reach every
// customer's runs, so only the hub's administrators may write them.
func (s *Server) refuseGrantSubject(w http.ResponseWriter, r *http.Request, sub secretbroker.Subject) bool {
	t := s.requestTenancy(r)
	if !t.Active || t.HubWide {
		return false
	}
	reached := false
	switch sub.Type {
	case secretbroker.SubjectProject:
		reached = sub.Value != "*" && s.callerReachesProject(r, sub.Value)
	case secretbroker.SubjectExecutor:
		reached = sub.Value != "*" && s.callerReachesExecutor(r, sub.Value)
	}
	if reached {
		return false
	}
	switch sub.Type {
	case secretbroker.SubjectProject, secretbroker.SubjectExecutor:
		if sub.Value != "*" {
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "the requested resource does not exist"))
			return true
		}
	}
	apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
		"a grant to "+sub.String()+" would reach other customers' runs: name one project or one executor of your own"))
	return true
}

// personCustomers returns the customers a person is known to belong to ahead
// of their signing in: by name, and through the SCIM directory. A membership
// that comes from an identity-provider group is known only from the person's
// own token, so it is not among them.
func (s *Server) personCustomers(identityKey string) map[string]bool {
	store := s.customerStore()
	if !store.Any() {
		return nil
	}
	f := customer.Facts{Key: identityKey}
	if store.NeedsDirectory() {
		sub := &authz.Subject{Email: identityKey}
		if rest, ok := strings.CutPrefix(identityKey, "sub:"); ok {
			sub = &authz.Subject{Sub: rest}
		}
		f.SCIMGroups = s.Authz.DirectoryGroups(sub)
	}
	out := map[string]bool{}
	for _, m := range store.MembershipsOf(f) {
		out[m.CustomerID] = true
	}
	return out
}

// refuseShareAcrossCustomers answers a project share that would cross the
// customer boundary, and reports whether it did:
//
//   - a team another customer owns — or, for a caller the boundary holds, a
//     team outside their tenancy — is answered as a team that does not exist;
//   - a team owned by one customer is refused on another customer's project;
//   - a person known to belong only to customers other than the project's —
//     or known to belong to one, on a project no customer owns — is refused.
//
// A person whose customer comes from an identity-provider group is not known
// here; whatever they are given, the boundary keeps every project of a
// customer they are not in out of their reach.
func (s *Server) refuseShareAcrossCustomers(w http.ResponseWriter, r *http.Request, projectPath, key string) bool {
	if !s.customersExist() {
		return false
	}
	owner := s.projectCustomer(projectPath)
	if slug, isTeam := hubteam.SlugOfShareKey(key); isTeam {
		if slug == hubteam.Everyone {
			return false
		}
		tc := s.teamCustomer(slug)
		if id, builtin := hubteam.CustomerOfBuiltin(slug); builtin {
			tc = id
		}
		if !authz.CustomerAllows(s.requestTenancy(r), tc) {
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound,
				"there is no team "+slug+" on this hub — an administrator creates teams under Settings → Teams"))
			return true
		}
		switch {
		case tc == "" || tc == owner:
			return false
		case owner == "":
			// A customer's team, and its team of everyone in it, is shared
			// with that customer's projects alone (Task 20523): on a project
			// no customer owns it would reach nobody, until the project was
			// given to the customer.
			writeJSONStatus(w, http.StatusConflict, map[string]any{
				"error": "a customer's team is shared only with that customer's projects, and this project belongs to no customer",
				"code":  "customer_boundary"})
			return true
		}
		writeCustomerBoundary(w, &statedb.CustomerBoundaryError{Pairings: []statedb.CustomerPairing{{
			Kind: "share", Project: projectPath, Other: key, ProjectCustomer: owner, OtherCustomer: tc}}})
		return true
	}
	known := s.personCustomers(key)
	if len(known) == 0 || (owner != "" && known[owner]) {
		return false
	}
	msg := key + " cannot be given this project: a project is shared only within its customer"
	if t := s.requestTenancy(r); t.HubWide {
		// The hub's administrators are told which side is whose.
		what := "this project belongs to no customer"
		if owner != "" {
			what = "this project belongs to another customer"
		}
		msg = key + " belongs to a customer, and " + what + ": a project is shared only within its customer"
	}
	writeJSONStatus(w, http.StatusConflict, map[string]any{"error": msg, "code": "customer_boundary"})
	return true
}

// refusePersonAcrossCustomers answers r's caller naming a person outside
// their own tenancy — sharing a personal secret, say — and reports whether it
// did: for a caller inside customers, a person known to belong only to others;
// for a caller in no customer, a person known to belong to one.
func (s *Server) refusePersonAcrossCustomers(w http.ResponseWriter, r *http.Request, key string) bool {
	t := s.requestTenancy(r)
	if !t.Active || t.HubWide {
		return false
	}
	known := s.personCustomers(key)
	if len(known) == 0 {
		return false
	}
	for id := range known {
		if t.Customers[id] {
			return false
		}
	}
	writeJSONStatus(w, http.StatusConflict, map[string]any{
		"error": key + " cannot be given it: it is shared only within your customer",
		"code":  "customer_boundary",
	})
	return true
}

// deliverToAllWithinBoundary is deliverToAll on a hub with customers. The
// hub-wide envelopes carry an event verb and an opaque id, and an id is still
// news: that another customer's executor went offline, or was bound. So each
// client is sent what its credential's tenancy may hear of — worked out with no
// broadcast lock held, since it can read the database.
func (s *Server) deliverToAllWithinBoundary(msg wsMessage) {
	s.hubMu.Lock()
	var clients []*hubClient
	for _, room := range s.hubClients {
		for hc := range room {
			clients = append(clients, hc)
		}
	}
	s.hubMu.Unlock()
	var owner *string
	for _, hc := range clients {
		out, ok := s.customerMessageFor(s.recipientTenancy(hc.user, hc.token), msg, &owner)
		if ok {
			s.sendOrLag(hc, out)
		}
	}
}

// customerMessageFor is msg as a recipient standing at t may receive it, and
// whether they may receive it at all. owner caches the executor a message
// names across the recipients of one delivery.
func (s *Server) customerMessageFor(t authz.Tenancy, msg wsMessage, owner **string) (wsMessage, bool) {
	if !t.Active || t.HubWide {
		return msg, true
	}
	switch msg.Type {
	case "executor_update":
		var p struct {
			ExecutorID string `json:"executor_id"`
		}
		if json.Unmarshal(msg.Data, &p) != nil {
			return msg, false
		}
		if p.ExecutorID == "" {
			return msg, true
		}
		if *owner == nil {
			o := s.executorCustomer(p.ExecutorID)
			*owner = &o
		}
		return msg, authz.CustomerAllows(t, **owner)
	case "audit_append", "forwarder_status":
		// The audit trail and the device forwarders are the hub's, which
		// nobody inside a customer administers.
		return msg, !t.Confined
	case "secrets_update", "approvals_update", "customers_update":
		// The fact, which makes a dashboard re-read lists the boundary
		// already filters, without the id of what changed.
		var p map[string]any
		_ = json.Unmarshal(msg.Data, &p)
		data, err := json.Marshal(map[string]any{"event": p["event"]})
		if err != nil {
			return msg, false
		}
		return wsMessage{Type: msg.Type, Data: data}, true
	}
	return msg, true
}

// customerHoldError refuses a dispatch for a project whose customer is
// suspended or closed (Task 20522).
type customerHoldError struct {
	Project  string
	Customer string
	Status   string
}

func (e *customerHoldError) Error() string {
	return fmt.Sprintf("%s belongs to customer %s, which is %s: no new run starts for its projects until an administrator resumes it",
		e.Project, e.Customer, e.Status)
}

// checkCustomerAdmitsRun is the gate every dispatch passes through: no run,
// helper or check of a project whose customer is suspended or closed starts.
// Read from the control plane itself, like checkNoOpenMove, so it holds for
// every path that reaches a dispatch — a person's Start, an automatic resume,
// a failover, a pool's queue — and fails closed when the answer cannot be
// read.
func checkCustomerAdmitsRun(workDir string) error {
	dir := controlPlaneDir()
	if dir == "" || strings.TrimSpace(workDir) == "" || !dispatchMayMeetCustomers() {
		return nil
	}
	dbPath := state.DBPath(dir)
	if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return fmt.Errorf("cannot tell whether %s's customer may run: %w", workDir, err)
	}
	defer db.Close()
	return customerAdmitsRun(db, workDir)
}

// customerAdmitsRun is checkCustomerAdmitsRun over an open control plane.
func customerAdmitsRun(db *statedb.DB, workDir string) error {
	project := policyProjectPath(workDir)
	id, err := db.ProjectCustomer(project)
	if err != nil {
		return fmt.Errorf("cannot tell whether %s's customer may run: %w", project, err)
	}
	if id == "" {
		return nil
	}
	c, err := db.GetCustomer(id)
	if err != nil {
		return fmt.Errorf("cannot tell whether %s's customer may run: %w", project, err)
	}
	if c.Status != statedb.CustomerStatusActive {
		return &customerHoldError{Project: project, Customer: c.Slug, Status: c.Status}
	}
	// Its budget, credit and billing standing (Task 20527): read from the
	// usage ledger as it stands now, and failing closed like the status above
	// when it cannot be read.
	hold, err := customerBudgetHold(db, c.ID, c.Slug)
	if err != nil {
		return fmt.Errorf("cannot tell whether %s's customer may run: %w", project, err)
	}
	if hold != nil {
		return hold
	}
	return nil
}

// dispatchCustomers is the customer store of the hub this process serves,
// for the package-level dispatch checks, which have no server to ask: nil, or
// a store with no customer, is a hub with no boundary — no database to open,
// and nothing refused, exactly as before customers existed. A store says so
// from its cache; what it says yes to is then read from the control plane.
var dispatchCustomers atomic.Pointer[customer.Store]

// dispatchMayMeetCustomers reports whether a dispatch has the boundary to
// check.
func dispatchMayMeetCustomers() bool {
	st := dispatchCustomers.Load()
	return st != nil && st.Any()
}

// customerExecutorError refuses a dispatch of a project onto an executor its
// customer does not own (Task 20522).
type customerExecutorError struct {
	Project, ProjectCustomer, Executor, ExecutorCustomer string
}

func (e *customerExecutorError) Error() string {
	whose := "no customer's"
	if e.ProjectCustomer != "" {
		whose = "another customer's"
	}
	return fmt.Sprintf("%s cannot run on %s: the executor belongs to a customer, and runs that customer's projects alone — this is %s project",
		e.Project, e.Executor, whose)
}

// checkCustomerExecutor refuses running the project at workDir on ex unless
// ex belongs to no customer or to the project's own (statedb.BindingAllowed).
// Asked of the executor a dispatch actually resolved, so it holds however the
// run got there.
func checkCustomerExecutor(workDir string, ex executor.Executor) error {
	dir := controlPlaneDir()
	if dir == "" || ex == nil || strings.TrimSpace(workDir) == "" || !dispatchMayMeetCustomers() {
		return nil
	}
	dbPath := state.DBPath(dir)
	if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return fmt.Errorf("cannot tell which customer's executor %s is: %w", ex.ID(), err)
	}
	defer db.Close()
	project := policyProjectPath(workDir)
	pc, err := db.ProjectCustomer(project)
	if err != nil {
		return fmt.Errorf("cannot tell which customer %s belongs to: %w", project, err)
	}
	ec, err := db.ExecutorCustomer(ex.ID())
	if err != nil {
		return fmt.Errorf("cannot tell which customer's executor %s is: %w", ex.ID(), err)
	}
	if statedb.BindingAllowed(pc, ec) {
		return nil
	}
	return &customerExecutorError{Project: project, ProjectCustomer: pc, Executor: ex.ID(), ExecutorCustomer: ec}
}

// refuseHeldCustomer answers a run request for a project whose customer is
// suspended or closed, before any slot is claimed, and reports whether it
// did. startWorkloadAs checks again; this is the same answer, early.
func (s *Server) refuseHeldCustomer(w http.ResponseWriter, workDir string) bool {
	if !s.customersExist() {
		return false
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		jsonErr(w, "cannot tell whether this project's customer may run: "+err.Error(), http.StatusServiceUnavailable)
		return true
	}
	defer db.Close()
	if err := customerAdmitsRun(db, workDir); err != nil {
		// A budget, credit or billing hold (Task 20527) leaves the project
		// paused, saying why and when it lifts, as well as refusing.
		if hold, ok := asCustomerHold(err); ok {
			s.holdProjectForBudget(workDir, hold, "refused")
		}
		jsonWorkloadErr(w, err)
		return true
	}
	return false
}

// writeCustomerHold answers a customerHoldError, and reports whether err was
// one.
func writeCustomerHold(w http.ResponseWriter, err error) bool {
	var crossing *customerExecutorError
	if errors.As(err, &crossing) {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": crossing.Error(), "code": "customer_boundary"})
		return true
	}
	if hold, ok := asCustomerHold(err); ok {
		body := map[string]any{"error": hold.Detail, "code": string(pausereason.CodeCustomerBudget),
			"hold": string(hold.Code), "reasons": hold.Reasons, "customer": hold.Customer, "period": hold.Period}
		if !hold.ResumesAt.IsZero() {
			body["resumes_at"] = hold.ResumesAt.UTC().Format(time.RFC3339)
		}
		writeJSONStatus(w, http.StatusConflict, body)
		return true
	}
	var held *customerHoldError
	if !errors.As(err, &held) {
		return false
	}
	writeJSONStatus(w, http.StatusConflict, map[string]any{
		"error":    held.Error(),
		"code":     "customer_" + held.Status,
		"customer": held.Customer,
	})
	return true
}

// forgetProjectCustomer drops a removed project's customer row.
func (s *Server) forgetProjectCustomer(path string) {
	store := s.customerStore()
	if store == nil {
		return
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		s.log().Warn(logger.EventAuthz, 0, "customers: cannot forget a removed project's customer",
			map[string]interface{}{"project": path, "error": err.Error()})
		return
	}
	defer db.Close()
	if err := db.ForgetProjectCustomer(path); err != nil {
		s.log().Warn(logger.EventAuthz, 0, "customers: cannot forget a removed project's customer",
			map[string]interface{}{"project": path, "error": err.Error()})
		return
	}
	store.Invalidate()
}
