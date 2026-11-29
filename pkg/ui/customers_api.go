package ui

// Customer accounts over REST (Task 20522):
//
//	GET    /api/customers                          the customers the caller may see
//	POST   /api/customers                          create one
//	GET    /api/customers/{id}                     one, by id or slug
//	PATCH  /api/customers/{id}                     rename it, change its billing contact or groups
//	POST   /api/customers/{id}/suspend             suspend it
//	POST   /api/customers/{id}/resume              resume a suspended one
//	POST   /api/customers/{id}/close               close it for good
//	POST   /api/customers/{id}/members             add a person by name, or change their role
//	DELETE /api/customers/{id}/members?identity=…  take a person off it
//	POST   /api/customers/assign                   move a project, executor, pool or team to a customer, or off one
//
// Every write takes user.manage at the global scope, a recent sign-in on a
// hub with single sign-on (sudo.go), and a hub administrator behind it
// (requireCustomerAdministrator): a customer decides who reaches what across
// the hub, so a person inside one never manages any — the customer ceiling
// takes user.manage from them whatever their role. Reading is anyone's who
// belongs to a customer, about their own: its name and status, and to its
// customer.admin people also its billing contact and people.
//
// Every change commits together with its audit row (customer.*), and is then
// announced to the other hub members, whose stores reload and close the
// streams and terminals the change shut somebody out of — as this member's
// already has when the write returns.

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// maxCustomerBodyBytes bounds a customer request.
const maxCustomerBodyBytes = 16 << 10

// customerRoutes are the customer routes, appended to the route table.
func (s *Server) customerRoutes() []routeSpec {
	const (
		userMgmt  = authz.PermUserManage
		viewPrefs = authz.PermViewPrefs
	)
	return []routeSpec{
		{Pattern: "GET /api/customers", Handler: s.handleCustomers, Perm: viewPrefs, Scope: scopeGlobal},
		{Pattern: "POST /api/customers", Handler: s.handleCustomerCreate, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/customers/assign", Handler: s.handleCustomerAssign, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "GET /api/customers/{id}", Handler: s.handleCustomer, Perm: viewPrefs, Scope: scopeGlobal},
		{Pattern: "PATCH /api/customers/{id}", Handler: s.handleCustomerUpdate, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/customers/{id}/suspend", Handler: s.handleCustomerMove("suspend"), Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/customers/{id}/resume", Handler: s.handleCustomerMove("resume"), Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/customers/{id}/close", Handler: s.handleCustomerMove("close"), Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "POST /api/customers/{id}/members", Handler: s.handleCustomerMemberPut, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
		{Pattern: "DELETE /api/customers/{id}/members", Handler: s.handleCustomerMemberRemove, Perm: userMgmt, Scope: scopeGlobal, Sudo: sudoWrites},
	}
}

// customerView is a customer as the API shows it.
type customerView struct {
	ID     string `json:"id"`
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	Status string `json:"status"`
	// The rest is shown to the hub's administrators and the customer's own
	// customer.admin people.
	BillingContact  string            `json:"billing_contact,omitempty"`
	IdPGroup        string            `json:"idp_group,omitempty"`
	SCIMGroup       string            `json:"scim_group,omitempty"`
	CreatedAt       string            `json:"created_at,omitempty"`
	CreatedBy       string            `json:"created_by,omitempty"`
	StatusChangedAt string            `json:"status_changed_at,omitempty"`
	StatusChangedBy string            `json:"status_changed_by,omitempty"`
	StatusReason    string            `json:"status_reason,omitempty"`
	ClosedAt        string            `json:"closed_at,omitempty"`
	Members         []customer.Member `json:"members,omitempty"`
	// Owns is what the customer owns, by kind.
	Owns map[string][]string `json:"owns,omitempty"`
	// MyRole is the caller's role on it, when they belong to it.
	MyRole string `json:"my_role,omitempty"`
}

// formatTime renders t as RFC 3339, or "" for the zero time.
func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func customerViewOf(c customer.Customer, full bool, owns map[string][]string, myRole string) customerView {
	v := customerView{ID: c.ID, Slug: c.Slug, Name: c.Label(), Status: c.Status, MyRole: myRole}
	if !full {
		return v
	}
	v.BillingContact, v.IdPGroup, v.SCIMGroup = c.BillingContact, c.IdPGroup, c.SCIMGroup
	v.CreatedAt, v.CreatedBy = formatTime(c.CreatedAt), c.CreatedBy
	v.StatusChangedAt, v.StatusChangedBy, v.StatusReason = formatTime(c.StatusChangedAt), c.StatusChangedBy, c.StatusReason
	v.ClosedAt = formatTime(c.ClosedAt)
	v.Members = c.Members
	if v.Members == nil {
		v.Members = []customer.Member{}
	}
	v.Owns = owns
	return v
}

// customerReader is what the caller may see of the customers.
type customerReader struct {
	admin bool
	// roles maps the customers the caller belongs to to their role there.
	roles map[string]string
}

func (s *Server) customerReaderFor(r *http.Request) customerReader {
	cr := customerReader{admin: s.callerIsHubAdministrator(r), roles: map[string]string{}}
	sub := s.callerSubject(r)
	if sub == nil {
		return cr
	}
	if store := s.customerStore(); store != nil {
		f := customer.Facts{Key: subjectMemberKey(sub), Groups: sub.Groups}
		if store.NeedsDirectory() {
			f.SCIMGroups = s.Authz.DirectoryGroups(sub)
		}
		for _, m := range store.MembershipsOf(f) {
			cr.roles[m.CustomerID] = m.Role
		}
	}
	return cr
}

// view is c as cr may see it, and whether they may see it at all.
func (cr customerReader) view(s *Server, c customer.Customer) (customerView, bool) {
	role, member := cr.roles[c.ID]
	if !cr.admin && !member {
		return customerView{}, false
	}
	full := cr.admin || role == customer.RoleAdmin
	var owns map[string][]string
	if full {
		owns = s.customerStore().Owned(c.ID)
	}
	return customerViewOf(c, full, owns, role), true
}

// handleCustomers serves GET /api/customers.
func (s *Server) handleCustomers(w http.ResponseWriter, r *http.Request) {
	cr := s.customerReaderFor(r)
	out := []customerView{}
	for _, c := range s.customerStore().All() {
		if v, ok := cr.view(s, c); ok {
			out = append(out, v)
		}
	}
	jsonOK(w, map[string]any{"customers": out, "manage": cr.admin, "roles": []string{customer.RoleAdmin, customer.RoleMember}})
}

// handleCustomer serves GET /api/customers/{id}: by id or slug. A customer
// the caller may not see is one that does not exist.
func (s *Server) handleCustomer(w http.ResponseWriter, r *http.Request) {
	c, ok := s.customerStore().Get(r.PathValue("id"))
	var v customerView
	if ok {
		v, ok = s.customerReaderFor(r).view(s, c)
	}
	if !ok {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "there is no such customer"))
		return
	}
	jsonOK(w, v)
}

// customerRequest is the body of a create or an update; a field left out of
// an update keeps its value.
type customerRequest struct {
	Slug           string  `json:"slug"`
	Name           *string `json:"name"`
	BillingContact *string `json:"billing_contact"`
	IdPGroup       *string `json:"idp_group"`
	SCIMGroup      *string `json:"scim_group"`
}

// handleCustomerCreate serves POST /api/customers.
func (s *Server) handleCustomerCreate(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	var req customerRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	created, err := store.Create(customer.Customer{Slug: req.Slug, Name: optString(req.Name),
		BillingContact: optString(req.BillingContact), IdPGroup: optString(req.IdPGroup),
		SCIMGroup: optString(req.SCIMGroup), CreatedBy: s.auditActor(r)},
		s.customerAudit(r, auditaction.ActionCustomerCreate, nil))
	if err != nil {
		writeCustomerError(w, err)
		return
	}
	s.announceCustomersChange(created.ID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(customerViewOf(created, true, store.Owned(created.ID), ""))
}

// handleCustomerUpdate serves PATCH /api/customers/{id}.
func (s *Server) handleCustomerUpdate(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	c, ok := s.customerAt(w, r, store)
	if !ok {
		return
	}
	var req customerRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	for field, value := range map[*string]*string{&c.Name: req.Name, &c.BillingContact: req.BillingContact,
		&c.IdPGroup: req.IdPGroup, &c.SCIMGroup: req.SCIMGroup} {
		if value != nil {
			*field = *value
		}
	}
	c.UpdatedBy = s.auditActor(r)
	stored, _, err := store.Update(c, s.customerAudit(r, auditaction.ActionCustomerUpdate, nil))
	if err != nil {
		writeCustomerError(w, err)
		return
	}
	s.announceCustomersChange(stored.ID)
	jsonOK(w, customerViewOf(stored, true, store.Owned(stored.ID), ""))
}

// customerReasonRequest is the body of a status change.
type customerReasonRequest struct {
	Reason string `json:"reason"`
}

// handleCustomerMove serves POST /api/customers/{id}/suspend, /resume and
// /close.
func (s *Server) handleCustomerMove(verb string) http.HandlerFunc {
	action := map[string]auditaction.Action{"suspend": auditaction.ActionCustomerSuspend,
		"resume": auditaction.ActionCustomerResume, "close": auditaction.ActionCustomerClose}[verb]
	return func(w http.ResponseWriter, r *http.Request) {
		store, ok := s.customersManageable(w, r)
		if !ok {
			return
		}
		c, ok := s.customerAt(w, r, store)
		if !ok {
			return
		}
		var req customerReasonRequest
		if !decodeOptionalJSON(w, r, &req) {
			return
		}
		moved, _, err := store.Move(c.ID, verb, s.auditActor(r), req.Reason,
			s.customerAudit(r, action, map[string]any{"reason": strings.TrimSpace(req.Reason)}))
		if err != nil {
			writeCustomerError(w, err)
			return
		}
		s.announceCustomersChange(moved.ID)
		jsonOK(w, customerViewOf(moved, true, store.Owned(moved.ID), ""))
	}
}

// customerMemberRequest is the body of POST /api/customers/{id}/members.
type customerMemberRequest struct {
	Identity string `json:"identity"`
	Role     string `json:"role"`
}

// handleCustomerMemberPut serves POST /api/customers/{id}/members.
func (s *Server) handleCustomerMemberPut(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	c, ok := s.customerAt(w, r, store)
	if !ok {
		return
	}
	var req customerMemberRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	m, prev, err := store.PutMember(c.ID, req.Identity, req.Role, s.auditActor(r),
		s.customerAudit(r, auditaction.ActionCustomerMemberAdd, nil))
	if err != nil {
		writeCustomerError(w, err)
		return
	}
	s.announceCustomersChange(c.ID)
	status := http.StatusCreated
	if prev != nil {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"customer": c.ID, "member": m, "previous": prev})
}

// handleCustomerMemberRemove serves DELETE /api/customers/{id}/members?identity=….
func (s *Server) handleCustomerMemberRemove(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	c, ok := s.customerAt(w, r, store)
	if !ok {
		return
	}
	identity := strings.TrimSpace(r.URL.Query().Get("identity"))
	if identity == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "name the person: ?identity=<email or sub:subject>"))
		return
	}
	removed, err := store.RemoveMember(c.ID, identity, s.customerAudit(r, auditaction.ActionCustomerMemberRemove, nil))
	if err != nil {
		writeCustomerError(w, err)
		return
	}
	if removed == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, identity+" is not in "+c.Slug+" by name"))
		return
	}
	s.announceCustomersChange(c.ID)
	jsonOK(w, map[string]any{"customer": c.ID, "removed": removed})
}

// customerAssignRequest is the body of POST /api/customers/assign.
type customerAssignRequest struct {
	// Customer is an id or slug; "" moves the resource off its customer.
	Customer string `json:"customer"`
	// Kind is project, executor, pool or team.
	Kind string `json:"kind"`
	// Resource is the project's hub path or name, the executor's or pool's id,
	// or the team's slug.
	Resource string `json:"resource"`
}

// handleCustomerAssign serves POST /api/customers/assign.
func (s *Server) handleCustomerAssign(w http.ResponseWriter, r *http.Request) {
	store, ok := s.customersManageable(w, r)
	if !ok {
		return
	}
	var req customerAssignRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	kind, resource := strings.ToLower(strings.TrimSpace(req.Kind)), strings.TrimSpace(req.Resource)
	if kind == customer.ResourceProject {
		e, found := s.assignableProject(resource)
		if !found {
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound,
				"there is no project "+resource+" on this hub — name a project (not a feature) by its path or name"))
			return
		}
		resource = e.Path
	}
	a, err := store.Assign(kind, resource, req.Customer, s.auditActor(r), s.customerAudit(r, auditaction.ActionCustomerAssign, nil))
	if err != nil {
		writeCustomerError(w, err)
		return
	}
	s.announceCustomersChange(a.CustomerID)
	s.afterCustomerAssignment(a)
	jsonOK(w, map[string]any{"kind": a.Kind, "resource": a.ID, "customer": a.CustomerID, "previous_customer": a.PrevCustomerID})
}

// assignableProject finds the registered project a resource names, by path or
// by name. A feature belongs to its project's customer and is never named.
func (s *Server) assignableProject(resource string) (projectEntryView, bool) {
	var byName []projectEntryView
	for _, e := range s.allProjectEntries() {
		if e.IsFeature() {
			continue
		}
		if e.Path == resource {
			return projectEntryView{Name: e.Name, Path: e.Path}, true
		}
		if e.Name == resource {
			byName = append(byName, projectEntryView{Name: e.Name, Path: e.Path})
		}
	}
	if len(byName) == 1 {
		return byName[0], true
	}
	return projectEntryView{}, false
}

// projectEntryView is a project's name and path.
type projectEntryView struct {
	Name string
	Path string
}

// afterCustomerAssignment tells the dashboards a resource changed hands: the
// fleet panels re-read their lists, which the boundary now filters
// differently. Streams that lost their project were already closed by the
// store's reload (onCustomersChange).
func (s *Server) afterCustomerAssignment(a statedb.CustomerAssignment) {
	switch a.Kind {
	case customer.ResourceExecutor:
		s.broadcastExecutorUpdate("customer", a.ID)
	case customer.ResourcePool:
		s.notePoolDashboard(a.ID)
	}
}

// customersManageable answers a write by somebody who is not a hub
// administrator, or on a hub where customers cannot be kept, and returns the
// store otherwise.
func (s *Server) customersManageable(w http.ResponseWriter, r *http.Request) (*customer.Store, bool) {
	store := s.customerStore()
	if store == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "this hub has no customer store open"))
		return nil, false
	}
	if !s.callerIsHubAdministrator(r) {
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"customers are kept by the hub's administrators: an oidc.admin_emails identity, or one holding the admin "+
				"role hub-wide that belongs to no customer"))
		return nil, false
	}
	return store, true
}

// callerIsHubAdministrator reports whether r's caller administers the whole
// hub, which is who keeps its customers. On a hub with single sign-on that is
// a hub administrator (subjectIsHubAdmin: admin_emails, or the admin role
// hub-wide where a role policy is in force, for somebody in no customer) —
// and not merely anyone a hub without a role policy gives user.manage. A
// token answers for its owner, and one nobody owns for nobody; the static
// token, the operator's own credential, for the operator.
func (s *Server) callerIsHubAdministrator(r *http.Request) bool {
	if !s.oidcEnabled() {
		return true
	}
	if tok := tokenFromRequest(r); tok != nil {
		// A token nobody owns answers for no administrator: on a hub without
		// a role policy anyone in no customer could have minted it.
		return tok.Owner != nil && s.subjectIsHubAdmin(subjectFromOwner(tok.Owner))
	}
	id := s.sessionIdentity(r)
	if id == nil {
		return admittedByStaticToken(r)
	}
	return s.identityIsHubAdmin(id)
}

// customerAt resolves the {id} path segment, an id or a slug.
func (s *Server) customerAt(w http.ResponseWriter, r *http.Request, store *customer.Store) (customer.Customer, bool) {
	c, ok := store.Get(r.PathValue("id"))
	if !ok {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "there is no customer "+strings.TrimSpace(r.PathValue("id"))+" on this hub"))
		return customer.Customer{}, false
	}
	return c, true
}

// writeCustomerError reports a refused or failed customer write.
func writeCustomerError(w http.ResponseWriter, err error) {
	if writeCustomerBoundary(w, err) {
		return
	}
	msg := err.Error()
	for _, prefix := range []string{"customer: ", "statedb: "} {
		msg = strings.ReplaceAll(msg, prefix, "")
	}
	switch {
	case errors.Is(err, statedb.ErrCustomerExists):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, "a customer with that slug already exists"))
	case errors.Is(err, statedb.ErrCustomerNotFound), errors.Is(err, statedb.ErrExecutorNotFound),
		errors.Is(err, statedb.ErrExecutorPoolNotFound), errors.Is(err, statedb.ErrTeamNotFound):
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, msg))
	case errors.Is(err, statedb.ErrCustomerClosed), errors.Is(err, customer.ErrTransition),
		errors.Is(err, statedb.ErrExecutorPoolRevoked):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, msg))
	case strings.Contains(err.Error(), "statedb: "):
		if strings.Contains(err.Error(), "virtual executor") || strings.Contains(err.Error(), "runner of executor pool") ||
			strings.Contains(err.Error(), "built-in team") || strings.Contains(err.Error(), "is part of the project") ||
			strings.Contains(err.Error(), "hub's own host") {
			apierror.WriteError(w, apierror.New(apierror.CodeConflict, msg))
			return
		}
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, msg))
	default:
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, msg))
	}
}

// customerAudit is CustomerAuditRows for a request made through the API.
func (s *Server) customerAudit(r *http.Request, action auditaction.Action, extra map[string]any) customer.Audit {
	return CustomerAuditRows(s.auditActor(r), "api", action, extra)
}

// CustomerAuditRows builds the audit rows a customer change commits with, for
// any actor and channel; `cloop customer` uses it with via "cli" and the
// operator's reason, so the API and the CLI record a change alike.
func CustomerAuditRows(actor, via string, action auditaction.Action, extra map[string]any) customer.Audit {
	return func(c statedb.CustomerChange) ([]*statedb.AuditEvent, error) {
		payload := map[string]any{"via": via}
		for k, v := range extra {
			if s, ok := v.(string); ok && s == "" {
				continue
			}
			payload[k] = v
		}
		entity := ""
		switch {
		case c.Assignment != nil:
			a := c.Assignment
			entity = a.Kind + "|" + a.ID
			payload["kind"], payload["resource"] = a.Kind, a.ID
			payload["customer"], payload["previous_customer"] = a.CustomerID, a.PrevCustomerID
		case c.MemberNext != nil || c.MemberPrev != nil:
			m := c.MemberNext
			if m == nil {
				m = c.MemberPrev
			}
			entity = m.CustomerID + "|" + m.IdentityKey
			payload["customer"], payload["identity"], payload["role"] = m.CustomerID, m.IdentityKey, m.Role
			if c.MemberNext != nil && c.MemberPrev != nil && c.MemberPrev.Role != c.MemberNext.Role {
				payload["previous_role"] = c.MemberPrev.Role
			}
		default:
			row := c.Next
			if row == nil {
				row = c.Prev
			}
			if row == nil {
				return nil, nil
			}
			entity = row.ID
			payload["customer"], payload["slug"], payload["name"], payload["status"] = row.ID, row.Slug, row.Name, row.Status
			for k, v := range map[string]string{"billing_contact": row.BillingContact, "idp_group": row.IdPGroup, "scim_group": row.SCIMGroup} {
				if v != "" {
					payload[k] = v
				}
			}
			if c.Prev != nil && c.Next != nil {
				payload["previous"] = map[string]any{"name": c.Prev.Name, "status": c.Prev.Status,
					"billing_contact": c.Prev.BillingContact, "idp_group": c.Prev.IdPGroup, "scim_group": c.Prev.SCIMGroup}
			}
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		return []*statedb.AuditEvent{{Actor: actor, EventType: string(action), EntityType: "customer",
			EntityID: entity, Payload: string(body)}}, nil
	}
}

// customerForNewProject decides which customer a project created by r
// belongs to: the one the request names, which the caller must reach and which
// must be active; else, for a caller inside customers, their one active
// customer — a caller in several says which. A caller the boundary does not
// hold, or who is in no customer, creates a project no customer owns unless
// they name one. ok is false once the refusal is written.
func (s *Server) customerForNewProject(w http.ResponseWriter, r *http.Request, requested string) (string, bool) {
	store := s.customerStore()
	requested = strings.TrimSpace(requested)
	if !store.Any() {
		if requested != "" {
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "this hub has no customers"))
			return "", false
		}
		return "", true
	}
	t := s.requestTenancy(r)
	if requested != "" {
		c, found := store.Get(requested)
		if !found || !authz.CustomerAllows(authz.Tenancy{Active: t.Active, HubWide: t.HubWide || s.callerIsHubAdministrator(r),
			Confined: t.Confined, Customers: t.Customers}, c.ID) {
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "there is no customer "+requested+" you can create projects for"))
			return "", false
		}
		if !c.Active() {
			writeJSONStatus(w, http.StatusConflict, map[string]any{
				"error": c.Slug + " is " + c.Status + ": it takes on no new project", "code": "customer_" + c.Status})
			return "", false
		}
		return c.ID, true
	}
	if !t.Confined {
		return "", true
	}
	ids := make([]string, 0, len(t.Customers))
	for id, ok := range t.Customers {
		if ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	switch len(ids) {
	case 0:
		writeJSONStatus(w, http.StatusConflict, map[string]any{
			"error": "every customer you belong to is suspended or closed: no new project can be created for it",
			"code":  "customer_suspended"})
		return "", false
	case 1:
		return ids[0], true
	}
	apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
		"you belong to more than one customer: say which this project is for, in customer"))
	return "", false
}
