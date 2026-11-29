package ui

// A customer's own administration (Task 20523): its customer.admin people keep
// its people, its teams and its invitations, as the hub's administrators do.
//
//	GET    /api/customers/{id}/members                          the people in it by name, and the groups it follows
//	POST   /api/customers/{id}/members                          change a member's role; a hub administrator may also add a person by name
//	DELETE /api/customers/{id}/members?identity=…               take a person off it
//	GET    /api/customers/{id}/invitations                      its invitations, newest first
//	POST   /api/customers/{id}/invitations                      invite a person by email; the link is in the answer, once
//	DELETE /api/customers/{id}/invitations/{inv}                withdraw a pending invitation
//	GET    /api/customers/{id}/teams                            its teams, the team of everyone in it, and its projects
//	POST   /api/customers/{id}/teams                            create a team it owns
//	PATCH  /api/customers/{id}/teams/{slug}                     rename a team, or change the groups it follows
//	DELETE /api/customers/{id}/teams/{slug}                     delete a team, and every project share naming it
//	POST   /api/customers/{id}/teams/{slug}/members             add a person to a team by name
//	DELETE /api/customers/{id}/teams/{slug}/members?identity=…  take a person off a team
//	POST   /api/customers/{id}/teams/{slug}/projects            share one of the customer's projects with a team, at a role
//	DELETE /api/customers/{id}/teams/{slug}/projects?project=…  stop sharing it
//
// # Who
//
// Every route is scopeCustomer: the route gate answers a customer the caller
// does not act in — another customer, a suspended one, any customer for
// somebody in none — with a 404 before the handler runs. Behind it,
// customerManagement lets two kinds of caller through and refuses the rest:
//
//   - a hub administrator with user.manage, for any customer;
//   - a customer.admin of this customer, while it is active, from a signed-in
//     session (an API token is refused: a token carries roles, and being a
//     customer's administrator is not one).
//
// A customer.member is answered 403: they know the customer exists, and may
// read its name and status through GET /api/customers. Nothing here gives a
// customer's administrator anything outside their customer — no hub-wide
// permission, no other customer's team, project or person — and authz's
// customer ceiling still caps everything else they do.
//
// # Adding people
//
// A customer's administrator brings a person in by invitation only: they may
// change the role of somebody in the customer by name, and take them off it,
// but adding a person by name is the hub's administrators' alone. Belonging
// to a customer holds a person inside it, so naming somebody would shut them
// out of everything else they reach — a hub administrator, or another
// customer's person, among them. An invitation is accepted by the person
// themselves, signed in as the address (invite_api.go).
//
// # Teams and shares
//
// A team created here is the customer's from its first commit
// (statedb.CreateTeam), and is shared only with the customer's own projects;
// so is the customer's built-in team, everyone in it (its slug is the
// customer's id). statedb refuses a share joining two customers inside its
// transaction whatever the route; these routes refuse a project outside the
// customer before that, as one that is not the customer's.
//
// Every write goes through its store — customer, team or membership — and so
// through the store's change callback, which closes the streams and terminals
// of anybody it shut out before the request returns. Every write asks for a
// recent sign-in on a hub with single sign-on, and is announced to the other
// hub members.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/hubteam"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/projectmember"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// maxInvitationsListed bounds GET /api/customers/{id}/invitations.
const maxInvitationsListed = 200

// customerAdminRoutes are this file's routes, spliced into the route table
// with customerRoutes.
func (s *Server) customerAdminRoutes() []routeSpec {
	const prefs = authz.PermViewPrefs
	return []routeSpec{
		{Pattern: "GET /api/customers/{id}/members", Handler: s.handleCustomerMembers, Perm: prefs, Scope: scopeCustomer},
		{Pattern: "POST /api/customers/{id}/members", Handler: s.handleCustomerMemberPut, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "DELETE /api/customers/{id}/members", Handler: s.handleCustomerMemberRemove, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "GET /api/customers/{id}/invitations", Handler: s.handleCustomerInvitations, Perm: prefs, Scope: scopeCustomer},
		{Pattern: "POST /api/customers/{id}/invitations", Handler: s.handleCustomerInvite, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "DELETE /api/customers/{id}/invitations/{inv}", Handler: s.handleCustomerInvitationRevoke, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "GET /api/customers/{id}/teams", Handler: s.handleCustomerTeams, Perm: prefs, Scope: scopeCustomer},
		{Pattern: "POST /api/customers/{id}/teams", Handler: s.handleCustomerTeamCreate, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "PATCH /api/customers/{id}/teams/{slug}", Handler: s.handleCustomerTeamUpdate, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "DELETE /api/customers/{id}/teams/{slug}", Handler: s.handleCustomerTeamDelete, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "POST /api/customers/{id}/teams/{slug}/members", Handler: s.handleCustomerTeamMemberAdd, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "DELETE /api/customers/{id}/teams/{slug}/members", Handler: s.handleCustomerTeamMemberRemove, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "POST /api/customers/{id}/teams/{slug}/projects", Handler: s.handleCustomerTeamShare, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
		{Pattern: "DELETE /api/customers/{id}/teams/{slug}/projects", Handler: s.handleCustomerTeamUnshare, Perm: prefs, Scope: scopeCustomer, Sudo: sudoWrites},
	}
}

// ── who manages a customer ───────────────────────────────────────────────────

// customerManager is who is changing a customer's people, teams or
// invitations.
type customerManager struct {
	// hub marks a hub administrator; otherwise the caller is a customer.admin
	// of the customer.
	hub bool
	// key is the caller's member key, "" for a caller that is no person.
	key string
}

// teams is the manager as pkg/hubteam's rule names them.
func (m customerManager) teams(c customer.Customer) hubteam.Manager {
	if m.hub {
		return hubteam.Manager{Hub: true}
	}
	return hubteam.Manager{CustomerAdmin: map[string]bool{c.ID: true}}
}

// kind names the manager in an answer: "hub" or "customer".
func (m customerManager) kind() string {
	if m.hub {
		return "hub"
	}
	return "customer"
}

// callerAdministersCustomers reports whether r's caller is a hub
// administrator who may keep any customer: what customersManageable asks,
// with user.manage behind it, since these routes' own permission is one every
// person holds.
func (s *Server) callerAdministersCustomers(r *http.Request) bool {
	return s.callerIsHubAdministrator(r) && s.grantFor(r).decide(authz.GlobalScope).Allows(authz.PermUserManage)
}

// customerManagement resolves {id} for a route about a customer's people,
// teams or invitations, and returns the store, the customer and who is asking
// when the caller manages it. Otherwise it answers: 404 for a customer that
// does not exist or that the caller is not in, 403 for one of its people who
// is not its administrator, or who asks with an API token, and 409 for a
// customer that is not active.
func (s *Server) customerManagement(w http.ResponseWriter, r *http.Request) (*customer.Store, customer.Customer, customerManager, bool) {
	store := s.customerStore()
	if store == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "this hub has no customer store open"))
		return nil, customer.Customer{}, customerManager{}, false
	}
	c, found := store.Get(r.PathValue("id"))
	notFound := func() (*customer.Store, customer.Customer, customerManager, bool) {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "there is no such customer"))
		return nil, customer.Customer{}, customerManager{}, false
	}
	if !found {
		return notFound()
	}
	key := s.callerMemberKey(r)
	if s.callerAdministersCustomers(r) {
		return store, c, customerManager{hub: true, key: key}, true
	}
	sub := s.callerSubject(r)
	role := ""
	if who := s.recipientIdentity(r); who != nil {
		f := customer.Facts{Key: identityMemberKey(who), Groups: who.Groups}
		if store.NeedsDirectory() {
			f.SCIMGroups = s.Authz.DirectoryGroups(subjectFromIdentity(who))
		}
		for _, m := range store.MembershipsOf(f) {
			if m.CustomerID == c.ID {
				role = m.Role
			}
		}
	}
	switch {
	case role == "":
		return notFound()
	case role != customer.RoleAdmin:
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"only "+c.Label()+"'s administrators (customer.admin) keep its people, teams and invitations"))
		return nil, customer.Customer{}, customerManager{}, false
	case sub == nil:
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"a customer's administrators keep it from a signed-in session: an API token carries roles, "+
				"and being "+c.Label()+"'s administrator is not one"))
		return nil, customer.Customer{}, customerManager{}, false
	case !c.Active():
		writeJSONStatus(w, http.StatusConflict, map[string]any{
			"error": c.Label() + " is " + c.Status + ": its people, teams and invitations cannot change until a hub administrator resumes it",
			"code":  "customer_" + c.Status})
		return nil, customer.Customer{}, customerManager{}, false
	}
	return store, c, customerManager{key: key}, true
}

// ── members ──────────────────────────────────────────────────────────────────

// customerMemberView is one person in a customer by name.
type customerMemberView struct {
	customer.Member
	// You marks the caller's own row.
	You bool `json:"you,omitempty"`
}

// handleCustomerMembers serves GET /api/customers/{id}/members.
func (s *Server) handleCustomerMembers(w http.ResponseWriter, r *http.Request) {
	store, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	members := make([]customerMemberView, 0, len(c.Members))
	for _, mem := range c.Members {
		members = append(members, customerMemberView{Member: mem, You: m.key != "" && mem.IdentityKey == m.key})
	}
	held := c.Held
	if held == nil {
		held = []customer.Departure{}
	}
	jsonOK(w, map[string]any{
		"customer":   customerViewOf(c, true, store.Owned(c.ID), ""),
		"members":    members,
		"idp_group":  c.IdPGroup,
		"scim_group": c.SCIMGroup,
		"roles":      []string{customer.RoleAdmin, customer.RoleMember},
		"manager":    m.kind(),
		// Whether the caller may add a person by name rather than invite them.
		"add_by_name": m.hub,
		// The people its administrators took off it: held at the boundary,
		// reaching nothing, until a hub administrator lets them go.
		"held": held,
	})
}

// handleCustomerMemberPut serves POST /api/customers/{id}/members: a hub
// administrator adds a person by name or changes their role; a customer's
// administrator changes the role of somebody in it by name, and nobody's own.
func (s *Server) handleCustomerMemberPut(w http.ResponseWriter, r *http.Request) {
	store, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	var req customerMemberRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	var (
		mem  customer.Member
		prev *customer.Member
		err  error
	)
	if m.hub {
		mem, prev, err = store.PutMember(c.ID, req.Identity, req.Role, s.auditActor(r),
			s.customerAudit(r, auditaction.ActionCustomerMemberAdd, nil))
	} else {
		// A customer's administrator changes roles and names nobody: the
		// store refuses, inside its transaction, a person not named on the
		// customer, whatever raced this request.
		key, perr := customer.ParseMemberKey(req.Identity)
		if perr != nil {
			writeCustomerError(w, perr)
			return
		}
		if key == m.key {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
				"you cannot change your own role on "+c.Label()+" — ask another of its administrators"))
			return
		}
		var before customer.Member
		mem, before, err = store.ChangeRole(c.ID, key, req.Role, s.customerAudit(r, auditaction.ActionCustomerMemberAdd, nil))
		prev = &before
		if errors.Is(err, customer.ErrMemberNotFound) {
			apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
				key+" is not in "+c.Label()+" by name: invite them by email, and they join when they sign in "+
					"(POST /api/customers/"+c.ID+"/invitations)"))
			return
		}
	}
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
	_ = json.NewEncoder(w).Encode(map[string]any{"customer": c.ID, "member": mem, "previous": prev})
}

// handleCustomerMemberRemove serves DELETE /api/customers/{id}/members?identity=….
// The person's streams and terminals into the customer close before it
// returns, through the store's change callback, unless they are still in the
// customer through the group it follows.
//
// Taken off by one of the customer's administrators, the person is held at the
// boundary: they reach nothing until a hub administrator lets them go, so
// removing somebody — oneself, through a second account — never hands them
// what the role policy gives people in no customer. Taken off by a hub
// administrator they are let go at once, and the same request lets go
// somebody held there already.
func (s *Server) handleCustomerMemberRemove(w http.ResponseWriter, r *http.Request) {
	store, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	identity := strings.TrimSpace(r.URL.Query().Get("identity"))
	if identity == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "name the person: ?identity=<email or sub:subject>"))
		return
	}
	if !m.hub {
		if projectmember.NormalizeKey(identity) == m.key {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
				"you cannot take yourself off "+c.Label()+" — ask another of its administrators"))
			return
		}
		removed, err := store.Depart(c.ID, identity, s.auditActor(r), s.customerAudit(r, auditaction.ActionCustomerMemberRemove, nil))
		if errors.Is(err, customer.ErrMemberNotFound) {
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound, identity+" is not in "+c.Slug+" by name"))
			return
		}
		if err != nil {
			writeCustomerError(w, err)
			return
		}
		s.announceCustomersChange(c.ID)
		jsonOK(w, map[string]any{"customer": c.ID, "removed": removed, "held": true})
		return
	}
	removed, err := store.RemoveMember(c.ID, identity, s.customerAudit(r, auditaction.ActionCustomerMemberRemove, nil))
	if err != nil {
		writeCustomerError(w, err)
		return
	}
	if removed == nil {
		released, err := store.Release(c.ID, identity, s.customerAudit(r, auditaction.ActionCustomerMemberRelease, nil))
		if err != nil {
			writeCustomerError(w, err)
			return
		}
		if !released {
			apierror.WriteError(w, apierror.New(apierror.CodeNotFound, identity+" is not in "+c.Slug+" by name"))
			return
		}
		s.announceCustomersChange(c.ID)
		jsonOK(w, map[string]any{"customer": c.ID, "released": true, "identity": projectmember.NormalizeKey(identity)})
		return
	}
	s.announceCustomersChange(c.ID)
	jsonOK(w, map[string]any{"customer": c.ID, "removed": removed})
}

// ── invitations ──────────────────────────────────────────────────────────────

// customerInviteRequest is the body of POST /api/customers/{id}/invitations.
type customerInviteRequest struct {
	Email string `json:"email"`
	Role  string `json:"role"`
	// ExpiresInHours is how long the link stays open; 0 for the default.
	ExpiresInHours int `json:"expires_in_hours"`
}

// handleCustomerInvitations serves GET /api/customers/{id}/invitations.
func (s *Server) handleCustomerInvitations(w http.ResponseWriter, r *http.Request) {
	store, c, _, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	list, err := store.Invitations(c.ID, maxInvitationsListed)
	if err != nil {
		writeCustomerError(w, err)
		return
	}
	jsonOK(w, map[string]any{
		"customer":                 c.ID,
		"invitations":              list,
		"roles":                    []string{customer.RoleAdmin, customer.RoleMember},
		"default_expires_in_hours": int(customer.DefaultInvitationTTL / time.Hour),
		"max_expires_in_hours":     int(customer.MaxInvitationTTL / time.Hour),
	})
}

// handleCustomerInvite serves POST /api/customers/{id}/invitations. The
// answer carries the link's token, which the hub keeps no copy of: whoever
// sends the invitation copies it now.
func (s *Server) handleCustomerInvite(w http.ResponseWriter, r *http.Request) {
	store, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	if !s.oidcEnabled() {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
			"invitations need single sign-on: an invited person joins by signing in as the address, and this hub has no sign-in"))
		return
	}
	var req customerInviteRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	if req.ExpiresInHours < 0 {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "expires_in_hours cannot be negative"))
		return
	}
	// What a customer's administrator sends stands while they administer the
	// customer; a hub administrator's stands on its own.
	sender := ""
	if !m.hub {
		sender = m.key
	}
	inv, token, superseded, err := store.Invite(c.ID, req.Email, req.Role, time.Duration(req.ExpiresInHours)*time.Hour,
		s.auditActor(r), sender, CustomerInvitationAuditRows(s.auditActor(r), "api", auditaction.ActionCustomerInvitationCreate, nil))
	if err != nil {
		writeCustomerError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"invitation": inv,
		"token":      token,
		// The token rides in the fragment, which no browser sends to a
		// server: not to the hub, a proxy in front of it, or the identity
		// provider the page sends the person to.
		"url":        s.inviteBaseURL(r) + invitePagePath + "#" + token,
		"superseded": superseded,
	})
}

// inviteBaseURL is the address an invitation link starts with: the hub's
// public URL — ui.external_url, else the sign-in callback's origin — as the
// other links the hub hands out use it, and the address the administrator
// reached the hub at only when neither is set. An administrator on an internal
// name or a tunnel would otherwise send a link nobody else can open.
func (s *Server) inviteBaseURL(r *http.Request) string {
	if public, _ := s.publicURL(); public != "" {
		if u, err := url.Parse(public); err == nil && u.Scheme != "" && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	return s.externalBaseURL(r)
}

// handleCustomerInvitationRevoke serves DELETE /api/customers/{id}/invitations/{inv}.
func (s *Server) handleCustomerInvitationRevoke(w http.ResponseWriter, r *http.Request) {
	store, c, _, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	inv, changed, err := store.RevokeInvitation(c.ID, r.PathValue("inv"), s.auditActor(r),
		CustomerInvitationAuditRows(s.auditActor(r), "api", auditaction.ActionCustomerInvitationRevoke, nil))
	if err != nil {
		writeCustomerError(w, err)
		return
	}
	jsonOK(w, map[string]any{"invitation": inv, "changed": changed})
}

// CustomerInvitationAuditRows builds the audit rows an invitation change
// commits with, for any actor and channel; `cloop customer member invite` uses
// it with via "cli", so the API and the CLI record one alike. An acceptance
// also records the membership it made, as customer.member.add.
func CustomerInvitationAuditRows(actor, via string, action auditaction.Action, extra map[string]any) customer.InvitationAudit {
	return func(c statedb.CustomerInvitationChange) ([]*statedb.AuditEvent, error) {
		inv := c.Invitation
		if inv == nil {
			return nil, nil
		}
		payload := map[string]any{"via": via, "customer": inv.CustomerID, "invitation": inv.ID,
			"email": inv.Email, "role": inv.Role}
		for k, v := range extra {
			if s, ok := v.(string); ok && s == "" {
				continue
			}
			payload[k] = v
		}
		if action == auditaction.ActionCustomerInvitationCreate {
			payload["expires_at"] = formatTime(inv.ExpiresAt)
			if len(c.Superseded) > 0 {
				ids := make([]string, 0, len(c.Superseded))
				for _, s := range c.Superseded {
					ids = append(ids, s.ID)
				}
				payload["superseded"] = ids
			}
		}
		var memberEvent *statedb.AuditEvent
		if c.MemberNext != nil {
			payload["identity"], payload["role"] = c.MemberNext.IdentityKey, c.MemberNext.Role
			if c.MemberPrev != nil {
				payload["previous_role"] = c.MemberPrev.Role
			}
			if c.MemberPrev == nil || c.MemberPrev.Role != c.MemberNext.Role {
				evs, err := CustomerAuditRows(actor, "invitation", auditaction.ActionCustomerMemberAdd,
					map[string]any{"invitation": inv.ID})(statedb.CustomerChange{MemberPrev: c.MemberPrev, MemberNext: c.MemberNext})
				if err != nil {
					return nil, err
				}
				if len(evs) > 0 {
					memberEvent = evs[0]
				}
			}
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		evs := []*statedb.AuditEvent{{Actor: actor, EventType: string(action), EntityType: "customer_invitation",
			EntityID: inv.CustomerID + "|" + inv.ID, Payload: string(body)}}
		if memberEvent != nil {
			evs = append(evs, memberEvent)
		}
		return evs, nil
	}
}

// ── teams ────────────────────────────────────────────────────────────────────

// customerTeamView is one of a customer's teams.
type customerTeamView struct {
	hubteam.Team
	Builtin  bool              `json:"builtin,omitempty"`
	Projects []teamProjectView `json:"projects"`
}

// customerProjectView is one of a customer's projects, as a share is made
// with it.
type customerProjectView struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// customerProjects lists the projects a customer owns, by name — never a
// feature, which is shared with its project. The route gate reached the
// customer; these are its own, and only their names and paths are shown.
func (s *Server) customerProjects(c customer.Customer) []customerProjectView {
	out := []customerProjectView{}
	for _, e := range s.allProjectEntries() {
		if e.IsFeature() || s.projectCustomer(e.Path) != c.ID {
			continue
		}
		out = append(out, customerProjectView{Name: e.Name, Path: e.Path})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// customerProjectNamed finds one of a customer's projects by its path or its
// name; a name two of them share must be given as a path.
func customerProjectNamed(projects []customerProjectView, raw string) (customerProjectView, bool) {
	raw = strings.TrimSpace(raw)
	var byName []customerProjectView
	for _, p := range projects {
		if p.Path == raw {
			return p, true
		}
		if p.Name == raw {
			byName = append(byName, p)
		}
	}
	if len(byName) == 1 {
		return byName[0], true
	}
	return customerProjectView{}, false
}

// handleCustomerTeams serves GET /api/customers/{id}/teams: the team of
// everyone in the customer first, then its teams by slug, each with the
// projects it is shared with; and the customer's projects, which its teams may
// be given.
func (s *Server) handleCustomerTeams(w http.ResponseWriter, r *http.Request) {
	_, c, _, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	projects := s.customerProjects(c)
	names := make(map[string]string, len(projects))
	for _, p := range projects {
		names[p.Path] = p.Name
	}
	shares := map[string][]teamProjectView{}
	for _, m := range s.memberStore().All() {
		slug, isTeam := teamShareSlug(m)
		name, ours := names[m.ProjectPath]
		if !isTeam || !ours {
			continue
		}
		shares[slug] = append(shares[slug], teamProjectView{Name: name, Path: m.ProjectPath, Role: string(m.Role)})
	}
	teams := []customerTeamView{{Team: hubteam.CustomerTeam(c.ID, c.Label()), Builtin: true, Projects: nonNilProjects(shares[c.ID])}}
	if store := s.teamStore(); store != nil {
		for _, t := range store.All() {
			if t.CustomerID == c.ID {
				teams = append(teams, customerTeamView{Team: t, Projects: nonNilProjects(shares[t.Slug])})
			}
		}
	}
	roles := make([]string, 0, len(authz.AllRoles))
	for _, role := range authz.AllRoles {
		if role != authz.RoleNone {
			roles = append(roles, string(role))
		}
	}
	jsonOK(w, map[string]any{
		"customer":  c.ID,
		"teams":     teams,
		"projects":  projects,
		"roles":     roles,
		"directory": s.Authz.HasDirectory(),
	})
}

// customerTeamAt resolves {slug} to one of the customer's own teams — or,
// with builtin, to its team of everyone in it too — and answers otherwise:
// 404 for a team the customer does not own, 409 for the built-in team where
// it cannot be changed.
func (s *Server) customerTeamAt(w http.ResponseWriter, r *http.Request, c customer.Customer, m customerManager, builtin bool) (hubteam.Team, bool) {
	slug := hubteam.NormalizeSlug(r.PathValue("slug"))
	if slug == c.ID {
		if builtin {
			return hubteam.CustomerTeam(c.ID, c.Label()), true
		}
		apierror.WriteError(w, apierror.New(apierror.CodeConflict,
			"everyone in "+c.Label()+" is its built-in team: it cannot be changed, deleted or given members — "+
				"add people to the customer instead"))
		return hubteam.Team{}, false
	}
	// Every caller is about to write: the team is read from the database
	// rather than a snapshot up to a TTL old, so a team a hub administrator
	// has just moved off the customer is not its to change, and a rename does
	// not write back a description somebody else has just changed.
	t, found, err := s.teamStore().Read(slug)
	if err != nil {
		s.writeCustomerTeamError(w, err)
		return hubteam.Team{}, false
	}
	if !found || t.CustomerID != c.ID || !hubteam.ManagedBy(t, m.teams(c)) {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, c.Label()+" has no team "+slug))
		return hubteam.Team{}, false
	}
	return t, true
}

// afterCustomerTeamChange makes a team written for a customer count as the
// customer's at once in this process — the customer store reads team
// ownership too — and tells the other hub members both changed.
func (s *Server) afterCustomerTeamChange(c customer.Customer, slug string) {
	if store := s.customerStore(); store != nil {
		if err := store.Refresh(); err != nil {
			s.log().Warn(logger.EventAuthz, 0, "customers: a team change is not reflected yet",
				map[string]interface{}{"team": slug, "error": err.Error()})
		}
	}
	s.announceTeamsChange(slug)
	s.announceCustomersChange(c.ID)
}

// CustomerTeamSlug is the slug a team made for customer c is created under:
// "<customer slug>.<name>", where name is raw without that prefix if it
// carries it. Team slugs are one namespace across the hub, so without its
// prefix a customer's administrator could take a name another tenant or the
// operator wants, or learn from a refusal which names other customers use.
//
// The name may not have a dot of its own. Customer slugs may: without the
// rule, acme's administrator creating "eu.ops" would make acme.eu.ops — a
// name in the part of the hub's team names that belongs to a customer called
// acme.eu — and learn from the refusal whether that customer uses it.
func CustomerTeamSlug(c customer.Customer, raw string) (string, error) {
	name := strings.TrimPrefix(hubteam.NormalizeSlug(raw), c.Slug+".")
	switch {
	case name == "":
		return "", errors.New("team: a team needs a name: lowercase letters, digits, '-' and '_'")
	case strings.Contains(name, "."):
		return "", fmt.Errorf("team: %q has a dot: %s's teams are called %s.<name>, and a name has no dot of its own", raw, c.Label(), c.Slug)
	}
	return c.Slug + "." + name, nil
}

// refuseDirectoryLink answers a customer's administrator asking a team to
// follow a provisioned group: the SCIM directory is the hub's, and one team
// following a group makes every decision on the hub ask it.
func refuseDirectoryLink(w http.ResponseWriter, m customerManager, scim *string) bool {
	if m.hub || scim == nil || strings.TrimSpace(*scim) == "" {
		return false
	}
	apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
		"a team follows a provisioned (SCIM) group only when a hub administrator links it: the directory is the hub's"))
	return true
}

// handleCustomerTeamCreate serves POST /api/customers/{id}/teams.
func (s *Server) handleCustomerTeamCreate(w http.ResponseWriter, r *http.Request) {
	_, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	store, ok := s.teamsAvailable(w)
	if !ok {
		return
	}
	var req teamRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxTeamBodyBytes}) {
		return
	}
	if refuseDirectoryLink(w, m, req.SCIMGroup) {
		return
	}
	if hubteam.NormalizeSlug(req.Slug) == hubteam.Everyone {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"everyone names "+c.Label()+"'s built-in team of everyone in it: give the team another name"))
		return
	}
	slug, err := CustomerTeamSlug(c, req.Slug)
	if err != nil {
		s.writeCustomerTeamError(w, err)
		return
	}
	created, err := store.Create(hubteam.Team{Slug: slug, Name: optString(req.Name), Description: optString(req.Description),
		IdPGroup: optString(req.IdPGroup), SCIMGroup: optString(req.SCIMGroup), CreatedBy: s.auditActor(r), CustomerID: c.ID},
		TeamAuditRows(s.auditActor(r), "api", auditaction.ActionTeamCreate, map[string]any{"customer": c.ID}))
	if err != nil {
		s.writeCustomerTeamError(w, err)
		return
	}
	s.afterCustomerTeamChange(c, created.Slug)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(customerTeamView{Team: created, Projects: []teamProjectView{}})
}

// handleCustomerTeamUpdate serves PATCH /api/customers/{id}/teams/{slug}.
func (s *Server) handleCustomerTeamUpdate(w http.ResponseWriter, r *http.Request) {
	_, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	store, ok := s.teamsAvailable(w)
	if !ok {
		return
	}
	current, ok := s.customerTeamAt(w, r, c, m, false)
	if !ok {
		return
	}
	var req teamRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxTeamBodyBytes}) {
		return
	}
	if refuseDirectoryLink(w, m, req.SCIMGroup) {
		return
	}
	if req.Slug != "" && hubteam.NormalizeSlug(req.Slug) != current.Slug {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"a team's slug cannot change: projects are shared with it by that name — create a new team instead"))
		return
	}
	next := current
	for field, value := range map[*string]*string{&next.Name: req.Name, &next.Description: req.Description,
		&next.IdPGroup: req.IdPGroup, &next.SCIMGroup: req.SCIMGroup} {
		if value != nil {
			*field = *value
		}
	}
	next.UpdatedBy = s.auditActor(r)
	stored, _, err := store.Update(next, TeamAuditRows(s.auditActor(r), "api", auditaction.ActionTeamUpdate, map[string]any{"customer": c.ID}))
	if err != nil {
		s.writeCustomerTeamError(w, err)
		return
	}
	s.announceTeamsChange(stored.Slug)
	jsonOK(w, customerTeamView{Team: stored, Projects: []teamProjectView{}})
}

// handleCustomerTeamDelete serves DELETE /api/customers/{id}/teams/{slug}.
func (s *Server) handleCustomerTeamDelete(w http.ResponseWriter, r *http.Request) {
	_, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	store, ok := s.teamsAvailable(w)
	if !ok {
		return
	}
	current, ok := s.customerTeamAt(w, r, c, m, false)
	if !ok {
		return
	}
	removed, shares, err := store.Delete(current.Slug, TeamAuditRows(s.auditActor(r), "api", auditaction.ActionTeamDelete,
		map[string]any{"customer": c.ID}))
	if err != nil {
		s.writeCustomerTeamError(w, err)
		return
	}
	if ms := s.memberStore(); ms != nil {
		_ = ms.Refresh()
	}
	projects := make([]string, 0, len(shares))
	for _, sh := range shares {
		s.announceMembershipChange(sh.ProjectPath)
		projects = append(projects, sh.ProjectPath)
	}
	s.afterCustomerTeamChange(c, removed.Slug)
	jsonOK(w, map[string]any{"ok": true, "slug": removed.Slug, "unshared_projects": projects})
}

// handleCustomerTeamMemberAdd serves POST /api/customers/{id}/teams/{slug}/members.
// The person must belong to the customer as far as the hub can tell: by name,
// through its provisioned group, or — for a customer that follows an
// identity-provider group, whose people the hub knows only from their own
// sign-in — at least not only to other customers.
func (s *Server) handleCustomerTeamMemberAdd(w http.ResponseWriter, r *http.Request) {
	_, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	store, ok := s.teamsAvailable(w)
	if !ok {
		return
	}
	current, ok := s.customerTeamAt(w, r, c, m, false)
	if !ok {
		return
	}
	var req teamMemberRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxTeamBodyBytes}) {
		return
	}
	key, err := hubteam.ParseMemberKey(req.Identity)
	if err != nil {
		s.writeCustomerTeamError(w, err)
		return
	}
	if !s.personMayJoinCustomerTeam(c, key) {
		writeJSONStatus(w, http.StatusConflict, map[string]any{
			"error": key + " is not in " + c.Label() + ": a customer's teams hold its own people — invite them to the customer first",
			"code":  "not_in_customer"})
		return
	}
	mem, existed, err := store.AddMember(current.Slug, key, s.auditActor(r),
		TeamAuditRows(s.auditActor(r), "api", auditaction.ActionTeamMemberAdd, map[string]any{"customer": c.ID}))
	if err != nil {
		s.writeCustomerTeamError(w, err)
		return
	}
	if existed {
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, key+" is already on the team "+current.Slug))
		return
	}
	s.announceTeamsChange(current.Slug)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(mem)
}

// personMayJoinCustomerTeam reports whether the person with member key may be
// named on one of c's teams.
func (s *Server) personMayJoinCustomerTeam(c customer.Customer, key string) bool {
	known := s.personCustomers(key)
	if known[c.ID] {
		return true
	}
	return c.IdPGroup != "" && len(known) == 0
}

// handleCustomerTeamMemberRemove serves DELETE /api/customers/{id}/teams/{slug}/members?identity=….
func (s *Server) handleCustomerTeamMemberRemove(w http.ResponseWriter, r *http.Request) {
	_, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	store, ok := s.teamsAvailable(w)
	if !ok {
		return
	}
	current, ok := s.customerTeamAt(w, r, c, m, false)
	if !ok {
		return
	}
	key := strings.TrimSpace(r.URL.Query().Get("identity"))
	if key == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "an ?identity= is required"))
		return
	}
	removed, err := store.RemoveMember(current.Slug, key,
		TeamAuditRows(s.auditActor(r), "api", auditaction.ActionTeamMemberRemove, map[string]any{"customer": c.ID}))
	if err != nil {
		s.writeCustomerTeamError(w, err)
		return
	}
	if removed == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "that identity is not on the team "+current.Slug+" by name"))
		return
	}
	s.announceTeamsChange(current.Slug)
	jsonOK(w, map[string]any{"ok": true, "slug": current.Slug, "identity": removed.IdentityKey})
}

// customerShareRequest is the body of POST /api/customers/{id}/teams/{slug}/projects.
type customerShareRequest struct {
	// Project is one of the customer's projects, by its path or its name.
	Project string `json:"project"`
	Role    string `json:"role"`
	Reason  string `json:"reason"`
}

// handleCustomerTeamShare serves POST /api/customers/{id}/teams/{slug}/projects:
// one of the customer's projects shared with one of its teams, or with
// everyone in it, at a role — or the role of a share there already changed.
func (s *Server) handleCustomerTeamShare(w http.ResponseWriter, r *http.Request) {
	_, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	members, ok := s.customerSharing(w)
	if !ok {
		return
	}
	team, ok := s.customerTeamAt(w, r, c, m, true)
	if !ok {
		return
	}
	var req customerShareRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxCustomerBodyBytes}) {
		return
	}
	project, found := customerProjectNamed(s.customerProjects(c), req.Project)
	if !found {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound,
			c.Label()+" has no project "+strings.TrimSpace(req.Project)+" — name one of its projects by its path or name"))
		return
	}
	role, err := projectmember.ParseGrantableRole(req.Role)
	if err != nil {
		writeMemberError(w, apierror.CodeInvalidInput, err)
		return
	}
	stored, prev, err := members.Grant(projectmember.Member{
		ProjectPath: project.Path, IdentityKey: hubteam.ShareKey(team.Slug), Role: role,
		Reason: req.Reason, GrantedBy: s.auditActor(r),
	}, s.customerShareAudit(r, c, project, ""))
	if err != nil {
		if writeCustomerBoundary(w, err) {
			return
		}
		s.writeMemberStoreError(w, err)
		return
	}
	s.announceMembershipChange(project.Path)
	status := http.StatusCreated
	if prev != nil {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"team": team.Slug, "project": project.Path, "name": project.Name,
		"role": string(stored.Role), "previous_role": previousRole(prev)})
}

// handleCustomerTeamUnshare serves DELETE /api/customers/{id}/teams/{slug}/projects?project=….
func (s *Server) handleCustomerTeamUnshare(w http.ResponseWriter, r *http.Request) {
	_, c, m, ok := s.customerManagement(w, r)
	if !ok {
		return
	}
	members, ok := s.customerSharing(w)
	if !ok {
		return
	}
	team, ok := s.customerTeamAt(w, r, c, m, true)
	if !ok {
		return
	}
	project, found := customerProjectNamed(s.customerProjects(c), r.URL.Query().Get("project"))
	if !found {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, c.Label()+" has no such project: name it in ?project="))
		return
	}
	removed, err := members.Revoke(project.Path, hubteam.ShareKey(team.Slug),
		s.customerShareAudit(r, c, project, auditaction.ActionProjectMemberRevoke))
	if err != nil {
		s.writeMemberStoreError(w, err)
		return
	}
	if removed == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, project.Name+" is not shared with "+team.Label()))
		return
	}
	s.announceMembershipChange(project.Path)
	jsonOK(w, map[string]any{"ok": true, "team": team.Slug, "project": project.Path, "role": string(removed.Role)})
}

// customerSharing returns the membership store, or answers 503 on a hub
// without one.
func (s *Server) customerSharing(w http.ResponseWriter) (*projectmember.Store, bool) {
	store := s.memberStore()
	if store == nil || !s.oidcEnabled() {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
			"project sharing needs single sign-on: a share names signed-in identities, and this hub has none"))
		return nil, false
	}
	return store, true
}

// customerShareAudit builds the project_member rows a share made from a
// customer's side commits with: what a share from the project's Members card
// records, and the customer it was made for.
func (s *Server) customerShareAudit(r *http.Request, c customer.Customer, project customerProjectView, force auditaction.Action) projectmember.Audit {
	actor := s.auditActor(r)
	return func(prev, next *projectmember.Member) ([]*statedb.AuditEvent, error) {
		m, action := next, force
		payload := map[string]any{"project": project.Name, "project_path": project.Path, "via": "api", "customer": c.ID}
		switch {
		case next == nil && prev != nil:
			m = prev
			if action == "" {
				action = auditaction.ActionProjectMemberRevoke
			}
		case prev == nil:
			action = auditaction.ActionProjectMemberGrant
		default:
			action = auditaction.ActionProjectMemberChange
			payload["previous_role"] = string(prev.Role)
		}
		if m == nil {
			return nil, nil
		}
		payload["identity"], payload["role"] = m.IdentityKey, string(m.Role)
		if slug, isTeam := teamShareSlug(*m); isTeam {
			payload["team"] = slug
		}
		if m.Reason != "" {
			payload["reason"] = m.Reason
		}
		return []*statedb.AuditEvent{memberAuditEvent(actor, action, m.ProjectPath, m.IdentityKey, payload)}, nil
	}
}

func previousRole(prev *projectmember.Member) string {
	if prev == nil {
		return ""
	}
	return string(prev.Role)
}

// writeCustomerTeamError reports a refused or failed team write made for a
// customer: the team API's answers, and a closed or missing customer's.
func (s *Server) writeCustomerTeamError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, statedb.ErrCustomerClosed), errors.Is(err, statedb.ErrCustomerNotFound):
		writeCustomerError(w, err)
	default:
		s.writeTeamError(w, err)
	}
}
