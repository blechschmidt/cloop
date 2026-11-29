package ui

// Accepting an invitation into a customer (Task 20523).
//
//	GET  /invite                   the page an invitation link opens    no credential: a static document
//	POST /api/invitations/lookup   what an invitation's token opens     a signed-in session
//	POST /api/invitations/accept   join the customer through it         a signed-in session
//
// A customer's administrator invites a person by email (customer_admin_api.go)
// and sends them a link to /invite with the token in its fragment. The page
// carries nothing of anybody's — it is compiled into the binary, the same on
// every hub — so it is served before authentication, and only its script's two
// requests ask anything of the hub. Both need a signed-in session: an API
// token or the static token is answered as nobody signed in, because joining a
// customer is something a person does as themselves.
//
// The membership is confirmed at sign-in: the identity provider vouches for
// the email address, and an invitation is accepted only by an identity whose
// email is the one it was sent to, exactly as the hub matches project owners,
// members and administrators by email everywhere else. A person who
// administers the hub through its role policy is refused: belonging to a
// customer would hold them inside it and end that, and a customer's
// administrator must not be able to do that to them with a link. A person
// named in oidc.admin_emails stands above the boundary wherever they belong,
// so they may join.
//
// Both routes declare no permission (they would otherwise refuse the people
// they exist for: a person invited into a customer typically holds no role on
// the hub until they join it). What they reveal is bounded by the token: a
// lookup by somebody signed in as another address learns only that the
// invitation is not theirs and, masked, for whom it is.

import (
	"errors"
	"net/http"
	"strings"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// invitePagePath is where an invitation link points.
const invitePagePath = "/invite"

// isInvitePage reports whether r asks for the invitation page — exact path,
// read-only verbs — which servedBeforeAuth answers without a credential.
func isInvitePage(r *http.Request) bool {
	return r.URL.Path == invitePagePath && (r.Method == http.MethodGet || r.Method == http.MethodHead)
}

// inviteRoutes are this file's routes, spliced into the route table.
func (s *Server) inviteRoutes() []routeSpec {
	public := authz.PermPublic
	return []routeSpec{
		{Pattern: "GET " + invitePagePath, Handler: s.handleInvitePage, Perm: public},
		{Pattern: "POST /api/invitations/lookup", Handler: s.handleInvitationLookup, Perm: public, Scope: scopeGlobal},
		{Pattern: "POST /api/invitations/accept", Handler: s.handleInvitationAccept, Perm: public, Scope: scopeGlobal},
	}
}

// handleInvitePage serves the invitation page. A hub without single sign-on
// has no invitations, and no page.
func (s *Server) handleInvitePage(w http.ResponseWriter, r *http.Request) {
	if !s.oidcEnabled() {
		http.NotFound(w, r)
		return
	}
	writeAsset(w, r, loadAssets().invite)
}

// invitationRequest is the body of both routes.
type invitationRequest struct {
	Token string `json:"token"`
}

// invitationCustomerView is the customer an invitation is into.
type invitationCustomerView struct {
	ID     string `json:"id"`
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// invitationLookupView is what the page shows. For somebody signed in as
// another address it carries only ForYou, You and the masked Email.
type invitationLookupView struct {
	ForYou    bool                    `json:"for_you"`
	You       string                  `json:"you"`
	Email     string                  `json:"email"`
	Customer  *invitationCustomerView `json:"customer,omitempty"`
	Role      string                  `json:"role,omitempty"`
	Status    string                  `json:"status,omitempty"`
	ExpiresAt string                  `json:"expires_at,omitempty"`
	InvitedBy string                  `json:"invited_by,omitempty"`
	// Member is whether they are in the customer by name already, and
	// MemberRole at what.
	Member     bool   `json:"member,omitempty"`
	MemberRole string `json:"member_role,omitempty"`
	// Confines warns that joining holds them inside customers where they are
	// in none today: they lose sight of the projects no customer owns.
	Confines bool `json:"confines,omitempty"`
	// Acceptable is whether Join would succeed now, and Reason why not.
	Acceptable bool   `json:"acceptable"`
	Reason     string `json:"reason,omitempty"`
}

// invitationCaller is the signed-in person and the store, or the answer for a
// hub without invitations or a caller with no session.
func (s *Server) invitationCaller(w http.ResponseWriter, r *http.Request) (*oidcauth.Identity, *customer.Store, string, bool) {
	if !s.oidcEnabled() {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "this hub has no sign-in, so no invitations"))
		return nil, nil, "", false
	}
	store := s.customerStore()
	if store == nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "this hub has no customer store open"))
		return nil, nil, "", false
	}
	id := s.sessionIdentity(r)
	if id == nil {
		setSignInHint(w)
		apierror.WriteError(w, apierror.New(apierror.CodeUnauthorized,
			"sign in as the address the invitation was sent to: an invitation is accepted by its person, not with a token"))
		return nil, nil, "", false
	}
	var req invitationRequest
	if !decodeJSON(w, r, &req) {
		return nil, nil, "", false
	}
	return id, store, strings.TrimSpace(req.Token), true
}

// refusalToJoin says why id may not join a customer at all, or "".
func (s *Server) refusalToJoin(id *oidcauth.Identity) string {
	if s.identityIsHubAdmin(id) && !s.OIDC.IsAdmin(id) {
		return "You administer this hub through its role policy. Belonging to a customer would hold you inside it and " +
			"end that, so this invitation cannot be accepted from your account. If that is what you want, a hub " +
			"administrator can add you to the customer by name."
	}
	return ""
}

// handleInvitationLookup serves POST /api/invitations/lookup.
func (s *Server) handleInvitationLookup(w http.ResponseWriter, r *http.Request) {
	id, store, token, ok := s.invitationCaller(w, r)
	if !ok {
		return
	}
	inv, err := store.LookupInvitation(token)
	if err != nil {
		writeInvitationError(w, err)
		return
	}
	email := strings.ToLower(strings.TrimSpace(id.Email))
	v := invitationLookupView{You: email, ForYou: email != "" && email == inv.Email}
	w.Header().Set("Cache-Control", "no-store")
	if !v.ForYou {
		v.Email = maskEmail(inv.Email)
		jsonOK(w, v)
		return
	}
	v.Email, v.Role, v.Status, v.ExpiresAt, v.InvitedBy = inv.Email, inv.Role, inv.Status, formatTime(inv.ExpiresAt), inv.CreatedBy
	c, found := store.Get(inv.CustomerID)
	if !found {
		writeInvitationError(w, customer.ErrInvitationNotFound)
		return
	}
	v.Customer = &invitationCustomerView{ID: c.ID, Slug: c.Slug, Name: c.Label(), Status: c.Status}
	key := identityMemberKey(id)
	for _, m := range c.Members {
		if m.IdentityKey == key {
			v.Member, v.MemberRole = true, m.Role
		}
	}
	t := s.identityTenancy(id)
	v.Confines = t.Active && !t.HubWide && !t.Confined
	switch {
	case inv.Status == customer.InvitationVoid:
		v.Reason = "the administrator who sent this invitation no longer administers " + c.Label() + ": ask its administrators for a new one"
	case !inv.Pending():
		v.Reason = "this invitation is " + inv.Status
	case !c.Active():
		v.Reason = c.Label() + " is " + c.Status + ": it takes nobody in until a hub administrator resumes it"
	default:
		v.Reason = s.refusalToJoin(id)
	}
	v.Acceptable = v.Reason == ""
	jsonOK(w, v)
}

// handleInvitationAccept serves POST /api/invitations/accept: the signed-in
// person joins the invitation's customer. The membership is in force — and
// the person's open streams re-checked — when it returns.
func (s *Server) handleInvitationAccept(w http.ResponseWriter, r *http.Request) {
	id, store, token, ok := s.invitationCaller(w, r)
	if !ok {
		return
	}
	if reason := s.refusalToJoin(id); reason != "" {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": reason, "code": "hub_administrator"})
		return
	}
	key := identityMemberKey(id)
	if key == "" || strings.HasPrefix(key, "sub:") {
		writeInvitationError(w, customer.ErrInvitationForSomeoneElse)
		return
	}
	inv, m, prev, err := store.AcceptInvitation(token, key, id.Email,
		CustomerInvitationAuditRows(s.auditActor(r), "api", auditaction.ActionCustomerInvitationAccept, nil))
	if err != nil {
		writeInvitationError(w, err)
		return
	}
	s.announceCustomersChange(inv.CustomerID)
	out := map[string]any{"joined": true, "role": m.Role}
	if prev != nil {
		out["previous_role"] = prev.Role
	}
	if c, found := store.Get(inv.CustomerID); found {
		out["customer"] = invitationCustomerView{ID: c.ID, Slug: c.Slug, Name: c.Label(), Status: c.Status}
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, out)
}

// writeInvitationError answers a refused lookup or acceptance with a status
// and a code the page tells apart.
func writeInvitationError(w http.ResponseWriter, err error) {
	type answer struct {
		status int
		code   string
		msg    string
	}
	var a answer
	switch {
	case errors.Is(err, customer.ErrInvitationNotFound):
		a = answer{http.StatusNotFound, "invitation_not_found",
			"this link opens no invitation: it may have been mistyped, or replaced by a newer one"}
	case errors.Is(err, customer.ErrInvitationUsed):
		a = answer{http.StatusConflict, "invitation_used", "this invitation was used already: each one works once"}
	case errors.Is(err, customer.ErrInvitationRevoked):
		a = answer{http.StatusConflict, "invitation_revoked", "this invitation was withdrawn, or replaced by a newer one"}
	case errors.Is(err, customer.ErrInvitationExpired):
		a = answer{http.StatusGone, "invitation_expired", "this invitation has expired: ask for a new one"}
	case errors.Is(err, customer.ErrInvitationVoid):
		a = answer{http.StatusConflict, "invitation_void",
			"the administrator who sent this invitation no longer administers the customer: ask for a new one"}
	case errors.Is(err, customer.ErrInvitationForSomeoneElse):
		a = answer{http.StatusForbidden, "invitation_for_someone_else",
			"this invitation was sent to another address: sign in as that address to accept it"}
	case errors.Is(err, statedb.ErrCustomerSuspended):
		a = answer{http.StatusConflict, "customer_suspended", "the customer is suspended and takes nobody in until it is resumed"}
	case errors.Is(err, statedb.ErrCustomerClosed):
		a = answer{http.StatusConflict, "customer_closed", "the customer is closed"}
	default:
		msg := err.Error()
		for _, prefix := range []string{"customer: ", "statedb: "} {
			msg = strings.ReplaceAll(msg, prefix, "")
		}
		if strings.Contains(err.Error(), "statedb: ") {
			a = answer{http.StatusInternalServerError, "internal", "could not record the invitation: " + msg}
		} else {
			a = answer{http.StatusBadRequest, "invalid_input", msg}
		}
	}
	writeJSONStatus(w, a.status, map[string]any{"error": a.msg, "code": a.code})
}

// maskEmail shows enough of an address for its person to recognise it — its
// first letter and its domain — and no more.
func maskEmail(email string) string {
	at := strings.LastIndex(email, "@")
	if at <= 0 {
		return "another address"
	}
	return email[:1] + "…" + email[at:]
}
