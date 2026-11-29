package ui

// A customer's own administration over HTTP (Task 20523): its customer.admin
// people keep its people, teams and invitations; its other people, another
// customer's and the people in no customer are refused; and nothing here gives
// a customer's administrator anything outside the customer.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/hubteam"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	acmeMemberEmail = "mo@acme.example"       // acme's customer.member, a viewer hub-wide
	inviteeEmail    = "nia@acme.example"      // invited into acme, in no customer yet
	hubAdminEmail   = "hal@provider.example"  // the admin role hub-wide by mapping, in no customer: a hub administrator
	strangerEmail   = "zed@elsewhere.example" // a viewer in no customer, invited nowhere
)

// newCustomerAdminFixture is newCustomerFixture with acme's customer.member
// and three more people signed in, a team each customer owns, and a role
// policy that gives each of them something hub-wide.
func newCustomerAdminFixture(t *testing.T) *customerFixture {
	t.Helper()
	f := newCustomerFixture(t, true)
	resolver, err := authz.New(authz.Config{
		DefaultRole: authz.RoleNone,
		AdminEmails: []string{rootEmail},
		Bindings: []authz.Binding{
			{Claim: authz.ClaimEmail, Value: acmeAdminEmail, Role: authz.RoleAdmin},
			{Claim: authz.ClaimEmail, Value: boltEmail, Role: authz.RoleAdmin},
			{Claim: authz.ClaimEmail, Value: staffEmail, Role: authz.RoleMaintainer},
			{Claim: authz.ClaimEmail, Value: acmeMemberEmail, Role: authz.RoleViewer},
			{Claim: authz.ClaimEmail, Value: inviteeEmail, Role: authz.RoleViewer},
			{Claim: authz.ClaimEmail, Value: hubAdminEmail, Role: authz.RoleAdmin},
			{Claim: authz.ClaimEmail, Value: strangerEmail, Role: authz.RoleViewer},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Authz = resolver
	// newCustomerFixture leaks acme's project as far as shares go, for the
	// boundary's tests; these start from a private project.
	for _, key := range []string{"team:" + hubteam.Everyone, boltEmail} {
		if _, err := f.srv.memberStore().Revoke(f.acmeProject, key, nil); err != nil {
			t.Fatal(err)
		}
	}
	store := f.srv.customerStore()
	if _, _, err := store.PutMember("acme", acmeMemberEmail, customer.RoleMember, "test", nil); err != nil {
		t.Fatal(err)
	}
	teams := f.srv.teamStore()
	for _, team := range []hubteam.Team{{Slug: "acme-devs", Name: "Acme devs", CustomerID: f.acme.ID},
		{Slug: "bolt-ops", Name: "Bolt ops", CustomerID: f.bolt.ID}, {Slug: "sre", Name: "SRE"}} {
		if _, err := teams.Create(team, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Refresh(); err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{acmeMemberEmail, inviteeEmail, hubAdminEmail, strangerEmail} {
		f.idp.email, f.idp.sub, f.idp.name, f.idp.groups = who, "sub-"+strings.Split(who, "@")[0], strings.Split(who, "@")[0], nil
		c := jarClient(t)
		login(t, c, f.ts)
		f.clients[who] = c
	}
	return f
}

// adminRoute is one request against a customer's administration routes.
type adminRoute struct {
	method, path string
	body         any
}

func (f *customerFixture) adminRoutes(customerID string) []adminRoute {
	base := "/api/customers/" + customerID
	return []adminRoute{
		{http.MethodGet, base + "/members", nil},
		{http.MethodPost, base + "/members", map[string]any{"identity": acmeMemberEmail, "role": customer.RoleAdmin}},
		{http.MethodDelete, base + "/members?identity=" + url.QueryEscape(acmeMemberEmail), nil},
		{http.MethodGet, base + "/invitations", nil},
		{http.MethodPost, base + "/invitations", map[string]any{"email": "someone@acme.example"}},
		{http.MethodDelete, base + "/invitations/inv_000000000000000000000000", nil},
		{http.MethodGet, base + "/teams", nil},
		{http.MethodPost, base + "/teams", map[string]any{"slug": "intruders"}},
		{http.MethodPatch, base + "/teams/acme-devs", map[string]any{"name": "taken over"}},
		{http.MethodDelete, base + "/teams/acme-devs", nil},
		{http.MethodPost, base + "/teams/acme-devs/members", map[string]any{"identity": acmeMemberEmail}},
		{http.MethodDelete, base + "/teams/acme-devs/members?identity=" + url.QueryEscape(acmeMemberEmail), nil},
		{http.MethodPost, base + "/teams/acme-devs/projects", map[string]any{"project": "x", "role": "viewer"}},
		{http.MethodDelete, base + "/teams/acme-devs/projects?project=x", nil},
	}
}

// TestCustomerAdministrationPermissionMatrix runs every route of a customer's
// administration as each kind of caller: the hub administrators (named in
// admin_emails, or holding the admin role hub-wide in no customer) and acme's
// customer.admin get past customerManagement; acme's customer.member is
// refused 403; and bolt's person — a member of another customer, an admin
// hub-wide by mapping at that — and the people in no customer without the
// admin role are answered as if acme did not exist. Nothing a refused caller
// sends changes anything.
func TestCustomerAdministrationPermissionMatrix(t *testing.T) {
	f := newCustomerAdminFixture(t)
	routes := f.adminRoutes(f.acme.ID)
	if got, want := len(routes), len(f.srv.customerAdminRoutes()); got != want {
		t.Fatalf("the matrix covers %d requests, the route table has %d customer administration routes", got, want)
	}
	before := f.acmeState(t)
	for _, c := range []struct {
		who  string
		want int
	}{
		{acmeMemberEmail, http.StatusForbidden},
		{boltEmail, http.StatusNotFound},
		{staffEmail, http.StatusNotFound},
		{strangerEmail, http.StatusNotFound},
	} {
		for _, rt := range routes {
			if code, body := f.call(t, c.who, rt.method, rt.path, rt.body); code != c.want {
				t.Errorf("%s %s as %s = %d %v, want %d", rt.method, rt.path, c.who, code, body, c.want)
			}
		}
	}
	if after := f.acmeState(t); after != before {
		t.Fatalf("a refused caller changed acme:\nbefore %s\nafter  %s", before, after)
	}

	// acme's customer.admin and the hub administrator get through, to a
	// handler that answers each request on its merits.
	for _, who := range []string{acmeAdminEmail, rootEmail, hubAdminEmail} {
		for _, rt := range []adminRoute{routes[0], routes[3], routes[6]} {
			if code, body := f.call(t, who, rt.method, rt.path, rt.body); code != http.StatusOK {
				t.Errorf("%s %s as %s = %d %v, want 200", rt.method, rt.path, who, code, body)
			}
		}
	}
	// By slug as well as by id.
	if code, body := f.call(t, acmeAdminEmail, http.MethodGet, "/api/customers/acme/teams", nil); code != http.StatusOK {
		t.Errorf("acme's admin reads acme's teams by slug: %d %v", code, body)
	}

	// acme's administrator reaches nothing of bolt's: not through bolt's id,
	// nor bolt's team or project named through acme's.
	for _, rt := range f.adminRoutes(f.bolt.ID) {
		if code, body := f.call(t, acmeAdminEmail, rt.method, rt.path, rt.body); code != http.StatusNotFound {
			t.Errorf("%s %s as acme's admin = %d %v, want 404", rt.method, rt.path, code, body)
		}
	}
	base := "/api/customers/" + f.acme.ID
	for _, rt := range []adminRoute{
		{http.MethodPatch, base + "/teams/bolt-ops", map[string]any{"name": "mine now"}},
		{http.MethodDelete, base + "/teams/bolt-ops", nil},
		{http.MethodPost, base + "/teams/bolt-ops/members", map[string]any{"identity": acmeMemberEmail}},
		{http.MethodPost, base + "/teams/bolt-ops/projects", map[string]any{"project": f.acmeProject, "role": "viewer"}},
		{http.MethodPost, base + "/teams/sre/projects", map[string]any{"project": f.acmeProject, "role": "viewer"}},
		{http.MethodPost, base + "/teams/acme-devs/projects", map[string]any{"project": f.boltProject, "role": "viewer"}},
		{http.MethodPost, base + "/teams/" + f.acme.ID + "/projects", map[string]any{"project": f.srv.primaryProjectPath(), "role": "viewer"}},
	} {
		if code, body := f.call(t, acmeAdminEmail, rt.method, rt.path, rt.body); code != http.StatusNotFound {
			t.Errorf("%s %s as acme's admin = %d %v, want 404", rt.method, rt.path, code, body)
		}
	}

	// And a customer's administrator gains nothing hub-wide.
	for _, rt := range []adminRoute{
		{http.MethodGet, "/api/teams", nil},
		{http.MethodPost, "/api/teams", map[string]any{"slug": "x"}},
		{http.MethodPost, "/api/customers", map[string]any{"slug": "evil"}},
		{http.MethodPatch, "/api/customers/acme", map[string]any{"name": "Acme!"}},
		{http.MethodPost, "/api/customers/acme/suspend", map[string]any{}},
		{http.MethodPost, "/api/customers/assign", map[string]any{"customer": "acme", "kind": "pool", "resource": f.sharedPool}},
		{http.MethodGet, "/api/audit", nil},
		{http.MethodGet, "/api/sessions", nil},
	} {
		if code, body := f.call(t, acmeAdminEmail, rt.method, rt.path, rt.body); code != http.StatusForbidden {
			t.Errorf("%s %s as acme's admin = %d %v, want 403", rt.method, rt.path, code, body)
		}
	}
	if after := f.acmeState(t); after != before {
		t.Fatalf("a refused request changed acme:\nbefore %s\nafter  %s", before, after)
	}
}

// acmeState summarises what the matrix's refused callers must not change.
func (f *customerFixture) acmeState(t *testing.T) string {
	t.Helper()
	if err := f.srv.customerStore().Refresh(); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.teamStore().Refresh(); err != nil {
		t.Fatal(err)
	}
	c, _ := f.srv.customerStore().Get("acme")
	var b strings.Builder
	for _, m := range c.Members {
		fmt.Fprintf(&b, "%s=%s ", m.IdentityKey, m.Role)
	}
	for _, team := range f.srv.teamStore().All() {
		fmt.Fprintf(&b, "| %s %q %s %d ", team.Slug, team.Name, team.CustomerID, len(team.Members))
	}
	invs, err := f.srv.customerStore().Invitations("acme", 0)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&b, "| %d invitations ", len(invs))
	for _, m := range f.srv.memberStore().All() {
		fmt.Fprintf(&b, "| %s %s %s ", m.ProjectPath, m.IdentityKey, m.Role)
	}
	return b.String()
}

// TestACustomersAdministratorKeepsItsTeamsAndSharesItsProjects walks the
// customer's administrator through what they may do: create a team, name
// their people on it, share the customer's project with it and with everyone
// in the customer, and delete it again — each step through its store, each
// audited.
func TestACustomersAdministratorKeepsItsTeamsAndSharesItsProjects(t *testing.T) {
	f := newCustomerAdminFixture(t)
	base := "/api/customers/" + f.acme.ID
	// A team made for acme is named inside acme's part of the hub's one
	// namespace of team slugs.
	code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/teams", map[string]any{"slug": "payments", "name": "Payments"})
	if code != http.StatusCreated || body["customer_id"] != f.acme.ID || body["slug"] != "acme.payments" {
		t.Fatalf("create: %d %v", code, body)
	}
	if owner := f.srv.teamCustomer("acme.payments"); owner != f.acme.ID {
		t.Fatalf("the new team belongs to %q", owner)
	}
	for _, bad := range []map[string]any{{"slug": ""}, {"slug": "a b"}, {"slug": "acme.payments"}, {"slug": strings.Repeat("x", 63)},
		{"slug": "ops", "scim_group": "Engineering"}, {"slug": "eu.ops"}, {"slug": "acme.eu.ops"}} {
		if code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/teams", bad); code < 400 || code >= 500 {
			t.Errorf("create %v: %d %v", bad, code, body)
		}
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPatch, base+"/teams/acme.payments", map[string]any{"scim_group": "Engineering"}); code != http.StatusForbidden {
		t.Errorf("acme's admin links a provisioned group: %d %v", code, body)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPatch, base+"/teams/acme.payments", map[string]any{"name": "Payments squad"}); code != http.StatusOK || body["name"] != "Payments squad" {
		t.Fatalf("rename: %d %v", code, body)
	}
	// Only the customer's own people go on its teams.
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/teams/acme.payments/members", map[string]any{"identity": acmeMemberEmail}); code != http.StatusCreated {
		t.Fatalf("add acme's member: %d %v", code, body)
	}
	for _, outsider := range []string{boltEmail, strangerEmail} {
		if code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/teams/acme.payments/members", map[string]any{"identity": outsider}); code != http.StatusConflict || body["code"] != "not_in_customer" {
			t.Errorf("add %s: %d %v, want 409 not_in_customer", outsider, code, body)
		}
	}
	// The customer's built-in team cannot be given members or deleted.
	if code, _ := f.call(t, acmeAdminEmail, http.MethodPost, base+"/teams/"+f.acme.ID+"/members", map[string]any{"identity": acmeMemberEmail}); code != http.StatusConflict {
		t.Errorf("a member for everyone in acme: %d, want 409", code)
	}
	if code, _ := f.call(t, acmeAdminEmail, http.MethodDelete, base+"/teams/"+f.acme.ID, nil); code != http.StatusConflict {
		t.Errorf("delete everyone in acme: %d, want 409", code)
	}

	// mo reaches acme's project once it is shared with a team he is on.
	if indexOf(f.projectPaths(t, acmeMemberEmail), f.acmeProject) >= 0 {
		t.Fatal("mo sees acme's private project before any share")
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/teams/acme.payments/projects", map[string]any{"project": f.acmeProject, "role": "operator"}); code != http.StatusCreated || body["role"] != "operator" {
		t.Fatalf("share with payments: %d %v", code, body)
	}
	if indexOf(f.projectPaths(t, acmeMemberEmail), f.acmeProject) < 0 {
		t.Fatal("the share with payments did not reach mo")
	}
	code, body = f.call(t, acmeAdminEmail, http.MethodGet, base+"/teams", nil)
	if code != http.StatusOK {
		t.Fatalf("list: %d %v", code, body)
	}
	listed := map[string]map[string]any{}
	for _, raw := range body["teams"].([]any) {
		team := raw.(map[string]any)
		listed[fmt.Sprint(team["slug"])] = team
	}
	if _, ok := listed["bolt-ops"]; ok || listed["sre"] != nil || listed[f.acme.ID]["builtin"] != true || len(listed) != 3 {
		t.Fatalf("acme's teams: %v", listed)
	}
	if shared := listed["acme.payments"]["projects"].([]any); len(shared) != 1 {
		t.Fatalf("payments is shared with %v", shared)
	}
	if projects := body["projects"].([]any); len(projects) != 1 || projects[0].(map[string]any)["path"] != f.acmeProject {
		t.Fatalf("acme's projects: %v", projects)
	}

	// Everyone in acme: mo and ada, nobody else.
	if code, body := f.call(t, acmeAdminEmail, http.MethodDelete, base+"/teams/acme.payments/projects?project="+url.QueryEscape(f.acmeProject), nil); code != http.StatusOK {
		t.Fatalf("unshare: %d %v", code, body)
	}
	if indexOf(f.projectPaths(t, acmeMemberEmail), f.acmeProject) >= 0 {
		t.Fatal("mo still sees acme's project after the unshare")
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/teams/"+f.acme.ID+"/projects", map[string]any{"project": f.acmeProject, "role": "viewer"}); code != http.StatusCreated {
		t.Fatalf("share with everyone in acme: %d %v", code, body)
	}
	if indexOf(f.projectPaths(t, acmeMemberEmail), f.acmeProject) < 0 {
		t.Fatal("everyone in acme does not reach mo")
	}
	for _, who := range []string{boltEmail, staffEmail, strangerEmail} {
		if indexOf(f.projectPaths(t, who), f.acmeProject) >= 0 {
			t.Errorf("everyone in acme reached %s", who)
		}
	}
	// Deleting the team takes its shares with it.
	if code, body := f.call(t, acmeAdminEmail, http.MethodDelete, base+"/teams/acme.payments", nil); code != http.StatusOK {
		t.Fatalf("delete: %d %v", code, body)
	}
	if _, ok := f.srv.teamStore().Get("acme.payments"); ok {
		t.Fatal("the team survived its deletion")
	}
	db, err := f.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	evs, _, err := db.ListAuditEvents(statedb.AuditFilter{EntityType: "team", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]bool{}
	for _, ev := range evs {
		if ev.Actor != "" && strings.Contains(ev.Payload, f.acme.ID) {
			actions[ev.EventType] = true
		}
	}
	for _, want := range []string{"team.create", "team.update", "team.member.add", "team.delete"} {
		if !actions[want] {
			t.Errorf("no %s row naming acme: %v", want, actions)
		}
	}
}

// TestACustomersAdministratorKeepsItsPeopleButAddsNobodyByName: roles change,
// people leave, and new people come in by invitation only — never by name,
// which could shut a hub administrator or another customer's person inside
// acme. Nobody changes their own standing.
func TestACustomersAdministratorKeepsItsPeopleButAddsNobodyByName(t *testing.T) {
	f := newCustomerAdminFixture(t)
	base := "/api/customers/" + f.acme.ID
	for _, who := range []string{hubAdminEmail, boltEmail, "new@acme.example"} {
		if code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/members", map[string]any{"identity": who}); code != http.StatusForbidden {
			t.Errorf("acme's admin adds %s by name: %d %v, want 403", who, code, body)
		}
	}
	if code, _ := f.call(t, acmeAdminEmail, http.MethodPost, base+"/members", map[string]any{"identity": acmeAdminEmail, "role": customer.RoleMember}); code != http.StatusBadRequest {
		t.Errorf("acme's admin demotes themselves: %d, want 400", code)
	}
	if code, _ := f.call(t, acmeAdminEmail, http.MethodDelete, base+"/members?identity="+url.QueryEscape(acmeAdminEmail), nil); code != http.StatusBadRequest {
		t.Errorf("acme's admin removes themselves: %d, want 400", code)
	}
	code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/members", map[string]any{"identity": acmeMemberEmail, "role": customer.RoleAdmin})
	if code != http.StatusOK {
		t.Fatalf("promote mo: %d %v", code, body)
	}
	if !f.srv.customerStore().AdminOf(customer.Facts{Key: acmeMemberEmail})[f.acme.ID] {
		t.Fatal("mo is not acme's administrator after the promotion")
	}
	// The hub administrator adds by name.
	if code, body := f.call(t, rootEmail, http.MethodPost, base+"/members", map[string]any{"identity": "pat@acme.example"}); code != http.StatusCreated {
		t.Fatalf("root adds pat by name: %d %v", code, body)
	}
	code, body = f.call(t, acmeAdminEmail, http.MethodGet, base+"/members", nil)
	if code != http.StatusOK || body["add_by_name"] != false || body["manager"] != "customer" {
		t.Fatalf("members as acme's admin: %d %v", code, body)
	}
	if code, body := f.call(t, rootEmail, http.MethodGet, base+"/members", nil); code != http.StatusOK || body["add_by_name"] != true {
		t.Fatalf("members as root: %d %v", code, body)
	}
	// Taken off by acme's administrator, pat is held: inside the boundary,
	// reaching nothing. The hub's administrator lets them go.
	if code, body := f.call(t, acmeAdminEmail, http.MethodDelete, base+"/members?identity=pat%40acme.example", nil); code != http.StatusOK || body["held"] != true {
		t.Fatalf("remove pat: %d %v", code, body)
	}
	if !f.srv.customerStore().Held("pat@acme.example") {
		t.Fatal("pat is not held after acme's administrator took them off")
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodGet, base+"/members", nil); code != http.StatusOK || len(body["held"].([]any)) != 1 {
		t.Fatalf("acme's held people: %d %v", code, body)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodDelete, base+"/members?identity=pat%40acme.example", nil); code != http.StatusNotFound {
		t.Fatalf("acme's admin lets pat go: %d %v, want 404", code, body)
	}
	if code, body := f.call(t, rootEmail, http.MethodDelete, base+"/members?identity=pat%40acme.example", nil); code != http.StatusOK || body["released"] != true {
		t.Fatalf("root lets pat go: %d %v", code, body)
	}
	if f.srv.customerStore().Held("pat@acme.example") {
		t.Fatal("pat is still held after root let them go")
	}
}

// TestARemovalCannotReleaseAnybodyFromTheBoundary is the hole a removal by a
// customer's administrator would open: ada, acme's administrator and — the
// worst a provider could configure — an admin hub-wide by mapping, has mo
// made an administrator and mo take her off acme. Released, the mapping would
// make her the hub's administrator over every customer. Held, she reaches
// nothing until the hub's administrator decides.
func TestARemovalCannotReleaseAnybodyFromTheBoundary(t *testing.T) {
	f := newCustomerAdminFixture(t)
	base := "/api/customers/" + f.acme.ID
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/members", map[string]any{"identity": acmeMemberEmail, "role": customer.RoleAdmin}); code != http.StatusOK {
		t.Fatalf("ada promotes mo: %d %v", code, body)
	}
	if code, body := f.call(t, acmeMemberEmail, http.MethodDelete, base+"/members?identity="+url.QueryEscape(acmeAdminEmail), nil); code != http.StatusOK {
		t.Fatalf("mo takes ada off acme: %d %v", code, body)
	}
	ada := f.identityOf(acmeAdminEmail)
	if ten := f.srv.identityTenancy(ada); !ten.Confined || len(ten.Customers) != 0 {
		t.Fatalf("ada after her removal: %+v", ten)
	}
	if f.srv.identityIsHubAdmin(ada) {
		t.Fatal("ada administers the hub after her removal")
	}
	for _, rt := range []adminRoute{
		{http.MethodGet, "/api/customers/" + f.bolt.ID + "/members", nil},
		{http.MethodGet, "/api/customers/" + f.acme.ID + "/members", nil},
	} {
		if code, body := f.call(t, acmeAdminEmail, rt.method, rt.path, rt.body); code != http.StatusNotFound {
			t.Errorf("%s %s as the held ada = %d %v, want 404", rt.method, rt.path, code, body)
		}
	}
	for _, rt := range []adminRoute{
		{http.MethodPost, "/api/customers/" + f.bolt.ID + "/suspend", map[string]any{}},
		{http.MethodGet, "/api/teams", nil},
		{http.MethodGet, "/api/audit", nil},
	} {
		if code, body := f.call(t, acmeAdminEmail, rt.method, rt.path, rt.body); code != http.StatusForbidden {
			t.Errorf("%s %s as the held ada = %d %v, want 403", rt.method, rt.path, code, body)
		}
	}
	if got := f.projectPaths(t, acmeAdminEmail); len(got) != 0 {
		t.Fatalf("the held ada lists %v", got)
	}
	// Let go by the hub's administrator, the mapping applies to her again:
	// that is their decision to make, not a customer's administrator's.
	if code, body := f.call(t, rootEmail, http.MethodDelete, base+"/members?identity="+url.QueryEscape(acmeAdminEmail), nil); code != http.StatusOK || body["released"] != true {
		t.Fatalf("root lets ada go: %d %v", code, body)
	}
	if !f.srv.identityIsHubAdmin(ada) {
		t.Fatal("let go, ada does not stand where the role policy puts her")
	}
}

// TestACustomersAdministratorNeedsNoRoleMapping: on a hub whose default role
// is none, a person the role policy names nowhere — nora, made acme's
// administrator by name — can still sign in and keep acme: belonging to an
// active customer gives the viewer role hub-wide, within the customer ceiling.
func TestACustomersAdministratorNeedsNoRoleMapping(t *testing.T) {
	f := newCustomerAdminFixture(t)
	const nora = "nora@acme.example"
	if _, _, err := f.srv.customerStore().PutMember("acme", nora, customer.RoleAdmin, "test", nil); err != nil {
		t.Fatal(err)
	}
	f.idp.email, f.idp.sub, f.idp.name, f.idp.groups = nora, "sub-nora", "nora", nil
	c := jarClient(t)
	login(t, c, f.ts)
	f.clients[nora] = c
	base := "/api/customers/" + f.acme.ID
	for _, rt := range []adminRoute{
		{http.MethodGet, "/api/customers", nil},
		{http.MethodGet, base + "/members", nil},
		{http.MethodGet, base + "/teams", nil},
	} {
		if code, body := f.call(t, nora, rt.method, rt.path, rt.body); code != http.StatusOK {
			t.Errorf("%s %s as nora = %d %v", rt.method, rt.path, code, body)
		}
	}
	if code, body := f.call(t, nora, http.MethodPost, base+"/invitations", map[string]any{"email": "otto@acme.example"}); code != http.StatusCreated {
		t.Fatalf("nora invites: %d %v", code, body)
	}
	g := &grant{server: f.srv, subject: &authz.Subject{Email: nora, Sub: "sub-nora"}}
	d := g.decide(authz.GlobalScope)
	// The dashboard, and nothing of the hub's own: belonging to a customer
	// reads no setting, rate limit or project of anybody's.
	if got := d.Permissions(); len(got) != 1 || !d.Allows(authz.PermViewPrefs) || d.Source != authz.SourceCustomerMember {
		t.Fatalf("nora hub-wide: %v from %s", got, d.Source)
	}
	for _, path := range []string{"/api/ratelimits", "/api/config/stt"} {
		if code, body := f.call(t, nora, http.MethodGet, path, nil); code != http.StatusForbidden {
			t.Errorf("GET %s as nora = %d %v, want 403", path, code, body)
		}
	}
	// What is shared with everyone in acme she sees, and nothing else.
	if paths := f.projectPaths(t, nora); len(paths) != 0 {
		t.Fatalf("nora's projects before a share: %v", paths)
	}
	if code, body := f.call(t, nora, http.MethodPost, base+"/teams/"+f.acme.ID+"/projects", map[string]any{"project": f.acmeProject, "role": "viewer"}); code != http.StatusCreated {
		t.Fatalf("nora shares acme's project with everyone in acme: %d %v", code, body)
	}
	if paths := f.projectPaths(t, nora); len(paths) != 1 || paths[0] != f.acmeProject {
		t.Fatalf("nora's projects after the share: %v", paths)
	}
	// Held, or in no customer, the floor is gone.
	if _, err := f.srv.customerStore().Depart("acme", nora, "test", nil); err != nil {
		t.Fatal(err)
	}
	g = &grant{server: f.srv, subject: &authz.Subject{Email: nora, Sub: "sub-nora"}}
	if d := g.decide(authz.GlobalScope); len(d.Permissions()) != 0 {
		t.Fatalf("the held nora hub-wide: %v", d.Permissions())
	}
}

// TestACustomersTeamNamesHaveNoDotOfTheirOwn: customer slugs may have dots, so
// a team's name may not, or acme's administrator would name teams inside the
// part of the hub's team names that belongs to a customer called acme.eu.
func TestACustomersTeamNamesHaveNoDotOfTheirOwn(t *testing.T) {
	acme, acmeEU := customer.Customer{ID: "cus_a", Slug: "acme"}, customer.Customer{ID: "cus_b", Slug: "acme.eu"}
	for _, tc := range []struct {
		c         customer.Customer
		raw, want string
	}{
		{acme, "payments", "acme.payments"},
		{acme, " Acme.Payments ", "acme.payments"},
		{acme, "acme", "acme.acme"},
		{acmeEU, "ops", "acme.eu.ops"},
		{acmeEU, "acme.eu.ops", "acme.eu.ops"},
		{acme, "eu.ops", ""},
		{acme, "acme.eu.ops", ""},
		{acme, "acme.", ""},
		{acme, "", ""},
		{acmeEU, "eu.ops", ""},
		{acmeEU, "acme.ops", ""},
	} {
		got, err := CustomerTeamSlug(tc.c, tc.raw)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("CustomerTeamSlug(%s, %q) = %q, %v; want %q", tc.c.Slug, tc.raw, got, err, tc.want)
		}
	}
	// Whatever the two customers' administrators type, their teams' slugs
	// stay apart.
	seen := map[string]string{}
	for _, c := range []customer.Customer{acme, acmeEU} {
		for _, raw := range []string{"ops", "eu.ops", "x", "eu", "acme.x", "eu.x", "acme.eu.x", "acme.eu"} {
			slug, err := CustomerTeamSlug(c, raw)
			if err != nil {
				continue
			}
			if other, taken := seen[slug]; taken && other != c.Slug {
				t.Errorf("%s and %s can both name a team %s", other, c.Slug, slug)
			}
			seen[slug] = c.Slug
		}
	}
}

// TestATeamsOwnerIsReadFreshBeforeACustomerAdministratorChangesIt: a team the
// hub's administrator gives acme is acme's to keep at once, and one taken off
// acme is not acme's any more, on this hub member, without waiting out a
// cache; and no team holding a project of the operator's goes to a customer.
func TestATeamsOwnerIsReadFreshBeforeACustomerAdministratorChangesIt(t *testing.T) {
	f := newCustomerAdminFixture(t)
	base := "/api/customers/" + f.acme.ID
	if code, body := f.call(t, rootEmail, http.MethodPost, "/api/customers/assign", map[string]any{"customer": "acme", "kind": "team", "resource": "sre"}); code != http.StatusOK {
		t.Fatalf("give sre to acme: %d %v", code, body)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPatch, base+"/teams/sre", map[string]any{"name": "SRE at Acme"}); code != http.StatusOK {
		t.Fatalf("acme's admin renames the team just given to acme: %d %v", code, body)
	}
	if code, body := f.call(t, rootEmail, http.MethodPost, "/api/customers/assign", map[string]any{"customer": "", "kind": "team", "resource": "acme-devs"}); code != http.StatusOK {
		t.Fatalf("take acme-devs off acme: %d %v", code, body)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPatch, base+"/teams/acme-devs", map[string]any{"idp_group": "zed-group"}); code != http.StatusNotFound {
		t.Fatalf("acme's admin re-points a team taken off acme: %d %v, want 404", code, body)
	}
	// Changed by another member of the hub, behind this one's team store,
	// whose snapshot lasts the test: the team is read from its rows. A
	// description changed there is not written back by a rename here, and a
	// team moved off acme there is not acme's here.
	f.srv.closeTeamStore()
	f.srv.teams.opts = []hubteam.Option{hubteam.WithTTL(time.Hour)}
	if _, err := f.srv.OpenTeamStore(); err != nil {
		t.Fatal(err)
	}
	db, err := f.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, _, err := db.UpdateTeam(statedb.TeamRow{Slug: "sre", Name: "SRE at Acme", Description: "on call"}, nil); err != nil {
		t.Fatal(err)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPatch, base+"/teams/sre", map[string]any{"name": "SRE"}); code != http.StatusOK ||
		body["name"] != "SRE" || body["description"] != "on call" {
		t.Fatalf("acme's admin renames a team described elsewhere: %d %v", code, body)
	}
	if _, err := db.AssignCustomer(statedb.CustomerResourceTeam, "sre", "", "elsewhere", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.srv.teamStore().Get("sre"); got.CustomerID != f.acme.ID {
		t.Fatalf("the snapshot already knows: %+v", got)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/teams/sre/members", map[string]any{"identity": acmeMemberEmail}); code != http.StatusNotFound {
		t.Fatalf("acme's admin adds a person to a team moved off acme elsewhere: %d %v, want 404", code, body)
	}
	// A team sharing the operator's project does not go to a customer.
	rootIdx := indexOf(f.projectPaths(t, rootEmail), f.srv.primaryProjectPath())
	if code, body := f.call(t, rootEmail, http.MethodPost, fmt.Sprintf("/api/projects/%d/members", rootIdx), map[string]any{"team": "acme-devs", "role": "viewer"}); code != http.StatusCreated {
		t.Fatalf("share the hub's project with acme-devs, an unowned team again: %d %v", code, body)
	}
	if code, body := f.call(t, rootEmail, http.MethodPost, "/api/customers/assign", map[string]any{"customer": "acme", "kind": "team", "resource": "acme-devs"}); code != http.StatusConflict {
		t.Fatalf("give acme the team the hub's project is shared with: %d %v, want 409", code, body)
	}
}

// TestAnInvitationLinkUsesTheHubsPublicAddress: the link points where people
// reach the hub, not wherever its administrator happened to.
func TestAnInvitationLinkUsesTheHubsPublicAddress(t *testing.T) {
	f := newCustomerAdminFixture(t)
	f.srv.ExternalURL = "https://hub.example.com/cloop"
	code, body := f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/"+f.acme.ID+"/invitations", map[string]any{"email": inviteeEmail})
	if code != http.StatusCreated || !strings.HasPrefix(fmt.Sprint(body["url"]), "https://hub.example.com/invite#cloop_inv1_") {
		t.Fatalf("invite: %d url %v", code, body["url"])
	}
}

// TestRemovingACustomerMemberClosesTheirStreamAtOnce: mo watches acme's
// project, which he reaches as one of everyone in acme; taken off the
// customer by its administrator, his socket is told and closed — the change
// went through the customer store's change callback.
func TestRemovingACustomerMemberClosesTheirStreamAtOnce(t *testing.T) {
	f := newCustomerAdminFixture(t)
	base := "/api/customers/" + f.acme.ID
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/teams/"+f.acme.ID+"/projects", map[string]any{"project": f.acmeProject, "role": "viewer"}); code != http.StatusCreated {
		t.Fatalf("share with everyone in acme: %d %v", code, body)
	}
	i := indexOf(f.projectPaths(t, acmeMemberEmail), f.acmeProject)
	if i < 0 {
		t.Fatal("everyone in acme does not reach mo")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	wsBase := "ws" + strings.TrimPrefix(f.ts.URL, "http")
	conn, _, err := websocket.Dial(ctx, wsBase+"/api/ws?project_idx="+itoa(i), &websocket.DialOptions{HTTPClient: f.clients[acmeMemberEmail]})
	if err != nil {
		t.Fatalf("mo opens the project's socket: %v", err)
	}
	defer conn.CloseNow()
	if !readUntil(ctx, t, conn, func(m wsMessage) bool { return m.Type == "task_update" }) {
		t.Fatal("mo's socket received no state")
	}
	waitMember(t, "mo in the project's room", func() bool { return f.srv.roomSize(f.acmeProject) > 0 })
	if code, body := f.call(t, acmeAdminEmail, http.MethodDelete, base+"/members?identity="+url.QueryEscape(acmeMemberEmail), nil); code != http.StatusOK {
		t.Fatalf("take mo off acme: %d %v", code, body)
	}
	told := false
	var closeErr websocket.CloseError
	for {
		_, raw, err := conn.Read(ctx)
		if err == nil {
			var m wsMessage
			if json.Unmarshal(raw, &m) == nil && m.Type == "access_withdrawn" {
				told = true
			}
			continue
		}
		if !errors.As(err, &closeErr) {
			t.Fatalf("the socket ended without a close frame: %v", err)
		}
		break
	}
	if !told || closeErr.Code != websocket.StatusPolicyViolation {
		t.Errorf("told %v, closed %d — want access_withdrawn and 1008", told, closeErr.Code)
	}
}

// TestAnInvitationIsAcceptedOnceByItsAddress is the invitation over HTTP:
// acme's administrator invites an address; the link's token is shown once,
// in the fragment; a person signed in as another address learns nothing of
// the customer and cannot use it; the invitee sees what joining means, joins,
// and is in acme at once; the link then works no more.
func TestAnInvitationIsAcceptedOnceByItsAddress(t *testing.T) {
	f := newCustomerAdminFixture(t)
	base := "/api/customers/" + f.acme.ID
	code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/invitations",
		map[string]any{"email": strings.ToUpper(inviteeEmail), "role": customer.RoleMember, "expires_in_hours": 48})
	if code != http.StatusCreated {
		t.Fatalf("invite: %d %v", code, body)
	}
	token, _ := body["token"].(string)
	link, _ := body["url"].(string)
	if !strings.HasPrefix(token, customer.InvitationTokenPrefix) || !strings.HasSuffix(link, "/invite#"+token) {
		t.Fatalf("token %q, link %q", token, link)
	}
	inv := body["invitation"].(map[string]any)
	if inv["email"] != inviteeEmail || inv["status"] != customer.InvitationPending {
		t.Fatalf("invitation %v", inv)
	}
	// The list never carries the token.
	code, body = f.call(t, acmeAdminEmail, http.MethodGet, base+"/invitations", nil)
	raw, _ := json.Marshal(body)
	if code != http.StatusOK || strings.Contains(string(raw), token) || len(body["invitations"].([]any)) != 1 {
		t.Fatalf("list: %d %s", code, raw)
	}

	// Somebody else holding the link.
	code, body = f.call(t, strangerEmail, http.MethodPost, "/api/invitations/lookup", map[string]any{"token": token})
	if code != http.StatusOK || body["for_you"] != false || body["customer"] != nil || body["email"] != "n…@acme.example" {
		t.Fatalf("a stranger's lookup: %d %v", code, body)
	}
	if code, body := f.call(t, strangerEmail, http.MethodPost, "/api/invitations/accept", map[string]any{"token": token}); code != http.StatusForbidden || body["code"] != "invitation_for_someone_else" {
		t.Fatalf("a stranger accepts: %d %v", code, body)
	}

	// The invitee.
	code, body = f.call(t, inviteeEmail, http.MethodPost, "/api/invitations/lookup", map[string]any{"token": token})
	if code != http.StatusOK || body["for_you"] != true || body["acceptable"] != true || body["confines"] != true ||
		body["customer"].(map[string]any)["slug"] != "acme" || body["role"] != customer.RoleMember {
		t.Fatalf("the invitee's lookup: %d %v", code, body)
	}
	if indexOf(f.projectPaths(t, inviteeEmail), f.srv.primaryProjectPath()) < 0 {
		t.Fatal("before joining, the invitee sees the operator's project, as everyone in no customer does")
	}
	code, body = f.call(t, inviteeEmail, http.MethodPost, "/api/invitations/accept", map[string]any{"token": token})
	if code != http.StatusOK || body["joined"] != true || body["role"] != customer.RoleMember {
		t.Fatalf("accept: %d %v", code, body)
	}
	if ten := f.srv.identityTenancy(f.identityOf(inviteeEmail)); !ten.Confined || !ten.Customers[f.acme.ID] {
		t.Fatalf("after joining: %+v", ten)
	}
	if indexOf(f.projectPaths(t, inviteeEmail), f.srv.primaryProjectPath()) >= 0 {
		t.Fatal("after joining acme, the invitee still sees the operator's project")
	}
	if code, body := f.call(t, inviteeEmail, http.MethodPost, "/api/invitations/accept", map[string]any{"token": token}); code != http.StatusConflict || body["code"] != "invitation_used" {
		t.Fatalf("a second use: %d %v", code, body)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodDelete, base+"/invitations/"+fmt.Sprint(inv["id"]), nil); code != http.StatusConflict {
		t.Fatalf("withdrawing a used invitation: %d %v", code, body)
	}
	for _, bad := range []string{"", "nonsense", customer.InvitationTokenPrefix + strings.Repeat("A", 43)} {
		if code, body := f.call(t, inviteeEmail, http.MethodPost, "/api/invitations/lookup", map[string]any{"token": bad}); code != http.StatusNotFound {
			t.Errorf("lookup of %q: %d %v", bad, code, body)
		}
	}

	db, err := f.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	evs, _, err := db.ListAuditEvents(statedb.AuditFilter{EntityType: "customer_invitation", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ev := range evs {
		seen[ev.EventType] = true
		if strings.Contains(ev.Payload, token) || strings.Contains(ev.Payload, strings.TrimPrefix(token, customer.InvitationTokenPrefix)) {
			t.Fatalf("%s recorded the token", ev.EventType)
		}
	}
	if !seen["customer.invitation.create"] || !seen["customer.invitation.accept"] {
		t.Fatalf("audited %v", seen)
	}
}

// TestAnInvitationCannotEndAHubAdministratorsStanding: a link from a
// customer's administrator must not be able to hold one of the hub's own
// administrators inside the customer.
func TestAnInvitationCannotEndAHubAdministratorsStanding(t *testing.T) {
	f := newCustomerAdminFixture(t)
	code, body := f.call(t, acmeAdminEmail, http.MethodPost, "/api/customers/"+f.acme.ID+"/invitations", map[string]any{"email": hubAdminEmail})
	if code != http.StatusCreated {
		t.Fatalf("invite: %d %v", code, body)
	}
	token := body["token"].(string)
	code, body = f.call(t, hubAdminEmail, http.MethodPost, "/api/invitations/lookup", map[string]any{"token": token})
	if code != http.StatusOK || body["acceptable"] != false || !strings.Contains(fmt.Sprint(body["reason"]), "administer this hub") {
		t.Fatalf("the hub administrator's lookup: %d %v", code, body)
	}
	if code, body := f.call(t, hubAdminEmail, http.MethodPost, "/api/invitations/accept", map[string]any{"token": token}); code != http.StatusConflict || body["code"] != "hub_administrator" {
		t.Fatalf("the hub administrator accepts: %d %v", code, body)
	}
	if f.srv.identityTenancy(f.identityOf(hubAdminEmail)).Confined {
		t.Fatal("the hub administrator was held inside acme")
	}
	// The page is a static document, served before sign-in.
	resp, err := http.Get(f.ts.URL + invitePagePath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("GET /invite without a session: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	// Its requests need a session: a person, not a token.
	resp, err = http.Post(f.ts.URL+"/api/invitations/lookup", "application/json", strings.NewReader(`{"token":"`+token+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get(signInHintHeader) == "" {
		t.Fatalf("a lookup without a session: %d, sign-in hint %q", resp.StatusCode, resp.Header.Get(signInHintHeader))
	}
}

// TestADemotedAdministratorsInvitationsStopWorking: what acme's
// administrator sent stands while they administer acme; demoted by the hub's
// administrator, their pending invitation is void and opens nothing.
func TestADemotedAdministratorsInvitationsStopWorking(t *testing.T) {
	f := newCustomerAdminFixture(t)
	base := "/api/customers/" + f.acme.ID
	code, body := f.call(t, acmeAdminEmail, http.MethodPost, base+"/invitations", map[string]any{"email": inviteeEmail})
	if code != http.StatusCreated {
		t.Fatalf("invite: %d %v", code, body)
	}
	token := body["token"].(string)
	if sent := body["invitation"].(map[string]any)["sent_by"]; sent != acmeAdminEmail {
		t.Fatalf("sent_by = %v", sent)
	}
	if code, body := f.call(t, rootEmail, http.MethodPost, base+"/members", map[string]any{"identity": acmeAdminEmail, "role": customer.RoleMember}); code != http.StatusOK {
		t.Fatalf("root demotes ada: %d %v", code, body)
	}
	code, body = f.call(t, inviteeEmail, http.MethodPost, "/api/invitations/lookup", map[string]any{"token": token})
	if code != http.StatusOK || body["status"] != customer.InvitationVoid || body["acceptable"] != false {
		t.Fatalf("the invitee's lookup: %d %v", code, body)
	}
	if code, body := f.call(t, inviteeEmail, http.MethodPost, "/api/invitations/accept", map[string]any{"token": token}); code != http.StatusConflict || body["code"] != "invitation_void" {
		t.Fatalf("accepting a void invitation: %d %v", code, body)
	}
	// Demoted, ada keeps acme's people no more either.
	if code, _ := f.call(t, acmeAdminEmail, http.MethodGet, base+"/members", nil); code != http.StatusForbidden {
		t.Fatalf("a demoted administrator reads acme's people: %d", code)
	}
}

// identityOf is who signed in as email, as the fixture's identity provider
// described them.
func (f *customerFixture) identityOf(email string) *oidcauth.Identity {
	return &oidcauth.Identity{Email: email, Sub: "sub-" + strings.Split(email, "@")[0]}
}

// TestTheMembersCardOffersOnlyTheProjectsOwnCustomersTeams: on acme's
// project the share picker offers everyone in acme and acme's teams — not
// bolt's, not the hub's own, and not the hub's Everyone — and refuses the
// others if they are named anyway; a customer's team is refused on a project
// no customer owns.
func TestTheMembersCardOffersOnlyTheProjectsOwnCustomersTeams(t *testing.T) {
	f := newCustomerAdminFixture(t)
	idx := indexOf(f.projectPaths(t, acmeAdminEmail), f.acmeProject)
	members := fmt.Sprintf("/api/projects/%d/members", idx)
	code, body := f.call(t, acmeAdminEmail, http.MethodGet, members, nil)
	if code != http.StatusOK {
		t.Fatalf("members: %d %v", code, body)
	}
	var offered []string
	for _, raw := range body["teams"].([]any) {
		offered = append(offered, fmt.Sprint(raw.(map[string]any)["slug"]))
	}
	if strings.Join(offered, ",") != f.acme.ID+",acme-devs" {
		t.Fatalf("acme's project offers %v, want everyone in acme and acme-devs", offered)
	}
	for _, team := range []string{"bolt-ops", "sre"} {
		if code, body := f.call(t, acmeAdminEmail, http.MethodPost, members, map[string]any{"team": team, "role": "viewer"}); code != http.StatusNotFound && code != http.StatusConflict {
			t.Errorf("share acme's project with %s: %d %v", team, code, body)
		}
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, members, map[string]any{"team": f.acme.ID, "role": "viewer"}); code != http.StatusCreated {
		t.Fatalf("share acme's project with everyone in acme from the Members card: %d %v", code, body)
	}
	code, body = f.call(t, acmeAdminEmail, http.MethodGet, members, nil)
	if code != http.StatusOK || body["visibility"] != "customer" {
		t.Fatalf("after sharing with everyone in acme: %d visibility %v", code, body["visibility"])
	}
	// The hub's own project: Everyone and the hub's teams only, and a
	// customer's team refused.
	rootIdx := indexOf(f.projectPaths(t, rootEmail), f.srv.primaryProjectPath())
	code, body = f.call(t, rootEmail, http.MethodGet, fmt.Sprintf("/api/projects/%d/members", rootIdx), nil)
	offered = nil
	for _, raw := range body["teams"].([]any) {
		offered = append(offered, fmt.Sprint(raw.(map[string]any)["slug"]))
	}
	if code != http.StatusOK || strings.Join(offered, ",") != hubteam.Everyone+",sre" {
		t.Fatalf("the hub's project offers %v (%d)", offered, code)
	}
	for _, team := range []string{"acme-devs", f.acme.ID} {
		code, body := f.call(t, rootEmail, http.MethodPost, fmt.Sprintf("/api/projects/%d/members", rootIdx), map[string]any{"team": team, "role": "viewer"})
		if code != http.StatusConflict || body["code"] != "customer_boundary" {
			t.Errorf("share the hub's project with %s: %d %v, want 409 customer_boundary", team, code, body)
		}
	}
}

// TestSomebodyWhoSeesNoProjectIsSentAnEmptyList: a customer's member with
// nothing shared with them yet — every person an invitation has just let in —
// is sent "projects": [], which the dashboard boots from, not a null it reads
// as no answer and asks for again, for ever.
func TestSomebodyWhoSeesNoProjectIsSentAnEmptyList(t *testing.T) {
	f := newCustomerAdminFixture(t)
	code, body := f.call(t, acmeMemberEmail, http.MethodGet, "/api/projects", nil)
	list, isList := body["projects"].([]any)
	if code != http.StatusOK || !isList || len(list) != 0 {
		t.Fatalf("GET /api/projects as a member who sees nothing = %d, projects %#v", code, body["projects"])
	}
}

// TestEveryCustomerAdministrationWriteAsksForARecentSignIn pins the route
// table: each write declares sudo, each read does not, and every route is
// customer-scoped.
func TestEveryCustomerAdministrationWriteAsksForARecentSignIn(t *testing.T) {
	srv := &Server{}
	for _, rs := range srv.customerAdminRoutes() {
		method, _, _ := splitPattern(rs.Pattern)
		if rs.Scope != scopeCustomer {
			t.Errorf("%s is not scopeCustomer", rs.Pattern)
		}
		if safeMethod(method) != (rs.Sudo == sudoNone) {
			t.Errorf("%s: sudo %v", rs.Pattern, rs.Sudo)
		}
	}
}
