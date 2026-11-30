package ui

// The customer boundary over HTTP (Task 20522): once a hub has customers, a
// person who belongs to one never reaches what another owns. Every project,
// executor and pool route answers another customer's resource with the 404 a
// resource that does not exist gets, before its handler runs, whatever the
// person's role and however the resource was shared with them.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/blechschmidt/cloop/pkg/apitoken"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	acmeAdminEmail = "ada@acme.example"     // customer acme's admin, an admin hub-wide by mapping
	boltEmail      = "bo@bolt.example"      // customer bolt's member, an admin hub-wide by mapping
	staffEmail     = "sam@provider.example" // in no customer
)

// customerFixture is a hub with single sign-on and two customers, acme and
// bolt, each owning a project, an executor and a pool, plus a project, an
// executor and a pool nobody owns.
type customerFixture struct {
	srv *Server
	ts  *httptest.Server
	idp *uiFakeIdP

	acme, bolt                 customer.Customer
	acmeProject, boltProject   string
	acmeExecutor, boltExecutor string
	acmePool, boltPool         string
	sharedPool                 string

	clients map[string]*http.Client
}

// newCustomerFixture starts a hub with two customers. With rbac, a role
// policy is in force, its bindings followed by extra: it is set before any
// store opens, since their change hooks read it on goroutines of their own.
func newCustomerFixture(t *testing.T, rbac bool, extra ...authz.Binding) *customerFixture {
	t.Helper()
	t.Setenv(multiui.EnvRoot, t.TempDir())
	idp := newUIFakeIdP(t)
	srv, ts := newOIDCTestServer(t, idp, "", []string{rootEmail})
	if rbac {
		// Both customers' people are admins hub-wide by mapping — the worst a
		// provider could configure — and the boundary still holds them.
		resolver, err := authz.New(authz.Config{
			DefaultRole: authz.RoleNone,
			AdminEmails: []string{rootEmail},
			Bindings: append([]authz.Binding{
				{Claim: authz.ClaimEmail, Value: acmeAdminEmail, Role: authz.RoleAdmin},
				{Claim: authz.ClaimEmail, Value: boltEmail, Role: authz.RoleAdmin},
				{Claim: authz.ClaimEmail, Value: staffEmail, Role: authz.RoleMaintainer},
			}, extra...),
		})
		if err != nil {
			t.Fatal(err)
		}
		srv.Authz = resolver
	}
	// Set before the stores open: their change hooks read the server on
	// goroutines of their own.
	srv.RPS, srv.Burst = 100000, 100000
	srv.Log = &captureLogger{}
	for _, open := range []func() error{
		func() error { _, err := srv.OpenMemberStore(); return err },
		func() error { _, err := srv.OpenTeamStore(); return err },
		func() error { _, err := srv.OpenCustomerStore(); return err },
	} {
		if err := open(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(srv.closeMemberStore)
	t.Cleanup(srv.closeTeamStore)
	t.Cleanup(srv.closeCustomerStore)

	f := &customerFixture{srv: srv, ts: ts, idp: idp, clients: map[string]*http.Client{}}
	f.acmeProject = setupProjectDir(t, "acme's goal", nil)
	f.boltProject = setupProjectDir(t, "bolt's goal", nil)
	registerOwned(t, f.acmeProject, acmeAdminEmail)
	registerOwned(t, f.boltProject, boltEmail)

	store := srv.customerStore()
	var err error
	if f.acme, err = store.Create(customer.Customer{Slug: "acme", Name: "Acme"}, nil); err != nil {
		t.Fatal(err)
	}
	if f.bolt, err = store.Create(customer.Customer{Slug: "bolt", Name: "Bolt"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, m := range [][2]string{{"acme", acmeAdminEmail}, {"bolt", boltEmail}} {
		if _, _, err := store.PutMember(m[0], m[1], customer.RoleAdmin, "test", nil); err != nil {
			t.Fatal(err)
		}
	}

	db, err := srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	f.acmeExecutor, f.boltExecutor = "edge-acme", "edge-bolt"
	for _, id := range []string{f.acmeExecutor, f.boltExecutor, "edge-shared"} {
		if err := db.UpsertExecutor(statedb.ExecutorRow{ID: id, Name: id, Kind: "remote"}); err != nil {
			t.Fatal(err)
		}
	}
	f.acmePool, f.boltPool, f.sharedPool = "pool-acme", "pool-bolt", "pool-shared"
	for _, id := range []string{f.acmePool, f.boltPool, f.sharedPool} {
		if err := db.CreateExecutorPool(statedb.ExecutorPoolRow{ID: id, Name: id, MaxRunners: 1}); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []struct{ kind, id, who string }{
		{customer.ResourceProject, f.acmeProject, "acme"}, {customer.ResourceProject, f.boltProject, "bolt"},
		{customer.ResourceExecutor, f.acmeExecutor, "acme"}, {customer.ResourceExecutor, f.boltExecutor, "bolt"},
		{customer.ResourcePool, f.acmePool, "acme"}, {customer.ResourcePool, f.boltPool, "bolt"},
	} {
		if _, err := store.Assign(a.kind, a.id, a.who, "test", nil); err != nil {
			t.Fatalf("assign %s %s: %v", a.kind, a.id, err)
		}
	}
	// Acme's project leaks as far as shares can take it: with everyone, and
	// with bolt's person by name — written past the API, which refuses the
	// second. The boundary holds anyway.
	for _, key := range []string{"team:everyone", boltEmail} {
		if _, _, err := db.PutProjectMember(statedb.ProjectMemberRow{ProjectPath: f.acmeProject,
			IdentityKey: key, Role: string(authz.RoleAdmin), GrantedBy: "test"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.memberStore().Refresh(); err != nil {
		t.Fatal(err)
	}

	for _, who := range []string{acmeAdminEmail, boltEmail, staffEmail, rootEmail} {
		idp.email, idp.sub, idp.name, idp.groups = who, "sub-"+strings.Split(who, "@")[0], strings.Split(who, "@")[0], nil
		c := jarClient(t)
		login(t, c, ts)
		f.clients[who] = c
	}
	return f
}

// get sends method path as who and decodes the answer.
func (f *customerFixture) call(t *testing.T, who, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rdr io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = strings.NewReader(string(b))
	}
	req, err := http.NewRequest(method, f.ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.clients[who].Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if len(out) == 0 && len(raw) > 0 {
		out["_raw"] = string(raw)
	}
	return resp.StatusCode, out
}

// projectPaths is who's project list, by path.
func (f *customerFixture) projectPaths(t *testing.T, who string) []string {
	t.Helper()
	code, body := f.call(t, who, http.MethodGet, "/api/projects", nil)
	if code != http.StatusOK {
		t.Fatalf("%s: GET /api/projects = %d %v", who, code, body)
	}
	var out []string
	list, _ := body["projects"].([]any)
	for _, p := range list {
		if m, ok := p.(map[string]any); ok {
			out = append(out, fmt.Sprint(m["path"]))
		}
	}
	return out
}

func indexOf(list []string, want string) int {
	for i, v := range list {
		if v == want {
			return i
		}
	}
	return -1
}

// wildcardRE finds a pattern's path wildcards.
var wildcardRE = regexp.MustCompile(`\{([a-zA-Z_]+)(\.\.\.)?\}`)

// gateRequest is a request for rs as who would send it, with its wildcards set.
func (f *customerFixture) gateRequest(t *testing.T, who string, rs routeSpec, method string, values map[string]string, query string) *http.Request {
	t.Helper()
	_, path, _ := splitPattern(rs.Pattern)
	path = strings.TrimSuffix(path, "{$}")
	set := map[string]string{}
	path = wildcardRE.ReplaceAllStringFunc(path, func(m string) string {
		name := wildcardRE.FindStringSubmatch(m)[1]
		v, ok := values[name]
		if !ok {
			v = "1"
		}
		set[name] = v
		return url.PathEscape(v)
	})
	if query != "" {
		path += "?" + query
	}
	var body io.Reader = http.NoBody
	if !safeMethod(method) {
		body = strings.NewReader("{}")
	}
	req := httptest.NewRequest(method, f.ts.URL+path, body)
	req.Host = strings.TrimPrefix(f.ts.URL, "http://")
	req.Header.Set("Content-Type", "application/json")
	for name, v := range set {
		req.SetPathValue(name, v)
	}
	u, _ := url.Parse(f.ts.URL)
	for _, ck := range f.clients[who].Jar.Cookies(u) {
		req.AddCookie(ck)
	}
	return req
}

// throughGate runs rs's gate on req with a handler that only records that it
// ran, and returns the status and whether the handler was reached.
func (f *customerFixture) throughGate(rs routeSpec, req *http.Request) (int, bool) {
	reached := false
	rs.Handler = func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusTeapot)
	}
	rec := httptest.NewRecorder()
	f.srv.authzMiddleware(f.srv.gate(rs)).ServeHTTP(rec, req)
	return rec.Code, reached
}

func routesOfScope(srv *Server, scopes ...scopeKind) []routeSpec {
	var out []routeSpec
	for _, rs := range srv.routeTable() {
		for _, k := range scopes {
			if rs.Scope == k {
				out = append(out, rs)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pattern < out[j].Pattern })
	return out
}

// Every project route — ?project_idx, {idx} and the realtime streams — answers
// bolt's person with a 404 for acme's project, before its handler runs, on a
// hub with a role policy and on one without; acme's admin, the control, gets
// through to the handler.
func TestCustomerBoundaryHidesAnotherCustomersProjectOnEveryProjectRoute(t *testing.T) {
	for _, rbac := range []bool{true, false} {
		t.Run(fmt.Sprintf("rbac=%v", rbac), func(t *testing.T) {
			f := newCustomerFixture(t, rbac)
			hub := f.projectPaths(t, rootEmail)
			acmeIdx := indexOf(hub, f.acmeProject)
			if acmeIdx < 0 || indexOf(hub, f.boltProject) < 0 {
				t.Fatalf("the hub administrator's list %v lacks a customer's project", hub)
			}
			bolt := f.projectPaths(t, boltEmail)
			if indexOf(bolt, f.acmeProject) >= 0 || indexOf(bolt, f.srv.primaryProjectPath()) >= 0 {
				t.Fatalf("bolt's person sees %v: acme's project, or the operator's own", bolt)
			}
			if indexOf(bolt, f.boltProject) < 0 {
				t.Fatalf("bolt's person does not see bolt's project: %v", bolt)
			}
			acme := f.projectPaths(t, acmeAdminEmail)
			ownIdx := indexOf(acme, f.acmeProject)
			if ownIdx < 0 || indexOf(acme, f.boltProject) >= 0 {
				t.Fatalf("acme's admin sees %v", acme)
			}
			// The index acme's project has in the hub's list is beyond
			// bolt's, so it names nothing for bolt's person.
			if acmeIdx < len(bolt) {
				t.Fatalf("fixture: acme's index %d is inside bolt's list of %d", acmeIdx, len(bolt))
			}

			routes := routesOfScope(f.srv, scopeProject, scopeProjectIdx, scopeStream)
			if len(routes) < 100 {
				t.Fatalf("only %d project routes found", len(routes))
			}
			controls := 0
			for _, rs := range routes {
				if rs.permFor(http.MethodGet) == authz.PermPublic && len(rs.MethodPerms) == 0 {
					continue
				}
				for _, method := range rs.methods() {
					var attempts []*http.Request
					switch rs.Scope {
					case scopeProjectIdx:
						attempts = append(attempts,
							f.gateRequest(t, boltEmail, rs, method, map[string]string{"idx": fmt.Sprint(acmeIdx)}, ""))
					default:
						attempts = append(attempts,
							f.gateRequest(t, boltEmail, rs, method, nil, "project_idx="+fmt.Sprint(acmeIdx)),
							// No index at all falls back to the hub's own
							// project, which nobody inside a customer reaches.
							f.gateRequest(t, boltEmail, rs, method, nil, ""))
					}
					for _, req := range attempts {
						code, reached := f.throughGate(rs, req)
						if reached || code != http.StatusNotFound {
							t.Errorf("%s %s as bolt's person: status %d, handler reached %v — want a 404 before the handler",
								method, req.URL.RequestURI(), code, reached)
						}
					}
					// The control: acme's admin reaches acme's project.
					var own *http.Request
					if rs.Scope == scopeProjectIdx {
						own = f.gateRequest(t, acmeAdminEmail, rs, method, map[string]string{"idx": fmt.Sprint(ownIdx)}, "")
					} else {
						own = f.gateRequest(t, acmeAdminEmail, rs, method, nil, "project_idx="+fmt.Sprint(ownIdx))
					}
					if _, reached := f.throughGate(rs, own); reached {
						controls++
					}
				}
			}
			if controls < len(routes)/2 {
				t.Fatalf("acme's admin reached the handler on only %d of %d project routes: the 404s above prove nothing", controls, len(routes))
			}
		})
	}
}

// Every pool route answers bolt's person with a 404 for acme's pool and for
// the pool nobody owns, before its handler runs; acme's admin is answered 403
// on acme's own pool — there, but theirs is no hub-wide authority over the
// fleet — and the hub administrator reaches the handler.
func TestCustomerBoundaryHidesAnotherCustomersPoolOnEveryPoolRoute(t *testing.T) {
	f := newCustomerFixture(t, true)
	routes := routesOfScope(f.srv, scopePool)
	if len(routes) < 10 {
		t.Fatalf("only %d pool routes carry the pool scope", len(routes))
	}
	for _, rs := range f.srv.routeTable() {
		if strings.Contains(rs.Pattern, "/api/executor-pools/{id}") && rs.Scope != scopePool {
			t.Errorf("%s names a pool but is not scopePool", rs.Pattern)
		}
	}
	for _, rs := range routes {
		for _, method := range rs.methods() {
			for _, pool := range []string{f.acmePool, f.sharedPool} {
				req := f.gateRequest(t, boltEmail, rs, method, map[string]string{"id": pool, "cid": "c1"}, "")
				if code, reached := f.throughGate(rs, req); reached || code != http.StatusNotFound {
					t.Errorf("%s %s as bolt's person: status %d, handler reached %v — want 404", method, req.URL.Path, code, reached)
				}
			}
			own := f.gateRequest(t, acmeAdminEmail, rs, method, map[string]string{"id": f.acmePool, "cid": "c1"}, "")
			if code, reached := f.throughGate(rs, own); reached || code != http.StatusForbidden {
				t.Errorf("%s %s as acme's admin: status %d, handler reached %v — want 403", method, own.URL.Path, code, reached)
			}
			root := f.gateRequest(t, rootEmail, rs, method, map[string]string{"id": f.acmePool, "cid": "c1"}, "")
			if _, reached := f.throughGate(rs, root); !reached {
				t.Errorf("%s %s as the hub administrator: the handler was not reached", method, root.URL.Path)
			}
		}
	}
	// The list names no other customer's pool, and no pool nobody owns.
	code, body := f.call(t, rootEmail, http.MethodGet, "/api/executor-pools", nil)
	if code != http.StatusOK || len(body["pools"].([]any)) != 3 {
		t.Fatalf("hub administrator's pool list: %d %v", code, body)
	}
	listed := func(who string) []string {
		req := f.gateRequest(t, who, routeSpec{Pattern: "GET /api/executor-pools", Perm: authz.PermExecutorManage, Scope: scopeGlobal},
			http.MethodGet, nil, "")
		rec := httptest.NewRecorder()
		f.srv.authzMiddleware(http.HandlerFunc(f.srv.handleExecutorPoolsList)).ServeHTTP(rec, req)
		var out struct {
			Pools []struct {
				ID string `json:"id"`
			} `json:"pools"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		var ids []string
		for _, p := range out.Pools {
			ids = append(ids, p.ID)
		}
		return ids
	}
	if got := listed(boltEmail); len(got) != 1 || got[0] != f.boltPool {
		t.Errorf("bolt's person lists pools %v, want only %s", got, f.boltPool)
	}
}

// Every executor route answers bolt's person with a 404 for acme's executor.
func TestCustomerBoundaryHidesAnotherCustomersExecutorOnEveryExecutorRoute(t *testing.T) {
	f := newCustomerFixture(t, true)
	routes := routesOfScope(f.srv, scopeExecutor)
	if len(routes) < 10 {
		t.Fatalf("only %d executor routes", len(routes))
	}
	for _, rs := range routes {
		for _, method := range rs.methods() {
			for _, id := range []string{f.acmeExecutor, "edge-shared"} {
				req := f.gateRequest(t, boltEmail, rs, method, map[string]string{"id": id}, "")
				if code, reached := f.throughGate(rs, req); reached || code != http.StatusNotFound {
					t.Errorf("%s %s as bolt's person: status %d, handler reached %v — want 404", method, req.URL.Path, code, reached)
				}
			}
		}
	}
	code, body := f.call(t, boltEmail, http.MethodGet, "/api/executors", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/executors = %d %v", code, body)
	}
	for _, e := range body["executors"].([]any) {
		if id := fmt.Sprint(e.(map[string]any)["id"]); id != f.boltExecutor {
			t.Errorf("bolt's person lists executor %s", id)
		}
	}
}

// A person inside a customer administers nothing of the hub, whatever role a
// mapping gives them; the person in no customer reaches only what no customer
// owns; the hub administrator reaches everything.
func TestCustomerBoundaryCapsHubWideAuthority(t *testing.T) {
	f := newCustomerFixture(t, true)
	for _, c := range []struct {
		who, method, path string
		body              any
		want              int
	}{
		{boltEmail, http.MethodPost, "/api/customers", map[string]any{"slug": "evil"}, http.StatusForbidden},
		{boltEmail, http.MethodGet, "/api/audit", nil, http.StatusForbidden},
		{boltEmail, http.MethodGet, "/api/teams", nil, http.StatusForbidden},
		{boltEmail, http.MethodPost, "/api/customers/" + f.acme.ID + "/suspend", map[string]any{}, http.StatusForbidden},
		{staffEmail, http.MethodPost, "/api/customers", map[string]any{"slug": "evil"}, http.StatusForbidden},
		{rootEmail, http.MethodGet, "/api/customers", nil, http.StatusOK},
	} {
		if code, body := f.call(t, c.who, c.method, c.path, c.body); code != c.want {
			t.Errorf("%s %s as %s = %d %v, want %d", c.method, c.path, c.who, code, body, c.want)
		}
	}
	// The person in no customer sees the operator's own project and neither
	// customer's.
	staff := f.projectPaths(t, staffEmail)
	if indexOf(staff, f.acmeProject) >= 0 || indexOf(staff, f.boltProject) >= 0 || indexOf(staff, f.srv.primaryProjectPath()) < 0 {
		t.Fatalf("the person in no customer sees %v", staff)
	}
	// A customer's people read their own customer, and its admins its people.
	code, body := f.call(t, boltEmail, http.MethodGet, "/api/customers", nil)
	list, _ := body["customers"].([]any)
	if code != http.StatusOK || len(list) != 1 || list[0].(map[string]any)["slug"] != "bolt" || body["manage"] != false {
		t.Fatalf("bolt's admin reads customers: %d %v", code, body)
	}
	if code, _ := f.call(t, boltEmail, http.MethodGet, "/api/customers/acme", nil); code != http.StatusNotFound {
		t.Fatalf("bolt's admin reads acme: %d", code)
	}
}

// Shares and bindings never cross the boundary, through the API: a share of
// acme's project with bolt's team or bolt's person, a binding of acme's
// project to bolt's executor or pool, a grant of a personal secret to bolt's
// project.
func TestCustomerBoundaryRefusesPairingsAcrossCustomers(t *testing.T) {
	f := newCustomerFixture(t, true)
	db, err := f.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateTeam(statedb.TeamRow{Slug: "bolt-devs"}, nil); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := f.srv.customerStore().Assign(customer.ResourceTeam, "bolt-devs", "bolt", "test", nil); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.teamStore().Refresh(); err != nil {
		t.Fatal(err)
	}
	idx := indexOf(f.projectPaths(t, acmeAdminEmail), f.acmeProject)
	members := fmt.Sprintf("/api/projects/%d/members", idx)
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, members, map[string]any{"team": "bolt-devs", "role": "viewer"}); code != http.StatusNotFound {
		t.Errorf("acme's admin shares with bolt's team: %d %v, want 404", code, body)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, members, map[string]any{"identity": "carl@bolt.example", "role": "viewer"}); code == http.StatusCreated {
		t.Logf("a person not known to belong to any customer may be named: %v", body)
	}
	if _, _, err := f.srv.customerStore().PutMember("bolt", "carl@bolt.example", "", "test", nil); err != nil {
		t.Fatal(err)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, members, map[string]any{"identity": "dora@bolt.example", "role": "viewer"}); code != http.StatusCreated {
		t.Errorf("acme's admin shares with somebody in no customer: %d %v", code, body)
	}
	if _, _, err := f.srv.customerStore().PutMember("bolt", "erin@bolt.example", "", "test", nil); err != nil {
		t.Fatal(err)
	}
	if code, body := f.call(t, acmeAdminEmail, http.MethodPost, members, map[string]any{"identity": "erin@bolt.example", "role": "viewer"}); code != http.StatusConflict || body["code"] != "customer_boundary" {
		t.Errorf("acme's admin shares with bolt's person: %d %v, want 409 customer_boundary", code, body)
	}
	// The hub administrator cannot pair them either.
	rootIdx := indexOf(f.projectPaths(t, rootEmail), f.acmeProject)
	code, body := f.call(t, rootEmail, http.MethodPost, fmt.Sprintf("/api/projects/%d/members", rootIdx), map[string]any{"team": "bolt-devs", "role": "viewer"})
	if code != http.StatusConflict || body["code"] != "customer_boundary" {
		t.Errorf("the hub administrator shares acme's project with bolt's team: %d %v, want 409", code, body)
	}
	db, _ = f.srv.controlPlaneDB()
	defer db.Close()
	if err := db.BindProjectPool(f.acmeProject, f.boltPool, "root"); err == nil {
		t.Error("acme's project was bound to bolt's pool")
	}
	if err := db.BindProjectExecutor(f.acmeProject, f.boltExecutor, "root"); err == nil {
		t.Error("acme's project was bound to bolt's executor")
	}
}

// Suspending a customer refuses its projects' runs, shuts its people out of
// what it owns — their list, their streams — and resuming lets them back.
func TestSuspendingACustomerShutsItsPeopleOutAndRefusesRuns(t *testing.T) {
	f := newCustomerFixture(t, true)
	useControlPlaneDir(t, f.srv.WorkDir)
	if code, body := f.call(t, rootEmail, http.MethodPost, "/api/customers/acme/suspend", map[string]any{"reason": "invoice overdue"}); code != http.StatusOK || body["status"] != "suspended" {
		t.Fatalf("suspend: %d %v", code, body)
	}
	if got := f.projectPaths(t, acmeAdminEmail); indexOf(got, f.acmeProject) >= 0 {
		t.Fatalf("acme's admin still sees acme's project after the suspension: %v", got)
	}
	if err := checkCustomerAdmitsRun(f.acmeProject); err == nil || !strings.Contains(err.Error(), "suspended") {
		t.Fatalf("a dispatch of a suspended customer's project: %v", err)
	}
	if err := checkCustomerAdmitsRun(f.boltProject); err != nil {
		t.Fatalf("a dispatch of an active customer's project: %v", err)
	}
	rootIdx := indexOf(f.projectPaths(t, rootEmail), f.acmeProject)
	if code, body := f.call(t, rootEmail, http.MethodPost, fmt.Sprintf("/api/projects/%d/run", rootIdx), map[string]any{}); code != http.StatusConflict || body["code"] != "customer_suspended" {
		t.Fatalf("the hub administrator starts a suspended customer's run: %d %v, want 409 customer_suspended", code, body)
	}
	if code, _ := f.call(t, rootEmail, http.MethodPost, "/api/customers/acme/resume", map[string]any{"reason": "paid"}); code != http.StatusOK {
		t.Fatalf("resume: %d", code)
	}
	if got := f.projectPaths(t, acmeAdminEmail); indexOf(got, f.acmeProject) < 0 {
		t.Fatalf("acme's admin does not see acme's project after resuming: %v", got)
	}
	if code, body := f.call(t, rootEmail, http.MethodPost, "/api/customers/acme/close", map[string]any{"reason": "gone"}); code != http.StatusOK || body["status"] != "closed" {
		t.Fatalf("close: %d %v", code, body)
	}
	if code, _ := f.call(t, rootEmail, http.MethodPost, "/api/customers/acme/resume", map[string]any{}); code != http.StatusConflict {
		t.Fatalf("resume a closed customer: %d", code)
	}
}

// A hub with no customers behaves as it did: the boundary reports nothing,
// every list is what it was.
func TestNoCustomersNoBoundaryOverHTTP(t *testing.T) {
	t.Setenv(multiui.EnvRoot, t.TempDir())
	idp := newUIFakeIdP(t)
	srv, ts := newOIDCTestServer(t, idp, "", []string{rootEmail})
	if _, err := srv.OpenCustomerStore(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.closeCustomerStore)
	if srv.customersExist() || srv.identityTenancy(&oidcauth.Identity{Email: bobEmail, Sub: "sub-bob"}).Active {
		t.Fatal("a hub with no customers has a boundary")
	}
	project := setupProjectDir(t, "goal", nil)
	registerOwned(t, project, "")
	idp.email, idp.sub = bobEmail, "sub-bob"
	c := jarClient(t)
	login(t, c, ts)
	resp, err := c.Get(ts.URL + "/api/projects")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/projects = %d", resp.StatusCode)
	}
	var out struct {
		Projects []struct {
			Path string `json:"path"`
		} `json:"projects"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if len(out.Projects) < 2 {
		t.Fatalf("an unowned project and the hub's own: %+v", out.Projects)
	}
}

// A customer's people hold nothing of the organisation's credentials and
// administer nothing of the fleet, not even on their own customer's project
// and device: a shared GitHub App or Claude login granted to a project, or a
// device relabelled to match a label grant, would hand them the operator's.
func TestCustomerBoundaryWithholdsTheOrganisationsCredentialsAndTheFleet(t *testing.T) {
	f := newCustomerFixture(t, true)
	g := &grant{server: f.srv, subject: &authz.Subject{Email: acmeAdminEmail, Sub: "sub-ada"}}
	own := g.decide(f.srv.workDirScope(f.acmeProject))
	if !own.Allows(authz.PermProjectWrite) || !own.Allows(authz.PermRunStart) || !own.Allows(authz.PermExecutorManage) {
		t.Fatalf("acme's admin on acme's project: %v", own.Permissions())
	}
	for _, p := range []authz.Permission{authz.PermSecretGrant, authz.PermSecretRevoke, authz.PermSecretRequest} {
		if own.Allows(p) {
			t.Errorf("acme's admin holds %s on acme's project", p)
		}
	}
	device := g.decide(authz.Scope{Executor: f.acmeExecutor})
	if device.Allows(authz.PermExecutorManage) || !device.Allows(authz.PermExecutorRead) {
		t.Fatalf("acme's admin on acme's device: %v", device.Permissions())
	}
	if other := g.decide(authz.Scope{Executor: f.boltExecutor}); other.Source != authz.SourceCustomer || len(other.Permissions()) != 0 {
		t.Fatalf("acme's admin on bolt's device: %+v", other)
	}
	code, body := f.call(t, acmeAdminEmail, http.MethodPut, "/api/executors/"+f.acmeExecutor+"/labels",
		map[string]any{"labels": map[string]string{"env": "prod"}})
	if code != http.StatusForbidden {
		t.Fatalf("acme's admin relabels acme's device: %d %v, want 403", code, body)
	}
}

// A token nobody owns stands with what no customer owns: on a hub without a
// role policy anyone in no customer could have minted it.
func TestAnUnownedTokenStandsWithWhatNoCustomerOwns(t *testing.T) {
	f := newCustomerFixture(t, true)
	mgr, err := f.srv.tokenManager()
	if err != nil {
		t.Fatal(err)
	}
	m, err := mgr.Mint(apitoken.MintOptions{Name: "ci", Roles: []string{"admin"}, CreatedBy: "root",
		MintedUnder: apitoken.MintedUnderPolicy})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) (int, map[string]any) {
		var rdr io.Reader = http.NoBody
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = strings.NewReader(string(b))
		}
		req, _ := http.NewRequest(method, f.ts.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+m.Plaintext)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	code, body := do(http.MethodGet, "/api/projects", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/projects = %d %v", code, body)
	}
	var paths []string
	for _, p := range body["projects"].([]any) {
		paths = append(paths, fmt.Sprint(p.(map[string]any)["path"]))
	}
	if indexOf(paths, f.acmeProject) >= 0 || indexOf(paths, f.boltProject) >= 0 || indexOf(paths, f.srv.primaryProjectPath()) < 0 {
		t.Fatalf("an unowned admin token lists %v", paths)
	}
	if code, body := do(http.MethodPost, "/api/customers", map[string]any{"slug": "evil"}); code != http.StatusForbidden {
		t.Fatalf("an unowned admin token creates a customer: %d %v", code, body)
	}
}

// idExecutor is a stub executor under a chosen id.
type idExecutor struct {
	*stubExecutor
	id string
}

func (e *idExecutor) ID() string { return e.id }

// A customer's executor runs that customer's projects alone, however a
// dispatch got there — a binding, the registry default, a failover — and one
// nobody owns runs anybody's.
func TestADispatchNeverCrossesTheCustomerBoundary(t *testing.T) {
	f := newCustomerFixture(t, true)
	useControlPlaneDir(t, f.srv.WorkDir)
	on := func(id string) executor.Executor { return &idExecutor{stubExecutor: &stubExecutor{}, id: id} }
	for _, c := range []struct {
		project, executor string
		refused           bool
	}{
		{f.acmeProject, f.acmeExecutor, false},
		{f.acmeProject, "edge-shared", false},
		{f.acmeProject, f.boltExecutor, true},
		{f.acmeProject + "/.cloop/features/x", f.boltExecutor, true},
		{f.srv.primaryProjectPath(), f.acmeExecutor, true},
		{f.srv.primaryProjectPath(), "edge-shared", false},
		{f.boltProject, "pool:" + f.acmePool, true},
	} {
		err := checkCustomerExecutor(c.project, on(c.executor))
		var crossing *customerExecutorError
		if c.refused != errors.As(err, &crossing) {
			t.Errorf("dispatch of %s on %s: %v, refused want %v", c.project, c.executor, err, c.refused)
		}
	}
	// And a pool's queue treats the refusal as the run's, not its runner's.
	if !poolRunFault(&customerExecutorError{}) || !poolRunFault(&customerHoldError{}) {
		t.Fatal("a customer refusal would retire the runner it was handed")
	}
}

// Suspending a customer closes its people's open sockets into what it owns,
// the way a team change closes them: the store's change callback re-checks
// every live stream.
func TestSuspendingACustomerClosesItsPeoplesLiveSockets(t *testing.T) {
	f := newCustomerFixture(t, true)
	idx := indexOf(f.projectPaths(t, acmeAdminEmail), f.acmeProject)
	if idx < 0 {
		t.Fatal("acme's admin does not see acme's project")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	wsBase := "ws" + strings.TrimPrefix(f.ts.URL, "http")
	conn, _, err := websocket.Dial(ctx, wsBase+"/api/ws?project_idx="+itoa(idx), &websocket.DialOptions{HTTPClient: f.clients[acmeAdminEmail]})
	if err != nil {
		t.Fatalf("acme's admin opens the project's socket: %v", err)
	}
	defer conn.CloseNow()
	if !readUntil(ctx, t, conn, func(m wsMessage) bool { return m.Type == "task_update" }) {
		t.Fatal("the socket received no state")
	}
	waitMember(t, "acme's admin in the project's room", func() bool { return f.srv.roomSize(f.acmeProject) > 0 })

	if code, body := f.call(t, rootEmail, http.MethodPost, "/api/customers/acme/suspend", map[string]any{"reason": "unpaid"}); code != http.StatusOK {
		t.Fatalf("suspend: %d %v", code, body)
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
