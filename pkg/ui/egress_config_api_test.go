package ui

// A project's egress proxy configuration over REST and the WebSocket (Task
// 20542): who may read it, bind and unbind — the project's owner, a viewer
// member, a member of another project, an administrator — what each is told,
// that binding asks for a recent sign-in and unbinding does not, that every
// dashboard showing the project is pushed it rendered for its own viewer, and
// that no credential's value is in any answer or any push.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// egressSecretValues are the values minted in these tests: none of them, nor
// any long run of their letters and digits, may appear in anything the hub
// answers or pushes.
type egressSecretValues struct {
	mu   sync.Mutex
	list []string
}

func (v *egressSecretValues) add(vals ...string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.list = append(v.list, vals...)
}

// leaked returns the first value — or a 12-character run of a value's letters
// and digits — that text holds, or "".
func (v *egressSecretValues) leaked(text string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	core := regexp.MustCompile(`[A-Za-z0-9]{12,}`)
	for _, val := range v.list {
		if strings.Contains(text, val) {
			return val
		}
		for _, run := range core.FindAllString(val, -1) {
			for i := 0; i+12 <= len(run); i += 6 {
				if strings.Contains(text, run[i:i+12]) {
					return run[i : i+12]
				}
			}
		}
	}
	return ""
}

// egressFixture is the members fixture with the secret store keyed, carol as
// a viewer of alice's project, and a second project carol owns where bob is a
// maintainer: a member of another project.
type egressFixture struct {
	*memberFixture
	other  string
	values *egressSecretValues
	// bodies is every answer the hub gave in these tests, for the leak scan.
	bodies []string
}

func newEgressFixture(t *testing.T) *egressFixture {
	t.Helper()
	t.Setenv("CLOOP_SECRET_KEY", "egress-config-test-passphrase")
	f := newMemberFixture(t, true)
	other := setupProjectDir(t, "carol's goal", nil)
	registerOwned(t, other, carolEmail)
	ef := &egressFixture{memberFixture: f, other: other, values: &egressSecretValues{}}
	if code, body := ef.do(t, f.alice, http.MethodPost, f.membersURL(t, f.alice),
		map[string]any{"identity": carolEmail, "role": "viewer"}); code != http.StatusCreated {
		t.Fatalf("make carol a viewer: %d %v", code, body)
	}
	otherMembers := "/api/projects/" + itoa(f.idx(t, f.carol, other)) + "/members"
	if code, body := ef.do(t, f.carol, http.MethodPost, otherMembers,
		map[string]any{"identity": bobEmail, "role": "maintainer"}); code != http.StatusCreated {
		t.Fatalf("make bob a maintainer of carol's project: %d %v", code, body)
	}
	return ef
}

// do is call, keeping the answer for the leak scan.
func (f *egressFixture) do(t *testing.T, c *http.Client, method, path string, body any) (int, map[string]any) {
	t.Helper()
	code, out := f.call(t, c, method, path, body)
	raw, _ := json.Marshal(out)
	f.bodies = append(f.bodies, string(raw))
	return code, out
}

// mint stores a proxy-only credential through the API.
func (f *egressFixture) mint(t *testing.T, c *http.Client, name string, personal bool, doc map[string]any, values ...string) string {
	t.Helper()
	f.values.add(values...)
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	code, body := f.do(t, c, http.MethodPost, "/api/secrets", map[string]any{
		"name": name, "kind": "egress_credential", "payload": string(payload), "personal": personal,
	})
	if code != http.StatusOK {
		t.Fatalf("mint %s: %d %v", name, code, body)
	}
	id, _ := body["id"].(string)
	if id == "" {
		t.Fatalf("mint %s answered no id: %v", name, body)
	}
	return id
}

func (f *egressFixture) egressURL(t *testing.T, c *http.Client, project string) string {
	t.Helper()
	i := f.idx(t, c, project)
	if i < 0 {
		t.Fatalf("%s is not in the caller's list", project)
	}
	return "/api/projects/" + itoa(i) + "/egress"
}

// sshCredential is an ssh_private_key document for git.example.com, with the
// values it holds.
func sshCredential(t *testing.T) (map[string]any, []string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(block))
	hostPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hk, err := ssh.NewPublicKey(hostPub)
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{"scheme": "ssh_private_key", "ssh_private_key": map[string]any{
		"username": "git", "private_key": keyPEM,
		"known_hosts": "git.example.com " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hk))),
	}}
	var vals []string
	for _, line := range strings.Split(keyPEM, "\n") {
		if len(line) > 40 && !strings.HasPrefix(line, "-----") {
			vals = append(vals, line)
		}
	}
	return doc, vals
}

// egressFeed is the project_egress frames one dashboard socket receives, raw.
type egressFeed struct {
	what   string
	frames chan []byte
	mu     sync.Mutex
	all    []string
}

func openEgressWS(t *testing.T, srv *Server, base string, c *http.Client, idx int, room, what string) *egressFeed {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	before := srv.roomSize(room)
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(base, "http")+"/api/ws?project_idx="+itoa(idx),
		&websocket.DialOptions{HTTPClient: c})
	if err != nil {
		t.Fatalf("%s: dial: %v", what, err)
	}
	conn.SetReadLimit(8 << 20)
	t.Cleanup(func() { _ = conn.CloseNow() })
	feed := &egressFeed{what: what, frames: make(chan []byte, 64)}
	go func() {
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				return
			}
			feed.mu.Lock()
			feed.all = append(feed.all, string(raw))
			feed.mu.Unlock()
			var msg wsMessage
			if json.Unmarshal(raw, &msg) != nil || msg.Type != "project_egress" {
				continue
			}
			select {
			case feed.frames <- msg.Data:
			default:
			}
		}
	}()
	waitCluster(t, what+" to join its project's room", func() bool { return srv.roomSize(room) > before })
	return feed
}

// until returns the first configuration pushed that pred accepts.
func (f *egressFeed) until(t *testing.T, what string, pred func(egressConfigView) bool) egressConfigView {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case raw := <-f.frames:
			var v egressConfigView
			if json.Unmarshal(raw, &v) == nil && pred(v) {
				return v
			}
		case <-deadline:
			t.Fatalf("%s was not pushed %s", f.what, what)
			return egressConfigView{}
		}
	}
}

// everything is every frame the socket received.
func (f *egressFeed) everything() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.all, "\n")
}

func egressJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func decodeEgress(t *testing.T, body map[string]any) egressConfigView {
	t.Helper()
	raw, _ := json.Marshal(body)
	var v egressConfigView
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

func TestEgressConfig_RoutesAreClassified(t *testing.T) {
	want := map[string]struct {
		perm  authz.Permission
		sudo  sudoRule
		scope scopeKind
	}{
		"GET /api/projects/{idx}/egress":                  {authz.PermProjectRead, sudoNone, scopeProjectIdx},
		"POST /api/projects/{idx}/egress/bindings":        {authz.PermSecretOwn, sudoWrites, scopeProjectIdx},
		"DELETE /api/projects/{idx}/egress/bindings/{id}": {authz.PermSecretOwn, sudoNone, scopeProjectIdx},
		"POST /api/egress/ssh-host-keys":                  {authz.PermSecretOwn, sudoNone, scopeGlobal},
	}
	seen := 0
	for _, rs := range (&Server{WorkDir: t.TempDir()}).routeTable() {
		if !strings.Contains(rs.Pattern, "/egress") {
			continue
		}
		w, ok := want[rs.Pattern]
		if !ok {
			continue
		}
		seen++
		if rs.Perm != w.perm || rs.Sudo != w.sudo || rs.Scope != w.scope || len(rs.MethodPerms) > 0 {
			t.Errorf("%s: perm %s sudo %v scope %v, want %s %v %v", rs.Pattern, rs.Perm, rs.Sudo, rs.Scope, w.perm, w.sudo, w.scope)
		}
	}
	if seen != len(want) {
		t.Errorf("found %d of the %d egress configuration routes", seen, len(want))
	}
}

// TestEgressConfig_WhoMayReadBindAndUnbind walks the access rules with the
// project's owner, a viewer member, a member of another project and the hub's
// administrator, and checks what each is shown.
func TestEgressConfig_WhoMayReadBindAndUnbind(t *testing.T) {
	f := newEgressFixture(t)
	aliceID := f.mint(t, f.alice, "alice-api", true,
		map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "zzALICEtoken0123456789abcdef"}},
		"zzALICEtoken0123456789abcdef")
	sharedID := f.mint(t, f.root, "shared-basic", false,
		map[string]any{"scheme": "basic", "basic": map[string]any{"username": "svc", "password": "zzSHAREDpass9876543210xyz"}},
		"zzSHAREDpass9876543210xyz")
	sshDoc, sshVals := sshCredential(t)
	sshID := f.mint(t, f.alice, "alice-git", true, sshDoc, sshVals...)

	aliceURL := f.egressURL(t, f.alice, f.project)
	bind := func(c *http.Client, url, secret string, dests ...any) (int, map[string]any) {
		t.Helper()
		return f.do(t, c, http.MethodPost, url+"/bindings", map[string]any{"secret": secret, "destinations": dests})
	}

	// alice binds her own credentials to her project.
	code, body := bind(f.alice, aliceURL, "alice-api",
		map[string]any{"url": "https://api.example.com/v1", "methods": []string{"GET", "POST"}})
	if code != http.StatusOK {
		t.Fatalf("alice binds her bearer: %d %v", code, body)
	}
	bound, _ := body["binding"].(map[string]any)
	bindingID, _ := bound["id"].(string)
	if !strings.HasPrefix(bindingID, "ibd_") || bound["secret_name"] != "alice-api" {
		t.Fatalf("bind answered %v", body)
	}
	if code, body := bind(f.alice, aliceURL, sshID, map[string]any{"url": "ssh://git.example.com"}); code != http.StatusOK {
		t.Fatalf("alice binds her SSH key: %d %v", code, body)
	}
	// The same destination twice is a conflict; a host the SSH pin does not
	// cover is refused; a loopback destination is refused.
	if code, body := bind(f.alice, aliceURL, sharedID, map[string]any{"url": "https://api.example.com/v1/x"}); code != http.StatusConflict {
		t.Errorf("an overlapping binding: %d %v, want 409", code, body)
	}
	if code, body := bind(f.alice, aliceURL, "alice-api", map[string]any{"url": "https://127.0.0.1"}); code != http.StatusBadRequest {
		t.Errorf("a loopback destination: %d %v, want 400", code, body)
	}

	// alice sees her bindings with their names, and the controls.
	code, body = f.do(t, f.alice, http.MethodGet, aliceURL, nil)
	if code != http.StatusOK {
		t.Fatalf("alice reads the configuration: %d %v", code, body)
	}
	v := decodeEgress(t, body)
	if len(v.Bindings) != 2 || v.Bindings[0].SecretName != "alice-api" || !v.Bindings[0].Mine || !v.Bindings[0].CanUnbind {
		t.Fatalf("alice's view: %+v", v.Bindings)
	}
	if d := v.Bindings[0].Destinations; len(d) != 1 || d[0].Host != "api.example.com" || d[0].PathPrefix != "/v1" ||
		len(d[0].Methods) != 2 || !d[0].Reach.OK {
		t.Errorf("alice's destination: %+v", d)
	}
	if len(v.SSHRelay) != 1 || v.SSHRelay[0].Host != "git.example.com" || v.SSHRelay[0].Pin != "known_hosts" {
		t.Errorf("the SSH relay's hosts: %+v", v.SSHRelay)
	}
	if !v.CanBind || len(v.Bindable) < 2 {
		t.Errorf("alice may bind %v: %+v", v.CanBind, v.Bindable)
	}
	if len(v.CA.Hosts) != 1 || v.CA.Hosts[0] != "api.example.com" {
		t.Errorf("the CA's hosts: %+v", v.CA)
	}
	// With no egress proxy in this process a run of the project is refused,
	// and the view says why. The proxy is process-wide, and another test may
	// have left one listening.
	if activeEgressProxy() == nil &&
		(v.Mode != egressModeRefused || len(v.Blockers) == 0 || !strings.Contains(v.Blockers[0], "executors.egress")) {
		t.Errorf("mode %s %v", v.Mode, v.Blockers)
	}

	// carol, a viewer, sees the configuration without the credentials'
	// names, and may change nothing.
	carolURL := f.egressURL(t, f.carol, f.project)
	code, body = f.do(t, f.carol, http.MethodGet, carolURL, nil)
	if code != http.StatusOK {
		t.Fatalf("carol reads the configuration: %d %v", code, body)
	}
	cv := decodeEgress(t, body)
	if len(cv.Bindings) != 2 || cv.Bindings[0].SecretName != "" || cv.Bindings[0].SecretID != "" ||
		!cv.Bindings[0].NameHidden || cv.Bindings[0].CanUnbind || cv.CanBind || len(cv.Bindable) != 0 {
		t.Errorf("carol's view: %+v", cv)
	}
	if strings.Contains(egressJSON(body), "alice-api") {
		t.Errorf("carol was told the credential's name: %v", body)
	}
	if code, body := bind(f.carol, carolURL, "shared-basic", map[string]any{"url": "https://other.example.com"}); code != http.StatusForbidden {
		t.Errorf("carol binds: %d %v, want 403", code, body)
	}
	if code, body := f.do(t, f.carol, http.MethodDelete, carolURL+"/bindings/"+bindingID, nil); code != http.StatusForbidden {
		t.Errorf("carol unbinds: %d %v, want 403", code, body)
	}

	// bob, a maintainer of carol's project and nothing of alice's, cannot
	// address alice's project, and ending alice's binding through his own
	// project's route finds nothing there.
	if f.idx(t, f.bob, f.project) >= 0 {
		t.Fatalf("bob can see alice's project")
	}
	bobURL := f.egressURL(t, f.bob, f.other)
	if code, body := f.do(t, f.bob, http.MethodDelete, bobURL+"/bindings/"+bindingID, nil); code != http.StatusNotFound {
		t.Errorf("bob ends alice's binding through his project: %d %v, want 404", code, body)
	}
	// He may not spend alice's personal credential, even on his own project.
	if code, body := bind(f.bob, bobURL, aliceID, map[string]any{"url": "https://other.example.com"}); code != http.StatusNotFound && code != http.StatusForbidden {
		t.Errorf("bob binds alice's credential: %d %v, want 403 or 404", code, body)
	}
	// Nor the organisation's shared one: a role on one project alone does
	// not hand those to it, as it grants none of them either.
	if code, body := bind(f.bob, bobURL, "shared-basic", map[string]any{"url": "https://other.example.com"}); code != http.StatusForbidden {
		t.Errorf("bob binds the shared credential to his project: %d %v, want 403", code, body)
	}
	// The administrator binds it there. bob sees the binding without its
	// name, and may take it out of the project he maintains.
	rootOther := f.egressURL(t, f.root, f.other)
	code, body = bind(f.root, rootOther, "shared-basic", map[string]any{"url": "https://other.example.com"})
	if code != http.StatusOK {
		t.Fatalf("root binds the shared credential to carol's project: %d %v", code, body)
	}
	sharedBinding, _ := body["binding"].(map[string]any)["id"].(string)
	_, body = f.do(t, f.bob, http.MethodGet, bobURL, nil)
	if bv := decodeEgress(t, body); len(bv.Bindings) != 1 || bv.Bindings[0].SecretName != "" || !bv.Bindings[0].NameHidden ||
		!bv.Bindings[0].CanUnbind || len(bv.Bindable) != 0 {
		// He may bind credentials of his own (he has none), never the
		// organisation's.
		t.Errorf("bob's project: %+v", bv)
	}
	_, body = f.do(t, f.alice, http.MethodGet, aliceURL, nil)
	if av := decodeEgress(t, body); len(av.Bindings) != 2 {
		t.Errorf("a binding of carol's project reached alice's: %+v", av.Bindings)
	}
	if code, body := f.do(t, f.bob, http.MethodDelete, bobURL+"/bindings/"+sharedBinding, nil); code != http.StatusOK {
		t.Errorf("bob takes the shared credential out of his project: %d %v", code, body)
	}

	// The administrator sees every name, and may end any binding.
	rootURL := f.egressURL(t, f.root, f.project)
	_, body = f.do(t, f.root, http.MethodGet, rootURL, nil)
	if rv := decodeEgress(t, body); len(rv.Bindings) != 2 || rv.Bindings[0].SecretName != "alice-api" || !rv.Bindings[0].CanUnbind {
		t.Errorf("root's view: %+v", rv.Bindings)
	}

	// alice ends her binding; the trail has the bind and the unbind.
	if code, body := f.do(t, f.alice, http.MethodDelete, aliceURL+"/bindings/"+bindingID, nil); code != http.StatusOK {
		t.Fatalf("alice unbinds: %d %v", code, body)
	}
	_, body = f.do(t, f.alice, http.MethodGet, aliceURL, nil)
	if av := decodeEgress(t, body); len(av.Bindings) != 1 || av.Bindings[0].SecretName != "alice-git" {
		t.Errorf("after the unbind: %+v", av.Bindings)
	}
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for action, want := range map[secretbroker.Action]int{
		secretbroker.ActionEgressCredentialBind: 3, secretbroker.ActionEgressCredentialUnbind: 2,
	} {
		evs, _, err := db.ListAuditEvents(statedb.AuditFilter{EventType: string(action), Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		allowed := 0
		for _, ev := range evs {
			if strings.Contains(ev.Payload, `"decision":"allow"`) {
				allowed++
			}
		}
		if allowed != want {
			t.Errorf("%s allow rows = %d, want %d", action, allowed, want)
		}
	}

	// The secrets list shows each proxy-only credential's fingerprint and
	// when its value last changed, never the value.
	code, body = f.do(t, f.alice, http.MethodGet, "/api/secrets", nil)
	if code != http.StatusOK {
		t.Fatalf("list secrets: %d %v", code, body)
	}
	list, _ := body["secrets"].([]any)
	var found int
	for _, item := range list {
		m, _ := item.(map[string]any)
		if m["kind"] != "egress_credential" {
			continue
		}
		found++
		if fp, _ := m["fingerprint"].(string); !strings.HasPrefix(fp, "sha256:") {
			t.Errorf("%v has no fingerprint", m["name"])
		}
		if at, _ := m["changed_at"].(string); at == "" {
			t.Errorf("%v has no changed_at", m["name"])
		}
	}
	if found < 2 {
		t.Errorf("alice lists %d proxy-only credentials: %v", found, list)
	}

	for _, b := range f.bodies {
		if leak := f.values.leaked(b); leak != "" {
			t.Fatalf("an answer carried a credential value (%q): %s", leak, b)
		}
	}
}

// TestEgressConfig_BindingAsksForARecentSignIn: binding asks, ending a
// binding and reading do not.
func TestEgressConfig_BindingAsksForARecentSignIn(t *testing.T) {
	f := newEgressFixture(t)
	f.mint(t, f.alice, "alice-api", true,
		map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "zzSTALEtoken0123456789abcdef"}},
		"zzSTALEtoken0123456789abcdef")
	url := f.egressURL(t, f.alice, f.project)
	code, body := f.do(t, f.alice, http.MethodPost, url+"/bindings",
		map[string]any{"secret": "alice-api", "destinations": []any{map[string]any{"url": "https://api.example.com"}}})
	if code != http.StatusOK {
		t.Fatalf("bind: %d %v", code, body)
	}
	id, _ := body["binding"].(map[string]any)["id"].(string)

	f.idp.email, f.idp.sub = aliceEmail, "sub-alice"
	f.idp.setSignedInAt(time.Now().Add(-3 * time.Hour))
	stale := jarClient(t)
	login(t, stale, f.ts)
	f.idp.setSignedInAt(time.Time{})
	if code, body := f.do(t, stale, http.MethodGet, url, nil); code != http.StatusOK {
		t.Fatalf("a stale session reads: %d %v", code, body)
	}
	code, body = f.do(t, stale, http.MethodPost, url+"/bindings",
		map[string]any{"secret": "alice-api", "destinations": []any{map[string]any{"url": "https://other.example.com"}}})
	if e, _ := body["error"].(map[string]any); code != http.StatusUnauthorized || e["code"] != "REAUTH_REQUIRED" {
		t.Errorf("a stale session binds: %d %v, want 401 REAUTH_REQUIRED", code, body)
	}
	if code, body := f.do(t, stale, http.MethodDelete, url+"/bindings/"+id, nil); code != http.StatusOK {
		t.Errorf("a stale session unbinds: %d %v, want 200", code, body)
	}
}

// TestEgressConfig_PushedToEachDashboardForItsViewer: a binding made through
// the API reaches every dashboard showing the project, each rendered for its
// viewer — the owner sees the credential's name, a viewer does not — and no
// frame carries a value.
func TestEgressConfig_PushedToEachDashboardForItsViewer(t *testing.T) {
	f := newEgressFixture(t)
	f.mint(t, f.alice, "alice-api", true,
		map[string]any{"scheme": "header", "header": map[string]any{"headers": []any{
			map[string]any{"name": "X-Api-Key", "value": "zzHEADERvalue0123456789abc"}}}},
		"zzHEADERvalue0123456789abc")
	aliceFeed := openEgressWS(t, f.srv, f.ts.URL, f.alice, f.idx(t, f.alice, f.project), f.project, "alice's dashboard")
	carolFeed := openEgressWS(t, f.srv, f.ts.URL, f.carol, f.idx(t, f.carol, f.project), f.project, "carol's dashboard")
	bobFeed := openEgressWS(t, f.srv, f.ts.URL, f.bob, f.idx(t, f.bob, f.other), f.other, "bob's dashboard of his project")

	url := f.egressURL(t, f.alice, f.project)
	code, body := f.do(t, f.alice, http.MethodPost, url+"/bindings",
		map[string]any{"secret": "alice-api", "destinations": []any{map[string]any{"url": "https://api.example.com"}}})
	if code != http.StatusOK {
		t.Fatalf("bind: %d %v", code, body)
	}
	av := aliceFeed.until(t, "the binding, named", func(v egressConfigView) bool {
		return len(v.Bindings) == 1 && v.Bindings[0].SecretName == "alice-api"
	})
	if av.Path != f.project || !av.Bindings[0].Mine {
		t.Errorf("alice's push: %+v", av)
	}
	cv := carolFeed.until(t, "the binding", func(v egressConfigView) bool { return len(v.Bindings) == 1 })
	if cv.Bindings[0].SecretName != "" || !cv.Bindings[0].NameHidden || cv.CanBind {
		t.Errorf("carol's push: %+v", cv)
	}
	// bob's dashboard shows another project: nothing of alice's reaches it.
	time.Sleep(egressPushSpacing + 200*time.Millisecond)
	if strings.Contains(bobFeed.everything(), "api.example.com") {
		t.Errorf("bob's dashboard of another project was pushed alice's configuration")
	}
	if strings.Contains(carolFeed.everything(), "alice-api") {
		t.Errorf("carol's dashboard was pushed the credential's name")
	}
	for _, feed := range []*egressFeed{aliceFeed, carolFeed, bobFeed} {
		if leak := f.values.leaked(feed.everything()); leak != "" {
			t.Fatalf("%s was pushed a credential value (%q)", feed.what, leak)
		}
	}
}

// TestEgressConfig_ActivityIsPushedAndHidesNames: what the egress proxy
// records for a project's runs — a credential presented, a credential
// refused, a request refused — reaches its dashboards as it is written, and a
// viewer who may not know which credential it was is told neither its name
// nor a reason that would quote it.
func TestEgressConfig_ActivityIsPushedAndHidesNames(t *testing.T) {
	f := newEgressFixture(t)
	secretID := f.mint(t, f.alice, "alice-api", true,
		map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "zzACTtoken0123456789abcdef"}},
		"zzACTtoken0123456789abcdef")
	url := f.egressURL(t, f.alice, f.project)
	code, body := f.do(t, f.alice, http.MethodPost, url+"/bindings",
		map[string]any{"secret": "alice-api", "destinations": []any{map[string]any{"url": "https://api.example.com"}}})
	if code != http.StatusOK {
		t.Fatalf("bind: %d %v", code, body)
	}
	bindingID, _ := body["binding"].(map[string]any)["id"].(string)
	aliceFeed := openEgressWS(t, f.srv, f.ts.URL, f.alice, f.idx(t, f.alice, f.project), f.project, "alice's dashboard")
	carolFeed := openEgressWS(t, f.srv, f.ts.URL, f.carol, f.idx(t, f.carol, f.project), f.project, "carol's dashboard")

	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	project := secretbroker.NormalizeProjectID(f.project)
	auditor := egressPushAuditor(secretstore.NewAuditor(db))
	auditor.Audit(secretbroker.Event{Action: secretbroker.ActionEgressCredentialUse, Decision: secretbroker.DecisionAllow,
		Actor: "egress-proxy", ProjectID: project, RunID: "run-1", BindingID: bindingID, SecretID: secretID,
		SecretName: "alice-api", Host: "api.example.com", Port: 443, Constraints: "https://api.example.com:443",
		Reason: "presented bearer"})
	auditor.Audit(secretbroker.Event{Action: secretbroker.ActionEgressCredentialRefuse, Decision: secretbroker.DecisionDeny,
		Actor: "egress-proxy", ProjectID: project, RunID: "run-1", BindingID: bindingID, SecretID: secretID,
		SecretName: "alice-api", Host: "api.example.com", Port: 443, Reason: "alice-api holds a bearer credential, which is not presented here"})
	auditor.Audit(secretbroker.Event{Action: secretbroker.ActionEgressConnect, Decision: secretbroker.DecisionDeny,
		Actor: "egress-proxy", ProjectID: project, RunID: "run-1", Host: "elsewhere.example.net", Port: 443,
		Reason: "no grant names elsewhere.example.net"})
	// Another project's row is not this project's activity.
	auditor.Audit(secretbroker.Event{Action: secretbroker.ActionEgressConnect, Decision: secretbroker.DecisionDeny,
		Actor: "egress-proxy", ProjectID: secretbroker.NormalizeProjectID(f.other), Host: "other.example.net", Port: 443})

	kinds := func(v egressConfigView) string {
		var k []string
		for _, a := range v.Activity {
			k = append(k, a.Kind)
		}
		return strings.Join(k, ",")
	}
	av := aliceFeed.until(t, "the three rows", func(v egressConfigView) bool { return len(v.Activity) == 3 })
	if kinds(av) != "proxy_refused,refused,injected" {
		t.Errorf("alice's rows, newest first: %s", kinds(av))
	}
	for _, a := range av.Activity {
		if a.Kind != "proxy_refused" && (a.SecretName != "alice-api" || a.Reason == "") {
			t.Errorf("alice's row %+v", a)
		}
		if a.Host == "other.example.net" {
			t.Errorf("another project's row reached alice: %+v", a)
		}
	}
	cv := carolFeed.until(t, "the three rows", func(v egressConfigView) bool { return len(v.Activity) == 3 })
	for _, a := range cv.Activity {
		switch a.Kind {
		case "proxy_refused":
			if a.Reason == "" {
				t.Errorf("carol lost the proxy's reason: %+v", a)
			}
		default:
			if a.SecretName != "" || !a.NameHidden || a.Reason != "" {
				t.Errorf("carol's row %+v names what she may not see", a)
			}
		}
	}
	if strings.Contains(carolFeed.everything(), "alice-api") {
		t.Errorf("carol's dashboard was pushed the credential's name")
	}
}

// TestEgressConfig_TaskNetworkHidesNames: a task's Network section lists its
// run's proxy refusals to every reader of the project; a refusal that quotes
// a credential the reader may not see loses its reason there too, while one
// that names no credential keeps it.
func TestEgressConfig_TaskNetworkHidesNames(t *testing.T) {
	f := newEgressFixture(t)
	f.mint(t, f.alice, "alice-api", true,
		map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "zzNETtoken0123456789abcdef"}},
		"zzNETtoken0123456789abcdef")
	ps, err := state.Load(f.project)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(-time.Minute)
	ps.PMMode = true
	ps.Plan = &pm.Plan{Goal: "alice's goal", Tasks: []*pm.Task{
		{ID: 1, Title: "call the vendor", Status: pm.TaskInProgress, RunID: "run-net", StartedAt: &started},
	}}
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}

	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	project := secretbroker.NormalizeProjectID(f.project)
	auditor := secretstore.NewAuditor(db)
	auditor.Audit(secretbroker.Event{Action: secretbroker.ActionEgressRequest, Decision: secretbroker.DecisionDeny,
		Actor: "egress-proxy", ProjectID: project, RunID: "run-net", Host: "api.example.com", Port: 443,
		Reason: "credential refused: alice-api holds no digest credential"})
	auditor.Audit(secretbroker.Event{Action: secretbroker.ActionEgressConnect, Decision: secretbroker.DecisionDeny,
		Actor: "egress-proxy", ProjectID: project, RunID: "run-net", Host: "elsewhere.example.net", Port: 443,
		Reason: "no grant names elsewhere.example.net"})
	db.Close()

	network := func(c *http.Client, who string) (string, map[string]string) {
		t.Helper()
		code, body := f.do(t, c, http.MethodGet, "/api/tasks/1/network?project_idx="+itoa(f.idx(t, c, f.project)), nil)
		if code != http.StatusOK {
			t.Fatalf("%s's network section: %d %v", who, code, body)
		}
		raw, _ := json.Marshal(body)
		reasons := map[string]string{}
		rows, _ := body["egress"].([]any)
		for _, row := range rows {
			m, _ := row.(map[string]any)
			host, _ := m["host"].(string)
			reason, _ := m["reason"].(string)
			reasons[host] = reason
		}
		if len(reasons) != 2 {
			t.Fatalf("%s's network section lists %d proxy refusals, want 2: %s", who, len(reasons), raw)
		}
		return string(raw), reasons
	}
	_, alice := network(f.alice, "alice")
	if !strings.Contains(alice["api.example.com"], "alice-api") {
		t.Errorf("alice, whose credential it is, lost the reason: %q", alice["api.example.com"])
	}
	carolRaw, carol := network(f.carol, "carol")
	if strings.Contains(carolRaw, "alice-api") || carol["api.example.com"] != "" {
		t.Errorf("carol was told the name of a credential she may not see: %s", carolRaw)
	}
	if carol["elsewhere.example.net"] != "no grant names elsewhere.example.net" {
		t.Errorf("carol lost a reason that names no credential: %q", carol["elsewhere.example.net"])
	}
}

// TestEgressConfig_ShowsBindingsWithoutTheKey: listing and ending bindings
// open no payload, so a hub without its sealing key at hand can still do both.
func TestEgressConfig_ShowsBindingsWithoutTheKey(t *testing.T) {
	f := newEgressFixture(t)
	f.mint(t, f.alice, "alice-api", true,
		map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "zzNOKEYtoken0123456789abc"}},
		"zzNOKEYtoken0123456789abc")
	url := f.egressURL(t, f.alice, f.project)
	if code, body := f.do(t, f.alice, http.MethodPost, url+"/bindings", map[string]any{"secret": "alice-api",
		"destinations": []any{map[string]any{"url": "https://api.example.com"}}}); code != http.StatusOK {
		t.Fatalf("bind: %d %v", code, body)
	}
	// A hub whose sealing key is not at hand still shows and ends bindings:
	// neither opens a payload.
	t.Setenv("CLOOP_SECRET_KEY", "")
	code, body := f.do(t, f.alice, http.MethodGet, url, nil)
	v := decodeEgress(t, body)
	if code != http.StatusOK || len(v.Bindings) != 1 || v.Bindings[0].SecretName != "alice-api" {
		t.Fatalf("without the key: %d %+v", code, v.Bindings)
	}
	if code, body := f.do(t, f.alice, http.MethodDelete, url+"/bindings/"+v.Bindings[0].ID, nil); code != http.StatusOK {
		t.Errorf("unbind without the key: %d %v", code, body)
	}
}

// TestEgressConfig_ReviewFixes holds what an adversarial review of the routes
// found: plain-HTTP destinations bind when marked cleartext; a bind names the
// project it means; a refusal quoting a credential a viewer may not see loses
// its reason; the project's egress grant is shown to who may read grants; and
// a hidden secret is not named back by its id.
func TestEgressConfig_ReviewFixes(t *testing.T) {
	f := newEgressFixture(t)
	f.mint(t, f.alice, "alice-plain", true,
		map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "zzPLAINtoken0123456789abc"}},
		"zzPLAINtoken0123456789abc")
	url := f.egressURL(t, f.alice, f.project)
	bind := func(body map[string]any) (int, map[string]any) {
		t.Helper()
		return f.do(t, f.alice, http.MethodPost, url+"/bindings", body)
	}

	// http:// needs cleartext, and binds with it, on port 80 by default.
	if code, body := bind(map[string]any{"secret": "alice-plain",
		"destinations": []any{map[string]any{"url": "http://legacy.example.com/api"}}}); code != http.StatusBadRequest {
		t.Errorf("http without cleartext: %d %v", code, body)
	}
	// The path guards the index.
	if code, body := bind(map[string]any{"secret": "alice-plain", "path": f.other,
		"destinations": []any{map[string]any{"url": "http://legacy.example.com/api", "cleartext": true}}}); code != http.StatusConflict {
		t.Errorf("a bind naming another project's path: %d %v, want 409", code, body)
	}
	code, body := bind(map[string]any{"secret": "alice-plain", "path": f.project,
		"destinations": []any{map[string]any{"url": "http://legacy.example.com/api", "cleartext": true}}})
	if code != http.StatusOK {
		t.Fatalf("http with cleartext: %d %v", code, body)
	}
	dests, _ := body["binding"].(map[string]any)["destinations"].([]any)
	if d, _ := dests[0].(map[string]any); d["url"] != "http://legacy.example.com:80/api" {
		t.Errorf("the cleartext destination: %v", dests)
	}

	// A secret carol may not see is not named back to her by its id.
	aliceID := ""
	_, list := f.do(t, f.alice, http.MethodGet, "/api/secrets", nil)
	for _, it := range list["secrets"].([]any) {
		if m := it.(map[string]any); m["name"] == "alice-plain" {
			aliceID, _ = m["id"].(string)
		}
	}
	otherURL := f.egressURL(t, f.carol, f.other)
	code, body = f.do(t, f.carol, http.MethodPost, otherURL+"/bindings", map[string]any{"secret": aliceID,
		"destinations": []any{map[string]any{"url": "https://other.example.com"}}})
	if code == http.StatusOK || strings.Contains(egressJSON(body), "alice-plain") {
		t.Errorf("carol binding alice's secret by its id: %d %v", code, body)
	}

	// The project's egress grant: alice (a maintainer, who reads grants) sees
	// it, carol (a viewer) is told only that there is one.
	if code, body := f.do(t, f.root, http.MethodPost, "/api/grants", map[string]any{"source": "egress",
		"subject": "project:" + f.project, "hosts": []string{"api.example.com"}, "ports": []int{443},
		"cidrs": []string{"10.20.0.0/16"}, "ttl_minutes": 60}); code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("root issues an egress grant: %d %v", code, body)
	}
	_, body = f.do(t, f.alice, http.MethodGet, url, nil)
	if av := decodeEgress(t, body); av.Grant == nil || !strings.Contains(av.Grant.Summary, "10.20.0.0/16") {
		t.Errorf("alice's view of the grant: %+v", av.Grant)
	}
	_, body = f.do(t, f.carol, http.MethodGet, f.egressURL(t, f.carol, f.project), nil)
	cv := decodeEgress(t, body)
	if cv.Grant != nil || strings.Contains(egressJSON(body), "10.20.0.0/16") || strings.Contains(egressJSON(body), "egr_") {
		t.Errorf("carol was shown the grant: %s", egressJSON(body))
	}

	// A proxy refusal whose reason quotes alice's credential: carol gets the
	// row without the reason, alice with it.
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	secretstore.NewAuditor(db).Audit(secretbroker.Event{Action: secretbroker.ActionEgressConnect,
		Decision: secretbroker.DecisionDeny, Actor: "egress-proxy", ProjectID: secretbroker.NormalizeProjectID(f.project),
		Host: "auth.example.com", Port: 443, Reason: "the token endpoint of alice-plain is not one this run may reach"})
	_, body = f.do(t, f.carol, http.MethodGet, f.egressURL(t, f.carol, f.project), nil)
	if strings.Contains(egressJSON(body), "alice-plain") {
		t.Errorf("carol was told the credential's name through a refusal: %s", egressJSON(body))
	}
	_, body = f.do(t, f.alice, http.MethodGet, url, nil)
	if !strings.Contains(egressJSON(body), "the token endpoint of alice-plain") {
		t.Errorf("alice lost the refusal's reason: %s", egressJSON(body))
	}
}

func TestEgressConfig_UnreachableDetailIsForConfigWriters(t *testing.T) {
	err := fmt.Errorf("%w: https://10.1.2.3:443: its firewall refuses 10.1.2.3:443 (deny 10.0.0.0/8)",
		secretbroker.ErrDestinationUnreachable)
	for _, detail := range []bool{true, false} {
		rec := httptest.NewRecorder()
		writeBindingError(rec, err, detail)
		got := rec.Body.String()
		if rec.Code != http.StatusConflict || strings.Contains(got, "10.0.0.0/8") == !detail {
			t.Errorf("detail %v: %d %s", detail, rec.Code, got)
		}
	}
}

func TestEgressConfig_BlockedAddressesNeedAGrantCIDR(t *testing.T) {
	d := secretbroker.Destination{Scheme: "https", Host: "10.1.2.3", Port: 443}
	wide := secretbroker.ProjectReach{Egress: []secretbroker.EgressReach{{GrantID: "egr_1", Hosts: []string{"*"}, Ports: []int{443}}}}
	cidr := secretbroker.ProjectReach{Egress: []secretbroker.EgressReach{{GrantID: "egr_1", CIDRs: []string{"10.1.0.0/16"}, Ports: []int{443}}}}
	direct := secretbroker.ProjectReach{Unfiltered: true}
	if v := boundDestinationReach(d, wide, direct); v.ok {
		t.Errorf("a private address through a grant's * hosts: %+v", v)
	}
	if v := boundDestinationReach(d, cidr, direct); !v.ok || v.via != "grant" {
		t.Errorf("a private address inside the grant's CIDR: %+v", v)
	}
	pub := secretbroker.Destination{Scheme: "https", Host: "api.example.com", Port: 443}
	if v := boundDestinationReach(pub, wide, direct); !v.ok || v.via != "grant" {
		t.Errorf("a public name through the grant: %+v", v)
	}
}
