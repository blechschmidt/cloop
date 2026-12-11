package secretbroker

// What the egress proxy needs of the broker to present a credential (Task
// 20538): cleartext and WebSocket destinations as explicit choices, a
// read-only list of a project's bound destinations, one use row per session
// and binding, a scheme the proxy does not present refused before the payload
// is opened, and the values a destination must never hand back.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestCleartextAndWebSocketDestinationsAreExplicitChoices(t *testing.T) {
	d, err := Destination{Scheme: "HTTP", Host: "legacy.example.com", Cleartext: true, PathPrefix: "/api/",
		Methods: []string{"post", "get"}, WebSocket: true}.Normalize()
	if err != nil {
		t.Fatalf("a cleartext destination marked as such was refused: %v", err)
	}
	if d.Scheme != ProtocolHTTP || d.Port != 80 || !d.Cleartext || !d.WebSocket || d.PathPrefix != "/api" ||
		strings.Join(d.Methods, ",") != "GET,POST" {
		t.Errorf("normalized to %+v", d)
	}
	if s := d.String(); !strings.HasPrefix(s, "http://legacy.example.com:80/api") || !strings.Contains(s, "[websocket]") {
		t.Errorf("String() = %q", s)
	}
	for _, tc := range []struct {
		d    Destination
		want string
	}{
		{Destination{Scheme: "http", Host: "legacy.example.com"}, "mark the destination cleartext"},
		{Destination{Scheme: "https", Host: "api.example.com", Cleartext: true}, "marked cleartext"},
		{Destination{Scheme: "ssh", Host: "git.example.com", Cleartext: true}, "marked cleartext"},
		{Destination{Scheme: "ssh", Host: "git.example.com", WebSocket: true}, "WebSockets"},
		{Destination{Scheme: "http", Host: "127.0.0.1", Cleartext: true}, "loopback"},
	} {
		if _, err := tc.d.Normalize(); !errors.Is(err, ErrInvalidBinding) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Normalize(%+v) = %v, want ErrInvalidBinding mentioning %q", tc.d, err, tc.want)
		}
	}
	// http and https of one host are two destinations, not one.
	https := mustDest(t, "https://legacy.example.com/api")
	if destinationsOverlap(d, https) {
		t.Error("an http and an https destination overlap")
	}
	// A request matches a cleartext destination by its own scheme only.
	if !d.Matches(ProtocolHTTP, "legacy.example.com", 80, "/api/x", "GET") {
		t.Error("an http request under the cleartext destination does not match it")
	}
	if d.Matches(ProtocolHTTPS, "legacy.example.com", 80, "/api/x", "GET") || d.Matches(ProtocolHTTP, "legacy.example.com", 80, "/api/x", "PUT") {
		t.Error("the cleartext destination matched another scheme or a method it does not list")
	}
}

func TestACleartextBindingPresentsOverHTTPAndNeverACertificate(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	ctx := context.Background()
	token := secretMarker(t, "tok")
	mintEgress(t, b, "legacy", bearerPayload(t, token), "")
	clear := Destination{Scheme: "http", Host: "legacy.example.com", Cleartext: true}
	ib := bindTo(t, b, "legacy", "/srv/app", clear)
	inj, err := b.ProxyCredential(ctx, InjectionRequest{ProjectID: "/srv/app", Scheme: "http",
		Host: "legacy.example.com", Port: 80, Path: "/x", Method: "GET"})
	if err != nil || inj.BindingID != ib.ID || inj.Credential.Bearer == nil || inj.Credential.Bearer.Token != token {
		t.Fatalf("the cleartext binding was not presented over http: %v", err)
	}
	if _, err := b.ProxyCredential(ctx, InjectionRequest{ProjectID: "/srv/app", Scheme: "https",
		Host: "legacy.example.com", Port: 80, Path: "/x", Method: "GET"}); !errors.Is(err, ErrNoInjection) {
		t.Errorf("an https request matched the http destination: %v", err)
	}

	certPEM, keyPEM := clientCert(t, testNow.Add(-1e12), testNow.Add(1e12))
	mintEgress(t, b, "cert", mustJSON(t, map[string]any{"scheme": "mtls_client_cert",
		"mtls_client_cert": map[string]any{"certificate": certPEM, "private_key": keyPEM}}), "")
	_, err = b.Bind(ctx, BindRequest{SecretRef: "cert", ProjectID: "/srv/app",
		Destinations: []Destination{{Scheme: "http", Host: "plain.example.com", Cleartext: true}},
		Actor:        "t", Viewer: Viewer{Identity: "m@corp"}, Authority: allowAll, Reach: openReach("/srv/app")})
	if !errors.Is(err, ErrInvalidBinding) || !strings.Contains(err.Error(), "TLS handshake") {
		t.Errorf("a client certificate was bound to a cleartext destination: %v", err)
	}
}

func TestInjectionDestinationsListTheProjectsActiveBindingsAndWriteNothing(t *testing.T) {
	b, _, aud, _ := newTestBroker(t)
	ctx := context.Background()
	mintEgress(t, b, "api", bearerPayload(t, secretMarker(t, "a")), "")
	mintEgress(t, b, "other", bearerPayload(t, secretMarker(t, "o")), "")
	mintEgress(t, b, "wild", bearerPayload(t, secretMarker(t, "w")), "")
	ib := bindTo(t, b, "api", "/srv/app", mustDest(t, "https://api.example.com/v1"))
	bindTo(t, b, "wild", "/srv/app", mustDest(t, "https://*.svc.example.org:8443"))
	bindTo(t, b, "other", "/srv/other", mustDest(t, "https://other.example.com"))
	before := len(aud.all())

	dests, err := b.InjectionDestinations(ctx, "/srv/app/")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range dests {
		got = append(got, d.String())
	}
	joined := strings.Join(got, " ")
	if len(dests) != 2 || !strings.Contains(joined, "https://api.example.com:443/v1") ||
		!strings.Contains(joined, "https://*.svc.example.org:8443") {
		t.Errorf("InjectionDestinations(/srv/app) = %v", got)
	}
	if strings.Contains(joined, "other.example.com") {
		t.Error("another project's destination was listed")
	}
	if n := len(aud.all()); n != before {
		t.Errorf("listing destinations wrote %d rows", n-before)
	}
	if _, err := b.Unbind(ctx, UnbindRequest{BindingID: ib.ID, Actor: "t", Viewer: PrivilegedViewer("t")}); err != nil {
		t.Fatal(err)
	}
	dests, err = b.InjectionDestinations(ctx, "/srv/app")
	if err != nil || len(dests) != 1 || dests[0].Host != "*.svc.example.org" {
		t.Errorf("after unbinding, InjectionDestinations = %v, %v", dests, err)
	}
	if dests, err := b.InjectionDestinations(ctx, ""); err != nil || len(dests) != 0 {
		t.Errorf("no project lists %v, %v", dests, err)
	}
}

// sessionRows is what the egress proxy's Record does: one row per action and
// binding for the session.
type sessionRows struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (s *sessionRows) record(a Action, binding string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	k := string(a) + "\x00" + binding
	if s.seen[k] {
		return false
	}
	s.seen[k] = true
	return true
}

func TestASessionWritesOneUseRowPerBinding(t *testing.T) {
	b, _, aud, _ := newTestBroker(t)
	ctx := context.Background()
	mintEgress(t, b, "api", bearerPayload(t, secretMarker(t, "t")), "")
	mintEgress(t, b, "files", bearerPayload(t, secretMarker(t, "f")), "")
	api := bindTo(t, b, "api", "/srv/app", mustDest(t, "https://api.example.com/v1"))
	files := bindTo(t, b, "files", "/srv/app", mustDest(t, "https://files.example.com"))
	rows := &sessionRows{}
	ask := func(host, path string) {
		t.Helper()
		if _, err := b.ProxyCredential(ctx, InjectionRequest{ProjectID: "/srv/app", Scheme: "https", Host: host,
			Port: 443, Path: path, Method: "GET", SessionID: "sess_one", Record: rows.record}); err != nil {
			t.Fatalf("%s%s: %v", host, path, err)
		}
	}
	for i := 0; i < 5; i++ {
		ask("api.example.com", "/v1/items")
		ask("files.example.com", "/blob")
	}
	uses := aud.byAction(ActionEgressCredentialUse)
	if len(uses) != 2 {
		t.Fatalf("%d use rows for ten presentations on one session over two bindings, want 2", len(uses))
	}
	seen := map[string]bool{}
	for _, u := range uses {
		if u.LeaseID != "sess_one" {
			t.Errorf("the use row names lease %q, not the session", u.LeaseID)
		}
		seen[u.BindingID] = true
	}
	if !seen[api.ID] || !seen[files.ID] {
		t.Errorf("use rows name bindings %v, want %s and %s", seen, api.ID, files.ID)
	}
	// Another session presenting the same binding writes its own row.
	other := &sessionRows{}
	if _, err := b.ProxyCredential(ctx, InjectionRequest{ProjectID: "/srv/app", Scheme: "https",
		Host: "api.example.com", Port: 443, Path: "/v1", Method: "GET", SessionID: "sess_two", Record: other.record}); err != nil {
		t.Fatal(err)
	}
	if n := len(aud.byAction(ActionEgressCredentialUse)); n != 3 {
		t.Errorf("a second session's first presentation wrote %d rows in all, want 3", n)
	}
	// And a caller with no Record gets a row per presentation, as before.
	for i := 0; i < 2; i++ {
		if _, err := b.ProxyCredential(ctx, InjectionRequest{ProjectID: "/srv/app", Scheme: "https",
			Host: "api.example.com", Port: 443, Path: "/v1", Method: "GET"}); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(aud.byAction(ActionEgressCredentialUse)); n != 5 {
		t.Errorf("unrecorded presentations wrote %d rows in all, want 5", n)
	}
}

func TestASchemeTheProxyDoesNotPresentIsRefusedBeforeItIsOpened(t *testing.T) {
	b, store, aud, _ := newTestBroker(t)
	ctx := context.Background()
	s := mintEgress(t, b, "digest", mustJSON(t, map[string]any{"scheme": "digest",
		"digest": map[string]any{"username": "svc", "password": secretMarker(t, "pw")}}), "")
	bindTo(t, b, "digest", "/srv/app", mustDest(t, "https://api.example.com"))
	// Spoil the sealed payload: an opening would now fail on it, so a refusal
	// that names the scheme was made before any opening.
	store.mu.Lock()
	sec := store.secrets[s.ID]
	sec.Sealed = append([]byte(nil), sec.Sealed...)
	sec.Sealed[len(sec.Sealed)-1] ^= 0xff
	store.secrets[s.ID] = sec
	store.mu.Unlock()

	rows := &sessionRows{}
	req := InjectionRequest{ProjectID: "/srv/app", Scheme: "https", Host: "api.example.com", Port: 443, Path: "/",
		Method: "GET", SessionID: "sess_x", Record: rows.record,
		Schemes: []AuthScheme{AuthBasic, AuthBearer, AuthHeader, AuthQuery, AuthCookie}}
	for i := 0; i < 3; i++ {
		_, err := b.ProxyCredential(ctx, req)
		if !errors.Is(err, ErrInjectionRefused) || !strings.Contains(err.Error(), "does not present") {
			t.Fatalf("a digest credential asked for by a proxy presenting static schemes: %v", err)
		}
		if errors.Is(err, ErrSealFailed) {
			t.Fatal("the payload was opened before the scheme was checked")
		}
	}
	if n := len(aud.byAction(ActionEgressCredentialUse)); n != 0 {
		t.Errorf("%d use rows for a credential never presented", n)
	}
	if n := len(aud.byAction(ActionEgressCredentialRefuse)); n != 1 {
		t.Errorf("%d refuse rows for three refusals on one session, want 1", n)
	}
	// Without a scheme list the payload is opened, and the spoiled seal says so.
	req.Schemes, req.Record = nil, nil
	if _, err := b.ProxyCredential(ctx, req); !errors.Is(err, ErrInjectionRefused) || !errors.Is(err, ErrSealFailed) {
		t.Errorf("opening the spoiled payload: %v, want ErrInjectionRefused wrapping ErrSealFailed", err)
	}
}

func TestSecretValuesNameEverySecretAndNoName(t *testing.T) {
	for scheme, p := range validPayloads(t) {
		raw, err := json.Marshal(p.doc)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := ParseEgressCredential(raw, testNow)
		if err != nil {
			t.Fatalf("%s: %v", scheme, err)
		}
		values := doc.SecretValues()
		joined := strings.Join(values, "\x00")
		for _, want := range p.secrets {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: SecretValues lacks a secret (%d values)", scheme, len(values))
			}
		}
		notSecret := map[string]bool{"svc-bot": true, "svc": true, "git": true, "deploy": true, "cloop-ci": true,
			"X-Api-Key": true, "Authorization": true, "api_key": true, "session": true}
		for _, v := range values {
			if notSecret[v] || strings.Contains(v, "BEGIN CERTIFICATE") || strings.Contains(v, "://") {
				t.Errorf("%s: SecretValues includes %.40q, which is no secret", scheme, v)
			}
		}
	}
	doc, err := ParseEgressCredential(mustJSON(t, map[string]any{"scheme": "basic",
		"basic": map[string]any{"username": "svc-bot", "password": "pw-0123456789"}}), testNow)
	if err != nil {
		t.Fatal(err)
	}
	pair := base64.StdEncoding.EncodeToString([]byte("svc-bot:pw-0123456789"))
	if v := doc.SecretValues(); len(v) != 2 || v[1] != pair {
		t.Errorf("basic SecretValues = %v, want the password and %s", v, pair)
	}
	// A header value with a word in front of the token: the token is a value
	// of its own, which an answer can repeat alone.
	tok := secretMarker(t, "ssws")
	doc, err = ParseEgressCredential(mustJSON(t, map[string]any{"scheme": "header", "header": map[string]any{
		"headers": []map[string]string{{"name": "Authorization", "value": "SSWS " + tok}}}}), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if v := strings.Join(doc.SecretValues(), "\x00"); !strings.Contains(v, "\x00"+tok) && !strings.HasPrefix(v, tok) {
		t.Errorf("the bare token of %q is not a secret value: %q", "SSWS …", v)
	}
}

// TestValuesTheProxyWritesAreLongEnoughToScrub (Task 20538): a value the proxy
// writes into a request is masked wherever an answer repeats it, and one
// shorter than redact.MinLen cannot be, so it is refused at mint.
func TestValuesTheProxyWritesAreLongEnoughToScrub(t *testing.T) {
	for name, doc := range map[string]map[string]any{
		"basic":  {"scheme": "basic", "basic": map[string]any{"username": "svc", "password": "short"}},
		"bearer": {"scheme": "bearer", "bearer": map[string]any{"token": "tok"}},
		"header": {"scheme": "header", "header": map[string]any{"headers": []map[string]string{
			{"name": "X-Api-Key", "value": "k1"}}}},
		"query": {"scheme": "query", "query": map[string]any{"params": []map[string]string{
			{"name": "api_key", "value": "1234567"}}}},
		"cookie": {"scheme": "cookie", "cookie": map[string]any{"cookies": []map[string]string{
			{"name": "session", "value": secretMarker(t, "s")}, {"name": "lang", "value": "en"}}}},
	} {
		_, err := ParseEgressCredential(mustJSON(t, doc), testNow)
		if !errors.Is(err, ErrInvalidEgressCredential) || !strings.Contains(err.Error(), "shorter than 8 bytes") {
			t.Errorf("%s with a short value: %v", name, err)
		}
	}
	if _, err := ParseEgressCredential(mustJSON(t, map[string]any{"scheme": "basic",
		"basic": map[string]any{"username": "svc", "password": "12345678"}}), testNow); err != nil {
		t.Errorf("an eight-byte password was refused: %v", err)
	}
}

// TestMethodOverridesInEverySpellingWithholdTheCredential (Task 20538): a
// request that asks the server for another method, however it spells it, is
// not given the credential; and a form body, whose _method field servers read
// first, is not given one limited to some methods.
func TestMethodOverridesInEverySpellingWithholdTheCredential(t *testing.T) {
	b, _, aud, _ := newTestBroker(t)
	ctx := context.Background()
	mintEgress(t, b, "api", bearerPayload(t, secretMarker(t, "o")), "")
	bindTo(t, b, "api", "/srv/app", mustDest(t, "https://api.example.com/v1", "POST"))
	mintEgress(t, b, "any", bearerPayload(t, secretMarker(t, "a")), "")
	bindTo(t, b, "any", "/srv/app", mustDest(t, "https://open.example.com"))
	base := InjectionRequest{ProjectID: "/srv/app", Scheme: "https", Host: "api.example.com", Port: 443,
		Path: "/v1/x", Method: "POST"}
	for name, mutate := range map[string]func(*InjectionRequest){
		"percent-encoded _method":  func(r *InjectionRequest) { r.RawQuery = "%5Fmethod=DELETE" },
		"PHP's dot for underscore": func(r *InjectionRequest) { r.RawQuery = ".method=DELETE" },
		"PHP's leading space":      func(r *InjectionRequest) { r.RawQuery = "%20_method=DELETE" },
		"PHP's bracket":            func(r *InjectionRequest) { r.RawQuery = "[method=DELETE" },
		"an array":                 func(r *InjectionRequest) { r.RawQuery = "_method[]=DELETE" },
		"upper case":               func(r *InjectionRequest) { r.RawQuery = "_METHOD=DELETE" },
		"a CGI-spelled header":     func(r *InjectionRequest) { r.Header = http.Header{"X_http_method_override": {"DELETE"}} },
		"a lower-case header":      func(r *InjectionRequest) { r.Header = http.Header{"x-method-override": {"DELETE"}} },
		"a form body": func(r *InjectionRequest) {
			r.Header = http.Header{"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"}}
		},
		"a multipart body": func(r *InjectionRequest) {
			r.Header = http.Header{"Content-Type": {"Multipart/Form-Data; boundary=x"}}
		},
	} {
		req := base
		mutate(&req)
		if _, err := b.ProxyCredential(ctx, req); !errors.Is(err, ErrInjectionRefused) {
			t.Errorf("%s: %v, want ErrInjectionRefused", name, err)
		}
	}
	if n := len(aud.byAction(ActionEgressCredentialRefuse)); n != 0 {
		t.Errorf("%d refuse rows for requests the workload shaped", n)
	}
	// A destination with no method limit gives a form body its credential:
	// there is no method it could be asked for that it does not allow.
	form := InjectionRequest{ProjectID: "/srv/app", Scheme: "https", Host: "open.example.com", Port: 443, Path: "/",
		Method: "POST", Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}}
	if _, err := b.ProxyCredential(ctx, form); err != nil {
		t.Errorf("a form body to a destination with no method limit: %v", err)
	}
	if _, err := b.ProxyCredential(ctx, base); err != nil {
		t.Errorf("the plain POST: %v", err)
	}
}
