package secretbroker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
)

// TestDestinationNormalizeRefuses holds a binding's destinations to the rules
// the package comment lists: nothing that names many owners' hosts, the hub's
// own, cleartext, or a request a credential must never ride on.
func TestDestinationNormalizeRefuses(t *testing.T) {
	cases := []struct {
		d    Destination
		want string
	}{
		{Destination{Scheme: "https", Host: "*"}, "every host"},
		{Destination{Scheme: "https", Host: "*.*"}, "every host"},
		{Destination{Scheme: "https", Host: "*.com"}, "top-level domain"},
		{Destination{Scheme: "https", Host: "*.co.uk"}, "public suffix co.uk"},
		{Destination{Scheme: "https", Host: "*.github.io"}, "public suffix github.io"},
		{Destination{Scheme: "https", Host: "*.s3.amazonaws.com"}, "public suffix"},
		{Destination{Scheme: "https", Host: "api.*.example.com"}, "wildcard inside"},
		{Destination{Scheme: "https", Host: "api*.example.com"}, "wildcard inside"},
		{Destination{Scheme: "https", Host: "localhost"}, "loopback"},
		{Destination{Scheme: "https", Host: "Api.LocalHost."}, "loopback"},
		{Destination{Scheme: "https", Host: "127.0.0.1"}, "loopback"},
		{Destination{Scheme: "https", Host: "[::1]"}, "loopback"},
		{Destination{Scheme: "https", Host: "169.254.169.254"}, "169.254.169.254"},
		{Destination{Scheme: "https", Host: "fe80::1"}, "link-local"},
		{Destination{Scheme: "https", Host: "0.0.0.0"}, "unspecified"},
		{Destination{Scheme: "https", Host: "239.1.2.3"}, "multicast"},
		{Destination{Scheme: "https", Host: "ff02::1"}, "link-local"},
		{Destination{Scheme: "https", Host: "bücher.example"}, "punycode"},
		{Destination{Scheme: "https", Host: "*.10.0.0"}, "does not start with a letter"},
		{Destination{Scheme: "https", Host: "127.1"}, "does not start with a letter"},
		{Destination{Scheme: "https", Host: "2130706433"}, "does not start with a letter"},
		{Destination{Scheme: "https", Host: "0x7f000001"}, "does not start with a letter"},
		{Destination{Scheme: "https", Host: "0x7f.0.0.0x1"}, "does not start with a letter"},
		{Destination{Scheme: "https", Host: "::ffff:127.0.0.1"}, "loopback"},
		{Destination{Scheme: "https", Host: "api.example.com", PathPrefix: "/v1;x=1"}, "';' parameters"},
		{Destination{Scheme: "https", Host: ""}, "no host"},
		{Destination{Scheme: "http", Host: "api.example.com"}, "cleartext"},
		{Destination{Scheme: "ftp", Host: "api.example.com"}, "not https or ssh"},
		{Destination{Scheme: "https", Host: "api.example.com", Port: 70000}, "outside 1-65535"},
		{Destination{Scheme: "https", Host: "api.example.com", PathPrefix: "v1"}, "does not start with /"},
		{Destination{Scheme: "https", Host: "api.example.com", PathPrefix: "/v1/../admin"}, "dot segment"},
		{Destination{Scheme: "https", Host: "api.example.com", PathPrefix: "/v1//x"}, "empty or dot segment"},
		{Destination{Scheme: "https", Host: "api.example.com", PathPrefix: "/%61pi"}, "no %-encoding"},
		{Destination{Scheme: "https", Host: "api.example.com", PathPrefix: "/v1?x=1"}, "query or fragment"},
		{Destination{Scheme: "https", Host: "api.example.com", Methods: []string{"TRACE"}}, "echoes the request"},
		{Destination{Scheme: "https", Host: "api.example.com", Methods: []string{"CONNECT"}}, "tunnel"},
		{Destination{Scheme: "https", Host: "api.example.com", Methods: []string{"BREW"}}, "not one of"},
		{Destination{Scheme: "https", Host: "api.example.com", Methods: []string{"get", "GET"}}, "twice"},
		{Destination{Scheme: "ssh", Host: "git.example.com", PathPrefix: "/repo"}, "path prefix"},
		{Destination{Scheme: "ssh", Host: "git.example.com", Methods: []string{"GET"}}, "lists methods"},
	}
	for _, tc := range cases {
		t.Run(tc.d.Scheme+"_"+tc.d.Host+tc.d.PathPrefix, func(t *testing.T) {
			_, err := tc.d.Normalize()
			if !errors.Is(err, ErrInvalidBinding) {
				t.Fatalf("Normalize(%+v) = %v, want ErrInvalidBinding", tc.d, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}

	for raw, want := range map[string]string{
		"HTTPS://API.Example.COM.":             "https://api.example.com:443",
		"https://*.api.example.com:8443/v1/":   "https://*.api.example.com:8443/v1",
		"ssh://git.example.com":                "ssh://git.example.com:22",
		"https://10.1.2.3/hooks":               "https://10.1.2.3:443/hooks",
		"https://[2001:db8::7]:9443":           "https://[2001:db8::7]:9443",
		"https://*.svc.cluster.local/api/../x": "",
	} {
		d, err := ParseDestination(raw)
		if want == "" {
			if err == nil {
				t.Errorf("ParseDestination(%s) accepted %v", raw, d)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseDestination(%s): %v", raw, err)
			continue
		}
		if d.String() != want {
			t.Errorf("ParseDestination(%s) = %s, want %s", raw, d, want)
		}
	}
	d := mustDest(t, "https://api.example.com/v1", "post", "GET")
	if strings.Join(d.Methods, ",") != "GET,POST" {
		t.Errorf("methods = %v, want sorted upper-case", d.Methods)
	}
}

// TestDestinationMatching: a wildcard names one label, a path prefix names
// whole segments, a request path with a second spelling matches no prefix,
// and TRACE or CONNECT never matches.
func TestDestinationMatching(t *testing.T) {
	wild := mustDest(t, "https://*.api.example.com/v1", "GET", "POST")
	for _, tc := range []struct {
		host, path, method string
		port               int
		want               bool
	}{
		{"eu.api.example.com", "/v1/users", "GET", 443, true},
		{"eu.api.example.com", "/v1", "POST", 443, true},
		{"api.example.com", "/v1", "GET", 443, false},
		{"a.eu.api.example.com", "/v1", "GET", 443, false},
		{"eu.api.example.com", "/v10", "GET", 443, false},
		{"eu.api.example.com", "/v1/../admin", "GET", 443, false},
		{"eu.api.example.com", "/v1/./x", "GET", 443, false},
		{"eu.api.example.com", "/v1/%2e%2e/admin", "GET", 443, false},
		{"eu.api.example.com", "/v1//x", "GET", 443, false},
		{"eu.api.example.com", "/v1/..;/admin", "GET", 443, false},
		{"eu.api.example.com", "/v1;jsessionid=1/x", "GET", 443, false},
		{"eu.api.example.com", "/v1/\u00e9", "GET", 443, false},
		{"eu.api.example.com", "/v1", "DELETE", 443, false},
		{"eu.api.example.com", "/v1", "GET", 8443, false},
	} {
		if got := wild.Matches(ProtocolHTTPS, tc.host, tc.port, tc.path, tc.method); got != tc.want {
			t.Errorf("Matches(%s:%d %s %s) = %v, want %v", tc.host, tc.port, tc.method, tc.path, got, tc.want)
		}
	}
	all := mustDest(t, "https://api.example.com")
	for _, m := range []string{"TRACE", "CONNECT", "BREW"} {
		if all.Matches(ProtocolHTTPS, "api.example.com", 443, "/", m) {
			t.Errorf("a destination with no method list matched %s", m)
		}
	}
	if !all.Matches(ProtocolHTTPS, "api.example.com", 443, "/anything", "PATCH") {
		t.Error("a destination with no method list or path refused PATCH /anything")
	}
	if all.Matches(ProtocolSSH, "api.example.com", 443, "", "") {
		t.Error("an https destination matched ssh")
	}
}

// TestDestinationsOverlap is the conflict rule's core.
func TestDestinationsOverlap(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		am   []string
		bm   []string
		want bool
	}{
		{"https://api.example.com", "https://api.example.com/v1", nil, nil, true},
		{"https://api.example.com/v1", "https://api.example.com/v2", nil, nil, false},
		{"https://api.example.com/v1", "https://api.example.com/v1/admin", nil, nil, true},
		{"https://api.example.com/v1", "https://api.example.com/v10", nil, nil, false},
		{"https://*.example.com", "https://api.example.com", nil, nil, true},
		{"https://*.example.com", "https://a.api.example.com", nil, nil, false},
		{"https://*.example.com", "https://*.api.example.com", nil, nil, false},
		{"https://api.example.com", "https://api.example.com:8443", nil, nil, false},
		{"https://api.example.com", "ssh://api.example.com:443", nil, nil, false},
		{"https://api.example.com", "https://api.example.com", []string{"GET"}, []string{"POST"}, false},
		{"https://api.example.com", "https://api.example.com", []string{"GET", "PUT"}, []string{"PUT"}, true},
		{"https://api.example.com", "https://api.example.com", nil, []string{"POST"}, true},
	} {
		a, b := mustDest(t, tc.a, tc.am...), mustDest(t, tc.b, tc.bm...)
		if got := destinationsOverlap(a, b); got != tc.want {
			t.Errorf("overlap(%s, %s) = %v, want %v", a, b, got, tc.want)
		}
		if got := destinationsOverlap(b, a); got != tc.want {
			t.Errorf("overlap(%s, %s) = %v, want %v (not symmetric)", b, a, got, tc.want)
		}
	}
}

// TestBindValidatesStrictly walks every refusal Bind owns, each leaving a
// bind denial behind, and then the binding that passes.
func TestBindValidatesStrictly(t *testing.T) {
	b, _, aud, _ := newTestBroker(t)
	const project = "/srv/app"
	mintEgress(t, b, "api-token", bearerPayload(t, secretMarker(t, "t")), "")
	kh := knownHostsFor(t, "git.example.com")
	sshPEM, _ := sshKey(t, "")
	mintEgress(t, b, "deploy-key", mustJSON(t, map[string]any{"scheme": "ssh_private_key", "ssh_private_key": map[string]any{
		"username": "git", "private_key": sshPEM, "known_hosts": kh}}), "")
	if _, err := b.Mint(t.Context(), MintRequest{Name: "env-token", Kind: KindEnv, Payload: []byte(`{"T":"x"}`), Actor: "test"}); err != nil {
		t.Fatal(err)
	}

	api := mustDest(t, "https://api.example.com/v1")
	base := BindRequest{
		SecretRef: "api-token", ProjectID: project, Destinations: []Destination{api}, Actor: "maintainer@corp",
		Viewer: Viewer{Identity: "maintainer@corp"}, Authority: allowAll, Reach: openReach(project),
	}
	cases := []struct {
		name   string
		mutate func(*BindRequest)
		want   error
		text   string
	}{
		{"unknown secret", func(r *BindRequest) { r.SecretRef = "nope" }, ErrSecretNotFound, "nope"},
		{"not proxy-only", func(r *BindRequest) { r.SecretRef = "env-token" }, ErrInvalidKind, "granted instead"},
		{"no project", func(r *BindRequest) { r.ProjectID = " " }, ErrInvalidBinding, "one project"},
		{"wildcard project", func(r *BindRequest) { r.ProjectID = "*"; r.Reach.ProjectID = "*" }, ErrInvalidBinding, "one project"},
		{"no authority", func(r *BindRequest) { r.Authority = nil }, ErrBindForbidden, "nobody established"},
		{"authority says no", func(r *BindRequest) {
			r.Authority = ProjectAuthorityFunc(func(string, Secret) error { return errors.New("viewer only") })
		}, ErrBindForbidden, "viewer only"},
		{"no destinations", func(r *BindRequest) { r.Destinations = nil }, ErrInvalidBinding, "at least one"},
		{"self-overlap", func(r *BindRequest) {
			r.Destinations = []Destination{api, mustDest(t, "https://api.example.com/v1/users")}
		}, ErrInvalidBinding, "overlap"},
		{"bad destination", func(r *BindRequest) { r.Destinations = []Destination{{Scheme: "https", Host: "*.com"}} }, ErrInvalidBinding, "*.com"},
		{"https credential to ssh", func(r *BindRequest) {
			r.Destinations = []Destination{mustDest(t, "ssh://git.example.com")}
		}, ErrInvalidBinding, "presented to https destinations"},
		{"ssh credential to https", func(r *BindRequest) { r.SecretRef = "deploy-key" }, ErrInvalidBinding, "presented to ssh destinations"},
		{"ssh host not in known_hosts", func(r *BindRequest) {
			r.SecretRef = "deploy-key"
			r.Destinations = []Destination{mustDest(t, "ssh://other.example.com")}
		}, ErrInvalidBinding, "known_hosts has no entry"},
		{"ssh port not in known_hosts", func(r *BindRequest) {
			r.SecretRef = "deploy-key"
			r.Destinations = []Destination{mustDest(t, "ssh://git.example.com:2222")}
		}, ErrInvalidBinding, "known_hosts has no entry"},
		{"reach of another project", func(r *BindRequest) { r.Reach = openReach("/srv/other") }, ErrDestinationUnreachable, "/srv/other"},
		{"no reach", func(r *BindRequest) { r.Reach = ProjectReach{ProjectID: project} }, ErrDestinationUnreachable, "no other network"},
		{"egress grant for another host", func(r *BindRequest) {
			r.Reach = ProjectReach{ProjectID: project, Egress: []EgressReach{{GrantID: "eg_1", Hosts: []string{"other.example.com"}, Ports: []int{443}}}}
		}, ErrDestinationUnreachable, "no egress grant"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := base
			tc.mutate(&req)
			before := len(aud.byAction(ActionEgressCredentialBind))
			_, err := b.Bind(t.Context(), req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if !strings.Contains(err.Error(), tc.text) {
				t.Errorf("error %q does not mention %q", err, tc.text)
			}
			rows := aud.byAction(ActionEgressCredentialBind)
			if len(rows) != before+1 || rows[len(rows)-1].Decision != DecisionDeny {
				t.Errorf("refusal left no bind denial row")
			}
		})
	}
	if bs, _ := b.ListBindings(BindingFilter{}); len(bs) != 0 {
		t.Fatalf("refused binds stored %d bindings", len(bs))
	}

	ib, err := b.Bind(t.Context(), base)
	if err != nil {
		t.Fatalf("valid bind refused: %v", err)
	}
	if ib.ProjectID != project || len(ib.Destinations) != 1 || ib.Destinations[0].String() != "https://api.example.com:443/v1" {
		t.Errorf("binding = %+v", ib)
	}
	row := aud.byAction(ActionEgressCredentialBind)
	if last := row[len(row)-1]; last.Decision != DecisionAllow || last.BindingID != ib.ID || last.ProjectID != project {
		t.Errorf("bind row = %+v", last)
	}
	sshReq := base
	sshReq.SecretRef, sshReq.Destinations = "deploy-key", []Destination{mustDest(t, "ssh://git.example.com")}
	if _, err := b.Bind(t.Context(), sshReq); err != nil {
		t.Errorf("ssh bind to a known host refused: %v", err)
	}
}

// TestBindRefusesConflicts: one secret once per project, and no two standing
// bindings of a project naming a request in common — while disjoint paths or
// methods, and other projects, are fine.
func TestBindRefusesConflicts(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	for _, n := range []string{"read-token", "write-token", "admin-token", "other-token"} {
		mintEgress(t, b, n, bearerPayload(t, secretMarker(t, n)), "")
	}
	bindTo(t, b, "read-token", "/srv/app", mustDest(t, "https://api.example.com/v1", "GET"))
	bindTo(t, b, "write-token", "/srv/app", mustDest(t, "https://api.example.com/v1", "POST", "PUT"))
	bindTo(t, b, "admin-token", "/srv/app", mustDest(t, "https://api.example.com/admin"))
	bindTo(t, b, "read-token", "/srv/other", mustDest(t, "https://api.example.com/v1"))

	for name, req := range map[string]BindRequest{
		"same secret twice": {SecretRef: "read-token", Destinations: []Destination{mustDest(t, "https://other.example.com")}},
		"overlapping path":  {SecretRef: "other-token", Destinations: []Destination{mustDest(t, "https://api.example.com/v1/users", "GET")}},
		"covering wildcard": {SecretRef: "other-token", Destinations: []Destination{mustDest(t, "https://*.example.com")}},
		"all methods":       {SecretRef: "other-token", Destinations: []Destination{mustDest(t, "https://api.example.com/admin/x")}},
	} {
		req.ProjectID, req.Actor, req.Viewer, req.Authority, req.Reach = "/srv/app", "test", Viewer{Identity: "m@corp"}, allowAll, openReach("/srv/app")
		if _, err := b.Bind(t.Context(), req); !errors.Is(err, ErrBindingConflict) {
			t.Errorf("%s: err = %v, want ErrBindingConflict", name, err)
		}
	}
	// Ending a binding frees what it named.
	bs, _ := b.ListBindings(BindingFilter{ProjectID: "/srv/app", SecretRef: "admin-token"})
	if _, err := b.Unbind(t.Context(), UnbindRequest{BindingID: bs[0].ID, Actor: "test", Viewer: PrivilegedViewer("test")}); err != nil {
		t.Fatal(err)
	}
	bindTo(t, b, "other-token", "/srv/app", mustDest(t, "https://api.example.com/admin"))
}

// TestConcurrentBindsOfTheSameDestinationLeaveOne: the conflict check runs
// inside the store's insert, so of several binds racing for the same
// destination of a project exactly one stands, whatever the interleaving.
func TestConcurrentBindsOfTheSameDestinationLeaveOne(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	const n = 8
	for i := 0; i < n; i++ {
		mintEgress(t, b, fmt.Sprintf("racer-%d", i), bearerPayload(t, secretMarker(t, "r")), "")
	}
	dest := mustDest(t, "https://api.example.com")
	errs := make(chan error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func(i int) {
			<-start
			_, err := b.Bind(context.Background(), BindRequest{SecretRef: fmt.Sprintf("racer-%d", i), ProjectID: "/srv/app",
				Destinations: []Destination{dest}, Actor: "test", Viewer: Viewer{Identity: "m@corp"},
				Authority: allowAll, Reach: openReach("/srv/app")})
			errs <- err
		}(i)
	}
	close(start)
	won := 0
	for i := 0; i < n; i++ {
		switch err := <-errs; {
		case err == nil:
			won++
		case !errors.Is(err, ErrBindingConflict):
			t.Errorf("a losing bind: %v, want ErrBindingConflict", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d concurrent binds of the same destination succeeded, want exactly 1", won)
	}
	if standing, _ := b.ListBindings(BindingFilter{ProjectID: "/srv/app", StandingOnly: true}); len(standing) != 1 {
		t.Fatalf("%d standing bindings, want 1", len(standing))
	}
}

// TestEgressCredentialIsNeverDelivered is the no-delivery invariant. However
// an egress_credential is reached — granted, requested, hand-written into a
// grant row, leased, rendered, re-derived, opened as a hub credential or a
// registry login, previewed, renewed — no environment variable, file, lease
// material, error or audit reason carries it, and each attempt is refused.
func TestEgressCredentialIsNeverDelivered(t *testing.T) {
	b, store, aud, _ := newTestBroker(t)
	ctx := t.Context()
	token := secretMarker(t, "token")
	s := mintEgress(t, b, "proxy-only", bearerPayload(t, token), "")

	var leaks []string
	check := func(where, text string) {
		if strings.Contains(text, token) {
			leaks = append(leaks, where)
		}
	}

	// Never granted, never requested.
	_, err := b.Grant(ctx, GrantRequest{SecretRef: s.Name, Subject: Subject{Type: SubjectProject, Value: "/srv/app"},
		Actor: "test", TTL: time.Hour})
	if !errors.Is(err, ErrInvalidConstraint) || !strings.Contains(err.Error(), "never granted") {
		t.Errorf("Grant = %v, want a refusal that says it is never granted", err)
	}
	if _, err := b.RequestAccess(ctx, AccessRequestInput{SecretRef: s.Name, Subject: Subject{Type: SubjectProject, Value: "/srv/app"},
		Actor: "dev@corp", Justification: "need it", TTL: time.Hour}); err == nil {
		t.Error("an access request for a proxy-only secret was filed")
	}

	// A grant row written by hand, around Grant.
	g := Grant{ID: "grant_handwritten", SecretID: s.ID, Subject: Subject{Type: SubjectProject, Value: "/srv/app"},
		CreatedAt: testNow, ExpiresAt: testNow.Add(time.Hour)}
	if err := store.PutGrant(g); err != nil {
		t.Fatal(err)
	}
	lease, err := b.LeaseFor(ctx, Requester{ExecutorID: "exec-1", ProjectID: "/srv/app"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !lease.Empty() {
		t.Fatalf("the lease carries %d material(s)", len(lease.Materials))
	}
	if len(lease.Refused) != 1 || !lease.Refused[0].Delivery || lease.Refused[0].GrantID != g.ID {
		t.Errorf("refused = %+v, want the hand-written grant refused at delivery", lease.Refused)
	}
	dir := t.TempDir()
	leaseDir, err := NewLeaseDirPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	mount, err := lease.MaterializeAt(leaseDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range mount.Env() {
		check("materialized env", kv)
	}
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			raw, _ := os.ReadFile(p)
			check("materialized file "+p, string(raw))
		}
		return nil
	})
	_ = mount.Close()
	if del, err := lease.Deliver("/run/cloop/lease"); err == nil {
		for _, kv := range del.Env() {
			check("delivered env", kv)
		}
		for _, f := range del.Files() {
			check("delivered file", string(f.Content))
		}
		_ = del.Close()
	}

	// Re-derivation for an adopting hub process.
	mat, err := b.rederiveMaterial(s, g, Requester{ProjectID: "/srv/app"}, "test", "lease_x")
	if err != nil || len(mat.Env) != 0 || len(mat.Files) != 0 {
		t.Errorf("rederive = %+v, %v; want nothing", mat, err)
	}
	// The lease's own material path, called directly.
	if _, err := b.materialFor(ctx, s, g, Requester{ProjectID: "/srv/app"}, "test", "lease_y", &mints{}); !errors.Is(err, ErrProxyOnly) {
		t.Errorf("materialFor = %v, want ErrProxyOnly", err)
	}

	// The hub's own uses of a payload.
	for name, call := range map[string]func() error{
		"HubCredential":     func() error { _, err := b.HubCredential(s.Name); return err },
		"HubRegistryConfig": func() error { _, err := b.HubRegistryConfig(s.Name); return err },
		"SourceCredential":  func() error { _, err := b.SourceCredential(s.Name, ""); return err },
		"EnvKeyNamesFor":    func() error { _, err := b.EnvKeyNamesFor(s.Name, PrivilegedViewer("t")); return err },
		"RenewSecret": func() error {
			_, err := b.RenewSecret(ctx, RenewSecretRequest{Ref: s.Name, Actor: "t",
				Renew: func(_ context.Context, _ Secret, p []byte) (RenewedPayload, error) {
					check("renew callback", string(p))
					return RenewedPayload{Payload: append([]byte(nil), p...)}, nil
				}})
			return err
		},
		"openSealed for a lease": func() error { _, err := b.openSealed(s, useLease); return err },
		"openSealed upstream":    func() error { _, err := b.openSealed(s, useUpstream); return err },
	} {
		err := call()
		if err == nil {
			t.Errorf("%s handed the proxy-only secret over", name)
			continue
		}
		check(name+" error", err.Error())
	}

	// A Material labelled with the kind, put together by hand, is refused
	// when the lease is rendered.
	forged := &Lease{ID: "lease_forged", Materials: []Material{{GrantID: "g", SecretName: s.Name, Kind: KindEgressCredential,
		Env: map[string]string{"TOKEN": token}}}}
	if _, err := forged.Deliver("/run/cloop/lease"); !errors.Is(err, ErrProxyOnly) {
		t.Errorf("a forged proxy-only material rendered: %v", err)
	}
	forgedDir, err := NewLeaseDirPath(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forged.MaterializeAt(forgedDir); !errors.Is(err, ErrProxyOnly) {
		t.Errorf("a forged proxy-only material materialized: %v", err)
	}

	for _, ev := range aud.all() {
		check(string(ev.Action)+" reason", ev.Reason+ev.Constraints)
	}
	if len(leaks) > 0 {
		t.Fatalf("the proxy-only credential reached: %s", strings.Join(leaks, "; "))
	}
	if len(aud.byAction(ActionEgressCredentialRefuse)) == 0 {
		t.Error("no egress_credential.refuse row for the refused deliveries")
	}
	// What is not refused is the proxy, for the project it is bound to.
	bindTo(t, b, s.Name, "/srv/app", mustDest(t, "https://api.example.com"))
	inj, err := b.ProxyCredential(ctx, InjectionRequest{ProjectID: "/srv/app", Scheme: "https", Host: "api.example.com",
		Port: 443, Path: "/", Method: "GET"})
	if err != nil || inj.Credential.Bearer == nil || inj.Credential.Bearer.Token != token {
		t.Fatalf("ProxyCredential = %+v, %v", inj, err)
	}
}

// TestProxyCredentialIsTheProjectsAlone is the cross-project refusal: a
// binding presents its credential for its own project's runs and for no other
// — not another project's, not a feature's, not a project that reads it.
func TestProxyCredentialIsTheProjectsAlone(t *testing.T) {
	b, _, aud, _ := newTestBroker(t)
	ctx := t.Context()
	token := secretMarker(t, "tok")
	mintEgress(t, b, "p-token", bearerPayload(t, token), "")
	ib := bindTo(t, b, "p-token", "/srv/p", mustDest(t, "https://api.example.com/v1"))
	req := InjectionRequest{Scheme: "https", Host: "API.example.com.", Port: 443, Path: "/v1/items", Method: "GET",
		RunID: "run-1", ExecutorID: "exec-1"}

	for _, other := range []string{"/srv/q", "/srv/p/.cloop/features/x", "/srv/p-staging", "/srv"} {
		r := req
		r.ProjectID = other
		if _, err := b.ProxyCredential(ctx, r); !errors.Is(err, ErrNoInjection) {
			t.Errorf("%s: err = %v, want ErrNoInjection", other, err)
		}
	}
	if n := len(aud.byAction(ActionEgressCredentialUse)); n != 0 {
		t.Fatalf("%d use rows for other projects' requests", n)
	}

	// Asked for by id, from another project's run: refused, and on record.
	r := req
	r.ProjectID, r.BindingID = "/srv/q", ib.ID
	_, err := b.ProxyCredential(ctx, r)
	if !errors.Is(err, ErrInjectionRefused) || !strings.Contains(err.Error(), "/srv/p's, not /srv/q's") {
		t.Fatalf("pinned cross-project request: %v", err)
	}
	refusals := aud.byAction(ActionEgressCredentialRefuse)
	if len(refusals) != 1 || refusals[0].ProjectID != "/srv/q" || refusals[0].BindingID != ib.ID || refusals[0].RunID != "run-1" {
		t.Fatalf("refuse rows = %+v", refusals)
	}

	// Its own project's run gets it.
	r = req
	r.ProjectID = "/srv/p/"
	inj, err := b.ProxyCredential(ctx, r)
	if err != nil || inj.BindingID != ib.ID || inj.Credential.Bearer.Token != token {
		t.Fatalf("own project: %+v, %v", inj, err)
	}
	uses := aud.byAction(ActionEgressCredentialUse)
	if len(uses) != 1 || uses[0].ProjectID != "/srv/p" || uses[0].Host != "api.example.com" || uses[0].BindingID != ib.ID ||
		strings.Contains(uses[0].Reason, token) {
		t.Fatalf("use rows = %+v", uses)
	}
	// Outside the destination: nothing to present.
	r.Path = "/v2"
	if _, err := b.ProxyCredential(ctx, r); !errors.Is(err, ErrNoInjection) {
		t.Errorf("outside the path prefix: %v", err)
	}
	r.Path, r.Method = "/v1", "TRACE"
	if _, err := b.ProxyCredential(ctx, r); !errors.Is(err, ErrNoInjection) {
		t.Errorf("TRACE: %v", err)
	}
}

// hubAuthority models the hub's RBAC for one caller, as the binding API will
// ask it: a role per project, and the projects each project's readers list
// names. Binding a shared secret needs maintainer (secret.grant) on the
// project's own scope, a personal one operator (secret.own); reading a project
// — as a viewer, or because one's project is on its readers list — confers no
// right to spend a credential in it.
type hubAuthority struct {
	roles   map[string]string   // project -> role
	readers map[string][]string // project -> projects that may read it
}

func (h hubAuthority) MayBind(project string, s Secret) error {
	rank := map[string]int{"viewer": 1, "operator": 2, "maintainer": 3, "admin": 4}
	need := 3
	if s.Personal() {
		need = 2
	}
	if rank[h.roles[project]] >= need {
		return nil
	}
	for target, readers := range h.readers {
		if target == project {
			for _, r := range readers {
				if rank[h.roles[r]] > 0 {
					return fmt.Errorf("your project %s may read %s, which spends no credential in it", r, project)
				}
			}
		}
	}
	return fmt.Errorf("your role on %s is %q", project, h.roles[project])
}

// TestReaderOfAnotherProjectCannotBind: bob maintains project R, which is on
// project P's readers list, and is a viewer of P. He binds to R, and is
// refused binding to P — the readers list lets R's runs read P's tree, and a
// viewer role lets bob read P; neither spends a credential in P. Nor can he
// bind alice's personal credential anywhere, and nor can an admin.
func TestReaderOfAnotherProjectCannotBind(t *testing.T) {
	b, _, aud, _ := newTestBroker(t)
	ctx := t.Context()
	mintEgress(t, b, "org-token", bearerPayload(t, secretMarker(t, "org")), "")
	mintEgress(t, b, "alice-token", bearerPayload(t, secretMarker(t, "alice")), "alice@corp")
	bob := Viewer{Identity: "bob@corp"}
	bobRoles := hubAuthority{
		roles:   map[string]string{"/srv/r": "maintainer", "/srv/p": "viewer"},
		readers: map[string][]string{"/srv/p": {"/srv/r"}},
	}
	dest := []Destination{mustDest(t, "https://api.example.com")}
	bind := func(secret, project string, v Viewer, auth ProjectAuthority) error {
		_, err := b.Bind(ctx, BindRequest{SecretRef: secret, ProjectID: project, Destinations: dest, Actor: v.Identity,
			Viewer: v, Authority: auth, Reach: openReach(project)})
		return err
	}

	err := bind("org-token", "/srv/p", bob, bobRoles)
	if !errors.Is(err, ErrBindForbidden) {
		t.Fatalf("bob binding to P, which his project reads: %v", err)
	}
	if !strings.Contains(err.Error(), "spends no credential") {
		t.Errorf("refusal %q does not say why", err)
	}
	if err := bind("org-token", "/srv/r", bob, bobRoles); err != nil {
		t.Fatalf("bob binding to his own project: %v", err)
	}
	// Alice's personal credential is hers to spend: not bob's in his own
	// project, and not an admin's.
	if err := bind("alice-token", "/srv/r", bob, bobRoles); !errors.Is(err, ErrSecretNotFound) {
		t.Errorf("bob binding alice's personal secret: %v, want it not even visible", err)
	}
	if err := bind("alice-token", "/srv/r", PrivilegedViewer("root@corp"), allowAll); !errors.Is(err, ErrNotOwner) {
		t.Errorf("an admin binding alice's personal secret: %v, want ErrNotOwner", err)
	}
	if err := bind("alice-token", "/srv/alice", Viewer{Identity: "Alice@Corp"}, allowAll); err != nil {
		t.Errorf("alice binding her own secret: %v", err)
	}
	// Not shareable either, so a share cannot hand it to bob.
	if _, _, err := b.ShareSecret(ctx, ShareRequest{SecretRef: "alice-token", With: "bob@corp", Actor: "alice@corp",
		Viewer: Viewer{Identity: "alice@corp"}}); err == nil {
		t.Error("a proxy-only personal secret was shared")
	}

	denied := 0
	for _, ev := range aud.byAction(ActionEgressCredentialBind) {
		if ev.Decision == DecisionDeny {
			denied++
		}
	}
	if denied != 3 {
		t.Errorf("%d bind denials recorded, want 3", denied)
	}
	// Bob sees the organisation's binding and not alice's.
	seen, err := b.ListBindingsFor(BindingFilter{}, bob)
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0].ProjectID != "/srv/r" {
		t.Errorf("bob sees %+v", seen)
	}
}

// TestUnbind: the owner takes their credential back, a project's authority
// removes one from it, a stranger may not, and ending twice is a no-op.
func TestUnbind(t *testing.T) {
	b, _, aud, _ := newTestBroker(t)
	ctx := t.Context()
	mintEgress(t, b, "alice-token", bearerPayload(t, secretMarker(t, "a")), "alice@corp")
	mintEgress(t, b, "org-token", bearerPayload(t, secretMarker(t, "o")), "")
	mine, err := b.Bind(ctx, BindRequest{SecretRef: "alice-token", ProjectID: "/srv/app",
		Destinations: []Destination{mustDest(t, "https://a.example.com")}, Actor: "alice@corp",
		Viewer: Viewer{Identity: "alice@corp"}, Authority: allowAll, Reach: openReach("/srv/app")})
	if err != nil {
		t.Fatal(err)
	}
	org := bindTo(t, b, "org-token", "/srv/app", mustDest(t, "https://o.example.com"))

	deny := ProjectAuthorityFunc(func(string, Secret) error { return errors.New("no") })
	if _, err := b.Unbind(ctx, UnbindRequest{BindingID: mine.ID, Actor: "bob@corp", Viewer: Viewer{Identity: "bob@corp"}, Authority: deny}); !errors.Is(err, ErrBindingNotFound) {
		t.Errorf("bob, without authority over the project, unbinding alice's binding: %v, want it not visible to him", err)
	}
	if _, err := b.Unbind(ctx, UnbindRequest{BindingID: mine.ID, Actor: "bob@corp", Viewer: Viewer{Identity: "bob@corp"}}); !errors.Is(err, ErrBindingNotFound) {
		t.Errorf("bob, with no authority at all: %v", err)
	}
	if _, err := b.Unbind(ctx, UnbindRequest{BindingID: org.ID, Actor: "carol@corp", Viewer: Viewer{Identity: "carol@corp"}, Authority: deny}); !errors.Is(err, ErrBindForbidden) {
		t.Errorf("carol, without authority, unbinding: %v", err)
	}
	if _, err := b.Unbind(ctx, UnbindRequest{BindingID: org.ID, Actor: "dave@corp", Viewer: Viewer{Identity: "dave@corp"}, Authority: allowAll}); err != nil {
		t.Errorf("a project maintainer unbinding: %v", err)
	}
	ended, err := b.Unbind(ctx, UnbindRequest{BindingID: mine.ID, Actor: "alice@corp", Viewer: Viewer{Identity: "alice@corp"}, Reason: "rotating"})
	if err != nil || ended.Standing() || ended.UnboundBy != "alice@corp" {
		t.Fatalf("owner unbinding: %+v, %v", ended, err)
	}
	again, err := b.Unbind(ctx, UnbindRequest{BindingID: mine.ID, Actor: "alice@corp", Viewer: Viewer{Identity: "alice@corp"}})
	if err != nil || !again.UnboundAt.Equal(ended.UnboundAt) {
		t.Errorf("second unbind: %+v, %v; want the first record kept", again, err)
	}
	allows := 0
	for _, ev := range aud.byAction(ActionEgressCredentialUnbind) {
		if ev.Decision == DecisionAllow {
			allows++
		}
	}
	if allows != 2 {
		t.Errorf("%d unbind rows, want 2 (a no-op writes none)", allows)
	}
	// An ended binding is refused when the proxy asks for it by id.
	if _, err := b.ProxyCredential(ctx, InjectionRequest{ProjectID: "/srv/app", BindingID: mine.ID, Scheme: "https",
		Host: "a.example.com", Port: 443, Path: "/", Method: "GET"}); !errors.Is(err, ErrInjectionRefused) {
		t.Errorf("an ended binding pinned by id: %v", err)
	}
}

// TestDeleteSecretEndsItsBindings: deleting the secret, or offboarding its
// owner, ends every binding with its own unbind row and the cause — and the
// proxy then has nothing to present.
func TestDeleteSecretEndsItsBindings(t *testing.T) {
	b, _, aud, _ := newTestBroker(t)
	ctx := t.Context()
	mintEgress(t, b, "org-token", bearerPayload(t, secretMarker(t, "o")), "")
	mintEgress(t, b, "alice-token", bearerPayload(t, secretMarker(t, "a")), "alice@corp")
	bindTo(t, b, "org-token", "/srv/a", mustDest(t, "https://o.example.com"))
	bindTo(t, b, "org-token", "/srv/b", mustDest(t, "https://o.example.com"))
	if _, err := b.Bind(ctx, BindRequest{SecretRef: "alice-token", ProjectID: "/srv/a",
		Destinations: []Destination{mustDest(t, "https://a.example.com")}, Actor: "alice@corp",
		Viewer: Viewer{Identity: "alice@corp"}, Authority: allowAll, Reach: openReach("/srv/a")}); err != nil {
		t.Fatal(err)
	}

	if err := b.DeleteSecret(ctx, "org-token", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteSecretBecause(ctx, "alice-token", "admin", CauseOffboarded, "left the company"); err != nil {
		t.Fatal(err)
	}
	all, _ := b.ListBindings(BindingFilter{})
	causes := map[UnbindCause]int{}
	for _, ib := range all {
		if ib.Standing() {
			t.Errorf("binding %s still stands after its secret was deleted", ib.ID)
		}
		causes[ib.UnboundCause]++
	}
	if causes[UnbindSecretDeleted] != 2 || causes[UnbindOwnerOffboarded] != 1 {
		t.Errorf("causes = %v", causes)
	}
	if n := len(aud.byAction(ActionEgressCredentialUnbind)); n != 3 {
		t.Errorf("%d unbind rows, want 3", n)
	}
	if _, err := b.ProxyCredential(ctx, InjectionRequest{ProjectID: "/srv/a", Scheme: "https", Host: "o.example.com",
		Port: 443, Path: "/", Method: "GET"}); !errors.Is(err, ErrNoInjection) {
		t.Errorf("after deletion: %v", err)
	}
}

// TestUnbindProject: a deleted project's bindings end, so a project made again
// at its path does not present the old one's credentials.
func TestUnbindProject(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	mintEgress(t, b, "t1", bearerPayload(t, secretMarker(t, "1")), "")
	mintEgress(t, b, "t2", bearerPayload(t, secretMarker(t, "2")), "")
	bindTo(t, b, "t1", "/srv/gone", mustDest(t, "https://one.example.com"))
	bindTo(t, b, "t2", "/srv/gone", mustDest(t, "https://two.example.com"))
	kept := bindTo(t, b, "t1", "/srv/kept", mustDest(t, "https://one.example.com"))
	ended, err := b.UnbindProject(t.Context(), "/srv/gone/", "admin", "project deleted")
	if err != nil || len(ended) != 2 {
		t.Fatalf("UnbindProject = %d, %v", len(ended), err)
	}
	for _, ib := range ended {
		if ib.UnboundCause != UnbindProjectDeleted {
			t.Errorf("cause = %s", ib.UnboundCause)
		}
	}
	if got, _ := b.ListBindings(BindingFilter{StandingOnly: true}); len(got) != 1 || got[0].ID != kept.ID {
		t.Errorf("standing = %+v", got)
	}
}

// TestProxyCredentialRefusesWhatNoLongerFits: a binding that stands is still
// refused when its secret holds something it can no longer present — a
// certificate that expired since — or that does not fit the destination.
func TestProxyCredentialRefusesWhatNoLongerFits(t *testing.T) {
	b, store, aud, clock := newTestBroker(t)
	ctx := t.Context()
	certPEM, keyPEM := clientCert(t, testNow.Add(-time.Hour), testNow.Add(2*time.Hour))
	mintEgress(t, b, "client-cert", mustJSON(t, map[string]any{"scheme": "mtls_client_cert",
		"mtls_client_cert": map[string]any{"certificate": certPEM, "private_key": keyPEM}}), "")
	bindTo(t, b, "client-cert", "/srv/app", mustDest(t, "https://mtls.example.com"))
	req := InjectionRequest{ProjectID: "/srv/app", Scheme: "https", Host: "mtls.example.com", Port: 443, Path: "/", Method: "GET"}
	if _, err := b.ProxyCredential(ctx, req); err != nil {
		t.Fatalf("before expiry: %v", err)
	}
	clock.advance(3 * time.Hour)
	if _, err := b.ProxyCredential(ctx, req); !errors.Is(err, ErrInjectionRefused) || !strings.Contains(err.Error(), "expired") {
		t.Errorf("after expiry: %v", err)
	}

	// A row naming a secret of another kind, written by hand.
	env, err := b.Mint(ctx, MintRequest{Name: "env", Kind: KindEnv, Payload: []byte(`{"A":"b"}`), Actor: "t"})
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.bindings["ibd_forged"] = InjectionBinding{ID: "ibd_forged", SecretID: env.ID, ProjectID: "/srv/forged",
		Destinations: []Destination{mustDest(t, "https://env.example.com")}, CreatedAt: testNow}
	store.mu.Unlock()
	_, err = b.ProxyCredential(ctx, InjectionRequest{ProjectID: "/srv/forged", Scheme: "https", Host: "env.example.com",
		Port: 443, Path: "/", Method: "GET"})
	if !errors.Is(err, ErrInjectionRefused) || !strings.Contains(err.Error(), "never presents") {
		t.Errorf("a binding over an env secret: %v", err)
	}
	if n := len(aud.byAction(ActionEgressCredentialRefuse)); n < 2 {
		t.Errorf("%d refuse rows, want one per refusal", n)
	}
}

// TestProjectReach: what a project's runs reach decides what may be bound.
func TestProjectReach(t *testing.T) {
	d := func(raw string) Destination { return mustDest(t, raw) }
	egress := ProjectReach{ProjectID: "/p", Egress: []EgressReach{
		{GrantID: "eg_api", Hosts: []string{"api.example.com", "*.corp.example.com"}, Ports: []int{443}},
		{GrantID: "eg_net", CIDRs: []string{"10.20.0.0/16"}, Ports: []int{8443}},
	}}
	public := executor.FirewallRules{AllowPublicInternet: true, AllowPorts: []int{443, 22}}
	ranges := executor.FirewallRules{AllowCIDRs: []string{"10.30.0.0/16"}, DenyCIDRs: []string{"10.30.9.0/24"}}
	for _, tc := range []struct {
		reach ProjectReach
		dest  Destination
		want  bool
	}{
		{ProjectReach{ProjectID: "/p", Unfiltered: true}, d("https://anything.example.org"), true},
		{ProjectReach{ProjectID: "/p"}, d("https://api.example.com"), false},
		{egress, d("https://api.example.com"), true},
		{egress, d("https://api.example.com:8443"), false},
		{egress, d("https://*.corp.example.com"), true},
		{egress, d("https://*.svc.corp.example.com"), true},
		{egress, d("https://*.example.com"), false},
		{egress, d("https://10.20.1.5:8443"), true},
		{egress, d("https://10.21.1.5:8443"), false},
		{ProjectReach{ProjectID: "/p", Egress: []EgressReach{{GrantID: "eg_all", Hosts: []string{"*"}, Ports: []int{443}}}}, d("https://*.example.com"), true},
		{ProjectReach{ProjectID: "/p", Firewall: &public}, d("https://api.example.org"), true},
		{ProjectReach{ProjectID: "/p", Firewall: &public}, d("ssh://git.example.org"), true},
		{ProjectReach{ProjectID: "/p", Firewall: &public}, d("https://api.example.org:8443"), false},
		{ProjectReach{ProjectID: "/p", Firewall: &public}, d("https://10.1.1.1"), false},
		{ProjectReach{ProjectID: "/p", Firewall: &ranges}, d("https://api.example.org"), false},
		{ProjectReach{ProjectID: "/p", Firewall: &ranges}, d("https://10.30.1.1"), true},
		{ProjectReach{ProjectID: "/p", Firewall: &ranges}, d("https://10.30.9.9"), false},
	} {
		got, why := tc.reach.Reaches(tc.dest)
		if got != tc.want {
			t.Errorf("Reaches(%s) = %v (%s), want %v", tc.dest, got, why, tc.want)
		}
		if why == "" {
			t.Errorf("Reaches(%s) gave no reason", tc.dest)
		}
	}
}
