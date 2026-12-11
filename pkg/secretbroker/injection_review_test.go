package secretbroker

// What an adversarial review of the first cut found (Task 20537), each pinned
// by a test that fails without its fix.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestMalformedProxyRequestsWriteNoRows: what a workload chooses — a host it
// made up, a port out of range, a method override — is refused without an
// audit row, so a run cannot fill the trail by asking; and a pinned binding
// asked about a path it does not name is simply nothing to present.
func TestMalformedProxyRequestsWriteNoRows(t *testing.T) {
	b, _, aud, _ := newTestBroker(t)
	ctx := context.Background()
	mintEgress(t, b, "api", bearerPayload(t, secretMarker(t, "t")), "")
	ib := bindTo(t, b, "api", "/srv/app", mustDest(t, "https://api.example.com/v1"))
	base := InjectionRequest{ProjectID: "/srv/app", Scheme: "https", Host: "api.example.com", Port: 443, Path: "/v1/x", Method: "GET"}
	for name, mutate := range map[string]func(*InjectionRequest){
		"loopback host":   func(r *InjectionRequest) { r.Host = "127.0.0.1" },
		"underscore host": func(r *InjectionRequest) { r.Host = "a_b.example.com" },
		"numeric host":    func(r *InjectionRequest) { r.Host = "2130706433" },
		"bad port":        func(r *InjectionRequest) { r.Port = 0 },
		"no project":      func(r *InjectionRequest) { r.ProjectID = "" },
		"bad scheme":      func(r *InjectionRequest) { r.Scheme = "http" },
		"override header": func(r *InjectionRequest) {
			r.Header = http.Header{"X-Http-Method-Override": {"DELETE"}}
		},
		"override param": func(r *InjectionRequest) { r.RawQuery = "a=1&_METHOD=delete" },
	} {
		req := base
		mutate(&req)
		if _, err := b.ProxyCredential(ctx, req); !errors.Is(err, ErrInjectionRefused) {
			t.Errorf("%s: %v, want ErrInjectionRefused", name, err)
		}
	}
	pinned := base
	pinned.BindingID, pinned.Path = ib.ID, "/v2"
	if _, err := b.ProxyCredential(ctx, pinned); !errors.Is(err, ErrNoInjection) {
		t.Errorf("a pinned binding outside its path: %v, want ErrNoInjection", err)
	}
	if n := len(aud.byAction(ActionEgressCredentialRefuse)); n != 0 {
		t.Fatalf("%d refuse rows for requests the workload shaped", n)
	}
	if _, err := b.ProxyCredential(ctx, base); err != nil {
		t.Fatalf("the well-formed request: %v", err)
	}
}

// TestClientCertificateBindingsNameHostsOnly: a client certificate rides the
// whole connection, so a binding of one may not pretend to limit paths or
// methods.
func TestClientCertificateBindingsNameHostsOnly(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	certPEM, keyPEM := clientCert(t, testNow.Add(-time.Hour), testNow.Add(time.Hour))
	mintEgress(t, b, "cert", mustJSON(t, map[string]any{"scheme": "mtls_client_cert",
		"mtls_client_cert": map[string]any{"certificate": certPEM, "private_key": keyPEM}}), "")
	for _, d := range []Destination{mustDest(t, "https://mtls.example.com/v1"), mustDest(t, "https://mtls.example.com", "GET")} {
		_, err := b.Bind(context.Background(), BindRequest{SecretRef: "cert", ProjectID: "/srv/app", Destinations: []Destination{d},
			Actor: "t", Viewer: Viewer{Identity: "m@corp"}, Authority: allowAll, Reach: openReach("/srv/app")})
		if !errors.Is(err, ErrInvalidBinding) || !strings.Contains(err.Error(), "whole connection") {
			t.Errorf("client certificate bound to %s: %v", d, err)
		}
	}
	bindTo(t, b, "cert", "/srv/app", mustDest(t, "https://mtls.example.com:8443"))
}

// TestOAuthBindingsNeedTheTokenEndpointReachable: the proxy exchanges an
// OAuth credential at its token endpoint on the run's behalf, so the project
// has to reach that endpoint itself.
func TestOAuthBindingsNeedTheTokenEndpointReachable(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	s := mintEgress(t, b, "client", mustJSON(t, map[string]any{"scheme": "oauth2_client_credentials",
		"oauth2_client_credentials": map[string]any{"token_url": "https://login.example.com:8443/oauth/token",
			"client_id": "c", "client_secret": secretMarker(t, "cs")}}), "")
	if got := s.Metadata[MetaEgressTokenEndpoint]; got != "https://login.example.com:8443" {
		t.Fatalf("recorded token endpoint = %q", got)
	}
	api := mustDest(t, "https://api.example.com")
	reach := ProjectReach{ProjectID: "/srv/app", Egress: []EgressReach{{GrantID: "eg_api", Hosts: []string{"api.example.com"}, Ports: []int{443}}}}
	_, err := b.Bind(context.Background(), BindRequest{SecretRef: "client", ProjectID: "/srv/app", Destinations: []Destination{api},
		Actor: "t", Viewer: Viewer{Identity: "m@corp"}, Authority: allowAll, Reach: reach})
	if !errors.Is(err, ErrDestinationUnreachable) || !strings.Contains(err.Error(), "token endpoint") {
		t.Fatalf("an unreachable token endpoint: %v", err)
	}
	reach.Egress = append(reach.Egress, EgressReach{GrantID: "eg_idp", Hosts: []string{"login.example.com"}, Ports: []int{8443}})
	if _, err := b.Bind(context.Background(), BindRequest{SecretRef: "client", ProjectID: "/srv/app", Destinations: []Destination{api},
		Actor: "t", Viewer: Viewer{Identity: "m@corp"}, Authority: allowAll, Reach: reach}); err != nil {
		t.Fatalf("with the token endpoint reachable: %v", err)
	}
	// Token URLs in another notation are refused at mint.
	for _, u := range []string{"https://127.1/token", "https://0x7f000001/token", "https://2130706433/token"} {
		_, err := b.Mint(context.Background(), MintRequest{Name: "n" + secretMarker(t, "x"), Kind: KindEgressCredential, Actor: "t",
			Payload: mustJSON(t, map[string]any{"scheme": "oauth2_client_credentials", "oauth2_client_credentials": map[string]any{
				"token_url": u, "client_id": "c", "client_secret": "s"}})})
		if !errors.Is(err, ErrInvalidSecret) {
			t.Errorf("token_url %s minted: %v", u, err)
		}
	}
}

// TestProjectAuthorityRemovesAPersonalBinding: what is presented for a
// project's runs is its maintainers' to stop, a colleague's own credential
// included.
func TestProjectAuthorityRemovesAPersonalBinding(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	ctx := context.Background()
	mintEgress(t, b, "alice-token", bearerPayload(t, secretMarker(t, "a")), "alice@corp")
	ib, err := b.Bind(ctx, BindRequest{SecretRef: "alice-token", ProjectID: "/srv/team",
		Destinations: []Destination{mustDest(t, "https://a.example.com")}, Actor: "alice@corp",
		Viewer: Viewer{Identity: "alice@corp"}, Authority: allowAll, Reach: openReach("/srv/team")})
	if err != nil {
		t.Fatal(err)
	}
	maintainer := ProjectAuthorityFunc(func(project string, _ Secret) error {
		if project == "/srv/team" {
			return nil
		}
		return errors.New("not theirs")
	})
	ended, err := b.Unbind(ctx, UnbindRequest{BindingID: ib.ID, Actor: "bob@corp", Viewer: Viewer{Identity: "bob@corp"},
		Authority: maintainer, Reason: "alice moved teams"})
	if err != nil || ended.Standing() {
		t.Fatalf("the project's maintainer removing alice's credential from it: %+v, %v", ended, err)
	}
}

// TestMetadataUpdatesCannotMoveTheBindingFacts: the scheme, pin and token
// endpoint a binding is checked against are the payload's, whatever a
// metadata update says.
func TestMetadataUpdatesCannotMoveTheBindingFacts(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	s := mintEgress(t, b, "api", bearerPayload(t, secretMarker(t, "t")), "")
	got, err := b.UpdateSecretMetadata(s.ID, func(m map[string]string) {
		m[MetaEgressScheme] = "ssh_password"
		m[MetaEgressSSHPin] = "host_key"
		m["note"] = "kept"
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Metadata[MetaEgressScheme] != "bearer" || got.Metadata[MetaEgressSSHPin] != "" || got.Metadata["note"] != "kept" {
		t.Fatalf("metadata after update = %v", got.Metadata)
	}
}
