package secretbroker

// Task 20539: what the egress proxy's per-request schemes need of the broker —
// a rotated refresh token sealed in place, a token endpoint held to the one
// the binding was checked against, the end of a stored certificate recorded
// and warned about, and SigV4's unsigned-payload option.

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func refreshDoc(t *testing.T, refresh string) []byte {
	return mustJSON(t, map[string]any{"scheme": "oauth2_refresh_token", "oauth2_refresh_token": map[string]any{
		"token_url": "https://login.example.com/oauth2/token", "client_id": "cloop-proxy",
		"refresh_token": refresh, "scopes": []string{"offline_access", "api"}}})
}

func proxyRefreshToken(t *testing.T, b *Broker) *Injection {
	t.Helper()
	inj, err := b.ProxyCredential(t.Context(), InjectionRequest{ProjectID: "/srv/app", Scheme: "https",
		Host: "api.example.com", Port: 443, Path: "/v1/x", Method: "GET"})
	if err != nil {
		t.Fatalf("ProxyCredential: %v", err)
	}
	return inj
}

func TestRotateRefreshTokenSealsTheIssuedTokenInPlace(t *testing.T) {
	b, _, audit, _ := newTestBroker(t)
	first, issued := secretMarker(t, "rt1"), secretMarker(t, "rt2")
	s := mintEgress(t, b, "idp", refreshDoc(t, first), "")
	ib := bindTo(t, b, "idp", "/srv/app", mustDest(t, "https://api.example.com/v1"))

	err := b.RotateRefreshToken(t.Context(), RefreshTokenRotation{SecretID: s.ID, BindingID: ib.ID,
		ProjectID: "/srv/app", RunID: "run-1", SessionID: "sess_1", Replaces: first, Issued: issued})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	inj := proxyRefreshToken(t, b)
	got := inj.Credential.OAuth2RefreshToken
	if got.RefreshToken != issued || got.ClientID != "cloop-proxy" || got.TokenURL != "https://login.example.com/oauth2/token" ||
		strings.Join(got.Scopes, " ") != "offline_access api" || inj.SecretID != s.ID || inj.BindingID != ib.ID {
		t.Fatalf("after the rotation the proxy gets %+v under %s/%s", got, inj.SecretID, inj.BindingID)
	}
	var row *Event
	for _, ev := range audit.all() {
		if l := strings.Join([]string{ev.Fields(), ev.Reason}, " "); strings.Contains(l, first) || strings.Contains(l, issued) {
			t.Errorf("a row carries a refresh token: %s", ev.Fields())
		}
		if ev.Action == ActionRenew {
			e := ev
			row = &e
		}
	}
	if row == nil || row.Decision != DecisionAllow || row.BindingID != ib.ID || row.RunID != "run-1" ||
		!strings.Contains(row.Reason, "new refresh token") {
		t.Errorf("the rotation's row is %+v", row)
	}

	// A process that still holds the first token finds the secret moved on,
	// and the newer token stands.
	err = b.RotateRefreshToken(t.Context(), RefreshTokenRotation{SecretID: s.ID, Replaces: first,
		Issued: secretMarker(t, "rt3")})
	if !errors.Is(err, ErrSecretChanged) {
		t.Fatalf("a rotation from a token the secret no longer holds: %v", err)
	}
	if got := proxyRefreshToken(t, b).Credential.OAuth2RefreshToken.RefreshToken; got != issued {
		t.Errorf("the refused rotation changed the token to %q", got)
	}
	// The same token again changes nothing.
	if err := b.RotateRefreshToken(t.Context(), RefreshTokenRotation{SecretID: s.ID, Replaces: issued, Issued: issued}); err != nil {
		t.Errorf("a rotation to the stored token: %v", err)
	}
}

func TestRotateRefreshTokenRefusesWhatIsNotARefreshToken(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	stored := secretMarker(t, "rt")
	s := mintEgress(t, b, "idp", refreshDoc(t, stored), "")
	bearer := mintEgress(t, b, "tok", bearerPayload(t, secretMarker(t, "tok")), "")
	for _, tc := range []struct {
		name string
		req  RefreshTokenRotation
		want error
	}{
		{"a bearer credential", RefreshTokenRotation{SecretID: bearer.ID, Replaces: "x", Issued: "y"}, ErrInvalidKind},
		{"no such secret", RefreshTokenRotation{SecretID: "sec_missing", Replaces: stored, Issued: "y"}, ErrSecretNotFound},
		{"a token with a space", RefreshTokenRotation{SecretID: s.ID, Replaces: stored, Issued: "two words"}, ErrInvalidSecret},
		{"an empty token", RefreshTokenRotation{SecretID: s.ID, Replaces: stored, Issued: ""}, ErrInvalidSecret},
	} {
		if err := b.RotateRefreshToken(t.Context(), tc.req); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if got := proxyRefreshTokenFor(t, b, "idp"); got != stored {
		t.Errorf("a refused rotation changed the token to %q", got)
	}
	// Only the egress proxy's two uses open a proxy-only secret.
	for _, u := range []payloadUse{useProxy, useRefreshRotation} {
		if err := u.admits(KindEgressCredential); err != nil {
			t.Errorf("%s refused an egress credential: %v", u, err)
		}
		if err := u.admits(KindGitHubPAT); err == nil {
			t.Errorf("%s admits a github_pat", u)
		}
	}
}

func proxyRefreshTokenFor(t *testing.T, b *Broker, name string) string {
	t.Helper()
	bindTo(t, b, name, "/srv/app", mustDest(t, "https://api.example.com/v1"))
	return proxyRefreshToken(t, b).Credential.OAuth2RefreshToken.RefreshToken
}

func TestProxyCredentialHoldsTheTokenEndpointToTheOneTheBindingWasCheckedAgainst(t *testing.T) {
	b, store, _, _ := newTestBroker(t)
	s := mintEgress(t, b, "idp", refreshDoc(t, secretMarker(t, "rt")), "")
	bindTo(t, b, "idp", "/srv/app", mustDest(t, "https://api.example.com/v1"))
	if _, err := b.ProxyCredential(t.Context(), InjectionRequest{ProjectID: "/srv/app", Scheme: "https",
		Host: "api.example.com", Port: 443, Path: "/v1/x", Method: "GET"}); err != nil {
		t.Fatalf("before the metadata changed: %v", err)
	}
	// Somebody with write access to the database moves the recorded token
	// endpoint: the payload's own is no longer the one bindings were
	// checked against, and nothing is presented.
	tampered := s
	tampered.Metadata = map[string]string{}
	for k, v := range s.Metadata {
		tampered.Metadata[k] = v
	}
	tampered.Metadata[MetaEgressTokenEndpoint] = "https://reachable.example.com:443"
	if err := store.PutSecret(tampered); err != nil {
		t.Fatal(err)
	}
	_, err := b.ProxyCredential(t.Context(), InjectionRequest{ProjectID: "/srv/app", Scheme: "https",
		Host: "api.example.com", Port: 443, Path: "/v1/x", Method: "GET"})
	if !errors.Is(err, ErrInjectionRefused) || !strings.Contains(err.Error(), "token endpoint") {
		t.Errorf("a payload whose token endpoint is not the recorded one was presented: %v", err)
	}
}

func TestCertificateEndsAreRecordedAndWarnedAbout(t *testing.T) {
	b, _, audit, clock := newTestBroker(t)
	now := clock.Now()
	end := now.Add(12 * 24 * time.Hour).Truncate(time.Second)
	certPEM, keyPEM := clientCert(t, now.Add(-time.Hour), end)
	s := mintEgress(t, b, "cert", mustJSON(t, map[string]any{"scheme": "mtls_client_cert",
		"mtls_client_cert": map[string]any{"certificate": certPEM, "private_key": keyPEM}}), "")
	if got, ok := EgressCredentialNotAfter(s); !ok || !got.Equal(end) {
		t.Fatalf("recorded end %v (%v), want %v", got, ok, end)
	}
	if s.Metadata[MetaEgressNotAfter] != end.UTC().Format(time.RFC3339) {
		t.Errorf("metadata %q", s.Metadata[MetaEgressNotAfter])
	}
	var reason string
	for _, ev := range audit.all() {
		if ev.Action == ActionEgressCredentialCreate && ev.SecretName == "cert" {
			reason = ev.Reason
		}
	}
	if !strings.Contains(reason, "expires at "+end.Format(time.RFC3339)+", in 12 days") {
		t.Errorf("the mint row says %q", reason)
	}
	// A caller cannot write the key itself.
	bearer, err := b.Mint(t.Context(), MintRequest{Name: "tok", Kind: KindEgressCredential,
		Payload: bearerPayload(t, secretMarker(t, "tok")), Actor: "test",
		Metadata: map[string]string{MetaEgressNotAfter: "2030-01-01T00:00:00Z"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := EgressCredentialNotAfter(bearer); ok {
		t.Error("a caller's own not_after was kept on a credential that carries no certificate")
	}
	for _, tc := range []struct {
		left time.Duration
		want string
	}{
		{-time.Minute, "expired at"},
		{90 * time.Second, "less than two minutes"},
		{5 * time.Hour, "in 5 hours"},
		{29 * 24 * time.Hour, "in 29 days"},
		{31 * 24 * time.Hour, ""},
	} {
		got := CertificateExpiryNote(now.Add(tc.left), now)
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s left: %q, want %q", tc.left, got, tc.want)
		}
	}
}

func TestSigV4UnsignedPayloadAndSessionTokenAreValidated(t *testing.T) {
	doc := func(extra map[string]any) []byte {
		o := map[string]any{"access_key_id": fakeAWSKeyID(), "secret_access_key": strings.Repeat("s", 40),
			"region": "eu-west-1", "service": "s3"}
		for k, v := range extra {
			o[k] = v
		}
		return mustJSON(t, map[string]any{"scheme": "aws_sigv4", "aws_sigv4": o})
	}
	c, err := ParseEgressCredential(doc(map[string]any{"unsigned_payload": true}), testNow)
	if err != nil || !c.AWSSigV4.UnsignedPayload || !strings.Contains(c.Summary(), "unsigned payload") {
		t.Fatalf("unsigned_payload: %+v %v", c.AWSSigV4, err)
	}
	if _, err := ParseEgressCredential(doc(map[string]any{"session_token": "short"}), testNow); err == nil ||
		!strings.Contains(err.Error(), "session_token is shorter") {
		t.Errorf("a session token too short to scrub was accepted: %v", err)
	}
	if _, err := ParseEgressCredential(doc(map[string]any{"unsigned_payload": "yes"}), testNow); err == nil {
		t.Error("unsigned_payload as a string was accepted")
	}
}

// TestEgressCredentialChangedAt (Task 20542): the dashboard shows when a
// proxy-only credential's value last changed in its place — stamped at mint
// and when the egress proxy seals in a rotated refresh token, never taken
// from the caller's metadata, and the creation time for a credential minted
// before the stamp existed.
func TestEgressCredentialChangedAt(t *testing.T) {
	b, store, _, clock := newTestBroker(t)
	first, issued := secretMarker(t, "rt1"), secretMarker(t, "rt2")
	s, err := b.Mint(t.Context(), MintRequest{Name: "idp", Kind: KindEgressCredential,
		Payload: refreshDoc(t, first), Actor: "test",
		Metadata: map[string]string{MetaEgressChangedAt: "2000-01-01T00:00:00Z"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := EgressCredentialChangedAt(s); !got.Equal(s.CreatedAt.UTC()) {
		t.Errorf("at mint: changed %v, created %v — the caller's stamp was taken", got, s.CreatedAt)
	}
	ib := bindTo(t, b, "idp", "/srv/app", mustDest(t, "https://api.example.com/v1"))
	clock.advance(90 * time.Minute)
	if err := b.RotateRefreshToken(t.Context(), RefreshTokenRotation{SecretID: s.ID, BindingID: ib.ID,
		ProjectID: "/srv/app", RunID: "run-1", SessionID: "sess_1", Replaces: first, Issued: issued}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	cur, err := store.GetSecret(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := EgressCredentialChangedAt(cur); !got.Equal(clock.Now().UTC().Truncate(time.Second)) {
		t.Errorf("after the rotation: changed %v, want %v", got, clock.Now())
	}
	// Bookkeeping cannot move it.
	if _, err := b.UpdateSecretMetadata(s.ID, func(m map[string]string) { m[MetaEgressChangedAt] = "2001-01-01T00:00:00Z" }); err != nil {
		t.Fatal(err)
	}
	cur, _ = store.GetSecret(s.ID)
	if got := EgressCredentialChangedAt(cur); got.Year() == 2001 {
		t.Errorf("metadata bookkeeping moved the stamp to %v", got)
	}
	// A credential with no stamp reads as changed when it was created.
	legacy := cur
	legacy.Metadata = map[string]string{MetaEgressScheme: "bearer"}
	if got := EgressCredentialChangedAt(legacy); !got.Equal(legacy.CreatedAt.UTC()) {
		t.Errorf("an unstamped credential: %v", got)
	}
}
