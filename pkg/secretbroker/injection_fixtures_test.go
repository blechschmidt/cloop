package secretbroker

// Test doubles and fixtures for proxy-only credentials (Task 20537): the
// BindingStore half of memStore, and generated payloads for every scheme.
//
// Keys, certificates and AWS-shaped identifiers are generated when a test
// runs, never written out as literals: a realistic fake credential in the
// source is something push protection refuses and scanners report.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// ─── memStore as a BindingStore ────────────────────────────────────────────

func (m *memStore) PutInjectionBinding(ib InjectionBinding, conflicts func([]InjectionBinding) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.bindings[ib.ID]; dup {
		return fmt.Errorf("binding %s already exists", ib.ID)
	}
	if _, ok := m.secrets[ib.SecretID]; !ok {
		return fmt.Errorf("%w: %s", ErrSecretNotFound, ib.SecretID)
	}
	if conflicts != nil {
		var standing []InjectionBinding
		for _, other := range m.bindings {
			if other.ProjectID == ib.ProjectID && other.Standing() {
				standing = append(standing, other)
			}
		}
		if err := conflicts(standing); err != nil {
			return err
		}
	}
	ib.Destinations = append([]Destination(nil), ib.Destinations...)
	m.bindings[ib.ID] = ib
	return nil
}

func (m *memStore) GetInjectionBinding(id string) (InjectionBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ib, ok := m.bindings[id]
	if !ok {
		return InjectionBinding{}, fmt.Errorf("%w: %s", ErrBindingNotFound, id)
	}
	return ib, nil
}

func (m *memStore) ListInjectionBindings() ([]InjectionBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]InjectionBinding, 0, len(m.bindings))
	for _, ib := range m.bindings {
		out = append(out, ib)
	}
	return out, nil
}

func (m *memStore) UnbindInjectionBinding(id string, at time.Time, by string, cause UnbindCause, reason string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ib, ok := m.bindings[id]
	if !ok {
		return false, fmt.Errorf("%w: %s", ErrBindingNotFound, id)
	}
	if !ib.UnboundAt.IsZero() {
		return false, nil
	}
	ib.UnboundAt, ib.UnboundBy, ib.UnboundCause, ib.UnboundReason = at, by, cause, reason
	m.bindings[id] = ib
	return true, nil
}

// ─── payloads ──────────────────────────────────────────────────────────────

// testNow is newTestBroker's clock.
var testNow = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// secretMarker returns a value unique to one test that no message, row or
// file may ever contain.
func secretMarker(t *testing.T, label string) string {
	t.Helper()
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("zz%s%x", label, buf)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// bearerPayload is a bearer credential holding token.
func bearerPayload(t *testing.T, token string) []byte {
	return mustJSON(t, map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": token}})
}

// fakeAWSKeyID is shaped like an access key id without being written as one.
func fakeAWSKeyID() string { return "AK" + "IA" + strings.Repeat("T", 16) }

// clientCert generates a self-signed client certificate valid around testNow,
// with the given extended key usages, and its PEM private key.
func clientCert(t *testing.T, notBefore, notAfter time.Time, eku ...x509.ExtKeyUsage) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "cloop test client"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

// sshKey generates an Ed25519 key in OpenSSH form, encrypted when passphrase
// is set, and its signer.
func sshKey(t *testing.T, passphrase string) (string, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), signer
}

// hostKey generates a host key and returns its authorized_keys line.
func hostKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sp, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
}

// knownHostsFor returns a known_hosts line pinning a fresh key for hosts.
func knownHostsFor(t *testing.T, hosts ...string) string {
	t.Helper()
	pub, _ := hostKey(t)
	return knownhosts.Line(hosts, pub)
}

// userCert certifies signer's key for principals, valid between the times,
// signed by a fresh CA.
func userCert(t *testing.T, signer ssh.Signer, certType uint32, after, before time.Time, principals ...string) string {
	t.Helper()
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key: signer.PublicKey(), CertType: certType, KeyId: "cloop-test",
		ValidPrincipals: principals,
		ValidAfter:      uint64(after.Unix()), ValidBefore: uint64(before.Unix()),
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
}

// validPayloads returns one valid document per scheme, and for each the
// values that are its secrets.
func validPayloads(t *testing.T) map[AuthScheme]struct {
	doc     map[string]any
	secrets []string
} {
	t.Helper()
	certPEM, keyPEM := clientCert(t, testNow.Add(-time.Hour), testNow.Add(24*time.Hour), x509.ExtKeyUsageClientAuth)
	sshPEM, signer := sshKey(t, "")
	encPEM, _ := sshKey(t, "open sesame")
	cert := userCert(t, signer, ssh.UserCert, testNow.Add(-time.Hour), testNow.Add(time.Hour), "git")
	_, hk := hostKey(t)
	kh := knownHostsFor(t, "git.example.com", "[git.example.com]:2222")

	type entry = struct {
		doc     map[string]any
		secrets []string
	}
	pw := secretMarker(t, "pw")
	tok := secretMarker(t, "tok")
	hv := secretMarker(t, "hv")
	qv := secretMarker(t, "qv")
	cv := secretMarker(t, "cv")
	cs := secretMarker(t, "cs")
	rt := secretMarker(t, "rt")
	sak := secretMarker(t, "sak") + strings.Repeat("x", 16)
	st := secretMarker(t, "st")
	return map[AuthScheme]entry{
		AuthBasic: {map[string]any{"scheme": "basic", "basic": map[string]any{"username": "svc-bot", "password": pw}}, []string{pw}},
		AuthBearer: {map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": tok},
			"server_ca": certPEM}, []string{tok}},
		AuthHeader: {map[string]any{"scheme": "header", "header": map[string]any{"headers": []map[string]string{
			{"name": "X-Api-Key", "value": hv}, {"name": "Authorization", "value": "Token " + hv}}}}, []string{hv}},
		AuthQuery: {map[string]any{"scheme": "query", "query": map[string]any{"params": []map[string]string{
			{"name": "api_key", "value": qv}}}}, []string{qv}},
		AuthCookie: {map[string]any{"scheme": "cookie", "cookie": map[string]any{"cookies": []map[string]string{
			{"name": "session", "value": cv}}}}, []string{cv}},
		AuthDigest: {map[string]any{"scheme": "digest", "digest": map[string]any{"username": "svc", "password": pw}}, []string{pw}},
		AuthOAuth2ClientCredentials: {map[string]any{"scheme": "oauth2_client_credentials", "oauth2_client_credentials": map[string]any{
			"token_url": "https://login.example.com/oauth2/token", "client_id": "cloop-ci", "client_secret": cs,
			"scopes": []string{"read:api", "write:api"}, "audience": "https://api.example.com", "client_auth": "post"}}, []string{cs}},
		AuthOAuth2RefreshToken: {map[string]any{"scheme": "oauth2_refresh_token", "oauth2_refresh_token": map[string]any{
			"token_url": "https://login.example.com/token", "client_id": "cloop-ci", "refresh_token": rt}}, []string{rt}},
		AuthAWSSigV4: {map[string]any{"scheme": "aws_sigv4", "aws_sigv4": map[string]any{
			"access_key_id": fakeAWSKeyID(), "secret_access_key": sak, "session_token": st,
			"region": "eu-central-1", "service": "execute-api"}}, []string{sak, st}},
		AuthMTLSClientCert: {map[string]any{"scheme": "mtls_client_cert", "mtls_client_cert": map[string]any{
			"certificate": certPEM, "private_key": keyPEM}}, []string{pemBody(keyPEM)}},
		AuthSSHPrivateKey: {map[string]any{"scheme": "ssh_private_key", "ssh_private_key": map[string]any{
			"username": "git", "private_key": encPEM, "passphrase": "open sesame", "known_hosts": kh}},
			[]string{pemBody(encPEM), "open sesame"}},
		AuthSSHPassword: {map[string]any{"scheme": "ssh_password", "ssh_password": map[string]any{
			"username": "deploy", "password": pw, "host_key": hk}}, []string{pw}},
		AuthSSHCertificate: {map[string]any{"scheme": "ssh_certificate", "ssh_certificate": map[string]any{
			"username": "git", "certificate": cert, "private_key": sshPEM, "known_hosts": kh}}, []string{pemBody(sshPEM)}},
	}
}

// pemBody is a distinctive slice of a PEM block's base64 body.
func pemBody(p string) string {
	lines := strings.Split(strings.TrimSpace(p), "\n")
	if len(lines) < 3 {
		return p
	}
	return lines[1]
}

// mintEgress mints an egress_credential and fails the test if it is refused.
func mintEgress(t *testing.T, b *Broker, name string, payload []byte, owner string) Secret {
	t.Helper()
	s, err := b.Mint(t.Context(), MintRequest{
		Name: name, Kind: KindEgressCredential, Payload: append([]byte(nil), payload...),
		Actor: "test", Owner: owner, Personal: owner != "",
	})
	if err != nil {
		t.Fatalf("mint %s: %v", name, err)
	}
	return s
}

// allowAll is a project authority that allows every bind.
var allowAll = ProjectAuthorityFunc(func(string, Secret) error { return nil })

// openReach is a reach under which every destination is reachable.
func openReach(project string) ProjectReach {
	return ProjectReach{ProjectID: project, Unfiltered: true}
}

// mustDest parses a destination and fails the test if it is refused.
func mustDest(t *testing.T, raw string, methods ...string) Destination {
	t.Helper()
	d, err := ParseDestination(raw, methods...)
	if err != nil {
		t.Fatalf("destination %s: %v", raw, err)
	}
	return d
}

// bindTo binds a secret to a project's destinations with open reach.
func bindTo(t *testing.T, b *Broker, secret, project string, dests ...Destination) InjectionBinding {
	t.Helper()
	ib, err := b.Bind(t.Context(), BindRequest{
		SecretRef: secret, ProjectID: project, Destinations: dests, Actor: "test",
		Viewer: Viewer{Identity: "maintainer@corp"}, Authority: allowAll, Reach: openReach(project),
	})
	if err != nil {
		t.Fatalf("bind %s to %s: %v", secret, project, err)
	}
	return ib
}
