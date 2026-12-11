package secretbroker

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func hostSigner(t *testing.T, kind string) ssh.Signer {
	t.Helper()
	var key any
	var err error
	switch kind {
	case "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "ecdsa":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func authorized(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func hostCert(t *testing.T, ca ssh.Signer, key ssh.PublicKey, typ uint32, principals []string, after, before time.Time) *ssh.Certificate {
	t.Helper()
	c := &ssh.Certificate{Key: key, CertType: typ, ValidPrincipals: principals,
		ValidAfter: uint64(after.Unix()), ValidBefore: uint64(before.Unix())}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSSHHostPinVerifiesPlainKeys: a known_hosts pin accepts the key a line
// names for the host on its port, hashed or plain, and refuses another key,
// another host, a negated host and a revoked key — saying what was presented.
func TestSSHHostPinVerifiesPlainKeys(t *testing.T) {
	now := time.Now()
	good, other := hostSigner(t, "ed25519"), hostSigner(t, "ed25519")
	revoked := hostSigner(t, "ecdsa")
	kh := knownhosts.Line([]string{"git.example.com"}, good.PublicKey()) + "\n" +
		knownhosts.Line([]string{knownhosts.HashHostname("hashed.example.com")}, good.PublicKey()) + "\n" +
		knownhosts.Line([]string{"[alt.example.com]:2222"}, good.PublicKey()) + "\n" +
		"*.example.org,!secret.example.org " + authorized(good.PublicKey()) + "\n" +
		"@revoked * " + authorized(revoked.PublicKey()) + "\n" +
		"git.example.com " + authorized(revoked.PublicKey()) + "\n"
	pin := SSHHostPin{KnownHosts: kh}

	for _, ok := range []struct {
		host string
		port int
	}{{"git.example.com", 22}, {"GIT.example.com.", 22}, {"hashed.example.com", 22}, {"alt.example.com", 2222}, {"www.example.org", 22}} {
		if err := pin.VerifyHostKey(ok.host, ok.port, good.PublicKey(), now); err != nil {
			t.Errorf("%s:%d refused its own key: %v", ok.host, ok.port, err)
		}
	}
	for _, bad := range []struct {
		host string
		port int
		key  ssh.PublicKey
		why  string
	}{
		{"git.example.com", 22, other.PublicKey(), "names another key"},
		{"git.example.com", 2222, good.PublicKey(), "no line"},
		{"alt.example.com", 22, good.PublicKey(), "no line"},
		{"secret.example.org", 22, good.PublicKey(), "no line"},
		{"git.example.com", 22, revoked.PublicKey(), "revokes"},
	} {
		err := pin.VerifyHostKey(bad.host, bad.port, bad.key, now)
		var hk *HostKeyError
		if !errors.As(err, &hk) || !errors.Is(err, ErrHostKeyRejected) {
			t.Fatalf("%s:%d accepted %s: %v", bad.host, bad.port, ssh.FingerprintSHA256(bad.key), err)
		}
		if !strings.Contains(err.Error(), bad.why) || hk.Fingerprint != ssh.FingerprintSHA256(bad.key) {
			t.Errorf("%s:%d refused with %q, want %q and the presented key", bad.host, bad.port, err, bad.why)
		}
	}
}

// TestSSHHostPinVerifiesHostCertificates: an @cert-authority line accepts a
// host certificate its CA signed for the host while it is valid, and nothing
// else that a certificate can be.
func TestSSHHostPinVerifiesHostCertificates(t *testing.T) {
	now := time.Now()
	ca, otherCA, key := hostSigner(t, "ed25519"), hostSigner(t, "ed25519"), hostSigner(t, "ed25519")
	pin := SSHHostPin{KnownHosts: "@cert-authority *.example.com " + authorized(ca.PublicKey()) + "\n"}
	valid := func(c *ssh.Certificate) error { return pin.VerifyHostKey("git.example.com", 22, c, now) }

	if err := valid(hostCert(t, ca, key.PublicKey(), ssh.HostCert, []string{"git.example.com"}, now.Add(-time.Hour), now.Add(time.Hour))); err != nil {
		t.Fatalf("a good certificate was refused: %v", err)
	}
	if err := valid(hostCert(t, ca, key.PublicKey(), ssh.HostCert, []string{"Git.Example.com"}, now.Add(-time.Hour), now.Add(time.Hour))); err != nil {
		t.Fatalf("a principal in another case was refused: %v", err)
	}
	for name, c := range map[string]*ssh.Certificate{
		"another host":   hostCert(t, ca, key.PublicKey(), ssh.HostCert, []string{"api.example.com"}, now.Add(-time.Hour), now.Add(time.Hour)),
		"expired":        hostCert(t, ca, key.PublicKey(), ssh.HostCert, []string{"git.example.com"}, now.Add(-2*time.Hour), now.Add(-time.Hour)),
		"not yet valid":  hostCert(t, ca, key.PublicKey(), ssh.HostCert, []string{"git.example.com"}, now.Add(time.Hour), now.Add(2*time.Hour)),
		"a user cert":    hostCert(t, ca, key.PublicKey(), ssh.UserCert, []string{"git.example.com"}, now.Add(-time.Hour), now.Add(time.Hour)),
		"another CA":     hostCert(t, otherCA, key.PublicKey(), ssh.HostCert, []string{"git.example.com"}, now.Add(-time.Hour), now.Add(time.Hour)),
		"for another CA": hostCert(t, ca, key.PublicKey(), ssh.HostCert, []string{"git.example.com"}, now.Add(-time.Hour), now.Add(time.Hour)),
	} {
		if name == "for another CA" {
			// Signed by the CA, but presented for a host it is not trusted
			// for.
			if err := pin.VerifyHostKey("git.example.net", 22, c, now); err == nil {
				t.Errorf("%s: accepted", name)
			}
			continue
		}
		if err := valid(c); !errors.Is(err, ErrHostKeyRejected) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A revoked CA, and a forged signature.
	revokedPin := SSHHostPin{KnownHosts: pin.KnownHosts + "@revoked * " + authorized(ca.PublicKey()) + "\n"}
	good := hostCert(t, ca, key.PublicKey(), ssh.HostCert, []string{"git.example.com"}, now.Add(-time.Hour), now.Add(time.Hour))
	if err := revokedPin.VerifyHostKey("git.example.com", 22, good, now); err == nil {
		t.Error("a certificate from a revoked CA was accepted")
	}
	forged := *good
	forged.ValidPrincipals = []string{"git.example.com", "evil.example.com"}
	if err := pin.VerifyHostKey("git.example.com", 22, &forged, now); err == nil {
		t.Error("a certificate whose signature does not cover its principals was accepted")
	}
	// A plain key is not accepted on a CA line.
	if err := pin.VerifyHostKey("git.example.com", 22, key.PublicKey(), now); err == nil {
		t.Error("a plain key was accepted by a CA pin")
	}
}

// TestSSHHostPinVerifiesASingleKey: a host_key pin accepts its key or the key
// of its fingerprint, and no other key and no certificate.
func TestSSHHostPinVerifiesASingleKey(t *testing.T) {
	now := time.Now()
	key, other, ca := hostSigner(t, "rsa"), hostSigner(t, "ed25519"), hostSigner(t, "ed25519")
	for _, pin := range []SSHHostPin{
		{HostKey: authorized(key.PublicKey())},
		{HostKey: ssh.FingerprintSHA256(key.PublicKey())},
		{HostKey: ssh.FingerprintSHA256(key.PublicKey()) + "="},
	} {
		if err := pin.VerifyHostKey("any.example.com", 2222, key.PublicKey(), now); err != nil {
			t.Errorf("pin %q refused its key: %v", pin.HostKey, err)
		}
		if err := pin.VerifyHostKey("any.example.com", 22, other.PublicKey(), now); err == nil {
			t.Errorf("pin %q accepted another key", pin.HostKey)
		}
		cert := hostCert(t, ca, key.PublicKey(), ssh.HostCert, []string{"any.example.com"}, now.Add(-time.Hour), now.Add(time.Hour))
		if err := pin.VerifyHostKey("any.example.com", 22, cert, now); err == nil {
			t.Errorf("pin %q accepted a certificate", pin.HostKey)
		}
	}
}

// TestSSHHostPinAsksForThePinnedKeysAlgorithms: the relay offers a server the
// algorithms of the keys the pin names, so a server holding several keys
// presents the pinned one.
func TestSSHHostPinAsksForThePinnedKeysAlgorithms(t *testing.T) {
	rsaKey, edKey, ca := hostSigner(t, "rsa"), hostSigner(t, "ed25519"), hostSigner(t, "ed25519")
	for name, tc := range map[string]struct {
		pin  SSHHostPin
		host string
		port int
		want []string
	}{
		"an RSA line": {SSHHostPin{KnownHosts: "git.example.com " + authorized(rsaKey.PublicKey()) + "\n"}, "git.example.com", 22,
			[]string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}},
		"a CA and a key": {SSHHostPin{KnownHosts: "@cert-authority git.example.com " + authorized(ca.PublicKey()) + "\n" +
			"git.example.com " + authorized(edKey.PublicKey()) + "\n"}, "git.example.com", 22,
			append(append([]string(nil), sshCertAlgorithms...), ssh.KeyAlgoED25519)},
		"a single key": {SSHHostPin{HostKey: authorized(edKey.PublicKey())}, "x", 22, []string{ssh.KeyAlgoED25519}},
		"a fingerprint": {SSHHostPin{HostKey: ssh.FingerprintSHA256(edKey.PublicKey())}, "x", 22,
			sshPlainAlgorithms},
		"another port": {SSHHostPin{KnownHosts: "[git.example.com]:2222 " + authorized(rsaKey.PublicKey()) + "\n" +
			"git.example.com " + authorized(edKey.PublicKey()) + "\n"}, "git.example.com", 2222,
			[]string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}},
	} {
		if got := tc.pin.HostKeyAlgorithms(tc.host, tc.port); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// TestSSHClientAuthIsTheSchemes: each SSH scheme logs in as its user with its
// own method, and an HTTP scheme has no SSH login.
func TestSSHClientAuthIsTheSchemes(t *testing.T) {
	docs := validPayloads(t)
	parse := func(scheme AuthScheme) EgressCredential {
		t.Helper()
		doc, err := ParseEgressCredential(mustJSON(t, docs[scheme].doc), testNow)
		if err != nil {
			t.Fatalf("%s: %v", scheme, err)
		}
		return doc
	}
	for scheme, want := range map[AuthScheme]struct {
		user    string
		methods int
	}{
		AuthSSHPrivateKey:  {"git", 1},
		AuthSSHPassword:    {"deploy", 2},
		AuthSSHCertificate: {"git", 1},
	} {
		doc := parse(scheme)
		if doc.SSHUsername() != want.user {
			t.Errorf("%s logs in as %q, want %q", scheme, doc.SSHUsername(), want.user)
		}
		methods, err := doc.SSHClientAuth()
		if err != nil || len(methods) != want.methods {
			t.Errorf("%s: %d methods, %v", scheme, len(methods), err)
		}
	}
	bearer := parse(AuthBearer)
	if _, err := bearer.SSHClientAuth(); err == nil || bearer.SSHUsername() != "" {
		t.Error("an HTTP scheme has an SSH login")
	}
}

// TestDestinationForwardingIsAnSSHDestinations: the forwarding flags survive
// normalisation on an ssh destination, are refused on any other, and show in
// the destination's rendering.
func TestDestinationForwardingIsAnSSHDestinations(t *testing.T) {
	d, err := Destination{Scheme: "ssh", Host: "git.example.com", AgentForwarding: true, PortForwarding: true,
		Commands: true}.Normalize()
	if err != nil || !d.AgentForwarding || d.X11Forwarding || !d.PortForwarding || !d.Commands {
		t.Fatalf("Normalize = %+v, %v", d, err)
	}
	if s := d.String(); s != "ssh://git.example.com:22 [commands] [forwarding: agent,port]" {
		t.Errorf("String = %q", s)
	}
	for _, scheme := range []string{"https", "http"} {
		for _, d := range []Destination{
			{Scheme: scheme, Host: "api.example.com", Cleartext: scheme == "http", X11Forwarding: true},
			{Scheme: scheme, Host: "api.example.com", Cleartext: scheme == "http", Commands: true},
		} {
			if _, err := d.Normalize(); !errors.Is(err, ErrInvalidBinding) {
				t.Errorf("%s destination with SSH options = %v", scheme, err)
			}
		}
	}
}

// TestInjectionStandsOpensNothing: the relay's cheap check says whether a
// binding still presents its credential for a project — standing, the
// project's, its secret there — and writes no row and opens no payload.
func TestInjectionStandsOpensNothing(t *testing.T) {
	b, store, aud, _ := newTestBroker(t)
	ctx := t.Context()
	mintEgress(t, b, "deploy", bearerPayload(t, secretMarker(t, "d")), "")
	ib := bindTo(t, b, "deploy", "/srv/app", mustDest(t, "https://a.example.com"))
	rows := len(aud.all())
	if err := b.InjectionStands(ctx, "/srv/app", ib.ID); err != nil {
		t.Fatalf("a standing binding: %v", err)
	}
	for name, project := range map[string]string{"another project's": "/srv/other", "no project's": ""} {
		if err := b.InjectionStands(ctx, project, ib.ID); !errors.Is(err, ErrInjectionRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := b.InjectionStands(ctx, "/srv/app", "ibd_missing"); !errors.Is(err, ErrInjectionRefused) {
		t.Errorf("a binding that does not exist: %v", err)
	}
	if len(aud.all()) != rows {
		t.Errorf("the check wrote %d rows", len(aud.all())-rows)
	}
	// Deleting the secret behind it.
	s, _ := store.GetSecret(ib.SecretID)
	store.mu.Lock()
	delete(store.secrets, s.ID)
	store.mu.Unlock()
	if err := b.InjectionStands(ctx, "/srv/app", ib.ID); !errors.Is(err, ErrInjectionRefused) ||
		!strings.Contains(err.Error(), "no longer exists") {
		t.Errorf("a binding whose secret is gone: %v", err)
	}
	// An unbound one.
	mintEgress(t, b, "other", bearerPayload(t, secretMarker(t, "o")), "")
	ob := bindTo(t, b, "other", "/srv/app", mustDest(t, "https://o.example.com"))
	if _, err := b.Unbind(ctx, UnbindRequest{BindingID: ob.ID, Actor: "admin", Viewer: PrivilegedViewer("admin")}); err != nil {
		t.Fatal(err)
	}
	if err := b.InjectionStands(ctx, "/srv/app", ob.ID); !errors.Is(err, ErrInjectionRefused) || !strings.Contains(err.Error(), "unbound") {
		t.Errorf("an unbound binding: %v", err)
	}
}

// TestSSHDestinationBranchesAreValidated: an ssh destination's branches take
// the grant syntax, and no other destination may carry them.
func TestSSHDestinationBranchesAreValidated(t *testing.T) {
	d, err := Destination{Scheme: "ssh", Host: "git.example.com", Branches: []string{"cloop/*", "release/**"}}.Normalize()
	if err != nil || len(d.Branches) != 2 || d.String() != "ssh://git.example.com:22 [branches: cloop/*,release/**]" {
		t.Fatalf("Normalize = %+v (%s), %v", d, d.String(), err)
	}
	for _, bad := range [][]string{{"refs/tags/v1"}, {"a..b"}, {"x y"}, {"-lead"}} {
		if _, err := (Destination{Scheme: "ssh", Host: "git.example.com", Branches: bad}).Normalize(); !errors.Is(err, ErrInvalidBinding) {
			t.Errorf("branches %q = %v", bad, err)
		}
	}
	if _, err := (Destination{Scheme: "https", Host: "api.example.com", Branches: []string{"main"}}).Normalize(); !errors.Is(err, ErrInvalidBinding) {
		t.Errorf("an https destination with branches = %v", err)
	}
}
