package secretbroker

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// TestParseEgressCredentialAcceptsEveryScheme mints nothing: it checks that
// one valid document of each scheme the task names parses, says which
// protocol it authenticates to, and summarises itself without a secret.
func TestParseEgressCredentialAcceptsEveryScheme(t *testing.T) {
	payloads := validPayloads(t)
	if len(payloads) != len(AuthSchemes()) {
		t.Fatalf("fixtures cover %d schemes, AuthSchemes lists %d", len(payloads), len(AuthSchemes()))
	}
	for _, scheme := range AuthSchemes() {
		t.Run(string(scheme), func(t *testing.T) {
			p := payloads[scheme]
			doc, err := ParseEgressCredential(mustJSON(t, p.doc), testNow)
			if err != nil {
				t.Fatalf("valid %s refused: %v", scheme, err)
			}
			if doc.Scheme != scheme {
				t.Fatalf("scheme = %s, want %s", doc.Scheme, scheme)
			}
			want := ProtocolHTTPS
			if strings.HasPrefix(string(scheme), "ssh_") {
				want = ProtocolSSH
			}
			if got := scheme.Protocol(); got != want {
				t.Errorf("protocol = %q, want %q", got, want)
			}
			for _, sec := range p.secrets {
				if strings.Contains(doc.Summary(), sec) {
					t.Errorf("summary %q carries a secret", doc.Summary())
				}
			}
		})
	}
}

// TestEgressCredentialNeverFormatsItsSecrets: whatever formats or marshals a
// decoded credential by accident prints its scheme and nothing else.
func TestEgressCredentialNeverFormatsItsSecrets(t *testing.T) {
	for scheme, p := range validPayloads(t) {
		doc, err := ParseEgressCredential(mustJSON(t, p.doc), testNow)
		if err != nil {
			t.Fatalf("%s: %v", scheme, err)
		}
		inj := Injection{BindingID: "ibd_x", Credential: doc}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		injRaw, err := json.Marshal(inj)
		if err != nil {
			t.Fatal(err)
		}
		for _, out := range []string{
			fmt.Sprintf("%v", doc), fmt.Sprintf("%+v", doc), fmt.Sprintf("%#v", doc), fmt.Sprint(doc),
			string(raw), string(injRaw), fmt.Sprintf("%v", inj.Credential),
		} {
			for _, sec := range p.secrets {
				if strings.Contains(out, sec) {
					t.Errorf("%s: a formatted credential carries a secret: %q", scheme, out)
				}
			}
		}
	}
}

// TestParseEgressCredentialRefuses is the strict half: every malformed,
// contradictory or unsafe document is refused, and no refusal quotes a value.
func TestParseEgressCredentialRefuses(t *testing.T) {
	secret := secretMarker(t, "never")
	certOK, keyOK := clientCert(t, testNow.Add(-time.Hour), testNow.Add(time.Hour), x509.ExtKeyUsageClientAuth)
	_, keyOther := clientCert(t, testNow.Add(-time.Hour), testNow.Add(time.Hour), x509.ExtKeyUsageClientAuth)
	certOld, keyOld := clientCert(t, testNow.Add(-48*time.Hour), testNow.Add(-24*time.Hour), x509.ExtKeyUsageClientAuth)
	certLater, keyLater := clientCert(t, testNow.Add(time.Hour), testNow.Add(48*time.Hour), x509.ExtKeyUsageClientAuth)
	certServer, keyServer := clientCert(t, testNow.Add(-time.Hour), testNow.Add(time.Hour), x509.ExtKeyUsageServerAuth)
	sshPlain, signer := sshKey(t, "")
	sshEnc, _ := sshKey(t, "right horse")
	_, otherSigner := sshKey(t, "")
	_, hk := hostKey(t)
	kh := knownHostsFor(t, "git.example.com")
	hostCert := userCert(t, signer, ssh.HostCert, testNow.Add(-time.Hour), testNow.Add(time.Hour), "git")
	certForOther := userCert(t, otherSigner, ssh.UserCert, testNow.Add(-time.Hour), testNow.Add(time.Hour), "git")
	certExpired := userCert(t, signer, ssh.UserCert, testNow.Add(-2*time.Hour), testNow.Add(-time.Hour), "git")
	certWrongPrincipal := userCert(t, signer, ssh.UserCert, testNow.Add(-time.Hour), testNow.Add(time.Hour), "root")
	revokedOnly := "@revoked " + knownHostsFor(t, "git.example.com")

	ssh1 := func(fields map[string]any) map[string]any {
		f := map[string]any{"username": "git", "private_key": sshPlain, "known_hosts": kh}
		for k, v := range fields {
			if v == nil {
				delete(f, k)
			} else {
				f[k] = v
			}
		}
		return map[string]any{"scheme": "ssh_private_key", "ssh_private_key": f}
	}
	oauth := func(fields map[string]any) map[string]any {
		f := map[string]any{"token_url": "https://login.example.com/token", "client_id": "c", "client_secret": secret}
		for k, v := range fields {
			f[k] = v
		}
		return map[string]any{"scheme": "oauth2_client_credentials", "oauth2_client_credentials": f}
	}
	header := func(name, value string) map[string]any {
		return map[string]any{"scheme": "header", "header": map[string]any{
			"headers": []map[string]string{{"name": name, "value": value}}}}
	}
	mtls := func(c, k string) map[string]any {
		return map[string]any{"scheme": "mtls_client_cert", "mtls_client_cert": map[string]any{"certificate": c, "private_key": k}}
	}

	cases := []struct {
		name string
		raw  []byte
		doc  map[string]any
		want string
	}{
		{name: "empty", raw: []byte{}, want: "empty"},
		{name: "not json", raw: []byte("token=" + secret), want: "not an egress credential document"},
		{name: "trailing data", raw: []byte(`{"scheme":"bearer","bearer":{"token":"` + secret + `"}} {}`), want: "after the document"},
		{name: "no scheme", doc: map[string]any{"bearer": map[string]any{"token": secret}}, want: "names no scheme"},
		{name: "unknown scheme", doc: map[string]any{"scheme": "ntlm"}, want: "unknown scheme"},
		{name: "unknown field", doc: map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": secret, "tokn": "x"}}, want: "unknown field"},
		{name: "missing object", doc: map[string]any{"scheme": "bearer"}, want: "needs its"},
		{name: "two objects", doc: map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": secret},
			"basic": map[string]any{"username": "u", "password": secret}}, want: "must carry bearer's alone"},
		{name: "other scheme's object", doc: map[string]any{"scheme": "bearer", "basic": map[string]any{"username": "u", "password": secret}},
			want: "instead of its own"},
		{name: "basic colon", doc: map[string]any{"scheme": "basic", "basic": map[string]any{"username": "a:b", "password": secret}}, want: "colon"},
		{name: "basic no user", doc: map[string]any{"scheme": "basic", "basic": map[string]any{"username": "", "password": secret}}, want: "username is empty"},
		{name: "basic control", doc: map[string]any{"scheme": "basic", "basic": map[string]any{"username": "u", "password": secret + "\x00"}}, want: "control character"},
		{name: "bearer prefix", doc: map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "Bearer " + secret}}, want: "starts with"},
		{name: "bearer space", doc: map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": secret + " x"}}, want: "whitespace"},
		{name: "header host", doc: header("Host", secret), want: "routes the request"},
		{name: "header cookie", doc: header("Cookie", secret), want: "cookie scheme"},
		{name: "header length", doc: header("Content-Length", secret), want: "frames"},
		{name: "header cloop", doc: header("X-Cloop-Run", secret), want: "cloop's own"},
		{name: "header crlf", doc: header("X-Api-Key", secret+"\r\nX-Evil: 1"), want: "control character"},
		{name: "header bad name", doc: header("X Api", secret), want: "not a valid name"},
		{name: "header twice", doc: map[string]any{"scheme": "header", "header": map[string]any{"headers": []map[string]string{
			{"name": "X-Key", "value": secret}, {"name": "x-key", "value": secret}}}}, want: "repeats"},
		{name: "query bad name", doc: map[string]any{"scheme": "query", "query": map[string]any{"params": []map[string]string{
			{"name": "a&b", "value": secret}}}}, want: "letters, digits"},
		{name: "cookie semicolon", doc: map[string]any{"scheme": "cookie", "cookie": map[string]any{"cookies": []map[string]string{
			{"name": "s", "value": secret + ";admin=1"}}}}, want: "cannot carry"},
		{name: "digest quote", doc: map[string]any{"scheme": "digest", "digest": map[string]any{"username": `a"b`, "password": secret}}, want: "quote"},
		{name: "oauth http", doc: oauth(map[string]any{"token_url": "http://login.example.com/token"}), want: "https"},
		{name: "oauth userinfo", doc: oauth(map[string]any{"token_url": "https://u:p@login.example.com/token"}), want: "userinfo"},
		{name: "oauth fragment", doc: oauth(map[string]any{"token_url": "https://login.example.com/token#x"}), want: "fragment"},
		{name: "oauth localhost", doc: oauth(map[string]any{"token_url": "https://localhost/token"}), want: "loopback"},
		{name: "oauth metadata", doc: oauth(map[string]any{"token_url": "https://169.254.169.254/latest"}), want: "169.254.169.254"},
		{name: "oauth loopback v6", doc: oauth(map[string]any{"token_url": "https://[::1]/token"}), want: "loopback"},
		{name: "oauth none", doc: oauth(map[string]any{"client_auth": "none"}), want: "always authenticates"},
		{name: "oauth bad scope", doc: oauth(map[string]any{"scopes": []string{"a b"}}), want: "scope cannot carry"},
		{name: "refresh basic without secret", doc: map[string]any{"scheme": "oauth2_refresh_token", "oauth2_refresh_token": map[string]any{
			"token_url": "https://login.example.com/t", "client_id": "c", "refresh_token": secret, "client_auth": "basic"}}, want: "no client_secret"},
		{name: "refresh none with secret", doc: map[string]any{"scheme": "oauth2_refresh_token", "oauth2_refresh_token": map[string]any{
			"token_url": "https://login.example.com/t", "client_id": "c", "client_secret": secret, "refresh_token": secret,
			"client_auth": "none"}}, want: "drop the secret"},
		{name: "aws lower key id", doc: map[string]any{"scheme": "aws_sigv4", "aws_sigv4": map[string]any{
			"access_key_id": strings.ToLower(fakeAWSKeyID()), "secret_access_key": secret, "region": "us-east-1", "service": "s3"}}, want: "upper-case"},
		{name: "aws bad region", doc: map[string]any{"scheme": "aws_sigv4", "aws_sigv4": map[string]any{
			"access_key_id": fakeAWSKeyID(), "secret_access_key": secret, "region": "US East", "service": "s3"}}, want: "region"},
		{name: "mtls mismatch", doc: mtls(certOK, keyOther), want: "does not match"},
		{name: "mtls expired", doc: mtls(certOld, keyOld), want: "expired"},
		{name: "mtls not yet", doc: mtls(certLater, keyLater), want: "not valid until"},
		{name: "mtls server only", doc: mtls(certServer, keyServer), want: "clientAuth"},
		{name: "mtls encrypted", doc: mtls(certOK, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"), want: "encrypted"},
		{name: "mtls junk", doc: mtls("not pem", keyOK), want: "not PEM"},
		{name: "mtls key in cert", doc: mtls(keyOK, keyOK), want: "only CERTIFICATE"},
		{name: "ssh no pin", doc: ssh1(map[string]any{"known_hosts": nil}), want: "needs a host pin"},
		{name: "ssh both pins", doc: ssh1(map[string]any{"host_key": hk}), want: "both"},
		{name: "ssh encrypted no passphrase", doc: ssh1(map[string]any{"private_key": sshEnc}), want: "give its passphrase"},
		{name: "ssh wrong passphrase", doc: ssh1(map[string]any{"private_key": sshEnc, "passphrase": "wrong horse"}), want: "does not open"},
		{name: "ssh passphrase on plain", doc: ssh1(map[string]any{"passphrase": "x"}), want: "not encrypted"},
		{name: "ssh bad username", doc: ssh1(map[string]any{"username": "-oProxyCommand=x"}), want: "dash"},
		{name: "ssh not a key", doc: ssh1(map[string]any{"private_key": secret}), want: "not a private key"},
		{name: "known_hosts garbage", doc: ssh1(map[string]any{"known_hosts": "git.example.com ssh-ed25519 notbase64!!"}), want: "does not parse"},
		{name: "known_hosts revoked only", doc: ssh1(map[string]any{"known_hosts": revokedOnly}), want: "no host key entry"},
		{name: "host_key md5", doc: ssh1(map[string]any{"known_hosts": nil, "host_key": "MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48"}), want: "MD5"},
		{name: "host_key bad sha", doc: ssh1(map[string]any{"known_hosts": nil, "host_key": "SHA256:short"}), want: "SHA256 fingerprint"},
		{name: "host_key cert", doc: ssh1(map[string]any{"known_hosts": nil, "host_key": hostCert}), want: "certificate"},
		{name: "ssh password empty", doc: map[string]any{"scheme": "ssh_password", "ssh_password": map[string]any{
			"username": "u", "password": "", "known_hosts": kh}}, want: "password is empty"},
		{name: "ssh cert host type", doc: map[string]any{"scheme": "ssh_certificate", "ssh_certificate": map[string]any{
			"username": "git", "certificate": hostCert, "private_key": sshPlain, "known_hosts": kh}}, want: "host certificate"},
		{name: "ssh cert other key", doc: map[string]any{"scheme": "ssh_certificate", "ssh_certificate": map[string]any{
			"username": "git", "certificate": certForOther, "private_key": sshPlain, "known_hosts": kh}}, want: "another key"},
		{name: "ssh cert expired", doc: map[string]any{"scheme": "ssh_certificate", "ssh_certificate": map[string]any{
			"username": "git", "certificate": certExpired, "private_key": sshPlain, "known_hosts": kh}}, want: "expired"},
		{name: "ssh cert principal", doc: map[string]any{"scheme": "ssh_certificate", "ssh_certificate": map[string]any{
			"username": "git", "certificate": certWrongPrincipal, "private_key": sshPlain, "known_hosts": kh}}, want: "principal"},
		{name: "ssh cert is a key", doc: map[string]any{"scheme": "ssh_certificate", "ssh_certificate": map[string]any{
			"username": "git", "certificate": hk, "private_key": sshPlain, "known_hosts": kh}}, want: "not a certificate"},
		{name: "server_ca on ssh", doc: func() map[string]any { d := ssh1(nil); d["server_ca"] = certOK; return d }(), want: "server_ca applies"},
		{name: "server_ca junk", doc: map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": secret}, "server_ca": "nope"}, want: "not PEM"},
		{name: "too large", raw: []byte(`{"scheme":"bearer","bearer":{"token":"` + strings.Repeat("a", MaxEgressCredentialBytes) + `"}}`), want: "more than"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.raw
			if raw == nil {
				raw = mustJSON(t, tc.doc)
			}
			_, err := ParseEgressCredential(raw, testNow)
			if err == nil {
				t.Fatalf("accepted; want a refusal mentioning %q", tc.want)
			}
			if !errors.Is(err, ErrInvalidEgressCredential) || !errors.Is(err, ErrMalformedPayload) {
				t.Errorf("error %v does not wrap ErrInvalidEgressCredential and ErrMalformedPayload", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "right horse") {
				t.Errorf("error quotes a secret: %q", err)
			}
		})
	}
}

// TestKnownHostsCoverage is OpenSSH's host matching: the candidate is "host"
// on port 22 and "[host]:port" elsewhere, patterns glob, a negation rules an
// entry out, and a hashed name matches by its HMAC.
func TestKnownHostsCoverage(t *testing.T) {
	pub, _ := hostKey(t)
	text := strings.Join([]string{
		knownhosts.Line([]string{"git.example.com"}, pub),
		knownhosts.Line([]string{"[alt.example.com]:2222"}, pub),
		knownhosts.Line([]string{"*.build.example.com", "!secret.build.example.com"}, pub),
		knownhosts.Line([]string{knownhosts.HashHostname("hidden.example.com")}, pub),
		"@revoked " + knownhosts.Line([]string{"revoked.example.com"}, pub),
	}, "\n")
	entries, err := parseKnownHostsPatterns("known_hosts", text)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host string
		port int
		want bool
	}{
		{"git.example.com", 22, true},
		{"git.example.com", 2222, false},
		{"alt.example.com", 2222, true},
		{"alt.example.com", 22, false},
		{"ci.build.example.com", 22, true},
		{"secret.build.example.com", 22, false},
		{"hidden.example.com", 22, true},
		{"revoked.example.com", 22, false},
		{"other.example.com", 22, false},
	} {
		if got := knownHostsCovers(entries, tc.host, tc.port); got != tc.want {
			t.Errorf("covers(%s:%d) = %v, want %v", tc.host, tc.port, got, tc.want)
		}
	}
}

// TestMintEgressCredential: a valid document mints as egress_credential.create
// with what a binding needs recorded from the payload — and no caller, of this
// kind or another, can write those metadata keys itself. An invalid one is a
// create denial whose reason quotes nothing.
func TestMintEgressCredential(t *testing.T) {
	b, _, aud, _ := newTestBroker(t)
	token := secretMarker(t, "tok")
	s, err := b.Mint(t.Context(), MintRequest{
		Name: "api-token", Kind: KindEgressCredential, Payload: bearerPayload(t, token), Actor: "alice",
		Metadata: map[string]string{MetaEgressScheme: "ssh_password", "ticket": "SEC-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Metadata[MetaEgressScheme]; got != "bearer" {
		t.Errorf("recorded scheme = %q, want bearer (from the payload, not the caller)", got)
	}
	if s.Metadata["ticket"] != "SEC-1" {
		t.Errorf("caller's own metadata dropped: %v", s.Metadata)
	}
	creates := aud.byAction(ActionEgressCredentialCreate)
	if len(creates) != 1 || creates[0].Decision != DecisionAllow || creates[0].SecretID != s.ID {
		t.Fatalf("create rows = %+v", creates)
	}
	if len(aud.byAction(ActionMint)) != 0 {
		t.Errorf("a proxy-only mint also wrote secret.mint")
	}

	kh := knownHostsFor(t, "git.example.com")
	sshPEM, _ := sshKey(t, "")
	sshDoc := mustJSON(t, map[string]any{"scheme": "ssh_private_key", "ssh_private_key": map[string]any{
		"username": "git", "private_key": sshPEM, "known_hosts": kh}})
	ss := mintEgress(t, b, "deploy-key", sshDoc, "")
	if ss.Metadata[MetaEgressSSHPin] != "known_hosts" || !strings.Contains(ss.Metadata[MetaEgressSSHHosts], "git.example.com") {
		t.Errorf("ssh metadata = %v", ss.Metadata)
	}

	env, err := b.Mint(t.Context(), MintRequest{
		Name: "plain-env", Kind: KindEnv, Payload: []byte(`{"A":"b"}`), Actor: "alice",
		Metadata: map[string]string{MetaEgressScheme: "bearer", MetaEgressSSHPin: "host_key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for k := range env.Metadata {
		if strings.HasPrefix(k, metaEgressPrefix) {
			t.Errorf("an env secret kept the reserved key %s", k)
		}
	}

	_, err = b.Mint(t.Context(), MintRequest{
		Name: "bad", Kind: KindEgressCredential, Actor: "alice",
		Payload: mustJSON(t, map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": "Bearer " + token}}),
	})
	if !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("invalid payload: err = %v, want ErrInvalidSecret", err)
	}
	denied := aud.byAction(ActionEgressCredentialCreate)
	last := denied[len(denied)-1]
	if last.Decision != DecisionDeny || strings.Contains(last.Reason, token) || strings.Contains(err.Error(), token) {
		t.Errorf("refused mint: row %+v, err %v", last, err)
	}
	if _, err := b.DescribeSecret("bad"); err == nil {
		t.Error("a refused payload was stored")
	}
}
