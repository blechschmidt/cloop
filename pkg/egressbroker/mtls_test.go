package egressbroker

// Client certificates (Task 20539): the proxy presents the stored certificate
// in its own TLS handshake to a destination it is bound to, and to no other
// request; a certificate is checked when it is stored and warned about before
// it expires.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// clientCert issues a client certificate from ca valid from notBefore to
// notAfter, and returns it and its key as PEM.
func (ca *testCA) clientCert(t *testing.T, cn string, notBefore, notAfter time.Time) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

// newMTLSOrigin serves host over TLS, asking for client certificates from
// clients; require refuses a handshake without one. It answers with the
// certificate's common name and the Authorization field it got.
func newMTLSOrigin(t *testing.T, ca, clients *testCA, host string, require bool) *origin {
	t.Helper()
	o := &origin{host: host}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn := ""
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			cn = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		o.mu.Lock()
		o.seen = append(o.seen, seenRequest{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: cn})
		o.mu.Unlock()
		raw, _ := json.Marshal(map[string]string{"client": cn, "authorization": r.Header.Get("Authorization")})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	auth := tls.VerifyClientCertIfGiven
	if require {
		auth = tls.RequireAndVerifyClientCert
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, host)}, ClientAuth: auth, ClientCAs: clients.pool()}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	o.srv = srv
	u, _ := url.Parse(srv.URL)
	o.port, _ = strconv.Atoi(u.Port())
	return o
}

func mtlsDoc(certPEM, keyPEM string) map[string]any {
	return map[string]any{"scheme": "mtls_client_cert", "mtls_client_cert": map[string]any{
		"certificate": certPEM, "private_key": keyPEM}}
}

func TestMTLSClientCertificateIsPresentedToTheBoundHost(t *testing.T) {
	ca, clients := newTestCA(t), newTestCA(t)
	o := newMTLSOrigin(t, ca, clients, "mtls.example.com", true)
	f := newInjFixture(t, ca, []string{"mtls.example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	certPEM, keyPEM := clients.clientCert(t, "svc-billing", time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour))
	f.mint("client-cert", mtlsDoc(certPEM, keyPEM))
	f.bind("client-cert", httpsDest(t, "mtls.example.com", o.port, ""))
	f.redeem(true)
	base := scrapeValue(t, "cloop_egress_injections_total", "scheme", "mtls_client_cert")
	for _, h2 := range []bool{false, true} {
		c := f.client(f.interceptPool(), h2)
		resp, body := get(t, c, "GET", o.url("/v1/accounts"), http.Header{"Authorization": {"Bearer app-level-token-1"}})
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"client":"svc-billing"`) {
			t.Fatalf("h2=%v: %s: %s", h2, resp.Status, body)
		}
		// The workload's own Authorization is the workload's: a client
		// certificate replaces nothing in the request.
		if !strings.Contains(body, "app-level-token-1") {
			t.Errorf("h2=%v: the workload's Authorization did not reach the destination: %s", h2, body)
		}
		if l := leak(body+headerText(resp.Header), keyPEM); l != "" {
			t.Errorf("the answer carries the private key as %s", l)
		}
	}
	if d := settled(func() float64 {
		return scrapeValue(t, "cloop_egress_injections_total", "scheme", "mtls_client_cert")
	}, base, 2); d != 2 {
		t.Errorf("mtls_client_cert presentations moved by %v, want 2", d)
	}
	shown := f.presented()
	if len(shown) != 1 || !strings.Contains(strings.Join(shown[0].Values, "\x00"), "PRIVATE KEY") {
		t.Errorf("OnPresent was told %d presentation(s)", len(shown))
	}
}

func TestRevokedClientCertificateMidSessionIsNoLongerPresented(t *testing.T) {
	ca, clients := newTestCA(t), newTestCA(t)
	o := newMTLSOrigin(t, ca, clients, "mtls.example.com", false)
	f := newInjFixture(t, ca, []string{"mtls.example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	certPEM, keyPEM := clients.clientCert(t, "svc-billing", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	f.mint("client-cert", mtlsDoc(certPEM, keyPEM))
	f.bind("client-cert", httpsDest(t, "mtls.example.com", o.port, ""))
	f.redeem(true)
	c := f.client(f.interceptPool(), false)
	if _, body := get(t, c, "GET", o.url("/a"), nil); !strings.Contains(body, `"client":"svc-billing"`) {
		t.Fatalf("before the revocation: %s", body)
	}
	if err := f.sb.DeleteSecret(context.Background(), "client-cert", "test"); err != nil {
		t.Fatal(err)
	}
	// The same terminated connection: the next request goes out on a
	// connection made without the certificate.
	resp, body := get(t, c, "GET", o.url("/b"), nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"client":""`) {
		t.Fatalf("after the secret was deleted: %s: %s", resp.Status, body)
	}
}

func TestClientCertificateValidityIsCheckedOnSaveAndItsEndIsWarnedAbout(t *testing.T) {
	ca, clients := newTestCA(t), newTestCA(t)
	o := newMTLSOrigin(t, ca, clients, "mtls.example.com", true)
	f := newInjFixture(t, ca, []string{"mtls.example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	mint := func(name string, notBefore, notAfter time.Time) error {
		certPEM, keyPEM := clients.clientCert(t, name, notBefore, notAfter)
		raw, _ := json.Marshal(mtlsDoc(certPEM, keyPEM))
		_, err := f.sb.Mint(context.Background(), secretbroker.MintRequest{Name: name,
			Kind: secretbroker.KindEgressCredential, Payload: raw, Actor: "test"})
		return err
	}
	now := time.Now()
	if err := mint("expired", now.Add(-48*time.Hour), now.Add(-time.Hour)); err == nil || !strings.Contains(err.Error(), "expired at") {
		t.Errorf("an expired certificate was stored: %v", err)
	}
	if err := mint("future", now.Add(time.Hour), now.Add(48*time.Hour)); err == nil || !strings.Contains(err.Error(), "not valid until") {
		t.Errorf("a certificate not valid yet was stored: %v", err)
	}
	end := now.Add(10 * 24 * time.Hour).Truncate(time.Second)
	if err := mint("soon", now.Add(-time.Hour), end); err != nil {
		t.Fatalf("a certificate valid for ten more days: %v", err)
	}
	s, err := f.sb.DescribeSecret("soon")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := secretbroker.EgressCredentialNotAfter(s); !ok || !got.Equal(end.UTC()) {
		t.Errorf("the recorded end is %v (%v), want %v", got, ok, end)
	}
	// The mint's row warns, and so does the first use in a session.
	var mintRow, useRow string
	f.bind("soon", httpsDest(t, "mtls.example.com", o.port, ""))
	f.redeem(true)
	if resp, body := get(t, f.client(f.interceptPool(), false), "GET", o.url("/a"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", resp.Status, body)
	}
	for _, ev := range f.audit.all() {
		switch {
		case ev.Action == secretbroker.ActionEgressCredentialCreate && ev.SecretName == "soon":
			mintRow = ev.Reason
		case ev.Action == secretbroker.ActionEgressCredentialUse && ev.SecretName == "soon":
			useRow = ev.Reason
		}
	}
	for what, row := range map[string]string{"mint": mintRow, "use": useRow} {
		if !strings.Contains(row, "expires at "+end.UTC().Format(time.RFC3339)) || !strings.Contains(row, "in 9 days") &&
			!strings.Contains(row, "in 10 days") {
			t.Errorf("the %s row says %q", what, row)
		}
	}
	// A certificate with a year left is not warned about.
	if err := mint("later", now.Add(-time.Hour), now.Add(365*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, ev := range f.audit.all() {
		if ev.SecretName == "later" && strings.Contains(ev.Reason, "expires") {
			t.Errorf("a certificate a year from its end was warned about: %q", ev.Reason)
		}
	}
}

func TestADestinationRefusingTheClientCertificateIsAClearFailure(t *testing.T) {
	ca, trusted, other := newTestCA(t), newTestCA(t), newTestCA(t)
	// The destination trusts client certificates from another CA only.
	o := newMTLSOrigin(t, ca, trusted, "mtls.example.com", true)
	f := newInjFixture(t, ca, []string{"mtls.example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	certPEM, keyPEM := other.clientCert(t, "svc-billing", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	f.mint("client-cert", mtlsDoc(certPEM, keyPEM))
	f.bind("client-cert", httpsDest(t, "mtls.example.com", o.port, ""))
	f.redeem(true)
	base := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "credential_rejected")
	for _, h2 := range []bool{false, true} {
		resp, body := get(t, f.client(f.interceptPool(), h2), "GET", o.url("/a"), nil)
		if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Cloop-Egress-Verdict") != "credential_rejected" ||
			!strings.Contains(body, "refused the client certificate") {
			t.Fatalf("h2=%v: got %s %s: %s", h2, resp.Status, resp.Header.Get("X-Cloop-Egress-Verdict"), body)
		}
		if l := leak(body, keyPEM); l != "" {
			t.Errorf("the refusal carries the private key as %s", l)
		}
	}
	if got := scrapeValue(t, "cloop_egress_injection_refusals_total", "reason", "credential_rejected"); got != base+2 {
		t.Errorf("credential_rejected went from %v to %v", base, got)
	}
	if n := len(o.requests()); n != 0 {
		t.Errorf("the destination served %d request(s)", n)
	}
}

// TestConnDroppedKnowsAnEndedConnection: the failures a TLS 1.3 destination's
// lost refusal of a client certificate shows up as, and not a timeout.
func TestConnDroppedKnowsAnEndedConnection(t *testing.T) {
	for _, err := range []error{
		&net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.EPIPE)},
		&net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)},
		fmt.Errorf("round trip: %w", io.ErrUnexpectedEOF),
		errors.New("http2: client conn could not be established"),
	} {
		if !connDropped(err) {
			t.Errorf("connDropped(%v) = false", err)
		}
	}
	if connDropped(context.DeadlineExceeded) || connDropped(errors.New("x509: certificate signed by unknown authority")) {
		t.Error("a timeout or a verification failure reads as an ended connection")
	}
}
