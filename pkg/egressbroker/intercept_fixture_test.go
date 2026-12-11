package egressbroker

// The fixture the interception tests share (Task 20538): origins with
// certificates from a CA of the test's own, a real secret broker over the
// in-memory test store holding the credentials and their bindings, a proxy
// whose resolver sends the test's host names to loopback, and a session
// redeemed for interception.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretbroker/secretbrokertest"
)

const injProject = "/srv/app"

// mapResolver answers each name with one address.
type mapResolver map[string]string

func (m mapResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := m[strings.ToLower(strings.TrimSuffix(host, "."))]; ok {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, fmt.Errorf("no such host %s", host)
}

// testCA issues the origins' certificates.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "origin test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

func (ca *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// leaf issues a server certificate for names.
func (ca *testCA) leaf(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// seenRequest is what an origin received.
type seenRequest struct {
	Method, Host, Path, RawPath, RawQuery, Proto string
	Header                                       http.Header
	Body                                         string
}

// origin is a TLS server for one host name, recording what it receives.
type origin struct {
	host string
	port int
	srv  *httptest.Server
	mu   sync.Mutex
	seen []seenRequest
}

func (o *origin) requests() []seenRequest {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]seenRequest(nil), o.seen...)
}

func (o *origin) url(path string) string {
	return "https://" + net.JoinHostPort(o.host, strconv.Itoa(o.port)) + path
}

// newOrigin serves handler over TLS for host with a certificate from ca.
func newOrigin(t *testing.T, ca *testCA, host string, h2 bool, handler http.HandlerFunc) *origin {
	t.Helper()
	o := &origin{host: host}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		o.mu.Lock()
		o.seen = append(o.seen, seenRequest{Method: r.Method, Host: r.Host, Path: r.URL.Path, RawPath: r.URL.RawPath,
			RawQuery: r.URL.RawQuery, Proto: r.Proto, Header: r.Header.Clone(), Body: string(body)})
		o.mu.Unlock()
		// The handler reads the body as it arrived.
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		handler(w, r)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, host)}}
	srv.EnableHTTP2 = h2
	srv.StartTLS()
	t.Cleanup(srv.Close)
	o.srv = srv
	u, _ := url.Parse(srv.URL)
	o.port, _ = strconv.Atoi(u.Port())
	return o
}

// echoHandler answers with what it received: every request header in the
// body as JSON, the query, and the Authorization, Cookie and X-Api-Key fields
// copied into response headers.
func echoHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Echo-Authorization", r.Header.Get("Authorization"))
	w.Header().Set("X-Echo-Cookie", r.Header.Get("Cookie"))
	w.Header().Set("X-Echo-Api-Key", r.Header.Get("X-Api-Key"))
	w.Header().Set("X-Echo-Query", r.URL.RawQuery)
	raw, _ := json.Marshal(map[string]any{"headers": r.Header, "query": r.URL.RawQuery, "path": r.URL.Path})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
}

// injFixture is a proxy presenting credentials for one session.
type injFixture struct {
	t       *testing.T
	ca      *testCA
	sb      *secretbroker.Broker
	broker  *Broker
	proxy   *Proxy
	audit   *recordingAuditor
	red     *Redemption
	ports   []int
	hosts   []string
	mu      sync.Mutex
	shown   []Presented
	grant   Grant
	options Options
	clock   func() time.Time
	// injWrap, when set, wraps the secret broker before the proxy is given
	// it.
	injWrap func(Injector) Injector
	// brokerOpts are further options of the egress broker, and grants the
	// store it was built over (Task 20541).
	brokerOpts []Option
	grants     Store
	injector   Injector
}

type injOption func(*injFixture)

// withGrant narrows the egress grant the session is redeemed under.
func withGrant(fn func(*Grant)) injOption { return func(f *injFixture) { fn(&f.grant) } }

// withClock gives the broker a clock of the test's.
func withClock(fn func() time.Time) injOption { return func(f *injFixture) { f.clock = fn } }

// withProxyOptions changes the proxy's options.
func withProxyOptions(fn func(*Options)) injOption { return func(f *injFixture) { fn(&f.options) } }

// withInjector wraps the secret broker the proxy asks for credentials.
func withInjector(fn func(Injector) Injector) injOption {
	return func(f *injFixture) { f.injWrap = fn }
}

// newInjFixture builds the secret broker and the proxy, and grants the project
// egress to hosts on ports. Credentials are minted and bound with mint and bind
// before redeem is called.
func newInjFixture(t *testing.T, ca *testCA, hosts []string, ports []int, opts ...injOption) *injFixture {
	t.Helper()
	audit := &recordingAuditor{}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i*29 + 3)
	}
	cipher, err := secretbroker.NewCipherWithKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := secretbroker.New(secretbrokertest.NewStore(), secretbroker.WithCipher(cipher), secretbroker.WithAuditor(audit))
	if err != nil {
		t.Fatal(err)
	}
	f := &injFixture{t: t, ca: ca, sb: sb, audit: audit, ports: ports, hosts: hosts,
		grant: Grant{Hosts: hosts, CIDRs: []string{"127.0.0.0/8"}, Ports: ports}}
	for _, o := range opts {
		o(f)
	}
	var inj Injector = sb
	if f.injWrap != nil {
		inj = f.injWrap(sb)
	}
	bopts := []Option{WithAuditor(audit), WithInjector(inj)}
	if f.clock != nil {
		bopts = append(bopts, WithClock(f.clock))
	}
	bopts = append(bopts, f.brokerOpts...)
	f.grants, f.injector = NewMemStore(), inj
	b, err := New(f.grants, bopts...)
	if err != nil {
		t.Fatal(err)
	}
	f.broker = b
	sub, _ := secretbroker.ParseSubject("project:" + injProject)
	if _, err := b.Grant(context.Background(), GrantRequest{Subject: sub, Hosts: f.grant.Hosts, CIDRs: f.grant.CIDRs,
		Ports: f.grant.Ports, Methods: f.grant.Methods, MaxBytesUp: f.grant.MaxBytesUp, MaxBytesDown: f.grant.MaxBytesDown,
		TTL: time.Hour, Actor: "test"}); err != nil {
		t.Fatalf("grant: %v", err)
	}
	resolver := mapResolver{}
	for _, h := range hosts {
		resolver[h] = "127.0.0.1"
	}
	popts := f.options
	popts.ListenAddr = "127.0.0.1:0"
	popts.Resolver = resolver
	popts.OnPresent = func(pr Presented) {
		f.mu.Lock()
		f.shown = append(f.shown, pr)
		f.mu.Unlock()
	}
	p, err := NewProxy(b, popts)
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- p.ListenAndServe() }()
	t.Cleanup(func() {
		_ = p.Close()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Error("proxy did not stop")
		}
	})
	deadline := time.Now().Add(2 * time.Second)
	for p.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	f.proxy = p
	return f
}

// mint stores an egress credential document.
func (f *injFixture) mint(name string, doc map[string]any) {
	f.t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.sb.Mint(context.Background(), secretbroker.MintRequest{Name: name,
		Kind: secretbroker.KindEgressCredential, Payload: raw, Actor: "test"}); err != nil {
		f.t.Fatalf("mint %s: %v", name, err)
	}
}

// bind binds a credential to the project's destinations.
func (f *injFixture) bind(secret string, dests ...secretbroker.Destination) secretbroker.InjectionBinding {
	f.t.Helper()
	ib, err := f.sb.Bind(context.Background(), secretbroker.BindRequest{SecretRef: secret, ProjectID: injProject,
		Destinations: dests, Actor: "test", Viewer: secretbroker.Viewer{Identity: "maintainer@example.com"},
		Authority: secretbroker.ProjectAuthorityFunc(func(string, secretbroker.Secret) error { return nil }),
		Reach:     secretbroker.ProjectReach{ProjectID: injProject, Unfiltered: true}})
	if err != nil {
		f.t.Fatalf("bind %s: %v", secret, err)
	}
	return ib
}

// redeem issues the session, for interception unless plain is set.
func (f *injFixture) redeem(intercept bool) {
	f.t.Helper()
	red, err := f.broker.Redeem(context.Background(), RedeemRequest{
		Requester: secretbroker.Requester{ExecutorID: "exec-1", ProjectID: injProject},
		TaskID:    "20538", RunID: "run-20538", Actor: "test", Intercept: intercept,
	})
	if err != nil {
		f.t.Fatalf("redeem: %v", err)
	}
	f.red = red
}

// interceptPool trusts the session's interception CA and nothing else.
func (f *injFixture) interceptPool() *x509.CertPool {
	f.t.Helper()
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(f.red.InterceptCA) {
		f.t.Fatal("the redemption carries no interception CA")
	}
	return p
}

// client routes through the proxy and trusts roots.
func (f *injFixture) client(roots *x509.CertPool, h2 bool) *http.Client {
	f.t.Helper()
	proxyURL, err := url.Parse(f.red.ProxyURL)
	if err != nil {
		f.t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: h2, DisableCompression: true}
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	f.t.Cleanup(tr.CloseIdleConnections)
	return c
}

// presented returns what OnPresent was told.
func (f *injFixture) presented() []Presented {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Presented(nil), f.shown...)
}

// rawConnect opens a CONNECT to target through the proxy and returns the
// connection once the proxy has answered 200.
func (f *injFixture) rawConnect(target string) net.Conn {
	f.t.Helper()
	c, err := net.DialTimeout("tcp", f.proxy.Addr(), 5*time.Second)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target,
		FormatProxyCredential(f.red.Session.ID, f.red.Token))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		f.t.Fatalf("CONNECT %s: %v", target, err)
	}
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("CONNECT %s: %s", target, resp.Status)
	}
	return c
}

// rawTLS opens a terminated connection to target with the TLS server name
// sni, speaking HTTP/1.1.
func (f *injFixture) rawTLS(target, sni string) (*tls.Conn, error) {
	f.t.Helper()
	c := f.rawConnect(target)
	tc := tls.Client(c, &tls.Config{ServerName: sni, RootCAs: f.interceptPool(), NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		return nil, err
	}
	return tc, nil
}

// rawRequest writes raw bytes on a terminated connection and reads the answer.
func (f *injFixture) rawRequest(target, raw string) *http.Response {
	f.t.Helper()
	host, _, _ := net.SplitHostPort(target)
	tc, err := f.rawTLS(target, host)
	if err != nil {
		f.t.Fatalf("TLS to %s: %v", target, err)
	}
	if _, err := io.WriteString(tc, raw); err != nil {
		f.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		f.t.Fatalf("reading the answer to %q: %v", raw, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body = io.NopCloser(strings.NewReader(string(body)))
	return resp
}

// useRows returns the secret broker's use rows.
func (f *injFixture) rows(action secretbroker.Action) []secretbroker.Event {
	var out []secretbroker.Event
	for _, ev := range f.audit.all() {
		if ev.Action == action {
			out = append(out, ev)
		}
	}
	return out
}

func bearerDoc(token string) map[string]any {
	return map[string]any{"scheme": "bearer", "bearer": map[string]any{"token": token}}
}

func httpsDest(t *testing.T, host string, port int, path string, methods ...string) secretbroker.Destination {
	t.Helper()
	d, err := secretbroker.ParseDestination("https://"+net.JoinHostPort(host, strconv.Itoa(port))+path, methods...)
	if err != nil {
		t.Fatalf("destination: %v", err)
	}
	return d
}

// secretValue returns a value unique to the test, long enough to be scrubbed.
func secretValue(t *testing.T, label string) string {
	t.Helper()
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("zz%s%x", label, buf)
}
