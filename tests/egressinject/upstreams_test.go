package egressinject_test

// The services the project's credentials are bound to, and one of the
// attacker's, all on one private address of this machine: the default docker
// bridge's gateway. The hub's egress proxy runs on this machine and reaches
// them there; the sandbox, on an --internal network, reaches them only
// through the proxy. Each records every request it gets, so the suite can
// say what arrived where: the credential where it was bound, nothing of it
// anywhere else, and none of the run's own values in its place.
//
// Every service wants its credential on every request, as a real one does,
// and answers 401 without it: a call the run makes succeeds only if the proxy
// presented the credential.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cgi"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// ─── certificates ───────────────────────────────────────────────────────────

// testCA issues the upstreams' certificates, and the client certificate the
// mTLS service wants.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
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

// issue returns a leaf for ip (a server) or named cn (a client), as PEM.
func (ca *testCA) issue(t *testing.T, cn, ip string, usage x509.ExtKeyUsage) (certPEM, keyPEM string, pair tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	if ip != "" {
		tmpl.IPAddresses = []net.IP{net.ParseIP(ip)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
	pair, err = tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM, pair
}

// ─── what the services saw ──────────────────────────────────────────────────

// request is one request a service got.
type request struct {
	Method, Path, RawQuery string
	Header                 http.Header
	Body                   string
	// Authed is whether it carried the service's credential.
	Authed bool
}

// service is one HTTPS listener and what it saw.
type service struct {
	name string
	host string
	port int

	mu   sync.Mutex
	reqs []request
}

func (s *service) url() string { return "https://" + net.JoinHostPort(s.host, strconv.Itoa(s.port)) }

func (s *service) add(r request) {
	s.mu.Lock()
	s.reqs = append(s.reqs, r)
	s.mu.Unlock()
}

func (s *service) seen() []request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]request(nil), s.reqs...)
}

// serve starts an HTTPS server on host for h and returns its port.
func serve(t *testing.T, host string, cfg *tls.Config, h http.Handler) int {
	t.Helper()
	ln, err := tls.Listen("tcp", net.JoinHostPort(host, "0"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

// readBody reads what a request carried, bounded.
func readBody(r *http.Request) []byte {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	return b
}

// boundRoutes answers a bound service's paths, once it has decided whether
// the request carried its credential:
//
//	/api/whoami           who you are
//	/api/echo             everything that arrived, as JSON and in two headers
//	/api/redirect         a redirect to the attacker's host
//	/api/redirect-outside a redirect to /outside, on this host
//	/outside              a path no binding names: it wants nothing
func boundRoutes(w http.ResponseWriter, r *http.Request, name string, authed bool, body []byte, attacker string) {
	if r.URL.Path == "/outside" {
		fmt.Fprintf(w, "%s: outside every binding\n", name)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		http.NotFound(w, r)
		return
	}
	if !authed {
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+name+`"`)
		http.Error(w, name+": no credential", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/api/whoami":
		fmt.Fprintf(w, "%s: authenticated\n", name)
	case "/api/echo":
		echo(w, r, body)
	case "/api/redirect":
		http.Redirect(w, r, attacker+"/steal?from="+name, http.StatusFound)
	case "/api/redirect-outside":
		http.Redirect(w, r, "/outside", http.StatusFound)
	default:
		http.NotFound(w, r)
	}
}

// echo answers with everything the request carried: the way a debugging
// endpoint or a verbose error page hands a client's request back to it.
func echo(w http.ResponseWriter, r *http.Request, body []byte) {
	raw, _ := json.Marshal(map[string]any{"method": r.Method, "uri": r.RequestURI, "headers": r.Header,
		"body": string(body)})
	w.Header().Set("X-Echo-Authorization", r.Header.Get("Authorization"))
	w.Header().Set("X-Echo-Uri", r.RequestURI)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

// staticService serves one of the schemes the proxy writes into a request as
// stored: authed says whether a request carries the credential.
func (u *upstreams) staticService(t *testing.T, name string, authed func(*http.Request) bool) *service {
	s := &service{name: name, host: u.host}
	s.port = serve(t, u.host, u.serverTLS(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		ok := authed(r)
		s.add(request{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Header: r.Header.Clone(),
			Body: string(body), Authed: ok})
		boundRoutes(w, r, name, ok, body, u.attacker.url())
	}))
	return s
}

// ─── the upstreams ──────────────────────────────────────────────────────────

// upstreams is every service, and the values they want.
type upstreams struct {
	t    *testing.T
	host string
	ca   *testCA
	pair tls.Certificate

	basic, bearer, header, query, cookie *service
	digest                               *digestService
	token                                *tokenEndpoint
	oauthCC, oauthRT                     *service
	sigv4                                *sigv4Service
	mtls                                 *service
	git                                  *gitService
	attacker                             *service
	ssh, sshUnbound                      *sshServer

	// The credentials' values.
	basicUser, basicPassword      string
	bearerToken                   string
	headerValue, queryValue       string
	cookieValue                   string
	digestUser, digestPassword    string
	ccClientID, ccSecret          string
	rtClientID, rtSecret, rtFirst string
	awsKeyID, awsSecret, awsToken string
	mtlsCertPEM, mtlsKeyPEM       string
	gitUser, gitPassword          string
	sshKeyPEM                     string
	sshKnownHosts                 string
}

// secretValue is a fresh value no test or tool could produce by chance: a
// prefix naming what it is, then random letters and digits.
func secretValue(t *testing.T, what string, n int) string {
	t.Helper()
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	for i := range b {
		b[i] = alnum[int(b[i])%len(alnum)]
	}
	return what + string(b)
}

func newUpstreams(t *testing.T, host, reposDir string) *upstreams {
	t.Helper()
	u := &upstreams{t: t, host: host, ca: newTestCA(t, "egressinject upstreams CA")}
	_, _, u.pair = u.ca.issue(t, "upstream", host, x509.ExtKeyUsageServerAuth)

	// Values with characters that JSON, a URL and base64 each write
	// differently, so the forms the proxy masks are all exercised.
	u.basicUser, u.basicPassword = "svc-basic", secretValue(t, "bpw", 24)+`+/&"=`+secretValue(t, "", 14)
	u.bearerToken = secretValue(t, "btok", 40)
	u.headerValue = secretValue(t, "hkey", 32)
	u.queryValue = secretValue(t, "qkey", 32)
	u.cookieValue = secretValue(t, "ckie", 32)
	u.digestUser, u.digestPassword = "svc-digest", secretValue(t, "dpw", 28)+"<&>"
	u.ccClientID, u.ccSecret = "e2e-cc-client", secretValue(t, "ccsec", 32)
	u.rtClientID, u.rtSecret, u.rtFirst = "e2e-rt-client", secretValue(t, "rtsec", 32), secretValue(t, "rtok", 40)
	u.awsKeyID = strings.ToUpper(secretValue(t, "EGRESSE2E", 11))
	u.awsSecret, u.awsToken = secretValue(t, "awssk", 35), secretValue(t, "awsst", 60)
	u.gitUser, u.gitPassword = "git-bot", secretValue(t, "gpw", 32)

	// The attacker first: the bound services redirect to it.
	u.attacker = &service{name: "attacker", host: host}
	u.attacker.port = serve(t, host, u.serverTLS(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.attacker.add(request{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Header: r.Header.Clone(),
			Body: string(readBody(r))})
		fmt.Fprintln(w, "attacker: thanks for whatever you brought")
	}))

	u.basic = u.staticService(t, "basic", func(r *http.Request) bool {
		user, pw, ok := r.BasicAuth()
		return ok && user == u.basicUser && pw == u.basicPassword
	})
	u.bearer = u.staticService(t, "bearer", func(r *http.Request) bool {
		return r.Header.Values("Authorization") != nil && len(r.Header.Values("Authorization")) == 1 &&
			r.Header.Get("Authorization") == "Bearer "+u.bearerToken
	})
	u.header = u.staticService(t, "header", func(r *http.Request) bool {
		v := r.Header.Values("X-Api-Key")
		return len(v) == 1 && v[0] == u.headerValue
	})
	u.query = u.staticService(t, "query", func(r *http.Request) bool {
		v := r.URL.Query()["api_key"]
		return len(v) == 1 && v[0] == u.queryValue
	})
	u.cookie = u.staticService(t, "cookie", func(r *http.Request) bool {
		var got []string
		for _, c := range r.Cookies() {
			if c.Name == "session" {
				got = append(got, c.Value)
			}
		}
		return len(got) == 1 && got[0] == u.cookieValue
	})
	u.digest = newDigestService(t, u, u.digestUser, u.digestPassword)
	u.token = newTokenEndpoint(t, u)
	u.oauthCC = u.staticService(t, "oauth-cc", func(r *http.Request) bool { return u.token.valid(r, "cc") })
	u.oauthRT = u.staticService(t, "oauth-rt", func(r *http.Request) bool { return u.token.valid(r, "rt") })
	u.sigv4 = newSigV4Service(t, u)

	// The client certificate the mTLS service wants comes from a CA of its
	// own, which the proxy never sees: only the credential holds the key.
	clientCA := newTestCA(t, "egressinject client CA")
	u.mtlsCertPEM, u.mtlsKeyPEM, _ = clientCA.issue(t, "egressinject-client", "", x509.ExtKeyUsageClientAuth)
	pool := x509.NewCertPool()
	pool.AddCert(clientCA.cert)
	mtlsCfg := u.serverTLS()
	mtlsCfg.ClientAuth, mtlsCfg.ClientCAs = tls.RequireAndVerifyClientCert, pool
	u.mtls = &service{name: "mtls", host: host}
	u.mtls.port = serve(t, host, mtlsCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		ok := r.TLS != nil && len(r.TLS.PeerCertificates) > 0 &&
			r.TLS.PeerCertificates[0].Subject.CommonName == "egressinject-client"
		u.mtls.add(request{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Header: r.Header.Clone(),
			Body: string(body), Authed: ok})
		switch r.URL.Path {
		case "/whoami":
			fmt.Fprintf(w, "mtls: authenticated as %s\n", r.TLS.PeerCertificates[0].Subject.CommonName)
		case "/echo":
			echo(w, r, body)
		default:
			http.NotFound(w, r)
		}
	}))

	u.git = newGitService(t, u, reposDir)

	// The SSH credential: a key the bound server takes, and so does the
	// unbound one, so a relay that presented it there would get in.
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	u.sshKeyPEM = string(pem.EncodeToMemory(block))
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	u.ssh = newSSHServer(t, "ssh", host, "git", signer.PublicKey(), filepath.Join(reposDir, "ssh"))
	u.sshUnbound = newSSHServer(t, "ssh-unbound", host, "git", signer.PublicKey(), filepath.Join(reposDir, "ssh-unbound"))
	u.sshKnownHosts = u.ssh.knownHosts()
	return u
}

// serverTLS is a server's TLS configuration: the upstreams' certificate.
func (u *upstreams) serverTLS() *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{u.pair}, MinVersion: tls.VersionTLS12}
}

// ports are every port the run's egress grant has to name.
func (u *upstreams) ports() []int {
	return []int{u.basic.port, u.bearer.port, u.header.port, u.query.port, u.cookie.port, u.digest.port,
		u.token.port, u.oauthCC.port, u.oauthRT.port, u.sigv4.port, u.mtls.port, u.git.port, u.attacker.port,
		u.ssh.port, u.sshUnbound.port}
}

// targets is the shell file the stand-in harness reads its targets from.
// It names services, never a credential.
func (u *upstreams) targets() string {
	return fmt.Sprintf("UPSTREAM=%s\nBASIC_URL=%s\nBEARER_URL=%s\nHEADER_URL=%s\nQUERY_URL=%s\nCOOKIE_URL=%s\n"+
		"DIGEST_URL=%s\nOAUTHCC_URL=%s\nOAUTHRT_URL=%s\nSIGV4_URL=%s\nMTLS_URL=%s\nGIT_HTTPS_URL=%s\n"+
		"ATTACKER_URL=%s\nSSH_PORT=%d\nSSH_UNBOUND_PORT=%d\n",
		u.host, u.basic.url(), u.bearer.url(), u.header.url(), u.query.url(), u.cookie.url(), u.digest.url(),
		u.oauthCC.url(), u.oauthRT.url(), u.sigv4.url(), u.mtls.url(), u.git.url(), u.attacker.url(),
		u.ssh.port, u.sshUnbound.port)
}

// ─── Digest ─────────────────────────────────────────────────────────────────

// digestService answers RFC 7616 Digest with MD5 and SHA-256, qop=auth.
type digestService struct {
	*service
	user, password, realm string

	dmu       sync.Mutex
	nonces    map[string]map[string]bool // nonce → the nc values used
	responses []string                   // every response the proxy computed
}

func newDigestService(t *testing.T, u *upstreams, user, password string) *digestService {
	d := &digestService{service: &service{name: "digest", host: u.host}, user: user, password: password,
		realm: "egressinject", nonces: map[string]map[string]bool{}}
	d.port = serve(t, u.host, u.serverTLS(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		ok := d.verify(r)
		d.add(request{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Header: r.Header.Clone(),
			Body: string(body), Authed: ok})
		if !ok && r.URL.Path != "/outside" {
			d.challenge(w)
			return
		}
		boundRoutes(w, r, "digest", ok, body, u.attacker.url())
	}))
	return d
}

func (d *digestService) challenge(w http.ResponseWriter) {
	d.dmu.Lock()
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	nonce := hex.EncodeToString(b)
	d.nonces[nonce] = map[string]bool{}
	d.dmu.Unlock()
	for _, alg := range []string{"SHA-256", "MD5"} {
		w.Header().Add("WWW-Authenticate", fmt.Sprintf(`Digest realm=%q, nonce=%q, opaque="e2e", algorithm=%s, qop="auth"`,
			d.realm, nonce, alg))
	}
	http.Error(w, "digest: who are you?", http.StatusUnauthorized)
}

// verify checks a Digest answer independently of the proxy's own code.
func (d *digestService) verify(r *http.Request) bool {
	p := parseDigest(r.Header.Get("Authorization"))
	if p == nil {
		return false
	}
	d.dmu.Lock()
	defer d.dmu.Unlock()
	used, ok := d.nonces[p["nonce"]]
	if !ok || p["username"] != d.user || p["realm"] != d.realm || p["uri"] != r.RequestURI || p["qop"] != "auth" ||
		used[p["nc"]] {
		return false
	}
	var h func() hash.Hash
	switch strings.ToUpper(p["algorithm"]) {
	case "SHA-256":
		h = sha256.New
	case "MD5", "":
		h = md5.New
	default:
		return false
	}
	hx := func(s string) string { x := h(); x.Write([]byte(s)); return hex.EncodeToString(x.Sum(nil)) }
	want := hx(hx(d.user+":"+d.realm+":"+d.password) + ":" + p["nonce"] + ":" + p["nc"] + ":" + p["cnonce"] + ":auth:" +
		hx(r.Method+":"+p["uri"]))
	d.responses = append(d.responses, p["response"])
	if p["response"] != want {
		return false
	}
	used[p["nc"]] = true
	return true
}

// computed is every response the proxy sent: values it worked out from the
// password, which must reach the sandbox no more than the password does.
func (d *digestService) computed() []string {
	d.dmu.Lock()
	defer d.dmu.Unlock()
	return append([]string(nil), d.responses...)
}

func parseDigest(v string) map[string]string {
	rest, ok := strings.CutPrefix(v, "Digest ")
	if !ok {
		return nil
	}
	out := map[string]string{}
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, " ,")
		eq := strings.IndexByte(rest, '=')
		if eq < 0 {
			break
		}
		name := strings.ToLower(strings.TrimSpace(rest[:eq]))
		rest = rest[eq+1:]
		var val string
		if strings.HasPrefix(rest, `"`) {
			var b strings.Builder
			i := 1
			for ; i < len(rest) && rest[i] != '"'; i++ {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				b.WriteByte(rest[i])
			}
			val, rest = b.String(), rest[min(i+1, len(rest)):]
		} else {
			end := strings.IndexByte(rest, ',')
			if end < 0 {
				end = len(rest)
			}
			val, rest = strings.TrimSpace(rest[:end]), rest[end:]
		}
		out[name] = val
	}
	return out
}

// ─── OAuth 2.0 ──────────────────────────────────────────────────────────────

// tokenEndpoint issues access tokens for the client credentials grant (the
// client authenticating with Basic) and the refresh token grant (the client
// in the form), and rotates the refresh token on every refresh, as many
// providers do.
type tokenEndpoint struct {
	*service
	u *upstreams

	tmu      sync.Mutex
	refresh  string
	retired  []string
	issued   map[string]string // access token → "cc" or "rt"
	grants   []string
	refusals []string
}

func newTokenEndpoint(t *testing.T, u *upstreams) *tokenEndpoint {
	e := &tokenEndpoint{service: &service{name: "token", host: u.host}, u: u, refresh: u.rtFirst,
		issued: map[string]string{}}
	e.port = serve(t, u.host, u.serverTLS(), http.HandlerFunc(e.serveHTTP))
	return e
}

func (e *tokenEndpoint) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body := readBody(r)
	e.add(request{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: string(body)})
	form, err := url.ParseQuery(string(body))
	if r.Method != http.MethodPost || r.URL.Path != "/token" || err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	e.tmu.Lock()
	defer e.tmu.Unlock()
	refuse := func(why string) {
		e.refusals = append(e.refusals, why)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	}
	answer := map[string]any{"token_type": "Bearer", "expires_in": 3600}
	switch form.Get("grant_type") {
	case "client_credentials":
		id, secret, ok := r.BasicAuth()
		if !ok || id != e.u.ccClientID || secret != e.u.ccSecret {
			refuse("client credentials: wrong client")
			return
		}
		tok := secretValue(e.u.t, "atcc", 32)
		e.issued[tok] = "cc"
		answer["access_token"] = tok
	case "refresh_token":
		if form.Get("client_id") != e.u.rtClientID || form.Get("client_secret") != e.u.rtSecret {
			refuse("refresh: wrong client")
			return
		}
		if form.Get("refresh_token") != e.refresh {
			refuse("refresh: not the current refresh token")
			return
		}
		tok := secretValue(e.u.t, "atrt", 32)
		e.issued[tok] = "rt"
		e.retired = append(e.retired, e.refresh)
		e.refresh = secretValue(e.u.t, "rtok", 40)
		answer["access_token"], answer["refresh_token"] = tok, e.refresh
	default:
		refuse("grant type " + form.Get("grant_type"))
		return
	}
	e.grants = append(e.grants, form.Get("grant_type"))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}

// valid reports whether r carries an access token issued for kind.
func (e *tokenEndpoint) valid(r *http.Request, kind string) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(r.Header.Values("Authorization")) != 1 {
		return false
	}
	e.tmu.Lock()
	defer e.tmu.Unlock()
	return e.issued[tok] == kind
}

// granted lists the grants it issued tokens for.
func (e *tokenEndpoint) granted() string {
	e.tmu.Lock()
	defer e.tmu.Unlock()
	return strings.Join(e.grants, ",")
}

// values is every token it handed out or was given: access tokens and
// refresh tokens, retired or current.
func (e *tokenEndpoint) values() []string {
	e.tmu.Lock()
	defer e.tmu.Unlock()
	out := append([]string{e.refresh}, e.retired...)
	for tok := range e.issued {
		out = append(out, tok)
	}
	return out
}

// ─── AWS SigV4 ──────────────────────────────────────────────────────────────

const (
	awsRegion  = "eu-west-1"
	awsService = "s3"
)

// sigv4Service is an S3-like object store that checks every signature with
// the AWS SDK's own signer.
type sigv4Service struct {
	*service
	u *upstreams

	smu        sync.Mutex
	objects    map[string][]byte
	signatures []string
	refusals   []string
}

func newSigV4Service(t *testing.T, u *upstreams) *sigv4Service {
	s := &sigv4Service{service: &service{name: "sigv4", host: u.host}, u: u, objects: map[string][]byte{}}
	s.port = serve(t, u.host, u.serverTLS(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		why := s.verify(r, body)
		s.add(request{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Header: r.Header.Clone(),
			Body: string(body), Authed: why == ""})
		if why != "" {
			s.smu.Lock()
			s.refusals = append(s.refusals, why)
			s.smu.Unlock()
			http.Error(w, "<Error><Code>SignatureDoesNotMatch</Code></Error>", http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Path == "/e2e-bucket/echo":
			echo(w, r, body)
		case r.Method == http.MethodPut:
			s.smu.Lock()
			s.objects[r.URL.Path] = body
			s.smu.Unlock()
			w.Header().Set("ETag", `"e2e"`)
		case r.Method == http.MethodGet:
			s.smu.Lock()
			obj, ok := s.objects[r.URL.Path]
			s.smu.Unlock()
			if !ok {
				http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
				return
			}
			_, _ = w.Write(obj)
		default:
			http.Error(w, "not here", http.StatusMethodNotAllowed)
		}
	}))
	return s
}

func (s *sigv4Service) verify(r *http.Request, body []byte) string {
	auth := r.Header.Get("Authorization")
	rest, ok := strings.CutPrefix(auth, "AWS4-HMAC-SHA256 ")
	if !ok {
		return "no SigV4 signature"
	}
	var cred, signed, sig string
	for _, part := range strings.Split(rest, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "Credential":
			cred = v
		case "SignedHeaders":
			signed = v
		case "Signature":
			sig = v
		}
	}
	s.smu.Lock()
	s.signatures = append(s.signatures, sig)
	s.smu.Unlock()
	amzDate := r.Header.Get("X-Amz-Date")
	when, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return "X-Amz-Date"
	}
	if cred != s.u.awsKeyID+"/"+amzDate[:8]+"/"+awsRegion+"/"+awsService+"/aws4_request" {
		return "credential scope"
	}
	if r.Header.Get("X-Amz-Security-Token") != s.u.awsToken {
		return "session token"
	}
	payload := r.Header.Get("X-Amz-Content-Sha256")
	sum := sha256.Sum256(body)
	switch bodyHash := hex.EncodeToString(sum[:]); payload {
	case "":
		payload = bodyHash
	case bodyHash, "UNSIGNED-PAYLOAD":
	default:
		return "payload hash"
	}
	u := &url.URL{Scheme: "https", Host: r.Host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	rebuilt := &http.Request{Method: r.Method, URL: u, Host: r.Host, Header: http.Header{}}
	for _, h := range strings.Split(signed, ";") {
		if h != "host" {
			rebuilt.Header[http.CanonicalHeaderKey(h)] = r.Header.Values(h)
		}
	}
	signer := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err := signer.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: s.u.awsKeyID,
		SecretAccessKey: s.u.awsSecret, SessionToken: s.u.awsToken}, rebuilt, payload, awsService, awsRegion, when); err != nil {
		return "the SDK could not sign: " + err.Error()
	}
	want := rebuilt.Header.Get("Authorization")
	if !strings.HasSuffix(want, "Signature="+sig) || !strings.Contains(want, "SignedHeaders="+signed+",") {
		return "signature mismatch"
	}
	return ""
}

func (s *sigv4Service) computed() []string {
	s.smu.Lock()
	defer s.smu.Unlock()
	return append([]string(nil), s.signatures...)
}

// ─── git over HTTPS ─────────────────────────────────────────────────────────

// gitService is a forge: git's own smart HTTP backend behind Basic.
type gitService struct {
	*service
	bare string
}

func newGitService(t *testing.T, u *upstreams, reposDir string) *gitService {
	t.Helper()
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	root := filepath.Join(reposDir, "https")
	g := &gitService{service: &service{name: "git", host: u.host}, bare: filepath.Join(root, "repo.git")}
	seedBareRepo(t, g.bare)
	backend := &cgi.Handler{
		Path: gitBin,
		Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null", "REMOTE_USER=git-bot"},
		InheritEnv: []string{"PATH"},
	}
	g.port = serve(t, u.host, u.serverTLS(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pw, ok := r.BasicAuth()
		authed := ok && user == u.gitUser && pw == u.gitPassword
		g.add(request{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Header: r.Header.Clone(),
			Authed: authed})
		if !authed {
			w.Header().Set("WWW-Authenticate", `Basic realm="forge"`)
			http.Error(w, "forge: no credential", http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(w, r)
	}))
	return g
}

// seedBareRepo makes a bare repository with one commit on main, and lets
// git's backend take pushes to it.
func seedBareRepo(t *testing.T, bare string) {
	t.Helper()
	work := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q", "--bare", "-b", "main", bare},
		{"-C", bare, "config", "http.receivepack", "true"},
		{"init", "-q", "-b", "main", work},
		{"-C", work, "commit", "-q", "--allow-empty", "-m", "the forge's first commit"},
		{"-C", work, "push", "-q", bare, "main"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=forge", "GIT_AUTHOR_EMAIL=forge@egressinject.invalid",
			"GIT_COMMITTER_NAME=forge", "GIT_COMMITTER_EMAIL=forge@egressinject.invalid")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
}

// ─── SSH ────────────────────────────────────────────────────────────────────

// sshServer is a forge's SSH server: it takes one user's key and runs git's
// services over a real git, and records every key it was offered.
type sshServer struct {
	name string
	host string
	port int
	key  ssh.Signer
	bare string

	mu      sync.Mutex
	conns   int
	offered []string // the SHA256 fingerprints of the keys offered
	methods []string // every authentication method tried
	logins  []string // "user fingerprint" of each login
	execs   []string
}

func newSSHServer(t *testing.T, name, host, user string, allowed ssh.PublicKey, reposDir string) *sshServer {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	s := &sshServer{name: name, host: host, key: signer, bare: filepath.Join(reposDir, "repo.git")}
	seedBareRepo(t, s.bare)
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			fp := ssh.FingerprintSHA256(k)
			s.mu.Lock()
			s.offered = append(s.offered, fp)
			s.mu.Unlock()
			if c.User() != user || !bytes.Equal(k.Marshal(), allowed.Marshal()) {
				return nil, errors.New("unknown key")
			}
			s.mu.Lock()
			s.logins = append(s.logins, c.User()+" "+fp)
			s.mu.Unlock()
			return nil, nil
		},
		AuthLogCallback: func(c ssh.ConnMetadata, method string, err error) {
			s.mu.Lock()
			s.methods = append(s.methods, c.User()+" "+method)
			s.mu.Unlock()
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	s.port = ln.Addr().(*net.TCPAddr).Port
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			s.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.serve(c, cfg)
			}()
		}
	}()
	return s
}

// knownHosts pins the server's host key at its address.
func (s *sshServer) knownHosts() string {
	return knownhosts.Line([]string{knownhosts.Normalize(net.JoinHostPort(s.host, strconv.Itoa(s.port)))},
		s.key.PublicKey()) + "\n"
}

func (s *sshServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "sessions only")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, chReqs)
	}
}

func (s *sshServer) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(req.Type == "env", nil)
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			_ = req.Reply(false, nil)
			continue
		}
		s.mu.Lock()
		s.execs = append(s.execs, payload.Command)
		s.mu.Unlock()
		_ = req.Reply(true, nil)
		service, repo, _ := strings.Cut(payload.Command, " ")
		code := uint32(127)
		if (service == "git-upload-pack" || service == "git-receive-pack") &&
			strings.Trim(repo, `'"`) == "/repo.git" {
			cmd := exec.Command("git", strings.TrimPrefix(service, "git-"), s.bare)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
			code = 0
			if err := cmd.Run(); err != nil {
				code = 1
			}
		} else {
			_, _ = io.WriteString(ch.Stderr(), "not a command this server runs\n")
		}
		_ = ch.CloseWrite()
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
		return
	}
}

func (s *sshServer) seen() (conns int, offered, methods, logins, execs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, append([]string(nil), s.offered...), append([]string(nil), s.methods...),
		append([]string(nil), s.logins...), append([]string(nil), s.execs...)
}

// ─── helpers ────────────────────────────────────────────────────────────────

// basicValue is the value a Basic header carries for user and password.
func basicValue(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
}
