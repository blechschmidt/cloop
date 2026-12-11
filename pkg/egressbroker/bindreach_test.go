package egressbroker

// Tests for wiring proxy-only credentials into runs (Task 20541): a session
// for a project's bindings alone, reach under a binding checked live, the
// interception CA a restoring hub process opens again from the token, and the
// watch that ends a connection within seconds of its binding.

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubca"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// loopbackReach lets a destination reached under a binding resolve to
// loopback, where the test origins listen.
func loopbackReach(t *testing.T) {
	t.Helper()
	old := boundReachCIDRs
	boundReachCIDRs = []string{"127.0.0.0/8"}
	t.Cleanup(func() { boundReachCIDRs = old })
}

// fastWatch shortens the watch's period.
func fastWatch(t *testing.T, d time.Duration) {
	t.Helper()
	old := bindingRecheckEvery
	bindingRecheckEvery = d
	t.Cleanup(func() { bindingRecheckEvery = old })
}

// trustedBearer is a bearer credential whose destination's certificate the
// proxy verifies against ca.
func trustedBearer(ca *testCA, token string) map[string]any {
	doc := bearerDoc(token)
	doc["server_ca"] = ca.pem
	return doc
}

// originDest is the https destination of an origin.
func originDest(o *origin) secretbroker.Destination {
	return secretbroker.Destination{Scheme: secretbroker.ProtocolHTTPS, Host: o.host, Port: o.port}
}

// redeemWith issues the fixture's session with req's fields set on top of the
// fixture's requester.
func (f *injFixture) redeemWith(req RedeemRequest) {
	f.t.Helper()
	req.Requester = secretbroker.Requester{ExecutorID: "exec-1", ProjectID: injProject}
	if req.RunID == "" {
		req.TaskID, req.RunID = "20541", "run-20541"
	}
	req.Actor = "test"
	red, err := f.broker.Redeem(context.Background(), req)
	if err != nil {
		f.t.Fatalf("redeem: %v", err)
	}
	f.red = red
}

// fetch fetches u through the proxy with c, returning the status and body.
func fetch(t *testing.T, c *http.Client, u string) (int, string, error) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

// TestABindingsOnlySessionReachesTheBoundDestinationsAlone: a project with no
// egress grant gets a session for its bindings, presenting the credential on
// the bound host and refusing every other; unbinding takes the reach away.
func TestABindingsOnlySessionReachesTheBoundDestinationsAlone(t *testing.T) {
	loopbackReach(t)
	ca := newTestCA(t)
	bound := newOrigin(t, ca, "api.example.com", false, echoHandler)
	other := newOrigin(t, ca, "other.example.com", false, echoHandler)
	// The fixture's grant is not redeemed: the session is the bindings'.
	f := newInjFixture(t, ca, []string{"api.example.com", "other.example.com"}, []int{bound.port, other.port},
		withGrant(func(g *Grant) { g.Hosts = []string{"nothing.example.com"}; g.CIDRs = nil }))
	f.mint("api-token", trustedBearer(ca, "bound-token-value-20541"))
	ib := f.bind("api-token", originDest(bound))
	f.redeemWith(RedeemRequest{BindingsOnly: true, Intercept: true, Reach: []secretbroker.Destination{originDest(bound)}})

	sess := f.red.Session
	if sess.GrantID != "" || !sess.BindingsOnly() {
		t.Fatalf("session grant = %q, bindings-only = %v", sess.GrantID, sess.BindingsOnly())
	}
	if len(f.red.InterceptCA) == 0 || len(f.red.InterceptHosts) != 1 ||
		f.red.InterceptHosts[0] != net.JoinHostPort("api.example.com", fmt.Sprint(bound.port)) {
		t.Fatalf("intercept CA %d bytes for %v", len(f.red.InterceptCA), f.red.InterceptHosts)
	}
	pool := f.interceptPool()
	pool.AddCert(ca.cert)
	c := f.client(pool, false)
	if code, body, err := fetch(t, c, bound.url("/v1/x")); err != nil || code != 200 {
		t.Fatalf("bound host: %d %q %v", code, body, err)
	}
	if got := bound.requests(); len(got) != 1 || got[0].Header.Get("Authorization") != "Bearer bound-token-value-20541" {
		t.Fatalf("the bound host did not get the credential: %+v", got)
	}
	if _, _, err := fetch(t, c, other.url("/")); err == nil {
		t.Fatal("a bindings-only session reached a host no binding names")
	}
	if len(other.requests()) != 0 {
		t.Fatal("a host no binding names was reached")
	}
	// No grant to re-read: renewal and the hub's recheck keep it.
	if err := f.broker.RecheckSession(sess.ID); err != nil {
		t.Fatalf("recheck: %v", err)
	}
	if _, err := f.broker.ExtendSession(context.Background(), sess.ID); err != nil {
		t.Fatalf("renew: %v", err)
	}

	if _, err := f.sb.Unbind(context.Background(), secretbroker.UnbindRequest{BindingID: ib.ID, Actor: "test",
		Viewer: secretbroker.PrivilegedViewer("test")}); err != nil {
		t.Fatal(err)
	}
	c2 := f.client(pool, false)
	if _, _, err := fetch(t, c2, bound.url("/v1/y")); err == nil {
		t.Fatal("the bound host was still reached after its binding ended")
	}
	if n := len(bound.requests()); n != 1 {
		t.Fatalf("the bound host saw %d requests, want 1", n)
	}
}

// TestBindingsOnlyRedemptionIsRefusedWithoutReach: nothing to reach, a grant
// named beside it, or no project is refused with a row.
func TestBindingsOnlyRedemptionIsRefusedWithoutReach(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "api.example.com", false, echoHandler)
	f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port})
	for name, req := range map[string]RedeemRequest{
		"no reach":     {BindingsOnly: true},
		"a grant too":  {BindingsOnly: true, GrantID: "egress_x", Reach: []secretbroker.Destination{originDest(o)}},
		"a bad reach":  {BindingsOnly: true, Reach: []secretbroker.Destination{{Scheme: "ftp", Host: "x.example.com"}}},
		"no project":   {BindingsOnly: true, Reach: []secretbroker.Destination{originDest(o)}},
		"wide reaches": {BindingsOnly: true, Reach: []secretbroker.Destination{{Scheme: "https", Host: "*"}}},
	} {
		t.Run(name, func(t *testing.T) {
			req.Requester = secretbroker.Requester{ExecutorID: "exec-1", ProjectID: injProject}
			if name == "no project" {
				req.Requester.ProjectID = ""
			}
			if _, err := f.broker.Redeem(context.Background(), req); err == nil {
				t.Fatal("redeemed")
			}
		})
	}
}

// TestAGrantSessionReachesABoundHostItsGrantDoesNotName: the destinations the
// hub checked at dispatch are reached beside the grant, for as long as a
// binding names them, and the grant's method list does not govern them.
func TestAGrantSessionReachesABoundHostItsGrantDoesNotName(t *testing.T) {
	loopbackReach(t)
	ca := newTestCA(t)
	bound := newOrigin(t, ca, "api.example.com", false, echoHandler)
	granted := newOrigin(t, ca, "granted.example.com", false, echoHandler)
	f := newInjFixture(t, ca, []string{"api.example.com", "granted.example.com"}, []int{bound.port, granted.port},
		withGrant(func(g *Grant) {
			g.Hosts = []string{"granted.example.com"}
			g.CIDRs = nil
			g.Methods = []string{"HEAD"}
		}))
	f.mint("api-token", trustedBearer(ca, "bound-token-value-20541"))
	ib := f.bind("api-token", originDest(bound))
	f.redeemWith(RedeemRequest{Intercept: true, Reach: []secretbroker.Destination{originDest(bound)}})
	if f.red.Session.GrantID == "" {
		t.Fatal("the session holds no grant")
	}
	pool := f.interceptPool()
	pool.AddCert(ca.cert)
	if code, _, err := fetch(t, f.client(pool, false), bound.url("/")); err != nil || code != 200 {
		t.Fatalf("a GET to the bound host the grant does not name: %d %v", code, err)
	}
	if _, err := f.sb.Unbind(context.Background(), secretbroker.UnbindRequest{BindingID: ib.ID, Actor: "test",
		Viewer: secretbroker.PrivilegedViewer("test")}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fetch(t, f.client(pool, false), bound.url("/again")); err == nil {
		t.Fatal("reach under a binding outlived the binding")
	}
}

// TestTheInterceptionCAKeyIsTheTokens: the key is a function of the session's
// id and token, opens the CA minted with it, and no other token's does.
func TestTheInterceptionCAKeyIsTheTokens(t *testing.T) {
	k1, err := interceptCAKey("egs_a", "token-one-20541")
	if err != nil {
		t.Fatal(err)
	}
	k1b, _ := interceptCAKey("egs_a", "token-one-20541")
	k2, _ := interceptCAKey("egs_a", "token-two-20541")
	k3, _ := interceptCAKey("egs_b", "token-one-20541")
	if !k1.Equal(k1b) {
		t.Fatal("the same id and token derived two keys")
	}
	if k1.Equal(k2) || k1.Equal(k3) {
		t.Fatal("another token or session derived the same key")
	}
	if _, err := interceptCAKey("", "x"); err == nil {
		t.Fatal("a key without a session id")
	}
	ca, err := hubca.NewInterceptCAWithKey(k1, []string{"api.example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hubca.OpenInterceptCA(ca.CertPEM(), k1b, nil); err != nil {
		t.Fatalf("the derived key does not open its CA: %v", err)
	}
	if _, err := hubca.OpenInterceptCA(ca.CertPEM(), k2, nil); err == nil {
		t.Fatal("another token's key opened the CA")
	}
}

// secondProxy is the hub process that adopts the fixture's run: a broker
// over the same grants and secret broker, recording sessions in store, and a
// proxy of its own.
func (f *injFixture) secondProxy(store *memSessionStore) (*Broker, *Proxy) {
	f.t.Helper()
	b, err := New(f.grants, WithAuditor(f.audit), WithInjector(f.injector), WithSessionStore(store))
	if err != nil {
		f.t.Fatal(err)
	}
	resolver := mapResolver{}
	for _, h := range f.hosts {
		resolver[h] = "127.0.0.1"
	}
	p, err := NewProxy(b, Options{ListenAddr: "127.0.0.1:0", Resolver: resolver})
	if err != nil {
		f.t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- p.ListenAndServe() }()
	f.t.Cleanup(func() {
		_ = p.Close()
		<-served
	})
	deadline := time.Now().Add(2 * time.Second)
	for p.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	return b, p
}

// TestARestoredSessionPresentsWithTheCAItsWorkloadTrusts: the process that
// adopts a run restores its session from the record and, on the first CONNECT
// presenting the token, opens the same interception CA — so the workload's
// trust holds, and the credential is presented as before.
func TestARestoredSessionPresentsWithTheCAItsWorkloadTrusts(t *testing.T) {
	for _, bindingsOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("bindings only %v", bindingsOnly), func(t *testing.T) {
			loopbackReach(t)
			ca := newTestCA(t)
			o := newOrigin(t, ca, "api.example.com", false, echoHandler)
			store := newMemSessionStore()
			f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port},
				func(f *injFixture) { f.brokerOpts = append(f.brokerOpts, WithSessionStore(store)) })
			f.mint("api-token", trustedBearer(ca, "bound-token-value-20541"))
			f.bind("api-token", originDest(o))
			f.redeemWith(RedeemRequest{Intercept: true, Durable: true, BindingsOnly: bindingsOnly,
				Reach: []secretbroker.Destination{originDest(o)}})
			rec := store.record(t, f.red.Session.ID)
			if string(rec.InterceptCA) != string(f.red.InterceptCA) || len(rec.Bound) != 1 {
				t.Fatalf("the record keeps CA %d bytes, bound %v", len(rec.InterceptCA), rec.Bound)
			}
			if strings.Contains(fmt.Sprintf("%+v", rec), f.red.Token) {
				t.Fatal("the record holds the token")
			}
			// The first process goes away.
			f.broker.SuspendSession(f.red.Session.ID, "the hub is shutting down")

			b2, p2 := f.secondProxy(store)
			sess, err := b2.RestoreSession(context.Background(), RestoreRequest{Record: rec, From: "member-a"})
			if err != nil {
				t.Fatalf("restore: %v", err)
			}
			if !sess.Intercepts() || sess.interceptCA() != nil {
				t.Fatalf("restored: intercepts %v, CA open %v", sess.Intercepts(), sess.interceptCA() != nil)
			}
			if sess.BindingsOnly() != bindingsOnly {
				t.Fatalf("restored bindings-only = %v", sess.BindingsOnly())
			}
			// The workload's proxy URL, now at the adopting process.
			u, _ := url.Parse(f.red.ProxyURL)
			u.Host = p2.Addr()
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(f.red.InterceptCA)
			tr := &http.Transport{Proxy: http.ProxyURL(u)}
			tr.TLSClientConfig = f.client(pool, false).Transport.(*http.Transport).TLSClientConfig
			c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
			t.Cleanup(tr.CloseIdleConnections)
			if code, body, err := fetch(t, c, o.url("/after")); err != nil || code != 200 {
				t.Fatalf("through the adopting process: %d %q %v", code, body, err)
			}
			last := o.requests()[len(o.requests())-1]
			if last.Header.Get("Authorization") != "Bearer bound-token-value-20541" {
				t.Fatalf("the adopting process did not present the credential: %q", last.Header.Get("Authorization"))
			}
			if sess.interceptCA() == nil {
				t.Fatal("the CA was not opened")
			}
		})
	}
}

// TestASwappedInterceptionCertificateOpensNothing: a record whose CA
// certificate is not the one the token's key certifies terminates nothing,
// and a CONNECT to a bound host on such a session is refused rather than
// tunnelled to the destination with nothing presented.
func TestASwappedInterceptionCertificateOpensNothing(t *testing.T) {
	other, err := hubca.NewInterceptCA([]string{"api.example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{ID: "egs_swapped", interceptPEM: other.CertPEM(), doneCh: make(chan struct{})}
	s.openIntercept("the-sessions-own-token")
	if s.interceptCA() != nil {
		t.Fatal("a certificate the token's key does not certify was opened")
	}

	ca := newTestCA(t)
	o := newOrigin(t, ca, "api.example.com", false, echoHandler)
	store := newMemSessionStore()
	f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port},
		func(f *injFixture) { f.brokerOpts = append(f.brokerOpts, WithSessionStore(store)) })
	f.mint("api-token", trustedBearer(ca, "bound-token-value-20541"))
	f.bind("api-token", originDest(o))
	f.redeemWith(RedeemRequest{Intercept: true, Durable: true})
	rec := store.record(t, f.red.Session.ID)
	rec.InterceptCA = other.CertPEM()
	f.broker.SuspendSession(f.red.Session.ID, "the hub is shutting down")
	b2, p2 := f.secondProxy(store)
	if _, err := b2.RestoreSession(context.Background(), RestoreRequest{Record: rec}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	c, err := net.DialTimeout("tcp", p2.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	target := net.JoinHostPort("api.example.com", fmt.Sprint(o.port))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target,
		FormatProxyCredential(f.red.Session.ID, f.red.Token))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("a CONNECT to a bound host whose CA could not be opened = %s, want 502", resp.Status)
	}
	if len(o.requests()) != 0 {
		t.Fatal("the destination was reached")
	}
}

// TestTheWatchEndsAConnectionWithinSecondsOfItsBinding: a terminated
// connection kept alive, a streaming answer, and the next request: unbinding
// ends the first two at the watch's next check — or at once when the hub asks
// — and the third carries nothing.
func TestTheWatchEndsAConnectionWithinSecondsOfItsBinding(t *testing.T) {
	for _, kicked := range []bool{false, true} {
		t.Run(fmt.Sprintf("kicked %v", kicked), func(t *testing.T) {
			if kicked {
				fastWatch(t, time.Hour)
			} else {
				fastWatch(t, 100*time.Millisecond)
			}
			ca := newTestCA(t)
			streaming := make(chan struct{})
			o := newOrigin(t, ca, "api.example.com", false, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/stream" {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					select {
					case <-r.Context().Done():
					case <-streaming:
					}
					return
				}
				echoHandler(w, r)
			})
			t.Cleanup(func() { close(streaming) })
			f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port})
			f.mint("api-token", trustedBearer(ca, "bound-token-value-20541"))
			ib := f.bind("api-token", originDest(o))
			f.redeem(true)

			target := net.JoinHostPort("api.example.com", fmt.Sprint(o.port))
			tc, err := f.rawTLS(target, "api.example.com")
			if err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(tc)
			fmt.Fprintf(tc, "GET /stream HTTP/1.1\r\nHost: %s\r\n\r\n", target)
			resp, err := http.ReadResponse(br, nil)
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("stream: %v %v", resp, err)
			}
			if _, err := f.sb.Unbind(context.Background(), secretbroker.UnbindRequest{BindingID: ib.ID, Actor: "test",
				Viewer: secretbroker.PrivilegedViewer("test")}); err != nil {
				t.Fatal(err)
			}
			if kicked {
				f.proxy.RecheckBindings()
			}
			_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
			start := time.Now()
			_, rerr := io.Copy(io.Discard, resp.Body)
			var nerr net.Error
			if errors.As(rerr, &nerr) && nerr.Timeout() {
				t.Fatal("the streaming answer outlived its binding by 5 s")
			}
			if took := time.Since(start); took > 3*time.Second {
				t.Fatalf("the connection ended %s after its binding", took)
			}
			// The connection is gone: a further request on it fails.
			fmt.Fprintf(tc, "GET /next HTTP/1.1\r\nHost: %s\r\n\r\n", target)
			if _, err := http.ReadResponse(br, nil); err == nil {
				t.Fatal("the terminated connection outlived its binding")
			}
			// A new connection carries nothing: the host is no longer bound,
			// so the CONNECT is a tunnel the workload's CA trust does not
			// cover.
			if _, err := f.rawTLS(target, "api.example.com"); err == nil {
				t.Fatal("a new connection was still terminated after the binding ended")
			}
		})
	}
}

// TestTheWatchEndsARelayedWebSocket: a WebSocket that presented the credential
// at its handshake is closed when its binding ends.
func TestTheWatchEndsARelayedWebSocket(t *testing.T) {
	fastWatch(t, 100*time.Millisecond)
	ca := newTestCA(t)
	o := newOrigin(t, ca, "api.example.com", false, func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "upgrade", 400)
			return
		}
		hj := w.(http.Hijacker)
		c, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = rw.Flush()
		_, _ = io.Copy(c, rw) // echo until either side goes
	})
	f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port})
	f.mint("api-token", trustedBearer(ca, "bound-token-value-20541"))
	d := originDest(o)
	d.WebSocket = true
	ib := f.bind("api-token", d)
	f.redeem(true)

	target := net.JoinHostPort("api.example.com", fmt.Sprint(o.port))
	tc, err := f.rawTLS(target, "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tc)
	fmt.Fprintf(tc, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", target)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	if _, err := tc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	if _, err := f.sb.Unbind(context.Background(), secretbroker.UnbindRequest{BindingID: ib.ID, Actor: "test",
		Viewer: secretbroker.PrivilegedViewer("test")}); err != nil {
		t.Fatal(err)
	}
	_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, rerr := br.ReadByte()
	var nerr net.Error
	if rerr == nil || (errors.As(rerr, &nerr) && nerr.Timeout()) {
		t.Fatalf("the WebSocket outlived its binding: %v", rerr)
	}
}

// unreadableStands is an injector whose binding check cannot be answered.
type unreadableStands struct{ Injector }

func (unreadableStands) InjectionStands(context.Context, string, string) error {
	return fmt.Errorf("%w: database is locked", secretbroker.ErrBindingUnreadable)
}

// TestAFailedReadEndsNoConnection: the watch reads a binding it cannot
// answer about as unknown, not ended, and leaves the connection open.
func TestAFailedReadEndsNoConnection(t *testing.T) {
	fastWatch(t, 50*time.Millisecond)
	ca := newTestCA(t)
	o := newOrigin(t, ca, "api.example.com", false, echoHandler)
	f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port},
		withInjector(func(in Injector) Injector { return unreadableStands{in} }))
	f.mint("api-token", trustedBearer(ca, "bound-token-value-20541"))
	f.bind("api-token", originDest(o))
	f.redeem(true)
	target := net.JoinHostPort("api.example.com", fmt.Sprint(o.port))
	tc, err := f.rawTLS(target, "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tc)
	for i := 0; i < 3; i++ {
		fmt.Fprintf(tc, "GET /%d HTTP/1.1\r\nHost: %s\r\n\r\n", i, target)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("request %d on a connection the watch could not judge: %v %v", i, resp, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		time.Sleep(150 * time.Millisecond)
	}
}

// TestTheWatchWritesOneCloseRowPerTunnel: a tunnel the session reached under
// a binding, ended by the watch when the binding goes, is closed once in the
// trail, with the reason.
func TestTheWatchWritesOneCloseRowPerTunnel(t *testing.T) {
	loopbackReach(t)
	fastWatch(t, 50*time.Millisecond)
	ca := newTestCA(t)
	o := newOrigin(t, ca, "api.example.com", false, echoHandler)
	f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port},
		withGrant(func(g *Grant) { g.Hosts = []string{"nothing.example.com"}; g.CIDRs = nil }))
	f.mint("api-token", trustedBearer(ca, "bound-token-value-20541"))
	ib := f.bind("api-token", originDest(o))
	// Not intercepted: the CONNECT is a tunnel the bindings reach.
	f.redeemWith(RedeemRequest{BindingsOnly: true, Reach: []secretbroker.Destination{originDest(o)}})
	c := f.rawConnect(net.JoinHostPort("api.example.com", fmt.Sprint(o.port)))
	if _, err := f.sb.Unbind(context.Background(), secretbroker.UnbindRequest{BindingID: ib.ID, Actor: "test",
		Viewer: secretbroker.PrivilegedViewer("test")}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("the tunnel outlived its binding")
	}
	f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
		for _, ev := range evs {
			if ev.Action == secretbroker.ActionEgressClose && ev.Port == o.port {
				return true
			}
		}
		return false
	})
	time.Sleep(200 * time.Millisecond)
	evs := f.audit.all()
	closes := 0
	for _, ev := range evs {
		if ev.Action == secretbroker.ActionEgressClose && ev.Port == o.port {
			closes++
			if !strings.Contains(ev.Reason, "names") && !strings.Contains(ev.Reason, "binding") {
				t.Errorf("the close row does not say why: %q", ev.Reason)
			}
		}
	}
	if closes != 1 {
		t.Fatalf("%d close rows for one tunnel", closes)
	}
}
