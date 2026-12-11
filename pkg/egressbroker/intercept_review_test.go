package egressbroker

// What an adversarial review of the first cut of TLS interception found (Task
// 20538), each pinned by a test that fails without its fix.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/net/http2"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// lockedBuffer is a writer the scrubber's delayed release may write to.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestTheScrubberWithholdsTheSameWhateverTheBytes: whether a write's tail
// arrives at once must not say whether it begins the credential. The first cut
// withheld only a tail that could start a pattern, so an echoed guess told the
// workload, a byte at a time, whether it was right.
func TestTheScrubberWithholdsTheSameWhateverTheBytes(t *testing.T) {
	secret := "zzsecret-0123456789abcdef"
	s := newScrubber([]string{secret})
	guesses := []string{"m:" + secret[:6], "m:qqqqqq", "m:" + secret[:2] + "qqqq", "m:zzzzzz"}
	var held []int
	for _, g := range guesses {
		var out lockedBuffer
		w := newScrubWriter(&out, func() *scrubber { return s })
		text := strings.Repeat("x", 100) + g
		if _, err := w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		held = append(held, len(text)-len(out.String()))
		// The tail is released after the delay whatever it is.
		deadline := time.Now().Add(2 * time.Second)
		for out.String() != text && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if out.String() != text {
			t.Fatalf("the tail of %q was never released: %q", g, out.String())
		}
	}
	for i := range held {
		if held[i] != held[0] || held[i] == 0 {
			t.Fatalf("withheld %v bytes for the guesses %q; it must not depend on them", held, guesses)
		}
	}
}

// TestACutStreamDropsWhatTheScrubberHeld: a stream cut in the middle of a
// credential ends without the part that arrived.
func TestACutStreamDropsWhatTheScrubberHeld(t *testing.T) {
	secret := "zzsecret-0123456789abcdef"
	s := newScrubber([]string{secret})
	var out lockedBuffer
	w := newScrubWriter(&out, func() *scrubber { return s })
	_, _ = w.Write([]byte("Authorization: Bearer " + secret[:len(secret)-1]))
	w.Abort()
	time.Sleep(scrubFlushDelay + 50*time.Millisecond)
	if strings.Contains(out.String(), secret[:8]) {
		t.Fatalf("a cut stream released part of the credential: %q", out.String())
	}
	if _, err := w.Write([]byte("more")); err == nil {
		t.Error("a write after Abort was accepted")
	}
}

// deadlineConn records the deadlines set on it.
type deadlineConn struct {
	net.Conn
	mu          sync.Mutex
	read, write time.Time
}

func (d *deadlineConn) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.read = t
	d.mu.Unlock()
	return nil
}

func (d *deadlineConn) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	d.write = t
	d.mu.Unlock()
	return nil
}

func (d *deadlineConn) get() (time.Time, time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.read, d.write
}

// TestARenewalKeepsTheServersOwnTimeouts: a session renewed under a terminated
// connection moves its expiry and leaves the HTTP server's shorter idle and
// header deadlines in place; the first cut put the socket in the session's
// deadline set, and each renewal wiped them.
func TestARenewalKeepsTheServersOwnTimeouts(t *testing.T) {
	raw := &deadlineConn{}
	c := &interceptConn{Conn: raw, closed: make(chan struct{})}
	now := time.Now()
	c.setExpiry(now.Add(15 * time.Minute))
	idle := now.Add(2 * time.Minute)
	_ = c.SetReadDeadline(idle)
	c.setExpiry(now.Add(30 * time.Minute))
	if r, _ := raw.get(); !r.Equal(idle) {
		t.Fatalf("after a renewal the read deadline is %s, want the server's %s", r, idle)
	}
	_ = c.SetReadDeadline(time.Time{})
	if r, w := raw.get(); !r.Equal(now.Add(30*time.Minute)) || !w.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("no deadline of the server's own: read %s write %s, want the session's expiry", r, w)
	}
	_ = c.SetWriteDeadline(now.Add(time.Hour))
	if _, w := raw.get(); !w.Equal(now.Add(30 * time.Minute)) {
		t.Fatalf("a deadline past the session's expiry was not capped: %s", w)
	}
}

func TestBoundHostsGetNoCookiesAndNoRanges(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", false, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/login":
			http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "server-session-for-the-credential"})
			w.Header().Add("Set-Cookie2", "legacy=1")
			_, _ = io.WriteString(w, "welcome")
		case "/v1/partial":
			w.Header().Set("Content-Range", "bytes 0-5/100")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = io.WriteString(w, "abcdef")
		default:
			echoHandler(w, r)
		}
	})
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("cred", map[string]any{"scheme": "basic", "basic": map[string]any{"username": "svc",
		"password": secretValue(t, "b")}})
	f.bind("cred", httpsDest(t, "example.com", o.port, "/v1", "GET"))
	f.redeem(true)
	c := f.client(f.interceptPool(), false)

	resp, _ := get(t, c, "GET", o.url("/v1/login"), nil)
	if resp.StatusCode != http.StatusOK || len(resp.Header.Values("Set-Cookie")) != 0 ||
		len(resp.Header.Values("Set-Cookie2")) != 0 {
		t.Fatalf("the answer to a credentialed request handed the workload a session: %s %v", resp.Status, resp.Header)
	}
	// A cookie the workload has from anywhere does not reach the bound host,
	// whatever path: the destination could read it as the credential's
	// session.
	resp, _ = get(t, c, "DELETE", o.url("/admin/users/1"), http.Header{"Cookie": {"JSESSIONID=server-session"},
		"Range": {"bytes=0-5"}, "If-Range": {`"x"`}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %s", resp.Status)
	}
	got := o.requests()[1]
	if got.Header.Get("Cookie") != "" || got.Header.Get("Range") != "" || got.Header.Get("If-Range") != "" {
		t.Errorf("the bound host received Cookie %q, Range %q, If-Range %q", got.Header.Get("Cookie"),
			got.Header.Get("Range"), got.Header.Get("If-Range"))
	}
	resp, body := get(t, c, "GET", o.url("/v1/partial"), nil)
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Cloop-Egress-Verdict") != "unscrubbable" {
		t.Fatalf("a partial answer from a bound host was relayed: %s %s", resp.Status, body)
	}
}

func TestWhatAnUpstreamErrorQuotesIsNotRelayed(t *testing.T) {
	ca := newTestCA(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, "example.com")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				// An echo service: the request line back as if it were a
				// status line.
				_, _ = io.WriteString(c, line+"\r\n")
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	f := newInjFixture(t, ca, []string{"example.com"}, []int{port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	v := secretValue(t, "q")
	f.mint("cred", map[string]any{"scheme": "query", "query": map[string]any{"params": []map[string]string{
		{"name": "api_key", "value": v}}}})
	f.bind("cred", httpsDest(t, "example.com", port, ""))
	f.redeem(true)
	resp, body := get(t, f.client(f.interceptPool(), false), "GET",
		"https://example.com:"+strconv.Itoa(port)+"/x", nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("got %s: %s", resp.Status, body)
	}
	if where := leak(body+headerText(resp.Header), v); where != "" {
		t.Fatalf("the refusal quotes the credential %s: %s", where, body)
	}
	for _, ev := range f.audit.all() {
		if leak(ev.Fields(), v) != "" {
			t.Fatalf("an audit row quotes the credential: %s", ev.Fields())
		}
	}
}

func TestAnAnswerStartedBeforeThePresentationIsScrubbed(t *testing.T) {
	ca := newTestCA(t)
	release := make(chan struct{})
	var v string
	o := newOrigin(t, ca, "example.com", false, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/log" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-release
			// A log of requests, which now includes the credentialed one.
			_, _ = io.WriteString(w, "seen: Authorization: Bearer "+v+"\n")
			return
		}
		echoHandler(w, r)
	})
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	v = secretValue(t, "log")
	f.mint("cred", bearerDoc(v))
	f.bind("cred", httpsDest(t, "example.com", o.port, "/v1"))
	f.redeem(true)
	c := f.client(f.interceptPool(), false)

	logged := make(chan string, 1)
	go func() {
		resp, err := c.Get(o.url("/v2/log"))
		if err != nil {
			logged <- "error: " + err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		logged <- string(b)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(o.requests()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if resp, _ := get(t, c, "GET", o.url("/v1/x"), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("the credentialed request: %s", resp.Status)
	}
	close(release)
	select {
	case body := <-logged:
		if where := leak(body, v); where != "" || !strings.HasPrefix(body, "seen:") {
			t.Fatalf("an answer that began before the credential was presented carries it %s: %q", where, body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the log answer never ended")
	}
}

func TestAnAbnormalEndReleasesNoPartOfTheCredential(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", false, func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
		_, _ = buf.WriteString("seen: " + auth[:len(auth)-1])
		_ = buf.Flush()
	})
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	v := secretValue(t, "cut")
	f.mint("cred", bearerDoc(v))
	f.bind("cred", httpsDest(t, "example.com", o.port, ""))
	f.redeem(true)
	req, _ := http.NewRequest("GET", o.url("/x"), nil)
	resp, err := f.client(f.interceptPool(), false).Do(req)
	if err != nil {
		return
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if strings.Contains(string(body), v[:10]) {
		t.Fatalf("a cut answer released part of the credential: %q", body)
	}
}

func TestTwoContentEncodingFieldsAreReadAsOne(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "identity")
		w.Header().Add("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = io.WriteString(gz, "seen: "+r.Header.Get("Authorization"))
		_ = gz.Close()
	})
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	v := secretValue(t, "enc")
	f.mint("cred", bearerDoc(v))
	f.bind("cred", httpsDest(t, "example.com", o.port, ""))
	f.redeem(true)
	resp, body := get(t, f.client(f.interceptPool(), false), "GET", o.url("/x"), nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" || !strings.HasPrefix(body, "seen: Bearer ") {
		t.Fatalf("got %s, Content-Encoding %q, body %q", resp.Status, resp.Header.Get("Content-Encoding"), body)
	}
	if where := leak(body, v); where != "" {
		t.Fatalf("an answer encoded under its second field carries the credential %s", where)
	}
}

func TestAStreamedAnswersHeadersArriveBeforeItsBody(t *testing.T) {
	ca := newTestCA(t)
	release := make(chan struct{})
	o := newOrigin(t, ca, "example.com", false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: done\n\n")
	})
	defer close(release)
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("cred", bearerDoc(secretValue(t, "sse")))
	f.bind("cred", httpsDest(t, "example.com", o.port, ""))
	f.redeem(true)
	got := make(chan error, 1)
	go func() {
		resp, err := f.client(f.interceptPool(), false).Get(o.url("/events"))
		if err == nil {
			_ = resp.Body.Close()
		}
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the answer's headers were held back until its first body byte")
	}
}

func TestAWebSocketHandshakeEndsWithTheWorkloadsRequest(t *testing.T) {
	ca := newTestCA(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, "example.com")},
		NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Reads the handshake and never answers.
			go func(c net.Conn) {
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	f := newInjFixture(t, ca, []string{"example.com"}, []int{port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool(); opt.DialTimeout = time.Minute }))
	f.mint("cred", bearerDoc(secretValue(t, "ws")))
	d := httpsDest(t, "example.com", port, "")
	d.WebSocket = true
	f.bind("cred", d)
	f.redeem(true)

	proxyURL, err := url.Parse(f.red.ProxyURL)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: f.interceptPool()}}}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, _, err := websocket.Dial(ctx, "wss://example.com:"+strconv.Itoa(port)+"/ws",
		&websocket.DialOptions{HTTPClient: hc}); err == nil {
		t.Fatal("a handshake nobody answered completed")
	}
	hc.CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	for f.red.Session.OpenTunnels() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := f.red.Session.OpenTunnels(); n != 0 {
		t.Fatalf("%d terminated connection(s) still held after the workload hung up mid-handshake", n)
	}
}

func TestRevokingTheSessionIsWhyItsTerminatedConnectionClosed(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", false, echoHandler)
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("cred", bearerDoc(secretValue(t, "rv")))
	f.bind("cred", httpsDest(t, "example.com", o.port, ""))
	f.redeem(true)
	c := f.client(f.interceptPool(), false)
	if resp, _ := get(t, c, "GET", o.url("/x"), nil); resp.StatusCode != http.StatusOK {
		t.Fatal(resp.Status)
	}
	if n := f.red.Session.OpenTunnels(); n != 1 {
		t.Errorf("one terminated connection is counted as %d open tunnels", n)
	}
	f.broker.CloseSession(f.red.Session.ID, "grant revoked")
	f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
		for _, ev := range evs {
			if ev.Action == secretbroker.ActionEgressClose && ev.Host == "example.com" &&
				ev.Decision == secretbroker.DecisionDeny && strings.Contains(ev.Reason, "closed") {
				return true
			}
		}
		return false
	})
}

func TestASessionTerminatesABoundedNumberOfConnections(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", false, echoHandler)
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("cred", bearerDoc(secretValue(t, "n")))
	f.bind("cred", httpsDest(t, "example.com", o.port, ""))
	f.redeem(true)
	target := net.JoinHostPort("example.com", strconv.Itoa(o.port))
	var open []net.Conn
	for i := 0; i < maxInterceptedPerSession; i++ {
		tc, err := f.rawTLS(target, "example.com")
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		open = append(open, tc)
	}
	connect := func() int {
		c, err := net.DialTimeout("tcp", f.proxy.Addr(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target,
			FormatProxyCredential(f.red.Session.ID, f.red.Token))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if code := connect(); code != http.StatusTooManyRequests {
		t.Fatalf("connection %d was answered %d, want 429", maxInterceptedPerSession+1, code)
	}
	_ = open[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for connect() != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("a closed connection's slot was never given back")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestHTTP2IsBoundedOnBothSides(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", true, echoHandler)
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("cred", bearerDoc(secretValue(t, "h2")))
	f.bind("cred", httpsDest(t, "example.com", o.port, ""))
	f.redeem(true)
	target := net.JoinHostPort("example.com", strconv.Itoa(o.port))
	c := f.rawConnect(target)
	tc := tls.Client(c, &tls.Config{ServerName: "example.com", RootCAs: f.interceptPool(), NextProtos: []string{"h2"}})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if tc.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatalf("negotiated %q", tc.ConnectionState().NegotiatedProtocol)
	}
	if _, err := io.WriteString(tc, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(tc, tc)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var streams, window uint32
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if sf, ok := frame.(*http2.SettingsFrame); ok && !sf.IsAck() {
			streams, _ = sf.Value(http2.SettingMaxConcurrentStreams)
			window, _ = sf.Value(http2.SettingInitialWindowSize)
			break
		}
	}
	if streams == 0 || streams > maxInterceptStreams || window == 0 || window > interceptStreamBuffer {
		t.Errorf("the proxy lets a workload open %d streams with %d-byte windows", streams, window)
	}

	ic := &interceptedConn{p: f.proxy, sess: f.red.Session, host: "example.com", port: o.port,
		transports: map[string]*http.Transport{}}
	tr, err := ic.transportFor(nil)
	if err != nil {
		t.Fatal(err)
	}
	if tr.HTTP2 == nil || tr.HTTP2.MaxReceiveBufferPerConnection > interceptConnBuffer ||
		tr.HTTP2.MaxReceiveBufferPerStream > interceptStreamBuffer || tr.MaxConnsPerHost != interceptUpstreamConns {
		t.Errorf("what a destination may send ahead is unbounded: %+v, %d connections", tr.HTTP2, tr.MaxConnsPerHost)
	}
	if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.ServerName != "example.com" {
		t.Error("the destination is not verified for its own name")
	}
}

func TestPRIOnAnHTTP1ConnectionIsNotForwarded(t *testing.T) {
	ca := newTestCA(t)
	o := newOrigin(t, ca, "example.com", false, echoHandler)
	f := newInjFixture(t, ca, []string{"example.com"}, []int{o.port},
		withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
	f.mint("cred", bearerDoc(secretValue(t, "pri")))
	f.bind("cred", httpsDest(t, "example.com", o.port, ""))
	f.redeem(true)
	target := net.JoinHostPort("example.com", strconv.Itoa(o.port))
	tc, err := f.rawTLS(target, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(tc, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(tc), nil); err == nil && resp.StatusCode < 300 {
		t.Errorf("PRI on an HTTP/1.1 connection was answered %s", resp.Status)
	}
	if n := len(o.requests()); n != 0 {
		t.Errorf("the origin saw %d request(s)", n)
	}
}
