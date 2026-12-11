package egressbroker

// The per-request schemes on the proxy's other paths (Task 20539): a
// WebSocket handshake, which goes through the same exchange on a connection
// of its own, and plain HTTP to a destination bound as cleartext.

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// wsDial opens a WebSocket to rawURL through the fixture's proxy.
func wsDial(t *testing.T, f *injFixture, rawURL string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	proxyURL, _ := url.Parse(f.red.ProxyURL)
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL),
		TLSClientConfig: tlsConfigTrusting(f.interceptPool())}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return websocket.Dial(ctx, rawURL, &websocket.DialOptions{HTTPClient: hc,
		HTTPHeader: http.Header{"Authorization": {"Bearer sandbox-ws"}}})
}

// wsEcho reads one message and answers with prefix and it.
func wsEcho(w http.ResponseWriter, r *http.Request, prefix string) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	_, msg, err := conn.Read(ctx)
	if err != nil {
		return
	}
	_ = conn.Write(ctx, websocket.MessageText, append([]byte(prefix), msg...))
	_ = conn.Close(websocket.StatusNormalClosure, "")
}

// roundTripWS sends hello and returns the answer.
func roundTripWS(t *testing.T, conn *websocket.Conn) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	_, msg, err := conn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return string(msg)
}

func TestWebSocketHandshakesCarryPerRequestSchemes(t *testing.T) {
	t.Run("digest, answering the handshake's challenge on a new connection", func(t *testing.T) {
		password := secretValue(t, "wsdigest")
		d := newDigestServer(t, password, []string{"SHA-256"}, "auth")
		ca := newTestCA(t)
		o := newOrigin(t, ca, "api.example.com", false, func(w http.ResponseWriter, r *http.Request) {
			d.mu.Lock()
			d.auths = append(d.auths, r.Header.Get("Authorization"))
			why := "no answer"
			if strings.HasPrefix(r.Header.Get("Authorization"), "Digest ") {
				why, _ = d.verify(r, nil)
			}
			if why != "" {
				d.challenge(w, false)
				d.mu.Unlock()
				return
			}
			d.accepted++
			d.mu.Unlock()
			// The destination's own hash, which must not reach the run.
			w.Header().Set("Authentication-Info", `rspauth="0123456789abcdef0123456789abcdef", nextnonce="n2"`)
			wsEcho(w, r, "digest-ok:")
		})
		f := newInjFixture(t, ca, []string{"api.example.com"}, []int{o.port},
			withProxyOptions(func(opt *Options) { opt.UpstreamRoots = ca.pool() }))
		f.mint("digest-cred", map[string]any{"scheme": "digest", "digest": map[string]any{
			"username": d.user, "password": password}})
		dest := httpsDest(t, "api.example.com", o.port, "/ws")
		dest.WebSocket = true
		f.bind("digest-cred", dest)
		f.redeem(true)
		conn, resp, err := wsDial(t, f, "wss://"+net.JoinHostPort("api.example.com", strconv.Itoa(o.port))+"/ws/feed")
		if err != nil {
			t.Fatalf("dial: %v (%+v)", err, resp)
		}
		defer conn.CloseNow()
		if got := roundTripWS(t, conn); got != "digest-ok:hello" {
			t.Fatalf("got %q", got)
		}
		_, accepted, _, auths := d.stats()
		if accepted != 1 || len(auths) != 2 || auths[0] != "" {
			t.Errorf("accepted %d of %d handshakes; the first carried %q", accepted, len(auths), auths[0])
		}
		if resp.Header.Get("Authentication-Info") != "" {
			t.Error("Authentication-Info reached the workload")
		}
	})

	t.Run("oauth2, with the token the proxy obtained", func(t *testing.T) {
		e := newOAuthEnv(t, oauthOpt{noRedeem: true})
		// The fixture binds /v1 without WebSockets; bind /ws with them.
		ws := httpsDest(t, "api.example.com", e.api.port, "/ws")
		ws.WebSocket = true
		e.f.mint("oauth-ws", clientCredentialsDoc("")(e.tokenURL, e.idp))
		e.f.bind("oauth-ws", ws)
		e.f.redeem(true)
		// The fake API answers a valid token's upgrade under /ws/ itself.
		conn, resp, err := wsDial(t, e.f, "wss://"+net.JoinHostPort("api.example.com", strconv.Itoa(e.api.port))+"/ws/x")
		if err != nil {
			t.Fatalf("dial: %v (%+v)", err, resp)
		}
		defer conn.CloseNow()
		if got := roundTripWS(t, conn); got != "oauth-ok:hello" {
			t.Fatalf("got %q", got)
		}
		e.noLeak(t, "the handshake's answer", headerText(resp.Header))
	})
}

func TestDigestOnACleartextBinding(t *testing.T) {
	password := secretValue(t, "plain")
	d := newDigestServer(t, password, []string{"MD5"}, "auth")
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	f := newInjFixture(t, newTestCA(t), []string{"legacy.example"}, []int{port})
	f.mint("digest-cred", map[string]any{"scheme": "digest", "digest": map[string]any{
		"username": d.user, "password": password}})
	f.bind("digest-cred", secretbroker.Destination{Scheme: "http", Host: "legacy.example", Port: port, Cleartext: true})
	f.redeem(false)
	c := f.client(nil, false)
	for i := 0; i < 2; i++ {
		resp, body := send(t, c, "POST", "http://legacy.example:"+strconv.Itoa(port)+"/form", "a=1&b=2")
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "a=1\\u0026b=2") {
			t.Fatalf("request %d: %s: %s", i, resp.Status, body)
		}
		if l := leak(body+headerText(resp.Header), password); l != "" {
			t.Fatalf("the answer carries the password as %s", l)
		}
	}
	if challenges, accepted, refusals, _ := d.stats(); challenges != 1 || accepted != 2 || len(refusals) != 0 {
		t.Errorf("challenges %d accepted %d refusals %v", challenges, accepted, refusals)
	}
}
