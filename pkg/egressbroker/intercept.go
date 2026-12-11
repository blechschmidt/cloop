package egressbroker

// intercept.go terminates TLS to the destinations a session's project bound
// proxy-only credentials to, and presents them (Task 20538).
//
// Every other CONNECT stays what it was: a tunnel of bytes the proxy never
// reads. A CONNECT is terminated only when all of these hold:
//
//   - the session was redeemed with RedeemRequest.Intercept, so its workload
//     trusts the session's interception CA (pkg/hubca), whose name
//     constraints permit the bound hosts and nothing else;
//   - an active binding of the session's project names an https destination
//     on the CONNECT's host and port;
//   - the CA vouches for the host — a binding made after the session was
//     redeemed is not presented on it, since the workload would not trust a
//     certificate for it.
//
// A terminated connection is served by Go's own HTTP server, HTTP/1.1 or
// HTTP/2 as the workload's TLS handshake negotiates, so every request the
// proxy presents a credential on is one it parsed with the standard library's
// rules: header names and values that are not valid HTTP, a second Host line,
// framing that disagrees with itself, are refused before a handler sees them.
// Each request is then sent on by the proxy's own client, framed afresh, over
// TLS the proxy verifies against the system roots or the credential's own CA
// bundle — never without verification — to the address the CONNECT resolved,
// with no redirect followed. Each request must name the host and port the
// CONNECT named, in its Host or :authority, in an absolute-form target, and in
// the TLS server name.
//
// A credential is presented when the secret broker says the request falls
// under a binding — host, port, path prefix and method — and only then. What
// comes back is scrubbed of everything the session presented (scrub.go).

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hubca"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

const (
	// interceptIdleTimeout ends a terminated connection that has been idle
	// this long between requests.
	interceptIdleTimeout = 2 * time.Minute
	// maxInterceptHeaderBytes bounds a request's or an answer's header block
	// on a terminated connection.
	maxInterceptHeaderBytes = 1 << 20
	// interceptDrain bounds how long the end of a terminated connection waits
	// for its handlers to finish before writing the connection's last row.
	interceptDrain = 5 * time.Second
	// maxInterceptedPerSession bounds the connections one session may have
	// the proxy terminate at once. Each holds buffers on the hub.
	maxInterceptedPerSession = 32
	// maxInterceptStreams bounds the HTTP/2 streams a workload may open on
	// one terminated connection.
	maxInterceptStreams = 32
	// interceptStreamBuffer and interceptConnBuffer bound what HTTP/2 lets a
	// peer send ahead of a reader that is not reading — the workload's
	// request bodies, the destination's answers — per stream and per
	// connection.
	interceptStreamBuffer = 256 << 10
	interceptConnBuffer   = 1 << 20
	// interceptUpstreamConns bounds the connections a terminated connection
	// opens to its destination per set of trust anchors.
	interceptUpstreamConns = 2
)

// mintInterceptCA mints the CA a session redeemed with Intercept terminates
// TLS with, constrained to the https destinations the project has credentials
// bound to. It returns nil when there is nothing to terminate, and a note for
// the redemption's row either way.
//
// The CA's clock is the wall clock whatever the broker's: a workload checks
// the certificates it is shown against its own time.
//
// Its key is derived from the session's id and token (Task 20541), so any hub
// process the token is presented to can open the CA again from the
// certificate the session's record keeps (bindreach.go).
func (b *Broker) mintInterceptCA(ctx context.Context, project, sessionID, token string) (*hubca.InterceptCA, []string, string) {
	if b.injector == nil {
		return nil, nil, "this proxy presents no credentials, so it terminates no TLS"
	}
	dests, err := b.injector.InjectionDestinations(ctx, project)
	if err != nil {
		return nil, nil, "the project's credential bindings could not be read, so no TLS is terminated: " + err.Error()
	}
	var hosts, hostPorts []string
	for _, d := range dests {
		if d.Scheme == secretbroker.ProtocolHTTPS {
			hosts = append(hosts, d.Host)
			hostPorts = append(hostPorts, EgressHostPort(d.Host, d.Port))
		}
	}
	if len(hosts) == 0 {
		return nil, nil, ""
	}
	key, err := interceptCAKey(sessionID, token)
	if err != nil {
		return nil, nil, "no interception CA could be minted, so no TLS is terminated: " + err.Error()
	}
	ca, err := hubca.NewInterceptCAWithKey(key, hosts, nil)
	if err != nil {
		return nil, nil, "no interception CA could be minted, so no TLS is terminated: " + err.Error()
	}
	return ca, executor.SortedEgressHosts(hostPorts), "TLS to " + strings.Join(ca.Names(), ", ") +
		" is terminated with interception CA " + hubca.Serial(ca.Certificate())
}

// interceptPlan is a CONNECT the proxy terminates: its host and port and the
// bound destinations that name them.
type interceptPlan struct {
	host  string
	port  int
	dests []secretbroker.Destination
	// viaBinding: the session reached the destination under its project's
	// bindings rather than its grant (Task 20541).
	viaBinding bool
	// unopened: the session terminates TLS to the destination and its CA
	// could not be opened, so the CONNECT is refused (Task 20541).
	unopened bool
}

// planIntercept decides whether a CONNECT to host:port is terminated. It
// returns nil and a note for the tunnel's row when a binding names the
// destination and the session still cannot present it.
func (p *Proxy) planIntercept(ctx context.Context, sess *Session, host string, port int) (*interceptPlan, string) {
	inj := p.broker.injector
	ca := sess.interceptCA()
	if inj == nil || (ca == nil && !sess.Intercepts()) || sess.ProjectID == "" {
		return nil, ""
	}
	dests, err := inj.InjectionDestinations(ctx, sess.ProjectID)
	if err != nil {
		return nil, "the project's credential bindings could not be read, so the tunnel is not terminated: " + err.Error()
	}
	named := boundTo(dests, secretbroker.ProtocolHTTPS, host, port)
	if len(named) == 0 {
		return nil, ""
	}
	if ca == nil {
		// A session restored from its record whose CA could not be opened
		// with the token presented (Task 20541): its workload trusts the CA
		// for this host, and a tunnel would carry its requests to the
		// destination with nothing presented. Refused, saying why.
		return &interceptPlan{host: host, port: port, unopened: true}, ""
	}
	if !ca.Permits(host) {
		return nil, "a credential bound to " + host + " after this session was issued is not presented on it"
	}
	return &interceptPlan{host: host, port: port, dests: named}, ""
}

// intercept serves a terminated CONNECT until the connection ends.
func (p *Proxy) intercept(w http.ResponseWriter, sess *Session, dest Destination, plan *interceptPlan) {
	host, port := plan.host, plan.port
	if plan.unopened {
		err := fmt.Errorf("%w: the session's interception CA could not be opened in this hub process, so the "+
			"credential bound to %s cannot be presented", ErrCredentialRefused, host)
		countInjectionRefusal(err)
		p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port, err, "")
		p.refuse(w, nil, nil, http.StatusBadGateway, err)
		return
	}
	// Each terminated connection holds buffers on the hub, so a session may
	// keep only so many open at once.
	if !sess.beginIntercept() {
		err := fmt.Errorf("%w: the session already has %d connections the proxy terminates TLS on",
			ErrConnectionLimit, maxInterceptedPerSession)
		countInjectionRefusal(err)
		p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port, err, "")
		p.refuse(w, nil, nil, http.StatusTooManyRequests, err)
		return
	}
	defer sess.endIntercept()
	hj, ok := w.(http.Hijacker)
	if !ok {
		herr := fmt.Errorf("%w: connection does not support tunnelling", ErrInvalidRequest)
		p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port, herr, "")
		p.refuse(w, nil, nil, http.StatusInternalServerError, herr)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port,
			fmt.Errorf("%w: hijack: %v", ErrInvalidRequest, err), "")
		return
	}
	// Bytes the workload sent behind its CONNECT — its ClientHello, usually
	// — are already in the hijacked reader's buffer.
	var pending []byte
	if n := buf.Reader.Buffered(); n > 0 {
		if peek, perr := buf.Reader.Peek(n); perr == nil {
			pending = append([]byte(nil), peek...)
		}
	}
	conn := &interceptConn{Conn: client, sess: sess, pending: pending, closed: make(chan struct{})}
	ic := &interceptedConn{p: p, sess: sess, dest: dest, host: host, port: port,
		transports: map[string]*http.Transport{}, viaBinding: plan.viaBinding}
	// Terminated because a binding names the destination, for as long as one
	// does (Task 20541): within seconds of the last one ending, the
	// connection ends, and the workload's next CONNECT is judged afresh.
	release := p.holdReach(sess, []string{secretbroker.ProtocolHTTPS}, host, port, func(error) {
		_ = conn.Close()
		ic.closeUpstreams()
	})
	defer release()

	// The connection is registered with its session as two handles, one per
	// side: ending the session closes the workload's socket and every socket
	// to the destination, and moves nothing but the expiry, so the HTTP
	// server's own idle and header timeouts keep holding on the connection.
	clientHandle := &sessionHandle{expire: conn.setExpiry, close: func() { _ = conn.Close() }}
	upstreamHandle := &sessionHandle{close: ic.closeUpstreams}
	if !sess.track(clientHandle) || !sess.track(upstreamHandle) {
		sess.untrack(clientHandle)
		_ = client.Close()
		ic.closeUpstreams()
		p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port,
			fmt.Errorf("%w: session ended before the tunnel opened", ErrSessionExpired), "")
		return
	}
	defer func() {
		sess.untrack(clientHandle)
		sess.untrack(upstreamHandle)
	}()
	if !p.tunnels.add(client) {
		_ = client.Close()
		ic.closeUpstreams()
		return
	}
	defer p.tunnels.remove(client)

	var where []string
	for _, d := range plan.dests {
		where = append(where, d.String())
	}
	p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port, nil,
		"TLS terminated by the proxy to present credentials bound to "+strings.Join(where, " ")+
			"; requests are sent on to "+dest.Addr.String())

	if _, err := buf.WriteString("HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = client.Close()
		return
	}
	if err := buf.Flush(); err != nil {
		_ = client.Close()
		return
	}
	endErr := ic.serve(conn)
	_ = conn.Close()
	ic.closeUpstreams()

	// A session that ended under the connection is why it closed, whatever
	// the socket reported.
	if endErr == nil && (sess.Closed() || !p.broker.now().Before(sess.ExpiresAt())) {
		endErr = net.ErrClosed
	}
	if endErr != nil {
		if cerr := p.sessionEnded(endErr, sess); !isBenignCopyErr(cerr) {
			p.broker.auditRequest(sess, secretbroker.ActionEgressClose, host, port, cerr, "")
			return
		}
	}
	p.broker.auditRequest(sess, secretbroker.ActionEgressClose, host, port, nil,
		fmt.Sprintf("terminated connection closed after %d request(s)", ic.requests.Load()))
}

// sessionEnded is classifyTunnelErr for a terminated connection, which also
// says when the session lapsed under an idle connection.
func (p *Proxy) sessionEnded(err error, sess *Session) error {
	if !sess.Closed() && !p.broker.now().Before(sess.ExpiresAt()) {
		return fmt.Errorf("%w: session %s expired under the connection at %s",
			ErrSessionExpired, sess.ID, sess.ExpiresAt().Format(time.RFC3339))
	}
	return p.classifyTunnelErr(err, sess)
}

// interceptedConn is one terminated connection: the session it belongs to,
// the destination, and the clients the proxy sends its requests on with.
type interceptedConn struct {
	p    *Proxy
	sess *Session
	dest Destination
	host string
	port int

	// viaBinding: the session reached the destination under its project's
	// bindings, not its grant (Task 20541), so the grant's methods do not
	// govern it.
	viaBinding bool

	requests atomic.Int64
	// refusal is why the TLS handshake was refused, when it was.
	refusal atomic.Pointer[error]
	// certAsked records that the destination asked for the client
	// certificate the proxy presents (clientCertDropped).
	certAsked atomic.Bool

	mu sync.Mutex
	// transports are keyed by the roots they verify the destination against:
	// the system roots, or one credential's CA bundle.
	transports map[string]*http.Transport
	// upstreams are the connection's sockets to the destination.
	upstreams connSet
	handlers  handlerGate
}

// serve runs the connection to its end and reports why it ended, when that
// was a refusal or a spent quota rather than a hang-up.
func (ic *interceptedConn) serve(conn *interceptConn) error {
	if len(conn.pending) > 0 {
		if err := ic.sess.addUp(int64(len(conn.pending))); err != nil {
			return err
		}
	}
	tlsConn := tls.Server(conn, &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: ic.certificate,
	})
	srv := &http.Server{
		Handler:           ic,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		IdleTimeout:       interceptIdleTimeout,
		MaxHeaderBytes:    maxInterceptHeaderBytes,
		ErrorLog:          log.New(io.Discard, "", 0),
		// What the hub buffers for a workload that stops reading is bounded
		// by the streams it may open and the windows it grants each.
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          maxInterceptStreams,
			MaxReceiveBufferPerStream:     interceptStreamBuffer,
			MaxReceiveBufferPerConnection: interceptConnBuffer,
		},
	}
	ln := &oneConnListener{conn: tlsConn, addr: conn.LocalAddr(), done: conn.closed, stop: make(chan struct{})}
	_ = srv.Serve(ln)
	ic.handlers.closeAndWait(interceptDrain)
	_ = srv.Close()
	ic.closeTransports()
	if errp := ic.refusal.Load(); errp != nil {
		return *errp
	}
	return conn.err()
}

// certificate presents the leaf for the CONNECT's host, and refuses a
// handshake whose server name is another host's.
func (ic *interceptedConn) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if sni := hello.ServerName; sni != "" {
		name, err := NormalizeDestinationHost(sni)
		if err != nil || name != ic.host {
			rerr := fmt.Errorf("%w: the TLS server name %q is not %s, the host this connection was opened to",
				ErrMisdirected, clipText(sni, 80), ic.host)
			ic.refusal.CompareAndSwap(nil, &rerr)
			countInjectionRefusal(rerr)
			ic.p.broker.auditRequest(ic.sess, secretbroker.ActionEgressRequest, ic.host, ic.port, rerr, "")
			return nil, rerr
		}
	}
	ca := ic.sess.interceptCA()
	if ca == nil {
		return nil, fmt.Errorf("%w: the session's interception CA is not open", ErrCredentialRefused)
	}
	return ca.Leaf(ic.host)
}

// ServeHTTP handles one request on the terminated connection.
func (ic *interceptedConn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !ic.handlers.enter() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer ic.handlers.leave()
	ic.requests.Add(1)
	ic.sess.requests.Add(1)

	if err := ic.admit(r); err != nil {
		ic.refuse(w, err)
		return
	}
	ctx, cancel := ic.sess.BindContext(r.Context())
	defer cancel()
	inj, err := ic.credentialFor(ctx, r)
	if err != nil {
		if ctx.Err() != nil {
			// The workload went away, or the session ended: there is nobody
			// to answer, and nothing was refused.
			return
		}
		ic.refuse(w, err)
		return
	}
	if inj != nil {
		// A request presenting a credential — a response still streaming, a
		// WebSocket relayed for as long as it lives — ends within seconds of
		// its binding (Task 20541).
		release := ic.p.holdBinding(ic.sess, inj.BindingID, func(error) { cancel() })
		defer release()
	}
	if upgradeOf(r) != "" {
		ic.webSocket(ctx, w, r, inj)
		return
	}
	ic.forward(ctx, w, r, inj)
}

// admit refuses what no credential is presented on and nothing is forwarded
// for.
func (ic *interceptedConn) admit(r *http.Request) error {
	switch {
	case !(r.ProtoMajor == 1 && r.ProtoMinor == 1) && r.ProtoMajor != 2:
		return fmt.Errorf("%w: %s; the proxy presents credentials on HTTP/1.1 and HTTP/2 only", ErrProtocolRefused, r.Proto)
	case r.Method == http.MethodConnect || r.Method == http.MethodTrace || r.Method == "PRI":
		return fmt.Errorf("%w: %s is never sent to a destination a credential is bound to", ErrProtocolRefused, r.Method)
	}
	if err := ic.checkAuthority(r); err != nil {
		return err
	}
	if err := ic.sess.checkLive(ic.p.broker.now()); err != nil {
		return err
	}
	// The method is visible here, as on the plain-HTTP path, so the grant's
	// method list holds here too — on a connection the grant reached. One
	// the session reached under its project's bindings (Task 20541) is not
	// the grant's to limit: the hub checked that the run reaches it anyway.
	if !ic.viaBinding {
		if err := ic.sess.Grant.CheckMethod(r.Method); err != nil {
			return err
		}
	}
	if up := upgradeOf(r); up != "" && !strings.EqualFold(up, "websocket") {
		return fmt.Errorf("%w: an upgrade to %q", ErrProtocolRefused, clipText(up, 40))
	}
	return nil
}

// checkAuthority refuses a request that names another destination than the
// CONNECT did: in its Host or :authority, in an absolute-form target, or in a
// Host field beside an HTTP/2 :authority.
func (ic *interceptedConn) checkAuthority(r *http.Request) error {
	names := []string{r.Host}
	if r.URL != nil && r.URL.IsAbs() {
		if !strings.EqualFold(r.URL.Scheme, "https") {
			return fmt.Errorf("%w: the request's target is %q, on a TLS connection", ErrMisdirected,
				clipText(r.URL.Scheme, 20)+"://")
		}
		names = append(names, r.URL.Host)
	}
	names = append(names, r.Header.Values("Host")...)
	for _, n := range names {
		host, port, err := splitHostPort(n, 443)
		if err != nil || host != ic.host || port != ic.port {
			return fmt.Errorf("%w: the request names %q, and its connection was opened to %s", ErrMisdirected,
				clipText(n, 80), net.JoinHostPort(ic.host, strconv.Itoa(ic.port)))
		}
	}
	return nil
}

// credentialFor asks the secret broker whether the request falls under a
// binding of the session's project, and returns the credential when it does.
// Anything but a clear "no binding names this" refuses the request: a request
// that may need the credential is never sent without it.
func (ic *interceptedConn) credentialFor(ctx context.Context, r *http.Request) (*secretbroker.Injection, error) {
	sess := ic.sess
	inj, err := ic.p.broker.injector.ProxyCredential(ctx, secretbroker.InjectionRequest{
		ProjectID: sess.ProjectID, RunID: sess.RunID, ExecutorID: sess.ExecutorID, SessionID: sess.ID,
		Scheme: secretbroker.ProtocolHTTPS, Host: ic.host, Port: ic.port,
		Path: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery, Method: r.Method, Header: r.Header,
		Schemes: PresentedSchemes, Record: sess.recordRow,
	})
	switch {
	case err == nil:
		return inj, nil
	case errors.Is(err, secretbroker.ErrNoInjection):
		return nil, nil
	case ctx.Err() != nil:
		return nil, ctx.Err()
	}
	return nil, fmt.Errorf("%w: %v", ErrCredentialRefused, err)
}

// authority is the destination as a Host field names it.
func (ic *interceptedConn) authority() string { return hostAuthority(ic.host, ic.port, 443) }

// outbound builds the request the proxy sends for r: the same method, path,
// query and body, for the CONNECT's host, with the workload's headers less
// those that frame or route a connection and those that could carry what the
// destination keyed to the credential. The credential is presented on it by
// the exchange that sends it (present.go).
func (ic *interceptedConn) outbound(ctx context.Context, r *http.Request) *http.Request {
	out := r.Clone(ctx)
	out.RequestURI = ""
	out.Host = ic.authority()
	out.URL = &url.URL{Scheme: "https", Host: ic.authority(), Path: r.URL.Path, RawPath: r.URL.RawPath,
		RawQuery: r.URL.RawQuery}
	out.Header = forwardedHeaders(r.Header)
	boundRequestHeaders(out.Header)
	out.Close = false
	return out
}

// exchange is what sends out with the credential inj, over rt.
func (ic *interceptedConn) exchange(out *http.Request, inj *secretbroker.Injection, rt http.RoundTripper) *exchange {
	return &exchange{p: ic.p, sess: ic.sess, out: out, inj: inj, rt: rt, host: ic.host, port: ic.port, tls: true}
}

// boundRequestHeaders strips from a request to a destination a credential is
// bound to what the workload could use against it — any cookie, since
// answers from such a destination carry none back to the workload; a byte
// range, which can slice an echoed credential below what the scrubber
// recognises — and asks for an unencoded answer, which can be scrubbed.
func boundRequestHeaders(h http.Header) {
	deleteHeaders(h, "Cookie", "Range", "If-Range")
	h.Set("Accept-Encoding", "identity")
}

// presentOn strips what out carries under a static credential's names, adds
// the credential, and records what was presented.
func (p *Proxy) presentOn(sess *Session, out *http.Request, inj *secretbroker.Injection) {
	presentCredential(out.Header, out.URL, inj.Credential)
	// Trailers can be read by a destination as if they were headers.
	out.Trailer = nil
	p.recordPresented(sess, inj)
}

// forwardedHeaders copies a request's headers less the hop-by-hop ones and the
// Host field, keeping "TE: trailers", which gRPC needs end to end.
func forwardedHeaders(in http.Header) http.Header {
	out := sanitizeHeaders(in)
	for _, te := range in.Values("Te") {
		for _, tok := range strings.Split(te, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "trailers") {
				out.Set("Te", "trailers")
			}
		}
	}
	deleteHeaders(out, "Host")
	return out
}

// forward sends one request on, presenting the credential as its scheme does,
// and relays the answer.
func (ic *interceptedConn) forward(ctx context.Context, w http.ResponseWriter, r *http.Request, inj *secretbroker.Injection) {
	tr, err := ic.transportFor(inj)
	if err != nil {
		ic.refuse(w, err)
		return
	}
	x := ic.exchange(ic.outbound(ctx, r), inj, tr)
	defer x.close()
	resp, err := x.send(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		ic.refuseWith(w, ic.sendErr(inj, err, x), x.scrubber())
		return
	}
	defer resp.Body.Close()
	// The destination's refusal of the credential is the trail's and the
	// counter's however the answer's relay ends.
	defer x.recordRejected()
	if err := writeAnswer(w, r.Method, resp, answerOptions{scrub: x.scrubber, bound: true}); err != nil {
		if errors.Is(err, errAnswerStarted) {
			if !isBenignCopyErr(err) {
				ic.p.broker.auditRequest(ic.sess, secretbroker.ActionEgressRequest, ic.host, ic.port,
					scrubErr(err, x.scrubber()), "")
			}
			return
		}
		ic.refuseWith(w, err, x.scrubber())
	}
}

// sendErr classifies a failure to send a request on: the destination refusing
// the client certificate the proxy presented, or upstreamErr's account.
func (ic *interceptedConn) sendErr(inj *secretbroker.Injection, err error, x *exchange) error {
	if rerr, ok := clientCertRejected(inj, ic.authority(), err); ok {
		return rerr
	}
	if rerr, ok := ic.clientCertDropped(inj, x, err); ok {
		return rerr
	}
	return ic.upstreamErr(err)
}

// clientCertDropped recognises the other way a TLS 1.3 destination refuses a
// client certificate. It checks the certificate once the client has finished
// the handshake, and its alert can be lost to the connection's end: the
// request's write meets a closed connection, or no HTTP/2 connection can be
// set up on it. It counts only when the destination asked for the certificate
// and the request's own connection was made with a TLS 1.3 handshake that
// succeeded, so a connection that was already in use and failed later is
// reported as what it is.
func (ic *interceptedConn) clientCertDropped(inj *secretbroker.Injection, x *exchange, err error) (error, bool) {
	if inj == nil || inj.Credential.MTLSClientCert == nil || x == nil || !x.tls13.Load() || !ic.certAsked.Load() {
		return nil, false
	}
	if !connDropped(err) {
		return nil, false
	}
	return fmt.Errorf("%w: %s refused the client certificate bound under %s: it ended the connection after the "+
		"TLS 1.3 handshake, before answering", ErrCredentialRejected, ic.authority(), inj.BindingID), true
}

// connDropped reports whether err is a connection the far end ended.
func connDropped(err error) bool {
	if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "http2: client conn could not be established") ||
		strings.Contains(msg, "broken pipe") || strings.Contains(msg, "connection reset by peer")
}

// clientCertRejected recognises the destination answering the client
// certificate the proxy presented with a TLS alert — during the handshake
// (TLS 1.2), or on the first read after it (TLS 1.3, where the server checks
// the certificate once the client has finished) — as the destination
// rejecting the credential.
func clientCertRejected(inj *secretbroker.Injection, authority string, err error) (error, bool) {
	if inj == nil || inj.Credential.MTLSClientCert == nil {
		return nil, false
	}
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
		return nil, false
	}
	alert := strings.TrimPrefix(op.Err.Error(), "tls: ")
	return fmt.Errorf("%w: %s refused the client certificate bound under %s in the TLS handshake (%s)",
		ErrCredentialRejected, authority, inj.BindingID, clipText(alert, 60)), true
}

// upstreamErr classifies a failure to reach the destination in a sentence of
// the proxy's own: what the destination or a library said about it can quote
// the request — its query, a credential in it — back.
func (ic *interceptedConn) upstreamErr(err error) error {
	switch {
	case errors.Is(err, ErrQuotaExceeded), errors.Is(err, ErrSessionExpired), presentationErr(err):
		return err
	case isVerifyError(err):
		return fmt.Errorf("%w: %s presented a certificate that %s", ErrUpstreamUnverified, ic.authority(),
			verifyFailure(err))
	}
	return fmt.Errorf("%w: %s could not be reached, or did not answer with HTTP", ErrDialFailed, ic.dest.AddrPort())
}

// isVerifyError reports whether err is the destination's certificate failing
// verification.
func isVerifyError(err error) bool {
	var cve *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	var ci x509.CertificateInvalidError
	return errors.As(err, &cve) || errors.As(err, &ua) || errors.As(err, &he) || errors.As(err, &ci)
}

// verifyFailure says why a certificate did not verify.
func verifyFailure(err error) string {
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	var ci x509.CertificateInvalidError
	switch {
	case errors.As(err, &ua):
		return "no trusted CA signed"
	case errors.As(err, &he):
		return "is not for this host"
	case errors.As(err, &ci):
		return "is not valid now, or not for a server"
	}
	return "did not verify"
}

// rootsFor returns the trust anchors the destination is verified against for
// a request, and a key naming them: the credential's CA bundle when it names
// one, else the system roots (or Options.UpstreamRoots).
func (ic *interceptedConn) rootsFor(inj *secretbroker.Injection) (*x509.CertPool, string, error) {
	if inj != nil && strings.TrimSpace(inj.Credential.ServerCA) != "" {
		pool, err := inj.Credential.ServerCAPool()
		if err != nil {
			return nil, "", fmt.Errorf("%w: %s's server_ca: %v", ErrCredentialRefused, inj.SecretName, err)
		}
		sum := sha256.Sum256([]byte(inj.Credential.ServerCA))
		return pool, "ca:" + hex.EncodeToString(sum[:]), nil
	}
	return ic.p.opts.UpstreamRoots, "system", nil
}

// tlsConfigFor is the TLS the proxy speaks to the destination: verified
// against roots (nil is the system's), for the CONNECT's host, presenting
// cert when a client certificate is bound to it.
func (ic *interceptedConn) tlsConfigFor(roots *x509.CertPool, cert *tls.Certificate, protos ...string) *tls.Config {
	cfg := &tls.Config{ServerName: ic.host, RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: protos}
	if cert != nil {
		// Offered whatever CAs the destination names: it was bound to this
		// destination, and the destination decides whether it is enough.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			ic.certAsked.Store(true)
			return cert, nil
		}
	}
	return cfg
}

// clientCertKey names the client certificate bound to the request's
// destination, "" for a credential of another scheme: a hash of the stored
// certificate and key, so a transport made with one is found again without
// parsing the key.
func clientCertKey(inj *secretbroker.Injection) string {
	if inj == nil || inj.Credential.MTLSClientCert == nil {
		return ""
	}
	c := inj.Credential.MTLSClientCert
	h := sha256.New()
	h.Write([]byte(c.Certificate))
	h.Write([]byte{0})
	h.Write([]byte(c.PrivateKey))
	return "|client:" + hex.EncodeToString(h.Sum(nil))
}

// clientCertFor returns the client certificate bound to the request's
// destination, nil for a credential of another scheme, and its key.
func clientCertFor(inj *secretbroker.Injection) (*tls.Certificate, string, error) {
	key := clientCertKey(inj)
	if key == "" {
		return nil, "", nil
	}
	c := inj.Credential.MTLSClientCert
	pair, err := tls.X509KeyPair([]byte(c.Certificate), []byte(c.PrivateKey))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %s's client certificate and key do not form a pair", ErrCredentialRefused,
			inj.SecretName)
	}
	return &pair, key, nil
}

// transportFor returns the client that sends a request on: one per set of
// roots and client certificate for the life of the terminated connection, so
// its connections to the destination are kept alive across the workload's
// requests, a connection made with a client certificate carries only the
// requests that certificate is bound to, and none is shared with another
// connection or session.
func (ic *interceptedConn) transportFor(inj *secretbroker.Injection) (*http.Transport, error) {
	roots, key, err := ic.rootsFor(inj)
	if err != nil {
		return nil, err
	}
	key += clientCertKey(inj)
	ic.mu.Lock()
	tr, ok := ic.transports[key]
	ic.mu.Unlock()
	if ok {
		return tr, nil
	}
	cert, _, err := clientCertFor(inj)
	if err != nil {
		return nil, err
	}
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if tr, ok := ic.transports[key]; ok {
		return tr, nil
	}
	tr = &http.Transport{
		Proxy:                  nil,
		DialContext:            ic.dialUpstream,
		TLSClientConfig:        ic.tlsConfigFor(roots, cert),
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
		MaxIdleConns:           interceptUpstreamConns,
		MaxIdleConnsPerHost:    interceptUpstreamConns,
		MaxConnsPerHost:        interceptUpstreamConns,
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    ic.p.opts.dialTimeout(),
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: maxInterceptHeaderBytes,
		// What the destination may send ahead of a workload that is not
		// reading is bounded the same way.
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream:     interceptStreamBuffer,
			MaxReceiveBufferPerConnection: interceptConnBuffer,
		},
	}
	ic.transports[key] = tr
	return tr, nil
}

func (ic *interceptedConn) closeTransports() {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	for _, tr := range ic.transports {
		tr.CloseIdleConnections()
	}
}

// closeUpstreams closes every socket to the destination and refuses new ones:
// the connection's end, or its session's.
func (ic *interceptedConn) closeUpstreams() { ic.upstreams.closeAll() }

// dialUpstream dials the address the CONNECT resolved — never the name again,
// which is what keeps a rebinding resolver out — and registers the
// connection with the terminated connection and the proxy, so a revocation or
// a shutdown cuts it.
func (ic *interceptedConn) dialUpstream(ctx context.Context, _, _ string) (net.Conn, error) {
	c, err := ic.p.dial(ctx, "tcp", ic.dest.AddrPort())
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: c}
	if !ic.upstreams.add(tc) {
		_ = c.Close()
		return nil, fmt.Errorf("%w: the connection's session ended", ErrSessionExpired)
	}
	if !ic.p.tunnels.add(tc) {
		ic.upstreams.remove(tc)
		_ = c.Close()
		return nil, fmt.Errorf("%w: the proxy is shutting down", ErrSessionExpired)
	}
	tc.release = func() {
		ic.upstreams.remove(tc)
		ic.p.tunnels.remove(tc)
	}
	return tc, nil
}

// refuse answers a request the proxy will not forward, records it, and counts
// it. What the refusal says is scrubbed of what the session presented.
func (ic *interceptedConn) refuse(w http.ResponseWriter, err error) {
	ic.refuseWith(w, err, ic.sess.scrubber())
}

// refuseWith is refuse with the scrubber of an exchange, which also masks what
// was worked out for its request.
func (ic *interceptedConn) refuseWith(w http.ResponseWriter, err error, s *scrubber) {
	err = scrubErr(err, s)
	countInjectionRefusal(err)
	ic.p.broker.auditRequest(ic.sess, secretbroker.ActionEgressRequest, ic.host, ic.port, err, "")
	writeRefusal(w, interceptStatus(err), err)
}

// upgradeOf is the protocol an HTTP/1.1 request asks to switch to, "" for
// none: an Upgrade field together with a Connection field naming it.
func upgradeOf(r *http.Request) string {
	if r.ProtoMajor != 1 {
		return ""
	}
	up := strings.TrimSpace(r.Header.Get("Upgrade"))
	if up == "" {
		return ""
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return up
			}
		}
	}
	return ""
}

// webSocket relays a WebSocket upgrade: the handshake with the credential in
// it, when a binding allowing WebSockets covers the request, and then the
// connection's bytes both ways, what the destination sends scrubbed.
func (ic *interceptedConn) webSocket(ctx context.Context, w http.ResponseWriter, r *http.Request, inj *secretbroker.Injection) {
	if inj == nil || !inj.Destination.WebSocket {
		ic.refuse(w, fmt.Errorf("%w: no credential binding of the project allows WebSockets to %s%s", ErrWebSocketRefused,
			ic.authority(), clipText(r.URL.EscapedPath(), 120)))
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		ic.refuse(w, fmt.Errorf("%w: the connection cannot be handed over", ErrProtocolRefused))
		return
	}
	out := ic.outbound(ctx, r)
	out.Header.Del("Accept-Encoding")
	out.Header.Set("Connection", "Upgrade")
	out.Header.Set("Upgrade", r.Header.Get("Upgrade"))
	// Compressed frames could not be scrubbed.
	out.Header.Del("Sec-Websocket-Extensions")
	roots, _, err := ic.rootsFor(inj)
	if err != nil {
		ic.refuse(w, err)
		return
	}
	cert, _, err := clientCertFor(inj)
	if err != nil {
		ic.refuse(w, err)
		return
	}
	// The handshake goes through the credential's exchange like any request
	// — a Digest challenge answered, an access token obtained, a signature
	// made — over a connection of its own that is kept for the relay.
	up := &upgradeTripper{ic: ic, ctx: ctx, roots: roots, cert: cert}
	defer up.close()
	x := ic.exchange(out, inj, up)
	defer x.close()
	resp, err := x.send(ctx)
	if err != nil {
		if ctx.Err() == nil {
			ic.refuseWith(w, ic.sendErr(inj, err, x), x.scrubber())
		}
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		defer x.recordRejected()
		if err := writeAnswer(w, r.Method, resp, answerOptions{scrub: x.scrubber, bound: true}); err != nil &&
			!errors.Is(err, errAnswerStarted) {
			ic.refuseWith(w, err, x.scrubber())
		}
		return
	}
	upstream, br := up.conn, up.br
	client, cbuf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	// A relayed WebSocket carries the credential's authority for as long as
	// it lives, so it ends within seconds of its binding (Task 20541): both
	// sockets closed, which ends both copies below.
	release := ic.p.holdBinding(ic.sess, inj.BindingID, func(error) {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer release()
	h := resp.Header.Clone()
	deleteHeaders(h, "Sec-Websocket-Extensions", "Set-Cookie", "Set-Cookie2", "Authentication-Info",
		"Proxy-Authentication-Info")
	scrubHeader(h, x.scrubber())
	if _, err := cbuf.WriteString("HTTP/1.1 101 Switching Protocols\r\n"); err != nil {
		return
	}
	if err := h.Write(cbuf); err != nil {
		return
	}
	if _, err := cbuf.WriteString("\r\n"); err != nil || cbuf.Flush() != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// What the workload sends goes as it is: it is the workload's.
		_, _ = io.Copy(upstream, cbuf.Reader)
		_ = upstream.Close()
	}()
	sw := newScrubWriter(client, x.scrubber)
	if _, err := io.Copy(sw, br); err != nil {
		sw.Abort()
	} else {
		_ = sw.Flush()
	}
	_ = client.Close()
	_ = upstream.Close()
	<-done
}

// upgradeTripper sends a WebSocket handshake over a connection of its own and
// keeps the connection of the last one it sent, for the relay. A scheme that
// sends the handshake twice — a Digest challenge answered — gets a new
// connection for each.
type upgradeTripper struct {
	ic    *interceptedConn
	ctx   context.Context
	roots *x509.CertPool
	cert  *tls.Certificate

	raw  net.Conn
	conn *tls.Conn
	br   *bufio.Reader
}

// RoundTrip dials the destination, makes the TLS handshake and sends req,
// returning the answer's head with its connection kept.
func (u *upgradeTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	u.close()
	ctx := u.ctx
	raw, err := u.ic.dialUpstream(ctx, "tcp", "")
	if err != nil {
		return nil, err
	}
	// The handshake is bounded, and ends with the request: a destination
	// that never answers must not hold the handler, and the connection with
	// it, for as long as the session lives.
	_ = raw.SetDeadline(time.Now().Add(u.ic.p.opts.dialTimeout()))
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Now()) })
	upstream := tls.Client(raw, u.ic.tlsConfigFor(u.roots, u.cert, "http/1.1"))
	if err := upstream.HandshakeContext(ctx); err != nil {
		stop()
		_ = raw.Close()
		return nil, err
	}
	if err := req.Write(upstream); err != nil {
		stop()
		_ = raw.Close()
		return nil, err
	}
	br := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(br, req)
	if !stop() || err != nil {
		if err == nil {
			_ = resp.Body.Close()
		}
		_ = raw.Close()
		return nil, errors.Join(err, errors.New("the handshake did not finish"))
	}
	_ = raw.SetDeadline(time.Time{})
	u.raw, u.conn, u.br = raw, upstream, br
	return resp, nil
}

// close drops the kept connection.
func (u *upgradeTripper) close() {
	if u.raw != nil {
		_ = u.raw.Close()
		u.raw, u.conn, u.br = nil, nil, nil
	}
}
