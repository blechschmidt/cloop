package egressbroker

// sshrelay.go relays SSH to the destinations a session's project bound an SSH
// credential to, presenting the credential itself (Task 20540).
//
// # How a run reaches it
//
// The way every other connection reaches the proxy: a CONNECT, authenticated
// with the run's session credential. OpenSSH sends one through a
// ProxyCommand — `cloop egress connect %r@%h:%p` — so the run's ssh, git and
// scp name the host they always name, and the session token minted for the
// run at dispatch is what lets the connection through; it is worth nothing
// outside the session, and nothing new is minted for SSH.
//
// A CONNECT is relayed, rather than tunnelled untouched, when all of these
// hold, as a TLS connection is terminated (intercept.go):
//
//   - the session was redeemed with RedeemRequest.SSHRelay, so its workload
//     trusts the session's relay CA for the project's SSH-bound hosts
//     (Redemption.SSHKnownHosts);
//   - an active binding of the session's project names an ssh destination
//     on the CONNECT's host and port, and the CONNECT passed the session's
//     egress grant and the hub's refusals, as every CONNECT must;
//   - the relay CA vouches for the host: a binding made after the session
//     was redeemed is not relayed, since the workload would not trust a
//     certificate for it.
//
// # What it does
//
// It speaks SSH to the workload as the destination: a host certificate for the
// host, signed by the session's relay CA, and no client authentication beyond
// the CONNECT's — the SSH connection exists only inside an authenticated
// session. When the workload asks to log in, the relay asks the secret broker
// for the credential the binding presents, checks the workload asked for the
// user it is for, connects to the destination, verifies the server's host key
// against the credential's pin — refusing the server on a mismatch — and logs
// in with the stored key, certificate or password. Only then does the workload
// get in. The credential never leaves the relay's own SSH client.
//
// Past the login the relay carries the workload's channels to the server, as
// relayed channels of its own (sshrelay_channel.go): sessions for a shell, an
// exec or the sftp subsystem; a git-receive-pack held to the git proxy's
// policy and push scan (sshrelay_git.go); agent, X11 and port forwarding only
// when the binding allows each.
//
// # The relay CA
//
// Derived from the session's token with HKDF, so the relay holds nothing to
// keep: the hub that redeemed the session derives it to write the workload's
// known_hosts, and any hub process serving the session derives it again from
// the token the workload presents with each CONNECT — after a restart too. A
// key derived from the token is as secret as the token: the workload holds
// it, and so can mint certificates its own ssh accepts, which is nothing it
// could not already do to itself; no other party trusts the CA, and the
// relay never verifies anything with it.

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

const (
	// sshRelayVersion is the identification the relay sends on both sides.
	sshRelayVersion = "SSH-2.0-cloop_egress_relay"
	// sshRelayHandshakeTimeout bounds the workload's side of the SSH
	// handshake, login included.
	sshRelayHandshakeTimeout = 30 * time.Second
	// sshRelayHostCertLifetime is how long a host certificate the relay
	// presents is valid. A workload checks it once, at the handshake.
	sshRelayHostCertLifetime = 12 * time.Hour
	// sshRelayRecheck is how often a relayed connection asks again whether its
	// binding still stands, so one unbound mid-connection ends it.
	sshRelayRecheck = 30 * time.Second
	// maxSSHRelaysPerSession bounds the connections one session may have the
	// proxy relay at once. Each holds two SSH connections on the hub, and
	// each of their channels a window of what a peer may send before the
	// relay reads it, so these two numbers bound what one run can make the
	// hub buffer.
	maxSSHRelaysPerSession = 8
	// maxSSHRelayChannels bounds the channels one relayed connection may have
	// open at once. git uses one.
	maxSSHRelayChannels = 8
	// maxSSHLoginsPerSession bounds the logins one session's relayed
	// connections make at once: each opens the stored credential, which for
	// an encrypted key is a deliberately slow key derivation.
	maxSSHLoginsPerSession = 2
	// maxRelaySummaryKeys bounds the kinds of program and refusal a
	// connection's close row lists; the rest are counted as "other".
	maxRelaySummaryKeys = 32
	// maxGitRowsPerConnection bounds the git refusals one connection writes
	// rows for; the rest are counted in its close row.
	maxGitRowsPerConnection = 8
	// sshRelayDrain bounds how long a refused push's client is read for, once
	// told, so its git finishes sending and reads the refusal.
	sshRelayDrain = 5 * time.Second
	// sshRelayCAInfo is the HKDF label of the relay CA.
	sshRelayCAInfo = "cloop egress ssh relay host CA v1"
)

// SSHSchemes are the schemes the SSH relay presents.
var SSHSchemes = []secretbroker.AuthScheme{
	secretbroker.AuthSSHPrivateKey, secretbroker.AuthSSHPassword, secretbroker.AuthSSHCertificate,
}

// sshRelayCA derives a session's relay CA from its id and token.
func sshRelayCA(sessionID, token string) (ssh.Signer, error) {
	if sessionID == "" || token == "" {
		return nil, errors.New("egressbroker: the relay CA needs the session's id and token")
	}
	seed, err := hkdf.Key(sha256.New, []byte(token), []byte(sessionID), sshRelayCAInfo, ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("egressbroker: derive the relay CA: %w", err)
	}
	return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}

// sshRelayHostSigner mints the host key the relay presents to a workload for
// host, certified by ca for that one name. It is valid from a few minutes ago,
// against the workload's clock drifting behind the hub's.
func sshRelayHostSigner(ca ssh.Signer, host string, now time.Time) (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	key, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	var serial [8]byte
	if _, err := rand.Read(serial[:]); err != nil {
		return nil, err
	}
	cert := &ssh.Certificate{
		Key:             key.PublicKey(),
		Serial:          binary.BigEndian.Uint64(serial[:]),
		CertType:        ssh.HostCert,
		KeyId:           "cloop egress relay for " + host,
		ValidPrincipals: []string{host},
		ValidAfter:      uint64(now.Add(-5 * time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(sshRelayHostCertLifetime).Unix()),
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		return nil, err
	}
	return ssh.NewCertSigner(cert, key)
}

// knownHostsPattern is how known_hosts names a destination: its host on port
// 22, "[host]:port" on any other. A wildcard keeps its "*".
func knownHostsPattern(d secretbroker.Destination) string {
	if d.Port == 22 {
		return d.Host
	}
	return "[" + d.Host + "]:" + strconv.Itoa(d.Port)
}

// sshKnownHostsLine is the line a workload's known_hosts holds for the
// session's relay: the relay CA, trusted for the SSH-bound hosts and no
// others.
func sshKnownHostsLine(hosts []secretbroker.Destination, ca ssh.PublicKey, sessionID string) string {
	patterns := make([]string, 0, len(hosts))
	for _, d := range hosts {
		patterns = append(patterns, knownHostsPattern(d))
	}
	return "@cert-authority " + strings.Join(patterns, ",") + " " +
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca))) + " cloop-egress-relay:" + sessionID + "\n"
}

// sshRelayHosts lists the ssh destinations of the project's active bindings,
// sorted and without repeats, and a note for the redemption's row.
func (b *Broker) sshRelayHosts(ctx context.Context, project string) ([]secretbroker.Destination, string) {
	if b.injector == nil {
		return nil, "this proxy presents no credentials, so it relays no SSH"
	}
	dests, err := b.injector.InjectionDestinations(ctx, project)
	if err != nil {
		return nil, "the project's credential bindings could not be read, so no SSH is relayed: " + err.Error()
	}
	seen := map[string]bool{}
	var out []secretbroker.Destination
	for _, d := range dests {
		if d.Scheme != secretbroker.ProtocolSSH {
			continue
		}
		key := knownHostsPattern(d)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, secretbroker.Destination{Scheme: d.Scheme, Host: d.Host, Port: d.Port})
	}
	sort.Slice(out, func(i, j int) bool { return knownHostsPattern(out[i]) < knownHostsPattern(out[j]) })
	return out, ""
}

// redeemSSHRelay sets up a session being redeemed for the SSH relay: the
// hosts its relay CA vouches for, and the known_hosts line its workload trusts
// the CA with. It returns the line, empty when nothing is relayed, and a note
// for the redemption's row.
func (b *Broker) redeemSSHRelay(ctx context.Context, sess *Session, token string) (string, string) {
	hosts, note := b.sshRelayHosts(ctx, sess.ProjectID)
	if len(hosts) == 0 {
		return "", note
	}
	ca, err := sshRelayCA(sess.ID, token)
	if err != nil {
		return "", "no SSH relay CA could be derived, so no SSH is relayed: " + err.Error()
	}
	sess.sshHosts = hosts
	return sshKnownHostsLine(hosts, ca.PublicKey(), sess.ID),
		"SSH to " + strings.Join(SSHHostList(hosts), ", ") + " is relayed with relay CA " +
			ssh.FingerprintSHA256(ca.PublicKey())
}

// SSHHostList renders a session's relayed hosts for its record: one
// known_hosts pattern each.
func SSHHostList(hosts []secretbroker.Destination) []string {
	out := make([]string, 0, len(hosts))
	for _, d := range hosts {
		out = append(out, knownHostsPattern(d))
	}
	return out
}

// parseSSHHostList reads a record's relayed hosts back, dropping any entry
// that is not a destination a binding could name.
func parseSSHHostList(list []string) []secretbroker.Destination {
	var out []secretbroker.Destination
	for _, p := range list {
		host, port := p, 22
		if strings.HasPrefix(p, "[") {
			end := strings.Index(p, "]:")
			if end < 0 {
				continue
			}
			n, err := strconv.Atoi(p[end+2:])
			if err != nil {
				continue
			}
			host, port = p[1:end], n
		}
		d, err := (secretbroker.Destination{Scheme: secretbroker.ProtocolSSH, Host: host, Port: port}).Normalize()
		if err != nil {
			continue
		}
		out = append(out, d)
	}
	return out
}

// relaysSSHTo reports whether the session's relay CA vouches for host on port.
func (s *Session) relaysSSHTo(host string, port int) bool {
	for _, d := range s.sshHosts {
		if d.Matches(secretbroker.ProtocolSSH, host, port, "", "") {
			return true
		}
	}
	return false
}

// RelaysSSH reports whether the session was redeemed for the SSH relay, with
// SSH-bound hosts to relay.
func (s *Session) RelaysSSH() bool { return s != nil && len(s.sshHosts) > 0 }

// beginSSHRelay takes a slot for a relayed connection, or reports that the
// session has as many as it may.
func (s *Session) beginSSHRelay() bool {
	if s.sshRelays.Add(1) > maxSSHRelaysPerSession {
		s.sshRelays.Add(-1)
		return false
	}
	return true
}

func (s *Session) endSSHRelay() { s.sshRelays.Add(-1) }

// sshScanSlots bounds the pushes one session's relayed connections scan at
// once, as the git proxy bounds a session's: a sandbox pushing in parallel
// gets its scans in turn rather than every core of the hub.
func (s *Session) sshScanSlots() chan struct{} {
	s.sshScanOnce.Do(func() {
		s.sshScans = make(chan struct{}, 2)
		s.sshLogins = make(chan struct{}, maxSSHLoginsPerSession)
	})
	return s.sshScans
}

// sshLoginSlots bounds the logins the session's relayed connections make at
// once.
func (s *Session) sshLoginSlots() chan struct{} {
	s.sshScanSlots()
	return s.sshLogins
}

// sshRelayPlan is a CONNECT the proxy relays.
type sshRelayPlan struct {
	host string
	port int
}

// planSSHRelay decides whether a CONNECT to host:port is relayed. It returns
// nil and a note for the tunnel's row when a binding names the destination and
// the session still cannot relay it.
func (p *Proxy) planSSHRelay(ctx context.Context, sess *Session, host string, port int) (*sshRelayPlan, string) {
	inj := p.broker.injector
	if inj == nil || !sess.RelaysSSH() || sess.ProjectID == "" {
		return nil, ""
	}
	dests, err := inj.InjectionDestinations(ctx, sess.ProjectID)
	if err != nil {
		return nil, "the project's credential bindings could not be read, so the connection is not relayed: " + err.Error()
	}
	if len(boundTo(dests, secretbroker.ProtocolSSH, host, port)) == 0 {
		return nil, ""
	}
	if !sess.relaysSSHTo(host, port) {
		return nil, "an SSH credential bound to " + host + " after this session was issued is not presented on it"
	}
	return &sshRelayPlan{host: host, port: port}, ""
}

// relaySSH serves a relayed CONNECT until the connection ends.
func (p *Proxy) relaySSH(w http.ResponseWriter, r *http.Request, sess *Session, dest Destination, plan *sshRelayPlan) {
	host, port := plan.host, plan.port
	// The CONNECT authenticated with this credential a moment ago; its token
	// is what the relay CA is derived from.
	_, token, err := ParseProxyCredential(r.Header.Get("Proxy-Authorization"))
	if err != nil {
		p.refuse(w, nil, r, http.StatusProxyAuthRequired, err)
		return
	}
	if !sess.beginSSHRelay() {
		err := fmt.Errorf("%w: the session already has %d SSH connections the proxy relays",
			ErrConnectionLimit, maxSSHRelaysPerSession)
		countInjectionRefusal(err)
		p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port, err, "")
		p.refuse(w, nil, r, http.StatusTooManyRequests, err)
		return
	}
	defer sess.endSSHRelay()
	hj, ok := w.(http.Hijacker)
	if !ok {
		herr := fmt.Errorf("%w: connection does not support tunnelling", ErrInvalidRequest)
		p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port, herr, "")
		p.refuse(w, nil, r, http.StatusInternalServerError, herr)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port,
			fmt.Errorf("%w: hijack: %v", ErrInvalidRequest, err), "")
		return
	}
	var pending []byte
	if n := buf.Reader.Buffered(); n > 0 {
		if peek, perr := buf.Reader.Peek(n); perr == nil {
			pending = append([]byte(nil), peek...)
		}
	}
	conn := &interceptConn{Conn: client, sess: sess, pending: pending, closed: make(chan struct{})}
	rc := &sshRelayConn{p: p, sess: sess, dest: dest, host: host, port: port, token: token, conn: conn,
		stop: make(chan struct{}), programs: map[string]int{}, refused: map[string]int{}}

	// Registered as the TLS terminations are: ending the session closes the
	// workload's socket and the one to the server, and moves only the
	// workload's expiry, so the handshake's own deadline holds.
	clientHandle := &sessionHandle{expire: conn.setExpiry, close: func() { _ = conn.Close() }}
	upstreamHandle := &sessionHandle{close: rc.closeUpstream}
	if !sess.track(clientHandle) || !sess.track(upstreamHandle) {
		sess.untrack(clientHandle)
		_ = client.Close()
		p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port,
			fmt.Errorf("%w: session ended before the connection opened", ErrSessionExpired), "")
		return
	}
	defer func() {
		sess.untrack(clientHandle)
		sess.untrack(upstreamHandle)
	}()
	if !p.tunnels.add(client) {
		_ = client.Close()
		return
	}
	defer p.tunnels.remove(client)

	if _, err := buf.WriteString("HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = client.Close()
		return
	}
	if err := buf.Flush(); err != nil {
		_ = client.Close()
		return
	}

	endErr := rc.serve()
	_ = conn.Close()
	rc.closeUpstream()
	rc.wait()
	if !rc.logged.Load() {
		// The login never completed: one row says why.
		if endErr == nil {
			endErr = fmt.Errorf("%w: the workload ended the SSH handshake before logging in", ErrInvalidRequest)
		}
		endErr = scrubErr(endErr, sess.scrubber())
		countInjectionRefusal(endErr)
		p.broker.auditRequest(sess, secretbroker.ActionEgressConnect, host, port, endErr, "")
		return
	}
	if endErr == nil && (sess.Closed() || !p.broker.now().Before(sess.ExpiresAt())) {
		endErr = net.ErrClosed
	}
	if endErr == nil {
		endErr = rc.endReason()
	}
	summary := rc.summary()
	if endErr != nil {
		if cerr := p.sessionEnded(endErr, sess); !isBenignCopyErr(cerr) {
			cerr = scrubErr(cerr, sess.scrubber())
			p.broker.auditRequest(sess, secretbroker.ActionEgressClose, host, port,
				fmt.Errorf("%w (%s)", cerr, summary), "")
			return
		}
	}
	p.broker.auditRequest(sess, secretbroker.ActionEgressClose, host, port, nil, "relayed SSH connection closed: "+summary)
}

// sshRelayConn is one relayed SSH connection.
type sshRelayConn struct {
	p     *Proxy
	sess  *Session
	dest  Destination
	host  string
	port  int
	token string
	conn  *interceptConn

	// Set by the login, before the workload's connection is served.
	loginOnce sync.Once
	loginErr  error
	inj       *secretbroker.Injection
	upMu      sync.Mutex
	upRaw     net.Conn
	upClosed  bool
	up        ssh.Conn
	upChans   <-chan ssh.NewChannel
	upReqs    <-chan *ssh.Request
	upKey     string
	// logged: the workload logged in, and the connection row was written.
	logged atomic.Bool

	server *ssh.ServerConn
	wg     sync.WaitGroup
	stop   chan struct{}
	ended  atomic.Pointer[error]
	once   sync.Once

	open atomic.Int32
	// bytesUp and bytesDown are what the workload sent and received on the
	// connection, SSH framing included: what the session was charged for it.
	bytesUp, bytesDown atomic.Int64
	mu                 sync.Mutex
	programs           map[string]int
	refused            map[string]int
	// agent, x11 and forwards record that the workload asked for, and the
	// binding allowed, agent forwarding, X11 forwarding or a remote forward:
	// the server's channels of that kind are relayed back only then.
	agent, x11, forwards atomic.Bool
	// gitRows counts the git refusals the connection wrote rows for, and
	// fetched the repositories it wrote a fetch row for (under mu).
	gitRows int
	fetched map[string]bool
	// boundAt is when the binding was last found standing, in Unix
	// nanoseconds.
	boundAt atomic.Int64
}

// relayBanner is a refusal as the relay shows it to the workload: one line,
// scrubbed of whatever the session presented.
func relayBanner(err error, scrub *scrubber) string {
	msg := scrubErr(err, scrub).Error()
	msg = strings.TrimPrefix(msg, "egressbroker: ")
	return "cloop egress relay: " + clipText(strings.Join(strings.Fields(msg), " "), 400) + "\r\n"
}

// serve runs the workload's side of the connection: the handshake and the
// login, then its channels until either side ends. It reports why it ended,
// when that was a refusal rather than a hang-up.
func (rc *sshRelayConn) serve() error {
	if len(rc.conn.pending) > 0 {
		if err := rc.sess.addUp(int64(len(rc.conn.pending))); err != nil {
			return err
		}
	}
	ca, err := sshRelayCA(rc.sess.ID, rc.token)
	if err != nil {
		return err
	}
	hostKey, err := sshRelayHostSigner(ca, rc.host, time.Now())
	if err != nil {
		return fmt.Errorf("egressbroker: mint the relay's host certificate: %w", err)
	}
	cfg := &ssh.ServerConfig{
		NoClientAuth:         true,
		NoClientAuthCallback: rc.login,
		// A workload whose login failed may offer its own keys; each is
		// refused without a word, the banner having said why once.
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, errors.New("the relay logs in with the binding's credential, not the workload's keys")
		},
		MaxAuthTries:  2,
		ServerVersion: sshRelayVersion,
	}
	cfg.AddHostKey(hostKey)
	_ = rc.conn.SetDeadline(time.Now().Add(sshRelayHandshakeTimeout))
	sc, chans, reqs, err := ssh.NewServerConn(&countingConn{Conn: rc.conn, read: &rc.bytesUp, written: &rc.bytesDown}, cfg)
	if err != nil {
		if rc.loginErr != nil {
			return rc.loginErr
		}
		if qerr := rc.conn.err(); qerr != nil {
			return qerr
		}
		return fmt.Errorf("%w: the workload's SSH handshake failed: %s", ErrInvalidRequest, clipText(err.Error(), 200))
	}
	_ = rc.conn.SetDeadline(time.Time{})
	rc.server = sc
	rc.logged.Store(true)
	rc.p.broker.auditRequest(rc.sess, secretbroker.ActionEgressConnect, rc.host, rc.port, nil, rc.loginNote())
	return rc.run(chans, reqs)
}

// login is the workload's "none" authentication: the relay logs in to the
// server for it. Once per connection — a workload asking again gets the first
// answer.
func (rc *sshRelayConn) login(meta ssh.ConnMetadata) (*ssh.Permissions, error) {
	rc.loginOnce.Do(func() { rc.loginErr = rc.connectUpstream(meta.User()) })
	if rc.loginErr != nil {
		return nil, &ssh.BannerError{Err: rc.loginErr, Message: relayBanner(rc.loginErr, rc.sess.scrubber())}
	}
	return nil, nil
}

// credential asks the secret broker for the credential the binding presents
// on the connection's destination.
func (rc *sshRelayConn) credential(ctx context.Context, bindingID string) (*secretbroker.Injection, error) {
	inj, err := rc.p.broker.injector.ProxyCredential(ctx, secretbroker.InjectionRequest{
		ProjectID: rc.sess.ProjectID, RunID: rc.sess.RunID, ExecutorID: rc.sess.ExecutorID,
		SessionID: rc.sess.ID, Scheme: secretbroker.ProtocolSSH, Host: rc.host, Port: rc.port,
		BindingID: bindingID, Schemes: SSHSchemes, Record: rc.sess.recordRow,
	})
	switch {
	case err == nil:
		return inj, nil
	case errors.Is(err, secretbroker.ErrNoInjection):
		return nil, fmt.Errorf("%w: no binding of the project names ssh://%s any more", ErrCredentialRefused,
			net.JoinHostPort(rc.host, strconv.Itoa(rc.port)))
	}
	return nil, fmt.Errorf("%w: %v", ErrCredentialRefused, err)
}

// connectUpstream logs in to the server as user, with the credential the
// binding presents.
func (rc *sshRelayConn) connectUpstream(user string) error {
	ctx, cancel := context.WithTimeout(rc.p.lifetime, rc.p.opts.dialTimeout())
	defer cancel()
	// A login opens the stored credential, which for an encrypted key is a
	// deliberately slow key derivation: a session gets a few at once, and the
	// proxy as many as it has cores.
	release, err := rc.p.takeSSHLogin(ctx, rc.sess)
	if err != nil {
		return err
	}
	defer release()
	inj, err := rc.credential(ctx, "")
	if err != nil {
		return err
	}
	cred := inj.Credential
	target := net.JoinHostPort(rc.host, strconv.Itoa(rc.port))
	if want := cred.SSHUsername(); user != want {
		// The credential's user is not named: a username is not quoted back
		// from a stored credential, here as anywhere else.
		return fmt.Errorf("%w: the workload asked to log in as %q, and the credential bound to ssh://%s is for "+
			"another user; log in as the user it is for", ErrSSHUser, clipText(user, 64), target)
	}
	pin, ok := cred.Pin()
	if !ok {
		return fmt.Errorf("%w: %s holds no SSH host pin", ErrCredentialRefused, inj.SecretName)
	}
	auth, err := cred.SSHClientAuth()
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrCredentialRefused, inj.SecretName, err)
	}
	rc.p.recordPresented(rc.sess, inj)

	raw, err := rc.p.dial(ctx, "tcp", rc.dest.AddrPort())
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrDialFailed, rc.dest.AddrPort(), err)
	}
	if !rc.setUpstream(raw) {
		_ = raw.Close()
		return fmt.Errorf("%w: the session ended while the relay connected", ErrSessionExpired)
	}
	_ = raw.SetDeadline(time.Now().Add(rc.p.opts.dialTimeout()))
	var hostKeyErr error
	verify := pin.HostKeyCallback(rc.host, rc.port, rc.p.broker.now)
	var presented ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User: cred.SSHUsername(),
		Auth: auth,
		HostKeyCallback: func(h string, a net.Addr, k ssh.PublicKey) error {
			presented = k
			if err := verify(h, a, k); err != nil {
				hostKeyErr = err
				return err
			}
			return nil
		},
		HostKeyAlgorithms: pin.HostKeyAlgorithms(rc.host, rc.port),
		ClientVersion:     sshRelayVersion,
	}
	// What crosses this socket is metered on the workload's side, as a
	// terminated TLS connection's is: counting it here too would charge the
	// session twice.
	c, chans, reqs, err := ssh.NewClientConn(raw, target, cfg)
	if err != nil {
		rc.closeUpstream()
		var hk *secretbroker.HostKeyError
		switch {
		case hostKeyErr != nil && errors.As(hostKeyErr, &hk):
			return fmt.Errorf("%w: %s presented %s %s, and %s", ErrSSHHostKey, target, hk.KeyType, hk.Fingerprint, hk.Reason)
		case hostKeyErr != nil:
			return fmt.Errorf("%w: %v", ErrSSHHostKey, hostKeyErr)
		case strings.Contains(err.Error(), "unable to authenticate"):
			return fmt.Errorf("%w: %s refused %s, the %s credential bound to it", ErrCredentialRejected, target,
				inj.SecretName, cred.Scheme)
		}
		return fmt.Errorf("%w: the SSH handshake with %s failed: %s", ErrDialFailed, target,
			clipText(strings.TrimPrefix(err.Error(), "ssh: handshake failed: "), 200))
	}
	_ = raw.SetDeadline(time.Time{})
	rc.upMu.Lock()
	rc.up, rc.upChans, rc.upReqs = c, chans, reqs
	closed := rc.upClosed
	rc.upMu.Unlock()
	if closed {
		_ = c.Close()
		return fmt.Errorf("%w: the session ended while the relay logged in", ErrSessionExpired)
	}
	rc.inj = inj
	if presented != nil {
		rc.upKey = presented.Type() + " " + ssh.FingerprintSHA256(presented)
	}
	return nil
}

// takeSSHLogin waits for a login slot of the session's and of the proxy's,
// for as long as ctx allows, and returns the function that gives them back.
func (p *Proxy) takeSSHLogin(ctx context.Context, sess *Session) (func(), error) {
	mine := sess.sshLoginSlots()
	select {
	case mine <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: the session's other SSH logins did not finish in time", ErrProxyBusy)
	}
	select {
	case p.sshLogins <- struct{}{}:
	case <-ctx.Done():
		<-mine
		return nil, fmt.Errorf("%w: the relay is logging in as many connections as it may at once", ErrProxyBusy)
	}
	return func() {
		<-p.sshLogins
		<-mine
	}, nil
}

// setUpstream records the socket to the server, or reports that the
// connection was closed already.
func (rc *sshRelayConn) setUpstream(raw net.Conn) bool {
	rc.upMu.Lock()
	defer rc.upMu.Unlock()
	if rc.upClosed {
		return false
	}
	rc.upRaw = raw
	return true
}

// closeUpstream closes the connection to the server. Idempotent, and safe
// before it opened.
func (rc *sshRelayConn) closeUpstream() {
	rc.upMu.Lock()
	rc.upClosed = true
	up, raw := rc.up, rc.upRaw
	rc.upMu.Unlock()
	if up != nil {
		_ = up.Close()
	}
	if raw != nil {
		_ = raw.Close()
	}
}

// loginNote is the connection row's reason.
func (rc *sshRelayConn) loginNote() string {
	var b strings.Builder
	fmt.Fprintf(&b, "SSH relayed to ssh://%s at %s, logged in with %s (binding %s) as the user it is for",
		net.JoinHostPort(rc.host, strconv.Itoa(rc.port)), rc.dest.Addr, rc.inj.SecretName, rc.inj.BindingID)
	if rc.upKey != "" {
		b.WriteString("; the server's host key " + rc.upKey + " matched the credential's pin")
	}
	if fwd := forwardingNote(rc.inj.Destination); fwd != "" {
		b.WriteString("; " + fwd)
	}
	return b.String()
}

// forwardingNote says which forwarding a destination allows.
func forwardingNote(d secretbroker.Destination) string {
	var on []string
	if d.AgentForwarding {
		on = append(on, "agent")
	}
	if d.X11Forwarding {
		on = append(on, "X11")
	}
	if d.PortForwarding {
		on = append(on, "port")
	}
	if len(on) == 0 {
		return ""
	}
	return "the binding allows " + strings.Join(on, ", ") + " forwarding"
}

// end ends the connection for why, once.
func (rc *sshRelayConn) end(why error) {
	if why != nil {
		rc.ended.CompareAndSwap(nil, &why)
	}
	rc.once.Do(func() {
		close(rc.stop)
		if rc.server != nil {
			_ = rc.server.Close()
		}
		_ = rc.conn.Close()
		rc.closeUpstream()
	})
}

// endReason is why the relay ended the connection, when it did.
func (rc *sshRelayConn) endReason() error {
	if p := rc.ended.Load(); p != nil {
		return *p
	}
	return rc.conn.err()
}

// wait waits for the connection's goroutines.
func (rc *sshRelayConn) wait() { rc.wg.Wait() }

// note records a program the workload ran, for the close row.
func (rc *sshRelayConn) note(what string) {
	rc.mu.Lock()
	tally(rc.programs, what)
	rc.mu.Unlock()
}

// refuse records a request or channel the relay refused, for the close row
// and the refusal count.
func (rc *sshRelayConn) refuse(what string, err error) {
	rc.mu.Lock()
	tally(rc.refused, what)
	rc.mu.Unlock()
	countInjectionRefusal(err)
}

// tally counts what in m, under "other" once m names as many kinds as a close
// row lists: the kinds are the workload's to choose.
func tally(m map[string]int, what string) {
	if _, ok := m[what]; !ok && len(m) >= maxRelaySummaryKeys {
		what = "other"
	}
	m[what]++
}

// summary describes what the connection carried, for its close row: the
// programs run, what was refused, and the bytes moved.
func (rc *sshRelayConn) summary() string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	list := func(m map[string]int) string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			if m[k] > 1 {
				parts = append(parts, fmt.Sprintf("%s ×%d", k, m[k]))
			} else {
				parts = append(parts, k)
			}
		}
		return strings.Join(parts, ", ")
	}
	var parts []string
	if len(rc.programs) > 0 {
		parts = append(parts, "ran "+list(rc.programs))
	} else {
		parts = append(parts, "ran nothing")
	}
	if len(rc.refused) > 0 {
		parts = append(parts, "refused "+list(rc.refused))
	}
	parts = append(parts, "moved "+sizeText(rc.bytesUp.Load())+" up and "+sizeText(rc.bytesDown.Load())+" down")
	return strings.Join(parts, "; ")
}

// countingConn counts what crosses a socket.
type countingConn struct {
	net.Conn
	read, written *atomic.Int64
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.read.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.written.Add(int64(n))
	return n, err
}
