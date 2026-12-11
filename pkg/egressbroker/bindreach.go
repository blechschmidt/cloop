package egressbroker

// bindreach.go is the egress proxy's side of wiring proxy-only credentials into
// runs (Task 20541): what a session may reach because its project bound a
// credential, the interception CA any hub process can open again from the
// session's token, and the watch that ends a connection the moment the binding
// it relied on stops standing.
//
// # Reach through a binding
//
// A run whose project binds a credential reaches the bound destinations through
// the proxy whether or not an egress grant names them: the hub checked each one
// at dispatch against the firewall superset of the executor the run landed on
// (secretbroker.ProjectReach), and gave the session what passed
// (RedeemRequest.Reach). At each connection the proxy asks again, of the
// bindings as they stand, whether one still names the destination — so
// unbinding takes the reach away at once, and a binding made after the session
// was redeemed adds none. Only public addresses are reached this way: the proxy
// dials from the hub's network, which is not the run's, and private space there
// is reached only where an operator's egress grant names a CIDR.
//
// A session may be redeemed for bindings alone (RedeemRequest.BindingsOnly),
// for a project that holds no egress grant: its policy is the bound
// destinations and nothing else, its quotas the hub's defaults.
//
// # An interception CA any hub process can open
//
// The CA's key is derived from the session's token, as the SSH relay CA is
// (sshrelay.go), and its certificate is kept in the session's record. A hub
// process restoring the session — after the one that redeemed it stopped, or
// as another member of the cluster — opens the CA again on the first CONNECT
// that presents the token (openIntercept), and the workload goes on trusting
// the CA it was given. Nothing that is not the token opens it: the record
// holds a certificate, which is public, and the token's SHA-256.
//
// # Within seconds of a binding ending
//
// A credential is asked for per request (secretbroker.ProxyCredential), so a
// request made after a binding ends carries none. What a request cannot see is
// a connection already open on the strength of it: a WebSocket that presented
// it at its handshake, an SSH connection the relay logged in with it, a TLS
// connection the proxy terminated because a binding named its host, a response
// still streaming. Each holds its bindings in the proxy's watch, which asks the
// secret broker every bindingRecheckEvery whether each binding held still
// stands — a lookup that opens nothing — and ends whatever held one that does
// not. RecheckBindings asks at once, for a hub that has just ended a binding
// itself.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hubca"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// interceptCAInfo is the HKDF label of a session's interception CA key.
const interceptCAInfo = "cloop egress interception CA key v1"

// bindingRecheckEvery is how often the proxy asks whether the bindings its
// open connections hold still stand. A variable so tests can shorten it.
var bindingRecheckEvery = 2 * time.Second

// boundReachCIDRs are address ranges a destination reached under a binding
// may resolve to beside the public Internet. Empty in production; a test whose
// origins listen on loopback sets it.
var boundReachCIDRs []string

// interceptCAKey derives a session's interception CA key from its id and
// token: a P-256 scalar read from HKDF, with a counter for the rare draw that
// is not one.
func interceptCAKey(sessionID, token string) (*ecdsa.PrivateKey, error) {
	if sessionID == "" || token == "" {
		return nil, errors.New("egressbroker: the interception CA needs the session's id and token")
	}
	for i := 0; i < 16; i++ {
		info := interceptCAInfo
		if i > 0 {
			info += " #" + strconv.Itoa(i)
		}
		d, err := hkdf.Key(sha256.New, []byte(token), []byte(sessionID), info, 32)
		if err != nil {
			return nil, fmt.Errorf("egressbroker: derive the interception CA key: %w", err)
		}
		if key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d); err == nil {
			return key, nil
		}
	}
	return nil, errors.New("egressbroker: no interception CA key could be derived")
}

// interceptCA returns the session's open interception CA, or nil.
func (s *Session) interceptCA() *hubca.InterceptCA {
	if s == nil {
		return nil
	}
	return s.intercept.Load()
}

// openIntercept opens the session's interception CA from token, when the
// session has a certificate and no open CA — a session this process restored.
// The token has just authenticated the request, so it is the session's.
func (s *Session) openIntercept(token string) {
	if s == nil || len(s.interceptPEM) == 0 || s.intercept.Load() != nil || s.Closed() {
		return
	}
	s.interceptMu.Lock()
	defer s.interceptMu.Unlock()
	if s.intercept.Load() != nil {
		return
	}
	key, err := interceptCAKey(s.ID, token)
	if err != nil {
		return
	}
	ca, err := hubca.OpenInterceptCA(s.interceptPEM, key, nil)
	if err != nil {
		return
	}
	s.intercept.Store(ca)
	if s.Closed() {
		// Ended while this was opening: what it signs dies with it.
		ca.Retire()
	}
}

// InterceptCertPEM returns the certificate of the session's interception CA,
// nil when it terminates no TLS. Public.
func (s *Session) InterceptCertPEM() []byte {
	if s == nil {
		return nil
	}
	return append([]byte(nil), s.interceptPEM...)
}

// BoundReach returns the destinations the session reaches under its project's
// credential bindings (Task 20541).
func (s *Session) BoundReach() []secretbroker.Destination {
	if s == nil {
		return nil
	}
	return append([]secretbroker.Destination(nil), s.boundReach...)
}

// SSHRelayHosts returns the ssh destinations the session's relay vouches
// for, one known_hosts pattern each (Task 20542): what a project's Egress
// proxy section lists for a live session.
func (s *Session) SSHRelayHosts() []string {
	if s == nil || len(s.sshHosts) == 0 {
		return nil
	}
	return SSHHostList(s.sshHosts)
}

// BindingsOnly reports whether the session was redeemed for its project's
// credential bindings alone, with no egress grant.
func (s *Session) BindingsOnly() bool { return s != nil && s.GrantID == "" && len(s.boundReach) > 0 }

// reviveIntercept opens a restored session's interception CA with the token
// the request presents.
func (p *Proxy) reviveIntercept(sess *Session, r *http.Request) {
	if sess == nil || len(sess.interceptPEM) == 0 || sess.interceptCA() != nil {
		return
	}
	if _, token, err := ParseProxyCredential(r.Header.Get("Proxy-Authorization")); err == nil {
		sess.openIntercept(token)
	}
}

// reachSchemes are the binding schemes a connection to host:port may be
// reached under: what a CONNECT carries is TLS or SSH, a plain request http.
func reachSchemes(connect bool) []string {
	if connect {
		return []string{secretbroker.ProtocolHTTPS, secretbroker.ProtocolSSH}
	}
	return []string{secretbroker.ProtocolHTTP}
}

// reachedByBinding reports whether the session reaches host:port under its
// project's bindings: one of the destinations it was given at redemption names
// it, and an active binding of the project still does.
func (p *Proxy) reachedByBinding(ctx context.Context, sess *Session, connect bool, host string, port int) bool {
	inj := p.broker.injector
	if inj == nil || sess.ProjectID == "" || len(sess.boundReach) == 0 {
		return false
	}
	schemes := reachSchemes(connect)
	given := false
	for _, d := range sess.boundReach {
		for _, sc := range schemes {
			if d.Scheme == sc && d.Port == port && d.NamesHost(host) {
				given = true
			}
		}
	}
	if !given {
		return false
	}
	dests, err := inj.InjectionDestinations(ctx, sess.ProjectID)
	if err != nil {
		return false
	}
	for _, sc := range schemes {
		if len(boundTo(dests, sc, host, port)) > 0 {
			return true
		}
	}
	return false
}

// authorize resolves a destination the session asks for and decides whether
// it may reach it: under its grant, or under its project's bindings. viaBinding
// reports the second, which the grant's method list does not govern — the
// binding was checked against what the run could reach on its own.
func (p *Proxy) authorize(ctx context.Context, sess *Session, connect bool, host string, port int) (Destination, bool, error) {
	var dest Destination
	var err error
	if sess.GrantID != "" {
		dest, err = Resolve(ctx, p.opts.Resolver, sess.Grant, host, port)
		if err == nil {
			return dest, false, p.refused(dest)
		}
		if !errors.Is(err, ErrHostNotAllowed) && !errors.Is(err, ErrPortNotAllowed) {
			return dest, false, err
		}
	} else {
		err = fmt.Errorf("%w: %s:%d is not a destination the project bound a credential to, and the session "+
			"has no egress grant", ErrHostNotAllowed, clipText(host, 120), port)
	}
	norm, nerr := NormalizeDestinationHost(host)
	if nerr != nil || !p.reachedByBinding(ctx, sess, connect, norm, port) {
		return Destination{}, false, err
	}
	// The binding's destination as a grant of that one host and port: the
	// same resolution, and the same refusal of every address that is not on
	// the public Internet, as any grant's.
	exact := Grant{Hosts: []string{norm}, CIDRs: boundReachCIDRs, Ports: []int{port}}
	dest, err = Resolve(ctx, p.opts.Resolver, exact, norm, port)
	if err == nil {
		err = p.refused(dest)
	}
	return dest, true, err
}

// ── the watch ──────────────────────────────────────────────────────────────

// bindingWatch ends what an open connection does on the strength of a binding
// once the binding stops standing.
type bindingWatch struct {
	p *Proxy

	mu      sync.Mutex
	holds   map[bindingKey]map[*bindingHold]struct{}
	running bool
	kick    chan struct{}
}

// bindingKey is what a hold relies on: one binding of one project, or — for
// a connection the session reached under its project's bindings — any active
// binding of the project naming a destination (reach: "schemes@host:port").
type bindingKey struct{ project, binding, reach string }

// bindingHold is one user of a binding: what to end, with why, when it stops
// standing.
type bindingHold struct {
	once sync.Once
	end  func(error)
}

// hold registers end to be called once the binding stops standing, and
// returns the release the caller defers. A hold made while the proxy is
// stopping is ended at once.
func (w *bindingWatch) hold(key bindingKey, end func(error)) func() {
	if w == nil || key.project == "" || (key.binding == "" && key.reach == "") || end == nil {
		return func() {}
	}
	h := &bindingHold{end: end}
	w.mu.Lock()
	if w.holds == nil {
		w.holds = map[bindingKey]map[*bindingHold]struct{}{}
	}
	if w.holds[key] == nil {
		w.holds[key] = map[*bindingHold]struct{}{}
	}
	w.holds[key][h] = struct{}{}
	start := !w.running
	if start {
		w.running = true
		if w.kick == nil {
			w.kick = make(chan struct{}, 1)
		}
	}
	w.mu.Unlock()
	if start {
		if !w.p.startBackground() {
			// The proxy is stopping: so is everything that held a binding.
			w.endAll(errors.New("the egress proxy is stopping"))
			return func() {}
		}
		go func() {
			defer w.p.background.Done()
			defer func() {
				if recover() != nil {
					w.endAll(errors.New("the egress proxy's binding check failed"))
				}
			}()
			w.run()
		}()
	}
	return func() {
		w.mu.Lock()
		if set := w.holds[key]; set != nil {
			delete(set, h)
			if len(set) == 0 {
				delete(w.holds, key)
			}
		}
		w.mu.Unlock()
	}
}

// recheck asks at once rather than at the next tick.
func (w *bindingWatch) recheck() {
	if w == nil {
		return
	}
	w.mu.Lock()
	k := w.kick
	w.mu.Unlock()
	if k == nil {
		return
	}
	select {
	case k <- struct{}{}:
	default:
	}
}

// run checks the held bindings every bindingRecheckEvery, and when kicked,
// until no binding is held or the proxy stops.
func (w *bindingWatch) run() {
	t := time.NewTicker(bindingRecheckEvery)
	defer t.Stop()
	for {
		select {
		case <-w.p.lifetime.Done():
			w.endAll(errors.New("the egress proxy is stopping"))
			return
		case <-t.C:
		case <-w.kick:
		}
		if !w.check() {
			return
		}
	}
}

// check asks about every binding held, ends the holds of each that no longer
// stands, and reports whether any binding is still held.
func (w *bindingWatch) check() bool {
	w.mu.Lock()
	keys := make([]bindingKey, 0, len(w.holds))
	for k := range w.holds {
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		w.running = false
		w.mu.Unlock()
		return false
	}
	w.mu.Unlock()
	for _, k := range keys {
		var err error
		if k.binding != "" {
			err = w.p.bindingStands(k.project, k.binding)
		} else {
			err = w.p.reachStands(k.project, k.reach)
		}
		if err == nil {
			continue
		}
		w.mu.Lock()
		set := w.holds[k]
		delete(w.holds, k)
		w.mu.Unlock()
		for h := range set {
			h.once.Do(func() { h.end(err) })
		}
	}
	return true
}

// endAll ends every hold.
func (w *bindingWatch) endAll(err error) {
	w.mu.Lock()
	all := w.holds
	w.holds = nil
	w.running = false
	w.mu.Unlock()
	for _, set := range all {
		for h := range set {
			h.once.Do(func() { h.end(err) })
		}
	}
}

// bindingStands asks the secret broker whether a binding still presents its
// credential for a project, without opening it when the broker can say so; a
// broker that cannot is asked for the credential itself.
func (p *Proxy) bindingStands(project, binding string) error {
	ctx, cancel := context.WithTimeout(p.lifetime, p.opts.dialTimeout())
	defer cancel()
	inj := p.broker.injector
	if inj == nil {
		return fmt.Errorf("%w: this proxy presents no credentials", ErrCredentialRefused)
	}
	bc, ok := inj.(bindingChecker)
	if !ok {
		// An injector that cannot say without opening the credential: the
		// per-request check is all there is (secretbroker.Broker can).
		return nil
	}
	if err := bc.InjectionStands(ctx, project, binding); err != nil {
		if (ctx.Err() != nil && p.lifetime.Err() == nil) || errors.Is(err, secretbroker.ErrBindingUnreadable) {
			// The question went unanswered, which says nothing about the
			// binding: asked again next tick, rather than ending everything
			// it serves over one failed read.
			return nil
		}
		return fmt.Errorf("%w: %v", ErrCredentialRefused, err)
	}
	return nil
}

// holdBinding registers end with the proxy's watch for one binding of the
// session's project; see bindingWatch.hold.
func (p *Proxy) holdBinding(sess *Session, binding string, end func(error)) func() {
	if sess == nil {
		return func() {}
	}
	return p.watch.hold(bindingKey{project: sess.ProjectID, binding: binding}, end)
}

// holdReach registers end with the proxy's watch for as long as an active
// binding of the session's project names host:port under one of schemes.
func (p *Proxy) holdReach(sess *Session, schemes []string, host string, port int, end func(error)) func() {
	if sess == nil || len(schemes) == 0 {
		return func() {}
	}
	return p.watch.hold(bindingKey{project: sess.ProjectID,
		reach: strings.Join(schemes, ",") + "@" + EgressHostPort(host, port)}, end)
}

// reachStands asks whether an active binding of project still names the
// destination a reach key holds.
func (p *Proxy) reachStands(project, reach string) error {
	schemesText, hostPort, ok := strings.Cut(reach, "@")
	host, portText, err := net.SplitHostPort(hostPort)
	port, perr := strconv.Atoi(portText)
	if !ok || err != nil || perr != nil {
		return fmt.Errorf("%w: an unreadable destination", ErrCredentialRefused)
	}
	inj := p.broker.injector
	if inj == nil {
		return fmt.Errorf("%w: this proxy presents no credentials", ErrCredentialRefused)
	}
	ctx, cancel := context.WithTimeout(p.lifetime, p.opts.dialTimeout())
	defer cancel()
	dests, err := inj.InjectionDestinations(ctx, project)
	if err != nil {
		// Unanswered, which says nothing about the bindings: asked again.
		return nil
	}
	for _, sc := range strings.Split(schemesText, ",") {
		if len(boundTo(dests, sc, host, port)) > 0 {
			return nil
		}
	}
	return fmt.Errorf("%w: no credential binding of the project names %s any more", ErrCredentialRefused,
		EgressHostPort(host, port))
}

// EgressHostPort renders a host and port as one destination, an IPv6
// address bracketed: executor.EgressHostPort, which the workload's trust uses.
func EgressHostPort(host string, port int) string { return executor.EgressHostPort(host, port) }

// RecheckBindings asks at once whether the bindings the proxy's open
// connections hold still stand, rather than within bindingRecheckEvery. A hub
// calls it when it has just ended a binding, deleted a secret or suspended an
// owner.
func (p *Proxy) RecheckBindings() {
	if p != nil {
		p.watch.recheck()
	}
}

// maxReachDestinations bounds what RedeemRequest.Reach may name: a project's
// bindings, each of at most 32 destinations.
const maxReachDestinations = 1024

// normalizeReach validates the destinations a session is given to reach under
// its project's bindings, and returns them normalized and without repeats.
func normalizeReach(in []secretbroker.Destination) ([]secretbroker.Destination, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > maxReachDestinations {
		return nil, fmt.Errorf("%w: a session reaches at most %d bound destinations, not %d",
			ErrInvalidGrant, maxReachDestinations, len(in))
	}
	seen := map[string]bool{}
	out := make([]secretbroker.Destination, 0, len(in))
	for _, d := range in {
		n, err := d.Normalize()
		if err != nil {
			return nil, fmt.Errorf("%w: a bound destination: %v", ErrInvalidGrant, err)
		}
		// Reach is about the host and port: a path prefix or a method list
		// limits where the credential is presented, not where the run goes.
		key := n.Scheme + "://" + n.Host + ":" + strconv.Itoa(n.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, secretbroker.Destination{Scheme: n.Scheme, Host: n.Host, Port: n.Port,
			Cleartext: n.Cleartext})
	}
	return out, nil
}

// sessionConstraints renders what a session may reach for its redemption's
// row: its grant's policy, and the bound destinations beside it.
func sessionConstraints(g Grant, reach []secretbroker.Destination) string {
	parts := []string{}
	if g.ID != "" {
		parts = append(parts, g.Summary())
	} else if q := (Grant{MaxBytesUp: g.MaxBytesUp, MaxBytesDown: g.MaxBytesDown}).Summary(); q != "none" {
		parts = append(parts, q)
	}
	if len(reach) > 0 {
		names := make([]string, 0, len(reach))
		for _, d := range reach {
			names = append(names, d.String())
		}
		parts = append(parts, "bound="+strings.Join(names, "|"))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, " ")
}
