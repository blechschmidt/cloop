package egressbroker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/hubca"
	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// TokenBytes is the size of a minted proxy token. 256 bits from crypto/rand
// is well past the point where guessing is the attack anyone would choose,
// which is what lets the token be stored as a bare SHA-256 rather than run
// through a password KDF: there is no dictionary to attack and no low-entropy
// user choice to protect.
const TokenBytes = 32

// DefaultSessionTTL bounds one redemption when neither the grant nor the
// broker says otherwise.
//
// Fifteen minutes matches pkg/secretbroker's lease TTL on purpose. The two
// are the same kind of object — a short-lived materialisation of a longer
// authorisation — and an operator who has learned "credentials in a sandbox
// last fifteen minutes and renew" should not have to learn a second number
// for the network.
const DefaultSessionTTL = 15 * time.Minute

// Session is one redemption of a grant: a live proxy credential, the policy
// snapshot it was issued under, and the byte counters that bound it.
//
// A session is served from the memory of the process whose proxy redeemed it,
// and nothing about it that authenticates is ever written down: the token
// exists only in the sandbox, and this process keeps its SHA-256. What may be
// written down, since Task 20383, is everything else — on a broker with a
// SessionStore, a Durable session's id, token hash, grant snapshot, deadline
// and byte counters are recorded when it is redeemed, kept in step as it is
// renewed, checkpointed as it moves bytes, and closed when it ends
// (durable.go). That is what lets the process adopting a run after a restart
// restore the run's session under the same credential, and it is why a
// restored session is not a meterless credential: it resumes counting from
// the checkpointed totals, against the same quota, and its grant is re-read
// before it is served again. A session whose grant was revoked or expired
// meanwhile is never restored. What a SIGKILL can lose is the traffic since
// the last checkpoint, not the quota.
//
// Safe for concurrent use — a single session is shared by every connection
// the sandbox opens.
type Session struct {
	ID string `json:"id"`
	// GrantID names the authority. The policy itself is snapshotted into
	// Grant below rather than re-read per request, so a request cannot be
	// evaluated against a half-updated grant; revocation lands at the next
	// redemption, bounded by the session TTL.
	GrantID string `json:"grant_id"`
	Grant   Grant  `json:"-"`

	ExecutorID string `json:"executor_id,omitempty"`
	ProjectID  string `json:"project_id,omitempty"`
	// TaskID ties every audit row to the unit of work that caused it, which
	// is what makes "what did task 20163 talk to" an answerable question.
	TaskID string `json:"task_id,omitempty"`
	// RunID names the execution the session was redeemed for (Task 20378),
	// the id the hub's dispatch rows carry, so a run's egress joins the rest
	// of its trail.
	RunID string `json:"run_id,omitempty"`
	Actor string `json:"actor,omitempty"`

	IssuedAt time.Time `json:"issued_at"`

	// deadline is the session's current expiry, in Unix nanoseconds. It only
	// moves forward, and only through ExtendSession: a session the hub keeps
	// alive for a long run is renewed rather than reissued, so its credential
	// and its byte counters stay the ones the workload already holds. Read it
	// with ExpiresAt.
	deadline atomic.Int64

	// tokenHash is SHA-256 of the minted token. The token itself is returned
	// once, from Redeem, and is never stored, logged, or recoverable —
	// including by this process.
	tokenHash [sha256.Size]byte

	// requester is who the session was issued to, labels included, so a
	// renewal can ask whether the grant is still issued to the same party.
	// Guarded by reqMu: a label change relabels a live session (Task 20432).
	// Read it with issuedTo.
	reqMu     sync.Mutex
	requester secretbroker.Requester

	bytesUp   atomic.Int64
	bytesDown atomic.Int64
	requests  atomic.Int64
	closed    atomic.Bool

	// closeReason and tunnelsCut record how the session ended, for a holder
	// that learns of it afterwards — a hub journaling a revocation it did not
	// perform. See CloseReason and TunnelsCut.
	closeReason atomic.Pointer[string]
	tunnelsCut  atomic.Int64

	// live holds the sockets this session currently owns, so ending the
	// session ends the traffic rather than only the right to start more.
	live connSet
	// done is closed when the session ends, so an in-flight plain-HTTP
	// transfer can be cancelled through its context.
	doneOnce sync.Once
	doneCh   chan struct{}

	// rec links the session to its durable record, if it has one
	// (durable.go).
	rec durability

	// intercept is the CA the session's workload trusts for the https
	// destinations its project had proxy-only credentials bound to when it
	// was redeemed (Task 20538); nil when the session terminates no TLS, or
	// when this process restored it and no CONNECT has presented the token
	// its key is derived from yet (bindreach.go). Read it with interceptCA.
	intercept atomic.Pointer[hubca.InterceptCA]
	// interceptPEM is that CA's certificate, kept in the session's record so
	// a process restoring the session can open the CA again (Task 20541).
	// Fixed at redemption or restore. interceptMu serialises the opening.
	interceptPEM []byte
	interceptMu  sync.Mutex
	// boundReach are the destinations the session reaches under its
	// project's credential bindings, as the hub checked them at dispatch
	// (RedeemRequest.Reach, Task 20541). Fixed at redemption or restore; each
	// still needs a binding standing to be reached (bindreach.go).
	boundReach []secretbroker.Destination
	// presented is what the session has presented (inject.go).
	presented presentation
	// intercepting counts the session's terminated connections.
	intercepting atomic.Int32
	// digest holds the Digest challenges the session answers, with their
	// nonce counts (digest.go).
	digest digestNonces
	// heldBytes is how much of the proxy's held-body budget the session's
	// requests hold now (bodybuf.go).
	heldBytes atomic.Int64

	// sshHosts are the ssh destinations the session's relay CA vouches for:
	// its project's SSH-bound hosts when it was redeemed with
	// RedeemRequest.SSHRelay (Task 20540), empty when it relays no SSH.
	// Fixed at redemption or restore.
	sshHosts []secretbroker.Destination
	// sshRelays counts the session's relayed SSH connections (sshrelay.go).
	sshRelays atomic.Int32
	// sshScans bounds the pushes its relayed connections scan at once, and
	// sshLogins the logins they make at once.
	sshScanOnce sync.Once
	sshScans    chan struct{}
	sshLogins   chan struct{}
}

// beginIntercept takes a slot for a terminated connection, or reports that
// the session has as many as it may.
func (s *Session) beginIntercept() bool {
	if s.intercepting.Add(1) > maxInterceptedPerSession {
		s.intercepting.Add(-1)
		return false
	}
	return true
}

// endIntercept gives a terminated connection's slot back.
func (s *Session) endIntercept() { s.intercepting.Add(-1) }

// presentation is what a session has presented: the rows written about each
// binding, and the values the destinations' answers are scrubbed of.
type presentation struct {
	mu sync.Mutex
	// rows holds action and binding pairs a row was written for.
	rows map[string]bool
	// values holds each binding's values as last presented.
	values map[string][]string
	// scrub masks every value the session has presented.
	scrub atomic.Pointer[scrubber]
}

// recordRow reports whether the secret broker writes its row about a binding
// for this session: yes once per action and binding (Task 20538), so a run
// that presents a credential on a thousand requests leaves one use row.
func (s *Session) recordRow(action secretbroker.Action, bindingID string) bool {
	s.presented.mu.Lock()
	defer s.presented.mu.Unlock()
	if s.presented.rows == nil {
		s.presented.rows = map[string]bool{}
	}
	key := string(action) + "\x00" + bindingID
	if s.presented.rows[key] {
		return false
	}
	s.presented.rows[key] = true
	return true
}

// maxPresentedPerBinding bounds the values a session keeps scrubbing for one
// binding. An OAuth 2.0 credential adds an access token each time it renews
// (Task 20539), and a run that lives for weeks would otherwise grow its
// scrubber without end. The values a binding presents now are always kept;
// the oldest of the rest go first.
const maxPresentedPerBinding = 64

// present records the values a binding was presented with and returns the
// ones that are new for the session: all of them the first time the binding is
// presented, and afterwards those it did not present before — a secret renewed
// in place, a renewed access token. A binding's earlier values stay scrubbed,
// since an answer can carry the value a destination was given before.
func (s *Session) present(bindingID string, values []string) []string {
	s.presented.mu.Lock()
	defer s.presented.mu.Unlock()
	if s.presented.values == nil {
		s.presented.values = map[string][]string{}
	}
	have := s.presented.values[bindingID]
	seen := make(map[string]bool, len(have)+len(values))
	for _, v := range have {
		seen[v] = true
	}
	var fresh []string
	for _, v := range values {
		if v != "" && !seen[v] {
			seen[v] = true
			fresh = append(fresh, v)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	kept := append(append([]string(nil), have...), fresh...)
	if over := len(kept) - maxPresentedPerBinding; over > 0 {
		current := make(map[string]bool, len(values))
		for _, v := range values {
			current[v] = true
		}
		trimmed := kept[:0:0]
		for _, v := range kept {
			if over > 0 && !current[v] {
				over--
				continue
			}
			trimmed = append(trimmed, v)
		}
		kept = trimmed
	}
	s.presented.values[bindingID] = kept
	var all []string
	for _, vs := range s.presented.values {
		all = append(all, vs...)
	}
	s.presented.scrub.Store(newScrubber(all))
	return fresh
}

// presentedValues returns every value the session presented, for a scrubber
// that adds values of its own to them.
func (s *Session) presentedValues() []string {
	if s == nil {
		return nil
	}
	s.presented.mu.Lock()
	defer s.presented.mu.Unlock()
	var all []string
	for _, vs := range s.presented.values {
		all = append(all, vs...)
	}
	return all
}

// scrubber returns what the session's answers are scrubbed with, nil before
// it presented anything.
func (s *Session) scrubber() *scrubber {
	if s == nil {
		return nil
	}
	return s.presented.scrub.Load()
}

// Intercepts reports whether the session terminates TLS to the destinations
// its project bound proxy-only credentials to.
func (s *Session) Intercepts() bool { return s != nil && len(s.interceptPEM) > 0 }

// connSet is a group of connections closed together.
//
// It exists because a proxy session is only as revocable as its open sockets.
// Marking a session closed and deleting it from a map stops the *next*
// request; it does nothing to a CONNECT tunnel that is already moving bytes,
// which is precisely the case revocation needs to cover. Tracking the sockets
// is what turns "no new connections" into "this stops now".
//
// The closed flag makes the set one-shot: a connection registered after the
// set was closed is closed immediately rather than escaping the teardown.
//
// A set may also carry a deadline, which every member gets on registration
// and again whenever it moves. A session's set carries the session's expiry,
// so a tunnel dies at the TTL even when idle — and is not cut at the old one
// when the session is renewed under it. Setting it under the same lock as
// registration is what keeps a renewal from racing a tunnel that is opening:
// either the tunnel registers first and the renewal re-arms it, or the renewal
// lands first and the tunnel registers with the new deadline.
type connSet struct {
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	closed   bool
	deadline time.Time
}

// add registers c and reports whether the set is still open. A false return
// means the caller must abandon the connection.
func (s *connSet) add(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	s.conns[c] = struct{}{}
	if !s.deadline.IsZero() {
		_ = c.SetDeadline(s.deadline)
	}
	return true
}

// setDeadline moves the set's deadline and applies it to every member.
func (s *connSet) setDeadline(d time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadline = d
	for c := range s.conns {
		_ = c.SetDeadline(d)
	}
}

func (s *connSet) remove(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, c)
}

// closeAll closes every registered connection, refuses further
// registrations, and reports how many it closed. Idempotent.
func (s *connSet) closeAll() int {
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
	s.closed = true
	s.mu.Unlock()

	for c := range conns {
		_ = c.Close()
	}
	return len(conns)
}

// count reports how many connections are registered.
func (s *connSet) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// track registers a connection with the session, or reports that the session
// has already ended.
func (s *Session) track(c net.Conn) bool { return s.live.add(c) }

// untrack deregisters a connection that closed on its own.
func (s *Session) untrack(c net.Conn) { s.live.remove(c) }

// Done returns a channel closed when the session ends, by expiry or by
// revocation.
func (s *Session) Done() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.doneCh
}

// end marks the session finished, releases its sockets, and unblocks anything
// waiting on Done. It reports whether this call was the one that ended it, so
// the caller can emit exactly one audit row.
func (s *Session) end(reason string) bool {
	if s == nil || !s.closed.CompareAndSwap(false, true) {
		return false
	}
	s.closeReason.Store(&reason)
	// Counted before the sockets go, so "N live tunnels were cut" can be said
	// about a revocation after the fact. A tunnel holds two sockets: the
	// sandbox's and the origin's.
	s.tunnelsCut.Store(int64(s.live.count() / 2))
	s.doneOnce.Do(func() { close(s.doneCh) })
	s.live.closeAll()
	if ca := s.intercept.Load(); ca != nil {
		// What the CA signed for this session dies with it.
		ca.Retire()
	}
	return true
}

// OpenTunnels reports how many CONNECT tunnels the session is carrying now.
func (s *Session) OpenTunnels() int {
	if s == nil {
		return 0
	}
	return s.live.count() / 2
}

// TunnelsCut reports how many open tunnels the session's end severed — the
// tunnels a revocation or a run's end took down mid-transfer. Zero while the
// session is live.
func (s *Session) TunnelsCut() int {
	if s == nil {
		return 0
	}
	return int(s.tunnelsCut.Load())
}

// CloseReason says why the session ended, or "" while it is live.
func (s *Session) CloseReason() string {
	if s == nil {
		return ""
	}
	if r := s.closeReason.Load(); r != nil {
		return *r
	}
	return ""
}

// ExpiresAt returns the session's current expiry: the deadline it was issued
// with, or a later one ExtendSession moved it to.
func (s *Session) ExpiresAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	n := s.deadline.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// setExpiry sets the deadline a session is issued with, before anyone else
// can see it.
func (s *Session) setExpiry(t time.Time) {
	s.deadline.Store(t.UnixNano())
	s.live.setDeadline(t)
}

// extendTo moves the deadline forward to t and reports whether it moved. A
// t at or before the current deadline changes nothing: a session is never
// shortened by a renewal, only ended — by CloseSession, which says why.
func (s *Session) extendTo(t time.Time) bool {
	want := t.UnixNano()
	for {
		cur := s.deadline.Load()
		if want <= cur {
			return false
		}
		if s.deadline.CompareAndSwap(cur, want) {
			// The sockets follow, so a tunnel opened under the old deadline
			// lives to the new one instead of dying on schedule mid-run.
			s.live.setDeadline(t)
			return true
		}
	}
}

// MarshalJSON renders the session with its current expiry, which is not a
// field because it moves.
func (s *Session) MarshalJSON() ([]byte, error) {
	type wire struct {
		ID         string    `json:"id"`
		GrantID    string    `json:"grant_id"`
		ExecutorID string    `json:"executor_id,omitempty"`
		ProjectID  string    `json:"project_id,omitempty"`
		TaskID     string    `json:"task_id,omitempty"`
		RunID      string    `json:"run_id,omitempty"`
		Actor      string    `json:"actor,omitempty"`
		IssuedAt   time.Time `json:"issued_at"`
		ExpiresAt  time.Time `json:"expires_at"`
		BytesUp    int64     `json:"bytes_up"`
		BytesDown  int64     `json:"bytes_down"`
		Requests   int64     `json:"requests"`
	}
	return json.Marshal(wire{
		ID: s.ID, GrantID: s.GrantID, ExecutorID: s.ExecutorID, ProjectID: s.ProjectID,
		TaskID: s.TaskID, RunID: s.RunID, Actor: s.Actor, IssuedAt: s.IssuedAt,
		ExpiresAt: s.ExpiresAt(), BytesUp: s.BytesUp(), BytesDown: s.BytesDown(),
		Requests: s.Requests(),
	})
}

// BindContext returns a context bounded by the session: it is cancelled at
// the session's TTL, and immediately if the session is revoked.
//
// The plain-HTTP path needs this because it has no socket of its own to put a
// deadline on — the response body is streamed by an http.Transport, and the
// only handle on it is the request context. Without it a workload could hold
// an endless chunked response open long past its lease.
//
// The deadline is re-read when it is reached rather than fixed at the start,
// because a renewal can move it while a response is streaming; only a deadline
// that is still the session's when it arrives ends the exchange.
func (s *Session) BindContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	// The watcher exits on ctx.Done, which the caller's deferred cancel
	// guarantees, so it cannot outlive the request.
	go func() {
		for {
			deadline := s.ExpiresAt()
			timer := time.NewTimer(time.Until(deadline))
			select {
			case <-s.doneCh:
				timer.Stop()
				cancel()
				return
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				if !s.ExpiresAt().After(deadline) {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

// Redemption is what a caller gets back from Broker.Redeem: the session, and
// the one and only copy of its token.
//
// The token is a separate field rather than a Session field so that a Session
// can be marshalled, logged, or returned over an API without any possibility
// of carrying the credential with it — the same property pkg/secretbroker
// gets by keeping Secret.Sealed json:"-".
type Redemption struct {
	Session *Session
	// Token is the plaintext proxy token. Single-use in the sense that
	// matters: it is minted for exactly one session and cannot be presented
	// to mint another.
	Token string
	// ProxyURL is the full "http://id:token@host:port" the sandbox uses. It
	// carries the credential, so it is never audited or logged.
	ProxyURL string
	// NoProxy lists further hosts the workload must reach directly rather
	// than through the proxy, beyond loopback — the hub's own endpoints, such
	// as its git proxy, which a grant does not name and should not have to.
	NoProxy []string
	// InterceptCA is the PEM certificate of the session's interception CA,
	// nil when the session terminates no TLS (RedeemRequest.Intercept). The
	// workload trusts it, for the hosts its name constraints permit and no
	// others. Public.
	InterceptCA []byte
	// InterceptHosts are the https destinations the interception CA was
	// minted for, as "host:port" (Task 20541): the URLs the workload's git
	// trusts it for (executor.EgressTrust.HTTPSHosts).
	InterceptHosts []string
	// SSHKnownHosts is the known_hosts line the workload's OpenSSH trusts the
	// session's SSH relay with (Task 20540): an @cert-authority line naming
	// the project's SSH-bound hosts and the relay CA's public key. Empty when
	// the session relays no SSH (RedeemRequest.SSHRelay). Public.
	SSHKnownHosts string
	// SSHHosts are those hosts, as known_hosts patterns ("host",
	// "[host]:port").
	SSHHosts []string
}

// SSHConfig renders the ssh_config(5) block that sends the workload's
// OpenSSH to the session's SSH-bound hosts through the relay: a ProxyCommand
// running connect — "cloop egress connect", which opens a CONNECT with the
// session credential in the environment — known_hosts trusting the relay CA,
// at knownHostsPath, and no login of the workload's own. Empty when the
// session relays no SSH.
func (r Redemption) SSHConfig(knownHostsPath, connect string) string {
	if r.SSHKnownHosts == "" || len(r.SSHHosts) == 0 {
		return ""
	}
	// One rendering for the hub and every driver (Task 20541).
	return executor.EgressSSHConfig(r.SSHHosts, knownHostsPath, connect)
}

// Trust is the public half of the redemption a workload's sandbox is given
// with its proxy variables (Task 20541): the interception CA and the hosts it
// vouches for, the SSH relay's known_hosts line and its hosts. nil when the
// session presents nothing.
func (r Redemption) Trust() *executor.EgressTrust {
	t := &executor.EgressTrust{}
	if len(r.InterceptCA) > 0 {
		t.CA = append([]byte(nil), r.InterceptCA...)
		t.HTTPSHosts = append([]string(nil), r.InterceptHosts...)
	}
	if r.SSHKnownHosts != "" {
		t.SSHKnownHosts = r.SSHKnownHosts
		t.SSHHosts = append([]string(nil), r.SSHHosts...)
	}
	if t.Empty() {
		return nil
	}
	return t
}

// ProxyEnvKeys names the variables Env sets that carry the session's
// credential. A caller placing Env into a workload declares these sensitive
// (redact.EnvKey), so their values are scrubbed from the workload's output and
// left out of anything persisted about it.
var ProxyEnvKeys = []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"}

// Env returns the environment a workload needs to route through the proxy.
//
// Both cases of each variable are set because the ecosystem never agreed:
// curl and most Unix tooling read the lowercase forms, Go's
// http.ProxyFromEnvironment and most language runtimes read either, and a
// handful of Windows-origin tools read only the uppercase. Setting one and
// not the other is how a sandbox ends up with a proxy that half its tools
// ignore — and a tool that ignores the proxy in a --network=none sandbox does
// not leak, it simply fails, which is a confusing way to discover the
// mistake.
//
// NO_PROXY keeps loopback traffic local. Without it a workload that talks to
// its own sidecar on 127.0.0.1 would send that request to the proxy, which
// would refuse it as a blocked destination — correct, but for a request that
// never needed brokering. NoProxy extends it the same way for the hub's own
// endpoints.
//
// CLOOP_EGRESS_EXPIRES is the deadline the session was issued with. A hub
// renews a session for as long as its run lives, so this is when the session
// would end unrenewed, not a promise that it will.
func (r Redemption) Env() map[string]string {
	if r.Session == nil {
		return nil
	}
	exempt := []string{"localhost", "127.0.0.1", "::1"}
	seen := map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
	for _, h := range r.NoProxy {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] || strings.ContainsAny(h, ", \t\r\n") {
			continue
		}
		seen[h] = true
		exempt = append(exempt, h)
	}
	noProxy := strings.Join(exempt, ",")
	env := map[string]string{
		"HTTP_PROXY":            r.ProxyURL,
		"HTTPS_PROXY":           r.ProxyURL,
		"http_proxy":            r.ProxyURL,
		"https_proxy":           r.ProxyURL,
		"NO_PROXY":              noProxy,
		"no_proxy":              noProxy,
		"CLOOP_EGRESS_SESSION":  r.Session.ID,
		"CLOOP_EGRESS_ALLOW":    strings.Join(r.Session.Grant.Hosts, ","),
		"CLOOP_EGRESS_EXPIRES":  r.Session.ExpiresAt().Format(time.RFC3339),
		"CLOOP_EGRESS_GRANT_ID": r.Session.GrantID,
	}
	if len(r.Session.Grant.CIDRs) > 0 {
		env["CLOOP_EGRESS_ALLOW_CIDRS"] = strings.Join(r.Session.Grant.CIDRs, ",")
	}
	return env
}

// EnvLines renders Env as sorted "K=V" strings, ready to append to an
// executor.Spec's Env.
func (r Redemption) EnvLines() []string {
	env := r.Env()
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

// Expired reports whether the session's TTL has elapsed at now.
func (s *Session) Expired(now time.Time) bool {
	return s == nil || s.closed.Load() || !now.Before(s.ExpiresAt())
}

// TTL returns the remaining lifetime at now, clamped at zero.
func (s *Session) TTL(now time.Time) time.Duration {
	if s == nil {
		return 0
	}
	d := s.ExpiresAt().Sub(now)
	if d < 0 {
		return 0
	}
	return d
}

// BytesUp and BytesDown report the running totals.
func (s *Session) BytesUp() int64   { return s.bytesUp.Load() }
func (s *Session) BytesDown() int64 { return s.bytesDown.Load() }

// Requests reports how many proxy requests this session has made.
func (s *Session) Requests() int64 { return s.requests.Load() }

// Closed reports whether the session has been retired.
func (s *Session) Closed() bool { return s != nil && s.closed.Load() }

// verify compares a presented token against the stored hash in constant time.
//
// The comparison is over hashes rather than over the tokens themselves so
// that no code path holds the plaintext for longer than the request, and it
// is constant-time so that the number of leading bytes an attacker guessed
// right is not observable in the response latency.
func (s *Session) verify(token string) bool {
	if s == nil {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(sum[:], s.tokenHash[:]) == 1
}

// addUp records bytes sent by the sandbox and reports whether the up quota
// is now exceeded.
//
// The counter is advanced before the check, so the returned error describes
// the state the transfer is actually in. Callers tear the transfer down on
// true rather than trimming the write: a truncated request body delivered to
// an origin is worse than a failed one.
func (s *Session) addUp(n int64) error {
	if n <= 0 {
		return nil
	}
	total := s.bytesUp.Add(n)
	countBytes(hubmetrics.EgressUp, n)
	if limit := s.Grant.MaxBytesUp; limit > 0 && total > limit {
		return fmt.Errorf("%w: sent %s of the %s upload budget",
			ErrQuotaExceeded, FormatBytes(total), FormatBytes(limit))
	}
	return nil
}

// addDown records bytes received from the origin and reports whether the
// down quota is now exceeded.
func (s *Session) addDown(n int64) error {
	if n <= 0 {
		return nil
	}
	total := s.bytesDown.Add(n)
	countBytes(hubmetrics.EgressDown, n)
	if limit := s.Grant.MaxBytesDown; limit > 0 && total > limit {
		return fmt.Errorf("%w: received %s of the %s download budget",
			ErrQuotaExceeded, FormatBytes(total), FormatBytes(limit))
	}
	return nil
}

// checkLive is the per-request gate on the session itself: still open, not
// expired.
func (s *Session) checkLive(now time.Time) error {
	if s == nil || s.closed.Load() {
		return fmt.Errorf("%w: session was closed", ErrSessionExpired)
	}
	if exp := s.ExpiresAt(); !now.Before(exp) {
		return fmt.Errorf("%w: session %s expired at %s",
			ErrSessionExpired, s.ID, exp.Format(time.RFC3339))
	}
	if s.Grant.MaxBytesUp > 0 && s.bytesUp.Load() >= s.Grant.MaxBytesUp {
		return fmt.Errorf("%w: upload budget of %s is spent",
			ErrQuotaExceeded, FormatBytes(s.Grant.MaxBytesUp))
	}
	if s.Grant.MaxBytesDown > 0 && s.bytesDown.Load() >= s.Grant.MaxBytesDown {
		return fmt.Errorf("%w: download budget of %s is spent",
			ErrQuotaExceeded, FormatBytes(s.Grant.MaxBytesDown))
	}
	return nil
}

// newToken mints a proxy token and its stored hash.
func newToken() (string, [sha256.Size]byte, error) {
	buf := make([]byte, TokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", [sha256.Size]byte{}, fmt.Errorf("egressbroker: generate token: %w", err)
	}
	// The prefix (Task 20454) lets a hub process that adopted the run, and
	// holds only this token's hash, find it in the run's output and pushes.
	tok := redact.EgressTokenPrefix + hex.EncodeToString(buf)
	return tok, sha256.Sum256([]byte(tok)), nil
}

// TokenLen is the length of the proxy password a session is minted with since
// Task 20454: redact.EgressTokenPrefix and TokenBytes of entropy, hex. One
// minted before then is the bare hex, and keeps authenticating: only its hash
// is kept, of whatever was minted.
const TokenLen = len(redact.EgressTokenPrefix) + 2*TokenBytes

// newSessionID returns a session identifier. Unlike the token this is not a
// secret — it is a map key and an audit field — but it is random anyway so
// that session counts and issuance rates are not inferable from it.
func newSessionID() (string, error) { return newID("sess") }

// newID returns a prefixed 96-bit identifier, matching pkg/secretbroker's
// format so IDs from the two brokers are visibly of a kind.
func newID(prefix string) (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("egressbroker: generate id: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(buf), nil
}

// buildProxyURL assembles the credential-bearing URL for a session.
//
// url.UserPassword handles the escaping, which matters because the session ID
// carries an underscore and a naive concatenation would be one encoding bug
// away from a credential that only works by accident.
func buildProxyURL(endpoint, sessionID, token string) (string, error) {
	e := strings.TrimSpace(endpoint)
	if e == "" {
		return "", fmt.Errorf("egressbroker: proxy endpoint is not configured")
	}
	if !strings.Contains(e, "://") {
		e = "http://" + e
	}
	u, err := url.Parse(e)
	if err != nil {
		return "", fmt.Errorf("egressbroker: parse proxy endpoint %q: %w", endpoint, err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("egressbroker: proxy endpoint %q has no host", endpoint)
	}
	// The proxy speaks cleartext HTTP on its listener; the confidentiality of
	// what flows through it comes from the tunnelled TLS, not from the hop to
	// the proxy. Forcing the scheme keeps a stray "https://" in config from
	// producing a client that TLS-handshakes at a plaintext listener and
	// reports a certificate error nobody can explain.
	u.Scheme = "http"
	u.User = url.UserPassword(sessionID, token)
	u.Path = ""
	u.RawQuery = ""
	return u.String(), nil
}

// issuedTo returns who the session is judged as now: the requester it was
// issued to, relabeled since if its executor's labels changed (Task 20432).
func (s *Session) issuedTo() secretbroker.Requester {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	r := s.requester
	r.Labels = copyLabels(r.Labels)
	return r
}
