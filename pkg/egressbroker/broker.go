package egressbroker

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubca"
	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// MaxSessionTTLCeiling is the hard upper bound on a session, regardless of
// what a grant or the config asks for. A proxy credential that lives for
// hours is not a lease, it is a configuration.
const MaxSessionTTLCeiling = 4 * time.Hour

// DefaultGrantTTL matches pkg/secretbroker's, so `--ttl` means the same thing
// in `cloop secret grant` and `cloop egress grant`.
const DefaultGrantTTL = 24 * time.Hour

// Broker issues and enforces egress grants.
//
// It owns the policy and the live sessions; pkg/egressbroker's Proxy owns the
// wire. The split is the same one pkg/secretbroker draws between broker and
// store: the part worth testing exhaustively should be testable without a
// socket, and it is — every decision below runs against an in-memory store
// with no network in sight.
//
// Safe for concurrent use.
type Broker struct {
	store   Store
	auditor secretbroker.Auditor

	mu       sync.RWMutex
	sessions map[string]*Session

	clock         func() time.Time
	maxSessionTTL time.Duration
	endpoint      string

	// defaultUp and defaultDown are the per-session quotas a grant that names
	// none is redeemed under; zero means unlimited. See WithDefaultQuotas.
	defaultUp, defaultDown int64

	// sessionStore records Durable sessions so another hub process can
	// restore them (durable.go). Nil keeps them in memory only.
	sessionStore SessionStore

	// injector answers which destinations a session's project bound
	// proxy-only credentials to, and opens them (inject.go). Nil presents
	// none.
	injector Injector
}

// Option configures a Broker.
type Option func(*Broker)

// WithAuditor sets the audit sink. Without one, decisions are enforced but
// not recorded — acceptable for tests, never for a control plane, which is
// why cmd wires secretstore.NewAuditor unconditionally.
func WithAuditor(a secretbroker.Auditor) Option {
	return func(b *Broker) {
		if a != nil {
			b.auditor = a
		}
	}
}

// WithClock overrides the time source, so TTL expiry can be exercised
// without sleeping.
func WithClock(fn func() time.Time) Option {
	return func(b *Broker) {
		if fn != nil {
			b.clock = fn
		}
	}
}

// WithMaxSessionTTL sets the ceiling applied to every redemption. Values
// above MaxSessionTTLCeiling are clamped down to it: a config typo must not
// be able to mint an all-day credential.
func WithMaxSessionTTL(d time.Duration) Option {
	return func(b *Broker) {
		if d > 0 {
			if d > MaxSessionTTLCeiling {
				d = MaxSessionTTLCeiling
			}
			b.maxSessionTTL = d
		}
	}
}

// WithEndpoint sets the address sandboxes should use to reach the proxy
// ("127.0.0.1:8899", "host.containers.internal:8899"). It is what goes into
// HTTPS_PROXY, so it must be routable *from the sandbox*, which is not
// always the same as the address the proxy listens on.
func WithEndpoint(addr string) Option {
	return func(b *Broker) {
		if s := strings.TrimSpace(addr); s != "" {
			b.endpoint = s
		}
	}
}

// WithDefaultQuotas sets the per-session byte quotas applied to a session
// whose grant names none — executors.egress.default_max_bytes_up/down on a hub.
//
// Applied at redemption rather than written into grants, so a grant made
// before the default was configured, or through a path that did not apply it,
// is bounded all the same. A grant's own quota always wins, and a default can
// only bound a session that would otherwise be unlimited: it never widens one.
func WithDefaultQuotas(up, down int64) Option {
	return func(b *Broker) {
		if up > 0 {
			b.defaultUp = up
		}
		if down > 0 {
			b.defaultDown = down
		}
	}
}

// New builds a Broker over store.
func New(store Store, opts ...Option) (*Broker, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidGrant)
	}
	b := &Broker{
		store:         store,
		auditor:       nopAuditor{},
		sessions:      make(map[string]*Session),
		clock:         time.Now,
		maxSessionTTL: DefaultSessionTTL,
	}
	for _, opt := range opts {
		opt(b)
	}
	return b, nil
}

func (b *Broker) now() time.Time { return b.clock().UTC() }

// Endpoint returns the address handed to sandboxes.
func (b *Broker) Endpoint() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.endpoint
}

// SetEndpoint updates the advertised address. The proxy calls it after
// binding, so an operator who configured port 0 still gets a usable
// HTTPS_PROXY value rather than one naming a port nothing listens on.
func (b *Broker) SetEndpoint(addr string) {
	if s := strings.TrimSpace(addr); s != "" {
		b.mu.Lock()
		b.endpoint = s
		b.mu.Unlock()
	}
}

// ---------------------------------------------------------------------------
// grants
// ---------------------------------------------------------------------------

// GrantRequest describes an egress grant to create.
type GrantRequest struct {
	Subject      secretbroker.Subject
	Scope        string
	Hosts        []string
	CIDRs        []string
	Ports        []int
	Methods      []string
	MaxBytesUp   int64
	MaxBytesDown int64
	SessionTTL   time.Duration
	// TTL is the grant's own lifetime. Zero means DefaultGrantTTL.
	TTL   time.Duration
	Actor string
}

// Grant authorises a subject to reach the network through the proxy.
func (b *Broker) Grant(ctx context.Context, req GrantRequest) (Grant, error) {
	if err := ctx.Err(); err != nil {
		return Grant{}, err
	}
	id, err := newID("egress")
	if err != nil {
		return Grant{}, err
	}
	now := b.now()
	g := Grant{
		ID:           id,
		Scope:        req.Scope,
		Subject:      req.Subject,
		Hosts:        req.Hosts,
		CIDRs:        req.CIDRs,
		Ports:        req.Ports,
		Methods:      req.Methods,
		MaxBytesUp:   req.MaxBytesUp,
		MaxBytesDown: req.MaxBytesDown,
		SessionTTL:   req.SessionTTL,
		CreatedAt:    now,
		CreatedBy:    req.Actor,
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = DefaultGrantTTL
	}
	g.ExpiresAt = now.Add(ttl)

	ev := secretbroker.Event{
		Action:  secretbroker.ActionEgressGrant,
		Actor:   req.Actor,
		Subject: req.Subject.String(),
	}
	if err := g.Validate(); err != nil {
		// A grant that fails validation never became a security decision, so
		// it is reported to the operator but not written as a denial — the
		// audit log records access outcomes, not typos.
		return Grant{}, err
	}
	ev.Constraints = g.Summary()
	ev.GrantID = g.ID
	ev.ExpiresAt = g.ExpiresAt

	if err := b.store.PutGrant(g); err != nil {
		return Grant{}, b.deny(ev, fmt.Errorf("%w: store grant: %v", ErrInvalidGrant, err))
	}
	ev.Decision = secretbroker.DecisionAllow
	b.emit(ev)
	return g, nil
}

// GrantFilter narrows ListGrants.
type GrantFilter struct {
	// Subject keeps only grants whose subject renders to this string.
	Subject string
	// ActiveOnly drops expired and revoked grants.
	ActiveOnly bool
}

// ListGrants returns grants matching the filter, newest first.
func (b *Broker) ListGrants(f GrantFilter) ([]Grant, error) {
	grants, err := b.store.ListGrants()
	if err != nil {
		return nil, err
	}
	now := b.now()
	out := grants[:0:0]
	for _, g := range grants {
		if f.Subject != "" && g.Subject.String() != f.Subject {
			continue
		}
		if f.ActiveOnly && !g.Active(now) {
			continue
		}
		out = append(out, g)
	}
	sortGrants(out)
	return out, nil
}

// Revoke marks a grant unusable and closes every live session it authorised.
//
// Closing the sessions is the difference between this and
// secretbroker.Revoke, and it is available here precisely because the
// capability is brokered rather than handed over: a leaked PAT cannot be
// recalled from a running container, but a proxy session can be torn down at
// the proxy, mid-tunnel, from the control plane. Revocation is therefore
// immediate rather than bounded by the session TTL.
func (b *Broker) Revoke(ctx context.Context, grantID, actor string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ev := secretbroker.Event{
		Action:  secretbroker.ActionEgressRevoke,
		Actor:   actor,
		GrantID: grantID,
	}
	g, err := b.store.GetGrant(grantID)
	if err != nil {
		return b.deny(ev, fmt.Errorf("%w: %s", ErrGrantNotFound, grantID))
	}
	ev.Subject = g.Subject.String()
	ev.Constraints = g.Summary()

	if !g.RevokedAt.IsZero() {
		// Idempotent: a retry is a success, not an error.
		ev.Decision = secretbroker.DecisionAllow
		ev.Reason = "already revoked at " + g.RevokedAt.UTC().Format(time.RFC3339)
		b.emit(ev)
		return nil
	}
	if err := b.store.RevokeGrant(grantID, b.now()); err != nil {
		return b.deny(ev, fmt.Errorf("%w: revoke: %v", ErrInvalidGrant, err))
	}

	closed := b.closeSessionsForGrant(grantID, "grant revoked")
	ev.Decision = secretbroker.DecisionAllow
	ev.Reason = fmt.Sprintf("revoked; %d live session(s) closed", closed)
	b.emit(ev)
	return nil
}

// ---------------------------------------------------------------------------
// sessions
// ---------------------------------------------------------------------------

// RedeemRequest identifies who wants a proxy credential.
type RedeemRequest struct {
	Requester secretbroker.Requester
	// TaskID is the unit of work, carried into every audit row this session
	// produces.
	TaskID string
	Actor  string
	// GrantID pins the redemption to one grant. Empty picks the widest
	// active match — see Redeem.
	GrantID string
	// RunID names the execution the session is for, recorded on every row the
	// session produces. Never matched against, like Requester.RunID.
	RunID string
	// Endpoint overrides the broker's advertised address for this session's
	// proxy URL. A hub serves executors of several kinds, and each reaches the
	// proxy by a different route — a container by its bridge gateway, a Pod by
	// a Service, a device by an address on the link between them — so the
	// address that goes into HTTPS_PROXY is chosen per redemption. Empty uses
	// the broker's.
	Endpoint string
	// NoProxy lists hosts the workload reaches directly; see
	// Redemption.NoProxy.
	NoProxy []string
	// Durable records the session in the broker's SessionStore (Task 20383),
	// so the hub process that adopts its run after this one stops can restore
	// it with its counters. A hub sets it for every run's session.
	Durable bool
	// Intercept says the workload will trust the session's interception CA
	// (Task 20538). The redemption mints one, constrained to the https
	// destinations the project has proxy-only credentials bound to, and
	// returns it in Redemption.InterceptCA; the proxy then terminates TLS to
	// those destinations and presents the credentials. Without it, or when
	// the project binds nothing, every CONNECT is a tunnel the proxy does not
	// look into.
	Intercept bool
	// SSHRelay says the workload will trust the session's SSH relay CA (Task
	// 20540). The redemption derives it from the session's token and returns
	// the known_hosts line naming the project's SSH-bound hosts in
	// Redemption.SSHKnownHosts; the proxy then relays a CONNECT to one of
	// them, presenting the credential bound to it. Without it, or when the
	// project binds no SSH destination, such a CONNECT is a tunnel too.
	SSHRelay bool
	// Reach are the destinations the session may reach under its project's
	// credential bindings, beyond what its grant names (Task 20541): the
	// destinations of the project's active bindings that the hub checked, at
	// dispatch, against the firewall superset of the executor the run is on.
	// Each is reached only while a binding still names it, and only at a
	// public address (bindreach.go).
	Reach []secretbroker.Destination
	// BindingsOnly redeems the session for the project's credential bindings
	// alone, with no egress grant: its policy is Reach and nothing else, its
	// quotas the broker's defaults. GrantID must be empty and Reach not.
	BindingsOnly bool
}

// Redeem mints a single-use proxy credential for the first active grant that
// matches the requester.
//
// "Single-use" is about minting, not about requests: the token authorises one
// session, which may carry many connections, and cannot be presented to mint
// a second session. The plaintext is returned here and nowhere else — the
// broker keeps only its SHA-256, so a memory dump of the control plane taken
// after this call does not yield a usable credential.
//
// When several grants match, the first by the store's newest-first ordering
// wins rather than the union of all of them. Unioning would let two narrow
// grants silently compose into a wide one, and "why can this sandbox reach
// that host" would stop having a single answer.
func (b *Broker) Redeem(ctx context.Context, req RedeemRequest) (*Redemption, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r := req.Requester
	r.ProjectID = secretbroker.NormalizeProjectID(r.ProjectID)
	actor := req.Actor
	if actor == "" {
		actor = r.ExecutorID
	}

	base := secretbroker.Event{
		Action:     secretbroker.ActionEgressRedeem,
		Actor:      actor,
		ExecutorID: r.ExecutorID,
		ProjectID:  r.ProjectID,
		TaskID:     req.TaskID,
		RunID:      req.RunID,
	}

	reach, err := normalizeReach(req.Reach)
	if err != nil {
		return nil, b.deny(base, err)
	}
	now := b.now()
	if req.BindingsOnly {
		return b.redeemForBindings(ctx, req, r, base, reach, now)
	}
	grants, err := b.store.ListGrants()
	if err != nil {
		return nil, b.deny(base, fmt.Errorf("%w: list grants: %v", ErrGrantNotFound, err))
	}

	var chosen *Grant
	var lastReason string
	// lastSentinel is why the last grant aimed at this requester was refused,
	// which is the more useful thing to count than the ErrNoGrant every
	// refused redemption ends in: "a grant exists but was revoked" and "no
	// grant targets this project" have different fixes.
	var lastSentinel error
	for i := range grants {
		g := grants[i]
		if req.GrantID != "" && g.ID != req.GrantID {
			continue
		}
		if !g.Subject.Matches(r) {
			continue
		}
		// From here the grant was aimed at this requester, so a refusal is
		// worth a row: "the token is not arriving" must be debuggable.
		if reason := g.DenyReason(now); reason != "" {
			ev := base
			ev.GrantID = g.ID
			ev.Subject = g.Subject.String()
			ev.Constraints = g.Summary()
			ev.ExpiresAt = g.ExpiresAt
			lastReason = reason
			lastSentinel = g.DenySentinel()
			_ = b.deny(ev, fmt.Errorf("%w: %s", lastSentinel, reason))
			continue
		}
		chosen = &g
		break
	}
	if chosen == nil {
		if lastReason == "" {
			lastReason = "no grant targets this executor/project"
		}
		why := lastSentinel
		if why == nil {
			why = ErrNoGrant
		}
		countRefusal(why)
		return nil, b.deny(base, fmt.Errorf("%w: %s", ErrNoGrant, lastReason))
	}

	snapshot := *chosen
	if snapshot.MaxBytesUp == 0 {
		snapshot.MaxBytesUp = b.defaultUp
	}
	if snapshot.MaxBytesDown == 0 {
		snapshot.MaxBytesDown = b.defaultDown
	}
	return b.issue(ctx, req, r, base, snapshot, reach, now)
}

// redeemForBindings issues a session for a project's credential bindings
// alone (RedeemRequest.BindingsOnly, Task 20541): no grant is chosen, the
// policy is the bound destinations the hub checked, and the quotas are the
// broker's defaults.
func (b *Broker) redeemForBindings(ctx context.Context, req RedeemRequest, r secretbroker.Requester,
	base secretbroker.Event, reach []secretbroker.Destination, now time.Time) (*Redemption, error) {
	switch {
	case strings.TrimSpace(req.GrantID) != "":
		return nil, b.deny(base, fmt.Errorf("%w: a session for the project's bindings alone names no grant",
			ErrInvalidGrant))
	case len(reach) == 0:
		countRefusal(ErrNoGrant)
		return nil, b.deny(base, fmt.Errorf("%w: the session would be for the project's credential bindings, "+
			"and none was given to reach", ErrNoGrant))
	case b.injector == nil:
		countRefusal(ErrNoGrant)
		return nil, b.deny(base, fmt.Errorf("%w: this proxy presents no credentials, so a session for the "+
			"project's credential bindings would serve nothing", ErrNoGrant))
	case r.ProjectID == "":
		return nil, b.deny(base, fmt.Errorf("%w: a session for credential bindings needs the project they are "+
			"bound to", ErrInvalidGrant))
	}
	snapshot := Grant{MaxBytesUp: b.defaultUp, MaxBytesDown: b.defaultDown}
	return b.issue(ctx, req, r, base, snapshot, reach, now)
}

// issue mints the session for the policy snapshot chosen — a grant's, or a
// bindings-only session's (snapshot.ID "") — records it, and makes it live.
func (b *Broker) issue(ctx context.Context, req RedeemRequest, r secretbroker.Requester, base secretbroker.Event,
	snapshot Grant, reach []secretbroker.Destination, now time.Time) (*Redemption, error) {
	actor := base.Actor
	id, err := newSessionID()
	if err != nil {
		return nil, err
	}
	token, hash, err := newToken()
	if err != nil {
		return nil, err
	}
	sess := &Session{
		ID:         id,
		GrantID:    snapshot.ID,
		Grant:      snapshot,
		ExecutorID: r.ExecutorID,
		ProjectID:  r.ProjectID,
		TaskID:     req.TaskID,
		RunID:      req.RunID,
		Actor:      actor,
		IssuedAt:   now,
		tokenHash:  hash,
		doneCh:     make(chan struct{}),
		// Who it was issued to, and nothing else of the request: the executor
		// as the hub recorded it, for the project (Task 20432).
		requester:  secretbroker.NewRequester(r.Executor(), secretbroker.RequestScope{ProjectID: r.ProjectID}),
		boundReach: reach,
	}
	sess.setExpiry(snapshot.SessionDeadline(now, b.maxSessionTTL))
	var interceptNote string
	var interceptHosts []string
	if req.Intercept {
		var ca *hubca.InterceptCA
		ca, interceptHosts, interceptNote = b.mintInterceptCA(ctx, r.ProjectID, id, token)
		if ca != nil {
			sess.intercept.Store(ca)
			sess.interceptPEM = ca.CertPEM()
		}
	}
	var relayNote, knownHosts string
	if req.SSHRelay {
		knownHosts, relayNote = b.redeemSSHRelay(ctx, sess, token)
	}

	endpoint := strings.TrimSpace(req.Endpoint)
	if endpoint == "" {
		b.mu.RLock()
		endpoint = b.endpoint
		b.mu.RUnlock()
	}
	proxyURL, err := buildProxyURL(endpoint, sess.ID, token)
	if err != nil {
		sess.end("its proxy URL could not be built")
		return nil, b.deny(base, err)
	}

	// Durable before the session is visible, so a hub that dies the moment
	// Redeem returns leaves a record its successor can restore. A record that
	// cannot be written costs the session its survival, not its use.
	var recordErr error
	if req.Durable {
		recordErr = b.saveRecord(sess)
	}

	b.mu.Lock()
	b.sessions[sess.ID] = sess
	b.mu.Unlock()
	// Counted down in CloseSession, the one way a session leaves the map, by
	// whichever call actually ends it.
	hubmetrics.EgressSessionsLive.Inc()

	// Re-read the grant now that the session is visible, and only now.
	//
	// This closes a race between Redeem and Revoke. Revoke stamps the store
	// and *then* snapshots the session map, so the two orderings are: either
	// the stamp lands before this re-read, and we refuse; or it lands after,
	// in which case the session is already in the map and Revoke's snapshot
	// closes it. Checking before the insert would leave a window where
	// neither happens and a live session outlives its authority.
	if snapshot.ID != "" {
		if fresh, ferr := b.store.GetGrant(snapshot.ID); ferr != nil || !fresh.Active(b.now()) {
			b.CloseSession(sess.ID, "grant became inactive during redemption")
			reason := "grant was revoked or expired during redemption"
			why := fresh.DenySentinel()
			if ferr != nil {
				reason = "grant disappeared during redemption"
				why = ErrNoGrant
			}
			countRefusal(why)
			return nil, b.deny(base, fmt.Errorf("%w: %s", ErrNoGrant, reason))
		}
	}

	ev := base
	ev.GrantID = snapshot.ID
	ev.Subject = snapshot.Subject.String()
	ev.Constraints = sessionConstraints(snapshot, reach)
	ev.LeaseID = sess.ID
	ev.ExpiresAt = sess.ExpiresAt()
	ev.Decision = secretbroker.DecisionAllow
	ev.Reason = "proxy session issued"
	if snapshot.ID == "" {
		ev.Subject = string(secretbroker.SubjectProject) + ":" + r.ProjectID
		ev.Reason = "proxy session issued for the project's credential bindings, with no egress grant"
	}
	if interceptNote != "" {
		ev.Reason += "; " + interceptNote
	}
	if relayNote != "" {
		ev.Reason += "; " + relayNote
	}
	if recordErr != nil {
		ev.Reason += "; not recorded durably, so it will not be restored if this hub process stops: " +
			recordErr.Error()
	}
	b.emit(ev)

	red := &Redemption{Session: sess, Token: token, ProxyURL: proxyURL,
		NoProxy: append([]string(nil), req.NoProxy...)}
	if len(sess.interceptPEM) > 0 {
		red.InterceptCA = append([]byte(nil), sess.interceptPEM...)
		red.InterceptHosts = interceptHosts
	}
	if knownHosts != "" {
		red.SSHKnownHosts = knownHosts
		red.SSHHosts = SSHHostList(sess.sshHosts)
	}
	return red, nil
}

// ExtendSession renews a live session for as long as the grant behind it
// still authorises it, and returns the session's deadline afterwards.
//
// It is the egress counterpart of secretbroker.Broker.Extend, and a hub calls
// it for the same reason: a run outlives one session period, and a session
// that lapsed under it would cut the run off the network part-way through. The
// grant is re-read from the store on every call, so a revocation or an expiry
// made anywhere — the dashboard, the CLI, another hub member — is refused here
// even though the session itself was issued before it. The deadline moves to
// min(now + the session TTL, the grant's own expiry), never past either, and
// never backwards; a call that cannot move it returns the current deadline and
// writes no row.
//
// The policy the session enforces is not refreshed. It is the snapshot taken
// at redemption, which is what keeps a request from being evaluated against a
// half-updated grant; grants are immutable but for revocation, which this
// refuses, so nothing is lost by it.
func (b *Broker) ExtendSession(ctx context.Context, id string) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	ev := secretbroker.Event{Action: secretbroker.ActionEgressRenew, LeaseID: id}
	sess := b.Session(id)
	if sess == nil || sess.Closed() {
		return time.Time{}, b.deny(ev, fmt.Errorf("%w: session %s is not live", ErrSessionExpired, id))
	}
	ev.Actor = sess.Actor
	ev.GrantID = sess.GrantID
	ev.ExecutorID = sess.ExecutorID
	ev.ProjectID = sess.ProjectID
	ev.TaskID = sess.TaskID
	ev.RunID = sess.RunID
	ev.Constraints = sess.Grant.Summary()

	now := b.now()
	current := sess.ExpiresAt()
	if !now.Before(current) {
		// A lapsed session stays lapsed: the reaper may already be closing it,
		// and extending it here would race that into a session the hub had
		// written off.
		return time.Time{}, b.deny(ev, fmt.Errorf("%w: session %s lapsed at %s and cannot be renewed",
			ErrSessionExpired, id, current.Format(time.RFC3339)))
	}
	g, err := b.recheckGrant(sess, now)
	if err != nil {
		return time.Time{}, b.deny(ev, err)
	}
	deadline := g.SessionDeadline(now, b.maxSessionTTL)
	if !sess.extendTo(deadline) {
		return sess.ExpiresAt(), nil
	}
	b.recordExtension(sess)
	ev.Subject = g.Subject.String()
	if sess.GrantID == "" {
		ev.Subject = string(secretbroker.SubjectProject) + ":" + sess.ProjectID
	}
	ev.ExpiresAt = sess.ExpiresAt()
	ev.Decision = secretbroker.DecisionAllow
	ev.Reason = "proxy session renewed"
	b.emit(ev)
	return ev.ExpiresAt, nil
}

// RecheckSession reports whether the grant behind a live session still
// authorises it, reading the grant from the store. It writes no row: a hub
// asks it every minute of a run, and the answer that matters — a revoked or
// expired grant — is recorded by the CloseSession the caller makes on it.
//
// It is how a revocation the hub's own broker did not perform reaches a live
// session promptly: `cloop egress revoke` in another process, or a revoke on
// another hub member, stamps the shared store and nothing else.
func (b *Broker) RecheckSession(id string) error {
	sess := b.Session(id)
	if sess == nil || sess.Closed() {
		return fmt.Errorf("%w: session %s is not live", ErrSessionExpired, id)
	}
	_, err := b.recheckGrant(sess, b.now())
	return err
}

// recheckGrant re-reads the session's grant and refuses one that has been
// revoked, has expired, or is no longer issued to the session's requester.
func (b *Broker) recheckGrant(sess *Session, now time.Time) (Grant, error) {
	if sess.GrantID == "" {
		// A session for its project's credential bindings alone (Task
		// 20541): there is no grant to re-read. What it reaches is asked of
		// the bindings as they stand, at every connection (bindreach.go).
		return sess.Grant, nil
	}
	g, err := b.store.GetGrant(sess.GrantID)
	if err != nil {
		return Grant{}, fmt.Errorf("%w: grant %s can no longer be read", ErrNoGrant, sess.GrantID)
	}
	if reason := g.DenyReason(now); reason != "" {
		return Grant{}, fmt.Errorf("%w: %s", g.DenySentinel(), reason)
	}
	if !g.Subject.Matches(sess.issuedTo()) {
		return Grant{}, fmt.Errorf("%w: grant %s is no longer issued to this requester", ErrNoGrant, sess.GrantID)
	}
	return g, nil
}

// Authenticate resolves a presented credential to its session.
//
// Every failure returns the same ErrUnauthenticated, and the token comparison
// runs even when the session ID is unknown — against a zero hash, which no
// token can match. Both are there so that response timing does not reveal
// whether a session ID exists, which would otherwise turn the proxy into an
// enumeration oracle for live sessions.
func (b *Broker) Authenticate(sessionID, token string) (*Session, error) {
	b.mu.RLock()
	sess := b.sessions[sessionID]
	b.mu.RUnlock()

	if sess == nil {
		// Burn a comparison so the unknown-ID path costs the same as the
		// wrong-token path.
		(&Session{}).verify(token)
		return nil, fmt.Errorf("%w: unknown session", ErrUnauthenticated)
	}
	if !sess.verify(token) {
		return nil, fmt.Errorf("%w: token mismatch", ErrUnauthenticated)
	}
	if err := sess.checkLive(b.now()); err != nil {
		return nil, err
	}
	return sess, nil
}

// Session returns a live session by ID, or nil.
func (b *Broker) Session(id string) *Session {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.sessions[id]
}

// Sessions returns a snapshot of the live sessions, for the CLI and UI.
func (b *Broker) Sessions() []*Session {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]*Session, 0, len(b.sessions))
	for _, s := range b.sessions {
		out = append(out, s)
	}
	return out
}

// CloseSession retires a session, closes any socket it still holds, and
// records its final byte counts.
//
// Closing the sockets is what makes revocation immediate rather than
// TTL-bounded. That is the payoff for brokering a capability instead of
// handing over a token: a leaked PAT cannot be recalled from a running
// container, but a tunnel can be severed at the proxy, mid-transfer, by the
// process that owns the socket.
//
// It is idempotent: a session torn down by the proxy and then released by the
// orchestrator produces one close row, not two.
func (b *Broker) CloseSession(id, reason string) {
	b.mu.Lock()
	sess := b.sessions[id]
	delete(b.sessions, id)
	b.mu.Unlock()
	if !sess.end(reason) {
		return
	}
	hubmetrics.EgressSessionsLive.Add(-1)
	b.recordClose(sess, reason)
	b.emit(secretbroker.Event{
		Action:     secretbroker.ActionEgressClose,
		Actor:      sess.Actor,
		LeaseID:    sess.ID,
		GrantID:    sess.GrantID,
		ExecutorID: sess.ExecutorID,
		ProjectID:  sess.ProjectID,
		TaskID:     sess.TaskID,
		RunID:      sess.RunID,
		BytesUp:    sess.BytesUp(),
		BytesDown:  sess.BytesDown(),
		Decision:   secretbroker.DecisionAllow,
		Reason:     fmt.Sprintf("%s after %d request(s)", reason, sess.Requests()),
	})
}

// CloseAllSessions retires every live session and reports how many there
// were. A hub calls it on shutdown, so each session's last row says why it
// ended rather than the trail simply stopping.
func (b *Broker) CloseAllSessions(reason string) int {
	b.mu.RLock()
	ids := make([]string, 0, len(b.sessions))
	for id := range b.sessions {
		ids = append(ids, id)
	}
	b.mu.RUnlock()
	for _, id := range ids {
		b.CloseSession(id, reason)
	}
	return len(ids)
}

// closeSessionsForGrant retires every session issued under a grant and
// reports how many there were.
func (b *Broker) closeSessionsForGrant(grantID, reason string) int {
	b.mu.RLock()
	var ids []string
	for id, s := range b.sessions {
		if s.GrantID == grantID {
			ids = append(ids, id)
		}
	}
	b.mu.RUnlock()

	for _, id := range ids {
		b.CloseSession(id, reason)
	}
	return len(ids)
}

// ReapExpired retires sessions whose TTL has elapsed and returns how many.
// The proxy calls it on a ticker so that an idle expired session does not
// linger in memory until someone happens to present its credential.
func (b *Broker) ReapExpired() int {
	now := b.now()
	b.mu.RLock()
	var ids []string
	for id, s := range b.sessions {
		if !now.Before(s.ExpiresAt()) {
			ids = append(ids, id)
		}
	}
	b.mu.RUnlock()

	for _, id := range ids {
		b.CloseSession(id, "session expired")
	}
	return len(ids)
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

// nopAuditor drops events, so the broker never nil-checks at a call site.
type nopAuditor struct{}

func (nopAuditor) Audit(secretbroker.Event) {}

// emit redacts and forwards an event, stamping the time if unset.
//
// Redact is pkg/secretbroker's, reused rather than reimplemented: an egress
// event carries no credential by construction, but its Reason is built from
// wrapped errors, and the whole point of redacting at the boundary is that it
// keeps working when a future error string is less careful than this one.
func (b *Broker) emit(ev secretbroker.Event) {
	if ev.Time.IsZero() {
		ev.Time = b.now()
	}
	b.auditor.Audit(secretbroker.Redact(ev))
}

// deny emits a denial event carrying err's message and returns err unchanged.
//
// Pairing the two makes "denied but not logged" inexpressible: there is no
// path in this package that refuses a request without producing a row.
func (b *Broker) deny(ev secretbroker.Event, err error) error {
	ev.Decision = secretbroker.DecisionDeny
	ev.Reason = err.Error()
	b.emit(ev)
	return err
}

// auditRequest records one proxy request decision, allowed or refused.
//
// This is the row the task's audit requirement names: identity, task, host,
// port, bytes, verdict — and, by construction, nothing else. There is no
// field on secretbroker.Event capable of carrying a URL path, a header, or a
// body, so a future change cannot start logging request contents by accident.
func (b *Broker) auditRequest(sess *Session, action secretbroker.Action, host string, port int, err error, reason string) {
	// The metric is taken from the same decision as the row, here, so a
	// verdict cannot reach one and miss the other.
	countAudited(action, err)

	ev := secretbroker.Event{
		Action: action,
		Host:   host,
		Port:   port,
	}
	if sess != nil {
		ev.Actor = sess.Actor
		ev.LeaseID = sess.ID
		ev.GrantID = sess.GrantID
		ev.ExecutorID = sess.ExecutorID
		ev.ProjectID = sess.ProjectID
		ev.TaskID = sess.TaskID
		ev.RunID = sess.RunID
		ev.Constraints = sess.Grant.Summary()
		ev.ExpiresAt = sess.ExpiresAt()
		ev.BytesUp = sess.BytesUp()
		ev.BytesDown = sess.BytesDown()
	}
	if err != nil {
		ev.Decision = secretbroker.DecisionDeny
		ev.Reason = err.Error()
	} else {
		ev.Decision = secretbroker.DecisionAllow
		ev.Reason = reason
	}
	b.emit(ev)
}

// copyLabels copies a requester's labels, so a session's record of who it was
// issued to cannot be changed by the caller that asked.
func copyLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
