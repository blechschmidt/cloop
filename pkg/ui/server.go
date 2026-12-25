// Package ui implements a local web dashboard for monitoring and controlling cloop.
package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/apitoken"
	"github.com/blechschmidt/cloop/pkg/artifact"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/blocker"
	"github.com/blechschmidt/cloop/pkg/boundedread"
	"github.com/blechschmidt/cloop/pkg/chat"
	"github.com/blechschmidt/cloop/pkg/claudecodeauth"
	"github.com/blechschmidt/cloop/pkg/clijson"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/cost"
	"github.com/blechschmidt/cloop/pkg/customer"
	"github.com/blechschmidt/cloop/pkg/decompose"
	"github.com/blechschmidt/cloop/pkg/diskusage"
	"github.com/blechschmidt/cloop/pkg/epic"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/reconcile"
	"github.com/blechschmidt/cloop/pkg/feature"
	"github.com/blechschmidt/cloop/pkg/globalbudget"
	"github.com/blechschmidt/cloop/pkg/hubcluster"
	"github.com/blechschmidt/cloop/pkg/hublease"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/kb"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/projectconfine"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
	"github.com/blechschmidt/cloop/pkg/quota"
	"github.com/blechschmidt/cloop/pkg/ratelimit"
	"github.com/blechschmidt/cloop/pkg/reqid"
	"github.com/blechschmidt/cloop/pkg/requirements"
	"github.com/blechschmidt/cloop/pkg/riskmatrix"
	"github.com/blechschmidt/cloop/pkg/sameorigin"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/taskqueue"
	"github.com/blechschmidt/cloop/pkg/taskreplay"
	"github.com/blechschmidt/cloop/pkg/timeline"
	"github.com/blechschmidt/cloop/pkg/tlsconf"
)

// sseEvent is a typed SSE message. If Event is empty the browser receives a
// default "message" event; otherwise the named event type is sent.
type sseEvent struct {
	Event string // e.g. "" or "log"
	Data  string
}

// sseClient is a single SSE consumer with the same backpressure model as
// hubClient: ch is a bounded outgoing buffer, and resync is a one-shot signal
// that the writer should drain stale events and emit a single "resync" SSE
// directive instead of silently dropping events under load.
type sseClient struct {
	ch     chan sseEvent
	resync chan struct{}

	// user is the OIDC identity bound to this stream at connect time; nil
	// when OIDC is disabled or the client authenticated via bearer token.
	// Broadcasters use it to send per-user filtered "projects" payloads.
	user *oidcauth.Identity

	// token is the API token this stream authenticated with, nil otherwise.
	// A long-lived stream must keep honouring the scope the request that
	// opened it carried, so it is captured here rather than re-derived
	// (Task 20175).
	token *apitoken.Token

	// workDir is the project this stream subscribed to, resolved once at
	// connect time. Project-scoped events (state, run_state, suggest
	// status, live output) are filtered against it — the SSE analogue of
	// the hubClients room key. Without it the SSE fallback path fanned
	// every project's events to every listener (Task 20189).
	workDir string

	// cred is the credential that opened the stream, re-checked on every
	// keepalive and whenever it is announced to have changed (Task 20398).
	cred streamCredential

	// kick ends the stream, with why: its identity can no longer read
	// workDir (Task 20366), or its credential ended (Task 20398). Buffered
	// (cap 1). Whoever sends it has already removed the client from
	// s.clients, so nothing new is queued for it.
	kick chan streamEnd

	// healthTold records that the stream was last sent the Hub health
	// summary rather than told it may not read it (Task 20446).
	healthTold atomic.Bool
	// billingTold records that the stream was last sent billing figures
	// rather than told they are withdrawn (Task 20530).
	billingTold atomic.Bool
}

// sseClientBufferSize mirrors hubClientBufferSize for SSE consumers.
const sseClientBufferSize = 64

// sseWriteTimeout caps how long any single SSE write+flush may take. This is
// the SSE analogue of wsWriteTimeout. Without a per-write deadline,
// fmt.Fprintf to the http.ResponseWriter and the subsequent flusher.Flush()
// block on the underlying TCP write until the OS-level send timeout —
// typically minutes — when a slow or wedged client (TCP buffers full,
// network stalled, half-open NAT entry) stops draining. With many such
// peers, SSE writer goroutines pile up and the hub's broadcast loop slows
// down for everyone. 10s mirrors wsWriteTimeout: generous for a slow link
// burst while bounding per-frame stalls so the writer recovers quickly.
//
// Best-effort — if the underlying ResponseWriter doesn't expose a
// SetWriteDeadline (e.g., an in-memory test recorder, or a wrapped writer
// chain that hides it), the helper still propagates Write errors so the
// loop can exit; only the proactive deadline arming is skipped.
//
// Declared as var (not const) so regression tests can shrink it; production
// callers should treat it as immutable.
var sseWriteTimeout = 10 * time.Second

// sseKeepaliveInterval is how often the long-lived SSE handlers
// (handleEvents, handleProjectsEvents) emit an SSE comment frame
// (": keepalive\n\n") on an otherwise quiet stream. SSE comments are
// silently ignored by EventSource clients but force a TCP write — which,
// combined with sseWriteTimeout, lets the server detect a dead peer
// (laptop suspended, network partition, peer crashed without RST) within
// roughly sseKeepaliveInterval+sseWriteTimeout instead of waiting for the
// kernel TCP keepalive (default ~2 hours on Linux). 30s mirrors
// wsPingInterval to keep the symmetry between the SSE and WebSocket paths.
//
// The same tick re-checks the stream's authority: runtime denies (Task 20248)
// and the credential the stream was opened with (Task 20398).
//
// Tunable so regression tests can shrink it — through setSSEKeepaliveInterval,
// and atomic for the reason wsPingIntervalNS is: a test restoring it races
// every SSE handler other tests still have open.
func sseKeepaliveInterval() time.Duration { return time.Duration(sseKeepaliveIntervalNS.Load()) }

var sseKeepaliveIntervalNS atomic.Int64

// writeSSE writes a single SSE frame and flushes, with a per-write deadline
// armed via http.ResponseController. Returns the first error encountered;
// callers should return from the SSE loop on any error — a wedged peer
// would otherwise pin the goroutine until OS-level TCP timeout.
//
// Errors include net.Error timeouts (deadline exceeded — the peer is not
// draining), io.ErrClosedPipe / "use of closed network connection" (peer
// went away mid-frame), and broken-pipe variants.
func writeSSE(w http.ResponseWriter, flusher http.Flusher, format string, args ...interface{}) error {
	if rc := http.NewResponseController(w); rc != nil {
		// SetWriteDeadline returns http.ErrNotSupported when the
		// underlying ResponseWriter doesn't implement the interface
		// (e.g., httptest.ResponseRecorder). That's a best-effort
		// arming — drop the error and rely on Write-side error
		// detection below.
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
	}
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

// sendSSEOrLag is the SSE analogue of sendOrLag: non-blocking send, queue a
// resync signal if the buffer is full.
func (s *Server) sendSSEOrLag(c *sseClient, ev sseEvent) {
	select {
	case c.ch <- ev:
		return
	default:
	}
	select {
	case c.resync <- struct{}{}:
	default:
	}
}

// wsMessage is a typed WebSocket message envelope.
// Type values: "task_update", "step_output", "projects", "run_state",
// "suggest_status", "presence", "task_added", "task_deleted",
// "task_mutation", "provider_call", "resync".
// "error" is client-emitted only; the backend never sends it.
type wsMessage struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

// hubClient represents a single WebSocket connection with presence metadata.
//
// Backpressure model: ch is a bounded outgoing buffer. When a broadcaster
// would block because the client is too slow to drain its messages, the
// event is dropped and a single resync directive is queued on resync. The
// writer goroutine (handleWS) drains any stale events still in ch, then
// emits one wsMessage{Type:"resync"} so the client can re-fetch full state
// via /api/state — guaranteeing the client never silently misses updates.
type hubClient struct {
	ch     chan wsMessage
	resync chan struct{} // buffered (cap 1); signals the client must resync
	id     string        // unique per-connection identifier
	name   string        // display name (e.g. "Swift Panda")
	color  string        // hex color code (e.g. "#58a6ff")

	// conn is the underlying WebSocket connection. Set in handleWS so the
	// server's graceful-shutdown path can iterate hubClients and send a
	// code-1001 (going away) close frame to each peer before the
	// http.Server.Shutdown() returns. Without this, peers see an abrupt
	// TCP teardown via the deferred conn.CloseNow() and have no chance to
	// distinguish "server going away" from a network blip.
	conn *websocket.Conn

	// user is the OIDC identity bound to this connection at upgrade time;
	// nil when OIDC is disabled or the client authenticated via bearer
	// token. Broadcasters use it to send per-user filtered "projects"
	// payloads.
	user *oidcauth.Identity

	// token is the API token this connection authenticated with, nil
	// otherwise. Captured at upgrade time for the same reason as on
	// sseClient (Task 20175).
	token *apitoken.Token

	// cred is the credential that opened the socket, as on sseClient (Task
	// 20398).
	cred streamCredential

	// kick closes the socket with the reason it carries: its identity can no
	// longer read the project it is attached to (Task 20366), or the
	// credential it was opened with ended (Task 20398). Buffered (cap 1).
	// Whoever sends it has already taken the client out of its room, and the
	// writer checks it ahead of anything still queued.
	kick chan streamEnd

	// limited marks a projects-page socket whose identity reads projects only
	// where they were shared with it, not hub-wide (Task 20366). Who else is
	// on that page is hub-wide knowledge, so it is not told (deliverPresence).
	limited bool

	// healthTold records that the socket was last sent the Hub health
	// summary rather than told it may not read it (Task 20446): a socket
	// whose identity stops being allowed to read the report is told so once.
	healthTold atomic.Bool
	// billingTold records that the socket was last sent billing figures
	// rather than told they are withdrawn (Task 20530).
	billingTold atomic.Bool
}

// hubClientBufferSize is the per-client outgoing buffer for WebSocket clients.
// 64 is large enough to absorb routine bursts (e.g., parallel orchestrator
// task updates) but small enough to surface real lag quickly so the resync
// directive fires before the client is hopelessly behind.
const hubClientBufferSize = 64

// wsWriteTimeout caps how long any single WebSocket frame write may take.
// Without a per-write deadline, the writer goroutine in handleWS uses the
// long-lived request context, so a slow or wedged client (TCP buffers full,
// network stalled, half-open NAT entry) will pin the goroutine until the
// OS-level TCP timeout — typically minutes — letting an attacker exhaust
// goroutines by opening many stalled connections. 10s is generous for a
// burst on a slow link while still bounding each frame; on timeout, the
// websocket library closes the underlying conn (a context.AfterFunc armed for
// the write) so the writer loop exits cleanly.
//
// Declared as var (not const) so regression tests can shrink it; production
// callers should treat it as immutable.
var wsWriteTimeout = 10 * time.Second

// wsReadFrameLimit caps the size of any single inbound WebSocket frame
// processed by handleWS's drain goroutine. The drain does not parse
// inbound payloads today (it is a bidirectional hook for future use), so
// any client→server frame should be tiny; 4 KiB is generous headroom for
// future ack/control messages while bounding accidental or malicious
// jumbo frames. The library's default is 32 KiB; setting this explicitly
// makes the limit immune to upstream default changes and tightens it to a
// value proportional to actual need. On overshoot, the library closes the
// connection with StatusMessageTooBig, and the read fails with an error
// wrapping websocket.ErrMessageTooBig.
//
// Declared as var (not const) so regression tests can shrink it; production
// callers should treat it as immutable.
var wsReadFrameLimit int64 = 4 * 1024

// wsMaxInboundMsgsPerSecond caps how many inbound frames the drain
// goroutine accepts per 1-second sliding window. Without a rate cap, a
// client streaming many tiny (sub-wsReadFrameLimit) frames as fast as the
// link allows can keep the drain goroutine hot indefinitely — each Read
// returns immediately and the loop never yields. 100 msg/s is two orders
// of magnitude above any realistic bidirectional protocol the UI would
// adopt; once exceeded the connection is closed with StatusPolicyViolation
// and the goroutine exits cleanly.
//
// Declared as var (not const) so regression tests can shrink it; production
// callers should treat it as immutable.
var wsMaxInboundMsgsPerSecond = 100

// wsPingInterval is how often the writer loop sends a server-initiated
// WebSocket ping to probe peer liveness. Without this, a silent client
// (TCP-connected but unresponsive — laptop suspended, network partition,
// peer crashed without RST) holds the goroutine pair alive until the OS-
// level TCP keepalive fires (default ~2 hours on Linux). Pinging every 30s
// detects dead peers within wsPingInterval+wsPingTimeout, an order of
// magnitude faster than relying on TCP timeouts. The websocket library
// handles the pong dispatch internally via the active drain Read; the
// writer's Ping call blocks on the matching pong (or ctx) so concurrent
// operation is safe.
//
// Tunable so regression tests can shrink it; production callers should treat
// it as immutable. See wsPingIntervalNS for why it is an atomic rather than a
// plain var.
func wsPingInterval() time.Duration { return time.Duration(wsPingIntervalNS.Load()) }

// wsPingTimeout caps how long the writer loop waits for a pong to a single
// ping. Exceeding this is treated as a dead connection and the writer exits;
// the deferred conn.CloseNow + hubClient cleanup unwind the goroutine. 10s
// is generous for a slow link round-trip but tight enough that a peer that
// stops responding mid-session is detected quickly.
func wsPingTimeout() time.Duration { return time.Duration(wsPingTimeoutNS.Load()) }

// The backing cells, in nanoseconds.
//
// Atomic rather than plain vars because the tests that shrink them are not the
// only thing running when they restore them. Every pkg/ui test that starts an
// httptest server leaves a writer loop reading these, and Go's test binary runs
// cleanups while other tests' servers are still serving — so `wsPingTimeout =
// prev` in a t.Cleanup raced the read in handleWS, and the race detector
// failed whichever test happened to be holding the connection. That is a real
// data race on an unsynchronized global, not a timing artifact, and it was a
// recurring source of red CI on main.
//
// This makes the access safe. It does not make the *value* per-server: a test
// that shrinks the interval still shrinks it for every connection alive at that
// moment. Tests that care set both through setWSPingTiming and keep the timeout
// generous for exactly that reason.
var (
	wsPingIntervalNS atomic.Int64
	wsPingTimeoutNS  atomic.Int64
)

func init() {
	wsPingIntervalNS.Store(int64(30 * time.Second))
	wsPingTimeoutNS.Store(int64(10 * time.Second))
	sseKeepaliveIntervalNS.Store(int64(30 * time.Second))
}

// wsWrite sends a single WebSocket text frame with a per-call deadline
// derived from ctx. Returns whatever Write returns (deadline-exceeded shows
// up as ctx.Err on the wrapped error).
func wsWrite(ctx context.Context, conn *websocket.Conn, data []byte) error {
	wctx, cancel := context.WithTimeout(ctx, wsWriteTimeout)
	defer cancel()
	return conn.Write(wctx, websocket.MessageText, data)
}

// sendOrLag attempts a non-blocking send of msg to hc.ch. If the buffer is
// full, the message is dropped and a resync directive is queued (idempotent
// — at most one resync pending at a time). The writer goroutine in handleWS
// will drain the channel and emit a single wsMessage{Type:"resync"} so the
// client knows to re-fetch state. This replaces the prior pattern of silent
// drops under load (Task 20040).
func (s *Server) sendOrLag(hc *hubClient, msg wsMessage) {
	select {
	case hc.ch <- msg:
		return
	default:
	}
	// Buffer is full — signal resync (chan cap 1, so duplicates collapse).
	select {
	case hc.resync <- struct{}{}:
	default:
	}
}

// conflictEntry records the last editor of a specific task field.
type conflictEntry struct {
	clientID string
	editedAt time.Time
}

// conflictWindow is the period during which two clients editing the same
// (taskID, field) are considered to be in conflict. Entries older than this
// can no longer trigger a conflict and are eligible for sweeping.
const conflictWindow = 2 * time.Second

// maxConflictEntriesPerWorkDir is a defense-in-depth hard cap on the number of
// per-workDir conflict entries. Reached only if the time-based sweep is
// neutralised (e.g., the wall clock jumps backwards) — under normal operation
// the inner map is bounded by edits within conflictWindow.
const maxConflictEntriesPerWorkDir = 4096

// presenceUser is the JSON representation of a connected user sent to clients.
type presenceUser struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color"`
}

// ChatMessage is a single turn in the chat conversation history.
type ChatMessage struct {
	Role      string    `json:"role"` // "user" or "assistant"
	Content   string    `json:"content"`
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action,omitempty"` // resolved cloop command, if any
}

// maxChatHistoryPerWorkDir caps each chat conversation — a project's, or on a
// hub with single sign-on one person's in a project (chatKey) — kept in
// memory by the long-running UI daemon. Without this, every /api/chat POST
// appends forever and the in-memory transcript grows unbounded for the
// lifetime of the process — a slow leak proportional to user activity, not
// project count. The cap keeps the most recent N (user+assistant) turns,
// which is well past any realistic context window the chat handler itself
// would replay back to the model. Trimming copies into a fresh slice so the
// older messages' backing memory is released to the GC instead of being
// kept alive by a re-slice over the same array.
const maxChatHistoryPerWorkDir = 200

// authFailEntry tracks failed authentication attempts for rate-limiting.
type authFailEntry struct {
	count       int
	lockedUntil time.Time
	// lastSeen is updated on every access (success or failure) so the
	// authFails map can be bounded with LRU/TTL eviction; without this, a
	// flood of unique source IPs against /api/* would grow the map forever.
	lastSeen time.Time
}

const (
	authMaxFailures    = 5  // failures before lockout
	authLockoutSeconds = 60 // lockout duration in seconds

	// uiRLMaxBuckets caps the per-IP rate-limit map so a flood of unique IPs
	// cannot grow it without bound. When the map exceeds this size, stale
	// buckets are swept (and if still over, the least-recently-seen bucket
	// is evicted) on each new IP insert.
	uiRLMaxBuckets = 10000
	// uiRLBucketIdleTTL is how long a bucket is kept after the last request
	// from that IP. Anything older is eligible for sweep.
	uiRLBucketIdleTTL = 1 * time.Hour

	// uiAuthFailsMaxEntries caps the auth-fail tracker map analogously.
	uiAuthFailsMaxEntries = 10000
	// uiAuthFailsIdleTTL applies the same staleness threshold to auth-fail
	// entries; an entry whose lastSeen is older than this is eligible for
	// sweep before the next insert.
	uiAuthFailsIdleTTL = 1 * time.Hour
)

// uiIPBucket is a token-bucket state for one remote IP in the UI server.
type uiIPBucket struct {
	tokens   float64
	lastSeen time.Time
}

// Server is the cloop web dashboard HTTP server.
type Server struct {
	WorkDir  string
	Port     int
	Projects []string // extra project directories for multi-project dashboard

	// staticToken is the deprecated --token / CLOOP_UI_TOKEN, empty for none:
	// an administrator credential outside RBAC. Unexported, and read only by
	// staticTokenConfigured, staticTokenFingerprint and checkStaticToken
	// (tests/arch, Task 20406): a presented value is compared with it in one
	// place, and "is one configured" never reads "retired" as "none".
	staticToken string
	// staticTok is what the hub knows about the token besides its value:
	// which tokens are retired, and when it was last used. See
	// static_token.go.
	staticTok staticTokenGuard

	// deviceCodes and deviceMisses limit terminal sign-in (Task 20412,
	// device_api.go): codes issued per client address, and codes a browser
	// looked up that did not exist. Zero values are ready.
	deviceCodes  windowCounter
	deviceMisses windowCounter

	// openAPI is the rendered API description, built once by
	// registerRoutes. See openapi_api.go for why it is not built on
	// demand: walking the route table from inside a request handler makes
	// every handler statically reachable from that one, which would break
	// the no-host-execution proof in tests/security.
	openAPI atomic.Pointer[renderedOpenAPI]

	// RPS and Burst control the per-IP token-bucket rate limiter.
	// Zero values use 20 req/s and burst 50.
	RPS   float64
	Burst int

	// nowFn replaces the wall clock for the cap auto-resume sweep, so a test
	// can place a subscription window's reset in the past instead of sleeping
	// through a real one. Nil means time.Now. See autoresume.go.
	nowFn func() time.Time

	// autoResumeStart replaces the harness dispatch in the same sweep, so a
	// test can assert *which* projects would be resumed without starting a
	// real workload. Nil means the real dispatch.
	autoResumeStart func(workDir string) error
	// resumeNow carries the directories whose runs ended paused for a reason
	// the hub restarts at once — a readers change (Task 20501), work added
	// while the run was out (Task 20516) — to watchResumeAtOnce, guarded by
	// resumeNowMu. Nil on a Server that was never Run: the auto-resume sweep
	// restarts them instead.
	resumeNowMu sync.Mutex
	resumeNow   chan string

	// pipelineRedecide carries the projects whose run just ended to
	// watchPipelineRedecide, which starts a run for a CI/CD pipeline's task
	// that joined it and was not taken (Task 20548), under
	// pipelineRedecideMu. Nil on a Server that was never Run.
	pipelineRedecideMu sync.Mutex
	pipelineRedecide   chan string

	// autoResumeUsage replaces the Claude Code usage snapshot the same sweep
	// reads for a pause recorded by an older build (Task 20440), so a test can
	// reopen a window without a Claude account. It is asked for the login
	// under configDir — the Claude home the resume acts on, "" for the hub's
	// own (Task 20443). Nil means the cached OAuth usage. See
	// subscriptionUsage in autoresume.go.
	autoResumeUsage func(configDir string) (*ratelimit.ClaudeUsage, error)

	// diskProbe replaces diskusage.Volumes for the hub's free-space checks
	// (Task 20381) — the admin banner, Settings → Disk & Retention and the
	// cloop_hub_disk_free_bytes collector — so a test can put the hub's state
	// volume below its floor without filling it. Nil means the real probe.
	diskProbe func(paths ...string) ([]diskusage.Volume, error)

	// diskMu guards the hub disk watcher's last reading, so it tells the
	// dashboards only when the state volume crosses its floor. See
	// diskfloor.go.
	diskMu      sync.Mutex
	diskWasLow  bool
	diskChecked bool

	// hubHealth caches this member's run of the hub doctor's checks, for
	// Settings → Hub health and the header's indicator (Task 20434). See
	// hubhealth.go.
	hubHealth hubHealthState

	// MaxWebSocketConns caps the total number of concurrent WebSocket
	// connections accepted across every remote IP. Zero substitutes
	// config.WebSocketConnsDefault (256). Each accepted upgrade spawns
	// at least three goroutines (handler, drain, ping ticker) plus a
	// hubClient registry entry; without a cap a flood of upgrades can
	// exhaust scheduler resources and the per-project broadcast budget.
	MaxWebSocketConns int

	// MaxWebSocketConnsPerIP caps the number of concurrent WebSocket
	// connections any single remote IP may hold. Zero substitutes
	// config.WebSocketConnsPerIPDefault (8). Reaching the cap causes
	// new upgrades from that IP to be rejected with HTTP 429 and a
	// Retry-After header before websocket.Accept hijacks the response.
	MaxWebSocketConnsPerIP int

	// MaxRequestBodyBytes caps any incoming POST/PUT/PATCH request body
	// the server will accept. Zero substitutes maxJSONBodyBytes (10 MiB).
	// Oversize requests are rejected with HTTP 413 (Request Entity Too
	// Large). Set via config.UIConfig.MaxRequestBodyBytes; bounded by
	// config.MaxRequestBodyBytesLower / Upper. Task 20102.
	MaxRequestBodyBytes int64

	// AllowedWSOrigins lists extra Origin hosts (host or host:port) that may
	// open a WebSocket, in addition to the always-allowed loopback origins
	// and same-origin requests. Needed only when the dashboard sits behind a
	// reverse proxy that rewrites Host so same-origin detection can't see the
	// public hostname. Populated from config.UIConfig.AllowedWSOrigins.
	AllowedWSOrigins []string

	// AllowedOrigins is the deployment-wide origin allowlist: it applies to
	// the dashboard socket AND to the executor-agent endpoint. Populated from
	// config.UIConfig.AllowedOrigins.
	//
	// It is separate from AllowedWSOrigins because the two have different
	// blast radii. An entry here can open an agent connection; an entry in
	// AllowedWSOrigins cannot. Merging them would silently promote every
	// dashboard-scoped origin to the agent endpoint.
	AllowedOrigins []string

	// ExternalURL is what this deployment calls itself, e.g.
	// https://cloop.example.com. Its origin is one of the hub's own for the
	// dashboard, the executor-agent endpoint and the forgery guard, and its
	// host one an open hub answers to (Task 20394). Populated from
	// config.UIConfig.ExternalURL.
	ExternalURL string

	// TrustedProxies is ui.trusted_proxies: the peers whose
	// X-Forwarded-Proto, X-Forwarded-Host and X-Forwarded-For are believed,
	// loopback always among them (Task 20394). The zero value is loopback
	// only — a proxy on this machine — which is what the hub trusted before
	// the setting existed, minus the X-Forwarded-Proto it used to take from
	// anyone once ui.external_url was https.
	TrustedProxies sameorigin.Proxies

	// AllowedHosts is ui.allowed_hosts: host names a hub with no sign-in
	// answers to besides localhost, IP addresses, ui.external_url's host and
	// the cluster's advertise hosts. Any other Host is refused (hostGuard).
	AllowedHosts []string

	// ListenHost is the address Run binds, without the port: --listen, else
	// ui.listen. Empty takes the default for this hub's authentication —
	// every interface with OIDC or a Token, 127.0.0.1 without either — and
	// an address beyond loopback on a hub with neither is refused unless
	// AllowUnauthenticatedNetwork is set (Task 20393; pkg/exposure). Run
	// decides before it starts anything, so a refused start leaves nothing
	// running.
	ListenHost string
	// AllowUnauthenticatedNetwork is ui.allow_unauthenticated_network: a hub
	// with no browser credential may bind the address ListenHost names even
	// beyond loopback, and warns at every start that it does.
	AllowUnauthenticatedNetwork bool

	// TLSCertFile / TLSKeyFile enable native HTTPS. Both must be set or
	// neither; Run refuses to start on a half-configuration rather than
	// silently falling back to plaintext. TLSMinVersion is "1.2" (default)
	// or "1.3". Populated from config.UIConfig.TLS or --tls-cert/--tls-key.
	TLSCertFile   string
	TLSKeyFile    string
	TLSMinVersion string

	// SelfExe is the cloop binary this server hands to an executor when a
	// handler needs to run a subcommand (`init`, `run`, `reset`, `do`,
	// `listen`, `suggest`). Empty means os.Executable(), which is correct in
	// production and wrong under `go test`: there os.Executable() is the
	// compiled test binary, so a handler that spawns it re-runs the package's
	// own test suite as a child process with CLI-looking argv. That child
	// passes and is never reported, so the only visible symptom was pkg/ui
	// taking ten minutes — long enough to trip the default per-package test
	// timeout and fail CI. Tests point this at a stub.
	SelfExe string

	// refusals rate-limits the audit rows the origin guards write (Task
	// 20394); the zero value is ready.
	refusals refusalLog

	// sudoRefusals rate-limits the session.reauth rows a privileged request
	// refused for want of a recent sign-in writes (Task 20448, sudo.go); the
	// metric counts every one.
	sudoRefusals refusalLog

	// ci holds the CI/CD federation service — the OIDC verifier, the session
	// registry and the Anthropic relay (Task 20278). It is per-Server rather
	// than a package global, unlike the git and Kubernetes monitors, because
	// nothing outside a request handler reaches it and a global would be one
	// more thing a pkg/ui test mutates for every other test in the package.
	// The zero value is "not built yet"; see ci.go.
	ci ciState

	mu      sync.Mutex
	clients map[*sseClient]struct{}
	lastMod time.Time

	// projectsMu guards Projects after startup: removeProjectsFlag compacts
	// the slice while watcher goroutines (watchProjects,
	// autobackup) and request handlers iterate it concurrently. Readers use
	// projectsSnapshot; writers hold the write lock.
	projectsMu sync.RWMutex

	// Hub registry: per-project WebSocket client presence tracking.
	// Key is the resolved workDir path.
	hubMu      sync.Mutex
	hubClients map[string]map[*hubClient]struct{}

	// credRechecks queues the re-checks a changed session or a revoked
	// token asks of the streams it opened, and attachStreams is the open
	// sandbox terminals they reach too (Task 20398). Zero values are ready;
	// see stream_credentials.go.
	credRechecks  credentialRechecks
	attachStreams attachStreamSet

	// WebSocket connection accounting for the upgrade-time caps
	// (MaxWebSocketConns, MaxWebSocketConnsPerIP). Lock order: wsConnMu
	// is a leaf lock — never call into hubMu, rlMu, or any other Server
	// mutex while holding it. Per-IP counters live in wsConnPerIP and
	// are decremented (and the entry removed when the count hits zero)
	// in handleWS's deferred cleanup so the map stays bounded by the
	// number of *currently connected* IPs rather than the lifetime
	// distinct-IP set.
	wsConnMu    sync.Mutex
	wsConnTotal int
	wsConnPerIP map[string]int

	// Conflict tracker: per-project, per-task-field last-edit records.
	// Outer key: workDir, inner key: "taskID:field".
	conflictMu      sync.Mutex
	conflictTracker map[string]map[string]*conflictEntry

	// Rate limiting: tracks per-IP auth failure counts.
	authMu    sync.Mutex
	authFails map[string]*authFailEntry

	// Per-IP request rate-limit buckets.
	rlMu      sync.Mutex
	rlBuckets map[string]*uiIPBucket

	// cspBudget bounds what the CSP report endpoint logs and records, hub
	// process wide, signed-in and anonymous senders apart (csp.go, Task 20408).
	// cspClock is the budgets' clock where a test fixes it; nil is time.Now.
	cspBudget cspBudgets
	cspClock  func() time.Time

	// Live harness output, partitioned by project workDir (Task 20189).
	// There is deliberately no un-keyed buffer here: every accessor in
	// livelog.go takes a workDir, so a handler that has not resolved a
	// project cannot reach another tenant's bytes.
	liveLogMu    sync.Mutex
	liveLogRooms map[string]*liveLogRoom

	// runStates tracks the last-broadcast running flag per project workDir so
	// the watcher can emit `run_state` WS events only on transitions instead of
	// requiring clients to poll /api/livelog.
	runStateMu sync.Mutex
	runStates  map[string]bool

	// runHandles remembers the workload this hub dispatched for each project,
	// keyed by workDir, for as long as it is in flight. It is what lets stale
	// detection ask the driver whether a run is over instead of inferring it
	// from whether output is still arriving (see stale_recovery.go).
	runHandleMu sync.Mutex
	runHandles  map[string]dispatchedRun
	// handedOverRuns holds the handles of runs another hub member adopted
	// while this one was streaming them, until their consumer notices. Guarded
	// by runHandleMu.
	handedOverRuns map[string]bool
	// runStarts are the projects whose run this member is starting: claimed
	// (claimRun) and not yet tracked or given up, with when the start began
	// (Task 20516). Guarded by runHandleMu. See run_start.go.
	runStarts map[string]time.Time
	// runSlots holds the tenants' concurrency slots this hub holds for the
	// runs it streams, recorded on their owner rows (Task 20452). See
	// run_quota_slot.go.
	runSlotsOnce sync.Once
	runSlots     *slotRegistry

	// Suggest jobs, one per project and keyed by workDir: each project's
	// latest brainstorm or plan, held while its proposals are reviewed. See
	// suggest_api.go.
	suggestMu   sync.Mutex
	suggestJobs map[string]*suggestJob
	suggestGen  int // numbers generations hub-wide; see suggestJob.gen

	// The requirements checks this member is running (Task 20458), so
	// shutdown can stop them. See requirements_api.go.
	reqChecks requirementChecks
	// knowledgeSync is this member's knowledge sync runner (Task 20470):
	// the leader's schedule and the syncs people ask this member for. See
	// knowledge_sync.go.
	knowledgeSync knowledgeSyncState
	// schedules is this member's schedule dispatcher (Task 20545): the
	// leader fires every project's schedules. See schedules_dispatch.go.
	schedules scheduleState
	// cloudCost is the cloud whose bill cloud_cost passes through, made
	// when the leader first needs it (Task 20526). See cloudcost.go.
	cloudCost cloudCostState
	// billing is the billing system the hub reports to and takes its
	// customers' standing from (Task 20528). See billing.go.
	billing billingState
	// knowledgeEmbed is the embedding client knowledge.embeddings names
	// (Task 20471), kept while the section is unchanged.
	knowledgeEmbed knowledgeEmbedState
	// knowledgePush is what this member owes its dashboards of the knowledge
	// sources' changes (Task 20473). See knowledge_push.go.
	knowledgePush knowledgePushState
	// readersPush is what this member owes its dashboards of the readers
	// lists' changes (Task 20503). See readers_push.go.
	readersPush readersPushState
	// billingPush is what this member owes its dashboards of the customers'
	// billing figures (Task 20530). See billing_push.go.
	billingPush billingPushState
	// egressPush is what this member owes its dashboards of the projects'
	// egress proxy configuration (Task 20542). See egress_config_push.go.
	egressPush egressPushState
	// The spec-file reads this member is running, one per project, and the
	// parses of what they read (Task 20459). See requirements_spec_api.go.
	specReads  specReadJobs
	specParses specParses

	// Multi-project state cache
	projMu sync.RWMutex
	// projStatuses and projEntries are refreshed together and must be read
	// together: the statuses carry the live per-project figures while the
	// entries carry the registry metadata (who owns a project, who has
	// hidden it) that filtering those statuses per recipient depends on.
	// Reading the registry separately would let a project registered
	// between the two reads appear in one and not the other.
	projStatuses []multiui.ProjectStatus
	projEntries  []multiui.ProjectEntry
	// projFlags caches which rows break the confinement invariant, for the
	// Projects tab (Task 20418, project_confine.go).
	projFlags projectFlagCache
	// seededTallies counts the plans of seeded runs in flight for the
	// projects list, which shows such a run over the status cache rather than
	// in it (Task 20514, seeded_list.go).
	seededTallies seededTallies

	// Per-project chat conversation histories (keyed by resolved workDir path).
	chatMu        sync.Mutex
	chatHistories map[string][]ChatMessage

	// Graceful shutdown plumbing. httpServer is set in Run after the
	// http.Server is constructed so Shutdown can call its Shutdown method;
	// shutdownMu guards access for the (rare) case where Shutdown races
	// against Run-failure cleanup. Both are nil before Run and after the
	// underlying server has been replaced.
	shutdownMu sync.Mutex
	httpServer *http.Server
	// boundAddr is the address the listener actually holds, set by Run once
	// it has bound (guarded by shutdownMu). See BoundAddr.
	boundAddr net.Addr

	// Lease fences this process as the sole control plane for its state.db
	// (Task 20214). Set by `cloop ui` before the server is constructed, so
	// nothing in New — which already reconciles executors and sweeps orphaned
	// sessions — can run against a control plane another hub owns.
	//
	// nil means unfenced, which is what every in-process test wants: each one
	// gets its own temp directory, so there is nothing to fence against, and
	// requiring a lease would make the lifecycle harder to drive without
	// testing anything. Run starts the heartbeat, watches for the lease being
	// lost, and Shutdown releases it; every one of those is nil-safe.
	Lease *hublease.Lease

	// ReadyCheck overrides the readiness check used by /readyz. nil
	// means use defaultReadyCheck (stat state.db, open it, run SELECT 1
	// bounded by ctx). Tests use this field to simulate degraded states
	// like "closed db handle" or "state store not initialized".
	ReadyCheck func(ctx context.Context) error

	// RequireIdP makes a failed identity-provider preflight fatal at startup
	// instead of a warning (ui.oidc.require_idp / --require-idp, Task 20247).
	// Only consulted by PreflightIdP; readiness reports a degraded identity
	// path either way.
	RequireIdP bool

	// Log is the structured logger used for lifecycle / error messages
	// emitted by the UI server itself (panics in HTTP middleware, client
	// JavaScript errors POSTed to /api/client-error, watcher failures).
	// Nil means the package picks a sensible default at first use (text
	// output to stdout, project bound).
	Log logger.Logger

	// claimGapOnce latches the one-shot diagnosis of role mappings the
	// identity provider's claims cannot satisfy (see
	// warnUnsatisfiableBindings). Per-Server rather than package-level so a
	// test gets its own, and so a hub restarted after a config change says
	// it again.
	claimGapOnce sync.Once

	// ccAuth tracks the in-flight `claude auth login` session driven from
	// the UI. Nil until first use; lazily constructed on the first
	// /api/claudecode/auth/* call.
	ccAuthMu sync.Mutex
	ccAuth   *claudecodeauth.Manager
	// claudeHomesRoot overrides where an offboarding finds this member's
	// per-user Claude homes (Task 20400). Empty — production — resolves them
	// from the process environment. A test seam: two members in one test
	// process share one environment, and this is what gives each its own
	// tree, as two processes would have.
	claudeHomesRoot string

	// diffCache holds the last ProjectState broadcast per workDir. The
	// state_diff event ships only the delta against this snapshot — Task
	// 20132. Cache is lazily populated on first broadcast; a missing entry
	// produces a "full state" diff (every task in TasksAdded). Initial WS
	// frame still sends the entire state so newly connected clients have
	// something to diff against.
	diffCache *stateCache

	// history is the per-project position of the Event History push (Task
	// 20384): the journal cursor each project's last history_append ended
	// at. See history.go.
	history historyFeeds
	// covFeed is the digest of the traceability matrix each project's open
	// dashboards were last pushed (Task 20465). See requirements_trace_api.go.
	covFeed coverageFeed

	// OIDC is the optional OpenID Connect authenticator (Task 20152). Nil
	// (the default) means OIDC is disabled and the dashboard behaves
	// exactly as before: token auth if Token is set, otherwise open. Set
	// from ui.oidc.* in .cloop/config.yaml by cmd/ui_cmd.go; when active it
	// gates every route behind an IdP session and scopes the multi-project
	// registry per user (see pkg/ui/oidc.go).
	OIDC *oidcauth.Authenticator

	// Authz resolves OIDC claims to roles and permissions (Task 20164).
	// Nil means "no role mappings configured": every session identity then
	// falls back to the resolver's deny-by-default, which is why
	// authzActive() also requires OIDC to be enabled. With OIDC disabled
	// this field is ignored entirely and every request is granted
	// everything, preserving single-tenant local behavior.
	Authz *authz.Resolver

	// quotaEnforcer caps how much each identity may consume (Task 20182).
	// Nil means no quota policy was installed, in which case every
	// admission helper in quotas_api.go succeeds and single-tenant use is
	// unchanged. Installed by SetQuotaPolicy from ui.quotas in
	// .cloop/config.yaml, and rebuilt from live state by ReconcileQuotas
	// before the listener binds.
	//
	// It is where RBAC stops and admission control starts: Authz answers
	// "may this identity act?", this answers "how much?".
	quotaMu       sync.RWMutex
	quotaEnforcer *quota.Enforcer

	// budgetSharingOff is ui.quotas.budget_sharing: false (Task 20535). The
	// shares people made stay, inert: no run draws on one, and nobody makes
	// or changes one. budget_shares.go.
	budgetSharingOff atomic.Bool

	// budgetDraws remembers, per project, the share its current run's spend
	// last went to, so the run says so once in its log and on the audit
	// trail when it starts on a share rather than at every booking.
	budgetDraws budgetDrawLog

	// tokens verifies the scoped API tokens that authenticate CI, scripts,
	// and edge devices (Task 20175). Lazily opened on the first request that
	// presents a `cloop_pat_…` credential — and never on hubs that have none
	// — then cached with its database handle for the process lifetime,
	// because verification sits on the authentication path and must not pay
	// a SQLite open per request. tokenDB is held solely so Shutdown can close
	// it. Guarded by tokenMu.
	tokenMu sync.Mutex
	tokens  *apitoken.Manager
	tokenDB *statedb.DB

	// glassesMu serializes display-glasses link rotation (Task 20194).
	// Minting a link is read-then-revoke-then-write across three store calls,
	// and "one live link per user" is an invariant this process maintains
	// rather than one SQLite enforces — two concurrent Generate taps would
	// otherwise leave a second live credential that no later call can find.
	glassesMu sync.Mutex

	// sessions holds the durable session store and its database handle
	// (Task 20176). Opened by OpenSessionStore before OIDC is constructed, so
	// unlike tokens it is not lazily built on the request path. Zero value
	// means process-local sessions.
	sessions sessionStoreState

	// roles holds the runtime role-binding source and its database handle
	// (Task 20248). Opened alongside the session store, before Authz is
	// constructed, because the resolver takes it as a fixed reference. Zero
	// value means this hub resolves from configured bindings alone.
	roles roleStoreState

	// scim is SCIM 2.0 provisioning (Task 20415): the directory the resolver
	// reads provisioned groups from, and the service /scim/v2 drives.
	scim scimState

	// members holds the per-project membership store and its database handle
	// (Task 20366). Opened when single sign-on is on; nil means no project on
	// this hub can be shared, and every membership check answers "none".
	members memberStoreState

	// teams holds the team store and its database handle (Task 20478):
	// named groups of people a project can be shared with. Opened with the
	// membership store; nil means no team exists, and only Everyone does.
	teams teamStoreState

	// customers holds the customer store and its database handle (Task
	// 20522): the tenants above people, teams, projects and executor pools.
	// Nil means the hub has no customers, and no customer boundary.
	customers customerStoreState
	// budgets caches whether a customer's budget holds its runs, for the
	// executor-pool feed (Task 20527, customer_budget.go).
	budgets budgetCache
	// budgetWatch is the cluster leader's watch over customers' budgets
	// (budget_watch.go).
	budgetWatch budgetWatchState

	// pools is the executor pool machinery (Task 20482): the pool store, the
	// controllers' feeds' wake-ups, and the dispatcher's kick channel. See
	// executor_pools.go.
	pools poolState
	// poolDash coalesces pool changes into notices to the dashboards (Task
	// 20486, executor_pools_dashboard.go).
	poolDash poolDashboard

	// streamJoinHook, when set, runs after a realtime stream has passed the
	// gate and before it joins its room — the window a revocation can land
	// in unseen by the eviction pass. Tests set it to land one there (Task
	// 20366); nil in production.
	streamJoinHook func(workDir string)

	// runSettledHook, when set, runs once runEnded has counted a settled run
	// in the hub metrics, with the run's handle and the reason it was
	// counted under: "" for a completion, else a hubmetrics.Fail* reason.
	// It is the moment a scrape first shows the run, so a test waits on it
	// rather than polling /metrics, and sees at once how the run was
	// counted (Task 20414). Set before the Server serves; nil in
	// production.
	runSettledHook func(handleID, reason string)

	// Cluster is this hub's membership of a control plane served by several
	// `cloop ui` processes (Task 20354). Nil means standalone: this process
	// leads, owns everything and publishes nothing, which is also what every
	// test that builds a Server as a struct literal gets. Set by `cloop ui`
	// before New, through NewInCluster, because bootstrap already needs to
	// know whether peers are serving — a startup sweep that assumed it was
	// alone would reap their workloads. See cluster.go.
	Cluster *hubcluster.Node

	// kms is the key-management service the sealing keys are wrapped by, as
	// `cloop ui` resolved it (SetKMS, Task 20433); nil without one. See
	// kms.go.
	kms *hubKMS

	// clusterMu guards the cluster-relay state below. A leaf lock: nothing is
	// called while holding it.
	clusterMu sync.Mutex
	// logBatch coalesces live output bound for other members.
	logBatch *logBatcher
	// remoteRuns records, per project, the member whose run this member is
	// relaying to its clients, so the relay can be dropped the moment that
	// member dies.
	remoteRuns map[string]string
	// remotePresence holds the dashboard users other members reported, per
	// project and per member.
	remotePresence map[string]map[string][]presenceUser
	// lastAdoptSweep is when the watcher last looked for orphaned runs.
	lastAdoptSweep time.Time
	// lastSessionSweep is when the leader last retired the records of proxy
	// sessions that ended or lapsed (Task 20383). Guarded by clusterMu.
	lastSessionSweep time.Time
	// lastLostRunSweep is when the watcher last checked the runs this member
	// follows against the session store (Task 20396). Guarded by clusterMu.
	lastLostRunSweep time.Time

	// walCheck is the leader's record of its attempts to truncate the
	// control plane's write-ahead log (Task 20392). See statedb_wal.go.
	walCheck walCheckState

	// auditCheckpoints is the leader's record of the audit heads it last
	// wrote off the database (Task 20404). See audit_checkpoints.go.
	auditCheckpoints auditCheckpointState

	// auditForward is the leader's audit forwarder while it leads
	// (Task 20426). See audit_forward.go.
	auditForward auditForwardState

	// approvalNotify is the approval notifier's nudge channel and test knobs
	// (Task 20427). See approval_notify.go.
	approvalNotify approvalNotifyState
	// regressions is the notifier's cache of each project's requirement
	// regressions (Task 20461).
	regressions regressionCache

	// kubeShares is this member's record of Kubernetes share renewals: the
	// failure each share last reported, and which renewal each live monitor
	// session last took up (Task 20416). See kubeshare.go.
	kubeShares kubeShareState

	// moveRunnerState is this process's record of the project moves it
	// drives (Task 20494). See projectmove_engine.go.
	moveRunnerOnce  sync.Once
	moveRunnerState *moveRunner
	// moving caches the open moves for the projects list (Task 20496).
	moving movingIndex

	// openRouter is this member's OpenRouter model catalog and the figures
	// of the keys its dashboards asked about (Task 20551). openRouterAPI,
	// openRouterClient and openRouterNow are a test's fake OpenRouter, HTTP
	// client and clock; empty and nil are the real ones. See openrouter_api.go.
	openRouter       openRouterHub
	openRouterAPI    string
	openRouterClient *http.Client
	openRouterNow    func() time.Time
}

// log returns s.Log, falling back to a default text logger if the field
// was left zero. The fallback is initialised lazily so test servers that
// construct Server{} directly (rather than via New) still get a usable
// logger without explicit wiring.
func (s *Server) log() logger.Logger {
	if s.Log != nil {
		return s.Log
	}
	s.Log = logger.New(false).With("project", s.WorkDir).With("component", "ui")
	return s.Log
}

// defaultSelfExe is the SelfExe used by any Server that does not set one.
// Empty in production. The pkg/ui test binary sets it once in TestMain, which
// is the only way to cover this package: 139 test call sites build a Server,
// about half of them as a struct literal rather than through New, and the next
// test added should not have to know that a handler can fork.
var defaultSelfExe string

// selfExe returns the cloop binary handlers hand to an executor. See the
// SelfExe field for why this is not a bare os.Executable() call.
//
// The "cloop" fallback is a bare name on purpose: if the path cannot be
// resolved, PATH lookup is a better guess than a path known to be wrong.
func (s *Server) selfExe() string {
	if s.SelfExe != "" {
		return s.SelfExe
	}
	if defaultSelfExe != "" {
		return defaultSelfExe
	}
	exe, err := os.Executable()
	if err != nil {
		return "cloop"
	}
	return exe
}

// New creates a new UI server for the given working directory and port.
// token is optional; if non-empty every API request must supply it via
// "Authorization: Bearer <token>" header or "?token=<token>" query param.
func New(workdir string, port int, token string) *Server {
	return NewInCluster(workdir, port, token, nil)
}

// NewInCluster is New for a hub process that is one of several serving the
// control plane at workdir (Task 20354). node must already have joined: the
// executor bootstrap below decides from it whether peers are serving, and a
// startup sweep that believed it was alone would reap their workloads and wipe
// their credentials. A nil node is New.
func NewInCluster(workdir string, port int, token string, node *hubcluster.Node) *Server {
	setProcessCluster(node)
	// Register the built-in execution drivers and point the registry at
	// this control plane's persisted project→executor bindings, so every
	// handler can call executor.Resolve (Task 20156). The port names this
	// hub's per-instance overlay, whose hub-scope settings the executors are
	// started from (Task 20364).
	// What a sandbox's firewall refuses is recorded here (Task 20437) —
	// installed first, so a container sandbox the bootstrap reattaches to is
	// attributed again.
	installDenialRecorder()
	// A hub serving this control plane restores adopted runs' sessions,
	// though one that served it in this process before stopped doing so as
	// it shut down (stopSessionRestores, Task 20520).
	resumeSessionRestores(workdir)
	bootstrapExecutors(workdir, port)
	srv := &Server{
		Cluster:         node,
		WorkDir:         workdir,
		Port:            port,
		staticToken:     token,
		clients:         make(map[*sseClient]struct{}),
		hubClients:      make(map[string]map[*hubClient]struct{}),
		wsConnPerIP:     make(map[string]int),
		conflictTracker: make(map[string]map[string]*conflictEntry),
		authFails:       make(map[string]*authFailEntry),
		rlBuckets:       make(map[string]*uiIPBucket),
		chatHistories:   make(map[string][]ChatMessage),
		runStates:       make(map[string]bool),
		liveLogRooms:    make(map[string]*liveLogRoom),
		Log:             logger.New(false).With("project", workdir).With("component", "ui"),
		diffCache:       newStateCache(),
	}
	// A test build of the CLI may run billing on a clock of its own
	// (SetBillingClock); cloop itself never sets one.
	srv.billing.now = billingClockDefault()
	// And its schedules (SetScheduleClock): tests/schedule's build only.
	srv.schedules.now = scheduleClockDefault()
	// The process-wide supervisor hands each failover to the Server that
	// follows the run, or serves this control plane (Task 20396).
	registerRunServer(srv)
	// Every dispatch re-checks its project against the projects this hub
	// serves, which only the Server can list (Task 20418).
	setProjectListSource(srv.allProjectEntries)
	// And whether a project is one people whose runs are sandboxed may write,
	// which decides whether an administrator's run of it is (Task 20480).
	setHostSandboxExposure(srv.projectExposedToSandboxedPeople)
	// And the broker hands it every grant revoked in this process, to take
	// back from the workloads holding it (Task 20403).
	ensureGrantRevocationHook()
	// The model relay charges and checks this server's quotas (Task 20435).
	setModelRelayServer(srv)
	// And runs reach their project's knowledge on this server's listener
	// (Task 20472).
	setKnowledgeRunServer(srv)
	// And a run's proxy session, and what the proxy records for it, reach
	// this server's dashboards of its project (Task 20542).
	setEgressPushServer(srv)
	// And refusals recorded from now on reach this server's dashboards.
	srv.notifyDenials()
	return srv
}

// uiAllow reports whether the request from ip is within the rate limit.
func (s *Server) uiAllow(ip string) bool {
	rps := s.RPS
	if rps <= 0 {
		rps = 20.0
	}
	burst := s.Burst
	if burst <= 0 {
		burst = 50
	}

	now := time.Now()
	s.rlMu.Lock()
	defer s.rlMu.Unlock()

	b, ok := s.rlBuckets[ip]
	if !ok {
		// New IP. If we're at the cap, sweep stale buckets first; if still
		// at the cap, evict the least-recently-seen one. Both branches keep
		// the map size bounded by uiRLMaxBuckets.
		if len(s.rlBuckets) >= uiRLMaxBuckets {
			s.evictRLBucketsLocked(now)
		}
		b = &uiIPBucket{tokens: float64(burst), lastSeen: now}
		s.rlBuckets[ip] = b
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	b.tokens += elapsed * rps
	if b.tokens > float64(burst) {
		b.tokens = float64(burst)
	}
	b.lastSeen = now

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// evictRLBucketsLocked removes stale rate-limit buckets to keep the map
// bounded. The caller must hold s.rlMu. It first sweeps anything older than
// uiRLBucketIdleTTL; if the map is still at the cap, it evicts the single
// least-recently-seen bucket so the caller can safely insert a new entry.
func (s *Server) evictRLBucketsLocked(now time.Time) {
	for ip, b := range s.rlBuckets {
		if now.Sub(b.lastSeen) > uiRLBucketIdleTTL {
			delete(s.rlBuckets, ip)
		}
	}
	if len(s.rlBuckets) < uiRLMaxBuckets {
		return
	}
	var oldestIP string
	var oldestSeen time.Time
	for ip, b := range s.rlBuckets {
		if oldestIP == "" || b.lastSeen.Before(oldestSeen) {
			oldestIP = ip
			oldestSeen = b.lastSeen
		}
	}
	if oldestIP != "" {
		delete(s.rlBuckets, oldestIP)
	}
}

// evictAuthFailsLocked removes stale auth-fail entries to keep the map
// bounded. The caller must hold s.authMu. Same eviction policy as
// evictRLBucketsLocked: TTL sweep first, then a single oldest-entry evict
// if the map is still at the cap.
func (s *Server) evictAuthFailsLocked(now time.Time) {
	for ip, e := range s.authFails {
		if now.Sub(e.lastSeen) > uiAuthFailsIdleTTL {
			delete(s.authFails, ip)
		}
	}
	if len(s.authFails) < uiAuthFailsMaxEntries {
		return
	}
	var oldestIP string
	var oldestSeen time.Time
	for ip, e := range s.authFails {
		if oldestIP == "" || e.lastSeen.Before(oldestSeen) {
			oldestIP = ip
			oldestSeen = e.lastSeen
		}
	}
	if oldestIP != "" {
		delete(s.authFails, oldestIP)
	}
}

// uiRateLimitMiddleware wraps next with per-IP token-bucket rate limiting.
func (s *Server) uiRateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A request another hub member forwarded was already charged against
		// its client's bucket there (Task 20354). Charging it again here would
		// halve that client's rate for exactly the requests that had to move.
		if _, forwarded := peerCallFrom(r); forwarded {
			next.ServeHTTP(w, r)
			return
		}
		if !s.uiAllow(s.clientIP(r)) {
			rps := s.RPS
			if rps <= 0 {
				rps = 20.0
			}
			retryAfter := int(1.0/rps) + 1
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			w.WriteHeader(http.StatusTooManyRequests)
			json.NewEncoder(w).Encode(map[string]string{"error": "rate limit exceeded"}) //nolint:errcheck
			return
		}
		next.ServeHTTP(w, r)
	})
}

// resolveWorkDir returns the effective working directory for a request.
// In multi-project mode the caller may supply ?project_idx=N to scope the
// request to a registered project's directory instead of the server's WorkDir.
// With OIDC enabled the index space is the requesting user's visible project
// list (see visibleProjectEntries), so a user can never address another
// user's project by index.
func (s *Server) resolveWorkDir(r *http.Request) string {
	// The route gate has already resolved and authorized this request's
	// project; answer with that one rather than resolving the index again
	// against a list that may have changed since (see pinProject).
	if p, ok := r.Context().Value(pinnedWorkDirKey{}).(string); ok && p != "" {
		return p
	}
	// A request another hub member forwarded names the project that member
	// resolved (Task 20354). Answering by path rather than re-resolving the
	// index means the two members cannot disagree about which project a Stop
	// or a Start was for, even while one of them is a registry refresh behind.
	if dir, ok := s.peerWorkDir(r); ok {
		return dir
	}
	if idx := r.URL.Query().Get("project_idx"); idx != "" {
		i, err := strconv.Atoi(idx)
		if err == nil {
			entries := s.visibleProjectEntries(r)
			if i >= 0 && i < len(entries) {
				return entries[i].Path
			}
		}
	}
	return s.WorkDir
}

// globalStreamScope is the value a realtime stream sends as ?scope= to say it
// wants fleet-wide events only and no project subscription.
const globalStreamScope = "global"

// hubRoomGlobal is the room key for such streams. It is deliberately not a
// path, so broadcastToProject — which is always called with a real project
// directory — can never reach it, while the fleet-wide broadcasts that walk
// every room (projects, executor_update, audit_append, secrets_update) still
// do.
const hubRoomGlobal = ""

// resolveStreamScope returns the project room a realtime stream joins.
//
// A stream that asks for ?scope=global gets no project: without this, an
// index-less stream fell through resolveWorkDir to the primary project and
// was subscribed to it, so the dashboard's projects landing page — which
// renders no per-project data at all — was served the primary project's
// state, live log and run state. Those frames then arrived under whatever
// project the user opened next (Task 20197), and under OIDC they are a
// project the user may not be entitled to see at all.
//
// The declaration is explicit rather than inferred from "is this hub in
// multi-project mode?" because the two ends have to agree: a single-project
// client sends no index either, and withholding its frames on a mode
// misdetection would leave it with a permanently empty dashboard. Only a
// client that knows it has no project selected sends scope=global.
func (s *Server) resolveStreamScope(r *http.Request) (workDir string, scoped bool) {
	if r.URL.Query().Get("scope") == globalStreamScope {
		return hubRoomGlobal, false
	}
	return s.resolveWorkDir(r), true
}

// Handler returns the HTTP handler for the server with all routes registered
// and security/auth middleware applied.  It does NOT start background goroutines
// (watchState, watchProjects); call Start() for the full lifecycle.
// This method exists primarily to support httptest-based unit tests.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerRoutes(mux)
	s.registerProviderCallNotifier()
	// Hash and gzip the front end now rather than on the first page load:
	// loadAssets is lazy so that every other cloop subcommand, which links
	// pkg/ui but never serves it, does not pay for it. See static.go.
	loadAssets()
	return s.buildHandler(mux)
}

// buildHandler assembles the final HTTP handler chain. The probe endpoints
// (/healthz, /readyz) are routed BEFORE auth and rate-limit middleware so
// load balancers and Kubernetes-style probes can reach them without
// credentials and without competing with user traffic for tokens. Panic
// recovery still wraps everything so a buggy probe handler cannot crash the
// daemon, and the security headers layer is preserved for the probe responses
// (it adds no auth, only hardening headers).
//
// requestIDMiddleware is the OUTERMOST middleware so the X-Request-ID header
// is set even on rate-limited 429 responses, auth-rejected 401s, and panic
// recovery's 500. The panic recovery layer itself sits below the request-ID
// layer so a panic in the request-ID code path itself would still surface as
// a clean 500 (panic recovery's stderr stack trace gives operators what they
// need in that pathological case).
// The remote-executor connect endpoint is routed around authMiddleware but
// kept behind the rate limiter and every hardening layer: agents are not
// dashboard users and authenticate with their own credentials, which the hub
// verifies itself (Task 20158). See pkg/ui/executor_agents.go.
// authzMiddleware sits directly below authMiddleware: by then the caller is
// authenticated, so the identity it resolves into a permission set is the one
// the route gates will enforce (Task 20164).
func (s *Server) buildHandler(mux *http.ServeMux) http.Handler {
	//
	// hostGuard and forgeryGuard (Task 20394) sit inside the rate limiter and
	// the hardening headers, so a refusal is limited and carries them, and
	// outside everything that acts on a request: the agent endpoint, the
	// cluster's internal API, authentication. A page elsewhere must be turned
	// away before any of them looks at what it sent.
	app := s.uiRateLimitMiddleware(s.securityHeaders(s.hostGuard(s.forgeryGuard(s.executorConnectBypass(
		s.forwarderConnectBypass(s.clusterInternalBypass(s.authMiddleware(s.authzMiddleware(mux)))))))))
	// gzip wraps the application but sits below the panic recovery, so a
	// handler that panics mid-body still unwinds into the 500 rather than
	// leaving a half-written deflate stream the browser cannot parse.
	//
	// The peer layer (Task 20354) sits outside gzip and the rate limiter: a
	// request another hub member forwarded carries that member's signature,
	// and verifying it first is what lets the layers below see the original
	// client's address instead of the forwarding member's.
	return uiRequestIDMiddleware(panicRecoveryMiddleware(s.probeBypass(
		s.servedByMiddleware(s.peerMiddleware(s.gzipAPIMiddleware(app))))))
}

// uiRequestIDMiddleware threads a correlation ID through every Web UI
// request. It mirrors the apiserver implementation: read X-Request-ID,
// validate, fall back to a fresh ID, echo on the response, and bind to
// r.Context() so downstream handlers can pull it via reqid.FromContext.
//
// The middleware is exposed as a standalone helper (not a Server method)
// because Handler() builds its chain from buildHandler and tests rely on
// being able to inspect/replay the chain without a Server receiver.
func uiRequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := reqid.FromRequest(r)
		if !ok {
			id = reqid.Generate()
		}
		w.Header().Set(reqid.HeaderName, id)
		ctx := reqid.WithContext(r.Context(), id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// probeBypass routes /healthz and /readyz directly to their handlers,
// skipping auth and rate-limit middleware. Every other request flows
// through the supplied next handler unchanged.
func (s *Server) probeBypass(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			s.handleHealthz(w, r)
			return
		case "/readyz":
			s.handleReadyz(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// handleHealthz is the liveness probe. It returns 200 unconditionally as
// long as the goroutine handling the request is alive — i.e., the process
// is up and the HTTP server is accepting connections. Liveness MUST NOT
// depend on downstream services (DB, network), or a transient outage will
// cause the orchestrator to kill an otherwise-recoverable process.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// handleReadyz is the readiness probe. It returns 200 only when the
// SQLite-backed state store is reachable AND has been initialized for
// this work directory; any failure yields 503 with a JSON body that
// names the failing check. The check is bounded by a 1s timeout so a
// hung database cannot block the probe response.
//
// The check function is overridable via Server.ReadyCheck for tests; the
// default verifies (a) state.db exists at the resolved workdir, (b) a
// fresh statedb handle opens against it, and (c) `SELECT 1` returns
// within 1s.
// Readiness gates, in the order they are evaluated. The storage check runs
// first because an executor verdict is meaningless on a hub whose state store
// is gone.
//
// The identity gate (Task 20247) reports a hub whose issuer has never
// resolved. It is one-way: once discovery has succeeded the gate stays open,
// because existing sessions keep authenticating through a later IdP outage and
// dropping the hub from its Service over one would turn a login outage into a
// total one. Before the first success there is no such argument — nobody can
// get in at all, and a rollout that goes green anyway is the failure this
// whole gate exists to prevent.
//
// The executor gate (Task 20170) is what stops a strict-mode hub with no
// isolating executor from accepting traffic it can only answer with 409s. It
// is deliberately not routed through Server.ReadyCheck: that hook exists so a
// test can stub out SQLite, and letting it also suppress the execution-path
// gate would mean the guarantee held only for deployments nobody had stubbed.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	storage := s.ReadyCheck
	if storage == nil {
		storage = s.defaultReadyCheck
	}
	ctx, cancel := context.WithTimeout(r.Context(), readyCheckTimeout)
	defer cancel()

	w.Header().Set("Content-Type", "application/json")
	if err := storage(ctx); err != nil {
		writeNotReady(w, "sqlite", err)
		return
	}
	if err := s.idpReady(); err != nil {
		writeNotReady(w, "identity", err)
		return
	}
	if err := reconcile.Ready(); err != nil {
		writeNotReady(w, "executors", err)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ready","check":"sqlite"}`))
}

// writeNotReady emits the 503 body, naming the gate that failed and — for the
// executor gate — the remediation as its own field so an operator reading
// `kubectl describe pod` output gets the fix, not just the symptom.
func writeNotReady(w http.ResponseWriter, check string, err error) {
	w.WriteHeader(http.StatusServiceUnavailable)
	body := map[string]any{
		"status": "not_ready",
		"check":  check,
		"error":  err.Error(),
	}
	var notReady *reconcile.NotReadyError
	if errors.As(err, &notReady) {
		body["reason"] = notReady.Reason
		if notReady.Remediation != "" {
			body["remediation"] = notReady.Remediation
		}
		if len(notReady.Diagnostics) > 0 {
			body["diagnostics"] = notReady.Diagnostics
		}
	}
	// Any error that can state its own fix gets to. The interface rather than
	// a second concrete type because the audience for a readiness body is an
	// operator reading `kubectl describe pod`, and what they need there is the
	// change to make — a gate that only some errors can offer it through is a
	// gate where the newest failure mode is the least explained.
	var remediable interface{ Remediation() string }
	if errors.As(err, &remediable) {
		if fix := remediable.Remediation(); fix != "" {
			body["remediation"] = fix
		}
	}
	_ = json.NewEncoder(w).Encode(body)
}

// readyCheckTimeout caps the readiness probe's view of the SQLite store.
// Per Task 20092: "run a SELECT 1 with a 1s timeout."
const readyCheckTimeout = 1 * time.Second

// defaultReadyCheck verifies the state store is initialized at the server's
// configured workdir and reachable. ctx bounds the entire check (file stat,
// DB open, ping), so a hung disk or a wedged SQLite file cannot pin the
// probe goroutine.
func (s *Server) defaultReadyCheck(ctx context.Context) error {
	dbPath := state.StateDBPath(s.WorkDir)
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("state store not initialized at %s", dbPath)
		}
		return fmt.Errorf("state store stat: %w", err)
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return fmt.Errorf("statedb open: %w", err)
	}
	defer db.Close()
	return db.PingContext(ctx)
}

// Start begins listening on the configured port and broadcasting state
// updates. It installs SIGINT/SIGTERM handlers so the daemon shuts down
// gracefully when supervised by systemd or interrupted from a TTY: in-flight
// requests drain, watcher goroutines stop polling, and Start returns nil.
// Production callers use this entrypoint; tests that need fine-grained
// lifecycle control should call Run with their own context instead.
func (s *Server) Start() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return s.Run(ctx)
}

// Run is the lifecycle entrypoint without signal handling: it blocks until ctx
// is cancelled or the underlying http.Server fails. On ctx cancellation it
// triggers a bounded graceful shutdown (10s) and returns nil. On listener
// failure it returns the underlying error. Calling Run more than once on the
// same Server is not supported.
func (s *Server) Run(ctx context.Context) error {
	// Where to listen is decided before anything starts (Task 20393). A hub
	// about to refuse an address must not have started its sweeps, joined the
	// cluster bus or restored an executor first.
	plan, err := s.listenPlan()
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	s.registerRoutes(mux)
	s.registerProviderCallNotifier()
	s.restoreEnrolledExecutors()

	watcherCtx, cancelWatchers := context.WithCancel(context.Background())
	defer cancelWatchers()
	// Renew the instance lease for as long as this hub serves. Started before
	// the watchers because they are the background sweeps a second hub would
	// duplicate, and the lease is what entitles this process to run them.
	s.Lease.Start(watcherCtx)
	// Or, on a control plane several hub processes serve (Task 20354): join
	// the others. The membership heartbeat and the leader campaign start
	// here; the sweeps below that must happen exactly once run only while
	// this member leads (runLeaderDuty), and the bus subscriptions are what
	// deliver the other members' events to this member's dashboards.
	s.startClusterBus()
	if n := s.clusterNode(); n != nil {
		n.Start(watcherCtx)
	}
	go s.watchState(watcherCtx)
	go s.watchProjects(watcherCtx)
	// Executor pools (Task 20482): every member hands queued runs to the
	// idle runners it holds; the leader expires lapsed runner tokens.
	s.startPools(watcherCtx)
	// Every member re-checks the forwarded devices it relays to runs against
	// their bindings and forwarders, and the leader stamps lapsed bindings
	// (Task 20430). See forwarder_dispatch.go. The ledger of devices this
	// process may attach in process is opened — and what a previous process
	// left swept — before the first dispatch can need it.
	_ = hubDeviceLedger()
	s.startForwarderSupervision(watcherCtx)
	// Every member watches its own state volume against the free-space floor
	// (Task 20381): each one's disk is its own. See diskfloor.go.
	go s.watchHubDisk(watcherCtx)
	// Every member makes its own Hub health report — on its cadence, when its
	// configuration changes and after events that change findings — and
	// pushes the summary to the dashboards that may read it (Tasks 20434,
	// 20446). See hubhealth.go.
	go s.watchHubHealth(watcherCtx)
	// Every member drives the project moves it holds the lease of, and takes
	// up open moves no process drives — a move this process was driving when
	// it stopped resumes here (Task 20494). See projectmove_engine.go.
	go s.watchProjectMoves(watcherCtx)
	// Every member re-reads the project memberships on its own, so a removed
	// member's streams close here too when the change came from somewhere the
	// bus does not reach (Task 20366).
	go s.watchMemberships(watcherCtx)
	// And the teams, for the same reason (Task 20478).
	go s.watchTeams(watcherCtx)
	// And the customers (Task 20522): a suspension made where no bus reaches
	// still closes its people's streams within seconds.
	go s.watchCustomers(watcherCtx)
	// Every member removes the Claude homes of identities the control plane
	// denies from its own tree, now and hourly — its tree is its own, so not
	// a leader duty (Task 20422). See claude_sweep.go.
	go s.watchDeniedClaudeHomes(watcherCtx)
	// Which static tokens are retired is read before the listener serves a
	// request, and kept current with the token's last use by every member on
	// its own (Task 20406). See static_token.go.
	s.startStaticTokenGuard(watcherCtx.Done())
	s.runLeaderDuty(watcherCtx, "autobackup", s.watchAutoBackup)
	// Bounds .cloop on a timer. Started after the lease for the same reason
	// the other sweeps are: its VACUUM step rewrites the control-plane file,
	// and the lease is what entitles this process to do that. See
	// retention.go.
	s.runLeaderDuty(watcherCtx, "retention", s.watchRetention)
	// Restarts runs a subscription cap parked, once the window they were
	// waiting on has rolled over. Started with the other sweeps and for the
	// same reason: it acts on every registered project, so it belongs to
	// whichever hub holds the instance lease. See autoresume.go.
	s.runLeaderDuty(watcherCtx, "autoresume", s.watchAutoResume)
	// Moves the registered projects' recurring tasks into schedules, which
	// live in the control plane a run cannot reach (Task 20544): what the
	// orchestrator used to honour itself. See schedules_legacy.go.
	s.runLeaderDuty(watcherCtx, "legacy-recurrence", s.watchLegacyRecurrence)
	// Fires every project's schedules (Task 20545): claims each due firing,
	// creates its task and, when the project has no run, starts one acting
	// for the schedule's owner through the gates the Run button applies. A
	// leader duty so a cluster fires each schedule once; the claim's
	// compare-and-swap keeps two members from ever creating two tasks for
	// one firing. See schedules_dispatch.go.
	s.runLeaderDuty(watcherCtx, "schedules", s.watchSchedules)
	// Restarts at once a run that stopped because a project it read stopped
	// listing it (Task 20501), or that finished the plan it was sent while
	// work was added on the hub (Task 20516) — on every member, not only the
	// leader: the member that followed the run settles it, and it should not
	// wait for the next sweep. See readonly_resume.go.
	go s.watchResumeAtOnce(watcherCtx)
	go s.watchPipelineRedecide(watcherCtx)
	// Pins the head of every audit chain off the database, so deleting the
	// newest rows is detectable (Task 20404). A leader duty because the
	// records are one per chain per window, cluster-wide; the window marker
	// keeps a leader change from skipping or doubling one. See
	// audit_checkpoints.go.
	s.runLeaderDuty(watcherCtx, "audit-checkpoints", s.watchAuditCheckpoints)
	// Ships every chain's rows to the sinks in audit.forward as they are
	// written (Task 20426). A leader duty so a cluster sends each row once per
	// sink, not once per member; the cursors it advances on acknowledgement
	// live in the control plane, so a new leader resumes where the last one's
	// sinks had got to. See audit_forward.go.
	s.runLeaderDuty(watcherCtx, "audit-forward", s.watchAuditForward)
	// Tells approvers that a grant request or an API token is waiting on
	// them, and announces to dashboards the lapses and waiting tokens no
	// handler sees happen (Task 20427). A leader duty so a cluster posts each
	// notice once; the outbox and the webhooks' cursors are in the control
	// plane, so a new leader resumes where the last one stopped. See
	// approval_notify.go.
	s.runLeaderDuty(watcherCtx, "approval-notify", s.watchApprovalNotices)
	// ui.oidc.scim.offboard_after_days (Task 20415): the full offboarding
	// for users the identity provider has kept deactivated that long.
	s.runLeaderDuty(watcherCtx, "scim-offboard", s.watchSCIMOffboards)
	// Renews the certificates the hub issued its git proxy and Kubernetes
	// monitor (tls: auto, Task 20409) two days before they expire. One member
	// renews; every member serves the result. See hubtls.go.
	s.runLeaderDuty(watcherCtx, "monitor-certificates", s.watchMonitorCertificates)
	// Renews the ServiceAccount token of every Kubernetes share the hub
	// renews, at half its life (Task 20416). One member renews — two would
	// mint two tokens — and every member hands the new token to its own live
	// monitor sessions. See kubeshare.go.
	s.runLeaderDuty(watcherCtx, "kube-share-renewal", s.watchKubeShareRenewals)
	// Syncs every enabled knowledge source on its interval (Task 20470). A
	// leader duty, so a cluster syncs each source once; a sync someone asks
	// a member for runs on that member, and the source's lease keeps the two
	// from overlapping. See knowledge_sync.go.
	s.runLeaderDuty(watcherCtx, "knowledge-sync", s.watchKnowledgeSync)
	// The usage ledger (Task 20524): every member keeps the runtime meters of
	// the runs it holds alive and books their spend; the leader rolls the
	// ledger up, records pool storage and closes the meters nobody holds.
	// See usage_ledger.go.
	go s.watchUsage(watcherCtx)
	s.runLeaderDuty(watcherCtx, "usage-ledger", s.watchUsageLedger)
	// Passes the cloud's bill for customer-dedicated nodes through to the
	// ledger (Task 20526): the leader estimates the nodes' hours and, once a
	// day, replaces them with the cloud's billed figures. See cloudcost.go.
	s.runLeaderDuty(watcherCtx, "cloud-cost", s.watchCloudCost)
	// Reports customers' usage and the cloud cost passed through to them to
	// the billing system (Task 20528): the leader plans the billing journal
	// and sends it, each request once whichever member sends it. See
	// billing.go.
	s.runLeaderDuty(watcherCtx, "billing", s.watchBilling)
	// Customers' budgets (Task 20527): the leader records each hold's start
	// and end once, sends each alert threshold once per period, and resumes
	// the projects a lifted hold had paused. Every dispatch decides a hold
	// for itself, so nothing waits on the leader. See budget_watch.go.
	s.runLeaderDuty(watcherCtx, "customer-budgets", s.watchCustomerBudgets)
	// And on every member, the runs it holds of a held customer that cannot
	// be told at a task boundary are stopped (budget_watch.go).
	go s.watchBudgetRuns(watcherCtx)
	go s.watchKubeGuardUpstreams(watcherCtx)
	// The daily isolation probe of every executor's runtime (Task 20439), on
	// every member: each probes the devices whose sockets it holds, and the
	// leader the container and Kubernetes executors. Each verdict announces
	// itself to open dashboards, whichever trigger reached it. See
	// isolation.go.
	if v := activeIsolationVerifier(); v != nil {
		v.SetOnRecord(func(executorID string) { s.broadcastExecutorUpdate("isolation", executorID) })
	}
	go s.watchIsolationProbes(watcherCtx)
	// Every member polls the KMS its sealing keys are wrapped by, which keeps
	// the KMS metrics current, and the leader rewraps keys after a rotation
	// of the KMS key (Task 20433). See kms.go.
	go s.watchKMS(watcherCtx)
	// Every member sends the people watching their OpenRouter key's credit
	// on its dashboards the key's figures once a minute (Task 20551). See
	// openrouter_api.go.
	go s.watchOpenRouterKeys(watcherCtx)
	s.startSessionJanitor(watcherCtx)
	// Sweeps lapsed secret leases off live agents. Without it a lease TTL
	// binds only the hub: an executor handed a fifteen-minute credential
	// keeps it for as long as its task runs. See secrets_revoke.go.
	s.StartLeaseJanitor(watcherCtx)
	defer s.StopLeaseJanitor()

	srv := newUIHTTPServer(plan.Addr(), s.buildHandler(mux))

	// Resolve TLS before announcing anything, so a broken certificate is an
	// error at startup rather than a dashboard that printed "https" and is
	// serving plaintext.
	tlsCfg, err := s.serverTLSConfig()
	if err != nil {
		return err
	}
	if tlsCfg != nil {
		srv.TLSConfig = tlsCfg
	}

	// Bound here rather than inside ListenAndServe, so the banner below names
	// an address the hub holds rather than one it is about to try.
	ln, err := net.Listen("tcp", plan.Addr())
	if err != nil {
		return fmt.Errorf("listen on %s: %w", plan, err)
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok {
		plan.Port = tcp.Port // the port actually bound, when Port was 0
	}
	auth := ""
	if s.staticTokenConfigured() {
		auth = " (token auth enabled)"
	}
	fmt.Printf("cloop dashboard running at %s, listening on %s%s\n", plan.URL(), plan, auth)
	// Name the API description the way `cloop serve` does. An operator who
	// has just started a hub is exactly the person about to ask what it
	// exposes, and the answer is otherwise only findable in the docs.
	fmt.Printf("API description: %s/api/openapi.json\n", plan.URL())
	if tlsCfg != nil {
		fmt.Printf("TLS enabled (minimum %s, certificate %s)\n",
			tlsconf.VersionName(tlsCfg.MinVersion), s.TLSCertFile)
	}
	// Said at every start, not once: an open hub serving the network is the
	// configuration nobody should be able to forget they chose.
	if text, warning := plan.Notice(); warning {
		fmt.Fprintln(os.Stderr, text)
	} else if text != "" {
		fmt.Println(text)
	}

	s.shutdownMu.Lock()
	s.httpServer = srv
	s.boundAddr = ln.Addr()
	s.shutdownMu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		if tlsCfg != nil {
			// Empty paths: the certificate is already loaded into TLSConfig,
			// so this does not re-read (and cannot disagree with) the files.
			errCh <- srv.ServeTLS(ln, "", "")
			return
		}
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		fmt.Fprintln(os.Stderr, "cloop ui: shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// s.Shutdown sends code-1001 close frames to every active
		// WebSocket peer before invoking http.Server.Shutdown, so
		// browsers learn the server is going away (and can choose to
		// stop reconnecting) instead of seeing an abrupt TCP teardown.
		if err := s.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("ui server shutdown: %w", err)
		}
		// Drain ListenAndServe — after Shutdown it returns http.ErrServerClosed.
		<-errCh
		return nil
	case <-s.Lease.Lost():
		// Another hub holds the control plane now. Everything this process
		// would do from here — sweeping project statuses, recovering stale
		// runs, signalling stops — belongs to that hub, and doing it anyway is
		// exactly the divergence the lease exists to prevent. So this is a
		// shutdown, not a warning: stop serving, then exit non-zero so a
		// supervisor reports a failed unit with a reason rather than logging
		// into a void.
		lost := s.Lease.LostErr()
		fmt.Fprintf(os.Stderr, "cloop ui: standing down — %v\n", lost)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("ui server shutdown after losing the hub lease: %w", err)
		}
		<-errCh
		return fmt.Errorf("hub lease lost: %w", lost)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// Shutdown initiates a graceful shutdown of a server started via Run. It is
// safe to call from any goroutine; if the server has not started or has
// already been shut down it is a no-op. The supplied ctx bounds how long
// Shutdown will wait for in-flight requests to drain.
func (s *Server) Shutdown(ctx context.Context) error {
	s.shutdownMu.Lock()
	srv := s.httpServer
	s.httpServer = nil
	s.shutdownMu.Unlock()
	if srv == nil {
		return nil
	}
	// Send a code 1001 (going away) close frame to every active WebSocket
	// peer before draining HTTP handlers. Hijacked WebSocket connections
	// are not tracked by http.Server.Shutdown's wait, so without this step
	// peers would see an abrupt TCP close once the process exits.
	s.closeAllWebSocketsForShutdown(2 * time.Second)
	// No billing push opens the control plane from here on (Task 20530),
	// and no egress configuration push either (Task 20542).
	s.stopBillingPushes()
	s.stopEgressPushes()
	// Stop probing before the process goes away, so a probe goroutine is not
	// still writing health rows into a database handle that is about to be
	// closed under it.
	stopExecutorSupervisor()
	// Nor read open moves for a projects list sent from here on: that read
	// opens the control plane on its own handle (Task 20496).
	s.stopMovingIndex()
	// And take no more failovers: the runs this server follows are being
	// handed to whichever member adopts them.
	unregisterRunServer(s)
	// Nor restore the sessions of a run this member has just adopted: a
	// restore in flight finishes now, before the git proxy closes and the
	// leases' App tokens are suspended below, and none starts after, so
	// nothing is closed or lost that the next adopter needs (Task 20520).
	stopSessionRestores(ctx, s.WorkDir)
	// And stop the periodic orphan sweep for the same reason: it is detached
	// from the reconciliation pass that started it, so this is what owns it
	// (Task 20281).
	reconcile.StopPeriodicSweep()
	// The static token's last use since the previous flush, so stopping does
	// not lose the answer to "is anything still using it" (Task 20406).
	if err := s.flushStaticTokenUse(time.Now()); err != nil {
		s.log().Warn(logger.EventAuthz, 0, "static token: report use at shutdown",
			map[string]interface{}{"error": err.Error()})
	}
	// Release the API-token database handle held open for the authentication
	// path, so a hub restarted in-process (tests, `cloop hub bootstrap`) does
	// not leak a connection per lifecycle.
	s.closeTokenManager()
	// Same for the session store: the janitor stopped with the watcher context
	// above, so nothing is still reading through this handle.
	s.closeSessionStore()
	// And for the runtime role bindings, which are read only from the request
	// path the listener has already stopped serving.
	s.closeRoleStore()
	s.closeSCIM()
	// And the project memberships, read from the same path.
	s.closeMemberStore()
	s.closeTeamStore()
	s.closeCustomerStore()
	// And the executor pools' handle, which the agent endpoint and the
	// controllers' feeds read through until the listener stopped.
	s.closePools()
	s.stopPoolDashboard()
	// Stop the git interception proxy. A session nothing will restore is
	// closed, so the audit trail records why it ended rather than leaving rows
	// that simply stop; a recorded one is suspended for the process that
	// adopts its run. Nil-safe when none is configured.
	activeGitProxy().Close()
	// And the model relay the same way (Task 20435): a run's recorded
	// session is suspended for the process that adopts the run, with its
	// spend written to the record; any other is closed.
	closeModelRelay()
	// Then the GitHub App tokens those suspended sessions presented, on the
	// leases this process holds, are destroyed — after the proxy stopped
	// serving, so no request still in flight presents one. Whichever process
	// restores the sessions with the lease mints its own (Task 20383). A token
	// in a workload's files is left to the workload.
	suspendLeaseTokensForShutdown()
	// The egress proxy the same way (Task 20378): every run's session is
	// journaled — suspended when it is recorded, for the process that adopts
	// its run (Task 20383), closed otherwise — the listener and every open
	// tunnel go, and the status row hub doctor reads is cleared. Only the
	// proxy this server's control plane started; nil-safe when there is none.
	closeEgressProxy(s.WorkDir)
	// Same for the CI relay (Task 20278): revoke every federated session so
	// the audit trail records a close rather than a gap, and stop the reaper
	// goroutine. A session that outlived the process able to authenticate it
	// is unusable anyway; what matters is that the record says so.
	s.closeCI()
	// Stop the requirements checks this member is running, and record that
	// it did (Task 20458): a check left running would read as lapsed only
	// at its deadline, hours on.
	s.reqChecks.stop(5 * time.Second)
	// And the spec-file reads (Task 20459): a read cut short records only
	// that it got nothing.
	s.specReads.stop(5 * time.Second)
	// And the knowledge syncs (Task 20470): each records itself interrupted
	// and releases its source's lease, so whichever member syncs next
	// resumes from its cursor without waiting the lease out.
	s.stopKnowledgeSyncs(5 * time.Second)
	// Kill any parked `claude auth login` children. Each one is a subprocess
	// blocked on stdin waiting for a pasted code, so on a multi-user hub an
	// unclean stop could otherwise leave one per half-finished login.
	s.ccAuthMu.Lock()
	ccAuth := s.ccAuth
	s.ccAuthMu.Unlock()
	if ccAuth != nil {
		ccAuth.Shutdown()
	}
	err := srv.Shutdown(ctx)
	// With requests drained and leadership still held: record what the audit
	// trail is owed, and pin every chain's head one last time (Task 20404).
	s.shutdownAuditTrail()
	// Leave the cluster once requests have drained (Task 20354): leadership
	// is released, and the member row is marked left so the others adopt
	// what this member owned now rather than after the membership TTL.
	if n := s.clusterNode(); n != nil {
		s.releaseAgentOwnership()
		s.releaseForwarderOwnership()
		if cerr := n.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("leave hub cluster: %w", cerr)
		}
	}
	// The instance lease goes last, after in-flight requests have drained: it
	// is what entitles this process to be the control plane, so releasing it
	// while a handler is still writing would invite a successor to start
	// against state this hub has not finished touching. Nil-safe, idempotent,
	// and fenced on our instance id, so a release that arrives after the lease
	// was already taken over cannot free the successor's claim.
	if rerr := s.Lease.Release(); rerr != nil && err == nil {
		err = fmt.Errorf("release hub lease: %w", rerr)
	}
	return err
}

// closeAllWebSocketsForShutdown sends a code-1001 (websocket.StatusGoingAway)
// close frame to every registered WebSocket client and waits up to timeout
// for the per-connection close handshakes to complete. Each Close call runs
// in its own goroutine because the websocket library's Close blocks on the
// peer's close-ack (capped at ~10s internally: 5s to write the close frame,
// 5s for the reply); a single wedged peer must not delay shutdown
// for the rest. Once all goroutines return — or the timeout fires — the
// caller proceeds with http.Server.Shutdown so any non-WebSocket handlers
// still draining can finish on their own clock.
//
// hubMu is held only long enough to snapshot the connections, so concurrent
// hubClient cleanup (which also takes hubMu) doesn't deadlock against the
// slow close handshakes running outside the lock.
func (s *Server) closeAllWebSocketsForShutdown(timeout time.Duration) {
	s.hubMu.Lock()
	conns := make([]*websocket.Conn, 0)
	for _, clients := range s.hubClients {
		for hc := range clients {
			if hc.conn != nil {
				conns = append(conns, hc.conn)
			}
		}
	}
	s.hubMu.Unlock()

	if len(conns) == 0 {
		return
	}

	var wg sync.WaitGroup
	wg.Add(len(conns))
	for _, c := range conns {
		go func(conn *websocket.Conn) {
			defer wg.Done()
			defer recoverGoroutine("closeAllWebSocketsForShutdown")
			// The library's Close sends the close frame and waits up to ~10s
			// for the peer's ack; that's fine here because we cap the
			// outer wait via the timeout select below. The error is
			// ignored: on an already-closed conn it's a no-op, on a
			// wedged peer the per-conn close just won't return before
			// the outer timeout fires and shutdown proceeds anyway.
			_ = conn.Close(websocket.StatusGoingAway, "server shutting down")
		}(c)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(timeout):
		// Slow peers will be forcibly torn down by the deferred
		// conn.CloseNow in handleWS once http.Server.Shutdown returns
		// — or, in the worst case, by process exit.
	}
}

// newUIHTTPServer constructs the http.Server with timeouts tuned for the UI's
// long-lived SSE and WebSocket endpoints. ReadHeaderTimeout defends against
// slowloris (slow header read) without affecting streaming response bodies.
// IdleTimeout closes idle keep-alive connections so a client that holds the
// pool open without sending requests does not pin a goroutine indefinitely.
// ReadTimeout / WriteTimeout are deliberately left unset because the UI serves
// SSE (text/event-stream) and WebSocket frames that must remain open across
// the lifetime of the user's session.
func newUIHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// panicRecoveryMiddleware is the outermost HTTP layer: it recovers any panic
// from a downstream handler (or middleware) and converts it into a clean 500
// JSON response. net/http already recovers panics by default, but only logs
// to stderr and aborts the connection — without this middleware the client
// sees a half-written / dropped response. http.ErrAbortHandler is the
// documented way for handlers to intentionally abort; we re-panic so net/http
// observes it and applies the standard abort semantics.
//
// If the response is already a hijacked WebSocket or partial SSE/JSON write,
// w.WriteHeader / w.Write become no-ops or log "superfluous WriteHeader" but
// neither path crashes the goroutine — recovery still completes.
func panicRecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			rec := recover()
			if rec == nil {
				return
			}
			if rec == http.ErrAbortHandler {
				panic(rec)
			}
			fmt.Fprintf(os.Stderr, "[ui] panic in %s %s: %v\n%s\n",
				r.Method, r.URL.Path, rec, debug.Stack())
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"internal server error"}`))
		}()
		next.ServeHTTP(w, r)
	})
}

// securityHeaders adds hardening HTTP response headers to every response.
//
// It is a method rather than a package function because the HSTS decision
// needs ui.external_url: see Server.requestIsTLS for why a proxy on another
// host cannot be recognised without it.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Prevent MIME-type sniffing.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Deny framing to prevent clickjacking — except for the two documents
		// of the silent sign-in renewal, which the dashboard frames itself
		// (Task 20359). 'self' rather than a relaxation: only a page already
		// on this origin may frame them, and neither holds a control anybody
		// could be tricked into clicking.
		frameAncestors := "'none'"
		if s.framedBySelf(r.URL.Path) {
			w.Header().Set("X-Frame-Options", "SAMEORIGIN")
			frameAncestors = "'self'"
		} else {
			w.Header().Set("X-Frame-Options", "DENY")
		}
		// Only the hub's own script files run, on every document it serves
		// (Task 20408): see csp.go for the policy and the endpoint it reports
		// to.
		w.Header().Set("Content-Security-Policy", s.contentSecurityPolicy(frameAncestors))
		// Disable the Referrer header for privacy.
		w.Header().Set("Referrer-Policy", "no-referrer")
		// HSTS, but only on responses the client received over TLS. Sending
		// it over plaintext is both ignored by browsers (RFC 6797 §8.1) and
		// actively harmful on a loopback dev server, where it would pin
		// localhost to https in the operator's browser for a year and break
		// every other local project on that hostname.
		//
		// Or when the operator declared the deployment https — ui.external_url,
		// else the SSO callback: a TLS terminator on another host that is not
		// in ui.trusted_proxies cannot tell the hub so (Task 20394), and the
		// header is harmless on a response that did arrive in plaintext — a
		// browser ignores it there.
		if s.requestIsTLS(r) || s.publicURLIsHTTPS() {
			w.Header().Set("Strict-Transport-Security", hstsValue)
		}
		// No CORS headers, to anyone. The dashboard and the glasses page are
		// served from the hub's own origin and need none; a page elsewhere
		// must get none. This used to answer every loopback Origin with
		// Access-Control-Allow-Origin, which let any page on another port of
		// localhost — a dev server, a notebook — read every API of a hub
		// without sign-in. Without it a preflight never succeeds either, which
		// is what makes a bearer token proof that no page elsewhere sent the
		// request (sameorigin.HasBearer).
		next.ServeHTTP(w, r)
	})
}

// framedBySelf reports whether path is one of the documents the dashboard
// loads into its silent-renewal frame: /auth/renew, and the OIDC callback the
// provider sends that frame back to (Task 20359).
func (s *Server) framedBySelf(path string) bool {
	if !s.oidcEnabled() {
		return false
	}
	return path == oidcauth.RenewPath || path == s.oidcCallbackPath()
}

// frameSrcDirective is the CSP frame-src for this hub: 'self', plus the
// identity provider when there is one.
//
// The provider has to be named because a renewal frame navigates there and
// back, and a frame's navigations — redirects included — are checked against
// the *framing* document's frame-src. Under a bare 'self' the hop to the
// provider is blocked and every renewal fails as if the provider had timed out.
// FrameOrigins is lock-free, which matters: this runs for every response.
func (s *Server) frameSrcDirective() string {
	origins := s.OIDC.FrameOrigins()
	if len(origins) == 0 {
		return "frame-src 'self'"
	}
	return "frame-src 'self' " + strings.Join(origins, " ")
}

// clientIP is the address of the client that made r: the one another hub
// member saw, for a request that member forwarded under its signature (Task
// 20354); otherwise the TCP peer, unless that is a trusted proxy — loopback or
// ui.trusted_proxies — whose X-Forwarded-For is walked from the right to the
// first address that is not one (sameorigin.Proxies.ClientIP).
//
// From the right, not the left: a proxy appends the peer it saw, so the
// leftmost entries are whatever the client sent. Reading the first entry, as
// this did until Task 20394, let anyone behind nginx's
// $proxy_add_x_forwarded_for pick a new address per request — and with it a
// fresh rate-limit bucket, auth-failure lockout and WebSocket allowance.
func (s *Server) clientIP(r *http.Request) string {
	if pc, ok := peerCallFrom(r); ok && pc.ClientIP != "" {
		return pc.ClientIP
	}
	return s.TrustedProxies.ClientIP(r)
}

// authMiddleware enforces authentication. With OIDC enabled (Server.OIDC
// set) every route is gated behind an IdP session, with the static bearer
// token still accepted for automation — see oidcGate in oidc.go. Otherwise
// the original token-only behavior applies: Bearer-token auth on all /api/*
// routes when a static token is configured; the root path "/" is always
// served without auth so the login page can be loaded in the browser. Failed
// attempts are rate-limited per IP in both modes. Whether a request carries
// the static token, and whether that token is retired, is checkStaticToken's
// verdict in both (Task 20406).
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if servedBeforeAuth(r) {
			next.ServeHTTP(w, r)
			return
		}
		// A credential the hub minted for a run or a pool opens the entry
		// point it was minted for, which is served above, and no route
		// below: refused for what it is, and recorded, on every hub —
		// before the hub's own credentials are looked at, so a hub with no
		// sign-in does not serve the run as its operator (Task 20499).
		if c, ok := runCredentialIn(r); ok {
			s.refuseRunCredential(w, r, c)
			return
		}
		if s.oidcEnabled() {
			s.oidcGate(next, w, r)
			return
		}
		// A scoped API token is honoured before anything else, including on a
		// hub with no static token configured at all (Task 20175). That
		// ordering is what makes a PAT restrictive rather than decorative: an
		// open hub which skipped this would hand a viewer-scoped CI
		// credential the same authority as the local operator.
		if r2, ok, handled := s.authenticateAPIToken(w, r); handled {
			return
		} else if ok {
			next.ServeHTTP(w, r2)
			return
		}
		// A retired token is still a configured one: the hub stays closed
		// after its only credential was retired, and API tokens are what
		// get in (Task 20406).
		if !s.staticTokenConfigured() || r.URL.Path == "/" {
			next.ServeHTTP(w, r)
			return
		}

		ip := s.clientIP(r)

		// The header and the ?token= an EventSource sends, judged together
		// and in constant time. A retired token is not a guess: it is told
		// when and by whom it was retired, and does not count toward the
		// lockout below.
		v := s.checkStaticToken(r)
		if v.retired != nil || v.unverifiable {
			s.refuseStaticToken(w, v, ip)
			return
		}

		// The per-IP failure lockout is checked before anything is admitted.
		if s.authLockoutActive(ip) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", strconv.Itoa(authLockoutSeconds))
			w.WriteHeader(http.StatusTooManyRequests)
			json.NewEncoder(w).Encode(map[string]string{"error": "too many failed attempts, try again later"}) //nolint:errcheck
			return
		}

		// Admitted requests are marked as the static token's, which is what a
		// long-lived stream records as the credential it was opened with
		// (Task 20398), and counted as its last use (Task 20406).
		if v.admitted {
			s.noteStaticTokenUse(ip)
			next.ServeHTTP(w, admitStaticToken(r))
			return
		}

		s.recordAuthFailure(ip)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"}) //nolint:errcheck
	})
}

// servedBeforeAuth is the complete set of requests answered without a *hub*
// credential. It exists so that "what can an unauthenticated caller reach" has
// one answer to read rather than a growing chain of conditions inside
// authMiddleware.
//
// There are two kinds of entry here, and they are exempt for opposite reasons.
//
// The display-glasses shell and the icons carry no credential at all: a static
// document or image compiled into the binary, identical on every deployment,
// carrying no project, tenant or user data. They are narrow in the obvious
// way — exact paths, read-only verbs, failing closed on anything else.
//
// The CI federation endpoints (Task 20278) are the other kind. They are not
// unauthenticated; they authenticate against something this middleware cannot
// check. A GitHub Actions runner presents a forge-signed OIDC assertion, and
// then a session token the hub minted for it, and has no cloop session to
// present because the whole point is that it never holds one. Sending them
// through authMiddleware would mean every pipeline also needed the hub's
// static token or an OIDC login — which is the long-lived shared credential
// the feature exists to remove. They refuse outright when ui.ci.enabled is
// false, and the rate limiter still applies: it sits outside this middleware.
func servedBeforeAuth(r *http.Request) bool {
	return isPublicShell(r) || isPublicIcon(r) || isPublicAsset(r) || isCSPReport(r) || isCIFederationEndpoint(r) ||
		isDeviceGrantEndpoint(r) || isSCIMEndpoint(r) || isModelRelayEndpoint(r) || isKnowledgeRunEndpoint(r) ||
		isPoolControllerEndpoint(r) || isPublicChart(r) || isDeviceInstallScript(r) || isInvitePage(r) ||
		isBillingWebhook(r)
}

// The billing webhooks (Task 20528, isBillingWebhook) are the second kind:
// Stripe presents a signature over the delivery's body, made with the
// endpoint's signing secret, which billing_api.go checks within a tolerance
// of the hub's clock before acting on anything — and takes each event once by
// its ID. PayPal (Task 20529) presents an RSA signature over the delivery's
// transmission, the hub's webhook ID and the body's CRC32, verified by its API
// or against its certificate. Neither holds a session or a token of the hub's,
// and must not: a dashboard credential that opened a webhook would let any
// leaked one suspend or release a customer's runs. POST only; each endpoint
// answers 404 on a hub that does not bill through its billing system, and has
// a rate limit of its own besides the per-address one.

// The invitation page (Task 20523, isInvitePage) is the first kind: a static
// document compiled into the binary, identical on every hub, carrying no
// project's, tenant's or user's data. The invitation's token is in the link's
// fragment, which no browser sends, and the page's script asks the hub about
// it only with a signed-in session. It is exempt so that a person following
// the link without a session is not redirected to sign in before the page has
// taken the token out of the address bar: a redirect carries the fragment
// along, to the identity provider's page.

// The device installer (Task 20521, isDeviceInstallScript) is a little of
// both kinds. What it answers with is the first kind's: a script holding no
// project's, tenant's or user's data. Whom it answers is the second's: a
// device that holds the enrollment bundle it was handed and no hub
// credential, which install_script.go admits only while the enrollment the
// path names could still enroll a device. It takes the enrollment's ID, never
// its token, which the agent presents to the agent endpoint once it has
// checked the hub's pin.

// The executor controller chart (Task 20486, isPublicChart) is the first
// kind: the chart in deploy/helm, compiled into the binary, which `helm
// install` fetches by URL with no credential the hub could accept. It holds
// nothing of any tenant's; the hub's URL, pin and the pool's credential are
// in the command the administrator was shown, never in the chart.

// The executor pool controller's endpoints (Task 20482,
// isPoolControllerEndpoint) are the second kind: a controller presents the
// cloop_pool1_ credential minted for its pool, which
// executor_pool_controller.go checks, and holds no session — a person's
// session or API token standing in for it would let any leaked one start
// runners. Every request without a live pool credential is refused there.

// The run-scoped knowledge search (Task 20472, isKnowledgeRunEndpoint) is the
// second kind: a run presents the knowledge session token the hub minted for
// it, which knowledge_run_api.go checks, and holds no hub session by design.
// Every request without a live session's token is refused there.

// The SCIM service (Task 20415, isSCIMEndpoint) is the second kind too: an
// identity provider presents the cloop_scim_ credential minted for it, which
// scim_api.go checks, and holds no session and must hold no other credential
// of the hub's — that credential can deactivate every administrator, and one
// the dashboard's credentials could stand in for would let any leaked API token
// drive it. Every path under /scim/v2 answers a SCIM error without it.

// The terminal sign-in endpoints (Task 20412, isDeviceGrantEndpoint) are the
// second kind as well: a terminal asking for a code, and polling for the
// answer, holds no credential yet — that is what it is asking for. They refuse
// outright on a hub without single sign-on or with ui.oidc.device_login off,
// and are bounded as device_api.go describes.

// isPublicAsset reports whether the request is for one of the content-hashed
// assets under /assets/: the dashboard's script and stylesheet, the deferred
// panels, the glasses page's script. The first kind of entry above, for the
// same reason: compiled into the binary, identical on every deployment, and
// holding no project, tenant or user data.
//
// It was reachable before authentication only on a hub with single sign-on
// (oidcGate passes /assets/ through). On a hub with a static token the page
// was served and its own script refused with a 401, so the dashboard never
// ran; and since Task 20408 moved the glasses page's script into an asset, a
// wearable — which sends its credential in a header the script adds — would
// have had no script either. GET and HEAD only.
func isPublicAsset(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/assets/") && (r.Method == http.MethodGet || r.Method == http.MethodHead)
}

// isCSPReport reports whether the request is a browser's Content-Security-
// Policy report (Task 20408). Public because the documents that most need one
// carry no credential the browser would send with it — the glasses page's is
// a header its script adds, and the sign-in documents are for someone not yet
// signed in — and harmless because the endpoint only counts what it is told
// and records a bounded amount of it (csp.go). POST only.
func isCSPReport(r *http.Request) bool {
	return r.URL.Path == cspReportPath && r.Method == http.MethodPost
}

// isPublicShell reports whether the request is for the display-glasses
// document itself (Task 20194), which is served before authentication for the
// same reason /assets/ is: it is a static document carrying no project data,
// and everything it draws comes from the gated /api/glasses/* routes.
//
// The reason it needs the carve-out at all is the failure it produces without
// one. A wearer's link expires or is rotated; the glasses re-open the saved
// URL; authenticateAPIToken rejects the dead credential and writes
// `{"error":"unauthorized"}`. On a device with no keyboard, no console and no
// address bar, that JSON blob *is* the product. Serving the shell lets the
// page say "this link is no longer valid, generate a new one" — and it can
// only say that if it loads.
//
// Narrow on purpose: exactly one path, GET only. An API request is not a shell
// and must keep failing closed.
func isPublicShell(r *http.Request) bool {
	return r.URL.Path == "/glasses" && (r.Method == http.MethodGet || r.Method == http.MethodHead)
}

// authLockoutActive reports whether ip is currently locked out from
// authenticating. As a side effect it refreshes the entry's lastSeen and
// resets the failure counter once an expired lockout window has passed
// (preserving the pre-extraction inline semantics).
func (s *Server) authLockoutActive(ip string) bool { return s.lockoutActive(ip) }

// recordAuthFailure increments ip's auth failure counter and arms the
// lockout once the threshold is crossed.
func (s *Server) recordAuthFailure(ip string) { s.recordLockoutFailure(ip) }

// scimLockoutKey is ip's bucket for SCIM credential failures (Task 20422).
//
// Its own, apart from the dashboard's sign-in bucket, in both directions: the
// identity provider calls from a shared egress address — and behind a proxy
// the hub does not trust, every caller shares the proxy's — so wrong static
// tokens or API tokens from that address must not refuse provisioning, and a
// SCIM client misconfigured beside it must not lock people out of signing in.
func scimLockoutKey(ip string) string { return "scim\x00" + ip }

// scimLockoutActive and recordSCIMFailure are the lockout of SCIM's bucket.
func (s *Server) scimLockoutActive(ip string) bool { return s.lockoutActive(scimLockoutKey(ip)) }
func (s *Server) recordSCIMFailure(ip string)      { s.recordLockoutFailure(scimLockoutKey(ip)) }

// lockoutActive reports whether the bucket key names is locked out.
func (s *Server) lockoutActive(key string) bool {
	now := time.Now()
	s.authMu.Lock()
	defer s.authMu.Unlock()
	entry, ok := s.authFails[key]
	if !ok {
		if len(s.authFails) >= uiAuthFailsMaxEntries {
			s.evictAuthFailsLocked(now)
		}
		entry = &authFailEntry{}
		s.authFails[key] = entry
	}
	entry.lastSeen = now
	if entry.count >= authMaxFailures && now.Before(entry.lockedUntil) {
		return true
	}
	// Reset counter if lockout has expired.
	if entry.count >= authMaxFailures && now.After(entry.lockedUntil) {
		entry.count = 0
	}
	return false
}

// recordLockoutFailure counts a failure in key's bucket and arms its lockout
// once the threshold is crossed. The entry created by lockoutActive may have
// been evicted by a concurrent request between the two critical sections, so
// re-check and recreate rather than deref nil.
func (s *Server) recordLockoutFailure(key string) {
	s.authMu.Lock()
	entry := s.authFails[key]
	if entry == nil {
		entry = &authFailEntry{lastSeen: time.Now()}
		s.authFails[key] = entry
	}
	entry.count++
	if entry.count >= authMaxFailures {
		entry.lockedUntil = time.Now().Add(authLockoutSeconds * time.Second)
	}
	s.authMu.Unlock()
}

// recoverGoroutine logs a panic + stack trace from a long-running goroutine
// instead of letting it crash the entire daemon. Use as the body of a deferred
// call: `defer recoverGoroutine("watchState")`. The caller continues normally
// after recovery — for ticker loops this means the goroutine exits and the
// watcher stops; for per-iteration recovery (the recommended pattern), wrap
// the loop body in an immediately-invoked func and defer recoverGoroutine
// inside it so the loop keeps running after a single bad iteration.
func recoverGoroutine(name string) {
	if r := recover(); r != nil {
		fmt.Fprintf(os.Stderr, "[ui] panic in %s: %v\n%s\n", name, r, debug.Stack())
	}
}

// watchState polls the state file every second and notifies SSE clients on
// change. It returns when ctx is cancelled so Run can shut down cleanly
// instead of leaking a polling goroutine for the lifetime of the process.
func (s *Server) watchState(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		func() {
			defer recoverGoroutine("watchState iteration")
			mod, ok := stateModTime(s.WorkDir)
			if !ok {
				return
			}
			if mod.Equal(s.lastMod) {
				// The file has not moved — but a seeded run's plan lives on
				// the device, and the hub's view of it is the run's own
				// reports (Task 50). So a project with such a run in flight
				// is diffed anyway; a diff that finds nothing changed sends
				// nothing, and nothing else here is republished.
				if s.seededRunInFlight(s.WorkDir) {
					if ps, err := state.LoadLite(s.WorkDir); err == nil {
						s.broadcastStateDiff(s.WorkDir, ps)
					}
				}
				return
			}
			s.lastMod = mod

			ps, err := state.LoadLite(s.WorkDir)
			if err != nil {
				return
			}
			// The overlay goes on a copy, because broadcastStateDiff applies
			// it to its own: a plan merged twice would add the run's tasks
			// twice.
			view := *ps
			s.overlaySeededRun(s.WorkDir, &view)
			data, err := marshalStateForWire(&view)
			if err != nil {
				return
			}
			// SSE consumers still get the full state — they are a fallback
			// path and not the perf-critical one. WebSocket consumers get a
			// state_diff event with only the changed fields (Task 20132).
			s.broadcast(s.WorkDir, string(data))
			s.broadcastStateDiff(s.WorkDir, ps)
			// The journal rows behind the same change, to the same room
			// (Task 20384).
			s.pushHistory(s.WorkDir)
			// And the spec coverage, when the change moved it (Task 20465).
			s.pushCoverage(s.WorkDir, view.Plan)
		}()
	}
}

// broadcast sends workDir's full-state JSON payload to that project's SSE
// clients. WebSocket clients are fanned out via broadcastStateDiff which
// ships only the delta against the cached snapshot (Task 20132).
//
// Scoped for the same reason as broadcastLog: the payload is one project's
// state — goal, task titles, statuses — and both call sites already pair
// this with a per-project broadcastStateDiff on the WebSocket side. The SSE
// mirror used to fan out to every listener regardless of project
// (Task 20189).
//
// Slow consumers do NOT silently drop events: the SSE path uses
// sendSSEOrLag, which queues a resync directive when the per-client buffer
// is full.
func (s *Server) broadcast(workDir, data string) {
	if workDir == "" {
		return
	}
	s.mu.Lock()
	for c := range s.clients {
		if c.workDir != workDir {
			continue
		}
		s.sendSSEOrLag(c, sseEvent{Data: data})
	}
	s.mu.Unlock()
}

// broadcastStateDiff computes the delta between the cached snapshot for
// workDir and curr, then ships only the changed bits as a "state_diff"
// WebSocket event (Task 20132). The cache is always updated to curr so the
// next call diffs against this version.
//
// First broadcast for a project (no cached prev) yields a full-state diff:
// every task lands in tasks_added and every persisted top-level field lands
// in state_changed. Subsequent broadcasts are typically a few hundred bytes
// regardless of project size.
//
// No-op if curr is nil or the diff has no changes. SSE clients are unaffected
// — they still receive the full-state frame via broadcast().
func (s *Server) broadcastStateDiff(workDir string, curr *state.ProjectState) {
	if curr == nil {
		return
	}
	// A seeded run in flight reads as running here, and brings its plan with
	// it, as on /api/state (Tasks 20349, 50). On a copy: callers hand in
	// state they may go on to save, and the overlay describes this hub's view
	// of the run, not the project's record.
	view := *curr
	s.overlaySeededRun(workDir, &view)
	curr = &view
	cache := s.ensureDiffCache()
	prev := cache.swap(workDir, curr)
	diff := computeStateDiff(prev, curr)
	if !diff.HasChanges {
		return
	}
	raw, err := json.Marshal(diff)
	if err != nil {
		return
	}
	s.broadcastToProject(workDir, wsMessage{Type: "state_diff", Data: raw})
}

// broadcastToProject sends a WebSocket message only to clients connected to
// the given project (identified by its resolved workDir path). Slow clients
// receive a resync directive instead of silent event loss (see sendOrLag).
//
// hubMu is held through the iteration to prevent a concurrent
// `delete(s.hubClients[workDir], hc)` (the WebSocket disconnect cleanup at
// the bottom of handleWS) from triggering Go's "concurrent map iteration
// and map write" runtime panic. sendOrLag is non-blocking (select/default),
// so holding the lock briefly here is safe.
func (s *Server) broadcastToProject(workDir string, msg wsMessage) {
	s.deliverToProject(workDir, msg)
	// Relayed to other hub members' clients only when it describes something
	// only this member knows (Task 20354); see relayedWSTypes.
	if relayedWSTypes[msg.Type] {
		s.publishWS(workDir, msg, "")
	}
}

// deliverToProject is broadcastToProject without the relay: this member's
// clients of workDir only. The bus delivers peers' messages through it.
func (s *Server) deliverToProject(workDir string, msg wsMessage) {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()
	for hc := range s.hubClients[workDir] {
		s.sendOrLag(hc, msg)
	}
}

// deliverToAll sends msg to every WebSocket client of this member — on a hub
// with customers, to each as far as the customer boundary lets it hear of what
// msg names (Task 20522, customerMessageFor).
func (s *Server) deliverToAll(msg wsMessage) {
	if s.customersExist() {
		s.deliverToAllWithinBoundary(msg)
		return
	}
	s.hubMu.Lock()
	defer s.hubMu.Unlock()
	for _, clients := range s.hubClients {
		for hc := range clients {
			s.sendOrLag(hc, msg)
		}
	}
}

// broadcastToAll sends msg to every WebSocket client on every hub member. For
// the hub-global envelopes (executor, secret and audit changes), whose
// payloads carry an event verb and an id and nothing a viewer may not see.
func (s *Server) broadcastToAll(msg wsMessage) {
	s.deliverToAll(msg)
	s.publishWS("", msg, "")
}

// deliverSSE sends ev to this member's SSE clients of workDir.
func (s *Server) deliverSSE(workDir string, ev sseEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.clients {
		if c.workDir != workDir {
			continue
		}
		s.sendSSEOrLag(c, ev)
	}
}

// presenceUsers returns a snapshot of all users connected to a project: this
// member's own clients plus those other hub members reported (Task 20354).
func (s *Server) presenceUsers(workDir string) []presenceUser {
	users := s.localPresenceUsers(workDir)
	return append(users, s.remotePresenceUsers(workDir)...)
}

// localPresenceUsers is presenceUsers for this member's clients only — what
// it tells its peers.
func (s *Server) localPresenceUsers(workDir string) []presenceUser {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()
	clients := s.hubClients[workDir]
	users := make([]presenceUser, 0, len(clients))
	for hc := range clients {
		users = append(users, presenceUser{ID: hc.id, Name: hc.name, Color: hc.color})
	}
	return users
}

// broadcastPresence sends the current presence list to all clients in a
// project, and tells the other hub members who is here.
func (s *Server) broadcastPresence(workDir string) {
	s.deliverPresence(workDir)
	s.publishPresence(workDir)
}

// deliverPresence sends the merged presence list to this member's clients.
func (s *Server) deliverPresence(workDir string) {
	users := s.presenceUsers(workDir)
	raw, _ := json.Marshal(map[string]interface{}{"users": users})
	msg := wsMessage{Type: "presence", Data: raw}
	if workDir != hubRoomGlobal {
		s.deliverToProject(workDir, msg)
		return
	}
	// The projects page's room. Who is on it is hub-wide knowledge, so a
	// socket that reads projects only where they were shared with it is not
	// told (Task 20366).
	s.hubMu.Lock()
	defer s.hubMu.Unlock()
	for hc := range s.hubClients[workDir] {
		if !hc.limited {
			s.sendOrLag(hc, msg)
		}
	}
}

// checkAndRecordEdit records that clientID edited the given fields of taskID in
// workDir. Returns true if a conflict is detected (same field edited by a
// different client within the last conflictWindow).
//
// On every call the tracker sweeps stale entries across all workDirs (not just
// the current one) — projects that stop being edited never trigger their own
// sweep, so without a global pass their entries would persist for the daemon's
// lifetime. Combined with the conflictWindow cutoff the tracker stays bounded
// by current editing activity rather than session lifetime.
func (s *Server) checkAndRecordEdit(workDir, clientID string, taskID int, fields []string) bool {
	conflict := s.checkAndRecordEditLocal(workDir, clientID, taskID, fields)
	// The other hub members record it too, so an edit of the same field that
	// reaches one of them inside the window is flagged there (Task 20354).
	s.publishEdit(workDir, clientID, taskID, fields)
	return conflict
}

// recordRemoteEdit records an edit another hub member saw. It only records:
// the member that received the edit already decided whether it conflicted.
func (s *Server) recordRemoteEdit(workDir, clientID string, taskID int, fields []string, at time.Time) {
	if at.IsZero() || time.Since(at) >= conflictWindow {
		return
	}
	s.conflictMu.Lock()
	defer s.conflictMu.Unlock()
	if s.conflictTracker == nil {
		s.conflictTracker = make(map[string]map[string]*conflictEntry)
	}
	inner := s.conflictTracker[workDir]
	if inner == nil {
		inner = make(map[string]*conflictEntry)
		s.conflictTracker[workDir] = inner
	}
	for _, field := range fields {
		if len(inner) >= maxConflictEntriesPerWorkDir {
			break
		}
		inner[fmt.Sprintf("%d:%s", taskID, field)] = &conflictEntry{clientID: clientID, editedAt: at}
	}
}

func (s *Server) checkAndRecordEditLocal(workDir, clientID string, taskID int, fields []string) bool {
	now := time.Now()
	s.conflictMu.Lock()
	defer s.conflictMu.Unlock()

	for wd, m := range s.conflictTracker {
		for k, e := range m {
			if now.Sub(e.editedAt) >= conflictWindow {
				delete(m, k)
			}
		}
		if len(m) == 0 && wd != workDir {
			delete(s.conflictTracker, wd)
		}
	}

	inner := s.conflictTracker[workDir]
	if inner == nil {
		inner = make(map[string]*conflictEntry)
		s.conflictTracker[workDir] = inner
	}
	conflict := false
	for _, field := range fields {
		key := fmt.Sprintf("%d:%s", taskID, field)
		if prev, ok := inner[key]; ok {
			if prev.clientID != clientID && now.Sub(prev.editedAt) < conflictWindow {
				conflict = true
			}
		}
		inner[key] = &conflictEntry{clientID: clientID, editedAt: now}
	}

	for len(inner) > maxConflictEntriesPerWorkDir {
		for k := range inner {
			delete(inner, k)
			if len(inner) <= maxConflictEntriesPerWorkDir {
				break
			}
		}
	}
	return conflict
}

// presenceNames is a list of fun display names for anonymous users.
var presenceNames = []string{
	"Swift Panda", "Bold Fox", "Keen Owl", "Calm Deer", "Brave Wolf",
	"Quick Lynx", "Sharp Hawk", "Witty Otter", "Sage Raven", "Bright Ibis",
	"Cool Moose", "Deft Crane", "Eager Bison", "Fable Lynx", "Glad Ferret",
}

// presenceColors are the accent colors assigned to users (cycling).
var presenceColors = []string{
	"#58a6ff", "#3fb950", "#bc8cff", "#39c5cf", "#f85149",
	"#d29922", "#e3b341", "#ff7b72", "#79c0ff", "#56d364",
}

// broadcastRunState pushes the current run state for workDir to all WebSocket
// clients connected to that project. The event is only emitted when the
// running flag actually changes — repeat broadcasts of the same state are
// suppressed so reconnect storms don't redundantly toggle button visibility.
// If force is true the current value is sent regardless of cached state (used
// for the initial WS handshake so a freshly connected client gets a baseline).
//
// SSE clients (used as a WebSocket fallback when proxies strip Upgrade) also
// receive a typed "run_state" SSE event so polling is eliminated on that
// path too.
func (s *Server) broadcastRunState(workDir string, running, force bool) {
	s.deliverRunState(workDir, running, force)
}

// deliverRunState is broadcastRunState's body. It never relays: a run's state
// is published to other hub members by the member that owns the run, at the
// moment it starts or settles (publishRunState), and nowhere else — a member
// that merely *observes* a run it does not own must not tell the others it
// stopped just because its own process table cannot see it.
func (s *Server) deliverRunState(workDir string, running, force bool) {
	s.runStateMu.Lock()
	prev, ok := s.runStates[workDir]
	if !force && ok && prev == running {
		s.runStateMu.Unlock()
		return
	}
	if s.runStates == nil {
		// New() allocates this, but recovery runs on a background goroutine
		// behind a recover(), so a Server that skipped New() would turn a
		// nil-map panic into a silently skipped repair rather than a crash.
		s.runStates = make(map[string]bool)
	}
	s.runStates[workDir] = running
	s.runStateMu.Unlock()

	raw, err := json.Marshal(map[string]interface{}{"running": running})
	if err != nil {
		return
	}
	s.deliverToProject(workDir, wsMessage{Type: "run_state", Data: raw})

	// Mirror to this project's SSE clients (fallback path) — matching the
	// scoping the WebSocket line above already applies (Task 20189).
	s.deliverSSE(workDir, sseEvent{Event: "run_state", Data: string(raw)})
}

// broadcastLog ships one chunk of workDir's live harness output to that
// project's subscribers — WebSocket and SSE — and records it for replay.
//
// Every fan-out here is per-project. Live output is raw stdout from an AI
// harness working inside someone's repository, so a chunk reaching a client
// that did not subscribe to workDir is an active disclosure, not a cosmetic
// bug: on a multi-tenant hub the other subscriber may be another identity
// entirely. broadcastToProject is the primitive that gets this right;
// pre-fix this function walked all of s.hubClients and all of s.clients
// instead, so one project's output landed on every open dashboard
// (Task 20189).
func (s *Server) broadcastLog(workDir, chunk string) {
	// No project, no delivery. An unresolved workDir used to mean "send it
	// everywhere"; it now means the chunk is dropped, which is the safe
	// direction to fail.
	if workDir == "" {
		return
	}
	s.deliverLog(workDir, chunk)
	// And to the dashboards attached to other hub members (Task 20354),
	// batched: see logBatcher.
	s.publishLog(workDir, chunk)
}

// deliverLog is broadcastLog for this member's clients only. Peers' output
// arrives through it, so it lands in this member's replay buffer too and a
// dashboard that connects here mid-run gets the backlog.
func (s *Server) deliverLog(workDir, chunk string) {
	if workDir == "" {
		return
	}
	s.liveLogAppend(workDir, chunk)

	data, err := json.Marshal(map[string]string{"chunk": chunk})
	if err != nil {
		return
	}
	s.deliverSSE(workDir, sseEvent{Event: "log", Data: string(data)})
	s.deliverToProject(workDir, wsMessage{Type: "step_output", Data: json.RawMessage(data)})
}

// ── helpers ──────────────────────────────────────────────────────────────────

func jsonOK(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func requirePOST(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// Maximum sizes for JSON request bodies. These bound peak memory per request
// so a malicious or buggy client cannot OOM the long-running daemon by
// streaming an enormous payload (or holding a slow-trickle connection open).
//
// The default (10 MiB) is generous enough for chat transcripts and bulk
// task edits while sitting well below typical container memory limits.
// Operators can override per-project via config.UIConfig.MaxRequestBodyBytes.
const (
	// maxJSONBodyBytes is the default cap for every POST/PUT/PATCH handler.
	// Mirrors config.MaxRequestBodyBytesDefault so the constant is usable
	// from contexts that haven't loaded config yet (tests, embedded calls).
	maxJSONBodyBytes int64 = 10 << 20 // 10 MiB
	// maxChatJSONBodyBytes is retained as an alias for callers that
	// historically used a larger cap; with the default bumped to 10 MiB
	// it now matches maxJSONBodyBytes.
	maxChatJSONBodyBytes int64 = 10 << 20 // 10 MiB
)

// effectiveMaxBodyBytes returns the configured request-body cap for this
// server, falling back to maxJSONBodyBytes when MaxRequestBodyBytes is unset
// or non-positive.
func (s *Server) effectiveMaxBodyBytes() int64 {
	if s != nil && s.MaxRequestBodyBytes > 0 {
		return s.MaxRequestBodyBytes
	}
	return maxJSONBodyBytes
}

// decodeJSON reads a required JSON request body of at most maxJSONBodyBytes
// into dst — the way every handler in this package reads one (Task 20394;
// pkg/jsonbody). Anything but Content-Type: application/json is refused with
// 415, so a form or a no-cors fetch on another origin cannot deliver a body
// here. On false the response has been written.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	return jsonbody.Decode(w, r, dst, jsonbody.Options{Limit: maxJSONBodyBytes})
}

// decodeOptionalJSON is decodeJSON for a body the handler can do without: an
// empty one leaves dst as it was, the handler's defaults.
func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	return jsonbody.Decode(w, r, dst, jsonbody.Options{Limit: maxJSONBodyBytes, Optional: true})
}

// ── handlers ─────────────────────────────────────────────────────────────────

// clientErrorMaxField is the per-field byte cap applied to JSON sent to
// /api/client-error. The server-side cap is enforced in addition to the
// outer effectiveMaxBodyBytes() limit so a single oversize stack trace
// can never blow up a log line. Picked at 8 KiB: comfortably larger than
// any browser stack trace observed in practice while still small enough
// that 100 errors/sec stays well below daily-log budgets.
const clientErrorMaxField = 8 * 1024

// truncate returns s clipped to at most max bytes, appending an ellipsis
// marker when truncation occurred so log readers know the line is partial.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

// handleClientError accepts a JSON-encoded JavaScript error report from the
// dashboard's window.onerror / unhandledrejection handlers and forwards it
// to the structured logger. The wire body is:
//
//	{ "message": "...", "stack": "...", "url": "...", "userAgent": "...",
//	  "tab": "tasks", "kind": "error" | "unhandledrejection",
//	  "line": 123, "col": 45 }
//
// Every string field is byte-clipped to clientErrorMaxField so a runaway
// stack trace cannot inflate a single log line. The handler always responds
// with 204 No Content on success: the client never reads the body, and a
// short response keeps overhead low under burst-error conditions.
func (s *Server) handleClientError(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	var req struct {
		Message   string `json:"message"`
		Stack     string `json:"stack"`
		URL       string `json:"url"`
		UserAgent string `json:"userAgent"`
		Tab       string `json:"tab"`
		Kind      string `json:"kind"`
		Line      int    `json:"line"`
		Col       int    `json:"col"`
	}
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: s.effectiveMaxBodyBytes()}) {
		return
	}
	kind := req.Kind
	if kind == "" {
		kind = "error"
	}
	data := map[string]interface{}{
		"kind":       kind,
		"client_url": truncate(req.URL, clientErrorMaxField),
		"user_agent": truncate(req.UserAgent, clientErrorMaxField),
		"tab":        truncate(req.Tab, 64),
		"client_ip":  s.clientIP(r),
		"stack":      truncate(req.Stack, clientErrorMaxField),
	}
	if req.Line > 0 {
		data["line"] = req.Line
	}
	if req.Col > 0 {
		data["col"] = req.Col
	}
	msg := truncate(req.Message, clientErrorMaxField)
	if msg == "" {
		msg = "(no message)"
	}
	s.log().WithContext(r.Context()).Error("client_error", 0, msg, data)
	w.WriteHeader(http.StatusNoContent)
}

// marshalStateForWire serialises a ProjectState for the browser without the
// large Steps[] array (Task 20125). The UI only ever reads steps.length
// from the wire — actual rows come from the paginated /api/steps and
// /api/event-history endpoints. Shipping the slice in /api/state and in
// every task_update / task_mutation / task_added / task_deleted broadcast
// was wasting ~1.7 MiB per request on a 5k-step project (83% of payload)
// and dominating perceived UI latency. We replace the array with a new
// top-level "steps_count" field; the frontend prefers it when present and
// falls back to (s.steps||[]).length for older clients.
//
// The caller's ProjectState is never mutated: we copy the struct (cheap,
// ~200 bytes), nil out Steps on the copy, marshal, then splice
// "steps_count":N before the closing brace.
func marshalStateForWire(ps *state.ProjectState) ([]byte, error) {
	if ps == nil {
		return []byte("null"), nil
	}
	// Prefer the explicit StepCount field — set by state.LoadLite where
	// Steps is nil — and fall back to len(Steps) for full loads. Without
	// this, lite-loaded states would always report steps_count:0 on the
	// wire even when the underlying project has thousands of steps.
	stepsCount := len(ps.Steps)
	if stepsCount == 0 && ps.StepCount > 0 {
		stepsCount = ps.StepCount
	}
	clone := *ps
	clone.Steps = nil
	raw, err := json.Marshal(&clone)
	if err != nil {
		return nil, err
	}
	if len(raw) >= 2 && raw[0] == '{' && raw[len(raw)-1] == '}' {
		sep := ","
		if len(raw) == 2 {
			sep = ""
		}
		// Always surface the per-project step timeout on the wire (Task 20147).
		// step_timeout lives in config.yaml, not ProjectState, so before this
		// it was present only in the /api/state HTTP response. Every WebSocket
		// task_update ships a full state via this function and the frontend's
		// `render(data)` replaces appState wholesale — so the first task_update
		// after a run started dropped step_timeout and the Active Options panel
		// snapped back to its "10m" placeholder, looking like the value had
		// been reset. Injecting it here keeps the value stable across both the
		// full-state and the diff (which merges, never clears) code paths.
		// "" (unset) is normalised to "0" (disabled) so the default reads as
		// "off" rather than the misleading "10m".
		stepTimeout := "0"
		if ps.WorkDir != "" {
			if cfg, err := config.Load(ps.WorkDir); err == nil && cfg.StepTimeout != "" {
				stepTimeout = cfg.StepTimeout
			}
		}
		injected := fmt.Sprintf(`%s"steps_count":%d,"step_timeout":%q}`, sep, stepsCount, stepTimeout)
		return append(raw[:len(raw)-1:len(raw)-1], injected...), nil
	}
	return raw, nil
}

// handleDashboard serves the single-page HTML shell. The markup is assembled
// once from assets/index.html with the content-hashed URLs of the CSS and JS
// substituted in; see static.go. It is served no-cache with an ETag, so a
// returning client revalidates in one conditional request and re-downloads the
// scripts only when a deploy changed their hash.
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	writeAsset(w, r, loadAssets().page)
}

// handleState returns the current project state as JSON.
func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	// LoadLite skips reading per-step rows since marshalStateForWire
	// throws them away anyway — saves ~1.5 MiB of allocation per request
	// on a 5k-step project (Task 20125).
	ps, err := state.LoadLite(workDir)
	if err != nil {
		// "No project here" is a 404 and genuinely unremarkable. Anything else
		// is the project failing to load, and reporting that as "no cloop
		// project found" sent an operator looking for a missing directory
		// while 18 present ones were being refused by a schema guard
		// (Task 20254). A fault is a 500 and says what it was.
		if errors.Is(err, statedb.ErrProjectNotFound) {
			jsonErr(w, "no cloop project found", http.StatusNotFound)
			return
		}
		s.log().WithContext(r.Context()).Error("state_load_failed", 0, err.Error(),
			map[string]interface{}{"project": workDir})
		jsonErr(w, "project state could not be loaded: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// Enrich from config.
	cfg, cfgErr := config.Load(workDir)
	if cfgErr == nil {
		if ps.Model == "" {
			ps.Model = cfg.ModelFor(ps.Provider)
			if ps.Model == "" && ps.Provider == "claudecode" {
				ps.Model = "claude-sonnet-4-6"
			}
		}
	}

	s.overlaySeededRun(workDir, ps)

	// Marshal without the multi-MiB Steps slice (Task 20125). The browser
	// reads only steps_count here; the paginated /api/steps and
	// /api/event-history endpoints supply the actual rows.
	// step_timeout is injected by marshalStateForWire (Task 20147) so it is
	// present consistently on both the HTTP /api/state response and every
	// WebSocket full-state broadcast.
	raw, err := marshalStateForWire(ps)
	if err != nil {
		jsonErr(w, "encode failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

// handleSteps returns a paginated slice of step history, latest first.
//
// GET /api/steps?offset=0&limit=50 → {steps: [...], total: N, offset: O, limit: L}
//
// Used by the Web UI step-history panel for lazy loading. Without pagination,
// projects with thousands of steps make /api/state payloads multi-megabyte and
// freeze the renderer. Steps are returned in reverse-chronological order
// (latest first) to match the panel's display order.
func (s *Server) handleSteps(w http.ResponseWriter, r *http.Request) {
	const (
		defaultLimit = 50
		maxLimit     = 500
	)
	ps, err := state.Load(s.resolveWorkDir(r))
	if err != nil {
		jsonErr(w, "no cloop project found", http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	offset := 0
	if v := q.Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	limit := defaultLimit
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	total := len(ps.Steps)
	// Latest first: serve from the tail of ps.Steps backwards.
	end := total - offset
	if end < 0 {
		end = 0
	}
	start := end - limit
	if start < 0 {
		start = 0
	}
	out := make([]state.StepResult, 0, end-start)
	for i := end - 1; i >= start; i-- {
		out = append(out, ps.Steps[i])
	}
	jsonOK(w, map[string]interface{}{
		"steps":  out,
		"total":  total,
		"offset": offset,
		"limit":  limit,
	})
}

// handleGetTasks returns tasks filtered by query params: q, status (csv), tags (csv), assignee, priority (1-4).
// GET /api/tasks?q=text&status=pending,in_progress&tags=backend&assignee=alice&priority=1
func (s *Server) handleGetTasks(w http.ResponseWriter, r *http.Request) {
	ps, err := s.loadStateView(s.resolveWorkDir(r))
	if err != nil || ps.Plan == nil {
		jsonOK(w, map[string]interface{}{"tasks": []*pm.Task{}, "total": 0})
		return
	}

	q := strings.ToLower(boundedQueryString(r.URL.Query().Get("q"), maxQueryStringLen))
	assignee := boundedQueryString(r.URL.Query().Get("assignee"), maxQueryStringLen)
	priority := parsePriorityFilter(r.URL.Query().Get("priority"))
	// "What did this executor run here" (Task 20244). Bounded like every other
	// free-text filter. An id that matches nothing yields an empty list rather
	// than an error, so the fleet panel can link to it without first checking
	// whether the executor ever ran anything in this project.
	executorID := boundedQueryString(r.URL.Query().Get("executor_id"), maxQueryStringLen)

	statusSet := map[string]bool{}
	for _, sv := range parseCSVList(r.URL.Query().Get("status"), maxCSVItems, maxCSVItemLen) {
		statusSet[sv] = true
	}
	tagSet := map[string]bool{}
	for _, tv := range parseCSVList(r.URL.Query().Get("tags"), maxCSVItems, maxCSVItemLen) {
		tagSet[tv] = true
	}

	out := make([]*pm.Task, 0, len(ps.Plan.Tasks))
	for _, t := range ps.Plan.Tasks {
		if q != "" {
			if !strings.Contains(strings.ToLower(t.Title), q) && !strings.Contains(strings.ToLower(t.Description), q) {
				continue
			}
		}
		if len(statusSet) > 0 {
			st := string(t.Status)
			if st == "" {
				st = "pending"
			}
			if !statusSet[st] {
				continue
			}
		}
		if len(tagSet) > 0 {
			found := false
			for _, tag := range t.Tags {
				if tagSet[tag] {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if assignee != "" && t.Assignee != assignee {
			continue
		}
		if priority > 0 && t.Priority != priority {
			continue
		}
		if executorID != "" && t.ExecutorID != executorID {
			continue
		}
		out = append(out, t)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	jsonOK(w, map[string]interface{}{"tasks": out, "total": len(ps.Plan.Tasks)})
}

// handleEvents is an SSE endpoint that streams state updates to the browser.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "SSE not supported", http.StatusInternalServerError)
		return
	}
	cred := s.streamCredentialFor(r)
	if s.streamUnauthenticated(cred) {
		refuseUnauthenticatedStream(w)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	streamWorkDir, projectScoped := s.resolveStreamScope(r)
	c := &sseClient{
		ch:      make(chan sseEvent, sseClientBufferSize),
		resync:  make(chan struct{}, 1),
		user:    s.recipientIdentity(r),
		token:   tokenFromRequest(r),
		workDir: streamWorkDir,
		cred:    cred,
		kick:    make(chan streamEnd, 1),
	}
	// As a socket does (handleWS): a page that may read the Hub health report
	// reads its summary as the stream opens (Task 20446).
	c.healthTold.Store(s.hubHealthMayRead(cred))
	c.billingTold.Store(s.billingToldAtOpen(cred))
	if s.streamJoinHook != nil {
		s.streamJoinHook(c.workDir)
	}
	s.mu.Lock()
	s.clients[c] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.clients, c)
		s.mu.Unlock()
		s.dropHistoryFeedIfIdle(c.workDir)
	}()
	// As on the WebSocket path: a revocation between the gate and now was
	// evicted before this stream was registered to be found (Task 20366).
	if projectScoped && s.streamWithdrawn(c.user, c.token, c.workDir) {
		return
	}
	// The same for the credential (Task 20398): a session or token that
	// ended after it was read above was re-checked across streams this one
	// was not yet among.
	if end, gone := s.credentialEnded(c.cred); gone {
		endSSE(w, flusher, end)
		return
	}

	// The connect burst, under the same rule as the WebSocket path: a
	// ?scope=global stream is not subscribed to a project and is primed with
	// none of its data (Task 20197).
	if projectScoped {
		// Send current state immediately on connect. Lite-load: the SSE frame
		// passes through marshalStateForWire which drops Steps anyway, so
		// reading the per-step rows here is wasted work (Task 20125).
		//
		// c.workDir, not s.WorkDir (Task 20197): this frame was reading the
		// *primary* project regardless of the ?project_idx the stream asked
		// for, so on the SSE fallback path every client's opening frame was
		// another project's full state — not a race, every time. It is the
		// same mistake the replay below was fixed for in Task 20189, one line
		// apart.
		if ps, err := state.LoadLite(c.workDir); err == nil {
			s.overlaySeededRun(c.workDir, ps)
			if data, err := marshalStateForWire(ps); err == nil {
				if werr := writeSSE(w, flusher, "data: %s\n\n", data); werr != nil {
					return
				}
			}
		} else if !errors.Is(err, statedb.ErrProjectNotFound) {
			// As on the WebSocket path (Task 51): a stream that opens without
			// its baseline is a hole the client has to fill over HTTP, and
			// silence about it cost an operator a long search. A directory
			// that is not a project is an absence, not a fault, and stays
			// quiet.
			s.log().WithContext(r.Context()).Warn(logger.EventStep, 0,
				"stream: opened without its project's state; the client will read it over HTTP",
				map[string]interface{}{"project": c.workDir, "error": err.Error()})
		}

		// The Event History sync point, as on the WebSocket path (Task 20384).
		if raw, ok := s.historySyncPoint(c.workDir); ok {
			if werr := writeSSE(w, flusher, "event: history_append\ndata: %s\n\n", raw); werr != nil {
				return
			}
		}

		// Replay this stream's own project, never "the" buffer: c.workDir was
		// resolved at connect time above, and a client that subscribed to a
		// project with no output must get an empty replay rather than whatever
		// ran most recently (Task 20189).
		if lines := s.liveLogReplay(c.workDir); len(lines) > 0 {
			if d, err := json.Marshal(map[string]string{"chunk": strings.Join(lines, "")}); err == nil {
				if werr := writeSSE(w, flusher, "event: log\ndata: %s\n\n", d); werr != nil {
					return
				}
			}
		}
	}

	ctx := r.Context()
	keepalive := time.NewTicker(sseKeepaliveInterval())
	defer keepalive.Stop()
	for {
		// A withdrawn stream ends before anything still queued is written.
		select {
		case end := <-c.kick:
			endSSE(w, flusher, end)
			return
		default:
		}
		// Resync takes priority — drain stale events and emit a single
		// "resync" SSE directive so the client knows to refetch /api/state.
		select {
		case <-c.resync:
			drainSSE(c.ch)
			if werr := writeSSE(w, flusher, "event: resync\ndata: {\"reason\":\"lagged\"}\n\n"); werr != nil {
				return
			}
			continue
		default:
		}
		select {
		case <-ctx.Done():
			return
		case end := <-c.kick:
			endSSE(w, flusher, end)
			return
		case <-c.resync:
			drainSSE(c.ch)
			if werr := writeSSE(w, flusher, "event: resync\ndata: {\"reason\":\"lagged\"}\n\n"); werr != nil {
				return
			}
		case <-keepalive.C:
			// The credential this stream was opened with, asked again
			// without counting as use (Task 20398). The fallback for a
			// revocation nobody announced; an announced one has usually
			// closed the stream already.
			if end, gone := s.credentialEnded(c.cred); gone {
				s.logCredentialEnded("SSE stream", c.cred, end)
				endSSE(w, flusher, end)
				return
			}
			// The SSE half of the runtime-deny teardown (Task 20248). This
			// is the transport a browser falls back to when the WebSocket
			// upgrade fails, so leaving it unchecked would mean a demoted
			// account keeps its live stream by the ordinary accident of
			// being behind a proxy that breaks upgrades.
			if b := s.connectionDenied(c.user, c.token, c.workDir); b != nil {
				s.logConnectionDenied("SSE", b)
				return
			}
			// SSE comment frame — ignored by EventSource clients but
			// forces a TCP write so a dead peer is detected within
			// sseKeepaliveInterval+sseWriteTimeout (instead of the
			// multi-hour kernel TCP keepalive).
			if werr := writeSSE(w, flusher, ": keepalive\n\n"); werr != nil {
				return
			}
		case ev := <-c.ch:
			var werr error
			if ev.Event != "" {
				werr = writeSSE(w, flusher, "event: %s\ndata: %s\n\n", ev.Event, ev.Data)
			} else {
				werr = writeSSE(w, flusher, "data: %s\n\n", ev.Data)
			}
			if werr != nil {
				return
			}
		}
	}
}

// drainSSE empties any buffered sseEvents from ch without blocking. Used
// when emitting a resync directive: stale events are superseded.
func drainSSE(ch chan sseEvent) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

// effectiveMaxWebSocketConns returns the active total cap, substituting
// config.WebSocketConnsDefault when Server.MaxWebSocketConns is unset.
func (s *Server) effectiveMaxWebSocketConns() int {
	if s.MaxWebSocketConns <= 0 {
		return config.WebSocketConnsDefault
	}
	return s.MaxWebSocketConns
}

// effectiveMaxWebSocketConnsPerIP returns the active per-IP cap.
func (s *Server) effectiveMaxWebSocketConnsPerIP() int {
	if s.MaxWebSocketConnsPerIP <= 0 {
		return config.WebSocketConnsPerIPDefault
	}
	return s.MaxWebSocketConnsPerIP
}

// admitWebSocket atomically reserves a WebSocket connection slot for ip.
// On success returns (true, "") — the caller MUST call releaseWebSocket(ip)
// once the connection is closed (use defer). On rejection returns (false,
// reason) and the caller should respond with HTTP 429 + Retry-After before
// calling websocket.Accept (rejecting after Accept would leave the client
// thinking the upgrade succeeded).
//
// The reservation is fully transactional: if either cap would be breached,
// neither counter is incremented.
func (s *Server) admitWebSocket(ip string) (bool, string) {
	totalCap := s.effectiveMaxWebSocketConns()
	perIPCap := s.effectiveMaxWebSocketConnsPerIP()
	s.wsConnMu.Lock()
	defer s.wsConnMu.Unlock()
	if s.wsConnTotal >= totalCap {
		return false, "total websocket connection limit reached"
	}
	if ip != "" && s.wsConnPerIP[ip] >= perIPCap {
		return false, "per-IP websocket connection limit reached"
	}
	s.wsConnTotal++
	if ip != "" {
		s.wsConnPerIP[ip]++
	}
	return true, ""
}

// releaseWebSocket reverses a prior admitWebSocket(ip). Must be called
// exactly once per successful admit. Removes the per-IP map entry when
// its counter reaches zero so the map size is bounded by the number of
// currently-connected IPs rather than the lifetime distinct-IP set.
func (s *Server) releaseWebSocket(ip string) {
	s.wsConnMu.Lock()
	defer s.wsConnMu.Unlock()
	if s.wsConnTotal > 0 {
		s.wsConnTotal--
	}
	if ip == "" {
		return
	}
	if n, ok := s.wsConnPerIP[ip]; ok {
		if n <= 1 {
			delete(s.wsConnPerIP, ip)
		} else {
			s.wsConnPerIP[ip] = n - 1
		}
	}
}

// wsRetryAfterSeconds is the Retry-After hint returned alongside an HTTP 429
// when the WebSocket admission caps are breached. Five seconds is short
// enough that a closing peer's slot becomes available within typical reload
// latency, but long enough to discourage tight reconnect loops from a
// misconfigured client. Declared as var so tests may shrink it.
var wsRetryAfterSeconds = 5

// handleWS upgrades the connection to a WebSocket and streams typed JSON
// messages to the client. It also manages per-project presence tracking.
// Clients that cannot upgrade (e.g., proxies that strip the Upgrade header)
// should fall back to the /api/events SSE endpoint.
//
// Connection caps (Task 20090): the upgrade is rejected with HTTP 429 and a
// Retry-After header when either MaxWebSocketConns (total) or
// MaxWebSocketConnsPerIP would be exceeded. Defaults: 256 total, 8 per IP.
// Configure via Config.UI.MaxWebSocketConns / MaxWebSocketConnsPerIP.
func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if ok, reason := s.admitWebSocket(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(wsRetryAfterSeconds))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": reason})
		return
	}
	// Reverse the admission once the handler exits, regardless of which
	// path tears the connection down. Wrapped in a closure so the func
	// captures the same ip used for admission even if r mutates.
	defer s.releaseWebSocket(ip)

	// Origin enforcement: we do our own check (InsecureSkipVerify tells the
	// websocket lib to skip its OriginPatterns matching) so the hub's own
	// origin is judged the way the forgery guard judges it — the scheme and
	// host the browser addressed, as a trusted proxy reports them, plus the
	// configured ones — and matched exactly, scheme and port included (Task
	// 20394). No Origin header (CLI/tests) is admitted; every other origin,
	// another port of localhost included, is refused: cross-site WebSocket
	// hijacking.
	if !s.wsOriginAllowed(r) {
		s.refuseUpgrade(w, r)
		return
	}
	// Which credential opened this socket, recorded now so that every later
	// re-check asks about it and nothing else (Task 20398).
	cred := s.streamCredentialFor(r)
	if s.streamUnauthenticated(cred) {
		refuseUnauthenticatedStream(w)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // origin already validated by wsOriginAllowed
		// The connect burst carries a full state snapshot — 731 KB for the
		// hub's own project — and CompressionMode's zero value is
		// CompressionDisabled, so every byte of it went out raw on every
		// project switch. permessage-deflate takes that frame to ~230 KB
		// (Task 20280).
		//
		// ContextTakeover rather than NoContextTakeover: the sliding window is
		// retained between messages, which is what makes the steady-state
		// state_diff frames nearly free — they repeat the field names of the
		// snapshot that preceded them. The cost is 32 KB of window per
		// connection, bounded by the existing per-IP and total connection
		// caps (Task 20090).
		CompressionMode: websocket.CompressionContextTakeover,
	})
	if err != nil {
		return
	}
	defer conn.CloseNow() //nolint:errcheck

	// Use a cancellable derivative of the request context so the drain
	// goroutine can wake the writer loop on read error or rate-limit
	// violation. Without this, conn.Close() inside the drain only tears
	// down the underlying TCP conn — the writer loop stays blocked on
	// select{} until something tries to write or the request itself ends,
	// leaving the hubClient registered for an extra watcher tick or two.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	workDir, projectScoped := s.resolveStreamScope(r)
	user := s.recipientIdentity(r)
	// A projects-page socket whose identity reads projects only where they
	// were shared with it (Task 20366); decided before hubMu is taken, since
	// the answer can read the role and membership tables.
	limited := !projectScoped && s.oidcEnabled() &&
		!s.grantFor(r).decide(authz.GlobalScope).Allows(authz.PermProjectRead)
	// Whether its identity may read the Hub health report (Task 20446):
	// then its page reads the summary itself as the socket opens, so the
	// socket starts as told, and a demotion before the next report is
	// withdrawn from it too.
	healthReader := s.hubHealthMayRead(cred)
	// Whether the page may show billing figures, which it must be told of
	// when they are withdrawn (Task 20530).
	billingReader := s.billingToldAtOpen(cred)
	if s.streamJoinHook != nil {
		s.streamJoinHook(workDir)
	}

	// Assign a unique id, color-coded name and accent color to this connection.
	connID := fmt.Sprintf("%x", time.Now().UnixNano())
	s.hubMu.Lock()
	totalClients := 0
	for _, cl := range s.hubClients {
		totalClients += len(cl)
	}
	name := presenceNames[totalClients%len(presenceNames)]
	color := presenceColors[totalClients%len(presenceColors)]
	// With OIDC enabled, present the real signed-in user instead of a random
	// animal name so collaborators see who is actually connected.
	//
	// sessionIdentity, not the `user` above: `user` may be an identity derived
	// from a token minted on someone's behalf, which is right for *filtering*
	// (the connection must see exactly that user's projects) and wrong for
	// *naming*. A delegated credential lives in a URL; letting it announce
	// itself as its owner would turn a leaked link into a way to appear in the
	// presence list as that person.
	if user := s.sessionIdentity(r); user != nil {
		// Truncate, don't drop (Task 20188): boundedQueryString returns ""
		// for oversized input, which is right for a filter but here would
		// discard the fallback assigned just above and broadcast a blank
		// label to every peer.
		if dn := boundedDisplayName(user.DisplayName(), maxPresenceFieldLen); dn != "" {
			name = dn
		}
	}
	// Override with user-supplied name/color from query params if provided.
	// Both fields are echoed to every other connected client via the presence
	// broadcast, so they're capped at maxPresenceFieldLen to prevent a single
	// connector from amplifying a multi-megabyte payload across the hub.
	if qn := boundedQueryString(r.URL.Query().Get("name"), maxPresenceFieldLen); qn != "" {
		name = qn
	}
	if qc := boundedQueryString(r.URL.Query().Get("color"), maxPresenceFieldLen); qc != "" {
		color = qc
	}
	hc := &hubClient{
		ch:      make(chan wsMessage, hubClientBufferSize),
		resync:  make(chan struct{}, 1),
		id:      connID,
		name:    name,
		color:   color,
		conn:    conn,
		user:    user,
		token:   tokenFromRequest(r),
		cred:    cred,
		kick:    make(chan streamEnd, 1),
		limited: limited,
	}
	hc.healthTold.Store(healthReader)
	hc.billingTold.Store(billingReader)
	if s.hubClients[workDir] == nil {
		s.hubClients[workDir] = make(map[*hubClient]struct{})
	}
	s.hubClients[workDir][hc] = struct{}{}
	s.hubMu.Unlock()

	defer func() {
		s.hubMu.Lock()
		delete(s.hubClients[workDir], hc)
		if len(s.hubClients[workDir]) == 0 {
			delete(s.hubClients, workDir)
		}
		s.hubMu.Unlock()
		s.dropHistoryFeedIfIdle(workDir)
		// Broadcast updated presence list after disconnection.
		s.broadcastPresence(workDir)
	}()

	// Authorized at the gate and in the room only now: a revocation that
	// landed in between was evicted before this client could be found there
	// (Task 20366). Asked again, now that the next one will find it.
	if projectScoped && s.streamWithdrawn(user, hc.token, workDir) {
		s.hubMu.Lock()
		delete(s.hubClients[workDir], hc)
		s.hubMu.Unlock()
		closeWithdrawn(ctx, conn, "access to this project was withdrawn")
		return
	}
	// The same for the credential (Task 20398), which a re-check across the
	// rooms has just as easily missed.
	if end, gone := s.credentialEnded(cred); gone {
		s.hubMu.Lock()
		delete(s.hubClients[workDir], hc)
		s.hubMu.Unlock()
		closeCredentialEnded(ctx, conn, end)
		return
	}

	// The connect burst — state snapshot, live-log backlog, run flag, in-flight
	// suggest job — is every per-project frame this stream is primed with. A
	// ?scope=global stream has no project, so it gets none of them; see
	// resolveStreamScope for why sending them was the bug (Task 20197).
	//
	// Presence, below, is deliberately outside this guard: it is scoped to the
	// room rather than to a project, so landing-page clients see each other.
	if projectScoped {
		// Same lite-load reasoning as the SSE initial-state path: the frame is
		// marshalStateForWire'd, so Steps are dropped before going on the wire
		// (Task 20125).
		if ps, err := state.LoadLite(workDir); err == nil {
			s.overlaySeededRun(workDir, ps)
			if raw, err := marshalStateForWire(ps); err == nil {
				if msg, err := json.Marshal(wsMessage{Type: "task_update", Data: raw}); err == nil {
					_ = wsWrite(ctx, conn, msg)
				}
			}
		} else if !errors.Is(err, statedb.ErrProjectNotFound) {
			// Said rather than swallowed (Task 51). This frame is the only
			// full state a stream ever carries; the deltas that follow are
			// merged into it. Withholding it silently left the client with no
			// baseline for them, and the dashboard showing a project built out
			// of whatever had changed since. The client recovers by reading
			// /api/state itself, but an operator looking at why a task list
			// came up short deserves to find this in the log.
			//
			// A directory that is not a cloop project is not that: there is no
			// state to open and the page has nothing to show either way, so it
			// is left as quiet as it has always been — the same distinction
			// handleState draws between a fault and an absence (Task 20254).
			s.log().WithContext(ctx).Warn(logger.EventStep, 0,
				"stream: opened without its project's state; the client will read it over HTTP",
				map[string]interface{}{"project": workDir, "error": err.Error()})
		}

		// Where the Event History pushes this stream will receive begin
		// (Task 20384). A page loaded before the socket opened, or a list
		// that missed pushes while it was down, ends below it, and the client
		// reads the difference once.
		if raw, ok := s.historySyncPoint(workDir); ok {
			if msg, err := json.Marshal(wsMessage{Type: "history_append", Data: raw}); err == nil {
				_ = wsWrite(ctx, conn, msg)
			}
		}

		// Replay the connecting client's own project. workDir was resolved at
		// the top of handleWS and is the same key this client's hub room uses,
		// so a tab opening on project B never receives project A's backlog
		// (Task 20189).
		if lines := s.liveLogReplay(workDir); len(lines) > 0 {
			if d, err := json.Marshal(map[string]string{"chunk": strings.Join(lines, "")}); err == nil {
				if msg, err := json.Marshal(wsMessage{Type: "step_output", Data: d}); err == nil {
					_ = wsWrite(ctx, conn, msg)
				}
			}
		}

		// Send initial run state so the client can position the Run/Stop buttons
		// without polling /api/livelog.
		running := s.liveLogRunningFor(workDir) || multiui.IsCloopRunningInDir(workDir) ||
			s.peerRunExecuting(workDir)
		if raw, err := json.Marshal(map[string]interface{}{"running": running}); err == nil {
			if msg, err := json.Marshal(wsMessage{Type: "run_state", Data: raw}); err == nil {
				_ = wsWrite(ctx, conn, msg)
			}
		}
		// Seed the cache so subsequent watcher ticks don't re-broadcast the
		// same value to all peers when this client connects.
		s.runStateMu.Lock()
		s.runStates[workDir] = running
		s.runStateMu.Unlock()

		// Send initial suggest status if this project has a job in flight or
		// results to display, so the suggestions panel can hydrate without
		// polling /api/suggest/status.
		if raw, ok := s.suggestStatusJSON(workDir); ok {
			if msg, err := json.Marshal(wsMessage{Type: "suggest_status", Data: raw}); err == nil {
				_ = wsWrite(ctx, conn, msg)
			}
		}
	}

	// Send initial presence list to this client, then announce to everyone.
	if users := s.presenceUsers(workDir); len(users) > 0 && !hc.limited {
		if raw, err := json.Marshal(map[string]interface{}{"users": users, "you": connID}); err == nil {
			if msg, err := json.Marshal(wsMessage{Type: "presence", Data: raw}); err == nil {
				_ = wsWrite(ctx, conn, msg)
			}
		}
	}
	// Broadcast to others that a new user joined. Wrapped so a panic in the
	// broadcast path (e.g. a downstream sendOrLag race) cannot tear down the
	// whole UI process — every UI-spawned goroutine must terminate cleanly
	// since they share the parent process with cloop run.
	go func() {
		defer recoverGoroutine("handleWS presence join")
		s.broadcastPresence(workDir)
	}()

	// Drain incoming frames (bidirectional hook for future use). Two
	// defensive bounds protect this goroutine from abuse:
	//   - SetReadLimit(wsReadFrameLimit) caps any single frame, so an
	//     oversized payload can't allocate unbounded memory before being
	//     rejected (the library closes with StatusMessageTooBig on overshoot).
	//   - A 1-second sliding-window message counter caps the *rate* of
	//     inbound frames; a client spamming many tiny frames would otherwise
	//     keep this goroutine hot forever (each Read returns immediately,
	//     the loop never yields). Exceeding the cap closes with
	//     StatusPolicyViolation so the goroutine exits cleanly.
	go func() {
		defer recoverGoroutine("handleWS drain")
		// Cancel the parent ctx on any exit path so the writer loop
		// (blocked on select{}) wakes promptly and the deferred
		// hubClient cleanup runs without waiting for the next watcher
		// tick or write attempt.
		defer cancel()
		conn.SetReadLimit(wsReadFrameLimit)
		var (
			windowStart = time.Now()
			windowCount int
		)
		for {
			_, _, err := conn.Read(ctx)
			if err != nil {
				return
			}
			now := time.Now()
			if now.Sub(windowStart) >= time.Second {
				windowStart = now
				windowCount = 1
				continue
			}
			windowCount++
			if windowCount > wsMaxInboundMsgsPerSecond {
				// Send a polite close frame with a rationale, but
				// don't block this goroutine waiting for the peer's
				// ack — websocket.Conn.Close holds for up to ~10s for the
				// handshake. The deferred conn.CloseNow in handleWS
				// is the unconditional fallback once the writer loop
				// exits via the cancel() above.
				go func() {
					_ = conn.Close(websocket.StatusPolicyViolation, "inbound rate exceeded")
				}()
				return
			}
		}
	}()

	// Pre-marshal the resync directive once.
	resyncBytes, _ := json.Marshal(wsMessage{
		Type: "resync",
		Data: json.RawMessage(`{"reason":"lagged"}`),
	})

	// Server-initiated keepalive ping. Detects dead/unresponsive peers
	// faster than the OS-level TCP keepalive (~2h on Linux). The library's
	// pong dispatch happens via the active drain Read, so it is safe to
	// call Ping here concurrently.
	pingTicker := time.NewTicker(wsPingInterval())
	defer pingTicker.Stop()

	for {
		// A withdrawn socket, or one whose credential ended, closes before
		// anything still queued for it is written (Tasks 20366, 20398).
		select {
		case end := <-hc.kick:
			closeStream(ctx, conn, end)
			return
		default:
		}
		// Resync takes priority: if the broadcaster signaled lag, drain any
		// stale events and emit a single resync directive. The client will
		// re-fetch /api/state to recover; subsequent events flow normally.
		select {
		case <-hc.resync:
			drainWS(hc.ch)
			if err := wsWrite(ctx, conn, resyncBytes); err != nil {
				return
			}
			continue
		default:
		}
		select {
		case <-ctx.Done():
			// Don't call conn.Close here — it blocks for up to ~10s
			// waiting for the peer's close-frame ack, which delays
			// the deferred hubClient cleanup. The deferred
			// conn.CloseNow in handleWS handles teardown without
			// the handshake. (Polite normal-closure semantics matter
			// less here because ctx is only cancelled when the
			// handler is shutting down or the drain detected abuse,
			// in which case the drain has already kicked off the
			// status-coded close frame asynchronously.)
			return
		case end := <-hc.kick:
			closeStream(ctx, conn, end)
			return
		case <-pingTicker.C:
			// The credential this socket was opened with, asked again
			// without counting as use (Task 20398): a session revoked,
			// signed out, expired or idle, or a token revoked or expired,
			// closes it. The fallback for a change nobody announced.
			if end, gone := s.credentialEnded(hc.cred); gone {
				s.logCredentialEnded("WebSocket stream", hc.cred, end)
				closeCredentialEnded(ctx, conn, end)
				return
			}
			// Authorization for this connection was decided once, at
			// upgrade. That is fine for a policy that only changes on
			// redeploy, and not fine for a runtime deny binding, whose
			// entire purpose is to take authority away from an account
			// that is using it right now (Task 20248). Without this, a
			// demoted administrator keeps a live stream of every task
			// update, log line and state diff on the project they are
			// attached to, for as long as they leave the tab open — and
			// containment that leaves the data flowing is not
			// containment.
			//
			// Checked on the ping tick rather than per message: it is the
			// existing periodic hook, and one tick is the same order as
			// the binding TTL, so nothing is gained by paying for it on a
			// burst of a hundred task updates. The SSE fallback carries
			// the same check on its keepalive.
			if b := s.connectionDenied(hc.user, hc.token, workDir); b != nil {
				s.logConnectionDenied("WebSocket", b)
				_ = conn.Close(websocket.StatusPolicyViolation, "authorization withdrawn")
				return
			}
			pctx, pcancel := context.WithTimeout(ctx, wsPingTimeout())
			err := conn.Ping(pctx)
			pcancel()
			if err != nil {
				// Dead/unresponsive peer (no pong inside the
				// timeout, or the peer's TCP path broke). Exit
				// the writer; deferred CloseNow + hubClient
				// cleanup unwind the rest.
				return
			}
		case <-hc.resync:
			drainWS(hc.ch)
			if err := wsWrite(ctx, conn, resyncBytes); err != nil {
				return
			}
		case msg := <-hc.ch:
			data, err := json.Marshal(msg)
			if err != nil {
				continue
			}
			if err := wsWrite(ctx, conn, data); err != nil {
				return
			}
		}
	}
}

// drainWS empties any buffered wsMessages from ch without blocking. Used
// when emitting a resync directive: stale events are superseded.
func drainWS(ch chan wsMessage) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

// handleRun starts `cloop run`. All run options (PM mode, auto-evolve, innovate,
// plan-only, retry-failed, dry-run, parallel, etc.) are persisted in project
// state and toggled via the Active Options badges in the UI; the request body
// is intentionally empty. Provider/model also come from persisted state via
// the Provider stat-card picker.
func (s *Server) handleRun(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	// A project whose executor is an edge agent can only be dispatched by the
	// hub member holding that agent's socket (Task 20354). Before the body is
	// consumed, so the forwarded request carries it.
	if s.routeDispatch(w, r, s.resolveWorkDir(r)) {
		return
	}
	// Body is ignored; all knobs come from persisted state. We still tolerate a
	// JSON body so older clients don't error.
	_, _ = io.Copy(io.Discard, r.Body)

	// Refuse to start a second harness on a project that is already running
	// (Task 20253). Nothing downstream deduplicates: two harnesses in one
	// working directory both schedule from the same plan, so they race for the
	// same task and each overwrites the other's status writes.
	//
	// This became reachable in more ways once Start moved onto the Tasks tab as
	// well as the Overview tab and the Projects grid. Any of those three can be
	// looking at a stale run flag — a tab left open, a WebSocket that dropped,
	// a run started from the CLI — and the button would then offer to start a
	// run that is already underway.
	//
	// projectExecuting is the live predicate stale recovery trusts (it asks the
	// OS for the process, then the executor driver, then the live-log flag)
	// rather than the last-broadcast runStates cache, so a run that has really
	// gone leaves nobody locked out of starting the next one.
	//
	// 409 because the request was well-formed and what conflicts is the state of
	// the project. The running flag rides along so the client can correct the
	// button it just proved wrong.
	if workDir := s.resolveWorkDir(r); s.projectExecuting(workDir) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error":   "a run is already in progress for this project — stop it before starting another",
			"running": true,
		})
		return
	}
	// A run that would stop at a review gate before doing anything (Task
	// 20477): nothing is dispatched until the gate is approved or work is put
	// ahead of it.
	if refuseRunAtGate(w, s.resolveWorkDir(r)) {
		return
	}

	// Admission (Task 20182), before anything is dispatched. Starting a run
	// is the action that actually spends the fleet: it holds an executor
	// slot for as long as it runs and bills tokens the whole time. Two gates
	// apply — a concurrency slot the tenant may not have, and a daily budget
	// it may already have spent — and each returns a typed QUOTA_EXCEEDED
	// with a Retry-After, because both clear on their own.
	// Whether this identity may use the executor this project will land on
	// (Task 20310). First of the admission gates, and deliberately ahead of the
	// quota ones: being refused an executor is a permanent answer that an
	// administrator has to change, where a quota refusal clears on its own. A
	// user told to wait and retry, who then discovers they were never allowed
	// on that machine, has been sent to the wrong place.
	//
	// It is also cheap to be wrong about the order in the other direction: a
	// caller who fails this gate consumed no slot, so there is nothing to give
	// back on the way out.
	// Where the project lives comes before who may run it (Task 20418): a
	// directory the hub will not bind is refused whatever the caller holds,
	// and no credential granted afterwards would change that.
	if s.refuseUnconfined(w, s.resolveWorkDir(r)) {
		return
	}
	// A suspended or closed customer's project starts no run (Task 20522).
	if s.refuseHeldCustomer(w, s.resolveWorkDir(r)) {
		return
	}
	if !s.admitExecutorAudienceForProject(w, r, s.resolveWorkDir(r)) {
		return
	}

	// A sandbox that would get no Claude login (Task 20379). After the
	// audience, which says whether this person may use the executor at all —
	// granting a credential for one they may not use would help nobody — and
	// before the quota gates take a slot, for the audience's reason: it is an
	// answer waiting will not change. startWorkloadAs settles the same
	// clearance again and is what actually guarantees it.
	harnessClear := s.harnessClearanceFor(r, s.resolveWorkDir(r))
	if s.refuseWithoutHarnessCredential(w, harnessClear) {
		return
	}

	quotaID := s.quotaIdentity(r)
	if !s.admitSpend(w, r) {
		return
	}
	if !s.admitQuota(w, r, quota.ResConcurrentTasks, 1) {
		return
	}
	// Every path from here must give the slot back exactly once, or a run
	// that never started narrows the tenant until the next reconciliation.
	// Once dispatched, the slot is the run's, and goes with it to a member
	// that adopts it (Task 20452).
	slot := s.holdRunSlot(quotaID, quota.ResConcurrentTasks, 1)
	releaseSlot := slot.giveBack

	args := []string{"run"}

	exe := s.selfExe()
	workDir := s.resolveWorkDir(r)

	// A project a move is moving (Task 20494) starts no run until the move
	// ends — refused here as well as at dispatch, so a pool-bound project's
	// run is not queued for a runner meanwhile.
	if s.refuseWhileMoving(w, workDir) {
		releaseSlot()
		return
	}

	// A project bound to an executor pool (Task 20482): its run waits in the
	// pool's queue for a runner rather than being dispatched now, holding the
	// slot it was just admitted with. See executor_pool_queue.go.
	if poolID, bound := s.poolOfProject(workDir); bound {
		s.queuePoolRun(w, r, workDir, poolID, "run", slot)
		return
	}

	// The harness is never forked here. It is handed to whichever executor
	// this project is bound to — the local host by default, a container or
	// a remote edge agent when configured (Task 20156).
	// Who pays for this run. Resolved from the request while it is still in
	// hand — a run outlives its HTTP request, and after this point there is no
	// authenticated caller left to ask (Task 20264).
	payer := s.runIdentity(r, workDir)

	// The cluster-wide right to start this project's run (Task 20354), taken
	// before anything is dispatched: projectExecuting above answers for runs
	// that already exist, and this closes the window in which two hub members
	// both pass it and dispatch two harnesses into one working directory.
	if owner, err := s.claimRun(workDir, "run"); err != nil {
		releaseSlot()
		writeRunOwnedElsewhere(w, owner)
		return
	}

	// Seed the billing cursor before the workload exists, not after. Seeded at
	// the project ledger's current end, so this run pays for what it spends and
	// never for what was already there — and with no window in which a task
	// could finish and have its row skipped as pre-existing.
	s.openSpendCursor(workDir, payer)

	// Recorded as this project's run by the dispatch itself, before it
	// returns: a run that cannot be recorded is refused (Task 20419).
	ex, handle, err := startWorkloadAs(s.claudeEnvResolver(r), harnessClear, payer,
		workDir, append([]string{exe}, args...), map[string]string{"handler": "run"},
		s.recordingRunHolding(workDir, "run", slot))
	if err != nil {
		// 409 when strict no-host-execution mode refused the dispatch, so
		// the browser can show the remediation instead of a generic 500
		// (Task 20160).
		releaseSlot()
		s.releaseRunClaim(workDir)
		jsonWorkloadErr(w, err)
		return
	}

	// Clear this project's old log and mark it running.
	s.liveLogStartRun(workDir)
	// Remember the workload behind that flag, so if it dies without saying so
	// the driver can still be asked (stale_recovery.go). The stream context is
	// kept with it so that, should another hub member take the run over, this
	// one can let go without settling it.
	streamCtx, cancelStream := context.WithCancel(context.Background())
	s.trackRunWithCancel(workDir, ex, handle.ID, cancelStream)
	s.broadcastRunState(workDir, true, true)
	s.publishRunState(workDir, true)

	lines, streamErr := ex.Stream(streamCtx, handle.ID)
	if streamErr != nil {
		// We can no longer observe the run, so we cannot tell when it ends.
		// Clear the running flag rather than leaving the UI wedged showing a
		// run in progress forever.
		fmt.Fprintf(os.Stderr, "ui: cannot stream run output: %v\n", streamErr)
		cancelStream()
		s.liveLogSetRunning(workDir, false)
		s.untrackRun(workDir)
		s.broadcastRunState(workDir, false, true)
		s.publishRunState(workDir, false)
		// The run is live but unobservable, so nothing will ever tell us it
		// ended. Release the slot now rather than hold one forever: the cap
		// exists to stop a tenant starving the fleet, and a counter that can
		// only go up would do that on its own.
		releaseSlot()
		jsonOK(w, map[string]interface{}{"ok": true, "command": "cloop " + strings.Join(args, " ")})
		return
	}

	go s.consumeRunOutput(workDir, ex, handle.ID, lines, releaseSlot)

	jsonOK(w, map[string]interface{}{"ok": true, "command": "cloop " + strings.Join(args, " ")})
}

// consumeRunOutput drains a dispatched run's output and settles it when the
// stream closes: books its spend, clears the running flag, records how it
// ended, and broadcasts the result.
//
// Extracted from handleRun so the timer-driven auto-resume dispatch settles a
// run exactly the way a hand-started one does (Task 20285). The two differ
// only in onExit, which handleRun uses to return the tenant's concurrency
// slot; auto-resume holds no slot and passes nil.
//
// Runs as its own goroutine and returns when the driver closes lines.
func (s *Server) consumeRunOutput(workDir string, ex executor.Executor, handleID string, lines <-chan executor.LogLine, onExit func()) {
	// Unconditional, and before the recover: the concurrency slot must
	// come back whether the watcher exits cleanly or panics. A deferred
	// release inside the recover branch would leak the slot on the
	// normal path, and one after it would be skipped on the panic path.
	if onExit != nil {
		defer onExit()
	}
	defer func() {
		if rec := recover(); rec != nil {
			fmt.Fprintf(os.Stderr, "ui: run output goroutine panic recovered: %v\n", rec)
			// Best-effort cleanup so the UI doesn't think a run is still in progress.
			s.liveLogSetRunning(workDir, false)
		}
	}()
	// Book spend as the run produces it, so a daily budget is a real
	// ceiling rather than a check performed once at the start. The ticker
	// runs alongside the output loop rather than inside it: a run that has
	// gone quiet mid-task is exactly when an overrun needs catching, and a
	// loop driven by log lines would not tick at all.
	// Deferred for the same reason releaseSlot is: a panic in the output
	// loop is recovered above, and a plain call after the loop would then
	// be skipped — leaving the ticker draining this project every thirty
	// seconds for the life of the process, and the last task unbooked.
	stopDrain := s.startSpendDrain(workDir)
	defer stopDrain()
	defer func() { _, _ = s.drainSpend(workDir) }()

	// The driver closes the channel only after the workload has been
	// reaped, so falling out of this loop means the run is over.
	for line := range lines {
		if line.Text == "" {
			continue
		}
		os.Stderr.WriteString(line.Text) // also echo to server's stderr
		s.broadcastLog(workDir, line.Text)
	}
	// Another hub member adopted this run while it was streaming here (its
	// agent reconnected there, Task 20354). That member settles it; doing so
	// here as well would record its end twice and merge its result twice.
	if s.takeHandedOver(handleID) {
		return
	}
	stopDrain()
	// One final drain after the workload is reaped: the last task's cost
	// row lands as the run exits, and without this it would stay unbooked
	// until the next run — letting a tenant spend a fresh budget every
	// time by running one task per run.
	s.drainSpend(workDir)
	s.liveLogSetRunning(workDir, false)
	s.broadcastRunState(workDir, false, true)
	s.publishRunState(workDir, false)
	// The stream closing is the earliest and best-informed moment to
	// settle the run: the driver still holds its exit status, so a run
	// that was killed rather than finished can be recorded as such
	// instead of being inferred later from an empty /proc scan. Must
	// follow liveLogSetRunning(false), which is what tells the liveness
	// check that this run is no longer the one in flight.
	s.runEnded(workDir, ex, handleID)
	// Broadcast updated state after run completes. Lite-load —
	// marshalStateForWire drops Steps before broadcast (Task 20125).
	// SSE consumers get the full state; WS clients get a state_diff
	// against the cached snapshot (Task 20132).
	if ps, loadErr := state.LoadLite(workDir); loadErr == nil {
		if data, marshalErr := marshalStateForWire(ps); marshalErr == nil {
			s.broadcast(workDir, string(data))
		}
		s.broadcastStateDiff(workDir, ps)
	}
}

// handleStop interrupts the run of the requested project (?project_idx=N,
// falling back to the server's WorkDir): the run returns the task it was
// working on to pending and pauses, so the next start resumes it. See
// interruptRun for how the run is reached — through the executor the hub
// dispatched it to, and a /proc cwd walk for runs started by hand. Both are
// project-scoped — the pre-fix handler signalled *every* cloop run on the
// host, so pressing Stop on one project's page terminated unrelated
// projects' runs (Task 20153).
//
// When no live process exists but persisted state still says the project is
// running (the run was SIGKILLed, OOM-killed, or the host rebooted before
// the orchestrator could write a terminal status), the handler reconciles
// the stale status instead of erroring. Pre-fix this was a UX deadlock: the
// Run/Stop button renders from persisted status, so the UI showed Stop
// forever while /api/stop kept answering "no running cloop process found".
func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	workDir := s.resolveWorkDir(r)
	// The member streaming the run is the one that can signal it (Task 20354).
	if s.routeRunOwner(w, r, workDir) {
		return
	}
	// A run still waiting for its executor pool's runner leaves the queue
	// (Task 20482); there is nothing to signal yet.
	if s.stopQueuedPoolRun(w, r, workDir, nil) {
		return
	}
	d := s.interruptRun(workDir)
	if msg, failed := d.failure(); failed {
		// A run on a device that is not answering is let go of (Task 57).
		if answer, ok := s.giveUpUnreachableRun(workDir, d.ExecutorErr); ok {
			jsonOK(w, map[string]interface{}{"ok": true, "message": answer})
			return
		}
		jsonOK(w, map[string]interface{}{"ok": false, "message": msg})
		return
	}
	if d.Signalled == 0 {
		// A run the hub would start by itself — after a usage cap, a readers
		// change, or for work added while a device's run was out (Task 20516)
		// — is what Stop stops when nothing is running yet.
		if s.holdForStop(workDir, true) {
			jsonOK(w, map[string]interface{}{"ok": true,
				"message": "cancelled the run the hub was about to start by itself"})
			return
		}
		if s.reconcileDeadRun(workDir, runVerdict{}) {
			jsonOK(w, map[string]interface{}{"ok": true, "message": "no running process found — cleared stale running status"})
			return
		}
		if d.Finished {
			jsonOK(w, map[string]interface{}{"ok": true,
				"message": "the run had already finished; it is recorded as stopped, and the hub does not start another by itself"})
			return
		}
		if s.runStarting(workDir) {
			jsonOK(w, map[string]interface{}{"ok": false,
				"message": "a run is being started for this project; stop it once it has started"})
			return
		}
		jsonOK(w, map[string]interface{}{"ok": false, "message": "no running cloop process found"})
		return
	}
	s.observeRunExit(workDir)
	jsonOK(w, map[string]interface{}{"ok": true, "message": "pause signal sent", "signalled": d.Signalled})
}

// observeRunExit watches for the signalled run to actually exit and then
// pushes refreshed run_state + project events, so the UI reflects the stop
// without client-side polling. Bounded to ~5s so the goroutine never leaks
// when a run ignores SIGINT (it finishes its in-flight step first — the
// watcher's periodic tick eventually reports the exit instead).
func (s *Server) observeRunExit(workDir string) {
	go func() {
		defer recoverGoroutine("handleStop observer")
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if !multiui.IsCloopRunningInDir(workDir) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		s.broadcastRunState(workDir, multiui.IsCloopRunningInDir(workDir), true)
		s.refreshProjectStatuses()
		s.broadcastProjectsUpdate()
	}()
}

// signalPIDs sends sig to each pid via os.FindProcess+Signal and returns the
// number of successful deliveries. Errors (already-exited / EPERM) are
// swallowed individually because the caller only needs to know whether
// *any* process received the signal.
func signalPIDs(pids []int, sig syscall.Signal) int {
	n := 0
	for _, pid := range pids {
		proc, err := os.FindProcess(pid)
		if err != nil {
			continue
		}
		if err := proc.Signal(sig); err == nil {
			n++
		}
	}
	return n
}

// handleConfig returns the current configuration with secrets masked.
func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	cfg, err := config.Load(s.resolveWorkDir(r))
	if err != nil {
		jsonErr(w, "config load failed", http.StatusInternalServerError)
		return
	}
	type provInfo struct {
		HasKey  bool   `json:"has_key"`
		Model   string `json:"model"`
		BaseURL string `json:"base_url"`
	}
	jsonOK(w, map[string]interface{}{
		"provider": cfg.Provider,
		"anthropic": provInfo{
			HasKey:  cfg.Anthropic.APIKey != "",
			Model:   cfg.Anthropic.Model,
			BaseURL: cfg.Anthropic.BaseURL,
		},
		"openai": provInfo{
			HasKey:  cfg.OpenAI.APIKey != "",
			Model:   cfg.OpenAI.Model,
			BaseURL: cfg.OpenAI.BaseURL,
		},
		"ollama": map[string]string{
			"base_url": cfg.Ollama.BaseURL,
			"model":    cfg.Ollama.Model,
		},
		"claudecode": map[string]string{
			"model":  cfg.ClaudeCode.Model,
			"effort": cfg.ClaudeCode.Effort,
		},
		"copilot": map[string]string{
			"model":  cfg.Copilot.Model,
			"effort": cfg.Copilot.Effort,
		},
		// The model only (Task 20551): a person's OpenRouter key is a secret
		// of theirs, on the Secrets tab, not the project's configuration.
		"openrouter": map[string]string{
			"model": cfg.OpenRouter.Model,
		},
	})
}

// handleConfigSet sets a single configuration key.
func (s *Server) handleConfigSet(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	var req struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	// A provider's API key, and the base URL it is sent to, are credentials:
	// setting one asks for a recent sign-in, as creating a secret does (Task
	// 20448) — a stale cookie must not be able to point the hub's key at a
	// host of its choosing. The model and the effort do not ask.
	if configKeyCarriesCredential(req.Key) && !s.requireSudo(w, r) {
		return
	}
	workDir := s.resolveWorkDir(r)
	cfg, err := config.Load(workDir)
	if err != nil {
		jsonErr(w, "config load failed", http.StatusInternalServerError)
		return
	}
	if err := applyUIConfigKey(cfg, req.Key, req.Value); err != nil {
		jsonErr(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := config.Save(workDir, cfg); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// configKeyCarriesCredential reports whether key, one applyUIConfigKey takes,
// is a credential or where one is sent: an API key or a base URL.
func configKeyCarriesCredential(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	return strings.HasSuffix(k, ".api_key") || strings.HasSuffix(k, ".base_url")
}

// applyUIConfigKey applies a key/value pair to a Config struct.
func applyUIConfigKey(cfg *config.Config, key, value string) error {
	switch strings.ToLower(key) {
	case "provider":
		if !dashboardProviders[value] {
			return fmt.Errorf("unknown provider %q — valid: anthropic, openai, openrouter, ollama, claudecode, copilot", value)
		}
		cfg.Provider = value
	case "openrouter.model":
		// A slug (Task 20551), or empty to clear it.
		if value = strings.TrimSpace(value); value != "" {
			if err := openrouter.ValidateModel(value); err != nil {
				return err
			}
		}
		cfg.OpenRouter.Model = value
	case "anthropic.api_key":
		cfg.Anthropic.APIKey = value
	case "anthropic.model":
		cfg.Anthropic.Model = value
	case "anthropic.base_url":
		cfg.Anthropic.BaseURL = value
	case "openai.api_key":
		cfg.OpenAI.APIKey = value
	case "openai.model":
		cfg.OpenAI.Model = value
	case "openai.base_url":
		cfg.OpenAI.BaseURL = value
	case "ollama.base_url":
		cfg.Ollama.BaseURL = value
	case "ollama.model":
		cfg.Ollama.Model = value
	case "claudecode.model":
		cfg.ClaudeCode.Model = value
	case "claudecode.effort":
		if !provider.ValidEffort(value) {
			return fmt.Errorf("invalid effort %q — valid: %s (or empty to clear)", value, strings.Join(provider.EffortLevels, ", "))
		}
		cfg.ClaudeCode.Effort = value
	case "copilot.model":
		cfg.Copilot.Model = value
	case "copilot.effort":
		if !provider.ValidEffort(value) {
			return fmt.Errorf("invalid effort %q — valid: %s (or empty to clear)", value, strings.Join(provider.EffortLevels, ", "))
		}
		cfg.Copilot.Effort = value
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
	return nil
}

// dashboardProviders are the providers a dashboard may choose for a project.
var dashboardProviders = map[string]bool{
	"claudecode": true, "copilot": true, "anthropic": true, "openai": true, "openrouter": true, "ollama": true,
}

// checkProviderModel refuses a provider no dashboard offers, and a model the
// provider could not be sent: an OpenRouter model is a slug, such as
// anthropic/claude-opus-5.5 (Task 20551). Empty values are left to the caller.
func checkProviderModel(providerName, model string) error {
	if providerName != "" && !dashboardProviders[providerName] {
		return fmt.Errorf("unsupported provider %q — valid: anthropic, claudecode, copilot, ollama, openai, openrouter", providerName)
	}
	if providerName == openrouter.ProviderName && strings.TrimSpace(model) != "" {
		return openrouter.ValidateModel(strings.TrimSpace(model))
	}
	return nil
}

// handleTaskAdd adds a new task to the plan.
func (s *Server) handleTaskAdd(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	var req struct {
		Title       string `json:"title"`
		Description string `json:"description"`
		Priority    int    `json:"priority"`
		DependsOn   []int  `json:"depends_on"`
		// Requirements are the requirements the task implements (Task
		// 20460), checked against this project's.
		Requirements requirements.Refs `json:"requirements"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Title = strings.TrimSpace(req.Title)
	if req.Title == "" {
		jsonErr(w, "title is required", http.StatusBadRequest)
		return
	}

	// LoadLite skips reading per-step rows — we only need plan/tasks to compute
	// the next ID. SaveState upserts steps (never deletes), so writing back
	// with Steps == nil preserves existing rows. On a project with thousands
	// of steps this drops the handler's read cost from ~1.5 MiB to a few KiB,
	// which is the second-biggest contributor to add-task latency after the
	// frontend's redundant refetch.
	ps, err := state.LoadLite(s.resolveWorkDir(r))
	if err != nil {
		jsonErr(w, "no project found — run cloop init first", http.StatusNotFound)
		return
	}
	if ps.Plan == nil {
		ps.Plan = pm.NewPlan(ps.Goal)
		ps.PMMode = true
	}

	// After everything the dashboard shows, which while a run works on a
	// device is more than the hub's copy holds (task_numbers.go).
	newID, last := s.newTaskPlace(s.resolveWorkDir(r), ps)
	priority := req.Priority
	if priority <= 0 {
		priority = last
	}

	// selfID is 0: the task does not exist yet, so it cannot be self-
	// referential, but its dependencies must still name tasks that exist.
	if err := validateDependsOn(req.DependsOn, 0, ps.Plan.Tasks); err != nil {
		jsonErr(w, err.Error(), http.StatusBadRequest)
		return
	}
	links, ok := checkTaskRequirements(w, s.resolveWorkDir(r), req.Requirements, nil)
	if !ok {
		return
	}

	task := &pm.Task{
		ID:           newID,
		Title:        req.Title,
		Description:  req.Description,
		Priority:     priority,
		DependsOn:    req.DependsOn,
		Requirements: links,
		Status:       pm.TaskPending,
	}
	ps.Plan.Tasks = append(ps.Plan.Tasks, task)

	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Broadcast the new task to all WebSocket clients watching this project.
	// state_diff carries the new task (and any state changes) — task_added
	// remains as a hint event for toasts but no longer embeds the full state.
	addWorkDir := s.resolveWorkDir(r)
	s.broadcastStateDiff(addWorkDir, ps)
	addRaw, _ := json.Marshal(map[string]interface{}{
		"task": task,
	})
	s.broadcastToProject(addWorkDir, wsMessage{Type: "task_added", Data: addRaw})
	// Unified event journal (Task 20118).
	state.LogEvent(addWorkDir, state.EventRow{
		Type:      state.EventTaskAdded,
		TaskID:    task.ID,
		TaskTitle: task.Title,
		Step:      state.NoStep,
		Message:   fmt.Sprintf("Task #%d added via UI: %s", task.ID, task.Title),
	})

	jsonOK(w, map[string]interface{}{"ok": true, "task": task})
}

// decomposeSubtaskWire is the JSON shape of a proposed sub-task exchanged with
// the decompose modal. IDs and dependency wiring are assigned server-side at
// apply time, so the wire form carries only the AI-proposed fields.
type decomposeSubtaskWire struct {
	Title            string `json:"title"`
	Description      string `json:"description"`
	Role             string `json:"role,omitempty"`
	EstimatedMinutes int    `json:"estimated_minutes,omitempty"`
	// Requirements are the parent's approved requirements the sub-task
	// makes hold (Task 20463): what it implements once applied.
	Requirements []int `json:"requirements,omitempty"`
}

// decomposePreviewTimeout bounds the synchronous decompose preview call.
// Decompose makes up to two provider round-trips (expansion + semantic
// dedup), so this is deliberately generous; the client shows a spinner.
const decomposePreviewTimeout = 8 * time.Minute

// decomposeMaxSubtasks caps how many sub-tasks a single apply may inject.
// The AI proposes at most 7; the cap only guards against hand-crafted
// requests flooding the plan.
const decomposeMaxSubtasks = 20

// checkDecomposable rejects parents whose status makes decomposition
// destructive: running tasks would race the orchestrator, and done tasks
// would silently lose their completion (apply marks the parent skipped).
func checkDecomposable(t *pm.Task) error {
	if !t.IsWork() {
		return fmt.Errorf("task %d is a human review gate, which holds no work to split", t.ID)
	}
	switch t.Status {
	case pm.TaskInProgress:
		return fmt.Errorf("task %d is currently running — stop it before decomposing", t.ID)
	case pm.TaskDone:
		return fmt.Errorf("task %d is already done — decomposing would discard its completion", t.ID)
	}
	return nil
}

// handleTaskDecompose asks the AI to break a task into 3-7 sub-tasks and
// returns the proposal WITHOUT mutating the plan
// (POST /api/tasks/{id}/decompose). The client reviews the proposal and
// applies a possibly filtered subset via /api/tasks/{id}/decompose/apply.
//
// The model call is `cloop task decompose <id> --dry-run --json` on the
// project's executor, with the caller's Claude account (Task 20442; see
// model_calls.go), never a provider built in the hub.
func (s *Server) handleTaskDecompose(w http.ResponseWriter, r *http.Request) {
	// Dispatched like a run, so it goes where a run would: the member holding
	// an edge agent's connection (Task 20354).
	if s.routeDispatch(w, r, s.resolveWorkDir(r)) {
		return
	}
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		jsonErr(w, "invalid task id", http.StatusBadRequest)
		return
	}
	workDir := s.resolveWorkDir(r)
	ps, err := state.Load(workDir)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	if ps.Plan == nil || len(ps.Plan.Tasks) == 0 {
		jsonErr(w, "no task plan found — run cloop init first", http.StatusNotFound)
		return
	}
	task, err := ps.RequireTask(id)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	if err := checkDecomposable(task); err != nil {
		jsonErr(w, err.Error(), http.StatusConflict)
		return
	}
	// Not on a run's copy of the project that may hold another task under
	// this ID (Task 20517).
	if why := runCopyDiffers(workDir, task, "the Split preview"); why != "" {
		jsonErr(w, why, http.StatusConflict)
		return
	}

	clear := s.harnessClearanceFor(r, workDir)
	if s.refuseWithoutHarnessCredential(w, clear) {
		return
	}
	out, err := runCloopSubcommandFor(r.Context(), s.selfExe(), workDir, decomposePreviewTimeout,
		s.claudeEnvResolver(r), clear, "task", "decompose", strconv.Itoa(id), "--dry-run", "--json",
		"--timeout", decomposeCallTimeout.String())
	var res struct {
		SubTasks []decomposeSubtaskWire `json:"subtasks"`
	}
	if !readModelCall(w, out, err, "", &res) {
		return
	}

	// The requirements the task implements (Task 20463): each sub-task keeps
	// the approved ones it says it makes hold, and the dialog warns of an
	// approved must one no sub-task covers — once the task is split, nothing
	// open would implement it.
	linked := splitRequirements(workDir, task)
	allowed := make([]int, len(linked))
	refs := make([]suggestReqRef, len(linked))
	for i, q := range linked {
		allowed[i] = q.ID
		refs[i] = suggestReqRef{ID: q.ID, Title: q.Title, Priority: q.Priority, Gap: q.Priority == requirements.PriorityMust}
	}
	jsonOK(w, map[string]interface{}{
		"ok":           true,
		"parent_id":    task.ID,
		"parent_title": task.Title,
		"subtasks":     cleanDecomposeProposal(res.SubTasks, allowed),
		"requirements": refs,
	})
}

// splitRequirements are the approved requirements task implements, in its
// order: what a split of it must cover. A database that cannot be read
// gives none, and the dialog shows no coverage.
func splitRequirements(workDir string, task *pm.Task) []requirements.Requirement {
	if len(task.Requirements) == 0 {
		return nil
	}
	db, err := statedb.Open(state.DBPath(workDir))
	if err != nil {
		return nil
	}
	defer db.Close()
	all, err := db.AsProject().Requirements()
	if err != nil {
		return nil
	}
	return decompose.ApprovedLinks(task, all)
}

// cleanDecomposeProposal keeps what a proposal from an executor may carry into
// the dialog: titled sub-tasks, at most decomposeMaxSubtasks of them, with a
// role the plan knows, no negative estimate and text of a task's size — the
// checks apply makes, made before the dialog shows them, since the proposal
// came from whatever cloop the executor runs.
func cleanDecomposeProposal(in []decomposeSubtaskWire, allowed []int) []decomposeSubtaskWire {
	validRoles := make(map[string]bool, len(pm.ValidRoles()))
	for _, role := range pm.ValidRoles() {
		validRoles[role] = true
	}
	out := make([]decomposeSubtaskWire, 0, len(in))
	for _, st := range in {
		st.Title = truncateRunes(strings.TrimSpace(st.Title), maxProposedTitleRunes)
		if st.Title == "" {
			continue
		}
		st.Description = truncateRunes(strings.TrimSpace(st.Description), pm.MaxReviseDescriptionRunes)
		if !validRoles[st.Role] {
			st.Role = ""
		}
		st.EstimatedMinutes = max(st.EstimatedMinutes, 0)
		st.Requirements = keepAllowed(st.Requirements, allowed)
		out = append(out, st)
		if len(out) == decomposeMaxSubtasks {
			break
		}
	}
	return out
}

// keepAllowed is ids without repeats, keeping only those in allowed, sorted;
// nil when none is left.
func keepAllowed(ids, allowed []int) []int {
	var out []int
	for _, id := range ids {
		if slices.Contains(allowed, id) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// handleTaskDecomposeApply injects reviewed sub-tasks into the plan
// (POST /api/tasks/{id}/decompose/apply). Semantics match
// `cloop task decompose`: the parent is marked skipped with an annotation,
// the first sub-task depends on the parent, and each subsequent sub-task
// depends on the previous one.
func (s *Server) handleTaskDecomposeApply(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		jsonErr(w, "invalid task id", http.StatusBadRequest)
		return
	}
	var req struct {
		SubTasks []decomposeSubtaskWire `json:"subtasks"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	validRoles := make(map[string]bool, len(pm.ValidRoles()))
	for _, role := range pm.ValidRoles() {
		validRoles[role] = true
	}
	kept := make([]decomposeSubtaskWire, 0, len(req.SubTasks))
	for _, st := range req.SubTasks {
		st.Title = strings.TrimSpace(st.Title)
		if st.Title == "" {
			continue
		}
		if !validRoles[st.Role] {
			st.Role = ""
		}
		if st.EstimatedMinutes < 0 {
			st.EstimatedMinutes = 0
		}
		kept = append(kept, st)
	}
	if len(kept) == 0 {
		jsonErr(w, "no sub-tasks to add", http.StatusBadRequest)
		return
	}
	if len(kept) > decomposeMaxSubtasks {
		jsonErr(w, fmt.Sprintf("too many sub-tasks (max %d)", decomposeMaxSubtasks), http.StatusBadRequest)
		return
	}

	workDir := s.resolveWorkDir(r)
	ps, err := state.Load(workDir)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	if ps.Plan == nil {
		jsonErr(w, "no task plan found — run cloop init first", http.StatusNotFound)
		return
	}
	parent, err := ps.RequireTask(id)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	if err := checkDecomposable(parent); err != nil {
		jsonErr(w, err.Error(), http.StatusConflict)
		return
	}

	// A sub-task implements only the parent's approved requirements it was
	// proposed for (Task 20463): what the client sends is held to them as
	// they are now.
	var allowed []int
	for _, q := range splitRequirements(workDir, parent) {
		allowed = append(allowed, q.ID)
	}

	// Rebuild pm.Tasks from the reviewed wire proposals, inheriting parent
	// tags/assignee exactly like decompose.ParseSubTasks does.
	subTasks := make([]*pm.Task, 0, len(kept))
	for i, st := range kept {
		var tags []string
		if len(parent.Tags) > 0 {
			tags = append([]string{}, parent.Tags...)
		}
		t := &pm.Task{
			Title:            st.Title,
			Description:      st.Description,
			Priority:         parent.Priority,
			Role:             pm.AgentRole(st.Role),
			Status:           pm.TaskPending,
			Tags:             tags,
			Assignee:         parent.Assignee,
			EstimatedMinutes: st.EstimatedMinutes,
			Requirements:     keepAllowed(st.Requirements, allowed),
		}
		if i == 0 {
			t.DependsOn = []int{parent.ID}
		}
		subTasks = append(subTasks, t)
	}

	firstID, _ := s.newTaskPlace(workDir, ps)
	added := decompose.InjectSubTasksFrom(ps.Plan, &decompose.DecomposeResult{Parent: parent, SubTasks: subTasks}, firstID)
	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), statedb.HTTPStatus(err))
		return
	}

	s.broadcastStateDiff(workDir, ps)

	ids := make([]int, 0, len(added))
	idStrs := make([]string, 0, len(added))
	for _, t := range added {
		ids = append(ids, t.ID)
		idStrs = append(idStrs, "#"+strconv.Itoa(t.ID))
	}
	state.LogEvent(workDir, state.EventRow{
		Type:      state.EventTaskAdded,
		TaskID:    parent.ID,
		TaskTitle: parent.Title,
		Step:      state.NoStep,
		Message: fmt.Sprintf("Task #%d decomposed into %d sub-tasks via UI: %s",
			parent.ID, len(added), strings.Join(idStrs, ", ")),
	})

	jsonOK(w, map[string]interface{}{
		"ok":        true,
		"parent_id": parent.ID,
		"added":     ids,
	})
}

// handleTaskStatus changes a task's status.
func (s *Server) handleTaskStatus(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	var req struct {
		ID     int    `json:"id"`
		Status string `json:"status"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	validStatuses := map[string]pm.TaskStatus{
		"pending":     pm.TaskPending,
		"in_progress": pm.TaskInProgress,
		"done":        pm.TaskDone,
		"skipped":     pm.TaskSkipped,
		"failed":      pm.TaskFailed,
	}
	newStatus, ok := validStatuses[req.Status]
	if !ok {
		jsonErr(w, fmt.Sprintf("invalid status %q", req.Status), http.StatusBadRequest)
		return
	}

	ps, err := state.Load(s.resolveWorkDir(r))
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	task, err := ps.RequireTask(req.ID)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}

	oldStatus := string(task.Status)
	// Capture the attempt token before SaveDirect so the kill request names
	// the execution the operator was actually looking at (Task 20203).
	attempt := state.AttemptToken(task)
	// A human review gate takes its own three statuses, and "done" on one is
	// its approval (Task 20477).
	gateApproved, gateWaiting := false, false
	if !task.IsWork() {
		var ok bool
		if ok, gateApproved, gateWaiting = s.gateStatusChange(w, r, ps, task, newStatus); !ok {
			return
		}
	} else {
		task.Status = newStatus
	}
	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), statedb.HTTPStatus(err))
		return
	}
	workDir := s.resolveWorkDir(r)
	if gateApproved {
		s.recordApproval(r, workDir, task, gateWaiting, "dashboard")
	}
	// Manual-abort hook (Task 20140): when an operator moves a task out of
	// in_progress, request the orchestrator to cancel its in-flight provider
	// call. The orchestrator's kill-poller picks this up within a second and
	// fires the watchdog-registered cancel. Best-effort — a failure to record
	// the request just means the task continues to run; the disk status is
	// already correct so the UI reflects the operator's choice.
	if oldStatus == string(pm.TaskInProgress) && newStatus != pm.TaskInProgress {
		if killErr := state.RequestTaskKill(workDir, req.ID, req.Status, "ui", attempt); killErr != nil {
			fmt.Fprintf(os.Stderr, "[ui] task %d kill request: %v\n", req.ID, killErr)
		}
	}
	if oldStatus != req.Status {
		state.LogEventDetails(workDir, state.EventRow{
			Type:      state.EventTaskStatusChange,
			TaskID:    req.ID,
			TaskTitle: task.Title,
			Step:      state.NoStep,
			Message:   fmt.Sprintf("Task #%d status changed: %s → %s (via UI)", req.ID, oldStatus, req.Status),
		}, map[string]any{"old_status": oldStatus, "new_status": req.Status})
		// The audit trail's record of the human behind the flip (Task 20282).
		// The event journal above is the project's activity feed; this is the
		// tamper-evident chain an auditor reads, and until now a task killed by
		// hand left no row in it naming who did the killing.
		s.auditTaskStatus(r, workDir, req.ID, oldStatus, req.Status)
	}
	// A reset from the dashboard is the explicit act that releases a
	// suspected node killer (Task 20391) — after the status is saved, so a
	// release can never leave a failed task unmarked for --retry-failed.
	released := false
	if newStatus == pm.TaskPending {
		mark, err := state.ReleaseQuarantine(workDir, req.ID, s.auditActor(r), "dashboard")
		if err != nil {
			jsonErr(w, "status saved, but the quarantine could not be released: "+err.Error(), http.StatusInternalServerError)
			return
		}
		released = mark != nil
	}
	jsonOK(w, map[string]interface{}{"ok": true, "id": req.ID, "status": req.Status, "released_quarantine": released})
}

// handleTaskMove moves a pending task — or a human review gate — one place up
// or down the run queue (POST /api/task/move, {"id": N, "direction": "up"}).
//
// It used to swap the task's priority with its neighbour's in priority order,
// over every task in the plan. Two tasks of equal priority swapped nothing, so
// the move silently did nothing in a plan whose tasks mostly share a priority,
// and a finished task's place in history could be traded for a queued one's.
// The move is now pm.Plan.MoveInQueue's: within the queue the orchestrator
// actually runs, re-ranked so it takes effect (Task 20477).
func (s *Server) handleTaskMove(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	var req struct {
		ID        int    `json:"id"`
		Direction string `json:"direction"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Direction != "up" && req.Direction != "down" {
		jsonErr(w, "direction must be 'up' or 'down'", http.StatusBadRequest)
		return
	}

	workDir := s.resolveWorkDir(r)
	ps, err := state.Load(workDir)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	if _, err := ps.RequireTask(req.ID); err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	other, err := ps.Plan.MoveInQueue(req.ID, req.Direction == "up")
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, pm.ErrNotQueued) {
			code = http.StatusConflict
		}
		jsonErr(w, err.Error(), code)
		return
	}
	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), statedb.HTTPStatus(err))
		return
	}
	s.broadcastStateDiff(workDir, ps)
	jsonOK(w, map[string]interface{}{"ok": true, "id": req.ID, "past": other.ID})
}

// handleTaskEdit edits a task's title, description, priority, and/or depends_on.
func (s *Server) handleTaskEdit(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	var req struct {
		ID          int    `json:"id"`
		Title       string `json:"title"`
		Description string `json:"description"`
		Priority    int    `json:"priority"`
		DependsOn   *[]int `json:"depends_on"` // nil = don't change; []int{} = clear; [1,2] = set
		// MaxMinutes is the per-task wall-clock budget override. Pointer so
		// the absent field is distinguishable from explicit 0 (which means
		// "inherit project default"). See Task 20143.
		MaxMinutes *int `json:"max_minutes"`
		// Requirements replaces the requirements the task implements (Task
		// 20460): nil leaves them, [] clears them.
		Requirements *requirements.Refs `json:"requirements"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.MaxMinutes != nil {
		v := *req.MaxMinutes
		if v != 0 && (v < config.OrchestratorTaskTimeoutMinutesLower || v > config.OrchestratorTaskTimeoutMinutesUpper) {
			jsonErr(w, fmt.Sprintf("max_minutes must be 0 or between %d and %d",
				config.OrchestratorTaskTimeoutMinutesLower, config.OrchestratorTaskTimeoutMinutesUpper),
				http.StatusBadRequest)
			return
		}
	}

	ps, err := state.Load(s.resolveWorkDir(r))
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	task, err := ps.RequireTask(req.ID)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}

	if t := strings.TrimSpace(req.Title); t != "" {
		task.Title = t
	}
	if req.Description != "" {
		task.Description = req.Description
	}
	if req.Priority > 0 {
		task.Priority = req.Priority
	}
	if req.DependsOn != nil {
		if err := validateDependsOn(*req.DependsOn, task.ID, ps.Plan.Tasks); err != nil {
			jsonErr(w, err.Error(), http.StatusBadRequest)
			return
		}
		task.DependsOn = *req.DependsOn
	}
	if req.Requirements != nil {
		links, ok := checkTaskRequirements(w, s.resolveWorkDir(r), *req.Requirements, task.Requirements)
		if !ok {
			return
		}
		task.Requirements = links
	}
	if req.MaxMinutes != nil {
		task.MaxMinutes = *req.MaxMinutes
	}

	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), statedb.HTTPStatus(err))
		return
	}
	jsonOK(w, map[string]interface{}{"ok": true, "task": task})
}

// handleTaskRemove removes a task from the plan.
func (s *Server) handleTaskRemove(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	var req struct {
		ID int `json:"id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	ps, err := state.Load(s.resolveWorkDir(r))
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	if _, err := ps.RequireTask(req.ID); err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}

	idx := -1
	for i, t := range ps.Plan.Tasks {
		if t.ID == req.ID {
			idx = i
			break
		}
	}
	// idx is guaranteed non-negative here; RequireTask above proved the task
	// exists, and ps.Plan.Tasks is not mutated between the two calls.

	ps.Plan.Tasks = append(ps.Plan.Tasks[:idx], ps.Plan.Tasks[idx+1:]...)
	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), statedb.HTTPStatus(err))
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// handlePostTasks is a RESTful alias for handleTaskAdd (POST /api/tasks).
func (s *Server) handlePostTasks(w http.ResponseWriter, r *http.Request) {
	s.handleTaskAdd(w, r)
}

// handlePutTask updates a task by ID (PUT /api/tasks/{id}).
func (s *Server) handlePutTask(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		jsonErr(w, "invalid task id", http.StatusBadRequest)
		return
	}

	var req struct {
		Title       string `json:"title"`
		Description string `json:"description"`
		Priority    int    `json:"priority"`
		Status      string `json:"status"`
		DependsOn   *[]int `json:"depends_on"`
		// MaxMinutes is the per-task wall-clock budget override (Task 20143).
		// Pointer so the absent field is distinguishable from an explicit 0
		// (which means "fall back to the project / process-wide default").
		MaxMinutes *int `json:"max_minutes"`
		// Requirements replaces the requirements the task implements (Task
		// 20460): nil leaves them, [] clears them.
		Requirements *requirements.Refs `json:"requirements"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	// Validate the per-task timeout against the same bounds the orchestrator
	// enforces, so a value that the daemon would silently coerce to the default
	// is rejected up-front with a clear error instead.
	if req.MaxMinutes != nil {
		v := *req.MaxMinutes
		if v != 0 && (v < config.OrchestratorTaskTimeoutMinutesLower || v > config.OrchestratorTaskTimeoutMinutesUpper) {
			jsonErr(w, fmt.Sprintf("max_minutes must be 0 or between %d and %d",
				config.OrchestratorTaskTimeoutMinutesLower, config.OrchestratorTaskTimeoutMinutesUpper),
				http.StatusBadRequest)
			return
		}
	}

	ps, err := state.Load(s.resolveWorkDir(r))
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	task, err := ps.RequireTask(id)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}

	if t := strings.TrimSpace(req.Title); t != "" {
		task.Title = t
	}
	if req.Description != "" {
		task.Description = req.Description
	}
	if req.Priority > 0 {
		task.Priority = req.Priority
	}
	if req.DependsOn != nil {
		if err := validateDependsOn(*req.DependsOn, task.ID, ps.Plan.Tasks); err != nil {
			jsonErr(w, err.Error(), http.StatusBadRequest)
			return
		}
		task.DependsOn = *req.DependsOn
	}
	if req.Requirements != nil {
		links, ok := checkTaskRequirements(w, s.resolveWorkDir(r), *req.Requirements, task.Requirements)
		if !ok {
			return
		}
		task.Requirements = links
	}
	if req.MaxMinutes != nil {
		task.MaxMinutes = *req.MaxMinutes
	}
	// Capture the prior status BEFORE the assignment so the manual-abort hook
	// below can detect a transition out of in_progress (Task 20140), and the
	// attempt token it names so the request cannot outlive that execution
	// (Task 20203).
	priorStatus := task.Status
	priorAttempt := state.AttemptToken(task)
	statusChanged := false
	gateApproved, gateWaiting := false, false
	if req.Status != "" {
		validStatuses := map[string]pm.TaskStatus{
			"pending":     pm.TaskPending,
			"in_progress": pm.TaskInProgress,
			"done":        pm.TaskDone,
			"skipped":     pm.TaskSkipped,
			"failed":      pm.TaskFailed,
		}
		if ns, ok := validStatuses[req.Status]; ok {
			if !task.IsWork() {
				// The Kanban board's drag lands here too (Task 20477).
				var allowed bool
				if allowed, gateApproved, gateWaiting = s.gateStatusChange(w, r, ps, task, ns); !allowed {
					return
				}
			} else {
				task.Status = ns
			}
			statusChanged = task.Status != priorStatus
		}
	}

	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), statedb.HTTPStatus(err))
		return
	}
	if gateApproved {
		s.recordApproval(r, s.resolveWorkDir(r), task, gateWaiting, "dashboard")
	}

	// Manual-abort hook (Task 20140): when this PUT moved the task out of
	// in_progress, ask the orchestrator's kill-poller to cancel the in-flight
	// provider call. Best-effort — kill_request failures are logged but do
	// not fail the PUT (disk status already reflects the operator's choice).
	if statusChanged && priorStatus == pm.TaskInProgress && task.Status != pm.TaskInProgress {
		if killErr := state.RequestTaskKill(s.resolveWorkDir(r), id, req.Status, "ui", priorAttempt); killErr != nil {
			fmt.Fprintf(os.Stderr, "[ui] task %d kill request: %v\n", id, killErr)
		}
	}
	// Record the human behind the flip (Task 20282). This PUT is the other
	// route by which an operator changes a status — the Kanban board's
	// drag-and-drop lands here — so leaving it unaudited would make the
	// coverage depend on which widget was clicked.
	if statusChanged {
		s.auditTaskStatus(r, s.resolveWorkDir(r), id, string(priorStatus), string(task.Status))
	}

	// Detect which fields were mutated and check for concurrent-edit conflicts.
	mutatedFields := []string{}
	if req.Title != "" {
		mutatedFields = append(mutatedFields, "title")
	}
	if req.Description != "" {
		mutatedFields = append(mutatedFields, "description")
	}
	if req.Priority > 0 {
		mutatedFields = append(mutatedFields, "priority")
	}
	if req.Status != "" {
		mutatedFields = append(mutatedFields, "status")
	}
	if req.MaxMinutes != nil {
		mutatedFields = append(mutatedFields, "max_minutes")
	}
	if req.Requirements != nil {
		mutatedFields = append(mutatedFields, "requirements")
	}
	workDir := s.resolveWorkDir(r)
	clientID := r.Header.Get("X-Client-ID")
	if clientID == "" {
		clientID = s.clientIP(r)
	}
	conflict := false
	if len(mutatedFields) > 0 {
		conflict = s.checkAndRecordEdit(workDir, clientID, id, mutatedFields)
	}

	// Broadcast the mutation to all WebSocket clients watching this project.
	// state_diff carries the changed fields; task_mutation now just carries
	// the conflict flag + task summary for the toast UI (Task 20132).
	s.broadcastStateDiff(workDir, ps)
	mutRaw, _ := json.Marshal(map[string]interface{}{
		"task":     task,
		"conflict": conflict,
	})
	s.broadcastToProject(workDir, wsMessage{Type: "task_mutation", Data: mutRaw})

	jsonOK(w, map[string]interface{}{"ok": true, "task": task, "conflict": conflict})
}

// handleDeleteTask removes a task by ID (DELETE /api/tasks/{id}).
func (s *Server) handleDeleteTask(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		jsonErr(w, "invalid task id", http.StatusBadRequest)
		return
	}

	ps, err := state.Load(s.resolveWorkDir(r))
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	if _, err := ps.RequireTask(id); err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}

	idx := -1
	for i, t := range ps.Plan.Tasks {
		if t.ID == id {
			idx = i
			break
		}
	}
	// idx is guaranteed non-negative: RequireTask verified the task above.
	deletedTitle := ps.Plan.Tasks[idx].Title

	ps.Plan.Tasks = append(ps.Plan.Tasks[:idx], ps.Plan.Tasks[idx+1:]...)
	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), statedb.HTTPStatus(err))
		return
	}

	// Broadcast deletion to all WebSocket clients watching this project.
	// state_diff carries the removed task ID; task_deleted retains the same
	// hint event without the embedded state payload (Task 20132).
	workDir2 := s.resolveWorkDir(r)
	s.broadcastStateDiff(workDir2, ps)
	delRaw, _ := json.Marshal(map[string]interface{}{
		"deleted_id": id,
	})
	s.broadcastToProject(workDir2, wsMessage{Type: "task_deleted", Data: delRaw})
	state.LogEvent(workDir2, state.EventRow{
		Type:      state.EventTaskDeleted,
		TaskID:    id,
		TaskTitle: deletedTitle,
		Step:      state.NoStep,
		Message:   fmt.Sprintf("Task #%d deleted via UI", id),
	})

	jsonOK(w, map[string]bool{"ok": true})
}

// handleTaskBlocker runs blocker detection for a task (GET
// /api/tasks/{id}/blocker): the heuristics only — stalled, failed
// dependencies, a "blocked" annotation — which call no model and change
// nothing, so a viewer may run them.
//
// The AI analysis that used to hang off ?analyze=true is POST on the same path
// since Task 20442 (handleTaskBlockerAnalyze): it spends a model call, and on
// the old route anyone with read could have one made — on the hub's host, by
// the hub's provider. A GET still asking for it is told where it went.
func (s *Server) handleTaskBlocker(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		jsonErr(w, "invalid task id", http.StatusBadRequest)
		return
	}
	if q := r.URL.Query(); q.Get("analyze") == "true" || q.Get("apply") == "true" {
		w.Header().Set("Allow", "GET, POST")
		jsonErr(w, "GET only detects blockers; the AI analysis spends a model call and is "+
			"POST /api/tasks/{id}/blocker (task.mutate)", http.StatusMethodNotAllowed)
		return
	}

	workDir := s.resolveWorkDir(r)
	ps, err := s.loadStateView(workDir)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	task, err := ps.RequireTask(id)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	jsonOK(w, blocker.Detect(workDir, task, ps.Plan, s.blockerRun(workDir)))
}

// blockerRun answers the blocker's one question about liveness — is a run
// executing this project? — for its stalled heuristic, which calls a task in
// progress stalled only when nothing is (Task 20479). projectExecuting is the
// answer stale-run recovery acts on, and it fails closed: an executor that
// cannot be reached counts as still running its workload, so a task is never
// called stalled because its device was slow to answer.
func (s *Server) blockerRun(workDir string) blocker.Run {
	if s.projectExecuting(workDir) {
		return blocker.RunLive
	}
	return blocker.RunGone
}

// handleTaskBlockerAnalyze asks the AI for a blocked task's root cause, three
// unblocking actions and a retry/skip/reassign recommendation
// (POST /api/tasks/{id}/blocker, optional body {"apply": true}, or
// ?apply=true). With apply the recommendation is added to the task as an
// annotation, which is why this is task.mutate.
//
// The model call is `cloop task ai-blocker <id> --json` on the project's
// executor, with the caller's Claude account (Task 20442; see model_calls.go).
func (s *Server) handleTaskBlockerAnalyze(w http.ResponseWriter, r *http.Request) {
	if s.routeDispatch(w, r, s.resolveWorkDir(r)) {
		return
	}
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		jsonErr(w, "invalid task id", http.StatusBadRequest)
		return
	}
	var req struct {
		Apply bool `json:"apply"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	apply := req.Apply || r.URL.Query().Get("apply") == "true"

	workDir := s.resolveWorkDir(r)
	ps, err := state.Load(workDir)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	task, err := ps.RequireTask(id)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	// Not on a run's copy of the project that may hold another task under
	// this ID (Task 20517).
	if why := runCopyDiffers(workDir, task, "the blocker analysis"); why != "" {
		jsonErr(w, why, http.StatusConflict)
		return
	}

	clear := s.harnessClearanceFor(r, workDir)
	if s.refuseWithoutHarnessCredential(w, clear) {
		return
	}
	out, err := runCloopSubcommandFor(r.Context(), s.selfExe(), workDir, blockerDispatchTimeout,
		s.claudeEnvResolver(r), clear, "task", "ai-blocker", strconv.Itoa(id), "--json",
		"--timeout", blockerCallTimeout.String())
	var report blocker.BlockerReport
	if !readModelCall(w, out, err, "analysis error: ", &report) {
		return
	}
	if !checkBlockerReport(&report) {
		jsonErr(w, "analysis error: the analysis named no root cause and no action", http.StatusBadGateway)
		return
	}

	// Read again: the analysis took minutes, and the plan may have moved
	// meanwhile. What is reported, and annotated, is the task as it is now.
	ps, err = state.Load(workDir)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	task, err = ps.RequireTask(id)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	report.TaskID, report.TaskTitle = task.ID, task.Title
	report.Detection = blocker.Detect(workDir, task, ps.Plan, s.blockerRun(workDir))

	if apply {
		annotation := "[ai-blocker] Recommendation: " + strings.ToUpper(report.Recommendation) +
			". Root cause: " + report.RootCause
		pm.AddAnnotation(task, "ai-blocker", annotation)
		if saveErr := ps.SaveDirect(); saveErr != nil {
			jsonErr(w, "save failed: "+saveErr.Error(), statedb.HTTPStatus(saveErr))
			return
		}
		s.broadcastStateDiff(workDir, ps)
	}

	jsonOK(w, report)
}

// handleTaskDetails returns the full execution context of a task — the
// Result summary, FailureDiagnosis, annotations, timing, and (when
// available) the contents of the persisted output artifact and the live
// streaming output. Used by the Web UI when the user clicks a task row to
// inspect what already happened.
//
// GET /api/tasks/{id}/details
func (s *Server) handleTaskDetails(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		jsonErr(w, "invalid task id", http.StatusBadRequest)
		return
	}

	workDir := s.resolveWorkDir(r)
	// The task as the list shows it: while a run works through the project
	// on another machine, its account of the task is newer than the hub's
	// copy, and a task it created is in no copy here yet (Task 20518).
	ps, err := s.loadStateView(workDir)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	task, err := ps.RequireTask(id)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	// The pushes the git proxy refused while the task ran (Task 20436), as
	// lines of its details: the agent read the refusal in git's output, and
	// this is where the people running the project read it. Added to the
	// copy sent here, never to the stored task, whose annotations are the
	// run's to write.
	if refused := pushRefusalsForTask(workDir, task); len(refused) > 0 {
		shown := *task
		shown.Annotations = append(append([]pm.Annotation(nil), task.Annotations...), refused...)
		task = &shown
	}

	// Cap returned bodies so a runaway artifact can't blow up the browser.
	const maxBodyBytes = 256 * 1024 // 256 KB

	clip := func(s string) (string, bool) {
		if len(s) <= maxBodyBytes {
			return s, false
		}
		// Keep the tail — that's where TASK_DONE/FAILED/SKIPPED signals live
		// and what users are most likely looking for.
		return "…[truncated " + strconv.Itoa(len(s)-maxBodyBytes) + " bytes]…\n" + s[len(s)-maxBodyBytes:], true
	}

	artifactBody := ""
	artifactTruncated := false
	artifactSourcePath := task.ArtifactPath
	if task.ArtifactPath != "" {
		full := artifact.ReadTaskOutput(workDir, task)
		artifactBody, artifactTruncated = clip(full)
	}

	liveBody := ""
	liveTruncated := false
	livePath := ""
	// In-progress tasks (or tasks that crashed mid-flight) may not have a
	// finalized artifact but do have a live streaming file we can show.
	if liveAbs := artifact.LiveArtifactPath(workDir, id); liveAbs != "" {
		// Bounded and tail-biased: this is the log of a task running right
		// now, so it is the one file here that can still be growing while we
		// read it. clip() keeps the tail for display; the cap keeps the rest
		// of a runaway build log out of the hub's memory on the way there.
		if data, capped, _, err := artifact.ReadLiveArtifactTail(workDir, id); err == nil && len(data) > 0 {
			body, trunc := clip(string(data))
			liveBody = body
			liveTruncated = trunc || capped
			if rel, relErr := filepath.Rel(workDir, liveAbs); relErr == nil {
				livePath = rel
			} else {
				livePath = liveAbs
			}
		}
	}

	// The knowledge-source documents the task's latest run was given and
	// read (Task 20472), always a list, and cleaned again here — http and
	// https links only, bounded text — since the row they come from may have
	// been written from inside a sandbox: the modal draws them as links.
	citations := pm.MergeCitations(nil, task.Citations, nil)
	if citations == nil {
		citations = []pm.Citation{}
	}
	out := map[string]interface{}{
		"ok":                 true,
		"task":               task,
		"citations":          citations,
		"artifact_body":      artifactBody,
		"artifact_truncated": artifactTruncated,
		"artifact_path":      artifactSourcePath,
		"live_body":          liveBody,
		"live_truncated":     liveTruncated,
		"live_path":          livePath,
	}
	// Whether the modal draws a Network section (Task 20437): what the
	// task's runs were refused, or why nothing could be recorded.
	if n := s.networkSummary(workDir, task); n != nil {
		out["network"] = n
	}
	jsonOK(w, out)
}

// handleReorderTasks reassigns priorities from the given task ID order (POST /api/tasks/reorder).
func (s *Server) handleReorderTasks(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	var req struct {
		IDs []int `json:"ids"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.IDs) == 0 {
		jsonErr(w, "ids is required", http.StatusBadRequest)
		return
	}

	ps, err := state.Load(s.resolveWorkDir(r))
	if err != nil {
		jsonErr(w, "no project found", http.StatusNotFound)
		return
	}
	if ps.Plan == nil {
		jsonErr(w, "no task plan", http.StatusNotFound)
		return
	}

	taskMap := make(map[int]*pm.Task, len(ps.Plan.Tasks))
	for _, t := range ps.Plan.Tasks {
		taskMap[t.ID] = t
	}

	// Validate before mutating anything. The handler used to skip IDs it did
	// not recognise and renumber the rest, so a client working from a stale
	// plan — a task deleted in another tab, a duplicate id from a drop handler
	// that fired twice — got HTTP 200 and an order nobody asked for. A reorder
	// is a statement about a whole list; a partially applied one is not a
	// smaller version of it.
	seen := make(map[int]struct{}, len(req.IDs))
	for _, id := range req.IDs {
		if _, ok := taskMap[id]; !ok {
			jsonErr(w, fmt.Sprintf("task %d is not in this plan", id), http.StatusBadRequest)
			return
		}
		if _, dup := seen[id]; dup {
			jsonErr(w, fmt.Sprintf("task %d appears twice in ids", id), http.StatusBadRequest)
			return
		}
		seen[id] = struct{}{}
	}

	// Dense ranks over exactly the tasks named, in the order given. The client
	// sends its whole queue — every task that can still run — so 1..N is a
	// total order over the things this rewrite is allowed to affect. Tasks not
	// named keep their priority: a request scoped to the pending queue must not
	// renumber completed history, and a filtered view must not silently
	// reprioritise the rows it is hiding.
	for i, id := range req.IDs {
		taskMap[id].Priority = i + 1
	}

	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Tell every other client watching this project. Without this the browser
	// that performed the drag refetches and sees the new order while a second
	// tab — or the operator's phone — keeps rendering the old queue until
	// something unrelated happens to push a diff.
	s.broadcastStateDiff(s.resolveWorkDir(r), ps)

	jsonOK(w, map[string]bool{"ok": true})
}

// handleLiveLog returns the current live log ring buffer and running status.
// The running field reflects actual process state: it checks the in-memory
// per-project run flag (set when a run was started via this server) and also
// probes /proc for any cloop process running in the project directory.
func (s *Server) handleLiveLog(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	// Answer for the project the request resolved to. Pre-fix workDir was
	// computed here and then used only for the /proc probe below, while the
	// lines came from a single global buffer — so ?project_idx=B returned
	// project A's output (Task 20189).
	lines := s.liveLogReplay(workDir)
	running := s.liveLogRunningFor(workDir)

	// If not tracked in-memory, check whether a cloop process is actually
	// running in the project directory (handles externally-started runs).
	if !running {
		running = multiui.IsCloopRunningInDir(workDir)
	}

	jsonOK(w, map[string]interface{}{
		"running": running,
		"lines":   lines,
	})
}

// handleInit initializes a new cloop project.
func (s *Server) handleInit(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	// A "pmMode" field from older dashboards is ignored: state.Init plans
	// every project's tasks (Task 20491).
	var req struct {
		Goal         string `json:"goal"`
		Provider     string `json:"provider"`
		Model        string `json:"model"`
		Effort       string `json:"effort"`
		Instructions string `json:"instructions"`
		MaxSteps     int    `json:"maxSteps"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Goal = strings.TrimSpace(req.Goal)
	if req.Goal == "" {
		jsonErr(w, "goal is required", http.StatusBadRequest)
		return
	}
	if !provider.ValidEffort(req.Effort) {
		jsonErr(w, "invalid effort "+strconv.Quote(req.Effort)+" — valid: "+strings.Join(provider.EffortLevels, ", "), http.StatusBadRequest)
		return
	}
	if err := checkProviderModel(req.Provider, req.Model); err != nil {
		jsonErr(w, err.Error(), http.StatusBadRequest)
		return
	}

	ps, err := state.Init(s.resolveWorkDir(r), req.Goal, req.MaxSteps)
	if err != nil {
		jsonErr(w, "init failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if req.Instructions != "" {
		ps.Instructions = req.Instructions
	}
	if req.Model != "" {
		ps.Model = req.Model
	}
	if req.Effort != "" {
		ps.Effort = req.Effort
	}
	if req.Provider != "" {
		ps.Provider = req.Provider
	}
	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]interface{}{"ok": true, "goal": ps.Goal})
}

// handleGoal returns or updates the project goal.
//
//	GET  /api/goal  -> { "goal": "..." }
//	PUT  /api/goal  -> body { "goal": "..." }; updates the saved project goal
func (s *Server) handleGoal(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	switch r.Method {
	case http.MethodGet:
		ps, err := state.Load(workDir)
		if err != nil {
			jsonErr(w, "load failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		jsonOK(w, map[string]interface{}{"goal": ps.Goal})
	case http.MethodPut, http.MethodPost:
		var req struct {
			Goal string `json:"goal"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		req.Goal = strings.TrimSpace(req.Goal)
		if req.Goal == "" {
			jsonErr(w, "goal cannot be empty", http.StatusBadRequest)
			return
		}
		ps, err := state.Load(workDir)
		if err != nil {
			jsonErr(w, "load failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		old := ps.Goal
		ps.Goal = req.Goal
		if ps.Plan != nil {
			ps.Plan.Goal = req.Goal
		}
		if err := ps.SaveDirect(); err != nil {
			jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		s.broadcastStateDiff(workDir, ps)
		jsonOK(w, map[string]interface{}{"ok": true, "goal": ps.Goal, "previous": old})
	default:
		jsonErr(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleInstructions returns or updates the project instructions/constraints.
//
//	GET          /api/instructions -> { "instructions": "..." }
//	PUT or POST  /api/instructions -> body { "instructions": "..." }
//
// Instructions are stored in ProjectState and prepended to every task prompt.
// The empty string is allowed (clears the field).
func (s *Server) handleInstructions(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	switch r.Method {
	case http.MethodGet:
		ps, err := state.Load(workDir)
		if err != nil {
			jsonErr(w, "load failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		jsonOK(w, map[string]interface{}{"instructions": ps.Instructions})
	case http.MethodPut, http.MethodPost:
		var req struct {
			Instructions string `json:"instructions"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		req.Instructions = strings.TrimSpace(req.Instructions)
		ps, err := state.Load(workDir)
		if err != nil {
			jsonErr(w, "load failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		old := ps.Instructions
		ps.Instructions = req.Instructions
		if err := ps.SaveDirect(); err != nil {
			jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		s.broadcastStateDiff(workDir, ps)
		jsonOK(w, map[string]interface{}{"ok": true, "instructions": ps.Instructions, "previous": old})
	default:
		jsonErr(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleVoice accepts a multipart audio upload, transcribes it with the local
// cloop listen command, and returns the transcription + resolved action.
// POST /api/voice   multipart field: "audio" (binary audio file)
// Optional query params: stt_provider, whisper_model, groq_api_key, dry_run=true
func (s *Server) handleVoice(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	// `cloop listen` runs on the default executor (Task 20354).
	if s.routeDispatch(w, r, "") {
		return
	}

	// Cap the total request body so a client can't spool unbounded data to
	// disk: ParseMultipartForm's argument only bounds the in-memory portion,
	// not the overall upload size. 64 MiB leaves headroom over the 32 MiB
	// memory budget for multipart framing and form fields.
	r.Body = http.MaxBytesReader(w, r.Body, 64<<20)

	// 32 MB max upload.
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeMultipartError(w, err)
		return
	}

	file, fh, err := r.FormFile("audio")
	if err != nil {
		jsonErr(w, "audio field required: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer file.Close()

	// Write to a temp file.
	tmp, err := os.CreateTemp("", "cloop-voice-*-"+fh.Filename)
	if err != nil {
		jsonErr(w, "tmpfile: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, file); err != nil {
		tmp.Close()
		jsonErr(w, "write tmpfile: "+err.Error(), http.StatusInternalServerError)
		return
	}
	tmp.Close()

	// Build cloop listen args.
	// dry_run=false (or execute=true) means the resolved command is actually
	// executed; otherwise we default to --dry-run to just show the intent.
	dryRun := r.FormValue("execute") != "true" && r.FormValue("dry_run") != "false"
	listenArgs := []string{"listen", "--file", tmp.Name()}
	if dryRun {
		listenArgs = append(listenArgs, "--dry-run")
	}

	if v := r.FormValue("stt_provider"); v != "" {
		listenArgs = append(listenArgs, "--stt-provider", v)
	}
	if v := r.FormValue("whisper_model"); v != "" {
		listenArgs = append(listenArgs, "--whisper-model", v)
	}
	// The Groq key travels in the environment, never on the argv: argv is
	// world-readable through /proc/<pid>/cmdline for the lifetime of the
	// child, which is the same reasoning install_script.go already applies
	// to enrollment tokens (Task 20188). `cloop listen` already falls back
	// to GROQ_API_KEY (cmd/listen.go), so no flag is needed.
	var listenEnv []string
	if v := r.FormValue("groq_api_key"); v != "" {
		listenEnv = append(listenEnv, "GROQ_API_KEY="+v)
	}

	// Run cloop listen via the installed binary. Bound by r.Context() so the
	// upload handler doesn't keep the STT subprocess alive after the client
	// gives up, plus a hard timeout in case the STT provider hangs.
	exe := s.selfExe()
	// A lease clearance, not a harness one: transcription calls the hub's
	// speech-to-text provider, not Claude, but its lease still withholds other
	// people's personal Claude credentials (Task 20379).
	out, cmdErr := runCloopSubcommandFor(r.Context(), exe, "", voiceSubprocessTimeout, fixedEnv(listenEnv),
		s.leaseClearanceFor(r, ""), listenArgs...)
	output := strings.TrimSpace(string(out))

	if cmdErr != nil {
		// Return a partial result with the output so the browser can display it.
		jsonOK(w, map[string]interface{}{
			"ok":     false,
			"output": output,
			"error":  cmdErr.Error(),
		})
		return
	}

	jsonOK(w, map[string]interface{}{
		"ok":     true,
		"output": output,
	})
}

// handlePlanChat streams an AI response that is contextualised with the full
// plan (tasks, statuses, annotations) via SSE.
// POST /api/chat/plan  {"message":"...","history":[{"role":"user","content":"..."},...]}
//
// The model call is `cloop plan chat --json` on the project's executor, with
// the caller's Claude account (Task 20442; see model_calls.go). The
// subcommand writes each token its provider streams as a framed chunk line,
// which is relayed here as a `token` event as soon as the executor delivers
// it, and the whole answer last — all a provider that does not stream, or an
// executor that delivers output only at the end, produces, and then the whole
// answer is the one token. A refusal to dispatch is answered before the stream
// starts, with the status its kind carries.
func (s *Server) handlePlanChat(w http.ResponseWriter, r *http.Request) {
	if s.routeDispatch(w, r, s.resolveWorkDir(r)) {
		return
	}
	var req struct {
		Message string             `json:"message"`
		History []chat.PlanMessage `json:"history"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Message) == "" {
		jsonErr(w, "message required", http.StatusBadRequest)
		return
	}
	msg := strings.TrimSpace(req.Message)
	if len(msg) > maxPlanChatMessageBytes {
		jsonErr(w, fmt.Sprintf("message too long (max %d KiB)", maxPlanChatMessageBytes>>10), http.StatusBadRequest)
		return
	}
	history, err := json.Marshal(chat.RecentPlanHistory(req.History, planChatHistoryBytes))
	if err != nil {
		jsonErr(w, "history: "+err.Error(), http.StatusBadRequest)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		jsonErr(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	workDir := s.resolveWorkDir(r)
	clear := s.harnessClearanceFor(r, workDir)
	if s.refuseModelCallDispatch(w, clear) {
		return
	}
	// Where the requirements stand (Task 20463): the assistant names the
	// requirements each task it proposes covers, and the answer's end says
	// which must gaps the proposal leaves open. Best effort.
	reqs, rerr := requirementStatusFor(workDir)
	if rerr != nil {
		fmt.Fprintf(os.Stderr, "ui: plan chat for %s goes without the requirement status: %v\n", workDir, rerr)
	}

	// Start SSE response.
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher.Flush()

	// Derive a cancellable ctx so a wedged-client write can stop the
	// workload instead of letting it keep producing tokens nobody will read.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	relay := &planChatRelay{send: func(token string) {
		d, _ := json.Marshal(map[string]string{"token": token})
		// Per-token write with deadline (sseWriteTimeout). On failure (peer
		// wedged, conn dropped), cancel ctx so the workload is stopped.
		if werr := writeSSE(w, flusher, "event: token\ndata: %s\n\n", d); werr != nil {
			cancel()
		}
	}}
	args := append([]string{"plan", "chat", "--message=" + msg, "--history=" + string(history),
		"--timeout", planChatCallTimeout.String(), "--json"}, requirementsStatusArgs(reqs)...)
	out, callErr := streamCloopSubcommandFor(ctx, s.selfExe(), workDir, planChatDispatchTimeout,
		s.claudeEnvResolver(r), clear, relay.write, args...)
	if callErr != nil && ctx.Err() == nil && relay.sent.Len() == 0 && refusedStatusArg(out, args) {
		// A cloop older than the requirement status refused it before
		// answering: asked again without it.
		out, callErr = streamCloopSubcommandFor(ctx, s.selfExe(), workDir, planChatDispatchTimeout,
			s.claudeEnvResolver(r), clear, relay.write, args[:len(args)-1]...)
	}
	if ctx.Err() != nil {
		return // the client went away, or stopped reading: nobody is there to tell
	}

	answer, failure := planChatOutcome(out, callErr)
	if failure != "" {
		d, _ := json.Marshal(map[string]string{"error": failure})
		_ = writeSSE(w, flusher, "event: error\ndata: %s\n\n", d)
		return
	}
	// What the stream did not carry: all of it from a provider that does not
	// stream, the rest of it if chunks were lost on the way.
	if rest, ok := strings.CutPrefix(answer, relay.sent.String()); ok && rest != "" {
		relay.send(rest)
	}
	done, _ := json.Marshal(planChatProposals(answer, reqs))
	_ = writeSSE(w, flusher, "event: done\ndata: %s\n\n", done)
}

// planChatDone is what the end of a plan-assistant answer says beyond its
// text (Task 20463): the tasks it proposed, each with the requirements it
// covers, and the approved must requirements with an open gap that none of
// them — and no open task — closes. Text is the answer without the block
// that listed the proposals. Empty when the answer proposed nothing.
type planChatDone struct {
	Text      string             `json:"text,omitempty"`
	Proposals []planChatProposal `json:"proposals,omitempty"`
	Uncovered []suggestReqRef    `json:"uncovered,omitempty"`
}

type planChatProposal struct {
	Title        string          `json:"title"`
	Requirements []suggestReqRef `json:"requirements"`
}

// planChatProposals reads the tasks answer proposes (requirements.
// ParseProposedTasks) and holds what each says it covers to reqs: approved
// requirements only, never a draft or a deprecated one.
func planChatProposals(answer string, reqs requirements.StatusSummary) planChatDone {
	text, proposed := requirements.ParseProposedTasks(answer)
	if len(proposed) == 0 {
		return planChatDone{}
	}
	out := planChatDone{Text: text, Proposals: make([]planChatProposal, 0, len(proposed)), Uncovered: []suggestReqRef{}}
	var links [][]int
	for _, p := range proposed {
		ids := reqs.KeepLinks(p.Requirements, false)
		links = append(links, ids)
		cp := planChatProposal{Title: p.Title, Requirements: []suggestReqRef{}}
		for _, id := range ids {
			st, _ := reqs.Lookup(id)
			cp.Requirements = append(cp.Requirements, suggestReqRef{ID: id, Title: st.Title, Priority: st.Priority})
		}
		out.Proposals = append(out.Proposals, cp)
	}
	for _, st := range reqs.UncoveredMusts(links...) {
		out.Uncovered = append(out.Uncovered, suggestReqRef{ID: st.ID, Title: st.Title, Priority: st.Priority, Gap: true})
	}
	return out
}

// planChatRelay turns the subcommand's output, as the executor delivers it,
// into tokens: it reassembles lines and sends the token of each framed chunk
// line. Everything else on the stream — diagnostics, the final frame — is left
// to planChatOutcome.
type planChatRelay struct {
	send    func(string)
	pending []byte
	sent    strings.Builder
}

func (p *planChatRelay) write(text string) {
	p.pending = append(p.pending, text...)
	for {
		nl := bytes.IndexByte(p.pending, '\n')
		if nl < 0 {
			// Bounded: an unfinished line this long is no chunk worth
			// waiting for, and the final frame still carries the answer.
			if len(p.pending) > maxPlanChatLineBytes {
				p.pending = p.pending[:0]
			}
			return
		}
		line := p.pending[:nl]
		p.pending = p.pending[nl+1:]
		payload, ok := clijson.ChunkPayload(line)
		if !ok {
			continue
		}
		var chunk struct {
			Token string `json:"token"`
		}
		if json.Unmarshal(payload, &chunk) != nil || chunk.Token == "" {
			continue
		}
		p.sent.WriteString(chunk.Token)
		p.send(chunk.Token)
	}
}

// planChatOutcome reads the plan assistant's answer from the subcommand's
// output, or why there is none.
func planChatOutcome(out []byte, callErr error) (answer, failure string) {
	var res struct {
		Answer string `json:"answer"`
		Error  string `json:"error"`
	}
	if payload, err := clijson.Extract(out); err == nil && json.Unmarshal(payload, &res) == nil {
		if res.Error != "" {
			return "", res.Error
		}
		if callErr == nil {
			return res.Answer, ""
		}
	}
	if callErr != nil {
		return "", modelCallReason(out, callErr)
	}
	return "", "the assistant returned no answer"
}

// handleReset resets the project state by running `cloop reset`.
func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	if !requirePOST(w, r) {
		return
	}
	// Dispatched like a run, so it goes where a run would (Task 20354).
	if s.routeDispatch(w, r, s.resolveWorkDir(r)) {
		return
	}
	exe := s.selfExe()
	resetDir := s.resolveWorkDir(r)
	out, err := runCloopSubcommandFor(r.Context(), exe, resetDir, resetSubprocessTimeout, nil,
		s.leaseClearanceFor(r, resetDir), "reset")
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		jsonErr(w, msg, http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// ── multi-project handlers ────────────────────────────────────────────────────

// projectsSnapshot returns a copy of s.Projects that is safe to range over
// without holding projectsMu, so readers never observe removeProjectsFlag's
// in-place compaction mid-iteration.
func (s *Server) projectsSnapshot() []string {
	s.projectsMu.RLock()
	defer s.projectsMu.RUnlock()
	return append([]string(nil), s.Projects...)
}

// allProjectEntries returns the union of Projects flag paths + registry.
func (s *Server) allProjectEntries() []multiui.ProjectEntry {
	seen := make(map[string]bool)
	var entries []multiui.ProjectEntry

	// Paths from persistent registry (~/.cloop/projects.json), read up front
	// so the synthesized entries below can adopt the view preferences stored
	// against the same path. WorkDir and --projects paths are commonly
	// registered as well, and they are listed from those flags first — the
	// registry row is then skipped below as a duplicate, which would drop
	// its HiddenFor and make "hide" silently fail for precisely the project
	// a single-project deployment was launched on.
	registered, _ := multiui.Load()
	hiddenFor := make(map[string][]string, len(registered))
	for _, e := range registered {
		if len(e.HiddenFor) == 0 {
			continue
		}
		if abs, err := filepath.Abs(e.Path); err == nil {
			hiddenFor[abs] = e.HiddenFor
		}
	}

	// Always include current WorkDir as the "primary" project.
	if s.WorkDir != "" {
		abs, _ := filepath.Abs(s.WorkDir)
		if !seen[abs] {
			seen[abs] = true
			entries = append(entries, multiui.ProjectEntry{
				Name:      filepath.Base(abs),
				Path:      abs,
				HiddenFor: hiddenFor[abs],
			})
		}
	}

	// Paths from --projects / --scan flags.
	for _, p := range s.projectsSnapshot() {
		abs, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		if seen[abs] {
			continue
		}
		if _, _, isFeature := feature.ParentOf(abs); isFeature {
			continue // features are discovered under their parent, below
		}
		seen[abs] = true
		entries = append(entries, multiui.ProjectEntry{
			Name:      filepath.Base(abs),
			Path:      abs,
			HiddenFor: hiddenFor[abs],
		})
	}

	for _, e := range registered {
		abs, err := filepath.Abs(e.Path)
		if err != nil {
			continue
		}
		if seen[abs] {
			continue
		}
		if _, _, isFeature := feature.ParentOf(abs); isFeature {
			// A feature registered by hand would be listed with an owner of
			// its own and no parent — a second identity for the same
			// directory. It is listed once, below, as its parent's.
			continue
		}
		seen[abs] = true
		name := e.Name
		if name == "" {
			name = filepath.Base(abs)
		}
		entries = append(entries, multiui.ProjectEntry{Name: name, Path: abs, Owner: e.Owner, HiddenFor: e.HiddenFor})
	}

	// Features last (Task 20341), so creating one never renumbers a project.
	return appendFeatureEntries(entries, seen)
}

// cachedProjectView returns the cached project statuses together with the
// registry entries they were built from. Every per-recipient filter takes
// both from here so the metadata always describes the statuses being
// filtered.
//
// A project whose run is in flight on a machine that works on its own copy is
// described as that run, as /api/state describes it (Task 20514,
// seeded_list.go): over the cache, never in it, so every reader of the list —
// the grid, the switcher, the feature chips, the glasses, the pushes — sees
// the run, and stale-run detection, which reads the cache, still sees the
// record.
func (s *Server) cachedProjectView() ([]multiui.ProjectEntry, []multiui.ProjectStatus) {
	entries, statuses, _ := s.projectView()
	return entries, statuses
}

// projectView is cachedProjectView with the signature of what it says about
// seeded runs in flight, which the project watcher compares between ticks.
func (s *Server) projectView() ([]multiui.ProjectEntry, []multiui.ProjectStatus, string) {
	s.projMu.RLock()
	entries, statuses := s.projEntries, s.projStatuses
	s.projMu.RUnlock()
	statuses, seeded := s.seededRunViews(statuses)
	return entries, statuses, seeded
}

// entrySetChanged reports whether entries lists different projects, or the
// same ones in a different order, than the statuses currently cached.
func (s *Server) entrySetChanged(entries []multiui.ProjectEntry) bool {
	s.projMu.RLock()
	defer s.projMu.RUnlock()
	if len(entries) != len(s.projEntries) {
		return true
	}
	for i := range entries {
		if entries[i].Path != s.projEntries[i].Path || entries[i].Name != s.projEntries[i].Name {
			return true
		}
	}
	return false
}

// cachedRunningClaims returns the set of project paths whose *persisted* status
// claims a run is in flight. It is a claim rather than a fact: the status is
// written by the run and cleared by the run, so it survives a run that was
// killed before it could clear anything. Comparing it against actual liveness
// is what stale detection is.
func (s *Server) cachedRunningClaims() map[string]struct{} {
	s.projMu.RLock()
	defer s.projMu.RUnlock()
	claims := make(map[string]struct{})
	for _, st := range s.projStatuses {
		if state.ClaimsLiveRun(st.Status, st.PauseReason) {
			claims[st.Path] = struct{}{}
		}
	}
	return claims
}

// livenessMoved reports whether any cached project status disagrees with this
// tick's scan about whether a run is executing the project. running is keyed
// by the paths the scan covered; a status for a path it did not cover is left
// to the membership check, which notices the project left the list.
func (s *Server) livenessMoved(running map[string]bool) bool {
	s.projMu.RLock()
	defer s.projMu.RUnlock()
	for _, st := range s.projStatuses {
		if live, scanned := running[st.Path]; scanned && live != st.Running {
			return true
		}
	}
	return false
}

// refreshProjectStatuses rebuilds the projStatuses cache from disk, reloading
// every project.
func (s *Server) refreshProjectStatuses() {
	s.refreshProjectStatusesUsing(s.allProjectEntries(), s.scanRunning(), nil)
}

// refreshProjectStatusesUsing rebuilds the projStatuses cache for a caller that
// has already listed the projects and scanned for running processes.
//
// Two reasons it takes both. The scan, because GetStatus determines liveness by
// walking /proc — rebuilding the cache the obvious way walked it once per
// registered project, which on the sweep's path was a second full
// (projects × processes) pass on top of the one the sweep already did.
//
// And changed, because a project whose state has not been written cannot have a
// new status to read. Reloading it anyway meant that one tenant saving a task
// opened, migrated and queried every other tenant's database — the cost of a
// single active project scaled with how many idle ones it had for company. A
// nil changed set reloads everything, which is what a caller with no idea what
// moved has to do.
//
// The reused entries still get their liveness and their health re-derived:
// liveness moves without the project's state moving, and health follows it.
func (s *Server) refreshProjectStatusesUsing(entries []multiui.ProjectEntry, live multiui.RunningDirs, changed map[string]struct{}) {
	var cached map[string]multiui.ProjectStatus
	if changed != nil {
		s.projMu.RLock()
		cached = make(map[string]multiui.ProjectStatus, len(s.projStatuses))
		for _, st := range s.projStatuses {
			cached[st.Path] = st
		}
		s.projMu.RUnlock()
	}

	statuses := make([]multiui.ProjectStatus, 0, len(entries))
	for _, e := range entries {
		running := live.Contains(e.Path)
		if _, dirty := changed[e.Path]; !dirty {
			if prev, ok := cached[e.Path]; ok {
				// Entry metadata is authoritative from the registry, not from
				// whatever it was when the project was last loaded.
				prev.Name, prev.Path, prev.Parent = e.Name, e.Path, e.Parent
				prev.Running = running
				prev.RefreshHealth()
				statuses = append(statuses, prev)
				continue
			}
		}
		statuses = append(statuses, multiui.GetStatusUsing(e, running))
	}
	// Rows the hub will not run are flagged, never dropped: the list is the
	// index space every /api/projects/{idx} call addresses (Task 20418).
	flags := s.confinementFlags(entries)
	for i := range statuses {
		statuses[i].Confinement = flags[statuses[i].Path]
	}

	s.projMu.Lock()
	s.projStatuses = statuses
	s.projEntries = entries
	s.projMu.Unlock()
}

// subscribedPaths returns the set of project paths with at least one live
// WebSocket subscriber, read under a single lock rather than one per project.
func (s *Server) subscribedPaths() map[string]struct{} {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()
	paths := make(map[string]struct{}, len(s.hubClients))
	for path, clients := range s.hubClients {
		if len(clients) > 0 {
			paths[path] = struct{}{}
		}
	}
	return paths
}

// runStateSnapshot copies the last run state this server broadcast, for every
// project it has ever broadcast one for. The sweep reads it once per tick
// instead of taking runStateMu twice per project.
func (s *Server) runStateSnapshot() map[string]bool {
	s.runStateMu.Lock()
	defer s.runStateMu.Unlock()
	snap := make(map[string]bool, len(s.runStates))
	for path, running := range s.runStates {
		snap[path] = running
	}
	return snap
}

// stateModTime returns the newest modification time across every file a
// project's state can land in, and whether any of them exist.
//
// All of them, because looking at only one is how a live project reads as an
// idle one. The database runs in WAL mode, so a commit lands in state.db-wal
// and does not touch state.db at all until something checkpoints — and while
// any reader holds the database open, nothing does. Statting state.db alone
// therefore reports a project as unchanged through an entire run, which is
// what left the dashboard showing state minutes old until somebody pressed
// refresh (Task 20209).
// State lives in state.db (SQLite); state.json is the legacy pre-migration
// format, kept as a fallback so the watchers still fire for a project that was
// never migrated.
func stateModTime(dir string) (time.Time, bool) {
	dbPath := state.StateDBPath(dir)
	var newest time.Time
	var found bool
	// A feature's record changes without its state doing so — a pull request
	// being opened is the common case — and the dashboard shows it.
	for _, path := range []string{dbPath, dbPath + "-wal", state.StatePath(dir), feature.MetaPath(dir)} {
		fi, err := os.Stat(path)
		if err != nil {
			continue
		}
		found = true
		if fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	return newest, found
}

// watchProjects polls state files for all registered projects and broadcasts
// updates to SSE clients on change. It returns when ctx is cancelled so Run
// can shut down cleanly instead of leaking the polling goroutine.
func (s *Server) watchProjects(ctx context.Context) {
	sw := newProjectSweep()
	s.refreshProjectStatuses()

	// Resolve anything a run left stranded while this hub was down. The
	// per-tick edge below cannot see those: it needs a previous run state, and
	// a hub that has just started has none.
	s.reconcileDeadRunsOnStartup()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		func() {
			defer recoverGoroutine("watchProjects iteration")
			s.sweepProjectsTick(sw, time.Now())
		}()
	}
}

// projectSweep is the watcher goroutine's carry-over between ticks.
//
// It lives here rather than on Server because nothing outside that one
// goroutine reads it, so none of it needs a lock — and because
// sweepProjectsTick has to be callable from a benchmark with state that starts
// empty and stays private to the caller.
type projectSweep struct {
	// lastMod is the newest state-file timestamp seen for each project. It is
	// what turns a stat into a change event.
	lastMod map[string]time.Time
	// reconcileAt holds, per project, the earliest time at which the sweep may
	// act on a persisted "running" that has nothing behind it — first to wait
	// out a transient /proc miss, then to space out retries for a repair that
	// cannot be applied.
	reconcileAt map[string]time.Time
	// nextStat holds, per dormant project, the earliest time at which its
	// state files are worth statting again. See statDue.
	nextStat map[string]time.Time
	// seeded is what the list last pushed by this sweep said about seeded
	// runs in flight (projectView): a device's progress changes the list
	// without any file here changing, so it is compared on every tick.
	seeded string
}

func newProjectSweep() *projectSweep {
	return &projectSweep{
		lastMod:     make(map[string]time.Time),
		reconcileAt: make(map[string]time.Time),
		nextStat:    make(map[string]time.Time),
	}
}

// statBackoffAfter is how long a project's state must have gone untouched
// before the sweep stops statting it on every tick.
//
// Well beyond any gap a live run leaves between writes, so a project that is
// merely between steps is never mistaken for a dormant one.
const statBackoffAfter = 10 * time.Minute

// statBackoff is how often a dormant project is statted instead.
const statBackoff = 30 * time.Second

// statDue reports whether this tick should stat path's state files.
//
// Every project is statted on every tick unless it is demonstrably dormant:
// nothing running in it, nobody watching it, and nothing written to it for
// statBackoffAfter. Those three are what make a deferral unobservable.
//
// A project that starts or stops is unaffected, because neither is detected
// here: liveness comes from the per-tick process scan, which is never deferred,
// and a project found running is put straight back on the fast cadence. The
// same holds the moment anyone opens it. What a deferral can delay is a state
// file written from outside this hub — a CLI `cloop task add` against a project
// that has been idle for ten minutes and that nobody has open — which surfaces
// within statBackoff instead of within a tick.
func (sw *projectSweep) statDue(path string, now time.Time, running bool, subscribed map[string]struct{}) bool {
	last, seen := sw.lastMod[path]
	if !seen || running {
		// Never looked at it, or there is a run behind it writing state.
		delete(sw.nextStat, path)
		return true
	}
	if _, watched := subscribed[path]; watched {
		delete(sw.nextStat, path)
		return true
	}
	if now.Sub(last) < statBackoffAfter {
		delete(sw.nextStat, path)
		return true
	}
	if due, deferred := sw.nextStat[path]; deferred && now.Before(due) {
		return false
	}
	sw.nextStat[path] = now.Add(statBackoff)
	return true
}

// invalidate puts path back on the fast cadence and makes its next stat report
// a change.
//
// Called when the sweep itself has written to a project, which is the one write
// a deferral could otherwise hide: a repair happens because nothing is running
// and nobody is watching, which is exactly the state that qualifies a project
// for backoff, so without this the dashboard could keep showing a run that the
// sweep had already cleaned up.
func (sw *projectSweep) invalidate(path string) {
	delete(sw.nextStat, path)
	delete(sw.lastMod, path)
}

// sweepProjectsTick is one iteration of the watcher loop, split out from
// watchProjects so its cost can be measured (BenchmarkWatchProjectsTick) rather
// than argued about. now is passed in so tests can drive the grace timers
// without sleeping.
func (s *Server) sweepProjectsTick(sw *projectSweep, now time.Time) {
	reconcileAt := sw.reconcileAt

	// One registry read per tick. The two passes below used to call this
	// separately, which read and parsed ~/.cloop/projects.json twice every two
	// seconds for a list that cannot change in between.
	entries := s.allProjectEntries()

	// One process-table walk per tick, shared by both passes and by the status
	// refresh. Each pass used to ask per project, and every one of those
	// questions walked the whole of /proc. Plus the runs other hub members are
	// streaming (Task 20354), which no walk of this process table can find.
	live := s.scanRunning()
	// A member that stopped owning a run it streams (another member adopted
	// it) lets it go here if the handover message was missed.
	s.verifyRunOwnership()
	s.maybeAdoptOrphanedRuns(now)
	// A run this member follows whose session a failover claim took, by the
	// session store — the claim's process may be another member, and its
	// message saying so may not have arrived (Task 20396).
	s.maybeSweepLostRuns(now)
	s.maybeSweepProxySessionRecords(now)
	running := make(map[string]bool, len(entries))
	for _, e := range entries {
		running[e.Path] = live.Contains(e.Path)
	}

	// Which projects somebody actually has open, read once rather than under a
	// fresh lock per changed project. Used both to push diffs and to keep a
	// watched project on the fast stat cadence.
	subscribed := s.subscribedPaths()

	var changedPaths []string
	changed := make(map[string]struct{})
	// A project or feature that disappeared from the list produces no state
	// change to notice — its files are simply no longer looked at — so the
	// cached statuses would keep describing it until something else moved.
	// Features are removed far more often than projects, from the dashboard
	// and from terminals alike, so the membership itself is compared.
	listChanged := s.entrySetChanged(entries)
	if listChanged {
		// A project came or went: the candidates every open Readers
		// section offers, and the projects its lists may name, with it
		// (Task 20503).
		s.readersRefreshAll()
		s.egressRefreshAll()
	}
	// Liveness moves without the state moving: a run killed outright writes
	// nothing on its way out, and one started from a terminal is seen here
	// before its first write. A project's Running flag and its health both
	// follow liveness (Task 20479), so a cached status the scan contradicts
	// is republished even though nothing needs reloading.
	livenessMoved := s.livenessMoved(running)
	for _, e := range entries {
		if !sw.statDue(e.Path, now, running[e.Path], subscribed) {
			continue
		}
		mod, ok := stateModTime(e.Path)
		if !ok {
			// The state files have gone — a project deleted or replaced
			// underneath the hub. Treat the disappearance as a change so the
			// project is reloaded once and stops reporting the task counts of
			// a database that is no longer there. Reloading everything on any
			// change used to do this as a side effect; the incremental refresh
			// has to mean it.
			if _, tracked := sw.lastMod[e.Path]; tracked {
				delete(sw.lastMod, e.Path)
				changedPaths = append(changedPaths, e.Path)
				changed[e.Path] = struct{}{}
			}
			continue
		}
		prev := sw.lastMod[e.Path]
		if !mod.Equal(prev) {
			sw.lastMod[e.Path] = mod
			changedPaths = append(changedPaths, e.Path)
			changed[e.Path] = struct{}{}
		}
	}
	primaryAbs, _ := filepath.Abs(s.WorkDir)
	pushed := false
	if len(changedPaths) > 0 || listChanged || livenessMoved {
		s.refreshProjectStatusesUsing(entries, live, changed)
		sw.seeded = s.pushProjects()
		pushed = true

		// Task 20134: push a state_diff for every project whose state
		// file changed so subscribers receive the delta over WebSocket
		// without having to refetch /api/state. Primary project diffs
		// are already handled by watchState (1s cadence); skipping it
		// here avoids a duplicate cache lookup. Only load state for
		// projects with active WebSocket subscribers to keep the
		// secondary-project case zero-cost when nobody is watching.
		for _, path := range changedPaths {
			if path == primaryAbs {
				continue
			}
			var plan *pm.Plan
			if _, hasSubs := subscribed[path]; hasSubs {
				if ps, err := state.LoadLite(path); err == nil {
					s.broadcastStateDiff(path, ps)
					// The coverage of the plan the dashboard shows, as
					// watchState pushes it for the primary project and the
					// Requirements tab reads it (Task 20518).
					view := *ps
					s.overlaySeededRunPlan(path, &view)
					plan = view.Plan
				}
			}
			// The journal rows behind the same change (Task 20384), to
			// WebSocket and SSE subscribers alike; nothing is read for a
			// project nobody has open.
			s.pushHistory(path)
			// The spec coverage, when the change moved it (Task 20465):
			// likewise only for a project somebody has open.
			s.pushCoverage(path, plan)
		}
	}

	// A project whose run is on an executor that cannot read this filesystem
	// changes without its state file changing: the run's plan lives on the
	// device, and the hub's view of it is the reports the run sends while it
	// works (Task 50). So such a project is diffed on every tick somebody has
	// it open, whatever its files did. broadcastStateDiff sends nothing when
	// the diff is empty, which is most ticks. The primary project is left to
	// watchState, which does the same on a faster cadence.
	for path := range subscribed {
		if _, did := changed[path]; did {
			continue
		}
		if path == primaryAbs {
			continue
		}
		if !s.seededRunInFlight(path) {
			continue
		}
		if ps, err := state.LoadLite(path); err == nil {
			s.broadcastStateDiff(path, ps)
		}
	}

	// The same is true of the projects list, whose card for such a project
	// counts the plan the device reports and says the project is running
	// (Task 20514): pushed when what the list says about seeded runs moved,
	// whoever has it open, and not on a tick that pushed it already.
	if !pushed {
		if _, _, seeded := s.projectView(); seeded != sw.seeded {
			sw.seeded = s.pushProjects()
		}
	}

	// Independently of state-file changes, sample running status for each
	// project so externally-started cloop processes flip the Run/Stop
	// buttons without the client having to poll /api/livelog. handleRun
	// already pushes a forced run_state on internal start; this loop
	// catches in-flight transitions and externally-started runs.
	//
	// A running→stopped transition is also the moment to resolve what
	// the departed run left behind — a task marked in_progress that
	// nothing intends to finish, and a project status that still says
	// "running". Tested before the broadcast, which is what updates the
	// previous-state map the edge is read from.
	//
	// The edge is not the only trigger, because it only fires for a run
	// this hub watched die. A run that was already gone when the hub
	// first looked — started from the CLI, or outliving a hub restart
	// by less than a tick — produces no transition, and before this
	// sweep such a project stayed "running" on the dashboard until
	// somebody pressed Stop and was told the state had been stale all
	// along. So a persisted "running" with nothing behind it is itself
	// a trigger, held for staleRunGrace first because, unlike the edge,
	// it rests on the absence of evidence.
	//
	// That second trigger reads the persisted status from the status
	// cache rather than from disk. The cache is rebuilt whenever a
	// project's state file changes, so it cannot miss a run starting —
	// and reading it costs nothing, where a per-project LoadLite every
	// two seconds would put the whole registry back on the I/O path
	// this loop was pulled off (Task 20125).
	claimsRunning := s.cachedRunningClaims()
	// The previous run state for every project, read once. Taking
	// runStateMu twice per project per tick (wasRunning, then
	// broadcastRunState) put every tenant on a lock that every
	// WebSocket handshake also takes.
	prevStates := s.runStateSnapshot()
	armed := make(map[string]struct{}, len(reconcileAt))
	for _, e := range entries {
		isRunning := running[e.Path]
		prev, known := prevStates[e.Path]
		_, claimed := claimsRunning[e.Path]
		switch {
		case isRunning:
			delete(reconcileAt, e.Path)
		case known && prev:
			// Watched it stop: positive evidence, so no grace needed.
			// Checked before the status claim, because a run can strand
			// a task without stranding the project status and that task
			// still has to be resolved.
			delete(reconcileAt, e.Path)
			s.reconcileDeadRun(e.Path, runVerdict{})
			sw.invalidate(e.Path)
			// A run started outside this hub — `cloop run` in a terminal —
			// ends here rather than in runEnded, and a completed feature
			// that asked for its pull request should get it either way.
			s.maybeAutoOpenFeaturePR(e.Path)
		case !claimed:
			delete(reconcileAt, e.Path)
		default:
			due, armedAlready := reconcileAt[e.Path]
			if !armedAlready {
				reconcileAt[e.Path] = now.Add(staleRunGrace)
			} else if !now.Before(due) {
				s.reconcileDeadRun(e.Path, runVerdict{})
				sw.invalidate(e.Path)
				// Re-arm rather than clear. A successful repair takes
				// the project out of claimsRunning on the next tick and
				// the entry goes with it; one that could not be applied
				// — a state file pointing elsewhere, an unreadable
				// database — would otherwise be retried, with a full
				// state load and a warning, on every single tick.
				reconcileAt[e.Path] = now.Add(staleRunRetry)
			}
			armed[e.Path] = struct{}{}
		}
		// Edge-triggered: broadcastRunState suppresses repeats itself,
		// but reaching it meant a lock, a marshal-guard and a map write
		// per project per tick regardless. Transitions are rare, so
		// testing the edge here is what makes an idle tenant free.
		if !known || prev != isRunning {
			s.broadcastRunState(e.Path, isRunning, false)
		}
	}
	// Drop carry-over for projects that have since been deregistered,
	// so the maps stay bounded by what is on the dashboard now. running
	// is keyed by exactly this tick's entries, which makes it the
	// membership test for all three.
	for path := range reconcileAt {
		if _, ok := armed[path]; !ok {
			delete(reconcileAt, path)
		}
	}
	for path := range sw.nextStat {
		if _, ok := running[path]; !ok {
			delete(sw.nextStat, path)
		}
	}
	for path := range sw.lastMod {
		if _, ok := running[path]; !ok {
			delete(sw.lastMod, path)
		}
	}
}

// broadcastProjectsUpdate sends the updated project statuses to SSE and
// WebSocket clients. With OIDC enabled each client receives the list
// filtered to what its session user may see; payloads are marshalled once
// per distinct visibility (not once per client). Clients that see the same
// projects and have hidden the same ones share one payload.
func (s *Server) broadcastProjectsUpdate() {
	s.pushProjects()
}

// pushProjects is broadcastProjectsUpdate, returning the signature of what the
// list it pushed said about seeded runs in flight (projectView).
func (s *Server) pushProjects() (seeded string) {
	entries, statuses, seeded := s.projectView()

	anyHidden := entriesHaveHidden(entries)
	payloads := make(map[string][]byte, 1)
	payloadFor := func(user *oidcauth.Identity, tok *apitoken.Token) []byte {
		key := s.projectsPayloadKey(user, tok, anyHidden)
		if p, ok := payloads[key]; ok {
			return p
		}
		visible, stats := s.filterStatusesForRecipient(user, tok, entries, statuses)
		visible = s.withMoving(visible)
		p, err := json.Marshal(map[string]interface{}{
			"projects": visible,
			"stats":    stats,
			// As GET /api/projects says it, for this recipient (Task 20508).
			"multi_project": s.multiProjectFor(visible),
		})
		if err != nil {
			p = nil
		}
		payloads[key] = p
		return p
	}
	// Pre-warm the unfiltered payload outside the client locks — it serves
	// every client when OIDC is off (and all token/admin clients otherwise).
	if payloadFor(nil, nil) == nil && !s.oidcEnabled() {
		return seeded
	}

	// The payloads are worked out with no client lock held: filtering per
	// recipient can read the membership and role tables (Task 20366), and a
	// broadcast must not hold every socket hostage to a database wait. The
	// clients are listed, then sent to under the lock if they are still there.
	s.mu.Lock()
	sse := make([]*sseClient, 0, len(s.clients))
	for c := range s.clients {
		sse = append(sse, c)
	}
	s.mu.Unlock()
	s.hubMu.Lock()
	hubs := make([]*hubClient, 0, 8)
	for _, clients := range s.hubClients {
		for hc := range clients {
			hubs = append(hubs, hc)
		}
	}
	s.hubMu.Unlock()
	ssePayloads := make([][]byte, len(sse))
	for i, c := range sse {
		ssePayloads[i] = payloadFor(c.user, c.token)
	}
	hubPayloads := make([][]byte, len(hubs))
	for i, hc := range hubs {
		hubPayloads[i] = payloadFor(hc.user, hc.token)
	}

	s.mu.Lock()
	for i, c := range sse {
		if _, still := s.clients[c]; still && ssePayloads[i] != nil {
			s.sendSSEOrLag(c, sseEvent{Event: "projects", Data: string(ssePayloads[i])})
		}
	}
	s.mu.Unlock()
	s.hubMu.Lock()
	present := make(map[*hubClient]bool, len(hubs))
	for _, clients := range s.hubClients {
		for hc := range clients {
			present[hc] = true
		}
	}
	for i, hc := range hubs {
		if present[hc] && hubPayloads[i] != nil {
			s.sendOrLag(hc, wsMessage{Type: "projects", Data: json.RawMessage(hubPayloads[i])})
		}
	}
	s.hubMu.Unlock()
	return seeded
}

// handleQueue returns recent entries from the central work queue scoped
// to the resolved project workdir. Every PM task execution, auto-heal retry,
// evolve discovery cycle, and externally-merged task is recorded here so the
// UI can render a single auditable activity log.
//
// Query params:
//   - project_idx: index into the multi-project registry (resolved by resolveWorkDir)
//   - limit: max rows (default defaultQueueLimit, hard cap maxQueueLimit)
//   - offset: pagination offset (default 0)
//   - status: filter by lifecycle state (queued|running|done|failed|skipped)
//   - kind:   filter by entry kind (task|heal|evolve|external|session)
//   - task_id: filter rows tied to a specific plan task id
//
// Row bounds for /api/queue, previously documented but never enforced.
const (
	defaultQueueLimit = 200
	maxQueueLimit     = 1000
)

func (s *Server) handleQueue(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	q, err := taskqueue.Open(workDir)
	if err != nil {
		jsonErr(w, "queue unavailable: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer q.Close()

	opts := taskqueue.ListOptions{Limit: defaultQueueLimit}
	qs := r.URL.Query()
	if v := qs.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			opts.Limit = n
		}
	}
	// The doc comment above has always promised this cap; the handler never
	// implemented it, leaving pkg/taskqueue's 5000 as the real bound and the
	// echoed value a fiction (Task 20188).
	if opts.Limit > maxQueueLimit {
		opts.Limit = maxQueueLimit
	}
	if v := qs.Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			opts.Offset = n
		}
	}
	if v := qs.Get("status"); v != "" {
		opts.Status = taskqueue.Status(v)
	}
	if v := qs.Get("kind"); v != "" {
		opts.Kind = taskqueue.Kind(v)
	}
	if v := qs.Get("task_id"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			opts.TaskID = n
		}
	}

	entries, err := q.List(opts)
	if err != nil {
		jsonErr(w, "queue list failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if entries == nil {
		entries = []taskqueue.Entry{}
	}
	jsonOK(w, map[string]interface{}{
		"entries": entries,
		"limit":   opts.Limit,
		"offset":  opts.Offset,
	})
}

// handleQueueStats returns counts of queue rows grouped by lifecycle status
// (queued/running/done/failed/skipped) for the resolved project workdir.
// The Web UI uses this to render the queue header summary without fetching
// the full entry list.
func (s *Server) handleQueueStats(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	q, err := taskqueue.Open(workDir)
	if err != nil {
		jsonErr(w, "queue unavailable: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer q.Close()

	stats, err := q.Stats()
	if err != nil {
		jsonErr(w, "queue stats failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	out := map[string]int{
		"queued":  stats[taskqueue.StatusQueued],
		"running": stats[taskqueue.StatusRunning],
		"done":    stats[taskqueue.StatusDone],
		"failed":  stats[taskqueue.StatusFailed],
		"skipped": stats[taskqueue.StatusSkipped],
	}
	jsonOK(w, out)
}

// replayRunSummary is the wire-format of one replay row in a list response.
// Long fields (prompt, outputs) are omitted from the list to keep payloads
// small; the detail endpoint returns the full row.
type replayRunSummary struct {
	ID                   int64   `json:"id"`
	CreatedAt            string  `json:"created_at"`
	TaskID               int     `json:"task_id"`
	TaskTitle            string  `json:"task_title"`
	OriginalProvider     string  `json:"original_provider"`
	OriginalModel        string  `json:"original_model"`
	TargetProvider       string  `json:"target_provider"`
	TargetModel          string  `json:"target_model"`
	SimilarityScore      float64 `json:"similarity_score"`
	EquivalenceScore     int     `json:"equivalence_score"`
	EquivalenceRationale string  `json:"equivalence_rationale,omitempty"`
	DurationMS           int64   `json:"duration_ms"`
	InputTokens          int     `json:"input_tokens"`
	OutputTokens         int     `json:"output_tokens"`
	Error                string  `json:"error,omitempty"`
}

// handleReplayRunsList returns the replay history for the project.
// Optional ?task_id=N filters to one task; ?limit=N caps the result count
// (default 100, max 500).
func (s *Server) handleReplayRunsList(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)

	taskID := 0
	if v := r.URL.Query().Get("task_id"); v != "" {
		if id, err := strconv.Atoi(v); err == nil && id > 0 {
			taskID = id
		}
	}
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			if n > 500 {
				n = 500
			}
			limit = n
		}
	}

	rows, err := taskreplay.ListRuns(workDir, taskID, limit)
	if err != nil {
		jsonErr(w, "list replay runs: "+err.Error(), http.StatusInternalServerError)
		return
	}

	out := make([]replayRunSummary, 0, len(rows))
	for _, run := range rows {
		out = append(out, replayRunSummary{
			ID:                   run.ID,
			CreatedAt:            run.CreatedAt.Format(time.RFC3339),
			TaskID:               run.TaskID,
			TaskTitle:            run.TaskTitle,
			OriginalProvider:     run.OriginalProvider,
			OriginalModel:        run.OriginalModel,
			TargetProvider:       run.TargetProvider,
			TargetModel:          run.TargetModel,
			SimilarityScore:      run.SimilarityScore,
			EquivalenceScore:     run.EquivalenceScore,
			EquivalenceRationale: run.EquivalenceRationale,
			DurationMS:           run.DurationMS,
			InputTokens:          run.InputTokens,
			OutputTokens:         run.OutputTokens,
			Error:                run.Error,
		})
	}
	jsonOK(w, map[string]interface{}{"runs": out, "count": len(out)})
}

// handleReplayRunGet returns a single replay row including the full prompt,
// original output, and replayed output for the side-by-side diff view.
func (s *Server) handleReplayRunGet(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		jsonErr(w, "invalid replay id", http.StatusBadRequest)
		return
	}
	run, err := taskreplay.GetRun(workDir, id)
	if err != nil {
		jsonErr(w, err.Error(), http.StatusNotFound)
		return
	}
	jsonOK(w, map[string]interface{}{
		"id":                    run.ID,
		"created_at":            run.CreatedAt.Format(time.RFC3339),
		"task_id":               run.TaskID,
		"task_title":            run.TaskTitle,
		"original_provider":     run.OriginalProvider,
		"original_model":        run.OriginalModel,
		"target_provider":       run.TargetProvider,
		"target_model":          run.TargetModel,
		"prompt":                run.Prompt,
		"original_output":       run.OriginalOutput,
		"replayed_output":       run.ReplayedOutput,
		"similarity_score":      run.SimilarityScore,
		"equivalence_score":     run.EquivalenceScore,
		"equivalence_rationale": run.EquivalenceRationale,
		"duration_ms":           run.DurationMS,
		"input_tokens":          run.InputTokens,
		"output_tokens":         run.OutputTokens,
		"error":                 run.Error,
	})
}

// handleReplayRunCreate triggers a new replay and returns the result.
// Body: {"task_id": 42, "provider": "anthropic", "model": "claude-opus-4-5",
//
//	"judge": "anthropic:claude-opus-4-5"}
//
// The replay is performed synchronously: this can take minutes for slow
// providers, so the request timeout should be generous (the per-call timeout
// is 5 minutes by default).
func (s *Server) handleReplayRunCreate(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	// Replay assembles task context in-process, which shells out to git in
	// the project directory, and calls the target provider in the hub's
	// process — with claudecode, `claude` on the hub's host. That is host
	// execution driven by an HTTP request, so strict mode refuses it, and so
	// does a project whose own runs are kept off the host (Task 20442).
	if denyInlineModelCall(w, workDir, "git (inline task replay)", s.harnessWhoFor(r)) {
		return
	}

	var req struct {
		TaskID    int    `json:"task_id"`
		Provider  string `json:"provider"`
		Model     string `json:"model"`
		Judge     string `json:"judge"` // "<provider>:<model>" or empty
		MaxTokens int    `json:"max_tokens"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.TaskID <= 0 {
		jsonErr(w, "task_id is required", http.StatusBadRequest)
		return
	}
	if req.Provider == "" {
		jsonErr(w, "provider is required", http.StatusBadRequest)
		return
	}

	cfg, err := config.Load(workDir)
	if err != nil {
		jsonErr(w, "load config: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// On the caller's Claude account, not the hub's (Task 20442), on their
	// own Copilot credential and home, the target's or the judge's (Task
	// 20449), and on their own OpenRouter key (Task 20550) — settled before
	// the providers are built, which read the key from the configuration.
	judgeName, _, _ := splitProviderModelToken(req.Judge)
	env, done, ok := s.inlineHarnessEnv(w, r, workDir, req.Provider, judgeName)
	if !ok {
		return
	}
	defer done()
	if err := s.pinInlineOpenRouter(cfg, env, req.Provider, judgeName); err != nil {
		jsonErr(w, err.Error(), http.StatusConflict)
		return
	}

	target, err := buildReplayProvider(cfg, req.Provider)
	if err != nil {
		jsonErr(w, "build target provider: "+err.Error(), http.StatusBadRequest)
		return
	}

	var (
		judge      provider.Provider
		judgeModel string
	)
	if req.Judge != "" {
		jName, jModel, ok := splitProviderModelToken(req.Judge)
		if !ok {
			jsonErr(w, "judge must be 'provider:model'", http.StatusBadRequest)
			return
		}
		judge, err = buildReplayProvider(cfg, jName)
		if err != nil {
			jsonErr(w, "build judge provider: "+err.Error(), http.StatusBadRequest)
			return
		}
		judgeModel = jModel
	}

	// Generous timeout for the synchronous call; the underlying provider
	// honours ctx, so request cancellation propagates naturally.
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()

	res, err := taskreplay.ReplayTask(ctx, workDir, req.TaskID, taskreplay.Options{
		Target:      target,
		TargetName:  req.Provider,
		TargetModel: req.Model,
		MaxTokens:   req.MaxTokens,
		Timeout:     5 * time.Minute,
		Judge:       judge,
		JudgeModel:  judgeModel,
		Env:         env,
	})
	if err != nil {
		jsonErr(w, "replay: "+err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]interface{}{
		"task_id":               res.TaskID,
		"task_title":            res.TaskTitle,
		"original_provider":     res.OriginalProvider,
		"original_model":        res.OriginalModel,
		"target_provider":       res.TargetProvider,
		"target_model":          res.TargetModel,
		"similarity_score":      res.SimilarityScore,
		"equivalence_score":     res.EquivalenceScore,
		"equivalence_rationale": res.EquivalenceRationale,
		"duration_ms":           res.Duration.Milliseconds(),
		"input_tokens":          res.InputTokens,
		"output_tokens":         res.OutputTokens,
		"error":                 res.Err,
	})
}

// buildReplayProvider mirrors cmd/task_replay.go's helper but lives in the
// ui package to avoid an import cycle with cmd.
func buildReplayProvider(cfg *config.Config, name string) (provider.Provider, error) {
	if name == "" {
		return nil, errors.New("provider name required")
	}
	provCfg := provider.ProviderConfig{
		Name:             name,
		AnthropicAPIKey:  cfg.Anthropic.APIKey,
		AnthropicBaseURL: cfg.Anthropic.BaseURL,
		OpenAIAPIKey:     cfg.OpenAI.APIKey,
		OpenAIBaseURL:    cfg.OpenAI.BaseURL,
		OllamaBaseURL:    cfg.Ollama.BaseURL,
		OpenRouter:       cfg.OpenRouter.Settings(),
	}
	return provider.Build(provCfg)
}

// splitProviderModelToken parses "<provider>:<model>" into its parts.
func splitProviderModelToken(s string) (string, string, bool) {
	i := strings.Index(s, ":")
	if i <= 0 || i == len(s)-1 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

// multiProjectFor is the multi_project flag of a project list as one caller
// sees it: whether the dashboard has to be told which project a request is for.
//
// True when there are multiple registered projects, so the frontend can enable
// the scoped-tabs experience.
//
// Also whenever the caller's list lacks this hub's own project (Task 20366).
// Single-project mode sends no index, and an index-less request resolves to
// the hub's own directory — so a member whose one shared project is somebody
// else's, or who has none left, would have their whole dashboard read a
// project they cannot see. With the flag set they get the projects page, and
// address theirs by index.
//
// Every project list the hub sends carries it — the GET and the pushes that
// follow it (Task 20508) — because the dashboard offers a project's tabs
// without one being picked only while the flag is false, and a list that left
// the flag out could only be guessed at by its length: a member's one shared
// project is a list of one on a hub of several.
func (s *Server) multiProjectFor(statuses []multiui.ProjectStatus) bool {
	return len(statuses) > 1 || len(s.projectsSnapshot()) > 0 ||
		!statusesInclude(statuses, s.primaryProjectPath())
}

// handleProjects returns all project statuses and aggregate stats.
func (s *Server) handleProjects(w http.ResponseWriter, r *http.Request) {
	if emptyList(r) {
		// Signed in, but no project to read (Task 20366): nothing to list,
		// and nothing worth reloading every project's state to find out.
		jsonOK(w, map[string]interface{}{
			"projects":      []multiui.ProjectStatus{},
			"stats":         multiui.Aggregate(nil),
			"multi_project": true,
		})
		return
	}
	s.refreshProjectStatuses()
	// With OIDC enabled, scope the list (and the aggregate stats) to the
	// projects the session user may see; in every mode, flag the ones this
	// viewer has hidden. The entries supply both, and come from the same
	// snapshot as the statuses they describe.
	entries, statuses := s.cachedProjectView()
	statuses, stats := s.filterStatusesForRecipient(s.recipientIdentity(r), tokenFromRequest(r), entries, statuses)
	// Which of them a move holds (Task 20496).
	statuses = s.withMoving(statuses)
	body := map[string]interface{}{
		"projects":      statuses,
		"stats":         stats,
		"multi_project": s.multiProjectFor(statuses),
	}
	// The index each project answers to in ?project_idx and
	// /api/projects/{idx}, keyed by path, for a client that names projects
	// rather than counting cards — `cloop remote` (Task 20412). The position
	// in visibleProjectEntries, as the glasses' list computes it, not in the
	// status list, which can omit a project whose state failed to load and
	// shift every index after it. Asked for, so the dashboard's payload is
	// unchanged.
	if r.URL.Query().Get("indices") == "1" {
		visible := s.visibleProjectEntries(r)
		indices := make(map[string]int, len(visible))
		for i, e := range visible {
			indices[e.Path] = i
		}
		body["indices"] = indices
	}
	jsonOK(w, body)
}

// handleProjectsEvents is an SSE endpoint for multi-project updates.
func (s *Server) handleProjectsEvents(w http.ResponseWriter, r *http.Request) {
	if emptyList(r) {
		// A stream, unlike the list: it would hold a connection open to push
		// nothing to a caller with no project, as /api/ws refuses to.
		jsonErr(w, "your role does not permit this action", http.StatusForbidden)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "SSE not supported", http.StatusInternalServerError)
		return
	}
	cred := s.streamCredentialFor(r)
	if s.streamUnauthenticated(cred) {
		refuseUnauthenticatedStream(w)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	// No project: this stream carries the project list, which every client
	// receives whatever room it is in. It used to be filed under
	// resolveWorkDir, which with no index is the hub's own project, so it was
	// also sent that project's per-project events — and since Task 20366 a
	// caller can reach this route on a project shared with them without being
	// able to read the hub's own.
	c := &sseClient{
		ch:      make(chan sseEvent, sseClientBufferSize),
		resync:  make(chan struct{}, 1),
		user:    s.recipientIdentity(r),
		token:   tokenFromRequest(r),
		workDir: hubRoomGlobal,
		cred:    cred,
		kick:    make(chan streamEnd, 1),
	}
	s.mu.Lock()
	s.clients[c] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.clients, c)
		s.mu.Unlock()
	}()
	// As on the project stream: a credential that ended after it was read
	// above was re-checked across streams this one was not yet among.
	if end, gone := s.credentialEnded(c.cred); gone {
		endSSE(w, flusher, end)
		return
	}

	// Send current snapshot immediately, scoped to the session user when
	// OIDC is enabled and flagged with this viewer's hidden projects.
	entries, statuses := s.cachedProjectView()
	statuses, stats := s.filterStatusesForRecipient(c.user, c.token, entries, statuses)
	if payload, err := json.Marshal(map[string]interface{}{"projects": statuses, "stats": stats,
		"multi_project": s.multiProjectFor(statuses)}); err == nil {
		if werr := writeSSE(w, flusher, "event: projects\ndata: %s\n\n", payload); werr != nil {
			return
		}
	}

	ctx := r.Context()
	keepalive := time.NewTicker(sseKeepaliveInterval())
	defer keepalive.Stop()
	for {
		// Ended before anything still queued is written. Nothing kicked this
		// stream before Task 20398 — a removed project and a withdrawn
		// membership both pass over the global room — so it had no case for
		// one. A credential eviction does kick it, and a kick left unread
		// would take it out of s.clients and leave it open, delivered nothing.
		select {
		case end := <-c.kick:
			endSSE(w, flusher, end)
			return
		default:
		}
		select {
		case <-c.resync:
			drainSSE(c.ch)
			if werr := writeSSE(w, flusher, "event: resync\ndata: {\"reason\":\"lagged\"}\n\n"); werr != nil {
				return
			}
			continue
		default:
		}
		select {
		case <-ctx.Done():
			return
		case end := <-c.kick:
			endSSE(w, flusher, end)
			return
		case <-c.resync:
			drainSSE(c.ch)
			if werr := writeSSE(w, flusher, "event: resync\ndata: {\"reason\":\"lagged\"}\n\n"); werr != nil {
				return
			}
		case <-keepalive.C:
			// The credential, as on the project stream (Task 20398).
			if end, gone := s.credentialEnded(c.cred); gone {
				s.logCredentialEnded("SSE stream", c.cred, end)
				endSSE(w, flusher, end)
				return
			}
			// Same teardown as the project stream above. This one carries
			// the cross-project roster, so a denied identity left on it
			// keeps watching the whole fleet's health.
			if b := s.connectionDenied(c.user, c.token, c.workDir); b != nil {
				s.logConnectionDenied("SSE", b)
				return
			}
			if werr := writeSSE(w, flusher, ": keepalive\n\n"); werr != nil {
				return
			}
		case ev := <-c.ch:
			if ev.Event == "projects" {
				if werr := writeSSE(w, flusher, "event: projects\ndata: %s\n\n", ev.Data); werr != nil {
					return
				}
			}
		}
	}
}

// handleProjectRun starts a `cloop run` in the specified project directory.
func (s *Server) handleProjectRun(w http.ResponseWriter, r *http.Request) {
	entry, ok := s.projectAtIdx(w, r)
	if !ok {
		return
	}
	if s.routeDispatch(w, r, entry.Path) {
		return
	}

	// Same re-entrancy refusal as handleRun (Task 20253): the grid's Run button
	// is one more view that can be looking at a stale run flag, and a second
	// harness in one working directory races the first for every task.
	if s.projectExecuting(entry.Path) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error":   "a run is already in progress for this project — stop it before starting another",
			"running": true,
		})
		return
	}

	// The body carries nothing a run needs. A client may still send
	// {"pm": true}, which used to become `cloop run --pm`, a flag cloop run
	// no longer had (Task 20491); it is read and ignored, and the body is
	// still held to decodeOptionalJSON's rules like every other.
	var req struct{}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}

	// The admission gates handleRun applies, in its order (Task 20391). The
	// grid's Run button starts the same run on the same executor, and before
	// these it was the way round them: an identity left off a restricted
	// executor's access list was refused by the Overview's Run and admitted by
	// this one, and a tenant at its concurrency or daily-budget cap could
	// start one more run here every time.
	if s.refuseUnconfined(w, entry.Path) {
		return
	}
	// A suspended or closed customer's project starts no run (Task 20522).
	if s.refuseHeldCustomer(w, entry.Path) {
		return
	}
	if !s.admitExecutorAudienceForProject(w, r, entry.Path) {
		return
	}

	// The grid's Run button meets the same Claude-credential check as the
	// Overview's (Task 20379), before the run is claimed.
	harnessClear := s.harnessClearanceFor(r, entry.Path)
	if s.refuseWithoutHarnessCredential(w, harnessClear) {
		return
	}

	quotaID := s.quotaIdentity(r)
	if !s.admitSpend(w, r) {
		return
	}
	if !s.admitQuota(w, r, quota.ResConcurrentTasks, 1) {
		return
	}
	// Every path from here gives the slot back exactly once: the error paths
	// below, or the run's own watcher when it ends — or the member the run
	// moves to, when it ends there (Task 20452).
	slot := s.holdRunSlot(quotaID, quota.ResConcurrentTasks, 1)
	releaseSlot := slot.giveBack

	// Queued for its executor pool's runner, as handleRun queues it (Task
	// 20482).
	if poolID, bound := s.poolOfProject(entry.Path); bound {
		s.queuePoolRun(w, r, entry.Path, poolID, "project-run", slot)
		return
	}

	exe := s.selfExe()
	args := []string{"run"}
	// Dispatched to the project's bound executor rather than forked here
	// (Task 20156).
	payer := s.runIdentity(r, entry.Path)
	if owner, err := s.claimRun(entry.Path, "project-run"); err != nil {
		releaseSlot()
		writeRunOwnedElsewhere(w, owner)
		return
	}
	s.openSpendCursor(entry.Path, payer)
	ex, handle, err := startWorkloadAs(s.claudeEnvResolver(r), harnessClear, payer,
		entry.Path, append([]string{exe}, args...),
		map[string]string{"handler": "project-run", "project_name": entry.Name},
		s.recordingRunHolding(entry.Path, "project-run", slot))
	if err != nil {
		releaseSlot()
		s.releaseRunClaim(entry.Path)
		jsonWorkloadErr(w, err)
		return
	}
	// Echo the run's output into the server log, which is what
	// cmd.Stdout = os.Stderr used to do.
	streamCtx, cancelStream := context.WithCancel(context.Background())
	if lines, streamErr := ex.Stream(streamCtx, handle.ID); streamErr == nil {
		s.trackRunWithCancel(entry.Path, ex, handle.ID, cancelStream)
		go func() {
			defer releaseSlot()
			stopDrain := s.startSpendDrain(entry.Path)
			defer stopDrain()
			defer func() { _, _ = s.drainSpend(entry.Path) }() // run over; next start is the gate
			drainToStderr(lines, "project-run "+entry.Name)
			if s.takeHandedOver(handle.ID) {
				return // adopted by another hub member, which settles it
			}
			s.publishRunState(entry.Path, false)
			s.runEnded(entry.Path, ex, handle.ID)
		}()
	} else {
		// Live but unobservable: nothing will say when it ends, so the slot
		// comes back now rather than never (handleRun does the same).
		releaseSlot()
		cancelStream()
		s.releaseRunClaim(entry.Path)
	}
	// Push immediate run_state + projects events so the UI updates the
	// Run/Stop button and project card without waiting for the 2s
	// watchProjects ticker. Replaces the client-side setTimeout(loadProjects)
	// pseudo-poll (Task 20126).
	s.broadcastRunState(entry.Path, true, true)
	s.publishRunState(entry.Path, true)
	s.refreshProjectStatuses()
	s.broadcastProjectsUpdate()
	jsonOK(w, map[string]interface{}{"ok": true, "project": entry.Name, "command": strings.Join(args, " ")})
}

// handleProjectStop interrupts the run of the given project, exactly as
// handleStop does for the selected one.
func (s *Server) handleProjectStop(w http.ResponseWriter, r *http.Request) {
	entry, ok := s.projectAtIdx(w, r)
	if !ok {
		return
	}
	if s.routeRunOwner(w, r, entry.Path) {
		return
	}
	if s.stopQueuedPoolRun(w, r, entry.Path, map[string]any{"project": entry.Name}) {
		return
	}
	// Project-scoped: only this project's workload and the cloop run
	// processes whose cwd matches entry.Path. The pre-fix implementation
	// shelled out to `pkill -SIGINT -f "cloop run"`, which signalled *every*
	// cloop run on the host — pressing stop on project A killed runs for B,
	// C, etc.
	d := s.interruptRun(entry.Path)
	if msg, failed := d.failure(); failed {
		// A run on a device that is not answering is let go of, as /api/stop
		// does (Task 57).
		if answer, ok := s.giveUpUnreachableRun(entry.Path, d.ExecutorErr); ok {
			jsonOK(w, map[string]interface{}{"ok": true, "project": entry.Name, "message": answer})
			return
		}
		jsonOK(w, map[string]interface{}{"ok": false, "project": entry.Name, "message": msg})
		return
	}
	if d.Signalled == 0 {
		// The run the hub would start by itself is what Stop stops when
		// nothing runs yet (Task 20516), as /api/stop does.
		if s.holdForStop(entry.Path, true) {
			jsonOK(w, map[string]interface{}{"ok": true, "project": entry.Name,
				"message": "cancelled the run the hub was about to start by itself"})
			return
		}
		// Nothing running: if state still claims the project is running (the
		// run died without writing a terminal status), clear it so the card
		// stops offering a Stop button that can never succeed (Task 20153).
		if s.reconcileDeadRun(entry.Path, runVerdict{}) {
			jsonOK(w, map[string]interface{}{"ok": true, "project": entry.Name, "message": "no running process found — cleared stale running status"})
			return
		}
		if d.Finished {
			jsonOK(w, map[string]interface{}{"ok": true, "project": entry.Name,
				"message": "the run had already finished; it is recorded as stopped, and the hub does not start another by itself"})
			return
		}
		jsonOK(w, map[string]interface{}{"ok": false, "project": entry.Name, "message": "no running process found"})
		return
	}
	// The interrupt was delivered but the run may take a moment to exit. Watch
	// for the exit and re-broadcast run_state + projects so the UI reflects
	// the stop without client polling (Task 20126).
	s.observeRunExit(entry.Path)
	jsonOK(w, map[string]interface{}{"ok": true, "project": entry.Name, "signalled": d.Signalled})
}

// handleProjectNew creates a new cloop project directory, initialises it, and
// registers it in the multi-project registry so it appears in the dashboard.
//
// POST /api/projects/new
// Body: { "dir": "/abs/or/relative/path", "goal": "...", "provider": "...",
//
//	"model": "...", "autoRun": false }
//
// "name" in place of "dir" puts the project under the hub's projects root
// (Task 20417): a terminal creating a project from a checkout on another
// machine has no way to know where this hub keeps them.
func (s *Server) handleProjectNew(w http.ResponseWriter, r *http.Request) {
	// Initialising the project is a workload on the executor it will be
	// bound to, and an edge agent's is reachable only from the hub member
	// holding its socket (Task 20354).
	if s.routeNewProject(w, r) {
		return
	}
	var req struct {
		Dir string `json:"dir"`
		// Name places the project at <projects root>/<name> when Dir is
		// empty, and is ignored when it is not.
		Name     string `json:"name"`
		Goal     string `json:"goal"`
		Provider string `json:"provider"`
		Model    string `json:"model"`
		Effort   string `json:"effort"`
		// AutoRun starts a run once the project exists. A "pmMode" field
		// from older dashboards is ignored: every project plans its tasks
		// from the goal (Task 20491).
		AutoRun bool `json:"autoRun"`
		// Access is the executor and the grants the project should have on
		// creation (Task 20187). Absent means an ordinary project on the
		// default executor with no credentials, which is what every existing
		// client sends.
		projectAccessRequest
		// Customer is the customer the project is for, by id or slug (Task
		// 20522). Somebody inside exactly one customer need not say: their
		// projects are their customer's. Empty otherwise means none.
		Customer string `json:"customer"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Goal = strings.TrimSpace(req.Goal)
	req.Dir = strings.TrimSpace(req.Dir)
	req.Name = strings.TrimSpace(req.Name)
	if req.Goal == "" {
		jsonErr(w, "goal is required", http.StatusBadRequest)
		return
	}
	if req.Dir == "" && req.Name != "" {
		if err := validProjectName(req.Name); err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
			return
		}
		root, err := s.projectsRoot()
		if err != nil {
			apierror.WriteError(w, apierror.New(apierror.CodeConflict, err.Error()))
			return
		}
		req.Dir = filepath.Join(root, req.Name)
	}
	if req.Dir == "" {
		jsonErr(w, "dir is required (or name, to create the project under the hub's projects root)", http.StatusBadRequest)
		return
	}
	if !provider.ValidEffort(req.Effort) {
		jsonErr(w, "invalid effort "+strconv.Quote(req.Effort)+" — valid: "+strings.Join(provider.EffortLevels, ", "), http.StatusBadRequest)
		return
	}
	if err := checkProviderModel(req.Provider, req.Model); err != nil {
		jsonErr(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Access (Task 20187): the executor to pin to and the grants to open. Both
	// are gated on their own permissions rather than riding in on this route's
	// project.write — see provision.go — and both are validated before
	// anything exists on disk, so a mistyped secret name costs nothing.
	access := req.projectAccessRequest
	var accessBrokers *brokerSet
	if access.requested() {
		// The broker is opened before the permission check rather than after,
		// because since Task 20275 the answer depends on *which* secrets are
		// named: wiring in a personal secret you own needs only secret.own,
		// while the organisation's shared credentials still need secret.grant.
		// That question cannot be answered without resolving the refs.
		if len(access.Grants) > 0 {
			bs, ok := s.openBrokersOr(w)
			if !ok {
				return
			}
			defer bs.close()
			accessBrokers = bs
		}
		if !s.authorizeProjectAccess(w, r, accessBrokers, access) {
			return
		}
		if err := validateProjectAccess(accessBrokers, s.secretViewer(r), access); err != nil {
			jsonErr(w, err.Error(), http.StatusBadRequest)
			return
		}
		// The executor's access list, as POST /api/projects/{idx}/executor
		// applies it (Task 20417): a binding made in the creation request
		// must not be one the bind route would have refused. The run-time
		// gate would refuse the first run anyway; this refuses before there
		// is a project to clean up.
		// Across the customer boundary an executor is not there (Task 20522):
		// answered before its access list, whose refusal would say it is.
		if id := strings.TrimSpace(access.ExecutorID); id != "" && !s.callerReachesExecutor(r, id) {
			jsonErr(w, fmt.Sprintf("executor %q is not available on this control plane: %v", id,
				fmt.Errorf("%w: %q", executor.ErrExecutorNotFound, id)), http.StatusBadRequest)
			return
		}
		if id := strings.TrimSpace(access.ExecutorID); id != "" && !s.admitExecutorAudience(w, r, id) {
			return
		}
	}

	// Which customer the project is for (Task 20522), decided before anything
	// exists, and an executor named for it must be one that customer may use.
	newCustomer, ok := s.customerForNewProject(w, r, req.Customer)
	if !ok {
		return
	}
	if id := strings.TrimSpace(access.ExecutorID); id != "" && s.customersExist() {
		ec := s.executorCustomer(id)
		if ec != "" && newCustomer != "" && ec != newCustomer {
			writeCustomerBoundary(w, &statedb.CustomerBoundaryError{Pairings: []statedb.CustomerPairing{{
				Kind: "binding", Project: req.Dir, Other: id, ProjectCustomer: newCustomer, OtherCustomer: ec}}})
			return
		}
	}

	// Admission (Task 20182), after validation and before anything is
	// created on disk. Not transient: a tenant at their project cap has to
	// delete one or be given a bigger cap, so this answers 403 rather than
	// 429 and carries no Retry-After.
	quotaID := s.quotaIdentity(r)
	if !s.admitQuota(w, r, quota.ResProjects, 1) {
		return
	}
	projectAdmitted := true
	releaseProject := func() {
		if projectAdmitted {
			projectAdmitted = false
			s.releaseQuota(quotaID, quota.ResProjects, 1)
		}
	}

	// Resolve to absolute path.
	requested, err := filepath.Abs(req.Dir)
	if err != nil {
		releaseProject()
		jsonErr(w, "invalid dir: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Confine the target before creating anything (Tasks 20188, 20418). The
	// registered path becomes the directory every sandbox of this project is
	// bound to, the workdir of every later ?project_idx= call and the target
	// of ?delete_root=true, so this is the moment to refuse — and the same
	// rule as a dispatch re-checks, decided on the directory the kernel would
	// create rather than the string that was sent (project_confine.go).
	place, ok := s.placeNewProject(w, r, requested)
	if !ok {
		releaseProject()
		return
	}
	abs := place.Path

	// Claimed before anything exists, in the control plane, so a second
	// creation of this path — or of one inside it or above it — is refused
	// until this one has finished, instead of both running init and the
	// loser's executor and grants landing on the winner's project.
	releaseClaim, ok := s.claimNewProject(w, r, place)
	if !ok {
		releaseProject()
		return
	}
	created := false
	hubMade := hubMakes(place)
	defer func() {
		if created {
			return
		}
		// A creation that did not finish gives its path back, and the
		// directory too when it made it: an empty directory the hub made and
		// then abandoned would make a retry find it "existing", and lose the
		// right to delete it with the project later.
		if hubMade {
			if err := os.RemoveAll(abs); err != nil {
				fmt.Fprintf(os.Stderr, "ui: remove %s after a failed creation: %v\n", abs, err)
			}
		}
		releaseClaim()
	}()

	// A directory that already holds a project is not initialised again
	// (Task 20417). `cloop init` overwrites the state it finds — the plan,
	// the history, the settings — so creating a project where one exists
	// was a way to wipe it: a re-run of `cloop remote init`, or a tenant
	// naming a path whose project they cannot see. Which of those it was is
	// not theirs to learn (refuseNewProject).
	if projectExistsAt(abs) {
		releaseProject()
		hubMade = false
		s.refuseNewProject(w, r, place, string(projectconfine.RuleProject),
			"a cloop project already exists at "+abs+" — open that one, or create this one under another name or directory",
			&projectconfine.Violation{Path: abs, Rule: projectconfine.RuleProject, Other: abs, Relation: projectconfine.Same})
		return
	}

	// Create the directory if it does not exist.
	if err := os.MkdirAll(abs, 0o755); err != nil {
		releaseProject()
		jsonErr(w, "cannot create dir: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Run `cloop init <goal>` in that directory.
	exe := s.selfExe()
	args := []string{"init", req.Goal, "--skip-clarify"}
	if req.Provider != "" {
		args = append(args, "--provider", req.Provider)
	}
	if req.Model != "" {
		args = append(args, "--model", req.Model)
	}
	if req.Effort != "" {
		args = append(args, "--effort", req.Effort)
	}
	// `cloop init` is synchronous: the caller needs its output to report a
	// failure, and the project must exist before it can be registered.
	//
	// Deliberately detached from r.Context(): a client that navigates away
	// mid-init must not leave a half-initialised project behind. The
	// timeout still bounds it, which the pre-executor CombinedOutput() call
	// did not.
	initCtx, cancelInit := context.WithTimeout(context.WithoutCancel(r.Context()), initSubprocessTimeout)
	defer cancelInit()
	// Init calls no model; its lease clearance only withholds other people's
	// personal Claude credentials (Task 20379).
	if out, initErr := runWorkloadEnvFor(initCtx, abs, append([]string{exe}, args...), nil,
		s.leaseClearanceFor(r, abs), map[string]string{"handler": "project-new"}); initErr != nil {
		releaseProject()
		if errors.Is(initErr, executor.ErrHostExecutionDenied) {
			jsonWorkloadErr(w, initErr)
			return
		}
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = initErr.Error()
		}
		jsonErr(w, "cloop init failed: "+msg, http.StatusInternalServerError)
		return
	}

	// Bind the executor and open the grants. After init, because init writes
	// .cloop/ and has to run where the hub can read it — not on the remote
	// executor this project may be about to be pinned to.
	//
	// A failure here rolls the access back and fails the request: "create a
	// project with access to my cluster" is one intention, and half of it is
	// not a useful thing to hand back. A directory that existed before this
	// request stays — deleting a developer's tree to tidy up a failed API call
	// is worse than anything it would clean up after — and one this request
	// made goes with its claim (the deferred cleanup above).
	// The project's customer, recorded before its executor is bound so the
	// binding is checked against it (Task 20522). A row a removed project left
	// at this path is overwritten, so nobody inherits a customer by reusing a
	// directory; a creation that does not finish forgets it again.
	if store := s.customerStore(); store.Any() {
		if _, err := store.Assign(customer.ResourceProject, abs, newCustomer, s.auditActor(r),
			s.customerAudit(r, auditaction.ActionCustomerAssign, map[string]any{"reason": "created for the customer"})); err != nil {
			releaseProject()
			writeCustomerError(w, err)
			return
		}
		defer func() {
			if !created {
				if db, err := s.controlPlaneDB(); err == nil {
					_ = db.ForgetProjectCustomer(abs)
					db.Close()
				}
				store.Invalidate()
			}
		}()
	}

	rollbackAccess := func() {}
	if access.requested() {
		rollback, accessErr := s.applyProjectAccess(r, accessBrokers, abs, access)
		if accessErr != nil {
			rollback()
			releaseProject()
			jsonErr(w, "project initialised but access could not be provisioned, "+
				"so it was rolled back: "+accessErr.Error(), http.StatusInternalServerError)
			return
		}
		rollbackAccess = rollback
	}

	// Register the new project in the multi-project registry. With OIDC
	// enabled the entry is stamped with the creating user's identity, making
	// the project private to that user (plus admins); without OIDC the owner
	// is empty and the project is shared, as before. The invariant is checked
	// once more under the registry's lock (admitToRegistry).
	if regErr := s.admitToRegistry(r, place); regErr != nil {
		releaseProject()
		// The binding and grants made above belong to a project that is not
		// going to exist.
		rollbackAccess()
		if v, isViolation := projectconfine.IsViolation(regErr); isViolation {
			s.refuseNewProject(w, r, place, string(v.Rule), v.Error(), v)
			return
		}
		jsonErr(w, "project initialised but could not be registered: "+regErr.Error(), http.StatusInternalServerError)
		return
	}
	if err := s.completeNewProject(place, hubMade); err != nil {
		// The project exists and is registered; what is lost is the record
		// that this hub made its directory, which only ever withholds a
		// later delete_root. Said, not fatal.
		fmt.Fprintf(os.Stderr, "ui: record the creation of %s: %v\n", abs, err)
	}
	created = true
	auditDetail := map[string]any{"outcome": "created", "hub_made": hubMade}
	if id := strings.TrimSpace(access.ExecutorID); id != "" {
		auditDetail["executor_id"] = id
	}
	s.auditProjectCreate(r, place, auditDetail)

	// Optionally start a run immediately.
	var autorunRefused map[string]any
	if req.AutoRun {
		runArgs := []string{"run"}
		autoPayer := s.runIdentity(r, abs)
		// The run meets handleRun's admission gates (Task 20391) — the
		// executor's access list, the daily budget, a concurrency slot. A
		// refusal is returned beside the project, which was created anyway.
		refusal, slot := s.autorunAdmission(r, abs)
		releaseSlot := slot.giveBack
		if refusal != nil {
			autorunRefused = refusal
			fmt.Fprintf(os.Stderr, "ui: auto-run for new project %s refused: %v\n", abs, refusal["error"])
		} else if _, claimErr := s.claimRun(abs, "project-new-autorun"); claimErr != nil {
			releaseSlot()
			fmt.Fprintf(os.Stderr, "ui: auto-run for new project %s skipped: %v\n", abs, claimErr)
		} else {
			s.openSpendCursor(abs, autoPayer)
			// A project created on an isolating executor with no Claude
			// credential among its grants is refused here like any other run
			// (Task 20379); the refusal is logged and returned beside the new
			// project, which itself was created, so the dashboard can open the
			// dialog that grants one.
			runEx, runHandle, startErr := startWorkloadAs(s.claudeEnvResolver(r), s.harnessClearanceFor(r, abs), autoPayer,
				abs, append([]string{exe}, runArgs...),
				map[string]string{"handler": "project-new-autorun"},
				s.recordingRunHolding(abs, "project-new-autorun", slot))
			streamCtx, cancelStream := context.WithCancel(context.Background())
			if refused, ok := asHarnessRefusal(startErr); ok {
				autorunRefused = map[string]any{
					"code": refused.Code, "error": refused.Error(), "remediation": refused.Remediation(),
					"executor_id": refused.ExecutorID, "executor_kind": refused.ExecutorKind,
				}
			}
			if startErr != nil {
				// Non-fatal: the project was created successfully, only the
				// optional immediate run failed. Surfacing it in the server log
				// beats silently swallowing it as the pre-executor code did.
				releaseSlot()
				cancelStream()
				s.releaseRunClaim(abs)
				fmt.Fprintf(os.Stderr, "ui: auto-run for new project %s failed to start: %v\n", abs, startErr)
			} else if lines, streamErr := runEx.Stream(streamCtx, runHandle.ID); streamErr == nil {
				s.trackRunWithCancel(abs, runEx, runHandle.ID, cancelStream)
				s.publishRunState(abs, true)
				go func() {
					defer releaseSlot()
					stopDrain := s.startSpendDrain(abs)
					defer stopDrain()
					defer func() { _, _ = s.drainSpend(abs) }() // run over; next start is the gate
					drainToStderr(lines, "auto-run "+abs)
					if s.takeHandedOver(runHandle.ID) {
						return
					}
					s.publishRunState(abs, false)
					s.runEnded(abs, runEx, runHandle.ID)
				}()
			} else {
				releaseSlot()
				cancelStream()
				s.releaseRunClaim(abs)
			}
		}
	}

	// Refresh project cache and return updated project list. The index is
	// resolved against the creator's visible list so it matches what their
	// frontend will render.
	s.refreshProjectStatuses()
	entries := s.visibleProjectEntries(r)
	newIdx := -1
	for i, e := range entries {
		if e.Path == abs {
			newIdx = i
			break
		}
	}

	resp := map[string]interface{}{"ok": true, "dir": abs, "project_idx": newIdx}
	if autorunRefused != nil {
		resp["autorun_refused"] = autorunRefused
	}
	jsonOK(w, resp)
}

// handleProjectHidden serves POST /api/projects/{idx}/hidden, recording
// whether the calling viewer wants this project kept off their dashboard.
//
// Body: {"hidden": true} to hide, {"hidden": false} to restore.
//
// The project is addressed by its index in the caller's *visible* list, the
// same namespace every other /api/projects/{idx} route uses — and it stays in
// that list once hidden, so the settings panel restores a project through
// exactly this route rather than needing a second, path-addressed one that
// would have to re-derive its own authorization.
//
// The gate has already checked PermViewPrefs against this project's scope, so
// reaching here means the caller can see the project. Nothing about the
// project itself changes: the preference is stored against the caller's own
// viewer key and is invisible to every other user.
func (s *Server) handleProjectHidden(w http.ResponseWriter, r *http.Request) {
	entry, ok := s.projectAtIdx(w, r)
	if !ok {
		return
	}
	// A feature is shown and hidden with its project (Task 20341): it is
	// listed from the project's directory, never from the registry, so a
	// preference recorded against its own path would be a registry entry
	// nothing reads.
	if entry.IsFeature() {
		jsonErr(w, "a feature is hidden together with its project — hide the project instead", http.StatusBadRequest)
		return
	}

	var req struct {
		Hidden bool `json:"hidden"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	if err := multiui.SetHidden(entry.Path, s.viewerKey(r), req.Hidden); err != nil {
		jsonErr(w, "failed to update registry: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Rebuild before broadcasting: the status cache carries the entries the
	// per-recipient filter reads, so a broadcast off the stale snapshot
	// would push back the pre-change list and the card would reappear.
	s.refreshProjectStatuses()
	s.broadcastProjectsUpdate()

	jsonOK(w, map[string]interface{}{"ok": true, "hidden": req.Hidden, "name": entry.Name})
}

// handleProjectDelete removes a project from the multi-project registry. When
// ?delete_root=true is supplied (or {"delete_root": true} in the JSON body),
// the project's root directory is also removed from disk after the registry
// entry is dropped — destructive, so the Web UI confirms before sending it.
//
// DELETE /api/projects/{idx}[?delete_root=true]
//
// Refusals:
//   - the project at idx is the UI server's own WorkDir (would break the
//     running server),
//   - a cloop run process is currently executing in the project directory
//     (the user must stop it first to avoid a half-deleted-mid-run state).
func (s *Server) handleProjectDelete(w http.ResponseWriter, r *http.Request) {
	entry, ok := s.projectAtIdx(w, r)
	if !ok {
		return
	}

	// A feature is not a registry entry to remove: it is a git worktree whose
	// removal has to ask git, keep or delete a branch, and refuse to discard
	// uncommitted work (Task 20341). Unregistering it here would report
	// success and change nothing, since features are discovered from disk.
	if entry.IsFeature() {
		jsonErr(w, "this is a feature of another project — remove it from the project's Features panel "+
			"(DELETE /api/projects/{parent}/features/"+entry.Feature+")", http.StatusBadRequest)
		return
	}

	// Parse delete_root from either query string or JSON body so the same
	// endpoint serves both URL-style callers and the UI's fetch wrapper.
	deleteRoot := r.URL.Query().Get("delete_root") == "true"
	var req struct {
		DeleteRoot bool `json:"delete_root"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	deleteRoot = deleteRoot || req.DeleteRoot

	// Safety: refuse to delete the UI server's own working directory.
	if s.WorkDir != "" {
		absWork, _ := filepath.Abs(s.WorkDir)
		if entry.Path == absWork {
			jsonErr(w, "cannot delete the project the UI server was launched from", http.StatusBadRequest)
			return
		}
	}

	// Safety: refuse to delete a project with an active cloop run — its own,
	// or one of its features'. The feature half matters for both kinds of
	// delete: removing the tree pulls the directory out from under a running
	// feature, and unregistering the project drops its running features from
	// the dashboard with no way left to stop them.
	if multiui.IsCloopRunningUnder(entry.Path) {
		jsonErr(w, "project or one of its features has an active cloop run — stop it first", http.StatusConflict)
		return
	}

	// Whether the directory may go too, decided before anything changes so a
	// refusal leaves the project exactly as it was (Task 20418). Only a
	// directory this hub made itself under its projects root, recorded when
	// it made it: an adopted one — a checkout that existed first, a path an
	// operator registered — is never the hub's to remove, whatever the
	// caller's role.
	hubMade := false
	if deleteRoot {
		claim, refusal := s.deletableRoot(entry.Path)
		hubMade = claim.HubMade
		if refusal != nil {
			s.auditProjectLifecycle(r, auditaction.ActionProjectDelete, entry.Path, map[string]any{
				"outcome": "refused", "name": entry.Name, "owner": entry.Owner,
				"delete_root": true, "root_deleted": false, "hub_made": claim.HubMade, "reason": refusal.Error(),
			})
			apierror.WriteError(w, apierror.New(apierror.CodeConflict, refusal.Error()).
				WithDetails(map[string]any{"path": entry.Path}))
			return
		}
	}

	// Its members first (Task 20366). Memberships are keyed by path, so a
	// roster that outlived the project would admit those people to whatever is
	// registered here next. Before the registry change, and fatal to the
	// delete: a failure leaves the project listed with its roster, rather than
	// unlisted with the roster still waiting at its path.
	if err := s.dropProjectMembers(r, entry); err != nil {
		jsonErr(w, "could not remove the project's members, so it was not removed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// Its knowledge bindings too (Task 20467), for the same reason: keyed by
	// path, they would let whatever is registered here next search the
	// knowledge bound to this project.
	if err := s.dropProjectKnowledge(r, entry); err != nil {
		jsonErr(w, "could not remove the project's knowledge bindings, so it was not removed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// And every readers-list entry naming it, on either side (Task 20498):
	// the projects that could read it, and what it could read. Keyed by path,
	// an entry left behind would let whatever is registered here next read,
	// or be read by, the other project.
	readersOtherSide, err := s.dropProjectReaders(r, entry)
	if err != nil {
		jsonErr(w, "could not remove the project's readers-list entries, so it was not removed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// And the bindings of the proxy-only credentials presented for it (Task
	// 20537): keyed by path, a binding left standing would present its
	// credential for whatever is registered here next.
	if err := s.dropProjectBindings(r, entry); err != nil {
		jsonErr(w, "could not end the project's credential bindings, so it was not removed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// And its schedules (Task 20545): keyed by path, a schedule left standing
	// would fire, acting for its owner, in whatever is registered here next.
	if err := s.dropProjectSchedules(r, entry); err != nil {
		jsonErr(w, "could not delete the project's schedules, so it was not removed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Remove from the persistent registry. This is a no-op for entries that
	// only live in the in-process Projects slice or are derived from
	// s.WorkDir, but we already refused the latter above.
	if err := multiui.RemovePath(entry.Path); err != nil {
		jsonErr(w, "failed to update registry: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// And its customer (Task 20522), after the registry: a project created
	// here next starts owned by whoever creates it, not by a customer it never
	// belonged to. A failure leaves a row naming no registered project, which
	// the next creation at this path overwrites.
	s.forgetProjectCustomer(entry.Path)
	// Its open streams go with it (Task 20366): rooms are keyed by path, so a
	// socket left in this one would be sent whatever is registered here next.
	s.closeProjectStreams(entry.Path, "this project was removed from the hub")
	// The projects its entries named lost a reader or a project they could
	// read, and every Readers section that offered it to add must stop
	// (Task 20503).
	s.readersChanged(readersOtherSide...)
	s.readersRefreshAll()
	s.egressRefreshAll()
	// Give the owner their project slot back (Task 20182). Keyed on the
	// entry's recorded owner rather than on the caller, so an admin
	// deleting somebody else's project credits the right tenant.
	s.releaseQuota(entry.Owner, quota.ResProjects, 1)

	// Drop the in-memory --projects flag entry (if any) so the next
	// allProjectEntries() call doesn't resurrect this project until the
	// server restarts.
	s.removeProjectsFlag(entry.Path)

	// Drop the project's buffered live output. Without this the bytes sit in
	// memory for the daemon's lifetime and would replay to whoever next
	// registers this path — a deleted project is exactly the case where
	// "nobody is watching, so it can wait for LRU eviction" is wrong
	// (Task 20189).
	s.liveLogEvict(entry.Path)

	rootDeleted := false
	var removeErr error
	if deleteRoot {
		// deletableRoot above established that this is a directory the hub
		// made, still the one it made, and overlapping nothing it protects.
		if removeErr = os.RemoveAll(entry.Path); removeErr == nil {
			rootDeleted = true
		}
	}
	// The path is free to be created again: its project is gone.
	s.releaseProjectClaim(entry.Path)
	s.auditProjectLifecycle(r, auditaction.ActionProjectDelete, entry.Path, map[string]any{
		"outcome": "removed", "name": entry.Name, "owner": entry.Owner,
		"delete_root": deleteRoot, "root_deleted": rootDeleted, "hub_made": hubMade,
	})
	if removeErr != nil {
		// Registry entry is already gone; surface the disk error to the
		// caller so they see why the dir is still on disk.
		jsonErr(w, "registry entry removed, but failed to delete dir: "+removeErr.Error(), http.StatusInternalServerError)
		return
	}

	// Notify all connected clients so the projects list refreshes.
	s.refreshProjectStatuses()
	s.broadcastProjectsUpdate()

	jsonOK(w, map[string]interface{}{
		"ok":           true,
		"project":      entry.Name,
		"path":         entry.Path,
		"root_deleted": rootDeleted,
	})
}

// removeProjectsFlag drops the given absolute path from the in-memory
// s.Projects slice (the --projects/--scan CLI flag list). Called after a
// delete so the path doesn't reappear on the next allProjectEntries() rebuild.
// No-op when the path was not present.
func (s *Server) removeProjectsFlag(absPath string) {
	s.projectsMu.Lock()
	defer s.projectsMu.Unlock()
	if len(s.Projects) == 0 {
		return
	}
	filtered := s.Projects[:0]
	for _, p := range s.Projects {
		abs, err := filepath.Abs(p)
		if err == nil && abs == absPath {
			continue
		}
		filtered = append(filtered, p)
	}
	s.Projects = filtered
}

// isSafeProjectRoot reports whether path is a plausible project root at all —
// the rules of pkg/projectconfine that do not depend on anything the hub has
// registered (Task 20188). The whole invariant, which is what creation,
// dispatch and deletion apply, is projectconfine.Policy (project_confine.go).
func isSafeProjectRoot(path string) bool {
	if path == "" || !filepath.IsAbs(path) {
		return false
	}
	return projectconfine.UnsafeReason(filepath.Clean(path), hubHome()) == ""
}

// ── Knowledge Base handlers ──────────────────────────────────────────────────

// handleKBList returns all KB entries as JSON (GET /api/kb).
func (s *Server) handleKBList(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	store, err := kb.Load(workDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	entries := store.Entries
	if entries == nil {
		entries = []*kb.Entry{}
	}
	jsonOK(w, map[string]interface{}{"entries": entries})
}

// handleKBAdd creates a new KB entry (POST /api/kb).
// Body: { "title": "...", "body": "...", "tags": ["a","b"] }
func (s *Server) handleKBAdd(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	var req struct {
		Title string   `json:"title"`
		Body  string   `json:"body"`
		Tags  []string `json:"tags"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Title = strings.TrimSpace(req.Title)
	req.Body = strings.TrimSpace(req.Body)
	if req.Title == "" {
		http.Error(w, "title required", http.StatusBadRequest)
		return
	}
	entry, err := kb.Add(workDir, req.Title, req.Body, req.Tags)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "entry": entry})
}

// handleKBDelete removes a KB entry by ID (DELETE /api/kb/{id}).
func (s *Server) handleKBDelete(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	id, ok := parsePositiveID(r.PathValue("id"))
	if !ok {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	if err := kb.Remove(workDir, id); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	jsonOK(w, map[string]interface{}{"ok": true})
}

// handleKBSearch returns KB entries whose title, content, or tags contain the
// query string (case-insensitive substring match). GET /api/kb/search?q=...
func (s *Server) handleKBSearch(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	q := strings.ToLower(boundedQueryString(r.URL.Query().Get("q"), maxQueryStringLen))
	store, err := kb.Load(workDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var matched []*kb.Entry
	for _, e := range store.Entries {
		if q == "" ||
			strings.Contains(strings.ToLower(e.Title), q) ||
			strings.Contains(strings.ToLower(e.Content), q) ||
			func() bool {
				for _, t := range e.Tags {
					if strings.Contains(strings.ToLower(t), q) {
						return true
					}
				}
				return false
			}() {
			matched = append(matched, e)
		}
	}
	if matched == nil {
		matched = []*kb.Entry{}
	}
	jsonOK(w, map[string]interface{}{"entries": matched})
}

// handleTimeline returns timeline bar data derived from pkg/timeline for the
// SVG Gantt chart in the web UI. Response JSON:
//
//	{ "bars": [...], "planStart": "<RFC3339>", "now": "<RFC3339>" }
//
// Each bar includes task metadata needed for the tooltip (assignee, estimated
// vs actual minutes, depends_on).
func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	ps, err := s.loadStateView(s.resolveWorkDir(r))
	if err != nil || ps.Plan == nil {
		jsonOK(w, map[string]interface{}{"bars": []struct{}{}, "planStart": time.Now().Format(time.RFC3339), "now": time.Now().Format(time.RFC3339)})
		return
	}

	// Determine plan start: earliest StartedAt among tasks, or now.
	planStart := time.Now()
	for _, t := range ps.Plan.Tasks {
		if t.StartedAt != nil && !t.StartedAt.IsZero() {
			if t.StartedAt.Before(planStart) {
				planStart = *t.StartedAt
			}
		}
	}
	// If no task has started yet, use a window starting 5 minutes ago so the
	// 'now' cursor appears near the left of the chart.
	allPending := true
	for _, t := range ps.Plan.Tasks {
		if t.Status != pm.TaskPending {
			allPending = false
			break
		}
	}
	if allPending {
		planStart = time.Now().Add(-5 * time.Minute)
	}

	bars := timeline.Build(ps.Plan, planStart)

	// Build enriched response bars with extra fields for the UI tooltip.
	type TimelineBar struct {
		TaskID           int    `json:"taskId"`
		Title            string `json:"title"`
		Start            string `json:"start"`
		End              string `json:"end"`
		Status           string `json:"status"`
		Assignee         string `json:"assignee"`
		EstimatedMinutes int    `json:"estimatedMinutes"`
		ActualMinutes    int    `json:"actualMinutes"`
		DependsOn        []int  `json:"dependsOn"`
	}

	// Build a task-id → Task map for quick lookup.
	taskMap := make(map[int]*pm.Task, len(ps.Plan.Tasks))
	for _, t := range ps.Plan.Tasks {
		taskMap[t.ID] = t
	}

	result := make([]TimelineBar, 0, len(bars))
	for _, b := range bars {
		tb := TimelineBar{
			TaskID: b.TaskID,
			Title:  b.Title,
			Start:  b.Start.Format(time.RFC3339),
			End:    b.End.Format(time.RFC3339),
			Status: string(b.Status),
		}
		if t, ok := taskMap[b.TaskID]; ok {
			tb.Assignee = t.Assignee
			tb.EstimatedMinutes = t.EstimatedMinutes
			tb.ActualMinutes = t.ActualMinutes
			if len(t.DependsOn) > 0 {
				tb.DependsOn = t.DependsOn
			} else {
				tb.DependsOn = []int{}
			}
		} else {
			tb.DependsOn = []int{}
		}
		result = append(result, tb)
	}

	jsonOK(w, map[string]interface{}{
		"bars":      result,
		"planStart": planStart.Format(time.RFC3339),
		"now":       time.Now().Format(time.RFC3339),
	})
}

// ── Dependency graph handler ─────────────────────────────────────────────────

// handleDeps returns nodes (id, title, status, priority) and edges (from, to)
// for the task dependency graph. GET /api/deps
func (s *Server) handleDeps(w http.ResponseWriter, r *http.Request) {
	ps, err := s.loadStateView(s.resolveWorkDir(r))
	if err != nil || ps.Plan == nil {
		jsonOK(w, map[string]interface{}{"nodes": []struct{}{}, "edges": []struct{}{}})
		return
	}

	type Node struct {
		ID          int    `json:"id"`
		Title       string `json:"title"`
		Status      string `json:"status"`
		Priority    int    `json:"priority"`
		Description string `json:"description"`
		Assignee    string `json:"assignee,omitempty"`
		Deadline    string `json:"deadline,omitempty"`
	}
	type Edge struct {
		From int `json:"from"`
		To   int `json:"to"`
	}

	nodes := make([]Node, 0, len(ps.Plan.Tasks))
	edges := make([]Edge, 0)

	for _, t := range ps.Plan.Tasks {
		deadline := ""
		if t.Deadline != nil && !t.Deadline.IsZero() {
			deadline = t.Deadline.Format("2006-01-02 15:04")
		}
		nodes = append(nodes, Node{
			ID:          t.ID,
			Title:       t.Title,
			Status:      string(t.Status),
			Priority:    t.Priority,
			Description: t.Description,
			Assignee:    t.Assignee,
			Deadline:    deadline,
		})
		for _, dep := range t.DependsOn {
			// Edge means dep must complete before t → dep blocks t
			edges = append(edges, Edge{From: dep, To: t.ID})
		}
	}

	jsonOK(w, map[string]interface{}{"nodes": nodes, "edges": edges})
}

// ── Risk Matrix handler ───────────────────────────────────────────────────────

// handleRiskMatrix returns the cached risk/impact matrix entries for all
// active tasks as JSON. Scores come from the RiskScore and ImpactScore fields
// cached by `cloop task ai-risk-matrix --apply`. Tasks without cached scores
// have risk_score and impact_score equal to 0.
// GET /api/risk-matrix
func (s *Server) handleRiskMatrix(w http.ResponseWriter, r *http.Request) {
	ps, err := s.loadStateView(s.resolveWorkDir(r))
	if err != nil || ps.Plan == nil {
		jsonOK(w, map[string]interface{}{"entries": []struct{}{}, "goal": ""})
		return
	}
	entries := riskmatrix.BuildFromCache(ps.Plan)
	jsonOK(w, map[string]interface{}{
		"entries": entries,
		"goal":    ps.Plan.Goal,
	})
}

// ── Analytics handler ─────────────────────────────────────────────────────────

// maxAnalyticsWindowDays caps the ?from/?to span of /api/analytics at ten
// years. The handler builds one label per day in the window and sizes a
// float64 slice per provider from it, so the window is a direct multiplier on
// both allocation and response size. Ten years is far beyond any real
// project's history while keeping the worst case in the low megabytes.
const maxAnalyticsWindowDays = 3660

// handleAnalytics returns a JSON payload with all data needed by the analytics
// dashboard tab. Accepts optional ?from=YYYY-MM-DD and ?to=YYYY-MM-DD query
// params. The date range is clamped to maxAnalyticsWindowDays.
// GET /api/analytics
func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)

	// Parse optional date-range filter (default: last 30 days).
	const dayFmt = "2006-01-02"
	now := time.Now().UTC()
	fromDefault := now.AddDate(0, 0, -30).Truncate(24 * time.Hour)
	toDefault := now.Add(24 * time.Hour).Truncate(24 * time.Hour)

	parseDay := func(s string, def time.Time) time.Time {
		if s == "" {
			return def
		}
		if t, err := time.Parse(dayFmt, s); err == nil {
			return t.UTC()
		}
		return def
	}
	fromTime := parseDay(r.URL.Query().Get("from"), fromDefault)
	toTime := parseDay(r.URL.Query().Get("to"), toDefault).Add(24 * time.Hour) // inclusive

	// Clamp the window before anything sizes an allocation from it
	// (Task 20188). parseDay validates only that the value is a date, and
	// time.Parse accepts years 0000-9999 — so ?from=0001-01-01&to=9999-12-31
	// drove the label loop below ~3.65M times and sized three more slices per
	// provider off the result. A 60-byte request returned a 109 MB body, at
	// the *read* permission. Normalising an inverted range here also keeps
	// every dataset the same width as the label axis, so the chart cannot
	// silently misalign costs against dates.
	if toTime.Before(fromTime) {
		fromTime, toTime = toTime, fromTime
	}
	if maxSpan := time.Duration(maxAnalyticsWindowDays) * 24 * time.Hour; toTime.Sub(fromTime) > maxSpan {
		fromTime = toTime.Add(-maxSpan)
	}

	// ── 1. Status donut (current plan state) ──────────────────────────────────
	type statusDonut struct {
		Labels []string `json:"labels"`
		Values []int    `json:"values"`
	}
	donut := statusDonut{
		Labels: []string{"Pending", "In Progress", "Done", "Failed", "Skipped", "Timed Out"},
		Values: make([]int, 6),
	}
	ps, stateErr := s.loadStateView(workDir)
	if stateErr == nil && ps.Plan != nil {
		for _, t := range ps.Plan.Tasks {
			switch t.Status {
			case pm.TaskPending:
				donut.Values[0]++
			case pm.TaskInProgress:
				donut.Values[1]++
			case pm.TaskDone:
				donut.Values[2]++
			case pm.TaskFailed:
				donut.Values[3]++
			case pm.TaskSkipped:
				donut.Values[4]++
			default:
				donut.Values[5]++
			}
		}
	}

	// ── 2. Read cost ledger (source for cost trend + velocity + latency) ───────
	ledger, _ := cost.ReadLedger(workDir)

	// Build date → per-provider cost map, and date → count for velocity.
	type costKey struct {
		Date     string
		Provider string
	}
	costByDayProvider := map[costKey]float64{}
	velocityByDay := map[string]int{}
	providerSet := map[string]struct{}{}

	for _, e := range ledger {
		if e.Timestamp.IsZero() {
			continue
		}
		if e.Timestamp.Before(fromTime) || !e.Timestamp.Before(toTime) {
			continue
		}
		day := e.Timestamp.UTC().Format(dayFmt)
		k := costKey{Date: day, Provider: e.Provider}
		costByDayProvider[k] += e.EstimatedUSD
		velocityByDay[day]++
		if e.Provider != "" {
			providerSet[e.Provider] = struct{}{}
		}
	}

	// ── 3. Generate date labels spanning the range ────────────────────────────
	var dateLabels []string
	for d := fromTime; !d.After(toTime.Add(-24 * time.Hour)); d = d.AddDate(0, 0, 1) {
		dateLabels = append(dateLabels, d.Format(dayFmt))
	}
	if len(dateLabels) == 0 {
		dateLabels = []string{now.Format(dayFmt)}
	}

	// ── 4. Cost trend datasets ─────────────────────────────────────────────────
	type costDataset struct {
		Provider string    `json:"provider"`
		Values   []float64 `json:"values"`
	}
	var providers []string
	for p := range providerSet {
		providers = append(providers, p)
	}
	sort.Strings(providers)

	costDatasets := make([]costDataset, 0, len(providers))
	for _, p := range providers {
		vals := make([]float64, len(dateLabels))
		for i, d := range dateLabels {
			vals[i] = costByDayProvider[costKey{Date: d, Provider: p}]
		}
		costDatasets = append(costDatasets, costDataset{Provider: p, Values: vals})
	}

	// ── 5. Velocity sparkline (tasks/day) ─────────────────────────────────────
	// Last 14 days regardless of selected range.
	velFrom := now.AddDate(0, 0, -13).Truncate(24 * time.Hour)
	var velLabels []string
	var velValues []int
	for d := velFrom; !d.After(now); d = d.AddDate(0, 0, 1) {
		day := d.Format(dayFmt)
		velLabels = append(velLabels, day)
		// Count from full ledger (not date-filtered).
		cnt := 0
		for _, e := range ledger {
			if !e.Timestamp.IsZero() && e.Timestamp.UTC().Format(dayFmt) == day {
				cnt++
			}
		}
		velValues = append(velValues, cnt)
	}

	// ── 6. Burndown chart ─────────────────────────────────────────────────────
	// Cumulative tasks completed (from ledger) vs. remaining (from plan).
	totalTasks := 0
	if stateErr == nil && ps.Plan != nil {
		totalTasks = len(ps.Plan.Tasks)
	}
	// Map day → cumulative done up to that day.
	cumDone := make([]int, len(dateLabels))
	remaining := make([]int, len(dateLabels))
	// Count completed tasks per day from the ledger.
	doneByDay := map[string]int{}
	for _, e := range ledger {
		if e.Timestamp.IsZero() {
			continue
		}
		if e.Timestamp.Before(fromTime) || !e.Timestamp.Before(toTime) {
			continue
		}
		doneByDay[e.Timestamp.UTC().Format(dayFmt)]++
	}
	running := 0
	for i, d := range dateLabels {
		running += doneByDay[d]
		cumDone[i] = running
		rem := totalTasks - running
		if rem < 0 {
			rem = 0
		}
		remaining[i] = rem
	}

	// ── 7. Latency histogram (from checkpoint history) ────────────────────────
	// Scan .cloop/task-checkpoints/ for "complete" events with ElapsedSec.
	latByProvider := map[string][]float64{}

	cpBase := filepath.Join(workDir, ".cloop", "task-checkpoints")
	if entries, err := os.ReadDir(cpBase); err == nil {
		for _, taskDir := range entries {
			if !taskDir.IsDir() {
				continue
			}
			taskPath := filepath.Join(cpBase, taskDir.Name())
			files, err := os.ReadDir(taskPath)
			if err != nil {
				continue
			}
			for _, f := range files {
				if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
					continue
				}
				// Per-iteration checkpoint files are tiny JSON metadata
				// (largest observed: a few KB). 1 MiB cap prevents a
				// runaway/corrupt checkpoint from blowing this analytics
				// scan out — silently skip on overrun rather than fail
				// the whole histogram.
				raw, err := boundedread.ReadFile(filepath.Join(taskPath, f.Name()), 1<<20)
				if err != nil {
					continue
				}
				var cp struct {
					Event      string    `json:"event"`
					Provider   string    `json:"provider"`
					ElapsedSec float64   `json:"elapsed_sec"`
					Timestamp  time.Time `json:"timestamp"`
				}
				if err := json.Unmarshal(raw, &cp); err != nil {
					continue
				}
				if cp.Event != "complete" || cp.ElapsedSec <= 0 {
					continue
				}
				if !cp.Timestamp.IsZero() {
					if cp.Timestamp.Before(fromTime) || !cp.Timestamp.Before(toTime) {
						continue
					}
				}
				prov := cp.Provider
				if prov == "" {
					prov = "unknown"
				}
				latByProvider[prov] = append(latByProvider[prov], cp.ElapsedSec)
			}
		}
	}

	// Build histogram buckets: 0-5s, 5-15s, 15-30s, 30-60s, 60-120s, >120s
	bucketLabels := []string{"0–5s", "5–15s", "15–30s", "30–60s", "1–2m", ">2m"}
	bucketEdges := []float64{5, 15, 30, 60, 120}

	bucket := func(sec float64) int {
		for i, edge := range bucketEdges {
			if sec < edge {
				return i
			}
		}
		return len(bucketEdges)
	}

	type latDataset struct {
		Provider string `json:"provider"`
		Counts   []int  `json:"counts"`
	}
	var latProviders []string
	for p := range latByProvider {
		latProviders = append(latProviders, p)
	}
	sort.Strings(latProviders)

	latDatasets := make([]latDataset, 0, len(latProviders))
	for _, p := range latProviders {
		counts := make([]int, len(bucketLabels))
		for _, s := range latByProvider[p] {
			counts[bucket(s)]++
		}
		latDatasets = append(latDatasets, latDataset{Provider: p, Counts: counts})
	}

	jsonOK(w, map[string]interface{}{
		"status_donut": donut,
		"burndown": map[string]interface{}{
			"labels":          dateLabels,
			"done_cumulative": cumDone,
			"remaining":       remaining,
		},
		"cost_trend": map[string]interface{}{
			"labels":   dateLabels,
			"datasets": costDatasets,
		},
		"velocity": map[string]interface{}{
			"labels": velLabels,
			"values": velValues,
		},
		"latency": map[string]interface{}{
			"buckets":  bucketLabels,
			"datasets": latDatasets,
		},
	})
}

// handleEpics returns the epic groupings derived from "epic:" task tags.
// It rebuilds epics from existing tags in the plan — no AI call is made here.
// GET /api/epics
func (s *Server) handleEpics(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)

	ps, err := s.loadStateView(workDir)
	if err != nil || ps.Plan == nil {
		jsonOK(w, map[string]interface{}{"epics": []interface{}{}})
		return
	}

	epics := epic.EpicsFromTags(ps.Plan)
	if len(epics) == 0 {
		jsonOK(w, map[string]interface{}{"epics": []interface{}{}})
		return
	}

	progress := epic.Progress(ps.Plan, epics)
	jsonOK(w, map[string]interface{}{"epics": progress})
}

// ── budget handlers ───────────────────────────────────────────────────────────

// handleBudgetGet returns the global budget config, today's usage, per-project
// config, and effective resolved limits. GET /api/budget
func (s *Server) handleBudgetGet(w http.ResponseWriter, r *http.Request) {
	globalCfg, err := globalbudget.Load()
	if err != nil {
		jsonErr(w, "global budget load failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	usage, err := globalbudget.DailyUsage()
	if err != nil {
		usage = globalbudget.DailyStats{} // non-fatal — return zero values
	}

	// Per-project config.
	workDir := s.resolveWorkDir(r)
	projCfg, _ := config.Load(workDir)
	var projBudget config.BudgetConfig
	var projCC config.ClaudeCodeConfig
	if projCfg != nil {
		projBudget = projCfg.Budget
		projCC = projCfg.ClaudeCode
	}

	// Effective resolved limits.
	effectiveUSD := globalbudget.EffectiveProjectUSDLimit(globalCfg, projBudget.GlobalUSDPct)
	effectiveTokens := globalbudget.EffectiveProjectTokenLimit(globalCfg, projBudget.GlobalTokenPct)

	jsonOK(w, map[string]interface{}{
		"global": map[string]interface{}{
			"daily_usd_limit":     globalCfg.DailyUSDLimit,
			"daily_token_limit":   globalCfg.DailyTokenLimit,
			"alert_threshold_pct": globalCfg.AlertThresholdPct,
		},
		"usage": map[string]interface{}{
			"total_usd":    usage.TotalUSD,
			"total_tokens": usage.TotalTokens,
			"entry_count":  usage.EntryCount,
		},
		"project": map[string]interface{}{
			"daily_usd_limit":     projBudget.DailyUSDLimit,
			"daily_token_limit":   projBudget.DailyTokenLimit,
			"monthly_usd":         projBudget.MonthlyUSD,
			"global_usd_pct":      projBudget.GlobalUSDPct,
			"global_token_pct":    projBudget.GlobalTokenPct,
			"alert_threshold_pct": projBudget.AlertThresholdPct,
			// Claude Code subscription caps — single source of truth in
			// cfg.ClaudeCode (also exposed by /api/claudecode-limits and the
			// "Set Caps" modal on the project overview). Both UIs read/write
			// the same fields. See Task 20074.
			"max_weekly_pct":    projCC.MaxWeeklyPct,
			"max_five_hour_pct": projCC.MaxFiveHourPct,
			"block_extra_usage": projBudget.ShouldBlockExtraUsage(),
		},
		"effective": map[string]interface{}{
			"daily_usd_limit":   effectiveUSD,
			"daily_token_limit": effectiveTokens,
		},
	})
}

// handleBudgetGlobalSave saves global budget limits. PUT /api/budget/global
func (s *Server) handleBudgetGlobalSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DailyUSDLimit     float64 `json:"daily_usd_limit"`
		DailyTokenLimit   int     `json:"daily_token_limit"`
		AlertThresholdPct int     `json:"alert_threshold_pct"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	// Reject negative spend limits and out-of-range alert thresholds before
	// they hit disk. Without this guard a hand-typed "-1" silently disables
	// budget enforcement (because every comparison "spend < -1" is false) and
	// an alert_threshold_pct of 200 fires nothing useful.
	if req.DailyUSDLimit < 0 {
		jsonErr(w, "daily_usd_limit must be >= 0", http.StatusBadRequest)
		return
	}
	if req.DailyTokenLimit < 0 {
		jsonErr(w, "daily_token_limit must be >= 0", http.StatusBadRequest)
		return
	}
	if req.AlertThresholdPct < config.AlertThresholdMin || req.AlertThresholdPct > config.AlertThresholdMax {
		jsonErr(w, fmt.Sprintf("alert_threshold_pct must be between %d and %d", config.AlertThresholdMin, config.AlertThresholdMax), http.StatusBadRequest)
		return
	}
	cfg := globalbudget.GlobalBudgetConfig{
		DailyUSDLimit:     req.DailyUSDLimit,
		DailyTokenLimit:   req.DailyTokenLimit,
		AlertThresholdPct: req.AlertThresholdPct,
	}
	if err := globalbudget.Save(cfg); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// handleBudgetProjectSave saves per-project budget config. PUT /api/budget/project
func (s *Server) handleBudgetProjectSave(w http.ResponseWriter, r *http.Request) {
	// Claude Code subscription caps (max_weekly_pct / max_five_hour_pct) live in
	// cfg.ClaudeCode — same fields that /api/claudecode-limits writes. Both UI
	// forms (Budget tab and the "Set Caps" modal on the project overview) hit
	// these fields, so a value entered in one form is immediately visible in
	// the other. See Task 20074.
	var req struct {
		DailyUSDLimit     float64 `json:"daily_usd_limit"`
		DailyTokenLimit   int     `json:"daily_token_limit"`
		MonthlyUSD        float64 `json:"monthly_usd"`
		GlobalUSDPct      float64 `json:"global_usd_pct"`
		GlobalTokenPct    float64 `json:"global_token_pct"`
		AlertThresholdPct int     `json:"alert_threshold_pct"`
		MaxWeeklyPct      float64 `json:"max_weekly_pct"`
		MaxFiveHourPct    float64 `json:"max_five_hour_pct"`
		BlockExtraUsage   *bool   `json:"block_extra_usage,omitempty"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	// All percentages: [0, 100].
	for _, v := range []float64{req.MaxWeeklyPct, req.MaxFiveHourPct, req.GlobalUSDPct, req.GlobalTokenPct} {
		if v < 0 || v > 100 {
			jsonErr(w, "percentage values must be between 0 and 100", http.StatusBadRequest)
			return
		}
	}
	// All spend caps: must be >= 0. Zero is "no limit"; negative is meaningless
	// and bypasses every comparison-based gate downstream.
	if req.DailyUSDLimit < 0 {
		jsonErr(w, "daily_usd_limit must be >= 0", http.StatusBadRequest)
		return
	}
	if req.DailyTokenLimit < 0 {
		jsonErr(w, "daily_token_limit must be >= 0", http.StatusBadRequest)
		return
	}
	if req.MonthlyUSD < 0 {
		jsonErr(w, "monthly_usd must be >= 0", http.StatusBadRequest)
		return
	}
	if req.AlertThresholdPct < config.AlertThresholdMin || req.AlertThresholdPct > config.AlertThresholdMax {
		jsonErr(w, fmt.Sprintf("alert_threshold_pct must be between %d and %d", config.AlertThresholdMin, config.AlertThresholdMax), http.StatusBadRequest)
		return
	}
	workDir := s.resolveWorkDir(r)
	cfg, err := config.Load(workDir)
	if err != nil {
		jsonErr(w, "config load failed", http.StatusInternalServerError)
		return
	}
	cfg.Budget.DailyUSDLimit = req.DailyUSDLimit
	cfg.Budget.DailyTokenLimit = req.DailyTokenLimit
	cfg.Budget.MonthlyUSD = req.MonthlyUSD
	cfg.Budget.GlobalUSDPct = req.GlobalUSDPct
	cfg.Budget.GlobalTokenPct = req.GlobalTokenPct
	cfg.Budget.AlertThresholdPct = req.AlertThresholdPct
	cfg.ClaudeCode.MaxWeeklyPct = req.MaxWeeklyPct
	cfg.ClaudeCode.MaxFiveHourPct = req.MaxFiveHourPct
	if req.BlockExtraUsage != nil {
		cfg.Budget.BlockExtraUsage = req.BlockExtraUsage
	}
	if err := config.Save(workDir, cfg); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// handleRateLimits returns the most recent Anthropic rate-limit snapshot per
// model captured from anthropic-ratelimit-* response headers.
// GET /api/ratelimits
func (s *Server) handleRateLimits(w http.ResponseWriter, r *http.Request) {
	snap := ratelimit.Snapshot()
	models := make([]map[string]interface{}, 0, len(snap))
	for _, m := range snap {
		entry := map[string]interface{}{
			"model":      m.Model,
			"updated_at": m.UpdatedAt,
			"tier":       m.Tier,
			"requests": map[string]interface{}{
				"limit":     m.Requests.Limit,
				"remaining": m.Requests.Remaining,
				"used":      m.Requests.Used(),
				"pct":       m.Requests.PercentUsed(),
				"reset":     m.Requests.Reset,
			},
			"input_tokens": map[string]interface{}{
				"limit":     m.InputTokens.Limit,
				"remaining": m.InputTokens.Remaining,
				"used":      m.InputTokens.Used(),
				"pct":       m.InputTokens.PercentUsed(),
				"reset":     m.InputTokens.Reset,
			},
			"output_tokens": map[string]interface{}{
				"limit":     m.OutputTokens.Limit,
				"remaining": m.OutputTokens.Remaining,
				"used":      m.OutputTokens.Used(),
				"pct":       m.OutputTokens.PercentUsed(),
				"reset":     m.OutputTokens.Reset,
			},
			"tokens": map[string]interface{}{
				"limit":     m.Tokens.Limit,
				"remaining": m.Tokens.Remaining,
				"used":      m.Tokens.Used(),
				"pct":       m.Tokens.PercentUsed(),
				"reset":     m.Tokens.Reset,
			},
			"weekly": map[string]interface{}{
				"limit":     m.Weekly.Limit,
				"remaining": m.Weekly.Remaining,
				"used":      m.Weekly.Used(),
				"pct":       m.Weekly.PercentUsed(),
				"reset":     m.Weekly.Reset,
			},
			"five_hour": map[string]interface{}{
				"limit":     m.FiveHour.Limit,
				"remaining": m.FiveHour.Remaining,
				"used":      m.FiveHour.Used(),
				"pct":       m.FiveHour.PercentUsed(),
				"reset":     m.FiveHour.Reset,
			},
			"monthly_spend_usd": m.MonthlySpendUSD,
		}
		models = append(models, entry)
	}
	// Sort by model name for stable ordering.
	sort.Slice(models, func(i, j int) bool {
		return fmt.Sprint(models[i]["model"]) < fmt.Sprint(models[j]["model"])
	})
	jsonOK(w, map[string]interface{}{
		"models": models,
		"count":  len(models),
	})
}

// handleClaudeUsage fetches Claude Code subscription usage limits from
// the Anthropic OAuth usage API (5-hour, weekly, per-model breakdowns).
// GET /api/claude-usage
func (s *Server) handleClaudeUsage(w http.ResponseWriter, r *http.Request) {
	// FetchOrCachedUsage enforces a >=1-minute TTL and coalesces concurrent
	// callers, so a browser polling this endpoint plus the orchestrator's
	// per-task limit check share one HTTP round-trip per refresh window.
	// Scoped to the caller: on an OIDC hub each user has their own Claude
	// subscription, and reporting the host's utilization to everybody would
	// both leak one account's figures and mislead the rest (Task 20241).
	scope, scopeErr := s.claudeScopeFor(r)
	if scopeErr != nil {
		jsonErr(w, scopeErr.Error(), http.StatusForbidden)
		return
	}
	usage, err := ratelimit.FetchOrCachedUsageIn(scope.ConfigDir, "", 3*time.Minute)
	if err != nil && usage == nil {
		resp := map[string]interface{}{"error": err.Error()}
		// Distinguish "log in again" from a transient outage so the caller
		// can offer the fix instead of just showing a red string.
		var authErr *ratelimit.AuthError
		if errors.As(err, &authErr) {
			resp["reauth_required"] = true
			resp["auth_problem"] = string(authErr.Problem)
			resp["hint"] = authErr.Hint()
		}
		jsonOK(w, resp)
		return
	}
	jsonOK(w, usage)
}

// handleClaudeCodeLimitsGet returns the per-project claudecode subscription
// caps along with the current global utilization snapshot. Used by the
// project overview panel to render configurable limits.
// GET /api/claudecode-limits
func (s *Server) handleClaudeCodeLimitsGet(w http.ResponseWriter, r *http.Request) {
	workDir := s.resolveWorkDir(r)
	cfg, _ := config.Load(workDir)
	var cc config.ClaudeCodeConfig
	if cfg != nil {
		cc = cfg.ClaudeCode
	}
	// Cached for at least 1 minute; falls back to any stale snapshot so the
	// panel still renders historical numbers when the OAuth usage endpoint is
	// briefly unreachable.
	// Per-caller, for the same reason as /api/claude-usage.
	scope, scopeErr := s.claudeScopeFor(r)
	if scopeErr != nil {
		jsonErr(w, scopeErr.Error(), http.StatusForbidden)
		return
	}
	usage, usageErr := ratelimit.FetchOrCachedUsageIn(scope.ConfigDir, "", ratelimit.MinUsageCacheTTL)
	violations := ratelimit.CheckClaudeCodeLimits(cc, usage)
	violationStrs := make([]string, 0, len(violations))
	for _, v := range violations {
		violationStrs = append(violationStrs, v.Error())
	}
	resp := map[string]interface{}{
		"limits": map[string]interface{}{
			"max_weekly_pct":        cc.MaxWeeklyPct,
			"max_five_hour_pct":     cc.MaxFiveHourPct,
			"max_weekly_opus_pct":   cc.MaxWeeklyOpusPct,
			"max_weekly_sonnet_pct": cc.MaxWeeklySonnetPct,
		},
		"usage":      usage,
		"violations": violationStrs,
	}
	// Report the fetch error even when a stale snapshot is being served.
	// Discarding it here is what let this hub's caps sit frozen for four days
	// behind an expired token while the panel looked merely uninteresting:
	// every window rendered "not reported" and nothing said "log in again".
	if usageErr != nil {
		resp["usage_error"] = usageErr.Error()
		var authErr *ratelimit.AuthError
		if errors.As(usageErr, &authErr) {
			resp["reauth_required"] = true
			resp["auth_problem"] = string(authErr.Problem)
			resp["hint"] = authErr.Hint()
		}
		if usage != nil {
			// The numbers on screen are real but frozen at this instant.
			resp["stale"] = true
			resp["stale_since"] = usage.FetchedAt
		}
	}
	jsonOK(w, resp)
}

// handleClaudeCodeLimitsSave updates the per-project claudecode subscription
// caps in .cloop/config.yaml. PUT /api/claudecode-limits
func (s *Server) handleClaudeCodeLimitsSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MaxWeeklyPct       float64 `json:"max_weekly_pct"`
		MaxFiveHourPct     float64 `json:"max_five_hour_pct"`
		MaxWeeklyOpusPct   float64 `json:"max_weekly_opus_pct"`
		MaxWeeklySonnetPct float64 `json:"max_weekly_sonnet_pct"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	for _, v := range []float64{req.MaxWeeklyPct, req.MaxFiveHourPct, req.MaxWeeklyOpusPct, req.MaxWeeklySonnetPct} {
		if v < 0 || v > 100 {
			jsonErr(w, "percentage values must be between 0 and 100", http.StatusBadRequest)
			return
		}
	}
	workDir := s.resolveWorkDir(r)
	cfg, err := config.Load(workDir)
	if err != nil {
		jsonErr(w, "config load failed", http.StatusInternalServerError)
		return
	}
	cfg.ClaudeCode.MaxWeeklyPct = req.MaxWeeklyPct
	cfg.ClaudeCode.MaxFiveHourPct = req.MaxFiveHourPct
	cfg.ClaudeCode.MaxWeeklyOpusPct = req.MaxWeeklyOpusPct
	cfg.ClaudeCode.MaxWeeklySonnetPct = req.MaxWeeklySonnetPct
	if err := config.Save(workDir, cfg); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// claudeAuthManager lazily allocates the single Manager that owns the
// in-flight `claude auth login` subprocess. Allocated on first use so test
// servers that construct Server{} directly still work without explicit wiring.
func (s *Server) claudeAuthManager() *claudecodeauth.Manager {
	s.ccAuthMu.Lock()
	defer s.ccAuthMu.Unlock()
	if s.ccAuth == nil {
		s.ccAuth = claudecodeauth.NewManager()
	}
	return s.ccAuth
}

// handleClaudeCodeAuthStatus returns the current Claude Code login status
// alongside any in-flight login session state. Used by the UI to render the
// login panel.
// GET /api/claudecode/auth/status
func (s *Server) handleClaudeCodeAuthStatus(w http.ResponseWriter, r *http.Request) {
	if denyHostSideEffect(w, "", "claude CLI (auth status)") {
		return
	}
	scope, err := s.claudeScopeFor(r)
	if err != nil {
		jsonErr(w, err.Error(), http.StatusForbidden)
		return
	}
	resp := map[string]interface{}{"per_user": scope.PerUser()}
	if st, err := claudecodeauth.FetchStatus(r.Context(), scope.ConfigDir); err != nil {
		resp["status_error"] = err.Error()
	} else {
		resp["status"] = st
	}
	resp["session"] = s.claudeAuthManager().Snapshot(scope.Owner)
	jsonOK(w, resp)
}

// handleClaudeCodeAuthLoginStart kicks off `claude auth login` and returns
// the OAuth URL the user must visit in their browser.
// POST /api/claudecode/auth/login  body: {"console":bool,"email":string,"sso":bool}
func (s *Server) handleClaudeCodeAuthLoginStart(w http.ResponseWriter, r *http.Request) {
	if denyHostSideEffect(w, "", "claude CLI (auth login)") {
		return
	}
	scope, err := s.claudeScopeFor(r)
	if err != nil {
		jsonErr(w, err.Error(), http.StatusForbidden)
		return
	}
	// The login is a `claude auth login` child that waits for its code in
	// this process, so the code must come back here (Task 20354): the member
	// that starts it claims it, and the code and cancel requests are routed
	// to that member.
	if s.claimOrRoute(w, r, ownerCCAuth, scope.Owner) {
		return
	}
	var req struct {
		Console bool   `json:"console"`
		Email   string `json:"email"`
		SSO     bool   `json:"sso"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	sess, err := s.claudeAuthManager().Start(r.Context(), scope.Owner, scope.ConfigDir, claudecodeauth.LoginOptions{
		Console: req.Console,
		Email:   req.Email,
		SSO:     req.SSO,
	})
	if err != nil {
		jsonErr(w, err.Error(), http.StatusBadGateway)
		return
	}
	jsonOK(w, map[string]interface{}{"session": sess.Snapshot()})
}

// handleClaudeCodeAuthLoginCode pipes the OAuth authorization code to the
// in-flight login session and returns the final outcome.
// POST /api/claudecode/auth/login/code  body: {"code":string}
func (s *Server) handleClaudeCodeAuthLoginCode(w http.ResponseWriter, r *http.Request) {
	if denyHostSideEffect(w, "", "claude CLI (auth login)") {
		return
	}
	scope, err := s.claudeScopeFor(r)
	if err != nil {
		jsonErr(w, err.Error(), http.StatusForbidden)
		return
	}
	if s.routeToOwner(w, r, ownerCCAuth, scope.Owner) {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	st, err := s.claudeAuthManager().SubmitCode(scope.Owner, req.Code)
	s.releaseClusterClaim(ownerCCAuth, scope.Owner)
	if err != nil {
		jsonErr(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Reauthentication invalidates the cached Claude Code usage snapshot:
	// the previous identity's window/extra-usage numbers no longer apply.
	// Scoped, so one user logging in does not blank every other tenant's
	// cached figures.
	ratelimit.ClearUsageCacheIn(scope.ConfigDir)
	// Refresh status so the UI doesn't have to round-trip a second call.
	resp := map[string]interface{}{"session": st}
	if status, sErr := claudecodeauth.FetchStatus(r.Context(), scope.ConfigDir); sErr == nil {
		resp["status"] = status
	}
	jsonOK(w, resp)
}

// handleClaudeCodeAuthLoginCancel kills the current login session (if any).
// POST /api/claudecode/auth/login/cancel
func (s *Server) handleClaudeCodeAuthLoginCancel(w http.ResponseWriter, r *http.Request) {
	scope, err := s.claudeScopeFor(r)
	if err != nil {
		jsonErr(w, err.Error(), http.StatusForbidden)
		return
	}
	if s.routeToOwner(w, r, ownerCCAuth, scope.Owner) {
		return
	}
	s.claudeAuthManager().Cancel(scope.Owner)
	s.releaseClusterClaim(ownerCCAuth, scope.Owner)
	jsonOK(w, map[string]bool{"ok": true})
}

// handleClaudeCodeAuthLogout calls `claude auth logout`.
// POST /api/claudecode/auth/logout
func (s *Server) handleClaudeCodeAuthLogout(w http.ResponseWriter, r *http.Request) {
	if denyHostSideEffect(w, "", "claude CLI (auth logout)") {
		return
	}
	scope, err := s.claudeScopeFor(r)
	if err != nil {
		jsonErr(w, err.Error(), http.StatusForbidden)
		return
	}
	if err := claudecodeauth.Logout(r.Context(), scope.ConfigDir); err != nil {
		jsonErr(w, err.Error(), http.StatusBadGateway)
		return
	}
	// Discard cached usage — it belonged to the now-logged-out identity.
	ratelimit.ClearUsageCacheIn(scope.ConfigDir)
	jsonOK(w, map[string]bool{"ok": true})
}

// handleOptionsToggle flips a persistent CLI-mode flag in project state so that
// the running orchestrator (which re-reads s.AutoEvolve / s.InnovateMode each
// loop iteration) picks up the change, and so the next `cloop run` honors it.
// POST /api/options/toggle  body: {"flag":"auto_evolve"|"innovate_mode"|"skip_clarify"|"parallel"|"plan_only"|"retry_failed"|"dry_run"|"require_committed"|"require_pushed"|"follow_builds","value":bool}
func (s *Server) handleOptionsToggle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Flag  string `json:"flag"`
		Value bool   `json:"value"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	workDir := s.resolveWorkDir(r)
	ps, err := state.Load(workDir)
	if err != nil {
		jsonErr(w, "no project found", http.StatusNotFound)
		return
	}
	// Done means committed (Task 20370) is stored on its own, the way the
	// review gate is: a run may be saving its tasks right now, and a full
	// save from this handler's copy would write stale tasks back over them.
	// Pushing implies committing, so asking for it switches the check on.
	if req.Flag == "require_committed" || req.Flag == "require_pushed" {
		p := ps.CommitPolicy.Clone()
		if p == nil {
			p = &pm.CommitPolicy{}
		}
		if req.Flag == "require_committed" {
			p.Enabled = req.Value
		} else {
			p.Pushed = req.Value
			if req.Value {
				p.Enabled = true
			}
		}
		if err := state.SetCommitPolicy(workDir, p); err != nil {
			jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if fresh, err := state.LoadLite(workDir); err == nil {
			s.broadcastStateDiff(workDir, fresh)
		}
		jsonOK(w, map[string]interface{}{"ok": true, "commit_policy": p})
		return
	}
	// Follow new builds (Task 20389) is stored on its own for the same reason:
	// a run reads it at every task boundary and must see the change, not a
	// stale copy a full save from here would write back.
	if req.Flag == "follow_builds" {
		if err := state.SetFollowBuilds(workDir, req.Value); err != nil {
			jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if fresh, err := state.LoadLite(workDir); err == nil {
			s.broadcastStateDiff(workDir, fresh)
		}
		jsonOK(w, map[string]interface{}{"ok": true, "follow_builds": req.Value})
		return
	}
	// PM mode is always on (Task 20067 removed non-PM mode); force-true on every save.
	ps.PMMode = true
	switch req.Flag {
	case "auto_evolve":
		ps.AutoEvolve = req.Value
	case "innovate_mode":
		ps.InnovateMode = req.Value
	case "skip_clarify":
		ps.SkipClarify = req.Value
	case "parallel":
		ps.Parallel = req.Value
	case "plan_only":
		ps.PlanOnly = req.Value
	case "retry_failed":
		ps.RetryFailed = req.Value
	case "dry_run":
		ps.DryRun = req.Value
	default:
		jsonErr(w, "unsupported flag: "+req.Flag, http.StatusBadRequest)
		return
	}
	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.broadcastStateDiff(workDir, ps)
	jsonOK(w, map[string]interface{}{
		"ok":            true,
		"auto_evolve":   ps.AutoEvolve,
		"innovate_mode": ps.InnovateMode,
		"pm_mode":       ps.PMMode,
		"skip_clarify":  ps.SkipClarify,
		"parallel":      ps.Parallel,
		"max_parallel":  ps.MaxParallel,
		"plan_only":     ps.PlanOnly,
		"retry_failed":  ps.RetryFailed,
		"dry_run":       ps.DryRun,
	})
}

// handleMaxParallelSet updates the per-project worker pool size used in parallel
// PM mode. POST /api/options/max-parallel body: {"value":int}. The value must
// be in [config.MaxParallelLower, config.MaxParallelUpper] (1..64); 0,
// negatives, and absurdly large numbers are rejected with HTTP 400 because
// they would either disable parallel dispatch or spawn pathological numbers
// of goroutines per round (Task 20082).
func (s *Server) handleMaxParallelSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Value int `json:"value"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	// Bound to [1, 64]: zero (or negative) would either disable parallel
	// dispatch or, worse, allow unbounded goroutine fan-out; > 64 has never
	// been useful in practice and risks exhausting file descriptors and
	// upstream provider rate limits. See pkg/config bounds for the canonical
	// constants used everywhere these values are validated.
	if req.Value < config.MaxParallelLower || req.Value > config.MaxParallelUpper {
		jsonErr(w, fmt.Sprintf("max_parallel must be between %d and %d", config.MaxParallelLower, config.MaxParallelUpper), http.StatusBadRequest)
		return
	}
	workDir := s.resolveWorkDir(r)
	ps, err := state.Load(workDir)
	if err != nil {
		jsonErr(w, "no project found", http.StatusNotFound)
		return
	}
	ps.MaxParallel = req.Value
	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.broadcastStateDiff(workDir, ps)
	jsonOK(w, map[string]interface{}{
		"ok":           true,
		"max_parallel": ps.MaxParallel,
	})
}

// maxStepTimeout is the upper bound accepted by /api/options/step-timeout. A
// step budget longer than a day is indistinguishable from "disabled" (which
// has its own explicit sentinel, "0") and would let a wedged step pin an
// executor slot past any useful watchdog.
const maxStepTimeout = 24 * time.Hour

// handleStepTimeoutSet updates the per-project step timeout.
// POST /api/options/step-timeout body: {"value":"10m"} or {"value":"0"} to disable.
func (s *Server) handleStepTimeoutSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Value string `json:"value"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	// Validate: must be "0", empty, or a valid Go duration inside a sane
	// band. Parseability alone is not enough (Task 20188): "-1h" parses, and
	// the providers special-case only zero ("use the default"), so a negative
	// value reached context.WithTimeout and produced an already-expired
	// context — every provider call in the project then failed instantly
	// with "context deadline exceeded" and nothing in the UI said why.
	// handleMaxParallelSet and handleTaskTimeoutSet next door both range-
	// check; this is the same contract.
	if req.Value != "" && req.Value != "0" {
		d, err := time.ParseDuration(req.Value)
		if err != nil {
			jsonErr(w, "invalid duration format (examples: 10m, 30m, 1h, 0)", http.StatusBadRequest)
			return
		}
		if d <= 0 {
			jsonErr(w, "step_timeout must be positive (use \"0\" to disable the timeout)", http.StatusBadRequest)
			return
		}
		if d > maxStepTimeout {
			jsonErr(w, fmt.Sprintf("step_timeout must be at most %s (use \"0\" to disable the timeout)", maxStepTimeout),
				http.StatusBadRequest)
			return
		}
	}
	workDir := s.resolveWorkDir(r)
	cfg, err := config.Load(workDir)
	if err != nil {
		jsonErr(w, "config load failed", http.StatusInternalServerError)
		return
	}
	cfg.StepTimeout = req.Value
	if err := config.Save(workDir, cfg); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]interface{}{
		"ok":           true,
		"step_timeout": req.Value,
	})
}

// handleTaskTimeoutSet updates the per-project default per-task wall-clock
// budget (state.DefaultMaxMinutes). The value is applied to currently-running
// tasks within ~3 seconds via the orchestrator's live-deadline poller
// (Task 20143). 0 means "use the process-wide default"; out-of-band values
// are rejected with HTTP 400 to match the bounds the orchestrator enforces.
//
// POST /api/options/task-timeout  body: {"value":<minutes>}
func (s *Server) handleTaskTimeoutSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Value int `json:"value"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	// 0 is the sentinel for "use the process-wide default"; everything else
	// must fall inside the same [Lower, Upper] band that pkg/config enforces.
	if req.Value != 0 && (req.Value < config.OrchestratorTaskTimeoutMinutesLower || req.Value > config.OrchestratorTaskTimeoutMinutesUpper) {
		jsonErr(w, fmt.Sprintf("task_timeout_minutes must be 0 or between %d and %d",
			config.OrchestratorTaskTimeoutMinutesLower, config.OrchestratorTaskTimeoutMinutesUpper),
			http.StatusBadRequest)
		return
	}
	workDir := s.resolveWorkDir(r)
	ps, err := state.Load(workDir)
	if err != nil {
		jsonErr(w, err.Error(), statedb.HTTPStatus(err))
		return
	}
	ps.DefaultMaxMinutes = req.Value
	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), statedb.HTTPStatus(err))
		return
	}
	s.broadcastStateDiff(workDir, ps)
	jsonOK(w, map[string]interface{}{
		"ok":                  true,
		"default_max_minutes": ps.DefaultMaxMinutes,
	})
}

// handleProviderModelSet persists the provider, model and/or effort on the
// project state so that subsequent runs (including the persistent UI Run
// buttons) use them without needing to be passed on every invocation. Empty
// provider/model mean "leave unchanged"; effort is a pointer so an omitted
// field leaves it unchanged while an explicit "" clears it back to the
// provider default.
//
// POST /api/options/provider  body: {"provider":"...","model":"...","effort":"..."}
func (s *Server) handleProviderModelSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider string  `json:"provider"`
		Model    string  `json:"model"`
		Effort   *string `json:"effort"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	// Whitelist providers to prevent garbage in state.json.
	if req.Provider != "" && !dashboardProviders[req.Provider] {
		jsonErr(w, "unsupported provider: "+req.Provider, http.StatusBadRequest)
		return
	}
	if req.Effort != nil && !provider.ValidEffort(*req.Effort) {
		jsonErr(w, "invalid effort "+strconv.Quote(*req.Effort)+" — valid: "+strings.Join(provider.EffortLevels, ", "), http.StatusBadRequest)
		return
	}
	workDir := s.resolveWorkDir(r)
	ps, err := state.Load(workDir)
	if err != nil {
		jsonErr(w, "no project found", http.StatusNotFound)
		return
	}
	// The model is checked against the provider it will be sent to: an
	// OpenRouter model is a slug (Task 20551).
	effective := req.Provider
	if effective == "" {
		effective = ps.Provider
	}
	if err := checkProviderModel(effective, req.Model); err != nil {
		jsonErr(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Provider != "" {
		ps.Provider = req.Provider
	}
	// Model is allowed to be cleared explicitly via "" only when a provider was
	// just changed (since the previous model may not apply to the new provider).
	// Otherwise non-empty replaces, empty leaves untouched.
	if req.Model != "" {
		ps.Model = req.Model
	} else if req.Provider != "" {
		ps.Model = ""
	}
	if req.Effort != nil {
		ps.Effort = *req.Effort
	}
	if err := ps.SaveDirect(); err != nil {
		jsonErr(w, "save failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.broadcastStateDiff(workDir, ps)
	jsonOK(w, map[string]interface{}{
		"ok":       true,
		"provider": ps.Provider,
		"model":    ps.Model,
		"effort":   ps.Effort,
	})
}
