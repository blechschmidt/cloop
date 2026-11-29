// Secret-lease plumbing for the Web UI (Task 20159).
//
// Before the broker, the orchestrator read the whole flat secret store and
// put every entry in the environment of every workload. This file replaces
// that at the UI's two spawn points: a workload now gets a lease — only the
// grants whose subject matches its executor and project, each minimized
// against its own constraints — materialised into a tmpfs directory that is
// wiped when the workload exits.
//
// Failure policy is deliberate and asymmetric:
//
//   - No CLOOP_SECRET_KEY, no broker tables, no grants: the workload starts
//     with no brokered credentials. This is the pre-broker status quo for an
//     install that has not adopted the broker, and failing the run would
//     make upgrading cloop break every project that never had secrets.
//   - A broker that exists but denies a specific grant: the denial is
//     audited and that credential is absent. The run continues, because a
//     revoked GitHub token should not stop a task that does not need GitHub.
//
// What never happens is a widening: there is no path here that falls back to
// the old "inject everything" behaviour when the broker is unavailable.

package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// leaseTimeout bounds how long acquiring credentials may delay a start.
// A workload that cannot get its lease promptly starts without it rather
// than hanging an HTTP handler.
const leaseTimeout = 10 * time.Second

// The lease keepalive's pacing (Task 20349).
//
// A lease is issued for secretbroker.DefaultMaxLeaseTTL — fifteen minutes —
// and nothing used to renew it, so the lease janitor swept every run's lease a
// quarter of an hour in: the device scrubbed its files, the git proxy closed
// its sessions, and a GitHub App token died at GitHub, however long the run
// still had to go. The keepalive checks once a tick and extends when the
// deadline is within the margin, which with the defaults is roughly once every
// ten minutes and leaves five checks' worth of retries before a lease that
// could not be extended actually lapses.
const (
	leaseKeepaliveTick   = time.Minute
	leaseKeepaliveMargin = 5 * time.Minute
)

// liveLeases tracks the leases this hub has issued and still holds open, so
// GET /api/leases can answer "which executor is holding which credential
// right now" and POST /api/leases/{id}/revoke can take it away (Task 20171).
//
// A registry is needed because Broker.leases is per-instance and every spawn
// builds its own broker over the control-plane database. Asking a freshly
// constructed broker to list leases would truthfully report none, which is
// the worst possible answer for a panel whose job is to show outstanding
// access.
//
// It holds only leases this process issued and has not yet wiped. That is
// the honest scope: a lease's materials live in a tmpfs directory this
// process owns, so a lease it does not hold is one it could not revoke
// either, and listing it would offer a button that does nothing.
var liveLeases = &leaseRegistry{active: make(map[string]*secretLease)}

// leaseRegistry is a concurrent set of open leases keyed by lease ID.
type leaseRegistry struct {
	mu     sync.Mutex
	active map[string]*secretLease
}

// add records an open lease. Called once per successful materialisation, and
// once per lease taken over with an adopted run (run_takeover.go).
func (lr *leaseRegistry) add(sl *secretLease) {
	if sl == nil || sl.lease == nil {
		return
	}
	lr.mu.Lock()
	lr.active[sl.lease.ID] = sl
	lr.mu.Unlock()
}

// forHandle returns the ids of the open leases bound to handleID on
// executorID, sorted: the leases a run's owner row names, so a process
// adopting the run can take them over (Task 20382).
func (lr *leaseRegistry) forHandle(executorID, handleID string) []string {
	if executorID == "" || handleID == "" {
		return nil
	}
	lr.mu.Lock()
	defer lr.mu.Unlock()
	var out []string
	for id, sl := range lr.active {
		if sl.isWorkspace() {
			continue // named as the run's workspace: workspaceForHandle
		}
		if ex, h := sl.boundHandle(); ex == executorID && h == handleID {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// isWorkspace reports whether sl is a workspace lease (Task 20390).
func (sl *secretLease) isWorkspace() bool {
	if sl == nil {
		return false
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	return sl.workspace
}

// get returns the open lease with that id, or nil.
func (lr *leaseRegistry) get(id string) *secretLease {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	return lr.active[id]
}

// held reports whether this process holds the lease with that id.
func (lr *leaseRegistry) held(id string) bool {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	_, ok := lr.active[id]
	return ok
}

// removeIf forgets sl if it is the lease registered under its id. Close and
// handOver use it rather than remove, so that letting go of one lease object
// can never drop a different one registered under the same id — the one this
// process took over with an adopted run, say (Task 20382).
func (lr *leaseRegistry) removeIf(sl *secretLease) {
	if sl == nil || sl.lease == nil {
		return
	}
	lr.mu.Lock()
	if lr.active[sl.lease.ID] == sl {
		delete(lr.active, sl.lease.ID)
	}
	lr.mu.Unlock()
}

// remove forgets a lease without wiping it; callers that want the credentials
// gone want revoke instead.
func (lr *leaseRegistry) remove(id string) {
	lr.mu.Lock()
	delete(lr.active, id)
	lr.mu.Unlock()
}

// snapshot returns the currently open leases, newest first.
func (lr *leaseRegistry) snapshot() []*secretLease {
	lr.mu.Lock()
	out := make([]*secretLease, 0, len(lr.active))
	for _, sl := range lr.active {
		out = append(out, sl)
	}
	lr.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].lease.IssuedAt.After(out[j].lease.IssuedAt)
	})
	return out
}

// revoke wipes one lease's credential directory and releases it, reporting
// whether the lease was open here.
//
// The lease is dropped from the map *before* Close runs. Close calls remove
// itself, and holding the mutex across it would deadlock; doing it in this
// order also means a second concurrent revoke of the same ID reports false
// rather than racing to wipe the same directory twice.
func (lr *leaseRegistry) revoke(id string) (*secretLease, bool) {
	lr.mu.Lock()
	sl, ok := lr.active[id]
	delete(lr.active, id)
	lr.mu.Unlock()
	if !ok {
		return nil, false
	}
	sl.Close()
	return sl, true
}

// secretLease couples a lease to whichever rendering of it the bound executor
// can consume, so a caller has one thing to close.
//
// Exactly one of mount and delivery is set, and which one is a property of the
// executor rather than of the lease:
//
//   - mount: the credentials are files in this host's tmpfs, and the workload
//     will open them there. Only a driver that runs the workload directly on
//     the control plane's filesystem (localprocess) can.
//   - delivery: the credentials stayed in memory, and the driver is handed the
//     bytes to place inside the sandbox — a container's own tmpfs, a
//     Kubernetes Secret, an edge agent's confined lease directory.
//
// The asymmetry is the point. Writing plaintext into the hub's /dev/shm for a
// workload that cannot open it produces a credential file on the control plane
// that nothing ever reads, which is pure exposure.
type secretLease struct {
	broker   *secretbroker.Broker
	lease    *secretbroker.Lease
	mount    *secretbroker.Mount
	delivery *secretbroker.Delivery
	closer   func()

	// db and dir together are the durable trace of a mount: dir is the
	// directory this hub wrote plaintext into, and db holds the row saying so.
	// Both are empty for a delivery, which puts nothing on this host's disk and
	// so has nothing a restart could orphan.
	db  *statedb.DB
	dir string

	// mu guards expiry and alive, which the keepalive goroutine, the lease
	// janitor and the leases panel all reach from different goroutines.
	mu sync.Mutex
	// expiry is the lease's current deadline: lease.ExpiresAt until the
	// keepalive extends it. The Lease itself is never written after issue,
	// because it is read unguarded all over the hub.
	expiry time.Time
	// alive, when set, is asked before each extension whether the workload
	// holding this lease is still running; see setLiveness.
	alive func(context.Context) bool
	// stopKeepalive ends the keepalive goroutine and waits for it. Close
	// calls it first, so no extension can land on a lease being released.
	stopKeepalive func()

	// workDir is the project the lease was issued for, whose journal says when
	// a GitHub App token in it cannot be renewed (secrets_refresh.go).
	workDir string
	// auditDB is the control-plane handle the broker was opened over, open
	// until closer runs; the keepalive's lease.refresh rows go through it.
	auditDB *statedb.DB
	// refreshNoted is the reason last journaled per executor for a token it
	// cannot be handed, so a device too old for the refresh frame is named
	// once per run rather than once a minute. Guarded by mu.
	refreshNoted map[string]string
	// refreshCannot holds executors found unable to take a refreshed file —
	// told so by the executor, or failing the same way refreshGiveUpAfter
	// times running — so no further token is minted for them. Guarded by mu.
	refreshCannot map[string]string
	// refreshFailed is each executor's last delivery failure and how many
	// ticks running it has repeated. Guarded by mu.
	refreshFailed map[string]refreshFailure

	// executorID and handleID name the workload the lease was dispatched
	// with, once it has one (bindHandle), so the run's owner row can carry
	// the lease to a process that adopts the run. Guarded by mu.
	executorID, handleID string
	// handedOver records that another hub process took the lease over with
	// the run it was issued for (Task 20382): this process neither extends
	// nor releases it any more. Guarded by mu.
	handedOver bool
	// pendingSessions are the sessions this lease feeds that this process
	// took over with it and could not restore yet, for a reason that may
	// pass (Task 20383): retried on the keepalive's tick. Guarded by mu.
	pendingSessions map[string]pendingSession
	// restoreMu serialises the restores of this lease's sessions, and is how
	// handOver and Close wait for one in flight before they end what the
	// lease fed.
	restoreMu sync.Mutex
	// closing: Close has begun, so nothing more is restored for the lease.
	// Guarded by mu.
	closing bool
	// workspace marks the lease a workspace's pinned git proxy session
	// stands on (Task 20390, workspace_lease.go): kept alive for as long as
	// that session lives, and named in a run's owner row as its workspace
	// rather than among the run's own leases. workspaceSession names the
	// session once a driver says which it kept. Guarded by mu.
	workspace        bool
	workspaceSession string
	// renewsSessions marks a workspace lease this process took over with an
	// adopted run (Task 20422): its keepalive renews the pinned session the
	// lease feeds while the run lives, as the source that minted it did in
	// the process that stopped. Guarded by mu.
	renewsSessions bool
	// controlPlane is the directory of the control plane the lease was issued
	// from, so a revocation there reaches it and one elsewhere — another
	// control plane served by the same process — does not (Task 20403).
	controlPlane string
	// withdrawn records the grants taken back from this lease while it kept
	// its others (withdrawGrant, Task 20403), so a grant is withdrawn once.
	// Guarded by mu.
	withdrawn map[string]time.Time

	once sync.Once
}

// bindHandle records the workload this lease was dispatched with.
func (sl *secretLease) bindHandle(executorID, handleID string) {
	if sl == nil {
		return
	}
	sl.mu.Lock()
	sl.executorID, sl.handleID = executorID, handleID
	sl.mu.Unlock()
}

// boundHandle returns what bindHandle recorded.
func (sl *secretLease) boundHandle() (executorID, handleID string) {
	if sl == nil {
		return "", ""
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	return sl.executorID, sl.handleID
}

// isHandedOver reports whether handOver ran.
func (sl *secretLease) isHandedOver() bool {
	if sl == nil {
		return false
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	return sl.handedOver
}

// handOver lets go of a lease another hub process took over. It leaves the
// registry at once — so neither the TTL janitor nor the leases panel treats it
// as this process's any more, and the janitor cannot sweep a credential the
// new holder keeps alive off the device it is on — and its eventual Close
// releases nothing at the broker, whose record names the new holder.
func (sl *secretLease) handOver() {
	if sl == nil || sl.lease == nil {
		return
	}
	sl.mu.Lock()
	already := sl.handedOver
	sl.handedOver = true
	sl.mu.Unlock()
	if already {
		return
	}
	liveLeases.removeIf(sl)
	// What the lease fed goes with it (Task 20383): its sessions stop being
	// served here — the new holder restores them — and a GitHub App token a
	// session presented is destroyed, since the new holder mints its own. A
	// token in the workload's files is left to it; the new holder renews it.
	// Under restoreMu, so a restore in flight finishes first and what it
	// brought back is suspended too; later ones see handedOver.
	sl.restoreMu.Lock()
	suspendLeaseSessions(sl.lease.ID, "taken over by the hub process that adopted its run")
	if sl.broker != nil {
		sl.broker.SuspendLeaseTokens(sl.lease.ID, "lease taken over by the hub process that adopted its run")
	}
	sl.restoreMu.Unlock()
	fmt.Fprintf(os.Stderr, "ui: lease %s was taken over by another hub process with its run; "+
		"no longer keeping it alive here\n", sl.lease.ID)
}

// ExpiresAt returns the lease's current deadline, including any extension.
func (sl *secretLease) ExpiresAt() time.Time {
	if sl == nil || sl.lease == nil {
		return time.Time{}
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	if sl.expiry.IsZero() {
		return sl.lease.ExpiresAt
	}
	return sl.expiry
}

// Expired reports whether the lease had lapsed at now.
func (sl *secretLease) Expired(now time.Time) bool {
	if sl == nil || sl.lease == nil {
		return true
	}
	return !now.Before(sl.ExpiresAt())
}

// TTL returns the lease's remaining lifetime at now, clamped at zero.
func (sl *secretLease) TTL(now time.Time) time.Duration {
	if d := sl.ExpiresAt().Sub(now); d > 0 {
		return d
	}
	return 0
}

// setLiveness tells the keepalive how to ask whether the workload holding
// this lease is still running. wipeLeaseOnExit sets it, because it is the one
// holder that knows the executor and handle; the synchronous holders need
// none — while their call is in progress, the workload is.
func (sl *secretLease) setLiveness(alive func(context.Context) bool) {
	if sl == nil {
		return
	}
	sl.mu.Lock()
	sl.alive = alive
	sl.mu.Unlock()
}

// keepAlive extends the lease when its deadline is within the margin of now,
// and reports whether the keepalive should keep running.
//
// It stops for good when the broker refuses for a reason that will not change
// — a revoked or expired grant, a lease already lapsed or released — which is
// how a revocation still lands within one lease period: the refused lease
// lapses on schedule and the janitor takes the material back. Anything else is
// retried on the next tick, and there are several before the margin runs out.
// A workload the executor reports finished is never extended.
func (sl *secretLease) keepAlive(ctx context.Context, now time.Time) bool {
	if sl == nil || sl.lease == nil || sl.broker == nil {
		return false
	}
	current := sl.ExpiresAt()
	if current.Sub(now) > leaseKeepaliveMargin {
		return true
	}
	sl.mu.Lock()
	alive := sl.alive
	sl.mu.Unlock()
	if alive != nil && !alive(ctx) {
		// Finished, or gone from the executor. Its holder is about to close
		// the lease; extending it now would only widen the window in which a
		// lost workload keeps a credential.
		return false
	}
	deadline, err := sl.broker.Extend(ctx, sl.lease.ID)
	if err != nil {
		if ctx.Err() != nil {
			return false
		}
		if errors.Is(err, secretbroker.ErrLeaseMoved) {
			sl.handOver()
			return false
		}
		if grantRefusal(err) && len(sl.broker.HeldGrantIDs(sl.lease.ID)) > 1 {
			// One grant of several no longer authorises the lease. The janitor
			// takes it back from the workload and drops it from the lease
			// within a pass (Task 20403), after which the lease extends on the
			// grants nobody revoked; until then it is not extended past the
			// grant that was withdrawn.
			fmt.Fprintf(os.Stderr, "ui: lease %s still carries a withdrawn grant; extending once it is taken back: %v\n",
				sl.lease.ID, err)
			return true
		}
		if leaseExtensionIsFinal(err) {
			fmt.Fprintf(os.Stderr, "ui: lease %s will not be extended and lapses at %s: %v\n",
				sl.lease.ID, current.UTC().Format(time.RFC3339), err)
			return false
		}
		fmt.Fprintf(os.Stderr, "ui: extend lease %s (will retry): %v\n", sl.lease.ID, err)
		return true
	}
	if !deadline.After(current) {
		// Clamped to a grant that expires no later than the lease already
		// does. Nothing more can be gained, and asking again every tick would
		// only write the same audit row over and over.
		return false
	}
	sl.mu.Lock()
	if deadline.After(sl.expiry) {
		sl.expiry = deadline
	}
	sl.mu.Unlock()
	return true
}

// leaseExtensionIsFinal reports whether a refused extension will be refused
// again, so the keepalive can stop asking.
func leaseExtensionIsFinal(err error) bool {
	for _, final := range []error{
		secretbroker.ErrGrantRevoked,
		secretbroker.ErrGrantExpired,
		secretbroker.ErrLeaseNotFound,
		secretbroker.ErrLeaseExpired,
		secretbroker.ErrInvalidGrant,
		secretbroker.ErrLeaseMoved,
		// Revoked on record (Task 20419): the janitor takes it back.
		secretbroker.ErrLeaseRevoked,
	} {
		if errors.Is(err, final) {
			return true
		}
	}
	return false
}

// grantRefusal reports whether an extension was refused over one grant of the
// lease — revoked, gone, no longer issued to it, its secret deleted — rather
// than over the lease itself.
func grantRefusal(err error) bool {
	for _, grant := range []error{
		secretbroker.ErrGrantRevoked,
		secretbroker.ErrGrantNotFound,
		secretbroker.ErrInvalidGrant,
		secretbroker.ErrSecretNotFound,
	} {
		if errors.Is(err, grant) {
			return true
		}
	}
	return false
}

// startKeepalive runs keepAlive every tick until the lease is closed or the
// keepalive decides to stop. Called once, by acquireSecretLease, so no holder
// of a lease can forget to keep it alive.
func (sl *secretLease) startKeepalive(tick time.Duration) {
	if sl == nil || sl.lease == nil || sl.broker == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	sl.stopKeepalive = func() {
		cancel()
		<-done
	}
	go func() {
		defer close(done)
		defer recoverGoroutine("secret lease keepalive: " + sl.lease.ID)
		t := time.NewTicker(tick)
		defer t.Stop()
		extending := true
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				// Sessions taken over with the lease that could not be
				// restored at adoption are tried again first (Task 20383).
				sl.retryPendingSessions()
				if extending && !sl.keepAlive(ctx, now) {
					extending = false
				}
				// A taken-over workspace lease's session, renewed while the
				// run lives and the lease extends (Task 20422).
				if extending {
					sl.renewWorkspaceSessions(ctx)
					// And the run's model relay session, which lasts as long
					// as its lease (Task 20435).
					sl.extendModelRelaySessions()
				}
				// A GitHub App token in the sandbox's files is renewed before
				// GitHub's hour ends (Task 20375), for as long as the lease
				// lasts — including the stretch after extending stopped, while
				// the lease runs out its current period.
				watching := sl.refreshAppTokens(ctx, now)
				if !extending && (!watching || !now.Before(sl.ExpiresAt())) {
					return
				}
			}
		}
	}()
}

// Env returns the environment additions for the workload, or nil.
func (sl *secretLease) Env() []string {
	if sl == nil {
		return nil
	}
	if sl.mount != nil {
		return sl.mount.Env()
	}
	return sl.delivery.Env()
}

// LeaseIDs returns the broker lease identifiers this lease covers, for the
// dispatch record (Task 20282).
//
// Identifiers only, never material — a lease id is an opaque handle the broker
// mints, and the credential it refers to is not reachable from it. That is what
// makes it safe to write into the project directory, which the workload can
// read.
//
// A slice rather than a single string because the shape is the broker's to
// change: today LeaseFor returns one lease covering every matching grant, and a
// caller that assumed a scalar would silently record the first of several the
// day that stops being true.
func (sl *secretLease) LeaseIDs() []string {
	if sl == nil || sl.lease == nil || sl.lease.ID == "" {
		return nil
	}
	return []string{sl.lease.ID}
}

// Mounts returns the local repositories this lease opened. Nil when the
// project holds no local_repo grant, which is the overwhelmingly common case.
func (sl *secretLease) Mounts() []secretbroker.RepoMount {
	if sl == nil {
		return nil
	}
	if sl.mount != nil {
		return sl.mount.Mounts()
	}
	return sl.delivery.Mounts()
}

// Devices returns the host device nodes this lease opens, or nil.
func (sl *secretLease) Devices() []secretbroker.GrantedDevice {
	if sl == nil {
		return nil
	}
	if sl.mount != nil {
		return sl.mount.Devices()
	}
	return sl.delivery.Devices()
}

// Interfaces returns the host network interfaces this lease moves into the
// sandbox, or nil.
func (sl *secretLease) Interfaces() []secretbroker.GrantedInterface {
	if sl == nil {
		return nil
	}
	if sl.mount != nil {
		return sl.mount.Interfaces()
	}
	return sl.delivery.Interfaces()
}

// SecretFiles returns the credential files the driver has to place, with their
// contents. Empty for a hub-materialised lease, where the files already exist
// at the paths the bindings name.
func (sl *secretLease) SecretFiles() []executor.SecretFile {
	if sl == nil || sl.delivery == nil {
		return nil
	}
	return secretbroker.ExecutorSecretFiles(sl.lease.ID, sl.delivery.Files())
}

// leaseBindings returns the per-grant attribution from whichever rendering is
// in play.
func (sl *secretLease) leaseBindings() []secretbroker.LeaseBinding {
	if sl == nil {
		return nil
	}
	if sl.mount != nil {
		return sl.mount.Bindings()
	}
	return sl.delivery.Bindings()
}

// Bindings projects the mount's per-grant attribution onto the driver-facing
// executor.SecretBinding, so the executor that receives this spec can take one
// credential back mid-run instead of only at exit.
//
// The TTL rides along. A driver that loses contact with the control plane can
// then expire the material locally rather than holding it indefinitely, which
// is the difference between a lease TTL that binds the whole system and one
// that binds only the hub.
func (sl *secretLease) Bindings() []executor.SecretBinding {
	if sl == nil || sl.lease == nil {
		return nil
	}
	return secretbroker.ExecutorBindings(sl.lease.ID, sl.ExpiresAt(), sl.leaseBindings())
}

// ExecutorID returns the executor this lease was issued to, or "".
func (sl *secretLease) ExecutorID() string {
	if sl == nil || sl.lease == nil {
		return ""
	}
	return sl.lease.ExecutorID
}

// Close wipes the credential directory and releases the lease. Idempotent,
// so it is safe both in a defer and on an explicit early return.
func (sl *secretLease) Close() {
	if sl == nil {
		return
	}
	sl.once.Do(func() {
		// First, so no extension can land on a lease that is being released.
		if sl.stopKeepalive != nil {
			sl.stopKeepalive()
		}
		liveLeases.removeIf(sl)
		// Nothing more is restored for the lease (Task 20383).
		sl.mu.Lock()
		sl.closing = true
		sl.mu.Unlock()
		if sl.mount != nil {
			err := sl.mount.Close()
			if err != nil {
				fmt.Fprintf(os.Stderr, "ui: wipe secret lease: %v\n", err)
			}
			// Clear the durable record only once the wipe has actually
			// succeeded. Deleting it unconditionally would discard the one
			// thing that lets the next startup finish the job — a failed wipe
			// is exactly the case the sweep exists for, and forgetting the
			// directory because we tried and failed to clean it would turn a
			// recoverable orphan into a permanent one.
			if err == nil && sl.db != nil && sl.dir != "" {
				if derr := sl.db.DeleteSecretLeaseDir(sl.dir); derr != nil {
					fmt.Fprintf(os.Stderr, "ui: clear lease directory record %s: %v\n", sl.dir, derr)
				}
			}
		}
		if sl.delivery != nil {
			// Nothing to unlink — the plaintext never left this process — but
			// the buffers holding it are zeroed rather than left for the
			// garbage collector, so a heap dump taken an hour later does not
			// contain a credential this hub merely relayed.
			_ = sl.delivery.Close()
		}
		// Under restoreMu, so a restore in flight finishes first and what it
		// brought back is ended here too (Task 20383).
		sl.restoreMu.Lock()
		if sl.isHandedOver() || (sl.broker != nil && sl.broker.HeldElsewhere(sl.lease.ID)) {
			// Another hub process took the lease over with its run (Task
			// 20382) and serves its sessions now (Task 20383): they are its
			// to end, with the run. This process only stops serving them, and
			// destroys the App tokens it minted for them — Release, below,
			// leaves a lease another process holds alone.
			suspendLeaseSessions(sl.lease.ID, "taken over by the hub process that adopted its run")
			if sl.broker != nil {
				sl.broker.SuspendLeaseTokens(sl.lease.ID, "lease taken over by the hub process that adopted its run")
			}
		} else {
			// End the git proxy sessions this lease's credentials stood on.
			//
			// Wiping the lease directory removes the session *token* from the
			// sandbox, but a workload that copied it out would otherwise keep
			// PAT-backed access to the whole allowlist through the proxy until
			// the session's own TTL expired — up to an hour by default, and
			// surviving both the end of the task and an operator revoking the
			// grant. The session is the thing that carries authority here, so
			// it has to be closed along with everything else that does.
			closeGuardedSessions(sl.lease)
			// The Kubernetes monitor's sessions carry authority in exactly the
			// same way, and outlive a released lease in exactly the same way
			// if nothing closes them.
			closeKubeGuardSessions(sl.lease)
			// And the model relay's (Task 20435): the session spends the
			// run's Claude credential, so it ends with the lease that credential
			// was granted through — the run over or not started, the lease
			// revoked or lapsed.
			closeModelRelaySessions(sl.lease.ID, "the lease it stands on was released: its run ended or "+
				"did not start, or the lease was revoked or lapsed")
		}
		sl.restoreMu.Unlock()

		if sl.broker != nil && sl.lease != nil {
			sl.broker.Release(sl.lease.ID)
		}
		if sl.closer != nil {
			sl.closer()
		}
	})
}

// acquireSecretLease leases the credentials for a workload and renders them
// for the executor that will run it.
//
// It returns nil (not an error) when there is nothing to deliver, so callers
// can treat "no secrets" and "broker not configured" identically: both mean
// "start the workload with its ordinary environment".
//
// The executor is a parameter rather than an ID because *where* the plaintext
// goes is its decision. See secretLease: a lease bound for an isolated sandbox
// is never written to this host at all.
// acquireSecretLease leases the credentials a run is entitled to.
//
// runID names the execution the credentials are being handed to, and rides the
// Requester onto every audit row the broker writes for this lease (Task 20282).
// Without it a secret.lease row names only an executor and a project, and
// answering "which leases did this task hold" means reconstructing a time
// window and hoping no other run of the same project overlapped it.
//
// withhold is what the dispatch's harness preflight decided this run must not
// be handed — another user's personal Claude credential (Task 20379). Nil for
// a dispatch that settled none. actsFor is whom the run acts for, recorded on
// the lease so that a share ending can find the runs it must take a credential
// back from (Task 20533); "" for a run acting for no one, or on a hub where
// credentials do not follow the person.
func acquireSecretLease(controlPlaneDir, workDir string, ex executor.Executor, runID string, withhold map[string]string,
	actsFor string) *secretLease {
	executorID := ""
	if ex != nil {
		executorID = ex.ID()
	}
	broker, db, closeDB, err := openUIBrokerDB(controlPlaneDir)
	if err != nil {
		// Not configured is the common case and is not worth a log line on
		// every run; a genuine failure is.
		if !isBrokerUnconfigured(err) {
			fmt.Fprintf(os.Stderr, "ui: secret broker unavailable: %v\n", err)
		}
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), leaseTimeout)
	defer cancel()

	// A feature holds its parent project's grants (features.go): it is the
	// same project's code on another branch, and a grant made to the project
	// is a grant to its work, wherever in the project that work happens.
	// leaseRequester is shared with the harness preflight, which has to
	// predict this lease exactly.
	requester, err := leaseRequester(db, workDir, ex, runID, withhold, actsFor)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ui: lease secrets for %s: %v\n", workDir, err)
		closeDB()
		return nil
	}
	lease, err := broker.LeaseFor(ctx, requester, "ui")
	if err != nil {
		fmt.Fprintf(os.Stderr, "ui: lease secrets for %s: %v\n", workDir, err)
		closeDB()
		return nil
	}
	// A credential the project was granted and whose secret is gone — often
	// a colleague's, destroyed when they were offboarded — is refused by
	// name, and so is one the broker could not deliver (Task 20413); say so
	// where the people running the project will look.
	journalRefusedCredentials(workDir, runID, lease.Refused)
	// Checked once more as it is issued, before anything is materialised: a
	// personal Claude credential that stopped counting for the person this
	// run acts for since its preflight is not handed to it (Task 20533).
	if actsFor != "" {
		lease.Materials = dropUncountedHarness(ctx, broker, db, lease, actsFor)
	}
	if lease.Empty() {
		broker.Release(lease.ID)
		closeDB()
		return nil
	}

	sl := &secretLease{
		broker: broker, lease: lease, closer: closeDB, expiry: lease.ExpiresAt,
		workDir: workDir, auditDB: db, controlPlane: controlPlaneDir,
	}
	if ex != nil && ex.Capabilities().SecretFilesFromHostPath {
		// Name the directory, record the intent, *then* write the plaintext.
		//
		// The ordering is what makes an orphan recoverable. Materialize used to
		// pick its own directory and the only record of it was the goroutine
		// waiting to wipe it, so a hub killed at any point before that
		// goroutine ran left credential files in /dev/shm that nothing — not
		// the TTL janitor, which sweeps an in-memory registry, and not the next
		// startup — would ever collect. With the row written first, a crash
		// anywhere after this point leaves a trace the startup sweep reconciles.
		dir, derr := secretbroker.NewLeaseDirPath("")
		if derr != nil {
			fmt.Fprintf(os.Stderr, "ui: choose lease directory: %v\n", derr)
			broker.Release(lease.ID)
			closeDB()
			return nil
		}
		row := statedb.SecretLeaseDirRow{
			Dir:         dir,
			LeaseID:     lease.ID,
			ExecutorID:  executorID,
			ProjectPath: workDir,
			ExpiresAt:   lease.ExpiresAt,
			// So a peer starting up does not take it for an orphan (Task 20354).
			InstanceID: processInstanceID(),
		}
		if err := db.PutSecretLeaseDir(row); err != nil {
			// Fail closed. A credential this hub cannot account for is one it
			// cannot promise to destroy, and running the task without secrets
			// is a visible, diagnosable failure — where writing the plaintext
			// anyway would be an invisible one.
			fmt.Fprintf(os.Stderr,
				"ui: refusing to materialize lease %s: cannot record its directory, "+
					"so a restart could not clean it up: %v\n", lease.ID, err)
			broker.Release(lease.ID)
			closeDB()
			return nil
		}
		mount, merr := lease.MaterializeAt(dir)
		if merr != nil {
			fmt.Fprintf(os.Stderr, "ui: materialize secret lease: %v\n", merr)
			// The directory was never populated, so drop the row rather than
			// leaving the next startup an orphan to chase.
			if derr := db.DeleteSecretLeaseDir(dir); derr != nil {
				fmt.Fprintf(os.Stderr, "ui: clear lease directory record %s: %v\n", dir, derr)
			}
			broker.Release(lease.ID)
			closeDB()
			return nil
		}
		sl.mount = mount
		sl.db = db
		sl.dir = dir
	} else {
		// The sandbox will find its credentials here; the driver is
		// responsible for putting them there. Nothing is written on this host,
		// which is why a hub can broker a kubeconfig to a Kubernetes executor
		// or a PAT to an edge device without ever holding the plaintext on a
		// filesystem of its own.
		delivery, derr := lease.Deliver(secretbroker.SandboxLeaseDir(lease.ID))
		if derr != nil {
			fmt.Fprintf(os.Stderr, "ui: prepare secret lease: %v\n", derr)
			broker.Release(lease.ID)
			closeDB()
			return nil
		}
		sl.delivery = delivery
	}
	// Kept alive from here until Close, whichever holder closes it — see
	// leaseKeepaliveTick for what happened to long runs before. Started
	// before the lease is registered: from that moment a revoke on another
	// goroutine may Close it, and Close must find the keepalive to stop.
	sl.startKeepalive(leaseKeepaliveTick)
	// Registered only once the credentials actually exist on disk: every
	// earlier return path has already released the lease, and a registry
	// entry for one of those would offer a revoke button for a lease that
	// was never held.
	liveLeases.add(sl)
	return sl
}

// dropUncountedHarness takes out of a lease just issued for a run acting for
// actsFor, before any of it is materialised, every personal harness credential
// that does not count for that run (harnessWho.countsGrant), and returns the
// materials left (Task 20533). The preflight decided what to withhold before
// the lease was issued: a share that ended, or an owner denied on the hub, in
// between would otherwise leave this run holding a credential that no longer
// counts for it. A grant dropped here is withheld from the lease from then on.
// A grant it cannot read is left as the preflight decided.
func dropUncountedHarness(ctx context.Context, broker *secretbroker.Broker, db *statedb.DB, lease *secretbroker.Lease,
	actsFor string) []secretbroker.Material {
	who := harnessWho{identity: secretbroker.NormalizeOwner(actsFor), personal: true}
	standing := ownerStandingIn(db)
	kept := lease.Materials[:0:0]
	for _, m := range lease.Materials {
		if m.Kind == secretbroker.KindEnv && envCarriesHarnessKey(m.Env) {
			if g, err := broker.LookupGrant(m.GrantID); err == nil && g.Personal() {
				sec, _ := broker.DescribeSecret(g.SecretID)
				if !who.countsGrant(g, sec, standing) {
					reason := fmt.Sprintf("%s, a personal credential of %s, does not count for a run acting for %s",
						m.SecretName, g.Owner, who.identity)
					if _, derr := broker.DropLeaseGrant(ctx, lease.ID, g.ID, reason); derr != nil {
						fmt.Fprintf(os.Stderr, "ui: withhold grant %s from lease %s: %v\n", g.ID, lease.ID, derr)
					}
					continue
				}
			}
		}
		kept = append(kept, m)
	}
	return kept
}

// envCarriesHarnessKey reports whether an env material delivers a variable a
// harness authenticates with.
func envCarriesHarnessKey(env map[string]string) bool {
	for k := range env {
		if isHarnessKey(k) {
			return true
		}
	}
	return false
}

// openUIBroker builds a broker over the control plane's database.
//
// Grants live in the control plane's own database rather than each project's,
// for the same reason executor bindings do (see lookupProjectExecutor): a
// project pinned to a remote executor may have no readable local .cloop
// directory, and a tenant must not be able to grant itself credentials by
// writing to a database it owns.
func openUIBroker(controlPlaneDir string) (*secretbroker.Broker, func(), error) {
	broker, _, closeDB, err := openUIBrokerDB(controlPlaneDir)
	return broker, closeDB, err
}

// openUIBrokerDB is openUIBroker plus the underlying database handle, for the
// one caller that also needs to write to it: acquireSecretLease records where
// it is about to put plaintext (see migrations/0022_secret_lease_dirs.sql) and
// clears that row once it has wiped.
//
// The handle stays valid until closeDB runs, which secretLease.Close calls
// last — after the row delete, so the delete still has a live connection.
func openUIBrokerDB(controlPlaneDir string) (*secretbroker.Broker, *statedb.DB, func(), error) {
	if controlPlaneDir == "" {
		return nil, nil, nil, fmt.Errorf("no control plane directory")
	}
	dbPath := state.DBPath(controlPlaneDir)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, nil, nil, fmt.Errorf("no state database: %w", err)
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, nil, nil, err
	}
	// Every secret action is homed in the control plane: a credential is held
	// by the hub and leased to projects, so filing its lifecycle in a project's
	// chain would scatter one credential's history across every project that
	// ever borrowed it.
	db.AsControlPlane()
	store, err := secretstore.New(db)
	if err != nil {
		_ = db.Close()
		return nil, nil, nil, err
	}
	broker, err := secretbroker.New(store, brokerOptions(secretstore.NewAuditor(db))...)
	if err != nil {
		_ = db.Close()
		return nil, nil, nil, err
	}
	// Point the broker at the git proxy so a GitHub PAT is delivered as a
	// proxy session rather than as the token itself. This is the lease path —
	// the one that materialises a project's granted credentials into a
	// sandbox — and it is where a user's personal PAT would otherwise land in
	// the workload's filesystem. See gitguard.go.
	// And at the Kubernetes access monitor, so a kubeconfig is delivered as a
	// monitor session rather than as the cluster credential. Same path, same
	// reasoning: this is where a user's personal kubeconfig — frequently the
	// cluster-admin one their own administrator issued them — would otherwise
	// land in the workload's filesystem. See kubeguard.go.
	return attachKubeGuard(attachGitGuard(broker)), db, func() { _ = db.Close() }, nil
}

// leaseHolderID names the hub process the leases it issues are recorded as
// held by: its cluster member id. A variable so a test can play the process a
// lease is issued by and the one that takes it over in one binary.
var leaseHolderID = processInstanceID

// testBrokerOptions are appended to every broker this hub opens. Nil in
// production. Tests set it to stand a fake GitHub (secretbroker.WithGitHubApp)
// and a clock they drive in for api.github.com and the wall clock, so a GitHub
// App token's hour can be crossed without waiting for one (Task 20375).
var testBrokerOptions []secretbroker.Option

// brokerOptions is the option list every broker the hub opens is built with.
//
// Every lease it issues is recorded as held by this process (Task 20382), so
// the process that adopts the lease's run after this one stops — a restart in
// the same directory, or another member of its cluster — can take it over.
// A process outside any cluster has no name to hold a lease under, and keeps
// its leases in memory as before.
func brokerOptions(auditor secretbroker.Auditor) []secretbroker.Option {
	return append([]secretbroker.Option{secretbroker.WithAuditor(auditor)}, leaseRecordOptions()...)
}

// leaseRecordOptions is brokerOptions without the auditor: what makes a broker
// record its leases as held by this process, and what a test adds. It is also
// what the Kubernetes driver's workspace credential source is built with
// (Task 20455), over a broker reconciliation opens.
func leaseRecordOptions() []secretbroker.Option {
	var opts []secretbroker.Option
	if holder := leaseHolderID(); holder != "" {
		opts = append(opts, secretbroker.WithLeaseRecords(holder))
	}
	return append(opts, testBrokerOptions...)
}

// isBrokerUnconfigured reports whether the broker simply is not set up on
// this install, as opposed to being set up and broken. A missing state
// database or an unset CLOOP_SECRET_KEY are the ordinary "not adopted yet"
// states and should not produce a log line on every run.
func isBrokerUnconfigured(err error) bool {
	if err == nil {
		return false
	}
	return os.IsNotExist(err) ||
		errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, secretbroker.ErrNoKey)
}

// applyLease appends a lease's environment — and, for an isolating executor,
// its credential files — to a spec.
//
// Spec.Env nil means "inherit the control plane's environment", which is the
// behaviour every existing UI spawn relies on. Adding lease variables means
// we must now materialise that inheritance explicitly, or the workload would
// lose everything it used to get from the server's environment.
//
// The refusal is the part worth reading. A lease can carry files, and files
// are how the interesting grants enforce themselves: a repository-scoped
// github_pat ships a credential helper, a token file and a gitconfig, and
// deliberately exports no bare GITHUB_TOKEN, because an environment variable
// is unscoped by construction. An executor that cannot receive files therefore
// receives *nothing usable* from such a grant while still receiving the
// variables that name the missing paths — a sandbox that starts, runs, and
// fails to authenticate to git with nothing in its transcript pointing at the
// cause. So the combination is refused here, typed as ErrUnsupported, before
// anything starts.
func applyLease(spec executor.Spec, ex executor.Executor, sl *secretLease) (executor.Spec, error) {
	// The credentials inside what the lease delivered, each on its own, for
	// the driver's redaction: the same values the run's pushes are scanned
	// for and a process adopting the run re-derives (Task 20454).
	if sl != nil && sl.lease != nil {
		for _, c := range sl.lease.CredentialValues() {
			spec.RedactValues = append(spec.RedactValues, c.Value)
		}
	}
	env := sl.Env()
	if len(env) == 0 {
		return spec, nil
	}
	// Attribution travels with the material. Without it the executor sees an
	// environment it cannot take anything back out of, and a revocation could
	// only ever kill the workload — see pkg/executor.SecretBinding.
	spec.Secrets = append(spec.Secrets, sl.Bindings()...)
	spec.SecretFiles = append(spec.SecretFiles, sl.SecretFiles()...)

	if spec.NeedsSecretFiles() && ex != nil && !ex.Capabilities().SupportsSecretFiles {
		return spec, fmt.Errorf(
			"%w: executor %s (%s) cannot deliver credential files to the workload, but this "+
				"project's grants for %s deliver %s as files. Placing the workload there would "+
				"leave it holding paths it cannot open and, for a repository-scoped github_pat, "+
				"no token at all. Bind the project to a container or Kubernetes executor, or "+
				"upgrade the remote agent",
			executor.ErrUnsupported, ex.ID(), ex.Kind(),
			strings.Join(sl.lease.SecretNames(), ", "), describeSecretFileKinds(sl))
	}

	// A nil Spec.Env means "inherit", and what that may inherit depends on
	// where the workload runs.
	//
	// On the host driver the child is a process on this machine that would
	// have had this environment anyway, and stripping it would take PATH and
	// HOME away from the harness.
	//
	// On an isolating executor it must not. Every name in Spec.Env is
	// forwarded into the sandbox — the container driver emits a bare
	// `--env NAME` per entry — so inheriting here hands model-authored code
	// the hub's entire process environment. On a hosted deployment that
	// includes CLOOP_SECRET_KEY, the master key that unseals every credential
	// in the broker, and CLOOP_UI_TOKEN, an RBAC-bypassing dashboard token:
	// the sandbox would be handed the keys to the store it is being given one
	// scoped item from. It also drags the host's PATH across a filesystem
	// boundary where it names nothing, which is how this was found — a
	// post-task hook in an alpine sandbox could not find sh, because the hub's
	// PATH had replaced the image's and did not list /bin.
	//
	// So an isolated workload gets exactly the leased material, layered on the
	// image's own environment. Anything else it needs is a grant, which is the
	// mechanism that already exists for saying so.
	base := spec.Env
	if base == nil && !executor.IsolatesFromHost(ex) {
		base = os.Environ()
	}
	merged := make([]string, 0, len(base)+len(env))
	merged = append(merged, base...)
	merged = append(merged, env...)
	spec.Env = merged
	return spec, nil
}

// describeSecretFileKinds names the credential kinds in this lease that are
// delivered as files, so a refusal says which grant is the problem rather than
// leaving the operator to work it out from a list of every secret they hold.
func describeSecretFileKinds(sl *secretLease) string {
	seen := make(map[string]struct{})
	var kinds []string
	for _, b := range sl.leaseBindings() {
		if len(b.Files) == 0 {
			continue
		}
		k := string(b.Kind)
		if k == "" {
			k = "unknown"
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		kinds = append(kinds, k)
	}
	if len(kinds) == 0 {
		return "credentials"
	}
	sort.Strings(kinds)
	return strings.Join(kinds, ", ")
}

// applyRepoGrants attaches the local repositories a lease opened to the spec,
// in the form the bound executor can actually honour.
//
// The same grant reaches a workload three different ways, and which one is
// correct is a property of the driver, not of the grant:
//
//   - A driver that can bind (container, Kata) gets Spec.HostMounts, and the
//     workload finds the repositories under /repos.
//   - A driver that shares the hub's filesystem but has no mount namespace to
//     bind into (localprocess) gets no mounts at all, because the repositories
//     are already visible at their own paths. The environment names those
//     paths instead.
//   - Anything else — Kubernetes, a remote agent — is refused. Those run on a
//     machine that has never seen these files, so there is no rendering of the
//     grant that is not a lie, and a harness that started anyway would report
//     that the repository is empty.
//
// The refusal is the interesting case and it is deliberately a hard error
// rather than a warning. This is the point where "I granted my checkouts to
// this project" and "I bound this project to a remote sandbox" turn out to be
// incompatible, and the person who needs to know is the one who just clicked
// Run.
func applyRepoGrants(spec executor.Spec, ex executor.Executor, sl *secretLease) (executor.Spec, error) {
	mounts := sl.Mounts()
	if len(mounts) == 0 {
		return spec, nil
	}
	caps := ex.Capabilities()

	// Path variables are added here rather than by the broker because only
	// this function knows which of the two answers is true. The names of the
	// repositories (CLOOP_LOCAL_REPOS) came with the material and are already
	// on the spec; these say where they landed.
	env := make([]string, 0, len(mounts)+1)
	bind := caps.SupportsHostMounts

	if !bind && !caps.SharesHostFilesystem {
		names := make([]string, 0, len(mounts))
		for _, m := range mounts {
			names = append(names, m.Name)
		}
		return spec, fmt.Errorf(
			"%w: executor %s (%s) cannot receive repositories from the control-plane host, "+
				"but this project holds a local_repo grant for %s. Bind the project to a "+
				"container or Kata executor running on the hub, or publish the repositories "+
				"over https and grant a github_pat instead",
			executor.ErrInvalidSpec, ex.ID(), ex.Kind(), strings.Join(names, ", "))
	}

	// Two grants can legitimately name the same repository — /a/api and /b/api
	// are different trees with the same basename — and they would collide at
	// /repos/api. That must not be a hard failure: it would fail *every* run of
	// a project whose grants happen to overlap, at start time, until an
	// operator noticed and revoked one. The first grant wins (grant order is
	// stable) and the loser is named on stderr, which is recoverable; a run
	// that cannot start is not.
	claimed := make(map[string]string, len(mounts))
	kept := make([]secretbroker.RepoMount, 0, len(mounts))
	for _, m := range mounts {
		if prev, dup := claimed[m.Name]; dup {
			fmt.Fprintf(os.Stderr,
				"ui: local_repo grants collide on %q (%s and %s); using %s. "+
					"Rename one checkout or narrow one grant's --repos.\n",
				m.Name, prev, m.Source, prev)
			continue
		}
		claimed[m.Name] = m.Source
		kept = append(kept, m)
	}

	// A repository whose name has no unambiguous variable rendering gets no
	// variable, and so does one that would collide with another's. "my-api"
	// and "my.api" both fold to CLOOP_LOCAL_REPO_MY_API; emitting both would
	// mean a workload read whichever was appended last. Both are still mounted
	// and both are still in CLOOP_LOCAL_REPOS — only the shortcut is withheld.
	keyOwners := make(map[string]int, len(kept))
	for _, m := range kept {
		if k := repoEnvKey(m.Name); k != "" {
			keyOwners[k]++
		}
	}

	for _, m := range kept {
		path := m.Source
		if bind {
			path = m.Target
			spec.HostMounts = append(spec.HostMounts, executor.HostMount{
				Name:     m.Name,
				Source:   m.Source,
				Target:   m.Target,
				ReadOnly: m.ReadOnly,
			})
		}
		if key := repoEnvKey(m.Name); key != "" && keyOwners[key] == 1 {
			env = append(env, key+"="+path)
		}
	}
	if bind {
		// Validate the assembled list, not just the entries. Dedup above has
		// already removed the collisions this would otherwise catch, so a
		// failure here means something the caller cannot fix by renaming — and
		// is worth refusing.
		if err := executor.ValidateHostMounts(spec.HostMounts); err != nil {
			return spec, err
		}
		env = append(env, "CLOOP_LOCAL_REPO_ROOT="+secretbroker.SandboxRepoRoot)
	} else {
		// The shares-the-filesystem case. The repositories are reachable at
		// their own paths, which also means a read-only grant is not enforced
		// here: the harness runs as the hub user and can write to them however
		// the grant was written. Say so rather than letting the dashboard's
		// "read-only" badge be believed — this driver has the whole filesystem
		// anyway, which is why it is the one an operator turns off first.
		for _, m := range kept {
			if m.ReadOnly {
				fmt.Fprintf(os.Stderr,
					"ui: executor %s shares the hub filesystem, so the read-only local_repo "+
						"grant on %q is not enforced; bind a container executor to enforce it\n",
					ex.ID(), m.Name)
			}
		}
	}

	base := spec.Env
	if base == nil {
		base = os.Environ()
	}
	spec.Env = append(append(make([]string, 0, len(base)+len(env)), base...), env...)
	return spec, nil
}

// applyDeviceGrants writes a lease's host_device grants onto the spec.
//
// It is applyRepoGrants' sibling and deliberately parallel to it, because the
// two answer the same question about different authorities: the broker decided
// *what* the project may reach, and only this layer knows whether the bound
// executor can actually deliver it.
//
// The three outcomes differ from the repository case in one important way. A
// repository has a fallback — an executor that shares the hub's filesystem
// already has the files at their own paths — and a device does not. The
// hardware is either exposed into a sandbox or it is not, so there is no
// equivalent of the "already visible" branch, and an executor that cannot
// expose devices is an error rather than a degraded success.
func applyDeviceGrants(spec executor.Spec, ex executor.Executor, sl *secretLease) (executor.Spec, error) {
	return applyDeviceGrantsList(spec, ex, sl.Devices())
}

// applyDeviceGrantsList is applyDeviceGrants with the lease's device list already
// extracted.
//
// Split out so the three outcomes can be tested against a stub executor without
// standing up a sealed store, a keyring and a materialised tmpfs directory to
// produce a lease whose only contribution is this slice. The lease-shaped wrapper
// above stays the only caller in production.
func applyDeviceGrantsList(spec executor.Spec, ex executor.Executor, granted []secretbroker.GrantedDevice) (executor.Spec, error) {
	if len(granted) == 0 {
		return spec, nil
	}
	caps := ex.Capabilities()
	names := make([]string, 0, len(granted))
	for _, d := range granted {
		names = append(names, d.Name)
	}

	if !caps.SupportsDevices {
		if caps.SharesHostFilesystem && caps.Isolation == executor.IsolationNone {
			// The host driver. Every device the hub user can open is already
			// open to the workload, so the grant is satisfied in the weakest
			// possible sense: nothing is exposed because nothing was withheld.
			//
			// This is a warning rather than an error because refusing would
			// break a host-executor project the moment someone granted it a
			// device, and the run would in fact have the access. But it must not
			// be silent: the dashboard would otherwise show a scoped device
			// grant on a workload that has the whole of /dev.
			fmt.Fprintf(os.Stderr,
				"ui: executor %s runs workloads on the hub host with no sandbox, so the "+
					"host_device grant for %s is not enforced — the workload can already reach "+
					"every device the hub user can. Bind the project to a container or Kata "+
					"executor to make the grant a boundary.\n",
				ex.ID(), strings.Join(names, ", "))
			return spec, nil
		}
		return spec, fmt.Errorf(
			"%w: executor %s (%s) cannot expose host devices inside a sandbox, but this "+
				"project holds a host_device grant for %s. A device grant names hardware on "+
				"one machine, so bind the project to a container or Kata executor running on "+
				"the host that has it",
			executor.ErrInvalidSpec, ex.ID(), ex.Kind(), strings.Join(names, ", "))
	}

	for _, d := range granted {
		// A sandbox on this host may not be granted a node of a device this
		// hub attached for a forwarder, another run's by its binding (Task
		// 20502). An executor elsewhere is held to the same by its agent.
		if caps.SharesHostFilesystem && hubForwarded.names(d.Source) {
			return spec, fmt.Errorf("%w: host_device grant %q names %s, a node of a USB device a device "+
				"forwarder brought in on this host for another run", executor.ErrInvalidSpec, d.Name, d.Source)
		}
		spec.Devices = append(spec.Devices, executor.HostDevice{
			Name:        d.Name,
			Source:      d.Source,
			Target:      d.Target,
			Permissions: executor.DevicePermissions(d.Permissions),
		})
	}
	// Validate the assembled list rather than each entry, because the failures
	// that matter here are collisions between grants — two devices claiming one
	// sandbox path — which no single entry can reveal.
	if err := executor.ValidateDevices(spec.Devices); err != nil {
		return spec, err
	}

	// Names only. Where the device *is* inside the sandbox is already knowable
	// from the grant, and a workload that needs the path opens the device it was
	// given; a list of host paths in the environment would leak the host's
	// hardware layout to every process in the sandbox.
	base := spec.Env
	if base == nil {
		base = os.Environ()
	}
	spec.Env = append(append(make([]string, 0, len(base)+1), base...),
		"CLOOP_HOST_DEVICES="+strings.Join(names, ","))
	return spec, nil
}

// applyInterfaceGrants writes a lease's host_interface grants onto the spec.
//
// applyDeviceGrants' sibling, and it differs from it in exactly one place,
// which is the place that matters: there is no benign degraded outcome. A
// device grant on the host driver is satisfied in the weakest possible sense —
// the workload could already open every node the hub user can — so that case is
// a warning. An interface is not like that. Nothing is "already visible":
// either a netdev was moved into the workload's namespace or it was not, and on
// the host driver the workload shares the host's namespace, so moving anything
// in would be moving it away from the control plane itself.
//
// So every executor that does not advertise SupportsInterfaces is an error
// here, including the one that gets a warning for devices.
func applyInterfaceGrants(spec executor.Spec, ex executor.Executor, sl *secretLease) (executor.Spec, error) {
	return applyInterfaceGrantsList(spec, ex, sl.Interfaces())
}

// applyInterfaceGrantsList is applyInterfaceGrants with the lease's interface
// list already extracted, so the outcomes can be tested against a stub executor
// without standing up a sealed store to produce a lease whose only contribution
// is this slice.
func applyInterfaceGrantsList(spec executor.Spec, ex executor.Executor, granted []secretbroker.GrantedInterface) (executor.Spec, error) {
	if len(granted) == 0 {
		return spec, nil
	}
	caps := ex.Capabilities()
	names := make([]string, 0, len(granted))
	for _, n := range granted {
		names = append(names, n.Name)
	}

	if !caps.SupportsInterfaces {
		return spec, fmt.Errorf(
			"%w: executor %s (%s) cannot move a host network interface into a sandbox, but "+
				"this project holds a host_interface grant for %s. An interface grant names a "+
				"network segment on one machine, so bind the project to a container executor "+
				"running as root on the host the interface is attached to — and note that a "+
				"Kata or gVisor runtime cannot honour it even there, because their kernels "+
				"never see a link that arrives after the sandbox has started",
			executor.ErrInvalidSpec, ex.ID(), ex.Kind(), strings.Join(names, ", "))
	}

	for _, n := range granted {
		// Re-asked here, not only when the inventory was stored: a row
		// written before Task 20502 may name a forwarded TAP or a sandbox
		// bridge, and neither is a grant's to hand over.
		if why := executor.ReservedInterfaceSource(n.Source); why != "" {
			return spec, fmt.Errorf("%w: host_interface grant %q names %s, which %s",
				executor.ErrInvalidSpec, n.Name, n.Source, why)
		}
		spec.Interfaces = append(spec.Interfaces, executor.HostInterface{
			Name:    n.Name,
			Source:  n.Source,
			Target:  n.Target,
			Address: n.Address,
			Gateway: n.Gateway,
			MTU:     n.MTU,
		})
	}
	// The assembled list rather than each entry, because the failures that
	// matter are collisions between grants — two grants claiming one host
	// interface, which cannot both be honoured because a netdev lives in one
	// namespace — and no single entry can reveal them.
	if err := executor.ValidateInterfaces(spec.Interfaces); err != nil {
		return spec, err
	}

	// Handles only, for the reason the device list carries names only: the
	// host's name for a netdev is a fact about one bench. What a workload
	// needs is the sandbox-side name, and it has that — the interface is in
	// its own namespace and it can enumerate it.
	base := spec.Env
	if base == nil {
		base = os.Environ()
	}
	spec.Env = append(append(make([]string, 0, len(base)+1), base...),
		"CLOOP_HOST_INTERFACES="+strings.Join(names, ","))
	return spec, nil
}

// repoEnvKey renders a repository name as an environment variable name, or ""
// when the name contains anything that has no rendering at all.
//
// It does not detect collisions — two names can render to the same key, and
// deciding what to do about that needs the whole set. The caller counts owners
// per key and withholds any key claimed more than once.
func repoEnvKey(name string) string {
	var b strings.Builder
	b.WriteString("CLOOP_LOCAL_REPO_")
	for _, r := range strings.ToUpper(name) {
		switch {
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-', r == '_', r == '.':
			b.WriteRune('_')
		default:
			return ""
		}
	}
	return b.String()
}

// refusalsJournaled remembers the destroyed credentials this process has
// already put in front of a project (Task 20400).
//
// A destroyed secret leaves revoked grants behind for good — revocation is a
// stamp — so every later lease refuses them again. The audit trail records
// each refusal; the project's journal is told once per hub process, on the
// first run after the loss, because a row per run naming a credential nobody
// on the project can bring back would bury every other row. Bounded: past the
// cap the set starts again, which costs one repeated row per refused grant.
//
// A credential the broker could not deliver (Task 20413) is not remembered
// here: the cause may pass, so each run it affects is told.
var refusalsJournaled = struct {
	sync.Mutex
	seen map[string]bool
}{seen: map[string]bool{}}

const refusalsJournaledMax = 4096

// journalRefusedCredentials writes one credential_refused row per refused
// credential, into the project's event history: a credential whose secret is
// gone once per hub process, and one whose material the broker could not
// build (RefusedCredential.Delivery, Task 20413) on every run it affects,
// naming that run — what refused it may pass, and each run that started
// without the credential is a run whose failures it explains.
func journalRefusedCredentials(workDir, runID string, refused []secretbroker.RefusedCredential) {
	if workDir == "" || len(refused) == 0 {
		return
	}
	for _, rc := range refused {
		if !rc.Delivery {
			key := workDir + "\x00" + rc.GrantID
			refusalsJournaled.Lock()
			if refusalsJournaled.seen[key] {
				refusalsJournaled.Unlock()
				continue
			}
			if len(refusalsJournaled.seen) >= refusalsJournaledMax {
				refusalsJournaled.seen = map[string]bool{}
			}
			refusalsJournaled.seen[key] = true
			refusalsJournaled.Unlock()
		}

		what := "a credential"
		if rc.SecretName != "" {
			what = strings.TrimSpace(string(rc.Kind) + " " + strconv.Quote(rc.SecretName))
		}
		message := "This run goes without " + what + ", which the project was granted: " + rc.Reason
		if rc.Delivery {
			// The broker's own prefix says where the sentence came from, which
			// is the hub's business; the project needs what it says.
			message = "This run goes without " + what + ", which the project was granted, because the hub " +
				"could not deliver it: " + strings.TrimPrefix(rc.Reason, "secretbroker: ")
		}
		details := map[string]any{
			"grant_id":    rc.GrantID,
			"secret_id":   rc.SecretID,
			"secret_name": rc.SecretName,
			"kind":        string(rc.Kind),
			"owner":       rc.Owner,
			"deleted_at":  rc.DeletedAt,
		}
		if rc.Delivery {
			details["delivery"] = true
		}
		if runID != "" {
			details["run_id"] = runID
		}
		state.LogEventDetails(workDir, state.EventRow{
			Type:    state.EventCredentialRefused,
			Step:    state.NoStep,
			Message: message,
		}, details)
	}
}
