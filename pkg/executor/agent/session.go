package agent

// session.go is one connection's worth of agent behaviour: handshake, resume,
// the frame loop, and the workload lifecycle underneath it.
//
// The ordering in runOnce is load-bearing. Resume offers go out in the hello,
// the control plane's answer comes back in the welcome, and only then does
// output start flowing again — so a reconnect never replays bytes the control
// plane already has, and never skips bytes it does not.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/gitprovision"
	"github.com/blechschmidt/cloop/pkg/executor/projectseed"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/hostsandbox"
	"github.com/blechschmidt/cloop/pkg/imagepolicy"
)

// deviceSession is the agent's view of one live connection.
type deviceSession struct {
	conn remote.Conn
	// version is what the handshake settled on. Every frame this session
	// sends is stamped with it rather than with this build's maximum, so a
	// newer agent talking to an older control plane does not emit envelopes
	// the peer rejects as out of range.
	version int
	// writeMu serialises frame writes: the heartbeat ticker, the frame loop,
	// and every workload's output pump all write to the same connection.
	writeMu sync.Mutex
	closed  chan struct{}
	once    sync.Once
}

// frame builds a frame at the version this session negotiated. Before the
// welcome arrives version is 0, which NewFrameAt clamps to this build's
// maximum — correct for the hello, which is the frame that advertises it.
func (s *deviceSession) frame(t remote.FrameType, id, handle string, payload any) (remote.Frame, error) {
	return remote.NewFrameAt(s.version, t, id, handle, payload)
}

func (s *deviceSession) write(ctx context.Context, f remote.Frame) error {
	select {
	case <-s.closed:
		return fmt.Errorf("%w: session closed", remote.ErrSessionClosed)
	default:
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.conn.WriteFrame(ctx, f)
}

func (s *deviceSession) close(reason string) {
	s.once.Do(func() {
		close(s.closed)
		_ = s.conn.Close(reason)
	})
}

// runOnce establishes one session and serves it until it ends.
func (a *Agent) runOnce(ctx context.Context) error {
	token, isEnrollment := a.authToken()
	conn, err := a.dial(ctx, token)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", a.cfg.Server, err)
	}
	sess := &deviceSession{conn: conn, closed: make(chan struct{})}
	defer sess.close("session ended")
	// Interactive sessions die with the link that carried them (Task 20265).
	// Nobody is left to read the output, and a shell left running would hold
	// the workload's credentials unattended on the device — which is exactly
	// the unattributed process the audit trail exists to rule out.
	defer a.closeAttachSessions()
	// Forwarded devices die with the link too (Task 20430): their relay runs
	// through the hub over this connection, and a device left attached with
	// nothing behind it would be a vhci port the kernel keeps retrying.
	defer a.closeAllDevices("the agent's connection to the hub ended")

	welcome, err := a.handshake(ctx, sess, isEnrollment)
	if err != nil {
		return err
	}
	sess.version = welcome.ProtocolVersion

	a.mu.Lock()
	a.connected = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if a.sess == sess {
			a.sess = nil
		}
		a.mu.Unlock()
	}()

	// Rewind every resumed handle to the offset the control plane asked for,
	// and only then publish the session.
	//
	// The order is load-bearing. pumpOutput flushes to whatever
	// currentSession() returns, using the workload's existing sentOffset —
	// which, after a link dropped mid-write, is ahead of what the control
	// plane actually received (a write into a half-open socket "succeeds").
	// Publishing the session first would let a chatty workload flush at that
	// stale offset before the rewind lands: the control plane would record a
	// phantom gap, then discard the correctly-rewound resend as duplicate,
	// silently losing the bytes in between and reordering the log.
	refused := a.applyResume(ctx, sess, welcome)

	a.mu.Lock()
	a.sess = sess
	a.mu.Unlock()

	// Stop what the control plane refused only now that the session is
	// published, and that order is load-bearing too. A stopped workload still
	// has two things to say — what it prints on its way out, and how it ended —
	// and its output pump delivers both to whatever currentSession() returns.
	// Signalled before the publish, a workload that exits promptly on SIGTERM
	// finished while there was no session at all; stopDisowned had already
	// forgotten it, so flushAll below never saw it either, and its tail and its
	// exit were dropped. The kill happened and nothing could show it had.
	for _, r := range refused {
		a.stopDisowned(ctx, r.handleID, r.reason)
	}

	// Flush again now that output can actually reach the wire: anything a
	// workload produced during the rewind above was buffered, not sent.
	a.flushAll(ctx, sess)

	hbCtx, stopHeartbeat := context.WithCancel(ctx)
	defer stopHeartbeat()
	go a.heartbeatLoop(hbCtx, sess)

	return a.frameLoop(ctx, sess)
}

// authToken returns the credential to authenticate with, preferring a stored
// long-lived credential over the one-shot enrollment token.
func (a *Agent) authToken() (token string, isEnrollment bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cred.Valid() {
		return a.cred.Credential, false
	}
	return strings.TrimSpace(a.token), true
}

// dial lives in transport.go, alongside the pinning and plaintext policy it
// applies.

// handshake sends hello and processes welcome.
func (a *Agent) handshake(ctx context.Context, sess *deviceSession, isEnrollment bool) (remote.WelcomePayload, error) {
	hsCtx, cancel := context.WithTimeout(ctx, remote.HeartbeatInterval)
	defer cancel()

	a.mu.Lock()
	agentID := a.cred.AgentID
	name := a.cred.Name
	a.mu.Unlock()
	if isEnrollment {
		// Enrolling for the first time: we have no identity to claim yet, and
		// the control plane assigns one.
		agentID = ""
	}

	// The hello's *envelope* is stamped at the floor, not at this build's
	// maximum, for the same reason an error frame is: it is sent before a
	// version exists to stamp it with, so it has to be readable by any hub in
	// the supported range. A receiver validates the envelope against its own
	// range before it looks inside, so a v9 agent greeting a v8 hub with a v9
	// envelope is rejected as "frame version 9 not in [1,8]" — and rejected at
	// the transport, where NegotiateVersion never runs and its whole premise
	// ("the peer is newer, ask it to drop to our maximum") never gets a chance.
	// That turned every protocol bump into a hard requirement to upgrade every
	// hub before any agent, which is the opposite of the compatibility the
	// version ladder is for.
	//
	// The build's real version still travels, in the payload field below, which
	// is what the hub actually negotiates against. Envelope and payload answer
	// different questions here: "can you parse this frame" and "what can I do".
	hello, err := remote.NewFrameAt(remote.MinProtocolVersion, remote.TypeHello, "hello", "", remote.HelloPayload{
		ProtocolVersion: remote.ProtocolVersion,
		AgentID:         agentID,
		Name:            name,
		AgentVersion:    AgentVersion,
		Capabilities:    a.Capabilities(),
		Resume:          a.resumeOffers(),
	})
	if err != nil {
		return remote.WelcomePayload{}, err
	}
	if err := sess.write(hsCtx, hello); err != nil {
		return remote.WelcomePayload{}, fmt.Errorf("send hello: %w", err)
	}

	frame, err := sess.conn.ReadFrame(hsCtx)
	if err != nil {
		return remote.WelcomePayload{}, fmt.Errorf("read welcome: %w", err)
	}
	if frame.Type == remote.TypeError {
		payload, _ := remote.DecodeError(frame)
		err := fmt.Errorf("control plane rejected the handshake: %s (%s)", payload.Message, payload.Code)
		// Unauthorized and version-unsupported are permanent for this
		// credential and this build: reconnecting cannot fix either, so stop
		// rather than hammer the control plane forever.
		if payload.Code == remote.CodeUnauthorized || payload.Code == remote.CodeVersionUnsupported {
			return remote.WelcomePayload{}, fmt.Errorf("%w: %v", errDoNotReconnect, err)
		}
		return remote.WelcomePayload{}, err
	}
	if frame.Type != remote.TypeWelcome {
		return remote.WelcomePayload{}, fmt.Errorf("%w: expected welcome, got %s", remote.ErrProtocol, frame.Type)
	}
	welcome, err := remote.DecodeWelcome(frame)
	if err != nil {
		return remote.WelcomePayload{}, err
	}

	if a.cfg.Ephemeral && !welcome.Ephemeral {
		// Started as a runner and welcomed as a device (Task 20483): the
		// token was a device's, or the hub predates pools. Either way this
		// process must not become a permanent executor.
		return remote.WelcomePayload{}, fmt.Errorf("%w: %w", errDoNotReconnect, errEphemeralNotRunner)
	}
	if welcome.Credential != "" && welcome.Ephemeral {
		// An executor pool's runner (Task 20482): the credential is good for
		// one run, so it is kept in memory for reconnects during that run and
		// never written where it would outlive the process.
		a.keepEphemeralCredential(welcome)
		a.cfg.logf("enrolled as ephemeral runner %s; credential kept in memory", welcome.ExecutorID)
	} else if welcome.Credential != "" {
		if err := a.persistCredential(welcome); err != nil {
			// A credential we cannot persist is worse than useless: the
			// enrollment token is now spent, so a restart would leave the
			// device unable to authenticate at all. Fail loudly now, while
			// the operator is still watching the enroll command.
			return remote.WelcomePayload{}, fmt.Errorf(
				"enrolled as %s but could not save the credential to %s: %w\n"+
					"The enrollment token is now spent; mint a new one after fixing this",
				welcome.ExecutorID, a.cfg.CredentialPath, err)
		}
		a.cfg.logf("enrolled as %s; credential saved to %s", welcome.ExecutorID, a.cfg.CredentialPath)
	}
	a.cfg.logf("connected to %s as %s (protocol v%d)", a.cfg.Server, welcome.ExecutorID, welcome.ProtocolVersion)
	return welcome, nil
}

// keepEphemeralCredential holds an ephemeral runner's credential for this
// process only (Task 20482), and removes the spent token file as an enrolment
// that saved its credential would.
func (a *Agent) keepEphemeralCredential(w remote.WelcomePayload) {
	a.mu.Lock()
	a.cred = Credential{
		Server:      a.cfg.Server,
		AgentID:     w.ExecutorID,
		Name:        a.cred.Name,
		Credential:  w.Credential,
		WorkDirRoot: a.root,
		Pin:         a.cfg.Pin,
		EnrolledAt:  a.cfg.now(),
	}
	a.ephemeral = true
	a.mu.Unlock()
	a.retireTokenFile()
}

// persistCredential stores a newly issued credential.
func (a *Agent) persistCredential(w remote.WelcomePayload) error {
	a.mu.Lock()
	cred := Credential{
		Server:      a.cfg.Server,
		AgentID:     w.ExecutorID,
		Name:        a.cred.Name,
		Credential:  w.Credential,
		WorkDirRoot: a.root,
		Pin:         a.cfg.Pin,
		EnrolledAt:  a.cfg.now(),
	}
	a.cred = cred
	a.mu.Unlock()
	if err := SaveCredential(a.cfg.CredentialPath, cred); err != nil {
		return err
	}
	a.retireTokenFile()
	return nil
}

// retireTokenFile deletes the spent enrollment token.
//
// Ordering is deliberate: this runs only after the durable credential is
// safely on disk. Deleting first would turn a failed credential write into an
// unrecoverable device — the token spent on the control plane, and the only
// copy of it gone from the device too.
//
// Failure is logged, not returned. The token is already single-use and already
// redeemed, so a file that cannot be removed is untidy rather than dangerous,
// and it is not worth failing an otherwise successful enrollment over.
func (a *Agent) retireTokenFile() {
	path := strings.TrimSpace(a.cfg.TokenFile)
	if path == "" {
		return
	}
	if err := os.Remove(path); err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case a.cfg.Ephemeral && isReadOnlyFS(err):
			// A runner's token arrives in a read-only Secret volume, which
			// goes with its Pod (Task 20483): nothing here to remove.
		default:
			a.cfg.logf("note: could not remove the spent enrollment file %s: %v", path, err)
		}
		return
	}
	a.cfg.logf("removed the spent enrollment file %s", path)
}

// resumeOffers lists workloads still running, with how much output each has
// produced, so the control plane can say where to restart each stream.
func (a *Agent) resumeOffers() []remote.ResumeHandle {
	// Snapshot the map under a.mu, then read each workload's own fields with
	// it released: workload.local takes wl.mu, and holding a.mu across that
	// would order the two locks the opposite way from handleStart.
	a.mu.Lock()
	workloads := make([]*workload, 0, len(a.workloads))
	for _, w := range a.workloads {
		workloads = append(workloads, w)
	}
	a.mu.Unlock()

	out := make([]remote.ResumeHandle, 0, len(workloads))
	for _, w := range workloads {
		_, startedAt := w.local()
		out = append(out, remote.ResumeHandle{
			HandleID:  w.handleID,
			StartedAt: startedAt,
			LogOffset: w.buf.Total(),
		})
	}
	return out
}

// resumeRefusal is a workload the control plane will not take back, and the
// reason to log when it is stopped.
type resumeRefusal struct {
	handleID string
	reason   string
}

// applyResume restarts the streams the control plane still wants and returns
// the workloads it has disowned, which runOnce stops once the new session is
// published (see there for why not before).
//
// Stopping, not merely abandoning, and that is the fix for the worst failure
// this protocol had. This function used to answer a refusal by calling forget:
// bookkeeping dropped, provisioning cancelled, vault binding released — and the
// process left running. Nobody was left to read its output, collect its result
// or signal it, and no reaper existed on either side, so a control-plane restart
// silently converted every in-flight run on the device into a harness that
// would burn a CPU until someone logged in and found it. Killing is the only
// honest response to "nothing is listening any more": the work is already lost
// at that point, and the only remaining question is whether the machine keeps
// paying for it.
//
// Two shapes of refusal are handled, and they must stay both handled:
//
//   - an explicit ResumeTerminate (protocol v5 and newer), which carries the
//     control plane's reason into this device's log;
//   - no entry at all, which is the only refusal a pre-v5 control plane can
//     express, and is still what one sends. An agent that treated absence as
//     benign would leave the leak in place against every hub that has not been
//     upgraded yet — which, since agents are upgraded independently of hubs, is
//     most of the fleet for most of a rollout.
//
// An entry that is present with an action this build does not recognise resumes
// rather than dies: see ResumeAck.Effective for why the unknown-dialect case
// has to fail towards keeping the work.
func (a *Agent) applyResume(ctx context.Context, sess *deviceSession, w remote.WelcomePayload) []resumeRefusal {
	acks := make(map[string]remote.ResumeAck, len(w.ResumeAccepted))
	for _, ack := range w.ResumeAccepted {
		acks[ack.HandleID] = ack
	}

	a.mu.Lock()
	current := make([]*workload, 0, len(a.workloads))
	for _, wl := range a.workloads {
		current = append(current, wl)
	}
	a.mu.Unlock()

	var refused []resumeRefusal
	for _, wl := range current {
		ack, ok := acks[wl.handleID]
		switch {
		case !ok:
			refused = append(refused, resumeRefusal{wl.handleID,
				"the control plane did not acknowledge this workload on reconnect, so it is no " +
					"longer tracked there"})
		case ack.Effective() == remote.ResumeTerminate:
			reason := strings.TrimSpace(ack.Reason)
			if reason == "" {
				reason = "the control plane asked for this workload to be terminated on reconnect"
			}
			refused = append(refused, resumeRefusal{wl.handleID, reason})
		default:
			wl.sendMu.Lock()
			wl.sentOffset = ack.FromOffset
			wl.sendMu.Unlock()
			a.flush(ctx, sess, wl)
		}
	}
	return refused
}

// stopDisowned terminates a workload the control plane is no longer tracking
// and then drops it.
//
// The order is load-bearing: terminateWorkload needs the workload still in the
// map to find its process, and forget removes it. The SIGKILL escalation
// terminateWorkload arms works off the localprocess handle rather than off this
// map, so it survives the forget and a harness that traps SIGTERM still dies.
//
// forget runs on every path, including the one where nothing was signalled. A
// workload that has already exited, or that has not launched because its source
// tree is still being fetched, has no process to stop — but it must still stop
// being reported, and for the second case forget is what cancels the fetch.
func (a *Agent) stopDisowned(ctx context.Context, handleID, reason string) {
	a.cfg.logf("stopping %s: %s", handleID, reason)
	a.terminateWorkload(ctx, handleID, reason)
	a.forget(handleID)
}

// heartbeatLoop beats at the protocol interval with jitter.
//
// Jitter is applied per beat rather than once at startup: a fleet that all
// reconnected after a control-plane restart would otherwise stay phase-locked
// forever, delivering every device's heartbeat in the same millisecond.
func (a *Agent) heartbeatLoop(ctx context.Context, sess *deviceSession) {
	for {
		delay := jitteredInterval(remote.HeartbeatInterval)
		select {
		case <-ctx.Done():
			return
		case <-sess.closed:
			return
		case <-time.After(delay):
		}

		a.mu.Lock()
		a.hbSeq++
		seq := a.hbSeq
		active := make([]string, 0, len(a.workloads))
		for id := range a.workloads {
			active = append(active, id)
		}
		a.mu.Unlock()

		frame, err := sess.frame(remote.TypeHeartbeat, fmt.Sprintf("hb-%d", seq), "",
			remote.HeartbeatPayload{Seq: seq, ActiveHandles: active})
		if err != nil {
			continue
		}
		if err := sess.write(ctx, frame); err != nil {
			// The link is gone. Closing here rather than just returning wakes
			// the frame loop immediately instead of leaving it blocked on a
			// read that will not fail until TCP notices, minutes later.
			sess.close("heartbeat write failed")
			return
		}
	}
}

func jitteredInterval(base time.Duration) time.Duration {
	d := time.Duration(float64(base) * (1 + (rand64()-0.5)*2*remote.JitterFraction))
	if d <= 0 {
		return base
	}
	return d
}

// frameLoop reads and dispatches until the connection ends.
func (a *Agent) frameLoop(ctx context.Context, sess *deviceSession) error {
	for {
		frame, err := sess.conn.ReadFrame(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return context.Canceled
			}
			return err
		}
		switch frame.Type {
		case remote.TypeStart:
			// Started in its own goroutine: launching a workload touches the
			// filesystem and forks a process, and blocking the frame loop on
			// it would stall heartbeat acks and every other handle's control
			// traffic behind one slow spawn.
			go a.handleStart(ctx, sess, frame)

		case remote.TypeAttachOpen:
			// Own goroutine: starting a session waits on process spawn, and a
			// slow one must not stall log acks for every other workload.
			go a.handleAttachOpen(ctx, sess, frame)

		case remote.TypeAttachData:
			a.handleAttachData(ctx, sess, frame)

		case remote.TypeAttachResize:
			a.handleAttachResize(ctx, sess, frame)

		case remote.TypeAttachClose:
			a.handleAttachClose(ctx, sess, frame)

		case remote.TypeDeviceOpen:
			// Registered inline so the data the hub sends right behind the
			// open finds its channel; the attach itself runs on its own.
			a.handleDeviceOpen(ctx, sess, frame)

		case remote.TypeDeviceData:
			a.handleDeviceData(ctx, sess, frame)

		case remote.TypeDeviceClose:
			a.handleDeviceClose(ctx, sess, frame)

		case remote.TypeBranchChunk:
			// Inline, on purpose: the chunks of a shipped branch precede their
			// start frame on this connection, and handling them in order here
			// is what guarantees the bundle is complete by the time the start
			// — dispatched to its own goroutine only once it has been read —
			// asks for it. See branch.go.
			a.receiveBranchChunk(frame)

		case remote.TypeSignal:
			a.handleSignal(ctx, sess, frame)

		case remote.TypeStatusReq:
			a.handleStatusReq(ctx, sess, frame)

		case remote.TypeLogAck:
			a.handleLogAck(frame)

		case remote.TypeRevoke:
			// Its own goroutine, like start: a scrub unlinks files and may
			// signal a workload, and blocking the frame loop on it would
			// stall heartbeat acks and every other handle's control traffic.
			go a.handleRevoke(ctx, sess, frame)

		case remote.TypeSecretRefresh:
			// Its own goroutine for the reason revoke has one: it writes files
			// and takes the vault's lock, which a scrub may be holding.
			go a.handleSecretRefresh(ctx, sess, frame)

		case remote.TypeUpgrade:
			// Its own goroutine for the usual reason — a release download is
			// slow, and the frame loop carries every other handle's traffic —
			// and for one specific to this frame: the handler's work ends by
			// restarting this process, which must not happen from inside the
			// loop that is meant to keep serving right up until it does.
			go a.handleUpgrade(ctx, sess, frame)

		case remote.TypeInventoryReq:
			// Its own goroutine: detection reads sysfs and asks the container
			// engine for its runtimes, and the frame loop carries every other
			// handle's traffic (Task 20345).
			go a.handleInventoryReq(ctx, sess, frame)

		case remote.TypeIsolationProbe:
			// Its own goroutine: the probe starts a sandbox, which under Kata
			// is a VM's boot, and the frame loop carries every other handle's
			// traffic (Task 20439).
			go a.handleIsolationProbe(ctx, sess, frame)

		case remote.TypeCaptureReq:
			// Its own goroutine: a capture reads and bundles a repository,
			// and the frame loop carries every other handle's traffic (Task
			// 20495).
			go a.handleCaptureReq(ctx, sess, frame)

		case remote.TypeCaptureCancel:
			a.handleCaptureCancel(frame)

		case remote.TypeInstallHarness:
			// Its own goroutine, and for this frame that is not optional. The
			// hub sends it from inside a dispatch and blocks on the reply, so
			// serving it on the frame loop would stop the loop for as long as
			// a vendor installer takes to download a platform binary — during
			// which every other handle's output, every status answer and every
			// heartbeat ack on this device would queue behind it.
			go a.handleInstallHarness(ctx, sess, frame)

		case remote.TypeHeartbeatAck:
			// Liveness confirmed; nothing to do. Its value is in arriving.

		case remote.TypeBye:
			bye, _ := remote.DecodeBye(frame)
			if bye.Retired && a.isEphemeral() {
				// An ephemeral runner whose run is over (Task 20482): its
				// work is done, and ending with success is what tells
				// whatever started it — a Kubernetes Pod — that it is.
				return fmt.Errorf("%w: %s", errRetired, bye.Reason)
			}
			if !bye.Reconnect {
				return fmt.Errorf("%w: %s", errDoNotReconnect, bye.Reason)
			}
			return fmt.Errorf("control plane closed the session: %s", bye.Reason)

		case remote.TypeError:
			payload, _ := remote.DecodeError(frame)
			a.cfg.logf("control plane error [%s]: %s", payload.Code, payload.Message)

		default:
			a.cfg.logf("ignoring unexpected frame type %q", frame.Type)
		}
	}
}

// ---------------------------------------------------------------------------
// Workload lifecycle
// ---------------------------------------------------------------------------

// handleStart launches a workload and answers with a started frame.
func (a *Agent) handleStart(ctx context.Context, sess *deviceSession, frame remote.Frame) {
	defer func() {
		if r := recover(); r != nil {
			a.replyError(ctx, sess, frame.ID, remote.CodeStartFailed, fmt.Sprintf("panic: %v", r))
		}
	}()

	payload, err := remote.DecodeStart(frame)
	if err != nil {
		a.replyError(ctx, sess, frame.ID, remote.CodeProtocol, err.Error())
		return
	}
	handleID := payload.HandleID
	if handleID == "" {
		handleID = frame.Handle
	}
	// Before anything else, a runner whose volume holds one project's data
	// checks that this is a run of that project (Task 20484).
	if refusal := a.admitTenant(payload.Spec); refusal != "" {
		a.cfg.logf("start %s refused: %s", handleID, refusal)
		a.replyError(ctx, sess, frame.ID, remote.CodeStartFailed, refusal)
		return
	}
	// Where this device lets payloads run, as its own operator limited it
	// (Task 20553), before anything is reserved or written: what the hub
	// left unset is filled in from the limit, and what contradicts it is
	// refused — never run some other way. Everything below reads
	// payload.Sandbox, a virtual executor's dispatch included, so from here on
	// it is the limited settings.
	limited, err := a.cfg.SandboxPin.Apply(payload.Sandbox)
	if err != nil {
		a.cfg.logf("start %s refused: %v", handleID, err)
		a.replyError(ctx, sess, frame.ID, remote.CodeStartFailed, err.Error())
		return
	}
	payload.Sandbox = limited

	// Kept to its project, if it runs on this host and this device's unit
	// gave up what kept it from planting what this agent runs (Task 20554).
	if refusal := a.restrictHostPayload(&payload); refusal != "" {
		a.cfg.logf("start %s refused: %s", handleID, refusal)
		a.replyError(ctx, sess, frame.ID, remote.CodeStartFailed, refusal)
		return
	}

	// A repeated start for a handle we already run is a duplicate caused by a
	// lost response, not a request for a second copy. Re-answering with the
	// existing handle is what makes start idempotent across a reconnect.
	if existing, ok := a.workload(handleID); ok {
		st := existing.snapshot()
		_, startedAt := existing.local()
		a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
			HandleID:  handleID,
			PID:       st.PID,
			StartedAt: startedAt,
		})
		return
	}

	// Reserve the slot atomically. Start frames are dispatched on their own
	// goroutines, so a check followed by a later insert would let several
	// concurrent starts all observe room and blow past the ceiling.
	wl := &workload{
		handleID: handleID,
		buf:      newRetainBuffer(a.cfg.RetainBytes),
		// Seeded with the host driver and replaced below by whatever actually
		// starts the payload. Seeded rather than left nil so that runner() has
		// no nil case for callers to forget: a status request can arrive while
		// this workload is still fetching its source tree, and at that point
		// localID is empty — which every driver answers with an unknown-handle
		// error that the caller already falls back from. A nil here would turn
		// that harmless question into a panic on the device.
		driver: a.local,
		status: executor.Status{
			HandleID: handleID,
			State:    executor.StatePending,
		},
	}
	if !a.reserve(wl) {
		if a.cfg.Ephemeral {
			a.replyError(ctx, sess, frame.ID, remote.CodeBusy, "this ephemeral runner already took its one run")
			return
		}
		a.replyError(ctx, sess, frame.ID, remote.CodeBusy,
			fmt.Sprintf("agent is at its concurrency ceiling of %d", a.cfg.MaxConcurrent))
		return
	}

	spec := payload.Spec

	// A harness installed by its own official installer lives under the home
	// directory, and a Spec carrying an explicit environment does not inherit
	// this process's PATH — cmd.Env replaces rather than adds. Without this the
	// harness would resolve for a project with no secret grant (nil Env, so it
	// inherits) and fail to resolve for a project that holds one, which is not
	// a distinction anyone would think to test against. See harnesspath.go.
	//
	// Host mode only. A container starts from its image's PATH, which names
	// directories inside the image; this device's are meaningless there, and a
	// PATH set here would replace the image's rather than extend it.
	if payload.Sandbox.Normalize().Mode != executor.SandboxModeContainer {
		spec.Env = withHarnessPath(spec.Env, NativeHarnessDirs(), os.Getenv("PATH"))
	}

	// Place the lease's credential files first, because everything below
	// depends on where they actually landed.
	//
	// The hub declares a nominal directory it has no way to know is writable
	// here; this device picks its own and rewrites the Spec onto it. Doing that
	// *before* vault.bind is what makes revocation work at all — bind indexes
	// Spec.Secrets[].Dir and .Files, and indexing the hub's nominal path would
	// give this agent a lease it can report on and cannot scrub. A failed
	// placement fails the start: a harness launched with an environment naming
	// credential files that were never written authenticates against nothing and
	// says so minutes later, in a transcript that cannot explain itself.
	placed, err := a.materializeSecretFiles(&spec, payload.CredentialFiles())
	if err != nil {
		a.forget(handleID)
		a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
			HandleID: handleID,
			Error:    err.Error(),
		})
		return
	}
	// Recorded on the workload immediately, so every failure path below — and
	// the workload's own end — reaches the wipe through forget().
	wl.setSecrets(placed)
	if placed != nil {
		a.cfg.logf("workload %s: placed %s", handleID, describeSecretFiles(placed))
	}

	// Index the lease material before anything can run with it. A revoke that
	// arrives between here and the launch finds the binding and scrubs it;
	// binding afterwards would leave a window in which the credential is live
	// on the device and invisible to revocation.
	a.vault.bind(handleID, spec.Secrets)
	// And which files this agent itself wrote for it: the only ones a later
	// refresh frame may replace (Task 20375). The bindings above are the hub's
	// word for what the lease covers; this is the device's own record.
	a.vault.own(handleID, placed.paths())

	// A project's own directory, one level beneath the trees root; a workload
	// that names none gets a private directory instead of the root, which
	// holds every project's tree (Task 20500).
	var workDir string
	scratch := strings.TrimSpace(spec.WorkDir) == ""
	if scratch {
		workDir, err = a.scratchWorkDir(handleID)
		if err == nil {
			wl.setScratch(workDir)
		}
	} else {
		workDir, err = a.resolveWorkDir(spec.WorkDir)
		if err == nil {
			// The directory is the project's the hub names it for, and no
			// other's whose name happens to be the same.
			err = a.claimProjectDir(workDir, spec.Labels["project"])
		}
	}
	if err != nil {
		a.forget(handleID)
		a.replyError(ctx, sess, frame.ID, remote.CodeForbiddenPath, err.Error())
		return
	}
	spec.WorkDir = workDir
	// A run of this project may be working in the directory (Task 20517): a
	// helper is then started on it as the run has it, and a second run is
	// refused. See sharedtree.go.
	var tree treeClaim
	if !scratch {
		tree = a.claimTree(ctx, wl, workDir, workloadRole(spec.Labels))
		if tree.refusal != "" {
			a.cfg.logf("start %s refused: %s", handleID, tree.refusal)
			a.forget(handleID)
			a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
				HandleID: handleID,
				Error:    tree.refusal,
			})
			return
		}
		if tree.share {
			a.cfg.logf("workload %s: started on %s as run %s has it: nothing is fetched into it, no "+
				"project state is placed and nothing is read back from it", handleID, workDir, tree.holder)
		}
	}
	// A host-mode payload carrying its own environment gets a home beside its
	// tree, not the tree itself; see payloadhome.go. A container's home is the
	// image's, inside the container, and never the mounted tree.
	hostMode := payload.Virtual == nil && payload.Sandbox.Normalize().Mode != executor.SandboxModeContainer
	var payloadHome string
	if hostMode {
		home, homeRoot := a.payloadHome(workDir)
		if scratch {
			// A workload with no project keeps nothing between runs: its
			// home is its private directory (the host driver's floor), or a
			// fresh one the sandbox makes, and goes with it.
			home = ""
		}
		payloadHome = home
		env, err := withPayloadHomeAt(spec.Env, home, homeRoot)
		if err == nil {
			// A workload with no project keeps no caches: its directory goes
			// with it, and caches named after it would only pile up.
			cacheFor := workDir
			if scratch {
				cacheFor = ""
			}
			env, err = a.withCacheEnv(env, cacheFor)
		}
		if err == nil && spec.ConfineToProject && home != "" {
			// A confined payload's home is its project's whatever its
			// environment says: with none, it would inherit this agent's own.
			err = ensurePayloadHome(home)
		}
		if err != nil {
			a.forget(handleID)
			a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
				HandleID: handleID,
				Error:    err.Error(),
			})
			return
		}
		spec.Env = env
	}
	// Remember what an interactive session will need, now that the path has
	// been resolved and confined: attach must never be able to open a terminal
	// somewhere resolveWorkDir would have refused (Task 20265).
	wl.recordAttachContext(workDir, spec.Redactor())

	// A shipped branch — a feature's — arrived in branch_chunk frames ahead of
	// this start. Claimed here, after the workload is reserved and before
	// anything is built from it; the file is this function's to remove.
	var branchFile string
	if b := spec.Workspace.Branch; b != nil && b.Bytes > 0 {
		path, err := a.takeBranchBundle(handleID)
		if err != nil {
			a.forget(handleID)
			a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
				HandleID: handleID,
				Error:    fmt.Sprintf("%s on %s: %v", b.Describe(), deviceName(), err),
			})
			return
		}
		defer os.Remove(path)
		branchFile = path
	}

	// A helper started beside a run takes the directory as the run has it
	// (Task 20517): nothing is fetched into it and the hub's copy of the
	// project is not placed over the run's. See sharedtree.go.
	seed := payload.ProjectSeed
	if tree.share {
		seed = nil
	}

	// The tree has to be in place before the harness is, and only this device
	// can put it there. A failure here fails the start rather than launching
	// anyway: a harness started against an empty directory produces a run that
	// looks healthy, streams a plausible transcript, and operated on no code —
	// which is the exact outcome the workspace contract exists to remove.
	if !tree.share {
		if err := a.prepareWorkspace(ctx, wl, spec, payload.GitCredential(), branchFile); err != nil {
			a.forget(handleID)
			a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
				HandleID: handleID,
				Error:    err.Error(),
			})
			return
		}
	}
	// The tree is a clone of a source repository, which is not a cloop
	// project. Place the hub's `.cloop/` into it before anything can read it.
	//
	// After prepareWorkspace and not inside it: a checkout is git's business
	// and this is the control plane's, and folding the two together would mean
	// a seed failure reported as a provisioning failure. Before the harness for
	// the obvious reason, and before planWriteBack because that records the
	// base commit — a seed written afterwards would land in the tree without
	// being part of what the base describes.
	//
	// Failing the start rather than continuing, on the same argument
	// prepareWorkspace makes one comment up: a harness started without a
	// project does not do less work, it exits immediately with a message that
	// blames the project, and the hub records a run that looks like a fast
	// clean failure of the plan itself.
	if err := projectseed.Write(spec.WorkDir, seed); err != nil {
		a.forget(handleID)
		a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
			HandleID: handleID,
			Error: fmt.Sprintf("could not place the project state sent by the control plane into "+
				"the workspace on %s: %v", deviceName(), err),
		})
		return
	}
	// The placed `.cloop/` is the hub's project, not the repository's code.
	// Kept out of the checkout's commits the way a shipped branch keeps it out
	// (gitprovision.HideControlDir), so neither the harness's own `git add -A`
	// nor the push write-back after it carries the project's state database
	// onto a branch — and from there into the repository (Task 20402). A
	// shipped branch was provisioned with it hidden already. Failing the start
	// rather than continuing: a run that commits the plan into the user's
	// repository is worse than one that did not start.
	if len(seed) > 0 && spec.Workspace.Kind == executor.WorkspaceGit && spec.Workspace.Branch == nil {
		if err := gitprovision.HideControlDir(ctx, spec.WorkDir); err != nil {
			a.forget(handleID)
			a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
				HandleID: handleID,
				Error: fmt.Sprintf("could not keep the project state out of the checkout's commits on %s: %v",
					deviceName(), err),
			})
			return
		}
	}
	if len(seed) > 0 {
		// Kept to measure the run's changes against once it exits, and paired
		// with a placement record so the run knows which executor it is on.
		// See projectresult.go.
		wl.recordSeed(seed)
		a.recordPlacement(wl, spec.WorkDir, spec)
		// And the session the run sends its attached files with, for the
		// ones it does not send itself. See runfiles.go.
		wl.recordRunSession(spec.Env)
	}
	// The directory is ready: a start waiting on it goes on, and a helper may
	// be started beside a run from here.
	a.markTreeReady(wl)

	// Remember how to give the work back, before the Spec is rewritten below
	// and before the harness is allowed to touch the tree. Both orderings are
	// load-bearing: provisionedWorkspace is about to replace the git workspace
	// with a bind one, which has no Repo to push to, and the base commit read
	// after the harness ran would be whatever HEAD the harness left behind.
	if plan, err := a.planWriteBack(ctx, spec, payload.GitCredential()); err != nil {
		a.forget(handleID)
		a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
			HandleID: handleID,
			Error:    err.Error(),
		})
		return
	} else if plan != nil {
		wl.mu.Lock()
		wl.plan = plan
		wl.mu.Unlock()
	}

	// The fetch is this device's job and it is done; the harness runs through
	// an inner driver that shares this filesystem, so what it is handed must
	// say the tree is already in place. See provisionedWorkspace.
	spec.Workspace = provisionedWorkspace(spec.Workspace)
	// And the write-back is this device's job too, done after the harness
	// exits from the plan recorded above (performWriteBack). The inner driver
	// has nothing to return — the tree is on its own filesystem — and a spec
	// that still asked it to would be refused outright: a write-back on a bind
	// workspace is a contradiction Spec.Validate rejects. Until a feature's run
	// needed it (Task 20367) no real agent had carried a write-back this far.
	spec.WriteBack = executor.WriteBack{}

	// Which driver runs this payload — a host process, or a container on this
	// device — is the control plane's decision, carried in the start frame
	// (Task 20307). A configuration this device cannot honour fails the start
	// rather than falling back to the host: see driver.go for why that is the
	// whole security value of the setting.
	//
	// Resolved here, after the workspace is on disk and the write-back plan is
	// made, because a container mounts that tree rather than creating it — and
	// before anything is launched, so a device that cannot provide the
	// configured containment has not started a harness by the time it says so.
	//
	// A virtual executor's dispatch (Task 20345) resolves its hardware from this
	// device's live sysfs first, because the groups its device nodes need are
	// part of the driver it is started by.
	var runner payloadDriver
	switch {
	case payload.Virtual != nil:
		runner, err = a.virtualRunner(payload, &spec, handleID)
	case a.cfg.ContainerDriver != nil && payload.Sandbox.Normalize().Mode == executor.SandboxModeContainer:
		runner, err = a.cfg.ContainerDriver(payload.Sandbox.Normalize())
	default:
		runner, err = a.drivers.driverFor(payload.Sandbox, a.local)
	}
	if err != nil {
		a.forget(handleID)
		a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
			HandleID: handleID,
			Error:    err.Error(),
		})
		return
	}

	// The lease directories were written a moment ago onto *this device's*
	// filesystem, which a host process shares and a container does not. Without
	// this the workload starts with CLOOP_LEASE_DIR, GIT_CONFIG_GLOBAL and
	// KUBECONFIG all naming a directory that exists one namespace away: git
	// falls back to prompting and fails with "could not read Username", and the
	// grant the hub brokered correctly is unusable for a reason nothing in the
	// transcript explains.
	//
	// Bound at the same path rather than relocated again, because the broker
	// baked that path into the environment and the vault indexed it for
	// revocation; a second relocation would leave the wipe scrubbing a
	// directory the workload was not reading. Read-only for the same reason the
	// files are 0600: nothing in a sandbox has a reason to write a credential
	// the hub issued it.
	if placed != nil && payload.Sandbox.Normalize().Mode == executor.SandboxModeContainer {
		spec.HostMounts = append(spec.HostMounts, placed.hostMounts()...)
	}

	// The other projects the run may read (Task 20501): fetched from the hub
	// with the run's session and unpacked where only this agent writes, then
	// bound read-only by the container driver or granted read-only by the
	// host sandbox below. A host payload outside the sandbox — the project was
	// opted out — runs as the user who owns them, so for it they are not
	// read-only, and the log says so.
	if len(spec.ReadOnly) > 0 {
		roDir, rerr := a.placeReadOnly(ctx, &spec, handleID, hostMode)
		if roDir != "" {
			wl.setReadOnly(roDir)
		}
		if rerr != nil {
			a.closeDevicesFor(handleID, "the workload did not start")
			a.forget(handleID)
			a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{HandleID: handleID, Error: rerr.Error()})
			return
		}
		if hostMode && !spec.ConfineToProject && len(spec.ReadOnly) > 0 {
			a.cfg.logf("workload %s: runs outside the host sandbox, so the projects it reads are not read-only to it",
				handleID)
		}
	}

	// No device the hub granted may be one this agent holds for a forwarder
	// (Task 20502): a grant names a path, and a forwarded device can have
	// enumerated at the path a granted one had before it was unplugged.
	if derr := a.refuseForwardedNodes(spec.Devices, a.cfg.SysfsRoot, a.cfg.DevRoot); derr != nil {
		a.closeDevicesFor(handleID, "the workload did not start")
		a.forget(handleID)
		a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
			HandleID: handleID,
			Error:    derr.Error(),
		})
		return
	}

	// The forwarded devices the hub attached here for this workload (Task
	// 20430), given to its sandbox like any other device or interface. Only a
	// container sandbox may have them: on the host they would belong to the
	// whole machine. The hub refuses that dispatch before it gets here; this
	// is the device's own copy of the rule.
	if len(payload.ForwardedDevices) > 0 {
		nodes, ifaces, fwdEnv, derr := a.claimDevices(handleID, payload.ForwardedDevices)
		if derr == nil && payload.Sandbox.Normalize().Mode != executor.SandboxModeContainer {
			derr = fmt.Errorf("forwarded devices are given only to a container sandbox, and this payload runs on %s's host", deviceName())
		}
		if derr != nil {
			a.closeDevicesFor(handleID, "the workload did not start")
			a.forget(handleID)
			a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
				HandleID: handleID,
				Error:    derr.Error(),
			})
			return
		}
		// Copied, not appended in place, for the reason virtualRunner copies.
		spec.Devices = append(append([]executor.HostDevice(nil), spec.Devices...), nodes...)
		spec.Interfaces = append(append([]executor.HostInterface(nil), spec.Interfaces...), ifaces...)
		spec.Env = executor.WithForwardedEnv(spec.Env, fwdEnv)
	}

	// A host payload the hub asked to keep to its project, because this
	// device serves other projects too (Task 20500): it runs in the host
	// sandbox with its tree, its home and its caches, and nothing else of
	// this device's trees root. The host-process driver refuses it when this
	// device cannot give the sandbox, which is the answer the hub relays.
	if hostMode && spec.ConfineToProject {
		cacheFor := spec.WorkDir
		if scratch {
			cacheFor = ""
		}
		spec.HostSandbox = a.projectSandbox(cacheFor, payloadHome, spec.Env)
		// And no user namespace, which the unit of a device that runs rootless
		// podman no longer forbids (Task 20554).
		spec.HostSandbox.DenyUserNamespaces = a.cfg.RestrictPayloads
		// The payload's home is its own: the commit identity this agent's
		// account carries reaches it as two values, where neither its
		// environment nor its home names one.
		idBase := spec.Env
		if idBase == nil {
			idBase = os.Environ()
		}
		spec.HostSandbox.Env = append(spec.HostSandbox.Env, hostsandbox.IdentityEnv(idBase, payloadHome)...)
		labels := make(map[string]string, len(spec.Labels)+1)
		for k, v := range spec.Labels {
			labels[k] = v
		}
		labels[executor.LabelHostSandbox] = "on"
		spec.Labels = labels
		wl.setConfined(spec)
		a.cfg.logf("workload %s: kept to its project's directory %s", handleID, spec.WorkDir)
	}

	// A root agent's container workload runs as its work root's owner, which
	// is who the driver reads the workspace's owner as (Task 20430).
	if payload.Sandbox.Normalize().Mode == executor.SandboxModeContainer {
		if herr := a.handOverWorkspace(spec.WorkDir); herr != nil {
			a.closeDevicesFor(handleID, "the workload did not start")
			a.forget(handleID)
			a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{HandleID: handleID, Error: herr.Error()})
			return
		}
	}

	// On the ledger before it exists, so that there is no moment at which it
	// runs and an agent started after this one would not know of it (Task 57).
	a.recordRun(wl, "")
	handle, err := runner.Start(context.WithoutCancel(ctx), spec)
	if err != nil {
		// Said on the device as well as answered to the hub (Task 49). The
		// lines above announce what this workload was given — its directory,
		// its confinement, its devices — so a journal that stops there reads
		// exactly like a workload that started, and the one person looking at
		// the device is the one who can act on the reason.
		a.cfg.logf("workload %s: did not start: %v", handleID, err)
		// Release the reservation: nothing is running, and holding the slot
		// would leak capacity on every failed start.
		a.closeDevicesFor(handleID, "the workload did not start")
		a.forget(handleID)
		refusal := remote.StartedPayload{HandleID: handleID, Error: err.Error()}
		// A workspace already over its disk limit goes back with its
		// measurement (Task 20405), for the hub to answer as that refusal.
		var overLimit *executor.DiskLimitError
		if errors.As(err, &overLimit) {
			b := overLimit.Breach
			refusal.DiskLimit = &b
		}
		// An image that says it lacks the workload's harness goes back with
		// what it says (Task 20450), for the hub to answer as that refusal.
		var missing *imagepolicy.MissingHarnessError
		if errors.As(err, &missing) {
			refusal.HarnessRefusal = &remote.HarnessRefusal{Image: missing.Ref, Harness: missing.Harness,
				Carries: missing.Carries}
		}
		a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, refusal)
		return
	}

	wl.mu.Lock()
	wl.driver = runner
	wl.localID = handle.ID
	wl.startedAt = handle.StartedAt
	wl.status = executor.Status{
		HandleID:  handleID,
		State:     executor.StateRunning,
		PID:       handle.PID,
		StartedAt: handle.StartedAt,
	}
	wl.mu.Unlock()
	a.recordRun(wl, handle.ID)

	a.reply(ctx, sess, remote.TypeStarted, frame.ID, handleID, remote.StartedPayload{
		HandleID:  handleID,
		PID:       handle.PID,
		StartedAt: handle.StartedAt,
	})

	go a.pumpOutput(wl)
}

// drainGrace bounds how long the output pump keeps reading after the workload
// itself has terminated.
//
// Stream closure normally means "the process exited", but not always: a
// workload that spawns a background child leaves that child holding the
// inherited stdout pipe, so EOF can arrive minutes after the process cloop
// started is gone — or never. Since the terminal status is withheld until the
// pump finishes (see workload.draining), an unbounded wait here would leave
// the control plane believing a dead workload is still running. Two seconds is
// far more than a dying process needs to flush, and far less than a stuck
// grandchild would cost.
const drainGrace = 2 * time.Second

// drainOutput forwards output until the stream closes, or until the workload
// has been terminal for drainGrace.
func (a *Agent) drainOutput(ctx context.Context, wl *workload, localID string, lines <-chan executor.LogLine) {
	poll := time.NewTicker(200 * time.Millisecond)
	defer poll.Stop()

	graceTimer := time.NewTimer(time.Hour) // armed for real once the process exits
	defer graceTimer.Stop()
	if !graceTimer.Stop() {
		<-graceTimer.C
	}
	armed := false

	for {
		select {
		case line, ok := <-lines:
			if !ok {
				return
			}
			if line.Text == "" {
				continue
			}
			wl.buf.Append(line.Text)
			if sess := a.currentSession(); sess != nil {
				a.flush(ctx, sess, wl)
			}
		case <-poll.C:
			if armed {
				continue
			}
			if st, err := wl.runner().Status(ctx, localID); err == nil && st.State.Terminal() {
				armed = true
				graceTimer.Reset(drainGrace)
			}
		case <-graceTimer.C:
			a.cfg.logf("workload %s exited but its output stream is still open after %s; "+
				"reporting its status now (a background child may hold the pipe)",
				wl.handleID, drainGrace)
			return
		}
	}
}

// pumpOutput forwards a workload's output and reports its terminal status.
//
// It deliberately does not take the session as a parameter: the session it
// started under may be replaced by a reconnect halfway through, and output
// must follow the *current* session rather than a dead one.
func (a *Agent) pumpOutput(wl *workload) {
	defer func() {
		if r := recover(); r != nil {
			a.cfg.logf("panic pumping output for %s: %v", wl.handleID, r)
		}
	}()

	// Detached from any request context: the workload outlives the frame that
	// started it, and cancelling this stream on a reconnect would silently
	// truncate the log.
	ctx := context.Background()
	localID, _ := wl.local()
	// Whatever started this payload is what can read it back. See
	// workload.runner.
	runner := wl.runner()
	lines, err := runner.Stream(ctx, localID)
	if err != nil {
		a.cfg.logf("stream %s: %v", wl.handleID, err)
	} else {
		// While the workload runs, a seeded one reports its plan to the
		// control plane (Task 50) — stopped below before its outcome is
		// read back, so no report can race the document that supersedes it.
		stopProgress := a.followProjectProgress(wl)
		a.drainOutput(ctx, wl, localID, lines)
		stopProgress()
	}

	// The stream is closed, so the workload has terminated and its exit code
	// is available.
	status, statusErr := runner.Status(ctx, localID)
	if statusErr != nil {
		status = executor.Status{State: executor.StateFailed, Error: statusErr.Error()}
	}
	status.HandleID = wl.handleID
	// The exit is recorded at once, so nothing that reads the workload's own
	// record — a revoke, a terminal, a runner on its way out — takes it for
	// running. A status request still answers "running" until the final
	// status has gone out (draining).
	wl.mu.Lock()
	wl.status = status
	wl.mu.Unlock()
	// The sandbox is gone, so its forwarded devices are detached now rather
	// than once the outcome has been delivered (Task 20430): a device must not
	// stay attached to this host while the run's files, the log tail and the
	// write-back go out.
	a.closeDevicesFor(wl.handleID, "the run ended")
	// The files a seeded run attached and did not send the hub go now, over
	// its own session, before the workload is marked finished: until then a
	// reconnect does not report its end or read its result back, so neither
	// can overtake them. See runfiles.go.
	a.sendRunFiles(wl)
	wl.mu.Lock()
	wl.finished = true
	wl.mu.Unlock()

	// Flush before reporting terminal status: the control plane closes the
	// log stream when the terminal status arrives, so any output sent after
	// it would be discarded.
	//
	// If there is no session the workload is NOT forgotten. Its outcome has
	// nowhere to go right now, and dropping it here would lose the exit code
	// and the log tail — the control plane would later see the handle vanish
	// from a heartbeat and mis-resolve a clean exit as a failure. Keeping it
	// lets the next session deliver the truth.
	// The work product comes back before the terminal status does. The status
	// frame closes the hub's log stream and executor.Run reads the status the
	// instant that stream closes, so a result sent afterwards would land on a
	// handle whose consumer had already returned empty-handed.
	if sess := a.currentSession(); sess != nil {
		a.flush(ctx, sess, wl)
		// What the run changed in its project, then its work product — both
		// before the status, for the same reason. See projectresult.go.
		a.returnProjectState(ctx, wl, sess)
		a.performWriteBack(ctx, wl, sess)
	}

	// Re-read the session: producing a write-back can take minutes, and the
	// link the workload started on may be gone by now.
	if sess := a.currentSession(); sess != nil {
		a.flush(ctx, sess, wl)
		a.deliverFinal(ctx, sess, wl)
	}
}

// deliverFinal reports a finished workload's terminal status and releases its
// slot. Idempotent: only the first delivery is sent, so a reconnect that races
// the output pump cannot report the same exit twice.
//
// Only a status that was actually written counts as delivered. This used to
// mark the workload reported before the write and forget it whatever the write
// returned, so a link that dropped between the pump's currentSession() and its
// write — the session already closed, a.sess not yet cleared — swallowed the
// exit: the frame never left, the handle was no longer offered on reconnect,
// and the control plane later resolved a clean exit as a lost workload. A
// status that cannot be sent now leaves the workload exactly as one that
// finished offline is left: tracked, unreported, and delivered by the next
// session's flushAll.
func (a *Agent) deliverFinal(ctx context.Context, sess *deviceSession, wl *workload) {
	if a.sendFinal(ctx, sess, wl) {
		a.forget(wl.handleID)
	}
}

// sendFinal writes a finished workload's terminal status unless it has already
// gone out, reporting whether this call is the one that sent it.
func (a *Agent) sendFinal(ctx context.Context, sess *deviceSession, wl *workload) bool {
	// Held from the check to the mark, so the output pump and a reconnect's
	// flushAll cannot both find the status unsent and both send it: the second
	// waits, then sees reported. It is also the lock every other frame for this
	// handle is written under, which keeps the status behind the log tail.
	wl.sendMu.Lock()
	defer wl.sendMu.Unlock()

	wl.mu.Lock()
	done, already, status := wl.finished, wl.reported, wl.status
	readBack := wl.projectReturned || wl.seed == nil
	wl.mu.Unlock()
	if !done || already {
		return false
	}
	// Its outcome read back and its work given back, a run is done with its
	// directory: the hub may start the project's next run the moment this
	// status arrives, before this agent forgets the workload (Task 20517).
	if readBack {
		a.releaseTree(wl)
	}
	// The sandbox's last refusals go first (Task 20437): the status closes
	// the run's stream on the hub.
	a.flushFinalDenials(ctx, wl)
	frame, err := sess.frame(remote.TypeStatus, "", wl.handleID, remote.StatusPayload{
		Status: status,
		// Now accurate: the pump has drained, so this really is the total.
		FinalOffset: wl.buf.Total(),
	})
	if err != nil {
		a.cfg.logf("encode the final status of %s: %v", wl.handleID, err)
		return false
	}
	if err := sess.write(ctx, frame); err != nil {
		a.cfg.logf("workload %s: send the final status: %v; it will be re-sent after the next reconnect",
			wl.handleID, err)
		return false
	}
	wl.mu.Lock()
	wl.reported = true
	wl.mu.Unlock()
	return true
}

// flushAll pushes any retained output for every workload onto sess and
// delivers the outcome of anything that finished while the link was down.
func (a *Agent) flushAll(ctx context.Context, sess *deviceSession) {
	a.mu.Lock()
	workloads := make([]*workload, 0, len(a.workloads))
	for _, w := range a.workloads {
		workloads = append(workloads, w)
	}
	a.mu.Unlock()

	for _, wl := range workloads {
		a.flush(ctx, sess, wl)
		// A workload that finished while the link was down still owes its work
		// product. performWriteBack is a no-op once the result has been
		// delivered, so a reconnect that races the output pump cannot commit
		// the tree twice; what it does cover is the case the pump could not —
		// the harness exited, there was no session to report on, and the plan
		// has been waiting here since.
		a.returnProjectState(ctx, wl, sess)
		a.performWriteBack(ctx, wl, sess)
		a.deliverFinal(ctx, sess, wl)
	}
}

// flush sends everything retained above the workload's sent offset.
func (a *Agent) flush(ctx context.Context, sess *deviceSession, wl *workload) {
	wl.sendMu.Lock()
	defer wl.sendMu.Unlock()

	for {
		data, at := wl.buf.Slice(wl.sentOffset)
		if len(data) == 0 {
			wl.sentOffset = at
			return
		}
		chunk := data
		if len(chunk) > remote.MaxLogChunkBytes {
			chunk = chunk[:remote.MaxLogChunkBytes]
		}
		frame, err := sess.frame(remote.TypeLogChunk, "", wl.handleID, remote.LogChunkPayload{
			Stream: executor.StreamCombined,
			// `at`, not wl.sentOffset: eviction may have advanced the start
			// of the retained window past what we asked for, and mislabelling
			// the bytes would corrupt the control plane's offset accounting.
			Offset: at,
			Text:   string(chunk),
			Time:   a.cfg.now(),
		})
		if err != nil {
			return
		}
		if err := sess.write(ctx, frame); err != nil {
			// Leave sentOffset where it is; the bytes stay retained and go
			// out after the next reconnect resumes this handle.
			return
		}
		wl.sentOffset = at + int64(len(chunk))
	}
}

// handleSignal delivers a signal and answers with the resulting status.
func (a *Agent) handleSignal(ctx context.Context, sess *deviceSession, frame remote.Frame) {
	payload, err := remote.DecodeSignal(frame)
	if err != nil {
		a.replyError(ctx, sess, frame.ID, remote.CodeProtocol, err.Error())
		return
	}
	wl, ok := a.workload(frame.Handle)
	if !ok {
		a.replyError(ctx, sess, frame.ID, remote.CodeUnknownHandle,
			fmt.Sprintf("no workload %s on this agent", frame.Handle))
		return
	}
	localID, _ := wl.local()
	if localID == "" && wl.cancelProvisioning() {
		// The workload is still fetching its source tree, so there is no
		// process to signal — but the fetch is what the stop is actually
		// aimed at, and it can run for minutes. Cancelling it makes the start
		// fail a moment later with the device's reason, which is the honest
		// outcome: the run never began.
		a.cfg.logf("signal %s arrived during workspace provisioning; cancelling the fetch", frame.Handle)
		a.reply(ctx, sess, remote.TypeStatus, frame.ID, frame.Handle, remote.StatusPayload{
			Status: wl.snapshot(),
		})
		return
	}
	if st := wl.snapshot(); st.State.Terminal() {
		// The process has exited; what is left is this agent's own work
		// after it — the run's files, its result, its write-back. A stop
		// cuts the files short, so the outcome goes out now (what was not
		// sent comes back in the result), and is answered with the status
		// the hub is to see until then.
		wl.stopRunFiles()
		st.HandleID = frame.Handle
		a.reply(ctx, sess, remote.TypeStatus, frame.ID, frame.Handle, remote.StatusPayload{
			Status: wl.draining(st),
		})
		return
	}
	if wl.recovered {
		// Already being stopped: that is all this agent does with it.
		st := wl.snapshot()
		st.HandleID = frame.Handle
		a.reply(ctx, sess, remote.TypeStatus, frame.ID, frame.Handle, remote.StatusPayload{Status: st})
		return
	}
	runner := wl.runner()
	if err := runner.Signal(ctx, localID, payload.Signal); err != nil {
		a.replyError(ctx, sess, frame.ID, remote.CodeProtocol, err.Error())
		return
	}
	status, err := runner.Status(ctx, localID)
	if err != nil {
		status = wl.snapshot()
	}
	status.HandleID = frame.Handle
	a.reply(ctx, sess, remote.TypeStatus, frame.ID, frame.Handle, remote.StatusPayload{
		Status: wl.draining(status),
	})
}

// handleStatusReq answers a status request.
func (a *Agent) handleStatusReq(ctx context.Context, sess *deviceSession, frame remote.Frame) {
	wl, ok := a.workload(frame.Handle)
	if !ok {
		a.replyError(ctx, sess, frame.ID, remote.CodeUnknownHandle,
			fmt.Sprintf("no workload %s on this agent", frame.Handle))
		return
	}
	localID, _ := wl.local()
	status, err := wl.runner().Status(ctx, localID)
	if err != nil {
		status = wl.snapshot()
	}
	status.HandleID = frame.Handle
	a.reply(ctx, sess, remote.TypeStatus, frame.ID, frame.Handle, remote.StatusPayload{
		Status: wl.draining(status),
	})
}

// handleLogAck releases retained output the control plane has confirmed.
func (a *Agent) handleLogAck(frame remote.Frame) {
	payload, err := remote.DecodeLogAck(frame)
	if err != nil {
		return
	}
	if wl, ok := a.workload(frame.Handle); ok {
		wl.buf.Ack(payload.Offset)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// resolveWorkDir maps a control-plane-supplied path onto the project's own
// directory beneath this agent's trees root, creating it if needed.
//
// This is the agent's primary security boundary. The control plane is the
// party that could be compromised, and a workload's WorkDir is attacker-
// controlled input from the device's point of view — "/etc" or
// "../../root/.ssh" must not be honoured. Confinement is enforced here, on the
// device, because only the device knows its own filesystem.
//
// Relative paths are resolved beneath the root, which is also what makes the
// common case work: a control plane says "run in myproject" and the agent
// provisions <root>/myproject without either side hardcoding device paths.
//
// A project's directory is exactly one level beneath the root (Task 20500),
// so that no project's tree contains or sits inside another's: the hub names
// each project by one component (executor.DeviceWorkDir), and a deeper path
// would put one project inside another's tree, where every run of the outer
// one reads it. It is a real directory of mode 0700, never a link, and never
// the root itself, which holds every project; a workload that names no
// directory is given a private one by scratchWorkDir instead.
func (a *Agent) resolveWorkDir(requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	// Trees live beneath the workspace root, which is the work root unless
	// --workspace-root put them on a volume of their own (Task 20484).
	root := a.treesRoot()
	if requested == "" {
		return "", fmt.Errorf("%w: a workload names no directory, and the root %s holds every project's "+
			"tree", remote.ErrPathOutsideRoot, root)
	}

	candidate := requested
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(root, candidate)
	}
	candidate = filepath.Clean(candidate)

	if err := containedIn(root, candidate); err != nil {
		return "", err
	}
	if candidate == root {
		return "", fmt.Errorf("%w: %s is the root itself, which holds every project's tree; a project's "+
			"directory is one level beneath it", remote.ErrPathOutsideRoot, root)
	}
	if filepath.Dir(candidate) != root {
		return "", fmt.Errorf("%w: %s is more than one level beneath %s, where it would sit inside another "+
			"project's directory; a project's directory is one level beneath the root",
			remote.ErrPathOutsideRoot, candidate, root)
	}
	if strings.HasPrefix(filepath.Base(candidate), ".") {
		// The agent's own: a project's home (.<dir>.home), the private
		// directories of workloads with no project and the record of whose
		// each directory is. The hub never names one (executor.DeviceWorkDir
		// cannot make a leading dot).
		return "", fmt.Errorf("%w: %s begins with a dot, which names this agent's own directories beside "+
			"the projects' — their homes and private directories", remote.ErrPathOutsideRoot, candidate)
	}
	if err := ensureProjectDir(candidate); err != nil {
		return "", err
	}
	// Re-check after creation with symlinks resolved. ensureProjectDir has
	// refused a link at the directory itself; the root was resolved at
	// startup, so this holds unless something moved the root since.
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("agent: resolve workdir %s: %w", candidate, err)
	}
	if err := containedIn(root, resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

// containedIn reports whether path is the root or lies beneath it.
func containedIn(root, path string) error {
	if root == "" {
		// No root confines nothing — and "" + "/" would admit every
		// absolute path below.
		return fmt.Errorf("%w: %s, with no agent root to confine it", remote.ErrPathOutsideRoot, path)
	}
	if path == root {
		return nil
	}
	// The separator suffix is what stops "/srv/cloop-evil" from passing a
	// naive prefix test against root "/srv/cloop".
	if strings.HasPrefix(path, root+string(os.PathSeparator)) {
		return nil
	}
	return fmt.Errorf("%w: %s is outside this agent's root %s", remote.ErrPathOutsideRoot, path, root)
}

func (a *Agent) currentSession() *deviceSession {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sess
}

func (a *Agent) workload(handleID string) (*workload, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	wl, ok := a.workloads[handleID]
	return wl, ok
}

// reserve inserts wl if the agent has room, returning false when it is at its
// concurrency ceiling. Check and insert happen under one lock so concurrent
// start frames cannot both see space that only exists for one of them.
func (a *Agent) reserve(wl *workload) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg.MaxConcurrent > 0 && len(a.workloads) >= a.cfg.MaxConcurrent {
		return false
	}
	// An ephemeral runner takes one run, ever (Task 20483).
	if !a.reserveEphemeralLocked() {
		return false
	}
	a.workloads[wl.handleID] = wl
	return true
}

func (a *Agent) forget(handleID string) {
	started := true
	if wl, ok := a.workload(handleID); ok {
		wl.mu.Lock()
		started = wl.localID != ""
		wl.mu.Unlock()
	}
	a.mu.Lock()
	wl := a.workloads[handleID]
	delete(a.workloads, handleID)
	if wl != nil {
		// Whatever it was preparing, it is not preparing any more: a start
		// waiting for its directory goes on (Task 20517).
		endPreparingLocked(wl)
	}
	if wl != nil && !started && a.cfg.Ephemeral && a.eph.startFailed == "" {
		// A runner's one run that never started (Task 20484): its controller
		// wipes the volume before the next run rather than hand back a tree
		// this run could not start on.
		a.eph.startFailed = "its run did not start"
	}
	a.noteForgottenLocked()
	a.mu.Unlock()
	a.runs.dropRun(handleID)
	// The workload's forwarded devices go back with it (Task 20430); a
	// workload that ended normally has given them back already, below in
	// pumpOutput, and this covers every other exit.
	a.closeDevicesFor(handleID, "the workload ended")
	// A shipped branch nobody will build from is just disk.
	a.dropBranchTransfer(handleID)
	if wl != nil {
		// A workload dropped while its tree was still being fetched has nothing
		// left to fetch for: the control plane has stopped tracking it, or the
		// start already failed. Continuing would spend the device's uplink on a
		// clone nobody will use.
		wl.cancelProvisioning()
		// Take the credential files back. This is the only exit every workload
		// passes through — a refused start, a killed run, a workload the hub
		// disowned, and the ordinary finish in deliverFinal all arrive here — so
		// it is the one place where "an edge device does not accumulate the
		// plaintext of every credential it has ever been handed" can be made
		// true. A revoke that already scrubbed the files leaves nothing to do:
		// wipeCredentialFile treats a missing file as the desired end state.
		wl.takeSecrets().wipe(a.cfg.logf)
		// And the private directory of a workload that named no project.
		a.removeScratchWorkDir(wl.takeScratch())
		// And the projects it was given to read (Task 20501).
		a.removeReadOnly(wl.takeReadOnly())
	}
	// Destroy whatever the vault still holds for this workload, then drop the
	// binding so a revocation does not wait for an ack about nothing.
	//
	// release wipes rather than merely forgetting, and that is a recent fix:
	// until it did, the only path that ever reached the unlink was an explicit
	// revoke frame. A task that simply finished — the overwhelmingly common
	// case — left its credential files behind, and because the lease was then
	// forgotten, a later revoke answered "not known" and still wiped nothing.
	//
	// The reports are logged, not discarded. A failed wipe means a credential
	// is still on this device's disk, and an operator learning that from a log
	// line is the difference between a known gap and an invisible one.
	for _, report := range a.vault.release(handleID) {
		if len(report.Errors) > 0 {
			a.cfg.logf("warning: lease %s may have left credential material on this device "+
				"after %s exited: %s", report.LeaseID, handleID, strings.Join(report.Errors, "; "))
			continue
		}
		a.cfg.logf("lease %s: destroyed %d credential file(s) when %s exited",
			report.LeaseID, report.FilesRemoved, handleID)
	}
}

func (w *workload) snapshot() executor.Status {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

// draining withholds a terminal state until the workload's final status frame
// has gone out.
//
// The local backend marks a handle killed the moment a signal is delivered,
// while the process's remaining output is still in the pipe. The control plane
// closes a handle's log stream as soon as a terminal status arrives, so
// answering a signal or a status request with that early terminal state would
// silently discard everything the process printed on its way out — which, for
// a killed or timed-out run, is exactly where the useful output lives.
//
// The same holds after the pump has drained, and this used to stop there.
// Between the process exiting and its final status, pumpOutput reads back what
// a seeded run changed and produces the write-back; both are sent *before* the
// status because the hub settles the run when a terminal state arrives. A
// status request answered terminal in that window — a second or so, and any
// hub member that adopts the run asks exactly then — closed the handle first,
// and the hub refused the project result that followed it: the run settled
// without its changes, and its task never became done on the hub.
//
// Reporting "still running" until then is not a lie: from the control plane's
// perspective the workload is not finished until everything it owes has been
// delivered. deliverFinal sends the real terminal status, once, afterwards.
func (w *workload) draining(st executor.Status) executor.Status {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.reported || !st.State.Terminal() {
		return st
	}
	st.State = executor.StateRunning
	st.FinishedAt = time.Time{}
	return st
}

// setProvisionCancel publishes (or clears) the cancel for an in-flight
// workspace fetch, so a stop that arrives before the harness exists has
// something to act on.
func (w *workload) setProvisionCancel(cancel context.CancelFunc) {
	w.mu.Lock()
	w.cancelProvision = cancel
	w.mu.Unlock()
}

// cancelProvisioning aborts an in-flight workspace fetch, reporting whether
// there was one. Clearing the field under the same lock makes it single-shot:
// two concurrent stops cannot both claim to have cancelled the same clone.
func (w *workload) cancelProvisioning() bool {
	w.mu.Lock()
	cancel := w.cancelProvision
	w.cancelProvision = nil
	w.mu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	return true
}

// local returns the inner driver's handle ID and start time. Both are written
// once, after the slot is reserved but before the output pump starts, so a
// concurrent reader (resumeOffers on a reconnect, a status request) needs the
// lock to avoid observing a half-initialised workload.
func (w *workload) local() (localID string, startedAt time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.localID, w.startedAt
}

// runner returns the driver that started this workload, or nil if it has not
// been launched yet.
//
// Every post-start call — status, stream, signal, the revocation escalation —
// goes through here rather than through Agent.local, because localID is only
// meaningful to whichever driver minted it. Reading the agent's current
// configuration instead would break precisely when it matters: an admin
// switching this executor from container back to host while a task runs would
// leave that task addressed by a driver that never heard of it, so it would
// report unknown status and survive every attempt to kill it.
func (w *workload) runner() payloadDriver {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.driver
}

// reply sends a typed response frame, best-effort.
func (a *Agent) reply(ctx context.Context, sess *deviceSession, t remote.FrameType, id, handle string, payload any) {
	frame, err := sess.frame(t, id, handle, payload)
	if err != nil {
		a.cfg.logf("encode %s reply: %v", t, err)
		return
	}
	if err := sess.write(ctx, frame); err != nil && !errors.Is(err, remote.ErrSessionClosed) {
		a.cfg.logf("send %s reply: %v", t, err)
	}
}

func (a *Agent) replyError(ctx context.Context, sess *deviceSession, id, code, msg string) {
	a.reply(ctx, sess, remote.TypeError, id, "", remote.ErrorPayload{Code: code, Message: msg})
}
