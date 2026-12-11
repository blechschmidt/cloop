package egressbroker

// sshrelay_channel.go carries a relayed connection's channels and requests
// between the workload and the server (Task 20540).
//
// Every channel the workload opens is opened again by the relay, on its own
// connection to the server, and the two are joined: data both ways, the
// server's stderr, the end of each direction, the requests that start and
// steer a program, and the exit status. What the relay carries is narrower
// than what SSH can do:
//
//   - a session runs a shell, an exec or the sftp subsystem — one program per
//     channel, as a server allows — and a git-receive-pack is held to the git
//     proxy's policy and push scan (sshrelay_git.go);
//   - agent forwarding, X11 forwarding and port forwarding — local, remote and
//     Unix-socket — are refused unless the binding allows each, and the
//     server's channels of that kind are carried back only when the workload
//     asked for them and the binding allowed it;
//   - every other channel and request is refused, and so is the server's
//     hostkeys-00@openssh.com, which would tell the workload the server's
//     real keys for a host it trusts the relay's CA for.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// sshRelayProgramWait is how long a session channel may stay open without
// starting a program. Tests shorten it. How often a relayed connection asks
// again whether its binding stands is the proxy's watch's period,
// bindingRecheckEvery (bindreach.go).
var sshRelayProgramWait = 30 * time.Second

// The channel and request types the relay knows.
const (
	sshChanSession                = "session"
	sshChanDirectTCPIP            = "direct-tcpip"
	sshChanDirectStream           = "direct-streamlocal@openssh.com"
	sshChanForwardedTCPIP         = "forwarded-tcpip"
	sshChanForwardedStream        = "forwarded-streamlocal@openssh.com"
	sshChanX11                    = "x11"
	sshChanAgent                  = "auth-agent@openssh.com"
	sshReqTCPIPForward            = "tcpip-forward"
	sshReqCancelTCPIP             = "cancel-tcpip-forward"
	sshReqStreamForward           = "streamlocal-forward@openssh.com"
	sshReqCancelStream            = "cancel-streamlocal-forward@openssh.com"
	sshReqX11                     = "x11-req"
	sshReqAgent                   = "auth-agent-req@openssh.com"
	sshReqExitStatus              = "exit-status"
	sshReqExitSignal              = "exit-signal"
	sshReqEndOfWrite              = "eow@openssh.com"
	sshSubsystemSFTP              = "sftp"
	sshExitRefused         uint32 = 1
	sshExitGitError        uint32 = 128
	// maxSSHEnv bounds the variables one session channel may set.
	maxSSHEnv = 64
)

// goSafe runs f on a goroutine the connection waits for, and ends the
// connection if f panics: what the relay carries is the workload's and the
// server's to shape, and neither may take the hub down with it.
func (rc *sshRelayConn) goSafe(what string, f func()) {
	rc.wg.Add(1)
	go func() {
		defer rc.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				rc.end(fmt.Errorf("egressbroker: the SSH relay failed relaying %s: %v", what, r))
			}
		}()
		f()
	}()
}

// run carries the connection until either side ends it.
func (rc *sshRelayConn) run(chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) error {
	rc.goSafe("the binding check", rc.recheck)
	rc.goSafe("the workload's requests", func() { rc.workloadRequests(reqs) })
	rc.goSafe("the server's requests", func() { rc.serverRequests(rc.upReqs) })
	rc.goSafe("the server's channels", func() { rc.serverChannels(rc.upChans) })
	rc.goSafe("the server's connection", func() {
		_ = rc.up.Wait()
		rc.end(nil)
	})
	for nc := range chans {
		rc.workloadChannel(nc)
	}
	rc.end(nil)
	return nil
}

// recheck ends the connection once its binding no longer stands: unbound, its
// secret deleted, its owner deactivated — within the proxy watch's period, or
// at once when the hub asks the proxy to check (Task 20541).
func (rc *sshRelayConn) recheck() {
	ended := make(chan error, 1)
	release := rc.p.holdBinding(rc.sess, rc.inj.BindingID, func(err error) {
		select {
		case ended <- err:
		default:
		}
	})
	defer release()
	select {
	case <-rc.stop:
	case err := <-ended:
		rc.end(fmt.Errorf("%w; the relayed connection was closed", err))
	}
}

// bindingChecker is the cheap question an Injector may answer: does a
// binding still stand, without opening its secret. *secretbroker.Broker
// answers it.
type bindingChecker interface {
	InjectionStands(ctx context.Context, projectID, bindingID string) error
}

// stillBound asks the secret broker whether the binding the connection logged
// in with still stands. It opens nothing when the broker can say without, and
// asks at most once a second: a workload opening sessions in a loop must not
// turn the check into work of its choosing.
func (rc *sshRelayConn) stillBound() error {
	if last := rc.boundAt.Load(); last != 0 && time.Since(time.Unix(0, last)) < time.Second {
		return nil
	}
	ctx, cancel := context.WithTimeout(rc.p.lifetime, rc.p.opts.dialTimeout())
	defer cancel()
	var err error
	if bc, ok := rc.p.broker.injector.(bindingChecker); ok {
		if err = bc.InjectionStands(ctx, rc.sess.ProjectID, rc.inj.BindingID); err != nil {
			err = fmt.Errorf("%w: %w", ErrCredentialRefused, err)
		}
	} else {
		_, err = rc.credential(ctx, rc.inj.BindingID)
	}
	if err != nil {
		return fmt.Errorf("%w; the relayed connection was closed", err)
	}
	rc.boundAt.Store(time.Now().UnixNano())
	return nil
}

// workloadRequests answers the workload's global requests: remote forwards
// when the binding allows port forwarding, and nothing else.
func (rc *sshRelayConn) workloadRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case sshReqTCPIPForward, sshReqCancelTCPIP, sshReqStreamForward, sshReqCancelStream:
			if !rc.inj.Destination.PortForwarding {
				rc.refuse(req.Type, rc.forwardingRefused("port forwarding"))
				_ = req.Reply(false, nil)
				continue
			}
			if req.Type == sshReqTCPIPForward || req.Type == sshReqStreamForward {
				// Marked before the server is asked: a connection to the
				// forward may arrive before its answer does.
				rc.forwards.Store(true)
			}
			ok, payload, err := rc.up.SendRequest(req.Type, req.WantReply, req.Payload)
			if err != nil {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(ok, payload)
		default:
			// keepalive@openssh.com and no-more-sessions@openssh.com among
			// them: answered here, never sent on.
			_ = req.Reply(false, nil)
		}
	}
}

// serverRequests answers the server's global requests, none of which reach
// the workload: keepalives are answered, and hostkeys-00@openssh.com, the
// server's keys, would mislead the workload's known_hosts.
func (rc *sshRelayConn) serverRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		_ = req.Reply(false, nil)
	}
}

// forwardingRefused is the refusal of forwarding a binding does not allow.
func (rc *sshRelayConn) forwardingRefused(what string) error {
	return fmt.Errorf("%w: %s to ssh://%s is not allowed by binding %s", ErrSSHForwarding, what,
		net.JoinHostPort(rc.host, strconv.Itoa(rc.port)), rc.inj.BindingID)
}

// takeChannel counts a channel against the connection's bound, or reports
// that it has as many open as it may.
func (rc *sshRelayConn) takeChannel() bool {
	if rc.open.Add(1) > maxSSHRelayChannels {
		rc.open.Add(-1)
		return false
	}
	return true
}

func (rc *sshRelayConn) releaseChannel() { rc.open.Add(-1) }

// workloadChannel opens a channel the workload asked for on the server, when
// the relay carries its kind.
func (rc *sshRelayConn) workloadChannel(nc ssh.NewChannel) {
	switch nc.ChannelType() {
	case sshChanSession:
	case sshChanDirectTCPIP, sshChanDirectStream:
		if !rc.inj.Destination.PortForwarding {
			err := rc.forwardingRefused("port forwarding")
			rc.refuse(nc.ChannelType(), err)
			_ = nc.Reject(ssh.Prohibited, relayMessage(err, rc.sess.scrubber()))
			return
		}
	default:
		err := fmt.Errorf("%w: the relay does not carry %q channels", ErrSSHForwarding, clipText(nc.ChannelType(), 64))
		rc.refuse("channel "+clipText(nc.ChannelType(), 64), err)
		_ = nc.Reject(ssh.UnknownChannelType, relayMessage(err, rc.sess.scrubber()))
		return
	}
	if !rc.takeChannel() {
		_ = nc.Reject(ssh.ResourceShortage, fmt.Sprintf("the relay carries at most %d channels per connection",
			maxSSHRelayChannels))
		return
	}
	rc.goSafe("a "+nc.ChannelType()+" channel", func() {
		defer rc.releaseChannel()
		if nc.ChannelType() == sshChanSession {
			rc.sessionChannel(nc)
			return
		}
		rc.note("forwarded " + nc.ChannelType())
		rc.joinChannel(nc, rc.up)
	})
}

// serverChannels carries back the server's channels the workload asked for:
// a remote forward's connections, X11, the workload's own agent.
func (rc *sshRelayConn) serverChannels(chans <-chan ssh.NewChannel) {
	for nc := range chans {
		var allowed bool
		switch nc.ChannelType() {
		case sshChanForwardedTCPIP, sshChanForwardedStream:
			allowed = rc.inj.Destination.PortForwarding && rc.forwards.Load()
		case sshChanX11:
			allowed = rc.inj.Destination.X11Forwarding && rc.x11.Load()
		case sshChanAgent:
			allowed = rc.inj.Destination.AgentForwarding && rc.agent.Load()
		}
		if !allowed {
			_ = nc.Reject(ssh.Prohibited, "the relay does not carry this channel")
			continue
		}
		if !rc.takeChannel() {
			_ = nc.Reject(ssh.ResourceShortage, "the relay carries no more channels on this connection")
			continue
		}
		rc.goSafe("a "+nc.ChannelType()+" channel", func() {
			defer rc.releaseChannel()
			rc.joinChannel(nc, rc.server)
		})
	}
}

// opener is a connection a channel can be opened on.
type opener interface {
	OpenChannel(name string, data []byte) (ssh.Channel, <-chan *ssh.Request, error)
}

// joinChannel opens nc's channel on the other side and carries data both ways
// until both directions end. Neither side's requests are carried: a forwarded
// connection has none worth sending on.
func (rc *sshRelayConn) joinChannel(nc ssh.NewChannel, other opener) {
	out, outReqs, err := other.OpenChannel(nc.ChannelType(), nc.ExtraData())
	if err != nil {
		reason, msg := ssh.ConnectionFailed, "the other side refused the channel"
		var oce *ssh.OpenChannelError
		if errors.As(err, &oce) {
			reason, msg = oce.Reason, clipText(oce.Message, 200)
		}
		_ = nc.Reject(reason, relayMessage(errors.New(msg), rc.sess.scrubber()))
		return
	}
	in, inReqs, err := nc.Accept()
	if err != nil {
		_ = out.Close()
		return
	}
	go ssh.DiscardRequests(outReqs)
	go ssh.DiscardRequests(inReqs)
	var wg sync.WaitGroup
	pipe := func(dst, src ssh.Channel) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		_ = dst.CloseWrite()
	}
	wg.Add(2)
	go pipe(out, in)
	go pipe(in, out)
	stopped := make(chan struct{})
	go func() {
		wg.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-rc.stop:
	}
	_ = in.Close()
	_ = out.Close()
}

// relayMessage is a refusal for a channel rejection or a stderr line: one line,
// scrubbed.
func relayMessage(err error, scrub *scrubber) string {
	msg := scrubErr(err, scrub).Error()
	return "cloop egress relay: " + clipText(trimPrefixes(msg), 300)
}

func trimPrefixes(msg string) string {
	for _, p := range []string{"egressbroker: ", "secretbroker: "} {
		for len(msg) >= len(p) && msg[:len(p)] == p {
			msg = msg[len(p):]
		}
	}
	return msg
}

// relaySession is one session channel: the workload's and the server's.
type relaySession struct {
	rc *sshRelayConn
	ch ssh.Channel
	up ssh.Channel
	// stdout and stderr carry the server's output to the workload; a refused
	// push silences them before the relay writes its refusal.
	stdout, stderr *muteWriter
	// refused: the relay answered the program itself, and the server's exit
	// status is not sent on.
	refused atomic.Bool
	// gateDone is closed once whatever the relay writes to the workload
	// itself is written: at once for a program the relay only carries.
	gateDone chan struct{}
	gateOnce sync.Once
	exitOnce sync.Once
	// pty records a terminal the server allocated for the channel, and env
	// the variables it was asked to set: a git service runs on a channel
	// with neither (gitRefusal).
	pty bool
	env []string
}

func (s *relaySession) finishGate() { s.gateOnce.Do(func() { close(s.gateDone) }) }

// sessionChannel carries one session channel.
func (rc *sshRelayConn) sessionChannel(nc ssh.NewChannel) {
	// Each session is presented anew, as each HTTP request is: a binding
	// ended since the login opens nothing more.
	if err := rc.stillBound(); err != nil {
		_ = nc.Reject(ssh.Prohibited, relayMessage(err, rc.sess.scrubber()))
		if !errors.Is(err, secretbroker.ErrBindingUnreadable) {
			// Unbound: the connection goes. A read that failed says nothing
			// about the binding, so only this session is refused.
			rc.end(err)
		}
		return
	}
	up, upReqs, err := rc.up.OpenChannel(sshChanSession, nc.ExtraData())
	if err != nil {
		reason, msg := ssh.ConnectionFailed, "the server refused the session"
		var oce *ssh.OpenChannelError
		if errors.As(err, &oce) {
			reason, msg = oce.Reason, clipText(oce.Message, 200)
		}
		_ = nc.Reject(reason, relayMessage(errors.New(msg), rc.sess.scrubber()))
		return
	}
	ch, chReqs, err := nc.Accept()
	if err != nil {
		_ = up.Close()
		return
	}
	s := &relaySession{rc: rc, ch: ch, up: up, stdout: &muteWriter{w: ch}, stderr: &muteWriter{w: ch.Stderr()},
		gateDone: make(chan struct{})}
	s.serve(chReqs, upReqs)
}

// serve carries the session's requests until the workload closes it.
func (s *relaySession) serve(chReqs, upReqs <-chan *ssh.Request) {
	defer s.up.Close()
	defer s.ch.Close()
	// The server's requests on the channel: its exit status and end of
	// output go to the workload once its output has, anything else is
	// answered here. Sent on as they came, an exit status could reach the
	// workload ahead of output that a spent quota or a cut connection then
	// lost, and truncated output would read as a clean exit.
	serverDone := make(chan struct{})
	var held []heldRequest
	go func() {
		defer close(serverDone)
		for req := range upReqs {
			switch req.Type {
			case sshReqExitStatus, sshReqExitSignal, sshReqEndOfWrite:
				if len(held) < 4 {
					held = append(held, heldRequest{kind: req.Type, payload: req.Payload})
				}
			default:
				_ = req.Reply(false, nil)
			}
		}
	}()
	started := false
	var copies sync.WaitGroup
	// A channel that starts no program is closed: until one starts, what the
	// workload sends on it waits in the hub's memory.
	idle := time.NewTimer(sshRelayProgramWait)
	defer idle.Stop()
	for {
		var req *ssh.Request
		var ok bool
		select {
		case req, ok = <-chReqs:
		case <-s.rc.stop:
			return
		case <-idle.C:
			if !started {
				return
			}
			continue
		}
		if !ok {
			return
		}
		switch req.Type {
		case "shell", "exec", "subsystem":
			if started {
				// One program per channel, as a server allows: a second
				// would let a push slip past the decision made for the first.
				_ = req.Reply(false, nil)
				continue
			}
			started = true
			if s.start(req, &copies) {
				go func() {
					// The workload's channel closes once the server's
					// output and anything the relay writes itself are
					// through, and then gets the server's exit status.
					copies.Wait()
					<-serverDone
					<-s.gateDone
					_ = s.ch.CloseWrite()
					if !s.refused.Load() {
						for _, h := range held {
							_, _ = s.ch.SendRequest(h.kind, false, h.payload)
						}
					}
					_ = s.ch.Close()
				}()
			}
		case sshReqX11:
			s.forwardingRequest(req, s.rc.inj.Destination.X11Forwarding, "X11 forwarding", &s.rc.x11)
		case sshReqAgent:
			s.forwardingRequest(req, s.rc.inj.Destination.AgentForwarding, "agent forwarding", &s.rc.agent)
		case "pty-req", "env":
			if started {
				// Asked once the program runs, a terminal or a variable
				// changes nothing a server should act on.
				_ = req.Reply(false, nil)
				continue
			}
			s.setup(req)
		case "window-change", "signal", "break":
			ok, err := s.up.SendRequest(req.Type, req.WantReply, req.Payload)
			_ = req.Reply(ok && err == nil, nil)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// setup carries a request that prepares a program: a terminal, which only a
// binding's commands allow, and an environment variable, which without them
// only git's and the locale's pass.
func (s *relaySession) setup(req *ssh.Request) {
	switch req.Type {
	case "pty-req":
		if !s.rc.inj.Destination.Commands {
			err := s.rc.commandsRefused("a terminal")
			s.rc.refuse(req.Type, err)
			_ = req.Reply(false, nil)
			return
		}
		// Recorded before the server answers: a terminal it allocates
		// without saying so is one all the same.
		s.pty = true
	case "env":
		name, ok := sshEnvName(req.Payload)
		if !ok || (!s.rc.inj.Destination.Commands && !gitEnv(name)) {
			_ = req.Reply(false, nil)
			return
		}
		if len(s.env) >= maxSSHEnv {
			_ = req.Reply(false, nil)
			return
		}
		s.env = append(s.env, name)
	}
	ok, err := s.up.SendRequest(req.Type, req.WantReply, req.Payload)
	_ = req.Reply(ok && err == nil, nil)
}

// heldRequest is a request of the server's held until its output is through.
type heldRequest struct {
	kind    string
	payload []byte
}

// forwardingRequest carries a request for X11 or agent forwarding when the
// binding allows it, and refuses it when not.
func (s *relaySession) forwardingRequest(req *ssh.Request, allowed bool, what string, asked *atomic.Bool) {
	if !allowed {
		s.rc.refuse(req.Type, s.rc.forwardingRefused(what))
		_ = req.Reply(false, nil)
		return
	}
	// Marked before the server is asked: it may open its first channel back
	// before its answer to the request reaches the relay.
	asked.Store(true)
	ok, err := s.up.SendRequest(req.Type, req.WantReply, req.Payload)
	_ = req.Reply(ok && err == nil, nil)
}

// start decides a program the workload asked for and, when the relay carries
// it, starts it on the server and joins the two channels. It reports whether
// the channel is carried on.
func (s *relaySession) start(req *ssh.Request, copies *sync.WaitGroup) bool {
	rc := s.rc
	var plan programPlan
	switch req.Type {
	case "shell":
		plan = programPlan{what: "shell"}
	case "exec":
		cmd, ok := sshString(req.Payload)
		if !ok {
			_ = req.Reply(false, nil)
			return false
		}
		plan = planExec(cmd)
	case "subsystem":
		name, ok := sshString(req.Payload)
		if !ok {
			_ = req.Reply(false, nil)
			return false
		}
		if name != sshSubsystemSFTP {
			plan = programPlan{what: "subsystem " + clipText(name, 40),
				refusal: fmt.Errorf("%w: the relay runs the sftp subsystem and no other, not %q", ErrSSHCommand,
					clipText(name, 40))}
		} else {
			plan = programPlan{what: "subsystem sftp"}
		}
	}
	// Anything but git's own services needs the binding's commands.
	if plan.refusal == nil && plan.git == nil && !rc.inj.Destination.Commands {
		plan.refusal = rc.commandsRefused(plan.what)
	}
	if plan.refusal != nil {
		// A program the relay does not run is refused before the server
		// hears of it, with the reason on the workload's stderr.
		rc.refuse(plan.what, plan.refusal)
		_, _ = io.WriteString(s.ch.Stderr(), relayMessage(plan.refusal, rc.sess.scrubber())+"\r\n")
		_ = req.Reply(false, nil)
		s.finishGate()
		_ = s.ch.Close()
		return false
	}
	if plan.git != nil {
		if why := s.gitRefusal(plan.git); why != nil {
			// The relay answers in git's own protocol, as a server that
			// refused would: the request is accepted, an ERR line written,
			// and the server never runs it.
			_ = req.Reply(true, nil)
			s.refused.Store(true)
			rc.refuse(plan.what, why)
			msg := relayMessage(why, rc.sess.scrubber())
			_ = writePktLine(s.ch, "ERR "+msg)
			_, _ = io.WriteString(s.ch.Stderr(), msg+"\r\n")
			s.exit(sshExitGitError)
			s.finishGate()
			_ = s.ch.CloseWrite()
			_ = s.ch.Close()
			return false
		}
	}
	ok, err := s.up.SendRequest(req.Type, true, req.Payload)
	ok = ok && err == nil
	_ = req.Reply(ok, nil)
	if !ok {
		s.finishGate()
		return false
	}
	rc.note(plan.what)
	if plan.git != nil && !plan.git.push() {
		rc.gitFetched(plan.git)
	}

	copies.Add(2)
	go func() {
		defer copies.Done()
		_, _ = io.Copy(s.stdout, s.up)
	}()
	go func() {
		defer copies.Done()
		_, _ = io.Copy(s.stderr, s.up.Stderr())
	}()
	// Extended data from a client has no meaning SSH defines: it is read and
	// dropped, so a window it fills is never left unread, and never reaches
	// the program.
	go func() { _, _ = io.Copy(io.Discard, s.ch.Stderr()) }()

	if plan.git != nil && plan.git.push() {
		rc.goSafe("a git push", func() { s.push(plan.git) })
		return true
	}
	s.finishGate()
	go func() {
		_, _ = io.Copy(s.up, s.ch)
		_ = s.up.CloseWrite()
	}()
	return true
}

// commandsRefused is the refusal of something only a binding's commands
// allow.
func (rc *sshRelayConn) commandsRefused(what string) error {
	return fmt.Errorf("%w: binding %s lets the relay run git's own services on ssh://%s and nothing else, not %s",
		ErrSSHCommand, rc.inj.BindingID, net.JoinHostPort(rc.host, strconv.Itoa(rc.port)), what)
}

// sshEnvName reads an env request's variable name.
func sshEnvName(payload []byte) (string, bool) {
	var env struct {
		Name, Value string
	}
	if err := ssh.Unmarshal(payload, &env); err != nil || env.Name == "" {
		return "", false
	}
	return env.Name, true
}

// gitEnv reports whether a variable is one a git service may run with: the
// protocol version git asks for, and the locale.
func gitEnv(name string) bool {
	return name == "GIT_PROTOCOL" || name == "LANG" || strings.HasPrefix(name, "LC_")
}

// exit sends the workload an exit status, once.
func (s *relaySession) exit(code uint32) {
	s.exitOnce.Do(func() {
		_, _ = s.ch.SendRequest(sshReqExitStatus, false, ssh.Marshal(struct{ Status uint32 }{code}))
	})
}

// muteWriter writes to w until it is muted, and then drops what it is given,
// reporting it written so the copy feeding it keeps the server's side read.
type muteWriter struct {
	mu    sync.Mutex
	w     io.Writer
	muted bool
}

func (m *muteWriter) Write(b []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.muted {
		return len(b), nil
	}
	return m.w.Write(b)
}

// mute stops further writes. A write in progress finishes first.
func (m *muteWriter) mute() {
	m.mu.Lock()
	m.muted = true
	m.mu.Unlock()
}

// sshString reads a request payload that is one SSH string: an exec's
// command, a subsystem's name.
func sshString(payload []byte) (string, bool) {
	if len(payload) < 4 {
		return "", false
	}
	n := binary.BigEndian.Uint32(payload)
	if uint64(n) != uint64(len(payload)-4) {
		return "", false
	}
	return string(payload[4:]), true
}

// writePktLine writes one pkt-line.
func writePktLine(w io.Writer, line string) error {
	if len(line)+5 > 65520 {
		line = line[:65520-5]
	}
	_, err := fmt.Fprintf(w, "%04x%s\n", len(line)+5, line)
	return err
}
