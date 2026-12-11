package egressbroker

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// TestSSHRelayLogsInWithAStoredKey: the workload logs in with nothing, the
// relay logs in to the server with the stored key, and the run never holds it.
func TestSSHRelayLogsInWithAStoredKey(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil)

	c := f.mustDial("git")
	out, _, code, err := run(t, c, "whoami", "")
	if err != nil || code != 0 || out != "git\n" {
		t.Fatalf("whoami = %q, %d, %v", out, code, err)
	}
	logins, execs, _, _ := srv.seen()
	if len(logins) != 1 || logins[0].Method != "publickey" || logins[0].Key != ssh.FingerprintSHA256(key.PublicKey()) {
		t.Fatalf("the server saw logins %+v, want one with the stored key", logins)
	}
	if len(execs) != 1 || execs[0] != "whoami" {
		t.Errorf("the server ran %q", execs)
	}

	// What the relay presented is recorded with the run, never handed to it.
	shown := f.presented()
	if len(shown) != 1 || shown[0].RunID != "run-20540" || !strings.Contains(strings.Join(shown[0].Values, "\n"), pemLine(keyPEM)) {
		t.Fatalf("OnPresent got %+v, want the stored key once", shown)
	}
	if strings.Contains(f.red.ProxyURL+f.red.SSHKnownHosts, pemLine(keyPEM)) {
		t.Fatal("the redemption carries the stored key")
	}
	_ = c.Close()

	evs := f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
		return relayRow(evs, secretbroker.ActionEgressClose, secretbroker.DecisionAllow) != nil
	})
	connect := relayRow(evs, secretbroker.ActionEgressConnect, secretbroker.DecisionAllow)
	if connect == nil || !strings.Contains(connect.Reason, "SSH relayed to ssh://"+f.target()) ||
		!strings.Contains(connect.Reason, ssh.FingerprintSHA256(srv.plainKey.PublicKey())) {
		t.Fatalf("the connection row = %+v", connect)
	}
	if use := relayRow(evs, secretbroker.ActionEgressCredentialUse, secretbroker.DecisionAllow); use == nil ||
		use.Host != sshTestHost || use.Port != srv.port {
		t.Fatalf("the credential's use row = %+v", use)
	}
	closed := relayRow(evs, secretbroker.ActionEgressClose, secretbroker.DecisionAllow)
	if !strings.Contains(closed.Reason, "ran exec whoami") || !strings.Contains(closed.Reason, "moved ") {
		t.Fatalf("the close row = %q", closed.Reason)
	}
	for _, ev := range evs {
		if strings.Contains(ev.Reason, pemLine(keyPEM)) {
			t.Fatalf("a row carries the key: %+v", ev)
		}
	}
	if f.red.Session.BytesUp() == 0 || f.red.Session.BytesDown() == 0 {
		t.Errorf("the session was charged %d up and %d down for the relayed connection",
			f.red.Session.BytesUp(), f.red.Session.BytesDown())
	}
}

// pemLine is a line of a PEM block's body, distinctive enough to find.
func pemLine(p string) string {
	lines := strings.Split(strings.TrimSpace(p), "\n")
	return lines[1]
}

func relayRow(evs []secretbroker.Event, action secretbroker.Action, decision secretbroker.Decision) *secretbroker.Event {
	for i := range evs {
		if evs[i].Action == action && evs[i].Decision == decision {
			return &evs[i]
		}
	}
	return nil
}

// TestSSHRelayLogsInWithAPassword: a password is offered as password
// authentication, and as the answer to a keyboard-interactive prompt for one.
func TestSSHRelayLogsInWithAPassword(t *testing.T) {
	pw := secretValue(t, "sshpw")
	for name, opt := range map[string]sshServerOption{
		"password":             withServerPassword("deploy", pw),
		"keyboard-interactive": withServerKeyboardInteractive("deploy", pw),
	} {
		t.Run(name, func(t *testing.T) {
			srv := newSSHTestServer(t, opt)
			f := newSSHFixture(t, srv, map[string]any{"scheme": "ssh_password", "ssh_password": map[string]any{
				"username": "deploy", "password": pw, "known_hosts": srv.knownHosts()}}, nil)
			out, _, code, err := run(t, f.mustDial("deploy"), "echo hello", "")
			if err != nil || code != 0 || out != "hello\n" {
				t.Fatalf("echo = %q, %d, %v", out, code, err)
			}
			logins, _, _, _ := srv.seen()
			if len(logins) != 1 || logins[0].Method != name {
				t.Fatalf("logins = %+v, want one by %s", logins, name)
			}
		})
	}
}

// TestSSHRelayLogsInWithACertificate: a user certificate is presented with its
// key, and the server accepts it on its CA.
func TestSSHRelayLogsInWithACertificate(t *testing.T) {
	userCA := newSigner(t)
	keyPEM, key := newKeyPEM(t)
	cert := &ssh.Certificate{Key: key.PublicKey(), CertType: ssh.UserCert, KeyId: "ci", ValidPrincipals: []string{"git"},
		ValidAfter: uint64(time.Now().Add(-time.Hour).Unix()), ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
	if err := cert.SignCert(rand.Reader, userCA); err != nil {
		t.Fatal(err)
	}
	srv := newSSHTestServer(t, withServerKey("git", nil, userCA.PublicKey()))
	f := newSSHFixture(t, srv, map[string]any{"scheme": "ssh_certificate", "ssh_certificate": map[string]any{
		"username": "git", "certificate": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
		"private_key": keyPEM, "known_hosts": srv.knownHosts()}}, nil)
	out, _, code, err := run(t, f.mustDial("git"), "whoami", "")
	if err != nil || code != 0 || out != "git\n" {
		t.Fatalf("whoami = %q, %d, %v", out, code, err)
	}
	logins, _, _, _ := srv.seen()
	if len(logins) != 1 || logins[0].Method != "certificate" {
		t.Fatalf("logins = %+v, want one by certificate", logins)
	}
}

// TestSSHRelayRefusesAServerWhoseKeyIsNotPinned: a server presenting another
// key than the pin names is never logged in to, and the workload is told why.
func TestSSHRelayRefusesAServerWhoseKeyIsNotPinned(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	other := newSigner(t)
	pin := knownhosts.Line([]string{knownhosts.Normalize(net.JoinHostPort(sshTestHost, strconv.Itoa(srv.port)))},
		other.PublicKey()) + "\n"
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, pin), nil)

	_, err := f.dial("git")
	if err == nil {
		t.Fatal("the relay logged in to a server whose key the pin does not name")
	}
	if !strings.Contains(err.Error(), "host key") || !strings.Contains(err.Error(), ssh.FingerprintSHA256(srv.plainKey.PublicKey())) {
		t.Fatalf("the workload was told %v, want the presented key named", err)
	}
	if logins, _, _, _ := srv.seen(); len(logins) != 0 {
		t.Fatalf("the server saw logins %+v", logins)
	}
	evs := f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
		return relayRow(evs, secretbroker.ActionEgressConnect, secretbroker.DecisionDeny) != nil
	})
	deny := relayRow(evs, secretbroker.ActionEgressConnect, secretbroker.DecisionDeny)
	if !strings.Contains(deny.Reason, "host key") {
		t.Fatalf("the refusal row = %q", deny.Reason)
	}
	if relayRow(evs, secretbroker.ActionEgressConnect, secretbroker.DecisionAllow) != nil {
		t.Fatal("a refused login wrote an allowed connection row")
	}
}

// TestSSHRelayChecksHostCertificates: a CA pin accepts a host certificate the
// CA signed for the host, and refuses one for another host, an expired one,
// and one from a CA the pin revokes.
func TestSSHRelayChecksHostCertificates(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	hostCA := newSigner(t)
	caLine := func(port int, extra string) string {
		pattern := knownhosts.Normalize(net.JoinHostPort(sshTestHost, strconv.Itoa(port)))
		return "@cert-authority " + pattern + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostCA.PublicKey()))) + "\n" + extra
	}
	cases := []struct {
		name       string
		principals []string
		validFor   time.Duration
		revoke     bool
		ok         bool
	}{
		{"signed for the host", []string{sshTestHost}, time.Hour, false, true},
		{"signed for another host", []string{"other.example.test"}, time.Hour, false, false},
		{"expired", []string{sshTestHost}, -time.Minute, false, false},
		{"from a revoked CA", []string{sshTestHost}, time.Hour, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil),
				withHostCertificate(hostCA, tc.principals, tc.validFor))
			extra := ""
			if tc.revoke {
				extra = "@revoked * " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostCA.PublicKey()))) + "\n"
			}
			f := newSSHFixture(t, srv, keyDoc("git", keyPEM, caLine(srv.port, extra)), nil)
			_, err := f.dial("git")
			if tc.ok && err != nil {
				t.Fatalf("a certificate the pin's CA signed was refused: %v", err)
			}
			if !tc.ok {
				if err == nil {
					t.Fatal("the relay logged in")
				}
				if logins, _, _, _ := srv.seen(); len(logins) != 0 {
					t.Fatalf("the server saw logins %+v", logins)
				}
			}
		})
	}
}

// TestSSHRelayLeavesWhatItDoesNotRelayAlone: a host no binding names, and a
// session not redeemed for the relay, get a plain tunnel — the server's own
// key, no credential — and a host the grant does not name gets no connection.
func TestSSHRelayLeavesWhatItDoesNotRelayAlone(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))

	tunnelled := func(t *testing.T, f *sshFixture, target string) {
		t.Helper()
		conn, err := DialThrough(context.Background(), f.red.ProxyURL, target)
		if err != nil {
			t.Fatalf("CONNECT %s: %v", target, err)
		}
		defer conn.Close()
		var got ssh.PublicKey
		_, _, _, err = ssh.NewClientConn(conn, target, &ssh.ClientConfig{User: "git",
			HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
				got = k
				return nil
			}, Timeout: 5 * time.Second})
		if err == nil {
			t.Fatal("the workload logged in with nothing")
		}
		if got == nil || ssh.FingerprintSHA256(got) != ssh.FingerprintSHA256(srv.plainKey.PublicKey()) {
			t.Fatalf("the workload saw host key %v, want the server's own", got)
		}
	}

	t.Run("no binding names the host", func(t *testing.T) {
		f := &sshFixture{injFixture: newInjFixture(t, newTestCA(t), []string{sshTestHost}, []int{srv.port}), srv: srv}
		f.mint("deploy-key", keyDoc("git", keyPEM, srv.knownHosts()))
		f.redeemSSH()
		if f.red.SSHKnownHosts != "" {
			t.Fatalf("a session with nothing to relay got known_hosts %q", f.red.SSHKnownHosts)
		}
		tunnelled(t, f, f.target())
	})
	t.Run("the session was not redeemed for the relay", func(t *testing.T) {
		f := &sshFixture{injFixture: newInjFixture(t, newTestCA(t), []string{sshTestHost}, []int{srv.port}), srv: srv}
		f.mint("deploy-key", keyDoc("git", keyPEM, srv.knownHosts()))
		f.bind("deploy-key", secretbroker.Destination{Scheme: "ssh", Host: sshTestHost, Port: srv.port})
		f.redeem(false)
		tunnelled(t, f, f.target())
	})
	t.Run("bound after the session was issued", func(t *testing.T) {
		f := &sshFixture{injFixture: newInjFixture(t, newTestCA(t), []string{sshTestHost}, []int{srv.port}), srv: srv}
		f.mint("other", keyDoc("git", keyPEM, "other.example.test "+
			strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srv.plainKey.PublicKey())))+"\n"))
		f.bind("other", secretbroker.Destination{Scheme: "ssh", Host: "other.example.test", Port: 22})
		f.redeemSSH()
		f.mint("deploy-key", keyDoc("git", keyPEM, srv.knownHosts()))
		f.bind("deploy-key", secretbroker.Destination{Scheme: "ssh", Host: sshTestHost, Port: srv.port})
		tunnelled(t, f, f.target())
	})
	t.Run("the grant does not open the port", func(t *testing.T) {
		f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil)
		_, err := DialThrough(context.Background(), f.red.ProxyURL, net.JoinHostPort(sshTestHost, "22"))
		if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "port_not_allowed") {
			t.Fatalf("CONNECT outside the grant = %v, want a 403", err)
		}
	})
	if logins, _, _, _ := srv.seen(); len(logins) != 0 {
		t.Fatalf("the server saw logins %+v", logins)
	}
}

// TestSSHRelayRefusesAnotherUser: the workload logs in as the user the
// credential is for or not at all, and is not told who that is.
func TestSSHRelayRefusesAnotherUser(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("deployer-7", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("deployer-7", keyPEM, srv.knownHosts()), nil)
	_, err := f.dial("root")
	if err == nil {
		t.Fatal("the relay logged in for another user")
	}
	if !strings.Contains(err.Error(), `"root"`) || strings.Contains(err.Error(), "deployer-7") {
		t.Fatalf("the workload was told %v; it names the user asked for and not the credential's", err)
	}
	if logins, _, _, _ := srv.seen(); len(logins) != 0 {
		t.Fatalf("the server saw logins %+v", logins)
	}
}

// TestSSHRelayRunsProgramsAndRefusesOthers: exec, a shell and the sftp
// subsystem are relayed with their output, stderr and exit status; another
// subsystem, git-lfs-authenticate and a disguised receive-pack are refused
// before the server hears of them.
func TestSSHRelayRunsProgramsAndRefusesOthers(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil)
	c := f.mustDial("git")

	if out, _, code, err := run(t, c, "cat", "through the relay"); err != nil || code != 0 || out != "through the relay" {
		t.Fatalf("cat = %q, %d, %v", out, code, err)
	}
	if _, errOut, code, err := run(t, c, "fail", ""); err != nil || code != 3 || errOut != "it failed\n" {
		t.Fatalf("fail = stderr %q, status %d, %v", errOut, code, err)
	}

	// A shell, with a pty and the environment.
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("pty: %v", err)
	}
	if err := sess.Setenv("LANG", "C.UTF-8"); err != nil {
		t.Fatalf("env: %v", err)
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	br := bufio.NewReader(stdout)
	if line, _ := br.ReadString('\n'); line != "shell-ready\n" {
		t.Fatalf("the shell said %q", line)
	}
	_, _ = io.WriteString(stdin, "typed\n")
	if line, _ := br.ReadString('\n'); line != "typed\n" {
		t.Fatalf("the shell echoed %q", line)
	}
	_ = stdin.Close()
	_ = sess.Wait()

	sftp, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := sftp.StdoutPipe()
	if err := sftp.RequestSubsystem("sftp"); err != nil {
		t.Fatalf("sftp: %v", err)
	}
	if got, _ := io.ReadAll(out); string(got) != "sftp-ok\n" {
		t.Fatalf("sftp answered %q", got)
	}

	for _, refused := range []struct{ kind, what string }{
		{"subsystem", "netconf"},
		{"exec", "git-lfs-authenticate 'org/repo.git' upload"},
		{"exec", "sh -c 'git-receive-pack org/repo.git'"},
		{"exec", "git-receive-pack 'org/repo.git'; true"},
	} {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var errOut strings.Builder
		s.Stderr = &errOut
		if refused.kind == "subsystem" {
			err = s.RequestSubsystem(refused.what)
		} else {
			err = s.Run(refused.what)
		}
		if err == nil {
			t.Fatalf("%s %q ran", refused.kind, refused.what)
		}
		_ = s.Close()
	}
	_, execs, requests, _ := srv.seen()
	for _, e := range execs {
		if strings.Contains(e, "lfs") || strings.Contains(e, "receive-pack") || strings.Contains(e, "netconf") {
			t.Fatalf("the server was asked to run %q", e)
		}
	}
	if !strings.Contains(strings.Join(requests, ","), "pty-req") || !strings.Contains(strings.Join(requests, ","), "env") {
		t.Errorf("the server saw requests %q, want pty-req and env carried", requests)
	}
}

// TestSSHRelayRefusesForwardingTheBindingDoesNotAllow: agent, X11 and port
// forwarding — local and remote — are refused, and the server never asked.
func TestSSHRelayRefusesForwardingTheBindingDoesNotAllow(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil)
	c := f.mustDial("git")

	if _, err := c.Dial("tcp", srv.echoAddr); err == nil {
		t.Fatal("a local forward was carried")
	}
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Fatal("a remote forward was carried")
	}
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := sess.SendRequest(sshReqAgent, true, nil); ok {
		t.Fatal("agent forwarding was carried")
	}
	if ok, _ := sess.SendRequest(sshReqX11, true, ssh.Marshal(struct {
		Single   bool
		Protocol string
		Cookie   string
		Screen   uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00", 0})); ok {
		t.Fatal("X11 forwarding was carried")
	}
	_ = sess.Close()
	_, _, requests, globals := srv.seen()
	for _, r := range append(requests, globals...) {
		if r == sshReqAgent || r == sshReqX11 || r == sshReqTCPIPForward {
			t.Fatalf("the server was asked for %s", r)
		}
	}
	_ = c.Close()
	evs := f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
		return relayRow(evs, secretbroker.ActionEgressClose, secretbroker.DecisionAllow) != nil
	})
	closed := relayRow(evs, secretbroker.ActionEgressClose, secretbroker.DecisionAllow)
	for _, want := range []string{sshReqAgent, sshReqX11, sshReqTCPIPForward, sshChanDirectTCPIP} {
		if !strings.Contains(closed.Reason, want) {
			t.Errorf("the close row %q does not count the refused %s", closed.Reason, want)
		}
	}
}

// TestSSHRelayCarriesForwardingTheBindingAllows: with each flag set, the
// workload's forwards reach the server, and the server's channels for them
// come back.
func TestSSHRelayCarriesForwardingTheBindingAllows(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), func(d *secretbroker.Destination) {
		d.AgentForwarding, d.X11Forwarding, d.PortForwarding = true, true, true
	})
	cc, err := DialThrough(context.Background(), f.red.ProxyURL, f.target())
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := knownhosts.New(f.knownHostsFile())
	conn, chans, reqs, err := ssh.NewClientConn(cc, f.target(), &ssh.ClientConfig{User: "git", HostKeyCallback: cb,
		HostKeyAlgorithms: []string{ssh.CertAlgoED25519v01}, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The server's channels for the workload: X11, the agent and a remote
	// forward's connection are answered here.
	serverChans := make(chan string, 4)
	client := ssh.NewClient(conn, closedChannels(), reqs)
	go func() {
		for nc := range chans {
			switch nc.ChannelType() {
			case sshChanX11, sshChanAgent:
				ch, r, err := nc.Accept()
				if err != nil {
					continue
				}
				go ssh.DiscardRequests(r)
				b, _ := io.ReadAll(ch)
				serverChans <- string(b)
			case sshChanForwardedTCPIP:
				ch, r, err := nc.Accept()
				if err != nil {
					continue
				}
				go ssh.DiscardRequests(r)
				_, _ = io.WriteString(ch, "from-the-forward")
				_ = ch.Close()
			default:
				_ = nc.Reject(ssh.UnknownChannelType, "no")
			}
		}
	}()
	// Local forward: through the server to its echo service.
	lc, err := client.Dial("tcp", srv.echoAddr)
	if err != nil {
		t.Fatalf("local forward: %v", err)
	}
	_, _ = io.WriteString(lc, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(lc, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("the forward echoed %q, %v", buf, err)
	}
	_ = lc.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := sess.SendRequest(sshReqAgent, true, nil); !ok || err != nil {
		t.Fatalf("agent forwarding refused: %v", err)
	}
	if ok, err := sess.SendRequest(sshReqX11, true, ssh.Marshal(struct {
		Single   bool
		Protocol string
		Cookie   string
		Screen   uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00", 0})); !ok || err != nil {
		t.Fatalf("X11 forwarding refused: %v", err)
	}
	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case s := <-serverChans:
			got[s] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("the server's channels that came back: %v", got)
		}
	}
	if !got["x11-hello"] || !got["agent-hello"] {
		t.Fatalf("the server's channels that came back: %v", got)
	}
	_ = sess.Close()

	// Remote forward: the server listens, and a connection to it comes back
	// to the workload.
	ok, payload, err := conn.SendRequest(sshReqTCPIPForward, true, ssh.Marshal(struct {
		Addr string
		Port uint32
	}{"127.0.0.1", 0}))
	if !ok || err != nil {
		t.Fatalf("remote forward refused: %v", err)
	}
	var bound struct{ Port uint32 }
	if err := ssh.Unmarshal(payload, &bound); err != nil || bound.Port == 0 {
		t.Fatalf("the remote forward's port: %+v, %v", bound, err)
	}
	rc, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(bound.Port))))
	if err != nil {
		t.Fatal(err)
	}
	_ = rc.SetDeadline(time.Now().Add(5 * time.Second))
	if b, _ := io.ReadAll(rc); string(b) != "from-the-forward" {
		t.Fatalf("the remote forward carried %q", b)
	}
	_ = rc.Close()
}

// closedChannels is a channel of new channels that is already closed, for an
// ssh.Client whose channels a test answers itself.
func closedChannels() chan ssh.NewChannel {
	c := make(chan ssh.NewChannel)
	close(c)
	return c
}

// TestSSHRelayDropsTheServersHostKeys: OpenSSH tells a client the server's
// real host keys after login (hostkeys-00@openssh.com); the relay keeps them
// from a workload that trusts its CA for the host.
func TestSSHRelayDropsTheServersHostKeys(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil)
	cc, err := DialThrough(context.Background(), f.red.ProxyURL, f.target())
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := knownhosts.New(f.knownHostsFile())
	conn, chans, reqs, err := ssh.NewClientConn(cc, f.target(), &ssh.ClientConfig{User: "git", HostKeyCallback: cb,
		HostKeyAlgorithms: []string{ssh.CertAlgoED25519v01}, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	empty := make(chan *ssh.Request)
	close(empty)
	// Run something, so the server's request has been sent and answered.
	client := ssh.NewClient(conn, chans, empty)
	if out, _, _, err := run(t, client, "echo done", ""); err != nil || out != "done\n" {
		t.Fatalf("echo = %q, %v", out, err)
	}
	select {
	case req := <-reqs:
		if req != nil {
			t.Fatalf("the workload was sent the server's %s", req.Type)
		}
	case <-time.After(200 * time.Millisecond):
	}
}

// TestSSHRelayClosesWhenTheGrantIsRevoked: revoking the egress grant ends the
// session, and with it the relayed connection, mid-session.
func TestSSHRelayClosesWhenTheGrantIsRevoked(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil)
	c := f.mustDial("git")
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start("cat"); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(stdin, "before\n")
	br := bufio.NewReader(stdout)
	if line, _ := br.ReadString('\n'); line != "before\n" {
		t.Fatalf("cat said %q", line)
	}

	if err := f.broker.Revoke(context.Background(), f.red.Session.GrantID, "test"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the relayed connection outlived the revocation")
	}
	evs := f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
		for _, ev := range evs {
			if ev.Action == secretbroker.ActionEgressClose && ev.Host == sshTestHost {
				return true
			}
		}
		return false
	})
	for _, ev := range evs {
		if ev.Action == secretbroker.ActionEgressClose && ev.Host == sshTestHost {
			if ev.Decision != secretbroker.DecisionDeny || !strings.Contains(ev.Reason, "closed") {
				t.Fatalf("the close row = %+v", ev)
			}
		}
	}
}

// TestSSHRelayClosesWhenTheBindingEnds: a binding unbound mid-connection
// opens no further session at once, and ends the connection at the next check.
func TestSSHRelayClosesWhenTheBindingEnds(t *testing.T) {
	old := sshRelayRecheckEvery
	sshRelayRecheckEvery = 100 * time.Millisecond
	t.Cleanup(func() { sshRelayRecheckEvery = old })

	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil)
	c := f.mustDial("git")
	if out, _, _, err := run(t, c, "echo one", ""); err != nil || out != "one\n" {
		t.Fatalf("echo = %q, %v", out, err)
	}
	bindings, err := f.sb.ListBindings(secretbroker.BindingFilter{ProjectID: injProject, StandingOnly: true})
	if err != nil || len(bindings) != 1 {
		t.Fatalf("bindings = %v, %v", bindings, err)
	}
	if _, err := f.sb.Unbind(context.Background(), secretbroker.UnbindRequest{BindingID: bindings[0].ID, Actor: "test",
		Viewer: secretbroker.PrivilegedViewer("test")}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the relayed connection outlived its binding")
	}
	// The check opens nothing, so the binding's end is written where the
	// connection's is: its close row says why it was cut.
	evs := f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
		return relayRow(evs, secretbroker.ActionEgressClose, secretbroker.DecisionDeny) != nil
	})
	if r := relayRow(evs, secretbroker.ActionEgressClose, secretbroker.DecisionDeny); !strings.Contains(r.Reason, "was unbound") ||
		!strings.Contains(r.Reason, "the relayed connection was closed") {
		t.Fatalf("the close row = %q", r.Reason)
	}
}

// TestSSHRelayEndsAtTheQuota: what the connection moves is charged to the
// session, and a spent quota ends it.
func TestSSHRelayEndsAtTheQuota(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil,
		withGrant(func(g *Grant) { g.MaxBytesDown = 64 << 10 }))
	c := f.mustDial("git")
	big := strings.Repeat("x", 256<<10)
	_, _, _, err := run(t, c, "cat", big)
	if err == nil {
		t.Fatal("256 KiB came back over a 64 KiB quota")
	}
	evs := f.audit.waitFor(t, 5*time.Second, func(evs []secretbroker.Event) bool {
		for _, ev := range evs {
			if ev.Action == secretbroker.ActionEgressClose && strings.Contains(ev.Reason, "quota") {
				return true
			}
		}
		return false
	})
	_ = evs
}

// TestSSHRelayDerivesTheSameCAAfterARestore: the relay CA comes from the
// session's token, so the process restoring a session relays to the hosts
// its record names with the CA the workload already trusts.
func TestSSHRelayDerivesTheSameCAAfterARestore(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil)
	rec := f.red.Session.record(f.red.Session.tokenHash)
	if len(rec.SSHHosts) != 1 || rec.SSHHosts[0] != "["+sshTestHost+"]:"+strconv.Itoa(srv.port) {
		t.Fatalf("the record names relayed hosts %q", rec.SSHHosts)
	}
	// The hub process holding it goes away; another restores it.
	f.broker.SuspendSession(f.red.Session.ID, "test restart")
	restored, err := f.broker.RestoreSession(context.Background(), RestoreRequest{Record: rec, From: "test"})
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !restored.RelaysSSH() || !restored.relaysSSHTo(sshTestHost, srv.port) {
		t.Fatal("the restored session relays no SSH")
	}
	if out, _, _, err := run(t, f.mustDial("git"), "whoami", ""); err != nil || out != "git\n" {
		t.Fatalf("after the restore, whoami = %q, %v", out, err)
	}
}

// TestSSHRelayKnownHostsNameOnlyTheBoundHosts: the line a workload trusts the
// relay CA with names the SSH-bound hosts, port 22 bare and others bracketed,
// and the CA derived from the session.
func TestSSHRelayKnownHostsNameOnlyTheBoundHosts(t *testing.T) {
	f := &sshFixture{injFixture: newInjFixture(t, newTestCA(t), []string{"a.example.test", "b.example.test"}, []int{22, 2222})}
	pin := "a.example.test,[b.example.test]:2222 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newSigner(t).PublicKey()))) + "\n"
	keyPEM, _ := newKeyPEM(t)
	f.mint("k", keyDoc("git", keyPEM, pin))
	f.bind("k", secretbroker.Destination{Scheme: "ssh", Host: "a.example.test"},
		secretbroker.Destination{Scheme: "ssh", Host: "b.example.test", Port: 2222})
	f.mint("api", bearerDoc(secretValue(t, "tok")))
	f.bind("api", secretbroker.Destination{Scheme: "https", Host: "a.example.test"})
	f.redeemSSH()
	ca, err := sshRelayCA(f.red.Session.ID, f.red.Token)
	if err != nil {
		t.Fatal(err)
	}
	want := "@cert-authority [b.example.test]:2222,a.example.test " +
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey()))) + " cloop-egress-relay:" + f.red.Session.ID + "\n"
	if f.red.SSHKnownHosts != want {
		t.Fatalf("known_hosts = %q\nwant         %q", f.red.SSHKnownHosts, want)
	}
	cfg := f.red.SSHConfig("/run/cloop/known_hosts", "cloop egress connect")
	for _, line := range []string{"Host b.example.test a.example.test", "ProxyCommand cloop egress connect %r@%h:%p",
		"UserKnownHostsFile /run/cloop/known_hosts", "StrictHostKeyChecking yes"} {
		if !strings.Contains(cfg, line) {
			t.Errorf("the ssh config lacks %q:\n%s", line, cfg)
		}
	}
	// Another session's CA is another key.
	other, _ := sshRelayCA("sess_other", f.red.Token)
	if strings.Contains(f.red.SSHKnownHosts, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other.PublicKey())))) {
		t.Fatal("two sessions derived one CA")
	}
}

// TestDialThroughReportsTheProxysRefusal: the ProxyCommand says why the proxy
// refused, with its verdict.
func TestDialThroughReportsTheProxysRefusal(t *testing.T) {
	f := newInjFixture(t, newTestCA(t), []string{"allowed.example.test"}, []int{22})
	f.redeem(false)
	_, err := DialThrough(context.Background(), f.red.ProxyURL, "allowed.example.test:23")
	if err == nil || !strings.Contains(err.Error(), "port_not_allowed") {
		t.Fatalf("DialThrough = %v, want the verdict", err)
	}
	bad := strings.Replace(f.red.ProxyURL, f.red.Token, strings.Repeat("0", len(f.red.Token)), 1)
	if _, err := DialThrough(context.Background(), bad, "allowed.example.test:22"); err == nil ||
		!strings.Contains(err.Error(), strconv.Itoa(http.StatusProxyAuthRequired)) {
		t.Fatalf("DialThrough with a wrong token = %v", err)
	}
}

// TestParseConnectDestination reads what a ProxyCommand passes.
func TestParseConnectDestination(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"github.com", "22"}, "github.com:22"},
		{[]string{"git@github.com:22"}, "github.com:22"},
		{[]string{"git@github.com"}, "github.com:22"},
		{[]string{"deploy@host.example:2222"}, "host.example:2222"},
		{[]string{"git@[2001:db8::1]:2222"}, "[2001:db8::1]:2222"},
		{[]string{"git@2001:db8::1:2222"}, "[2001:db8::1]:2222"},
		{[]string{"2001:db8::1", "22"}, "[2001:db8::1]:22"},
	} {
		got, err := ParseConnectDestination(tc.args)
		if err != nil || got != tc.want {
			t.Errorf("ParseConnectDestination(%q) = %q, %v; want %q", tc.args, got, err, tc.want)
		}
	}
	for _, bad := range [][]string{{}, {"a", "b", "c"}, {"host", "99999"}, {"host:x"}, {"bad host", "22"}} {
		if got, err := ParseConnectDestination(bad); err == nil {
			t.Errorf("ParseConnectDestination(%q) = %q, want an error", bad, got)
		}
	}
}

// TestParseGitCommand reads a git exec as git writes it, and nothing a shell
// would read as more.
func TestParseGitCommand(t *testing.T) {
	for cmd, want := range map[string]gitCommand{
		"git-receive-pack '/org/repo.git'":                {gitReceivePack, "/org/repo.git"},
		"git-upload-pack 'org/repo.git'":                  {gitUploadPack, "org/repo.git"},
		"git receive-pack 'org/repo.git'":                 {gitReceivePack, "org/repo.git"},
		"/usr/lib/git-core/git-receive-pack org/repo.git": {gitReceivePack, "org/repo.git"},
		`git-receive-pack "org/repo.git"`:                 {gitReceivePack, "org/repo.git"},
		`git-upload-archive 'it'\''s.git'`:                {gitUploadArchive, "it's.git"},
		`git-receive-pack 'wow'\!'.git'`:                  {gitReceivePack, "wow!.git"},
	} {
		got, ok := parseGitCommand(cmd)
		if !ok || got != want {
			t.Errorf("parseGitCommand(%q) = %+v, %v; want %+v", cmd, got, ok, want)
		}
	}
	for _, cmd := range []string{
		"git-receive-pack 'a' 'b'", "git-receive-pack a; rm -rf /", "git-receive-pack $(x)", "sh -c 'git-receive-pack a'",
		"git-receive-pack `x`", "git-receive-pack 'unterminated", `git-receive-pack "$HOME"`, "git-receive-pack a|b",
		"git-receive-pack", "git status", "git-receive-pack\na",
	} {
		if got, ok := parseGitCommand(cmd); ok {
			t.Errorf("parseGitCommand(%q) = %+v, want it refused", cmd, got)
		}
	}
	if p := planExec("GIT-RECEIVE-PACK x"); p.refusal == nil {
		t.Error("a command naming receive-pack in another spelling is not refused")
	}
	if p := planExec("ls -la"); p.refusal != nil || p.what != "exec ls" {
		t.Errorf("planExec(ls -la) = %+v", p)
	}
}

// TestSSHRelayHostCertificate: the relay's host certificate names the host
// alone, comes from the session's CA, and is a host certificate.
func TestSSHRelayHostCertificate(t *testing.T) {
	ca, err := sshRelayCA("sess_x", "tok")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sshRelayHostSigner(ca, sshTestHost, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := signer.PublicKey().(*ssh.Certificate)
	if !ok {
		t.Fatalf("the host key is %T", signer.PublicKey())
	}
	checker := ssh.CertChecker{}
	if cert.CertType != ssh.HostCert || len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != sshTestHost {
		t.Fatalf("certificate = %+v", cert)
	}
	if err := checker.CheckCert(sshTestHost, cert); err != nil {
		t.Fatalf("CheckCert: %v", err)
	}
	if string(cert.SignatureKey.Marshal()) != string(ca.PublicKey().Marshal()) {
		t.Fatal("the certificate is not signed by the session's CA")
	}
	if _, err := sshRelayCA("", "tok"); err == nil {
		t.Fatal("a CA was derived without a session")
	}
}

// TestSSHRelayRunsGitAloneWithoutCommands: a binding that does not allow
// commands is a forge's: git's own services pass, and a shell, any other
// command — a forge's own, such as minting a token — sftp, a terminal and an
// environment beyond git's are refused before the server hears of them.
func TestSSHRelayRunsGitAloneWithoutCommands(t *testing.T) {
	requireGit(t)
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	srv.bareRepo(t, "app.git")
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), func(d *secretbroker.Destination) {
		d.Commands = false
	})
	c := f.mustDial("git")

	// git's own service runs: the server's advertisement comes back.
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Setenv("GIT_PROTOCOL", "version=0"); err != nil {
		t.Fatalf("GIT_PROTOCOL: %v", err)
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start("git-upload-pack 'app.git'"); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(stdout, head); err != nil {
		t.Fatalf("the advertisement: %v", err)
	}
	_, _ = io.WriteString(stdin, "0000")
	_ = stdin.Close()
	_ = sess.Wait()

	for _, cmd := range []string{"whoami", "personal_access_token ci api 1", "2fa_recovery_codes"} {
		if _, _, code, err := run(t, c, cmd, ""); err == nil && code == 0 {
			t.Errorf("%q ran", cmd)
		}
	}
	shell, _ := c.NewSession()
	if err := shell.Shell(); err == nil {
		t.Error("a shell ran")
	}
	sftp, _ := c.NewSession()
	if err := sftp.RequestSubsystem("sftp"); err == nil {
		t.Error("sftp ran")
	}
	pty, _ := c.NewSession()
	if err := pty.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Error("a terminal was allocated")
	}
	env, _ := c.NewSession()
	if err := env.Setenv("GIT_CONFIG_PARAMETERS", "'core.hooksPath=/tmp'"); err == nil {
		t.Error("GIT_CONFIG_PARAMETERS was passed on")
	}
	_, execs, requests, _ := srv.seen()
	if len(execs) != 1 || execs[0] != "git-upload-pack 'app.git'" {
		t.Fatalf("the server ran %q", execs)
	}
	for _, r := range requests {
		if r == "pty-req" || r == "shell" || r == "subsystem" {
			t.Fatalf("the server was asked for %s", r)
		}
	}
}

// TestSSHRelayRefusesGitOnATerminal: a terminal's line editing would hand the
// server another command section than the relay decided, so a git service on
// a channel with one — or with an environment beyond git's — is refused in
// git's own protocol, and the server never runs it.
func TestSSHRelayRefusesGitOnATerminal(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil)
	c := f.mustDial("git")
	for name, prepare := range map[string]func(*ssh.Session) error{
		"a terminal": func(s *ssh.Session) error { return s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}) },
		"a git variable": func(s *ssh.Session) error {
			return s.Setenv("GIT_CONFIG_PARAMETERS", "'receive.denyDeletes=false'")
		},
	} {
		sess, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := prepare(sess); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var out, errOut strings.Builder
		sess.Stdout, sess.Stderr = &out, &errOut
		err = sess.Run("git-receive-pack 'app.git'")
		if err == nil || !strings.Contains(out.String(), "ERR ") || !strings.Contains(errOut.String(), "cloop egress relay") {
			t.Fatalf("%s: %v, stdout %q, stderr %q", name, err, out.String(), errOut.String())
		}
	}
	_, execs, _, _ := srv.seen()
	if len(execs) != 0 {
		t.Fatalf("the server ran %q", execs)
	}
}

// checkingInjector counts the credentials opened, and answers the cheap
// binding check through the secret broker.
type checkingInjector struct {
	sb     *secretbroker.Broker
	mu     sync.Mutex
	opened int
	checks int
}

func (c *checkingInjector) InjectionDestinations(ctx context.Context, project string) ([]secretbroker.Destination, error) {
	return c.sb.InjectionDestinations(ctx, project)
}

func (c *checkingInjector) ProxyCredential(ctx context.Context, req secretbroker.InjectionRequest) (*secretbroker.Injection, error) {
	c.mu.Lock()
	c.opened++
	c.mu.Unlock()
	return c.sb.ProxyCredential(ctx, req)
}

func (c *checkingInjector) InjectionStands(ctx context.Context, project, binding string) error {
	c.mu.Lock()
	c.checks++
	c.mu.Unlock()
	return c.sb.InjectionStands(ctx, project, binding)
}

// TestSSHRelayOpensTheCredentialOncePerLogin: sessions opened in a burst ask
// whether the binding stands without opening the credential, and at most once
// a second, so a workload cannot make the hub open — and for an encrypted
// key, derive — the stored key at will.
func TestSSHRelayOpensTheCredentialOncePerLogin(t *testing.T) {
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	counter := &checkingInjector{}
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil,
		withInjector(func(inj Injector) Injector {
			counter.sb = inj.(*secretbroker.Broker)
			return counter
		}))
	c := f.mustDial("git")
	for i := 0; i < 6; i++ {
		if out, _, _, err := run(t, c, "echo x", ""); err != nil || out != "x\n" {
			t.Fatalf("echo = %q, %v", out, err)
		}
	}
	counter.mu.Lock()
	opened, checks := counter.opened, counter.checks
	counter.mu.Unlock()
	if opened != 1 {
		t.Errorf("the credential was opened %d times for one login", opened)
	}
	if checks > 2 {
		t.Errorf("the binding was checked %d times within a second", checks)
	}
}

// TestSSHRelayLoginsWaitForASlot: a session's logins, and the proxy's, take a
// slot each, and one that cannot get one in time is refused.
func TestSSHRelayLoginsWaitForASlot(t *testing.T) {
	f := newInjFixture(t, newTestCA(t), []string{"h.example.test"}, []int{22})
	f.redeem(false)
	var releases []func()
	for i := 0; i < maxSSHLoginsPerSession; i++ {
		rel, err := f.proxy.takeSSHLogin(context.Background(), f.red.Session)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, rel)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := f.proxy.takeSSHLogin(ctx, f.red.Session); !errors.Is(err, ErrProxyBusy) {
		t.Fatalf("a login past the session's slots = %v", err)
	}
	releases[0]()
	rel, err := f.proxy.takeSSHLogin(context.Background(), f.red.Session)
	if err != nil {
		t.Fatal(err)
	}
	rel()
	releases[1]()
}

// TestSSHRelayClosesASessionThatStartsNothing: a session channel that starts
// no program is closed, so what the workload sends on it is not held.
func TestSSHRelayClosesASessionThatStartsNothing(t *testing.T) {
	old := sshRelayProgramWait
	sshRelayProgramWait = 100 * time.Millisecond
	t.Cleanup(func() { sshRelayProgramWait = old })
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), nil)
	c := f.mustDial("git")
	ch, reqs, err := c.OpenChannel(sshChanSession, nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, ch)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("an idle session channel stayed open")
	}
}

// TestRelaySummaryIsBounded: the kinds a close row lists are the workload's to
// choose, so past a bound they are counted together.
func TestRelaySummaryIsBounded(t *testing.T) {
	m := map[string]int{}
	for i := 0; i < 10*maxRelaySummaryKeys; i++ {
		tally(m, "channel kind-"+strconv.Itoa(i))
	}
	if len(m) != maxRelaySummaryKeys+1 || m["other"] != 9*maxRelaySummaryKeys {
		t.Fatalf("%d kinds, %d other", len(m), m["other"])
	}
}

// TestPlanExecRefusesDisguisedGitCommands: a command that a shell or a forge's
// command parser would run as receive-pack or git-lfs, spelled with quotes,
// backslashes or expansions, is refused like the plain spelling.
func TestPlanExecRefusesDisguisedGitCommands(t *testing.T) {
	for _, cmd := range []string{
		`git-receiv\e-pack 'group/project.git'`,
		`git-rec''eive-pack 'group/project.git';`,
		`git-rec""eive-pack 'org/repo' x`,
		`git-rece$()ive-pack org/repo`,
		`git-lfs-authentica\te 'g/p.git' upload`,
		`git lfs-tran'sfer' g/p.git upload`,
		"git-receive-pack '" + strings.Repeat("r", maxGitRepoLen+1) + "'",
	} {
		if p := planExec(cmd); p.refusal == nil || p.git != nil {
			t.Errorf("planExec(%q) = %+v, want a refusal", clipText(cmd, 60), p)
		}
	}
	if _, ok := parseGitCommand("git-upload-pack 'org/repo\x01.git'"); ok {
		t.Error("a repository with a control character was read as git's")
	}
}
