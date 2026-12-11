package egressbroker

// The fixture the SSH relay tests share (Task 20540): an in-process SSH server
// that logs in with a password, a public key or a user certificate, presents a
// host key or a host certificate, and runs a handful of programs — real git
// among them — and a proxy whose session relays SSH to it.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// sshTestHost is the name the tests reach the in-process server by.
const sshTestHost = "git.example.test"

// sshLogin is one login the server accepted.
type sshLogin struct {
	User   string
	Method string
	// Key is the public key's or certificate's SHA256 fingerprint.
	Key string
}

// sshTestServer is an in-process SSH server.
type sshTestServer struct {
	t        *testing.T
	ln       net.Listener
	port     int
	hostKey  ssh.Signer // what it presents: a key, or a certificate signer
	plainKey ssh.Signer // its host key itself
	cfg      *ssh.ServerConfig
	// repos is where git's bare repositories live.
	repos string

	mu       sync.Mutex
	logins   []sshLogin
	execs    []string
	requests []string
	globals  []string
	conns    []net.Conn
	// echoAddr is a local echo server a direct-tcpip channel may reach.
	echoAddr string
	// forwardLn is the listener a tcpip-forward opened.
	forwardLn net.Listener
}

type sshServerOption func(*sshTestServer)

// withServerPassword lets user log in with password.
func withServerPassword(user, password string) sshServerOption {
	return func(s *sshTestServer) {
		s.cfg.PasswordCallback = func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if c.User() == user && string(pw) == password {
				s.recordLogin(sshLogin{User: c.User(), Method: "password"})
				return nil, nil
			}
			return nil, errors.New("wrong password")
		}
	}
}

// withServerKeyboardInteractive lets user log in by answering one password
// prompt.
func withServerKeyboardInteractive(user, password string) sshServerOption {
	return func(s *sshTestServer) {
		s.cfg.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, chal ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := chal("", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if c.User() == user && len(answers) == 1 && answers[0] == password {
				s.recordLogin(sshLogin{User: c.User(), Method: "keyboard-interactive"})
				return nil, nil
			}
			return nil, errors.New("wrong answer")
		}
	}
}

// withServerKey lets user log in with key, or with a certificate userCA
// signed for user when userCA is set.
func withServerKey(user string, key ssh.PublicKey, userCA ssh.PublicKey) sshServerOption {
	return func(s *sshTestServer) {
		checker := &ssh.CertChecker{
			IsUserAuthority: func(auth ssh.PublicKey) bool {
				return userCA != nil && bytes.Equal(auth.Marshal(), userCA.Marshal())
			},
			UserKeyFallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
				if key != nil && c.User() == user && bytes.Equal(k.Marshal(), key.Marshal()) {
					return nil, nil
				}
				return nil, errors.New("unknown key")
			},
		}
		s.cfg.PublicKeyCallback = func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			perms, err := checker.Authenticate(c, k)
			if err != nil {
				return nil, err
			}
			method := "publickey"
			if _, ok := k.(*ssh.Certificate); ok {
				method = "certificate"
			}
			s.recordLogin(sshLogin{User: c.User(), Method: method, Key: ssh.FingerprintSHA256(k)})
			return perms, nil
		}
	}
}

// withHostCertificate makes the server present a host certificate hostCA
// signed for principals.
func withHostCertificate(hostCA ssh.Signer, principals []string, validFor time.Duration) sshServerOption {
	return func(s *sshTestServer) {
		cert := &ssh.Certificate{Key: s.plainKey.PublicKey(), CertType: ssh.HostCert, KeyId: "test host",
			ValidPrincipals: principals, ValidAfter: uint64(time.Now().Add(-time.Hour).Unix()),
			ValidBefore: uint64(time.Now().Add(validFor).Unix())}
		if err := cert.SignCert(rand.Reader, hostCA); err != nil {
			s.t.Fatal(err)
		}
		cs, err := ssh.NewCertSigner(cert, s.plainKey)
		if err != nil {
			s.t.Fatal(err)
		}
		s.hostKey = cs
	}
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// signerPEM is a signer's private key as OpenSSH writes it.
func newKeyPEM(t *testing.T) (string, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), s
}

// newSSHTestServer starts a server on loopback.
func newSSHTestServer(t *testing.T, opts ...sshServerOption) *sshTestServer {
	t.Helper()
	s := &sshTestServer{t: t, cfg: &ssh.ServerConfig{}, repos: t.TempDir()}
	s.plainKey = newSigner(t)
	s.hostKey = s.plainKey
	for _, o := range opts {
		o(s)
	}
	s.cfg.AddHostKey(s.hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	s.port = ln.Addr().(*net.TCPAddr).Port
	s.echoAddr = startEchoServer(t)
	go s.accept()
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		for _, c := range s.conns {
			_ = c.Close()
		}
		if s.forwardLn != nil {
			_ = s.forwardLn.Close()
		}
		s.mu.Unlock()
	})
	return s
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func (s *sshTestServer) recordLogin(l sshLogin) {
	s.mu.Lock()
	s.logins = append(s.logins, l)
	s.mu.Unlock()
}

func (s *sshTestServer) record(list *[]string, v string) {
	s.mu.Lock()
	*list = append(*list, v)
	s.mu.Unlock()
}

func (s *sshTestServer) seen() (logins []sshLogin, execs, requests, globals []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sshLogin(nil), s.logins...), append([]string(nil), s.execs...),
		append([]string(nil), s.requests...), append([]string(nil), s.globals...)
}

// knownHosts is the pin for the server's plain host key.
func (s *sshTestServer) knownHosts() string {
	return knownhosts.Line([]string{knownhosts.Normalize(net.JoinHostPort(sshTestHost, strconv.Itoa(s.port)))},
		s.plainKey.PublicKey()) + "\n"
}

func (s *sshTestServer) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		go s.serve(c)
	}
}

func (s *sshTestServer) serve(c net.Conn) {
	sc, chans, reqs, err := ssh.NewServerConn(c, s.cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	defer sc.Close()
	// What OpenSSH sends after a login, which the relay must not pass on.
	go func() { _, _, _ = sc.SendRequest("hostkeys-00@openssh.com", false, nil) }()
	go func() {
		for req := range reqs {
			s.record(&s.globals, req.Type)
			switch req.Type {
			case sshReqTCPIPForward:
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					_ = req.Reply(false, nil)
					continue
				}
				s.mu.Lock()
				s.forwardLn = ln
				s.mu.Unlock()
				port := uint32(ln.Addr().(*net.TCPAddr).Port)
				_ = req.Reply(true, ssh.Marshal(struct{ Port uint32 }{port}))
				go func() {
					for {
						fc, err := ln.Accept()
						if err != nil {
							return
						}
						payload := ssh.Marshal(struct {
							Addr       string
							Port       uint32
							OriginAddr string
							OriginPort uint32
						}{"127.0.0.1", port, "127.0.0.1", 1})
						ch, chReqs, err := sc.OpenChannel(sshChanForwardedTCPIP, payload)
						if err != nil {
							_ = fc.Close()
							continue
						}
						go ssh.DiscardRequests(chReqs)
						go func() { _, _ = io.Copy(ch, fc); _ = ch.CloseWrite() }()
						go func() { _, _ = io.Copy(fc, ch); _ = fc.Close() }()
					}
				}()
			default:
				_ = req.Reply(false, nil)
			}
		}
	}()
	for nc := range chans {
		switch nc.ChannelType() {
		case sshChanSession:
			go s.session(sc, nc)
		case sshChanDirectTCPIP:
			ch, chReqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(chReqs)
			go func() {
				defer ch.Close()
				ec, err := net.Dial("tcp", s.echoAddr)
				if err != nil {
					return
				}
				defer ec.Close()
				go func() { _, _ = io.Copy(ec, ch) }()
				_, _ = io.Copy(ch, ec)
			}()
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "no")
		}
	}
}

func exitStatus(ch ssh.Channel, code uint32) {
	_, _ = ch.SendRequest(sshReqExitStatus, false, ssh.Marshal(struct{ Status uint32 }{code}))
}

// session runs one session channel.
func (s *sshTestServer) session(sc *ssh.ServerConn, nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	for req := range reqs {
		s.record(&s.requests, req.Type)
		switch req.Type {
		case "pty-req", "env", "window-change":
			_ = req.Reply(true, nil)
		case sshReqX11:
			_ = req.Reply(true, nil)
			go func() {
				x, xr, err := sc.OpenChannel(sshChanX11, ssh.Marshal(struct {
					Addr string
					Port uint32
				}{"127.0.0.1", 1}))
				if err == nil {
					go ssh.DiscardRequests(xr)
					_, _ = io.WriteString(x, "x11-hello")
					_ = x.Close()
				}
			}()
		case sshReqAgent:
			_ = req.Reply(true, nil)
			go func() {
				a, ar, err := sc.OpenChannel(sshChanAgent, nil)
				if err == nil {
					go ssh.DiscardRequests(ar)
					_, _ = io.WriteString(a, "agent-hello")
					_ = a.Close()
				}
			}()
		case "shell":
			_ = req.Reply(true, nil)
			go func() {
				_, _ = io.WriteString(ch, "shell-ready\n")
				_, _ = io.Copy(ch, ch)
				exitStatus(ch, 0)
				_ = ch.Close()
			}()
		case "subsystem":
			name, _ := sshString(req.Payload)
			s.record(&s.execs, "subsystem "+name)
			_ = req.Reply(name == "sftp", nil)
			if name == "sftp" {
				go func() {
					_, _ = io.WriteString(ch, "sftp-ok\n")
					exitStatus(ch, 0)
					_ = ch.Close()
				}()
			}
		case "exec":
			cmd, _ := sshString(req.Payload)
			s.record(&s.execs, cmd)
			_ = req.Reply(true, nil)
			go s.exec(sc, ch, cmd)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// exec runs a command: a few built-ins, and git's services over a real git.
func (s *sshTestServer) exec(sc *ssh.ServerConn, ch ssh.Channel, cmd string) {
	defer ch.Close()
	switch {
	case cmd == "whoami":
		_, _ = io.WriteString(ch, sc.User()+"\n")
		exitStatus(ch, 0)
	case strings.HasPrefix(cmd, "echo "):
		_, _ = io.WriteString(ch, strings.TrimPrefix(cmd, "echo ")+"\n")
		exitStatus(ch, 0)
	case cmd == "cat":
		_, _ = io.Copy(ch, ch)
		exitStatus(ch, 0)
	case cmd == "fail":
		_, _ = io.WriteString(ch.Stderr(), "it failed\n")
		exitStatus(ch, 3)
	default:
		g, ok := parseGitCommand(cmd)
		if !ok {
			_, _ = io.WriteString(ch.Stderr(), "unknown command\n")
			exitStatus(ch, 127)
			return
		}
		repo := filepath.Join(s.repos, filepath.Base(g.repo))
		c := exec.Command("git", strings.TrimPrefix(g.service, "git-"), repo)
		c.Stdin, c.Stdout, c.Stderr = ch, ch, ch.Stderr()
		code := uint32(0)
		if err := c.Run(); err != nil {
			code = 1
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = uint32(ee.ExitCode())
			}
		}
		_ = ch.CloseWrite()
		exitStatus(ch, code)
	}
}

// bareRepo creates an empty bare repository on the server.
func (s *sshTestServer) bareRepo(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(s.repos, name)
	gitRun(t, "", "init", "-q", "--bare", dir)
	return dir
}

// gitRun runs git in dir with a clean environment and fails the test on error.
func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := gitCmd(dir, nil, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// gitCmd builds a git command isolated from the user's configuration.
func gitCmd(dir string, env []string, args ...string) *exec.Cmd {
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append([]string{
		"HOME=" + os.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t",
		"GIT_COMMITTER_EMAIL=t@example.test", "PATH=" + os.Getenv("PATH"), "GIT_TERMINAL_PROMPT=0",
	}, env...)
	return c
}

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

// sshFixture is a proxy relaying SSH to an in-process server for one session.
type sshFixture struct {
	*injFixture
	srv *sshTestServer
}

// newSSHFixture starts the server and a proxy whose grant reaches it, mints
// doc, binds it to the server's destination, and redeems a session for the
// relay. The destination allows commands, which most tests run; dest changes
// it.
func newSSHFixture(t *testing.T, srv *sshTestServer, doc map[string]any, dest func(*secretbroker.Destination), opts ...injOption) *sshFixture {
	t.Helper()
	f := &sshFixture{injFixture: newInjFixture(t, newTestCA(t), []string{sshTestHost}, []int{srv.port}, opts...), srv: srv}
	f.mint("deploy-key", doc)
	d := secretbroker.Destination{Scheme: secretbroker.ProtocolSSH, Host: sshTestHost, Port: srv.port, Commands: true}
	if dest != nil {
		dest(&d)
	}
	f.bind("deploy-key", d)
	f.redeemSSH()
	return f
}

// redeemSSH issues the session for the relay.
func (f *sshFixture) redeemSSH() {
	f.t.Helper()
	red, err := f.broker.Redeem(context.Background(), RedeemRequest{
		Requester: secretbroker.Requester{ExecutorID: "exec-1", ProjectID: injProject},
		TaskID:    "20540", RunID: "run-20540", Actor: "test", SSHRelay: true,
	})
	if err != nil {
		f.t.Fatalf("redeem: %v", err)
	}
	f.red = red
}

// target is the server's host and port.
func (f *sshFixture) target() string { return net.JoinHostPort(sshTestHost, strconv.Itoa(f.srv.port)) }

// knownHostsFile writes the session's known_hosts line to a file.
func (f *sshFixture) knownHostsFile() string {
	f.t.Helper()
	if f.red.SSHKnownHosts == "" {
		f.t.Fatal("the redemption carries no SSH known_hosts")
	}
	p := filepath.Join(f.t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(f.red.SSHKnownHosts), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// dial opens an SSH connection to the server through the proxy as user,
// trusting the session's relay CA and nothing else.
func (f *sshFixture) dial(user string) (*ssh.Client, error) {
	f.t.Helper()
	cb, err := knownhosts.New(f.knownHostsFile())
	if err != nil {
		f.t.Fatal(err)
	}
	conn, err := DialThrough(context.Background(), f.red.ProxyURL, f.target())
	if err != nil {
		return nil, err
	}
	var banner strings.Builder
	c, chans, reqs, err := ssh.NewClientConn(conn, f.target(), &ssh.ClientConfig{
		User: user, HostKeyCallback: cb,
		HostKeyAlgorithms: []string{ssh.CertAlgoED25519v01},
		BannerCallback: func(msg string) error {
			banner.WriteString(msg)
			return nil
		},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		_ = conn.Close()
		if banner.Len() > 0 {
			return nil, fmt.Errorf("%w [banner: %s]", err, strings.TrimSpace(banner.String()))
		}
		return nil, err
	}
	client := ssh.NewClient(c, chans, reqs)
	f.t.Cleanup(func() { _ = client.Close() })
	return client, nil
}

// mustDial is dial that fails the test.
func (f *sshFixture) mustDial(user string) *ssh.Client {
	f.t.Helper()
	c, err := f.dial(user)
	if err != nil {
		f.t.Fatalf("ssh through the relay: %v", err)
	}
	return c
}

// run runs cmd on a new session and returns its output and exit status.
func run(t *testing.T, c *ssh.Client, cmd string, stdin string) (string, string, int, error) {
	t.Helper()
	sess, err := c.NewSession()
	if err != nil {
		return "", "", -1, err
	}
	defer sess.Close()
	var out, errOut bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errOut
	if stdin != "" {
		sess.Stdin = strings.NewReader(stdin)
	}
	err = sess.Run(cmd)
	code := 0
	var ee *ssh.ExitError
	switch {
	case errors.As(err, &ee):
		code, err = ee.ExitStatus(), nil
	case err != nil:
		code = -1
	}
	return out.String(), errOut.String(), code, err
}

// keyDoc is an ssh_private_key document pinned to the server's key.
func keyDoc(user, keyPEM, knownHosts string) map[string]any {
	return map[string]any{"scheme": "ssh_private_key", "ssh_private_key": map[string]any{
		"username": user, "private_key": keyPEM, "known_hosts": knownHosts}}
}
