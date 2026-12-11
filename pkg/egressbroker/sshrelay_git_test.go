package egressbroker

// git and OpenSSH through the relay (Task 20540): the real ssh client, with
// the relay reached through a ProxyCommand that opens the CONNECT — this test
// binary, in the role `cloop egress connect` plays in a sandbox — and the
// real git on both ends.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/blechschmidt/cloop/pkg/gitproxy"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// connectHelperArg, as the first argument, makes this test binary the
// ProxyCommand: it opens a CONNECT through the proxy in HTTPS_PROXY and
// splices stdin and stdout to it, as `cloop egress connect` does. Matched on
// the argument rather than the environment, so the binary never runs its
// tests from inside a test.
const connectHelperArg = "cloop-egress-connect-helper"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == connectHelperArg {
		os.Exit(runConnectHelper(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runConnectHelper(args []string) int {
	target, err := ParseConnectDestination(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		return 2
	}
	conn, err := DialThrough(context.Background(), ProxyURLFromEnv(), target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		return 1
	}
	if err := Splice(conn, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		return 1
	}
	return 0
}

func requireOpenSSH(t *testing.T) {
	t.Helper()
	requireGit(t)
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("OpenSSH's ssh is not installed")
	}
}

// gitEvents records the git decisions the relay reports.
type gitEvents struct {
	mu  sync.Mutex
	all []gitproxy.Event
}

func (g *gitEvents) add(e gitproxy.Event) {
	g.mu.Lock()
	g.all = append(g.all, e)
	g.mu.Unlock()
}

func (g *gitEvents) kinds() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, e := range g.all {
		out = append(out, string(e.Kind))
	}
	return out
}

func (g *gitEvents) last(kind gitproxy.EventKind) *gitproxy.Event {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := len(g.all) - 1; i >= 0; i-- {
		if g.all[i].Kind == kind {
			e := g.all[i]
			return &e
		}
	}
	return nil
}

// openSSHFixture is a relay fixture with an OpenSSH configuration that
// reaches the server through it.
type openSSHFixture struct {
	*sshFixture
	git    *gitEvents
	home   string
	config string
}

func newOpenSSHFixture(t *testing.T, srv *sshTestServer, doc map[string]any, commands bool, policy func(*SSHGit),
	dests ...func(*secretbroker.Destination)) *openSSHFixture {
	t.Helper()
	events := &gitEvents{}
	f := &openSSHFixture{git: events, home: t.TempDir()}
	dest := func(d *secretbroker.Destination) {
		d.Commands = commands
		for _, fn := range dests {
			fn(d)
		}
	}
	f.sshFixture = newSSHFixture(t, srv, doc, dest, withProxyOptions(func(o *Options) {
		o.SSHGit = func(*Session) SSHGit {
			g := DefaultSSHGit()
			g.Emit = events.add
			if policy != nil {
				policy(&g)
			}
			return g
		}
	}))
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	kh := f.knownHostsFile()
	// What the dispatch writes into a sandbox, with this binary standing in
	// for cloop.
	f.config = filepath.Join(f.home, "ssh_config")
	cfg := f.red.SSHConfig(kh, bin+" "+connectHelperArg)
	if err := os.WriteFile(f.config, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// env is what git and ssh run with: the session's proxy URL, as a sandbox's
// environment carries it, and OpenSSH pointed at the configuration.
func (f *openSSHFixture) env() []string {
	return []string{"HOME=" + f.home, "HTTPS_PROXY=" + f.red.ProxyURL, "GIT_SSH_COMMAND=ssh -F " + f.config}
}

// url is the server's repository as git names it.
func (f *openSSHFixture) url(repo string) string {
	return "ssh://git@" + sshTestHost + ":" + strconv.Itoa(f.srv.port) + "/" + repo
}

// git runs git in dir through the relay.
func (f *openSSHFixture) gitThrough(dir string, args ...string) (string, error) {
	out, err := gitCmd(dir, f.env(), args...).CombinedOutput()
	return string(out), err
}

// workRepo is a local repository with one commit on a branch.
func (f *openSSHFixture) workRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q", "-b", "cloop/work")
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "work")
	return dir
}

// refOf reads a ref of the server's bare repository, "" when it is absent.
func refOf(t *testing.T, bare, ref string) string {
	t.Helper()
	out, err := gitCmd(bare, nil, "rev-parse", "--verify", "--quiet", ref).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// TestSSHRelayHoldsGitToTheGitProxysPolicy: a push over the relay goes
// through the git proxy's branch policy and push scan, as one through the git
// proxy does; OpenSSH and git see the refusal in their own terms, and no ref
// moves.
func TestSSHRelayHoldsGitToTheGitProxysPolicy(t *testing.T) {
	requireOpenSSH(t)
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	// A forge's binding: git's own services and nothing else.
	f := newOpenSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), false, nil)
	bare := srv.bareRepo(t, "app.git")

	t.Run("a push the policy allows lands", func(t *testing.T) {
		work := f.workRepo(t, map[string]string{"README": "hello\n"})
		out, err := f.gitThrough(work, "push", f.url("app.git"), "HEAD:refs/heads/cloop/feature")
		if err != nil {
			t.Fatalf("push: %v\n%s", err, out)
		}
		if refOf(t, bare, "refs/heads/cloop/feature") != gitRun(t, work, "rev-parse", "HEAD") {
			t.Fatal("the server's ref did not move")
		}
		if e := f.git.last(gitproxy.EventPushAllowed); e == nil || e.RunID != "run-20540" ||
			e.RepoPath != "ssh://"+f.target()+"/app.git" || !strings.Contains(e.Detail, "scanned") {
			t.Fatalf("the allowed push was recorded as %+v", e)
		}
	})

	t.Run("a push to another branch is refused", func(t *testing.T) {
		work := f.workRepo(t, map[string]string{"README": "to main\n"})
		out, err := f.gitThrough(work, "push", f.url("app.git"), "HEAD:refs/heads/main")
		if err == nil {
			t.Fatalf("a push to main went through:\n%s", out)
		}
		if !strings.Contains(out, "cloop git proxy refused this push") || !strings.Contains(out, "refs/heads/main") {
			t.Fatalf("git said:\n%s", out)
		}
		if refOf(t, bare, "refs/heads/main") != "" {
			t.Fatal("main moved on the server")
		}
		if e := f.git.last(gitproxy.EventPushDenied); e == nil || len(e.Refs) != 1 || e.Refs[0] != "refs/heads/main" {
			t.Fatalf("the refusal was recorded as %+v", e)
		}
	})

	t.Run("a push carrying the stored key is refused", func(t *testing.T) {
		work := f.workRepo(t, map[string]string{"deploy_key": keyPEM})
		out, err := f.gitThrough(work, "push", f.url("app.git"), "HEAD:refs/heads/cloop/leak")
		if err == nil {
			t.Fatalf("a push carrying the credential went through:\n%s", out)
		}
		if !strings.Contains(out, "carries a credential this run was given") {
			t.Fatalf("git said:\n%s", out)
		}
		if strings.Contains(out, pemLine(keyPEM)) {
			t.Fatal("the refusal quotes the key")
		}
		if refOf(t, bare, "refs/heads/cloop/leak") != "" {
			t.Fatal("the leaking branch reached the server")
		}
		e := f.git.last(gitproxy.EventPushSecretRefused)
		if e == nil || e.Scan != gitproxy.ScanResultSecret || len(e.Findings) == 0 || e.RunID != "run-20540" {
			t.Fatalf("the refusal was recorded as %+v", e)
		}
	})

	t.Run("a push carrying the session's token is refused", func(t *testing.T) {
		work := f.workRepo(t, map[string]string{"proxy.env": "HTTPS_PROXY_TOKEN=" + f.red.Token + "\n"})
		out, err := f.gitThrough(work, "push", f.url("app.git"), "HEAD:refs/heads/cloop/token")
		if err == nil || !strings.Contains(out, "carries a credential this run was given") {
			t.Fatalf("push = %v:\n%s", err, out)
		}
		if refOf(t, bare, "refs/heads/cloop/token") != "" {
			t.Fatal("the branch reached the server")
		}
	})

	t.Run("a delete the policy refuses is refused without a pack", func(t *testing.T) {
		work := t.TempDir()
		gitRun(t, work, "init", "-q")
		out, err := f.gitThrough(work, "push", f.url("app.git"), ":refs/heads/cloop/feature")
		if err == nil {
			t.Fatalf("the delete went through:\n%s", out)
		}
		if refOf(t, bare, "refs/heads/cloop/feature") == "" {
			t.Fatal("the branch was deleted")
		}
	})

	t.Run("nothing to push", func(t *testing.T) {
		work := t.TempDir()
		gitRun(t, work, "clone", "-q", bare, ".")
		gitRun(t, work, "checkout", "-q", "cloop/feature")
		out, err := f.gitThrough(work, "push", f.url("app.git"), "HEAD:refs/heads/cloop/feature")
		if err != nil || !strings.Contains(out, "up-to-date") {
			t.Fatalf("push = %v:\n%s", err, out)
		}
	})

	t.Run("a clone fetches", func(t *testing.T) {
		dir := t.TempDir()
		out, err := f.gitThrough(dir, "clone", "-q", "-b", "cloop/feature", f.url("app.git"), "copy")
		if err != nil {
			t.Fatalf("clone: %v\n%s", err, out)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "copy", "README")); err != nil || string(b) != "hello\n" {
			t.Fatalf("the clone holds %q, %v", b, err)
		}
		if f.git.last(gitproxy.EventFetch) == nil {
			t.Fatal("the fetch was not recorded")
		}
	})

	kinds := strings.Join(f.git.kinds(), ",")
	for _, want := range []string{"push_allowed", "push_denied", "push_secret_refused", "fetch"} {
		if !strings.Contains(kinds, want) {
			t.Errorf("events %s lack %s", kinds, want)
		}
	}
}

// TestSSHRelayHonoursTheGitPolicysChoices: a policy that scans nothing
// forwards the pack unread, and one that may not fetch refuses a clone in
// git's own terms.
func TestSSHRelayHonoursTheGitPolicysChoices(t *testing.T) {
	requireOpenSSH(t)
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newOpenSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), false, func(g *SSHGit) {
		g.Scan.Mode = gitproxy.ScanOff
		g.Policy.AllowFetch = false
	})
	bare := srv.bareRepo(t, "app.git")
	work := f.workRepo(t, map[string]string{"deploy_key": keyPEM})
	if out, err := f.gitThrough(work, "push", f.url("app.git"), "HEAD:refs/heads/cloop/unscanned"); err != nil {
		t.Fatalf("an unscanned push: %v\n%s", err, out)
	}
	if refOf(t, bare, "refs/heads/cloop/unscanned") == "" {
		t.Fatal("the unscanned push did not land")
	}
	if e := f.git.last(gitproxy.EventPushAllowed); e == nil || !strings.Contains(e.Detail, "not scanned") {
		t.Fatalf("the unscanned push was recorded as %+v", e)
	}
	out, err := f.gitThrough(t.TempDir(), "clone", "-q", f.url("app.git"), "copy")
	if err == nil || !strings.Contains(out, "does not let this run fetch") {
		t.Fatalf("clone = %v:\n%s", err, out)
	}
	_, execs, _, _ := srv.seen()
	for _, e := range execs {
		if strings.HasPrefix(e, "git-upload-pack") {
			t.Fatalf("the server ran %q", e)
		}
	}
}

// TestSSHRelayTellsOpenSSHWhy: OpenSSH verifies the relay's host certificate
// for the host it named, and prints the relay's reason when the login is
// refused.
func TestSSHRelayTellsOpenSSHWhy(t *testing.T) {
	requireOpenSSH(t)
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newOpenSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), true, nil)
	ssh := func(args ...string) (string, error) {
		c := exec.Command("ssh", append([]string{"-F", f.config, "-p", strconv.Itoa(srv.port)}, args...)...)
		c.Env = append(os.Environ(), f.env()...)
		out, err := c.CombinedOutput()
		return string(out), err
	}
	if out, err := ssh("git@"+sshTestHost, "whoami"); err != nil || out != "git\n" {
		t.Fatalf("ssh whoami = %v:\n%s", err, out)
	}
	out, err := ssh("root@"+sshTestHost, "whoami")
	if err == nil || !strings.Contains(out, "cloop egress relay") || !strings.Contains(out, "another user") {
		t.Fatalf("ssh as another user = %v:\n%s", err, out)
	}

	// A known_hosts that trusts the CA for another host refuses the relay.
	wrong := filepath.Join(f.home, "wrong_known_hosts")
	line := strings.Replace(f.red.SSHKnownHosts, "["+sshTestHost+"]", "[other.example.test]", 1)
	if err := os.WriteFile(wrong, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = ssh("-o", "UserKnownHostsFile="+wrong, "git@"+sshTestHost, "whoami")
	if err == nil || !strings.Contains(out, "Host key verification failed") {
		t.Fatalf("ssh with the CA trusted for another host = %v:\n%s", err, out)
	}
}

// TestSSHRelayHoldsAPushToTheBindingsBranches: a binding's own branches narrow
// where a push may go, within the git proxy's allowlist.
func TestSSHRelayHoldsAPushToTheBindingsBranches(t *testing.T) {
	requireOpenSSH(t)
	keyPEM, key := newKeyPEM(t)
	srv := newSSHTestServer(t, withServerKey("git", key.PublicKey(), nil))
	f := newOpenSSHFixture(t, srv, keyDoc("git", keyPEM, srv.knownHosts()), false, nil,
		func(d *secretbroker.Destination) { d.Branches = []string{"cloop/release/*"} })
	bare := srv.bareRepo(t, "app.git")
	work := f.workRepo(t, map[string]string{"README": "release\n"})
	if out, err := f.gitThrough(work, "push", f.url("app.git"), "HEAD:refs/heads/cloop/release/1"); err != nil {
		t.Fatalf("a push the binding's branches allow: %v\n%s", err, out)
	}
	out, err := f.gitThrough(work, "push", f.url("app.git"), "HEAD:refs/heads/cloop/feature")
	if err == nil || !strings.Contains(out, "refs/heads/cloop/feature") {
		t.Fatalf("a push outside the binding's branches = %v:\n%s", err, out)
	}
	if refOf(t, bare, "refs/heads/cloop/release/1") == "" || refOf(t, bare, "refs/heads/cloop/feature") != "" {
		t.Fatal("the refs on the server are not what the branches allow")
	}
}
