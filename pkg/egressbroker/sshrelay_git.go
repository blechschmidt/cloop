package egressbroker

// sshrelay_git.go holds git over the relay to the git proxy's policy (Task
// 20540).
//
// The relay logs in with the hub's credential, so a push over it is a push the
// hub makes: it gets the decision a push through the git proxy gets. An exec
// the relay recognises as git-receive-pack is carried through
// gitproxy.StreamPush — the command section decided by the git proxy's branch
// policy before a byte reaches the server, the pack scanned for the run's
// credentials as it streams, its last checksum held until the scan found
// nothing — and a refusal is written in the status report git reads.
//
// Recognising it is what the boundary rests on, so the relay recognises git's
// own spellings and refuses any other command that names receive-pack: a
// forge's SSH server runs git commands and nothing else, and a command that
// reaches receive-pack some other way is one the relay cannot hold to the
// policy. It also refuses git-lfs-authenticate, whose answer is a token for
// the forge's LFS API that would leave the credential's authority with the
// run, and git-lfs-transfer, an upload channel no scan reads.
//
// What it cannot hold is a server that gives the credential a shell: a run with
// a shell there can do with the server's repositories whatever the account
// may. A binding to such a server is a decision to lend that, and is the
// binding's author's to make.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/gitproxy"
)

// The git services an exec may ask for.
const (
	gitReceivePack   = "git-receive-pack"
	gitUploadPack    = "git-upload-pack"
	gitUploadArchive = "git-upload-archive"
)

// SSHGit is how git over a relayed connection is held to the git proxy's
// policy: what the hub's git proxy would decide for the run, and where the
// decisions are recorded.
type SSHGit struct {
	// Policy decides each push's ref updates and whether the run may fetch.
	Policy gitproxy.Policy
	// Scan is how a push is scanned for the credentials the run holds. The
	// relay adds what it knows of: every value the session presented, the
	// credential the connection logged in with among them, and the session's
	// own token.
	Scan gitproxy.PushScan
	// Emit records each decision, as the git proxy's events are. Nil records
	// none.
	Emit func(gitproxy.Event)
}

// DefaultSSHGit is what a proxy with no Options.SSHGit holds git over the
// relay to: the git proxy's defaults — pushes to the write-back namespace,
// fetches allowed, every push scanned for the values the session presented.
func DefaultSSHGit() SSHGit {
	pol := gitproxy.Policy{AllowCreate: true, AllowUpdate: true, AllowFetch: true}
	pol.Normalize()
	return SSHGit{Policy: pol, Scan: gitproxy.PushScan{Mode: gitproxy.ScanValues}}
}

// gitCommand is a git service an exec asks for, and its repository.
type gitCommand struct {
	service string
	repo    string
}

func (g *gitCommand) push() bool { return g.service == gitReceivePack }

// programPlan is what the relay makes of a program the workload asks for.
type programPlan struct {
	// what names it for the close row.
	what string
	// git is set for a git service.
	git *gitCommand
	// refusal is why the relay does not run it.
	refusal error
}

// planExec decides an exec.
func planExec(cmd string) programPlan {
	if g, ok := parseGitCommand(cmd); ok {
		return programPlan{what: "exec " + g.service, git: &g}
	}
	// What a command names is read with everything but letters and digits
	// taken out: quotes, backslashes and the like are how a shell, or a
	// forge's own command parser, would let "git-rec''eive-pack" run
	// git-receive-pack.
	lower := alnumLower(cmd)
	switch {
	case strings.Contains(lower, "receivepack"):
		return programPlan{what: "exec (a disguised git-receive-pack)", refusal: fmt.Errorf(
			"%w: the relay holds every git push to the git proxy's policy, and runs git-receive-pack only as "+
				"git itself asks for it (git-receive-pack '<repository>'); this command runs it some other way",
			ErrSSHCommand)}
	case strings.Contains(lower, "lfsauthenticate"):
		return programPlan{what: "exec git-lfs-authenticate", refusal: fmt.Errorf(
			"%w: git-lfs-authenticate answers with a token for the forge's LFS API, which would hand the run "+
				"the authority of the credential the relay holds; the relay does not run it", ErrSSHCommand)}
	case strings.Contains(lower, "lfstransfer"):
		return programPlan{what: "exec git-lfs-transfer", refusal: fmt.Errorf(
			"%w: git-lfs-transfer uploads objects no push scan reads; the relay does not run it", ErrSSHCommand)}
	}
	return programPlan{what: "exec " + execName(cmd)}
}

// alnumLower is s lower-cased, with everything but letters and digits taken
// out.
func alnumLower(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + 'a' - 'A')
		}
	}
	return b.String()
}

// maxGitRepoLen bounds the repository a git command names.
const maxGitRepoLen = 512

// execName is a command's program, for the close row: its first word's last
// path element, never its arguments, which may carry anything.
func execName(cmd string) string {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return "(empty)"
	}
	name := path.Base(f[0])
	if len(name) > 40 {
		name = name[:40]
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x21 || c > 0x7e {
			return "(a command)"
		}
	}
	return name
}

// parseGitCommand reads an exec as git writes one: the service — a path to
// it, or "git" and the service's name — and one argument, the repository,
// single-quoted the way git quotes it (sq_quote_buf, which closes the quotes
// around a quote or an exclamation mark and writes it escaped with a
// backslash), double-quoted with nothing to expand, or bare.
func parseGitCommand(cmd string) (gitCommand, bool) {
	words, ok := splitGitCommand(cmd)
	if !ok {
		return gitCommand{}, false
	}
	var service string
	switch {
	case len(words) == 2:
		service = path.Base(words[0])
	case len(words) == 3 && path.Base(words[0]) == "git":
		service = "git-" + words[1]
	default:
		return gitCommand{}, false
	}
	switch service {
	case gitReceivePack, gitUploadPack, gitUploadArchive:
	default:
		return gitCommand{}, false
	}
	repo := words[len(words)-1]
	if repo == "" || len(repo) > maxGitRepoLen {
		return gitCommand{}, false
	}
	for i := 0; i < len(repo); i++ {
		if c := repo[i]; c < 0x20 || c > 0x7e {
			return gitCommand{}, false
		}
	}
	return gitCommand{service: service, repo: repo}, true
}

// splitGitCommand splits a command into words the way a POSIX shell would for
// the quoting git uses, and refuses anything a shell would read as more than
// words: an unquoted metacharacter, an expansion, an escape outside quotes.
func splitGitCommand(cmd string) ([]string, bool) {
	var (
		words []string
		cur   strings.Builder
		in    bool // inside a word
	)
	for i := 0; i < len(cmd); {
		c := cmd[i]
		switch {
		case c == ' ' || c == '\t':
			if in {
				words = append(words, cur.String())
				cur.Reset()
				in = false
			}
			i++
		case c == '\'':
			end := strings.IndexByte(cmd[i+1:], '\'')
			if end < 0 {
				return nil, false
			}
			cur.WriteString(cmd[i+1 : i+1+end])
			in = true
			i += end + 2
		case c == '"':
			end := strings.IndexByte(cmd[i+1:], '"')
			if end < 0 {
				return nil, false
			}
			inner := cmd[i+1 : i+1+end]
			if strings.ContainsAny(inner, "$`\\!") {
				return nil, false
			}
			cur.WriteString(inner)
			in = true
			i += end + 2
		case c == '\\':
			// git writes ' and ! inside single quotes as '\'' and '\!': a
			// backslash outside quotes escaping exactly those.
			if i+1 < len(cmd) && (cmd[i+1] == '\'' || cmd[i+1] == '!') {
				cur.WriteByte(cmd[i+1])
				in = true
				i += 2
				continue
			}
			return nil, false
		case strings.IndexByte("|&;<>()$`*?[]#~=%{}\n\r\x00", c) >= 0:
			return nil, false
		default:
			cur.WriteByte(c)
			in = true
			i++
		}
	}
	if in {
		words = append(words, cur.String())
	}
	return words, true
}

// gitPolicy is what git over this connection is held to.
func (rc *sshRelayConn) gitPolicy() SSHGit {
	g := DefaultSSHGit()
	if rc.p.opts.SSHGit != nil {
		g = rc.p.opts.SSHGit(rc.sess)
	}
	// What the relay knows the run holds, whatever the hub knows besides:
	// everything the session presented — the SSH credential among it — and
	// the session's own token.
	secrets := append([]gitproxy.ScanSecret(nil), g.Scan.Secrets...)
	for _, v := range rc.sess.presentedValues() {
		secrets = append(secrets, gitproxy.ScanSecret{Value: v, Secret: rc.inj.SecretName,
			Field: "a credential the egress proxy presents for the run"})
	}
	secrets = append(secrets, gitproxy.ScanSecret{Value: rc.token, Secret: "the run's egress proxy session",
		Field: "its token"})
	g.Scan.Secrets = secrets
	// The binding's own branches narrow the push within the policy, as a
	// GitHub grant's do.
	if b := rc.inj.Destination.Branches; len(b) > 0 {
		g.Policy.RestrictRefs = append([]string(nil), b...)
	}
	return g
}

// gitRepo names a repository over the relay for the trail.
func (rc *sshRelayConn) gitRepo(g *gitCommand) string {
	return "ssh://" + net.JoinHostPort(rc.host, strconv.Itoa(rc.port)) + "/" +
		clipText(strings.TrimPrefix(g.repo, "/"), 256)
}

// gitFetched records a fetch the server started: once per repository and
// connection, as the git proxy records one per request it forwards.
func (rc *sshRelayConn) gitFetched(g *gitCommand) {
	repo := rc.gitRepo(g)
	rc.mu.Lock()
	if rc.fetched == nil {
		rc.fetched = map[string]bool{}
	}
	seen := rc.fetched[repo] || len(rc.fetched) >= maxRelaySummaryKeys
	rc.fetched[repo] = true
	rc.mu.Unlock()
	if !seen {
		rc.gitEvent(rc.gitPolicy(), gitproxy.Event{Kind: gitproxy.EventFetch, RepoPath: repo})
	}
}

// gitEvent records a git decision through the hook.
func (rc *sshRelayConn) gitEvent(pol SSHGit, e gitproxy.Event) {
	if pol.Emit == nil {
		return
	}
	e.SessionID, e.ProjectID, e.TaskID, e.Actor, e.RunID = rc.sess.ID, rc.sess.ProjectID, rc.sess.TaskID,
		rc.sess.Actor, rc.sess.RunID
	if e.At.IsZero() {
		e.At = rc.p.broker.now()
	}
	pol.Emit(e)
}

// gitRefusal says why a git service may not run at all, or nil: a fetch the
// policy does not allow, a push from a session that may not push.
func (s *relaySession) gitRefusal(g *gitCommand) error {
	rc := s.rc
	pol := rc.gitPolicy()
	canWrite := pol.Policy.AllowCreate || pol.Policy.AllowUpdate || pol.Policy.AllowDelete
	var odd []string
	for _, name := range s.env {
		if !gitEnv(name) {
			odd = append(odd, name)
		}
	}
	var why error
	switch {
	case s.pty:
		// A terminal's line discipline edits what passes through it, so the
		// server would read another command section than the relay decided.
		why = fmt.Errorf("%w: git runs over the relay without a terminal; ask for none (ssh -T)", ErrSSHCommand)
	case len(odd) > 0:
		why = fmt.Errorf("%w: git runs over the relay with GIT_PROTOCOL and the locale in its environment and "+
			"nothing else, not %s", ErrSSHCommand, clipText(strings.Join(odd, ", "), 120))
	case g.push() && !canWrite:
		why = fmt.Errorf("%w: the git proxy's policy lets this run push nowhere", ErrSSHCommand)
	case !g.push() && !pol.Policy.AllowFetch:
		why = fmt.Errorf("%w: the git proxy's policy does not let this run fetch", ErrSSHCommand)
	}
	if why != nil {
		// A refusal costs the workload no server, so a connection writes rows
		// for only so many; its close row counts every one.
		rc.mu.Lock()
		rc.gitRows++
		row := rc.gitRows <= maxGitRowsPerConnection
		rc.mu.Unlock()
		if row {
			rc.gitEvent(pol, gitproxy.Event{Kind: gitproxy.EventRejected, RepoPath: rc.gitRepo(g),
				Detail: "over the SSH relay: " + why.Error()})
		}
		return why
	}
	return nil
}

// push carries a git-receive-pack's input through the git proxy's gate, and
// answers a refused push itself.
func (s *relaySession) push(g *gitCommand) {
	rc := s.rc
	defer s.finishGate()
	pol := rc.gitPolicy()

	slots := rc.sess.sshScanSlots()
	select {
	case slots <- struct{}{}:
	case <-rc.stop:
		return
	}
	out := gitproxy.StreamPush{
		Policy: pol.Policy, Scan: pol.Scan,
		SessionID: rc.sess.ID, ProjectID: rc.sess.ProjectID, TaskID: rc.sess.TaskID, RunID: rc.sess.RunID,
		Actor: rc.sess.Actor, Repo: rc.gitRepo(g), Now: rc.p.broker.now,
		Emit: func(e gitproxy.Event) { rc.gitEvent(pol, e) },
	}.Run(s.ch, s.up)
	<-slots

	switch {
	case out.Refused:
		s.refused.Store(true)
		s.stdout.mute()
		s.stderr.mute()
		// The server gets no more of the push: what it holds is an
		// incomplete pack, or no command at all, and no ref moves.
		_ = s.up.Close()
		rc.refuse("git push", errors.New(out.Message))
		if out.Report != nil {
			_, _ = s.ch.Write(out.Report)
		} else {
			_, _ = io.WriteString(s.ch.Stderr(), out.Message+"\r\n")
		}
		// Let the workload's git finish sending, so it reads the refusal
		// rather than a broken pipe; a push that sends no pack is not waited
		// for.
		if out.Head.NeedsPack() {
			drainFor(out.Rest, sshRelayDrain)
		}
		s.exit(sshExitRefused)
	case out.Forwarded && out.Unscanned:
		// The pack is the server's to read as it arrives; the relay writes
		// nothing of its own from here.
		s.finishGate()
		_, _ = io.Copy(s.up, out.Rest)
		_ = s.up.CloseWrite()
	case out.Forwarded:
		// The push is through, whole: the server's report is the workload's
		// to read. Nothing a git client sends follows it; what does is not
		// passed on, and its end is.
		s.finishGate()
		_, _ = io.Copy(io.Discard, out.Rest)
		_ = s.up.CloseWrite()
	case out.UpstreamGone:
		// The server stopped reading: what it says next is the workload's.
		s.finishGate()
		_, _ = io.Copy(io.Discard, out.Rest)
	default:
		// The workload went away mid-push.
		_ = s.up.Close()
	}
}

// drainFor reads r until it ends, or until it has been quiet for idle.
func drainFor(r io.Reader, idle time.Duration) {
	if r == nil {
		return
	}
	got := make(chan int, 1)
	buf := make([]byte, 32<<10)
	for {
		go func() {
			n, err := r.Read(buf)
			if err != nil && n == 0 {
				n = -1
			}
			got <- n
		}()
		select {
		case n := <-got:
			if n < 0 {
				return
			}
		case <-time.After(idle):
			return
		}
	}
}
