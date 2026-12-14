package openrouter_test

// scene_test.go: the hub, its identity provider, the device, the people
// signed in, and reading what they all wrote.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/ssohubtest"
	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
	// The SQLite driver the suite reads the databases with.
	_ "github.com/blechschmidt/cloop/pkg/statedb"
)

// The people.
const (
	adminEmail = "admin@example.com"
	aliceEmail = "alice@example.com"
	bobEmail   = "bob@example.com"
	carolEmail = "carol@example.com"
)

// engineering is the group everybody is in, which the hub maps to the
// operator role: each may run projects and keep secrets of their own. The
// administrator is one by admin_emails.
const engineering = "engineering"

// deviceName is the enrolled device's name.
const deviceName = "edge-openrouter"

// scene is the hub, the device, the stand-in and the people.
type scene struct {
	t   *testing.T
	ctx context.Context
	bin string

	root    string
	home    string // the hub's and the commands' HOME
	hubDir  string
	proj    string
	keyFile string // the hub's root key
	devRoot string // the device's work root
	devHome string
	devBin  string
	// env is every process's environment but the agent's: nothing inherited
	// that would change what a process does.
	env []string

	// The keys: alice's and carol's own, and one in the hub's environment
	// that nobody's run may spend.
	aliceKey, carolKey, hubKey string

	fake   *fakeOpenRouter
	idp    *ssohubtest.IdP
	port   int
	gpPort int
	base   string

	mu       sync.Mutex
	hub      *exec.Cmd
	hubDone  chan struct{}
	hubLog   *lockedBuffer
	agent    *exec.Cmd
	agentLog *lockedBuffer

	executorID string
	people     map[string]*person
}

// lockedBuffer is a log two goroutines write.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// newScene lays out the suite's directory, the keys, the stand-in, the
// identity provider, the hub's control plane and the project. Nothing runs
// yet.
func newScene(t *testing.T) *scene {
	t.Helper()
	optIn(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	root, err := os.MkdirTemp("", "cloop-openrouter-")
	if err != nil {
		t.Fatal(err)
	}
	// The hub keys a project by its resolved path.
	if resolved, rerr := filepath.EvalSymlinks(root); rerr == nil {
		root = resolved
	}
	// Keys of OpenRouter's shape, made when the suite runs, so no key-shaped
	// literal is in the source for a scanner to stop.
	rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 20552))
	s := &scene{t: t, ctx: ctx, bin: cloopBinary(t), root: root,
		home: filepath.Join(root, "home"), hubDir: filepath.Join(root, "hub"), proj: filepath.Join(root, "shop"),
		keyFile: filepath.Join(root, "secrets", "root.key"),
		devRoot: filepath.Join(root, "device"), devHome: filepath.Join(root, "device-home"),
		devBin:   filepath.Join(root, "device-bin"),
		aliceKey: redacttest.OpenRouterKey(rng), carolKey: redacttest.OpenRouterKey(rng),
		hubKey: redacttest.OpenRouterKey(rng), hubLog: &lockedBuffer{}, agentLog: &lockedBuffer{},
		people: map[string]*person{}}
	t.Cleanup(s.cleanup)
	for _, d := range []string{s.home, s.hubDir, s.proj, s.devRoot, s.devHome, s.devBin, filepath.Dir(s.keyFile)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The hub's root key lives in a file of its own, outside every .cloop/
	// directory, as an operator keeps it: never in an environment a child
	// process could inherit.
	writeFile(t, s.keyFile, "openrouter-e2e-"+randomHex(rng, 24)+"\n", 0o600)
	gitconfig := filepath.Join(s.home, ".gitconfig")
	writeFile(t, gitconfig, "[user]\n\tname = OpenRouter E2E\n\temail = e2e@example.com\n"+
		"[init]\n\tdefaultBranch = main\n[safe]\n\tdirectory = *\n", 0o644)
	s.env = append(inherited(),
		"PATH="+os.Getenv("PATH"),
		"HOME="+s.home,
		"CLOOP_HOME="+filepath.Join(s.home, ".cloop"),
		"NO_COLOR=1",
		"TERM=dumb",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+gitconfig,
		"GIT_TERMINAL_PROMPT=0",
	)

	s.fake = newFakeOpenRouter(t, s.aliceKey, s.carolKey)
	// The hub trusts the stand-in's CA beside the system's roots, as an
	// organisation's hub trusts the CA of a gateway in front of OpenRouter.
	roots, _ := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	writeFile(t, filepath.Join(root, "hub-roots.pem"), string(roots)+"\n"+s.fake.caPEM, 0o644)
	s.idp = ssohubtest.NewIdP(t)
	s.port, s.gpPort = freePort(t), freePort(t)
	s.base = fmt.Sprintf("http://127.0.0.1:%d", s.port)

	s.cli(s.hubDir, "init", "--provider", "mock", "--skip-clarify", "the hub's control plane")
	// Strict, with single sign-on, the relay beside the git proxy, and the
	// relay's OpenRouter upstream at the stand-in. The device shares this
	// machine and is the hub's only executor; the host sandbox is off, since
	// keeping projects apart on a device is tested elsewhere (tests/isolation).
	// The people sign in once, and the suite outlasts neither the sudo window
	// nor the claims' age.
	appendFile(t, filepath.Join(s.hubDir, ".cloop", "config.yaml"), fmt.Sprintf(`
ui:
    oidc:
        enabled: true
        issuer: %s
        client_id: %s
        redirect_url: %s/auth/callback
        admin_emails: [%s]
        default_role: none
        role_mappings:
            - {claim: group, value: %s, role: operator}
        sudo_max_age_minutes: 240
        max_claim_age_minutes: -1
executors:
    allow_host_process: false
    host_sandbox:
        mode: "off"
    git_proxy:
        enabled: true
        listen_addr: 127.0.0.1:%d
        advertise_url: https://127.0.0.1:%d
        tls: auto
    model_relay:
        enabled: true
        openrouter_models: ["e2e/*"]
        openrouter_upstream_base_url: %s
`, s.idp.URL(), ssohubtest.ClientID, s.base, adminEmail, engineering, s.gpPort, s.gpPort, s.fake.origin()))

	// The project: on OpenRouter, with its model in its configuration, as
	// `cloop init` and `cloop config set` leave it. No key: the key is the
	// person's, on the hub.
	s.cli(s.proj, "init", "--provider", "openrouter", "--skip-clarify",
		"Keep the shop's greeting page up to date")
	s.cli(s.proj, "config", "set", "openrouter.model", fakeModel)
	return s
}

// inherited is the test's environment without anything that would make a
// spawned process behave differently from one on a fresh runner: cloop's own
// settings (an agent here inherits CLOOP_SECRET_KEY from the service it runs
// under), model and forge credentials, proxies and trust roots.
func inherited() []string {
	var out []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(name)
		switch {
		case strings.HasPrefix(upper, "CLOOP_"), strings.HasPrefix(upper, "CLAUDE"),
			strings.HasPrefix(upper, "ANTHROPIC_"), strings.HasPrefix(upper, "COPILOT_"),
			strings.HasPrefix(upper, "OPENROUTER_"), strings.HasPrefix(upper, "OPENAI_"),
			strings.HasPrefix(upper, "GIT_"), strings.HasPrefix(upper, "SSL_CERT_"),
			strings.HasSuffix(upper, "_PROXY"), upper == "GITHUB_TOKEN", upper == "GH_TOKEN",
			upper == "KUBECONFIG", upper == "XDG_CONFIG_HOME", upper == "CREDENTIALS_DIRECTORY",
			upper == "PATH", upper == "HOME":
			continue
		}
		out = append(out, kv)
	}
	return out
}

// hubEnv is the hub process's environment: the scene's, its root key file,
// the stand-in's CA among its roots, and an OpenRouter key of its own, which
// on a hub with single sign-on is nobody's to spend.
func (s *scene) hubEnv() []string {
	return append(append([]string(nil), s.env...),
		"CLOOP_SECRET_KEY_FILE="+s.keyFile,
		"SSL_CERT_FILE="+filepath.Join(s.root, "hub-roots.pem"),
		"OPENROUTER_API_KEY="+s.hubKey,
	)
}

// cli runs a cloop command in dir, as an operator does at the hub's
// terminal, and returns what it printed; a failure fails the test.
func (s *scene) cli(dir string, args ...string) string {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.bin, args...)
	cmd.Dir = dir
	cmd.Env = append(append([]string(nil), s.env...), "CLOOP_SECRET_KEY_FILE="+s.keyFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		s.t.Fatalf("cloop %s in %s: %v\n%s", strings.Join(args, " "), dir, err, out)
	}
	return string(out)
}

// startHub starts the hub and waits for it to answer.
func (s *scene) startHub() {
	s.t.Helper()
	cmd := exec.Command(s.bin, "ui", "--listen", "127.0.0.1", "--port", strconv.Itoa(s.port), "--no-browser",
		"--rate-limit", "500", "--rate-burst", "2000", "--projects", s.proj)
	cmd.Dir, cmd.Env = s.hubDir, s.hubEnv()
	cmd.Stdout, cmd.Stderr = s.hubLog, s.hubLog
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	s.mu.Lock()
	s.hub, s.hubDone = cmd, done
	s.mu.Unlock()
	s.waitFor("the hub to answer", 90*time.Second, func() bool {
		select {
		case <-done:
			s.t.Fatalf("the hub exited while starting:\n%s", tail(s.hubLog.String(), 6000))
		default:
		}
		resp, err := http.Get(s.base + "/healthz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
}

// startAgent enrolls the device and runs its agent in host mode, on a work
// root of its own, with nothing of the hub's environment: its own HOME, no
// root key, no trust roots added, no OpenRouter key.
func (s *scene) startAgent() {
	s.t.Helper()
	server := strings.Replace(s.base, "http://", "ws://", 1) + "/api/executors/connect"
	bundle := filepath.Join(s.root, "enroll.bundle")
	s.cli(s.hubDir, "executor", "enroll", "--name", deviceName, "--server", server, "--bundle-file", bundle)
	if err := os.Symlink(s.bin, filepath.Join(s.devBin, "cloop")); err != nil {
		s.t.Fatal(err)
	}
	cmd := exec.Command(s.bin, "executor", "agent", "--token-file", bundle,
		"--credential", filepath.Join(s.root, "agent.json"), "--workdir-root", s.devRoot)
	cmd.Dir = s.devHome
	var env []string
	for _, kv := range s.env {
		if k, _, _ := strings.Cut(kv, "="); k != "PATH" && k != "HOME" && k != "CLOOP_HOME" {
			env = append(env, kv)
		}
	}
	cmd.Env = append(env, "PATH="+s.devBin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+s.devHome, "CLOOP_HOME="+filepath.Join(s.devHome, ".cloop"))
	cmd.Stdout, cmd.Stderr = s.agentLog, s.agentLog
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	s.mu.Lock()
	s.agent = cmd
	s.mu.Unlock()
	admin := s.person(adminEmail)
	s.waitFor("the device to connect", 60*time.Second, func() bool {
		var out struct {
			Executors []struct {
				ID     string `json:"id"`
				Name   string `json:"name"`
				Status string `json:"status"`
			} `json:"executors"`
		}
		r := admin.call(http.MethodGet, "/api/executors", nil)
		if r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil {
			return false
		}
		for _, e := range out.Executors {
			if e.Name == deviceName && e.Status == "online" {
				s.executorID = e.ID
				return true
			}
		}
		return false
	})
}

// cleanup stops everything the scene started, by process group, and says
// what the hub and the agent logged if the test failed.
func (s *scene) cleanup() {
	s.fake.releaseHeld()
	s.mu.Lock()
	cmds := []*exec.Cmd{s.agent, s.hub}
	s.mu.Unlock()
	for _, c := range cmds {
		if c != nil && c.Process != nil {
			_ = syscall.Kill(-c.Process.Pid, syscall.SIGTERM)
		}
	}
	if s.hubDone != nil {
		select {
		case <-s.hubDone:
		case <-time.After(20 * time.Second):
		}
	}
	for _, c := range cmds {
		if c != nil && c.Process != nil {
			_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		}
	}
	// The workloads run in process groups of their own, under the agent's
	// work root.
	for _, pid := range s.workloadPIDs() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	if s.t.Failed() {
		s.t.Logf("hub log:\n%s", tail(s.hubLog.String(), 20000))
		s.t.Logf("agent log:\n%s", tail(s.agentLog.String(), 12000))
		for i, c := range s.fake.seen() {
			s.t.Logf("upstream request %d: %s %s task %d %q status %d stream %v ua %q", i+1, c.Method, c.Path,
				c.TaskID, c.TaskTitle, c.Status, c.Stream, c.UserAgent)
		}
	}
	if os.Getenv(keepEnv) == "1" {
		s.t.Logf("kept the suite's directory at %s", s.root)
		return
	}
	_ = os.RemoveAll(s.root)
}

// waitFor polls cond until it holds or timeout passes.
func (s *scene) waitFor(what string, timeout time.Duration, cond func() bool) {
	s.t.Helper()
	if !s.eventually(timeout, cond) {
		s.t.Fatalf("timed out after %s waiting for %s", timeout, what)
	}
}

// eventually reports whether cond held within timeout.
func (s *scene) eventually(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-s.ctx.Done():
			return false
		case <-time.After(150 * time.Millisecond):
		}
	}
	return true
}

// ── people ───────────────────────────────────────────────────────────────────

// person is somebody signed in to the hub: a browser holding their session.
type person struct {
	s      *scene
	email  string
	client *http.Client
	// idx is the index the project answers to for them, which depends on
	// which projects they see; -1 until asked.
	idx int
}

// person returns email's browser, signing them in the first time.
func (s *scene) person(email string) *person {
	s.t.Helper()
	if p := s.people[email]; p != nil {
		return p
	}
	s.idp.SetIdentity(email, engineering)
	jar, err := cookiejar.New(nil)
	if err != nil {
		s.t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 3 * time.Minute}
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, s.base+"/", nil)
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := c.Do(req)
	if err != nil {
		s.t.Fatalf("sign %s in: %v", email, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/" {
		s.t.Fatalf("signing %s in ended at %s with %d", email, resp.Request.URL, resp.StatusCode)
	}
	p := &person{s: s, email: email, client: c, idx: -1}
	s.people[email] = p
	return p
}

// response is one answer from the hub.
type response struct {
	status int
	body   []byte
}

func (r response) String() string {
	return fmt.Sprintf("HTTP %d: %s", r.status, tail(string(r.body), 3000))
}

func (r response) decode(t *testing.T, out any) {
	t.Helper()
	if err := json.Unmarshal(r.body, out); err != nil {
		t.Fatalf("decode %s: %v", r, err)
	}
}

// call sends one request as p, with the hub's origin, as the dashboard does.
func (p *person) call(method, path string, body any) response {
	p.s.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			p.s.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(p.s.ctx, method, p.s.base+path, rd)
	if err != nil {
		p.s.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", p.s.base)
	resp, err := p.client.Do(req)
	if err != nil {
		return response{body: []byte(err.Error())}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return response{status: resp.StatusCode, body: data}
}

// must is call that fails the test on any status but want.
func (p *person) must(want int, method, path string, body any) response {
	p.s.t.Helper()
	r := p.call(method, path, body)
	if r.status != want {
		p.s.t.Fatalf("%s %s as %s: %s, want HTTP %d", method, path, p.email, r, want)
	}
	return r
}

// project is the index the project answers to for p: an index into the
// projects p sees.
func (p *person) project() int {
	p.s.t.Helper()
	if p.idx >= 0 {
		return p.idx
	}
	var out struct {
		Indices map[string]int `json:"indices"`
	}
	p.must(http.StatusOK, http.MethodGet, "/api/projects?indices=1", nil).decode(p.s.t, &out)
	idx, ok := out.Indices[p.s.proj]
	if !ok {
		p.s.t.Fatalf("%s cannot see the project %s: %v", p.email, p.s.proj, out.Indices)
	}
	p.idx = idx
	return idx
}

// task is one task as the hub reports it.
type task struct {
	ID          int    `json:"id"`
	Title       string `json:"title"`
	Status      string `json:"status"`
	Result      string `json:"result"`
	Annotations []struct {
		Author string `json:"author"`
		Text   string `json:"text"`
	} `json:"annotations"`
}

// tasks reads the project's plan through the hub, as p.
func (s *scene) tasks(p *person) []task {
	s.t.Helper()
	r := p.must(http.StatusOK, http.MethodGet, fmt.Sprintf("/api/state?project_idx=%d", p.project()), nil)
	var st struct {
		Plan struct {
			Tasks []task `json:"tasks"`
		} `json:"plan"`
	}
	r.decode(s.t, &st)
	return st.Plan.Tasks
}

// taskByID is task id of the project's plan, as p reads it.
func (s *scene) taskByID(p *person, id int) task {
	for _, tk := range s.tasks(p) {
		if tk.ID == id {
			return tk
		}
	}
	return task{}
}

// addTask adds a task as p and returns its id.
func (s *scene) addTask(p *person, title string) int {
	s.t.Helper()
	before := map[int]bool{}
	for _, tk := range s.tasks(p) {
		before[tk.ID] = true
	}
	p.must(http.StatusOK, http.MethodPost, fmt.Sprintf("/api/tasks?project_idx=%d", p.project()),
		map[string]any{"title": title, "description": "Write the line the title asks for into greeting.txt."})
	for _, tk := range s.tasks(p) {
		if !before[tk.ID] && tk.Title == title {
			return tk.ID
		}
	}
	s.t.Fatalf("the hub did not add task %q", title)
	return 0
}

// startRun asks the hub to start the project's run as p.
func (s *scene) startRun(p *person) response {
	s.t.Helper()
	return p.call(http.MethodPost, fmt.Sprintf("/api/run?project_idx=%d", p.project()), map[string]any{})
}

// waitTask waits for task id to reach a status in want, failing on any other
// final one.
func (s *scene) waitTask(p *person, id int, timeout time.Duration, want ...string) task {
	s.t.Helper()
	var got task
	s.waitFor(fmt.Sprintf("task %d to end %v", id, want), timeout, func() bool {
		got = s.taskByID(p, id)
		for _, w := range want {
			if got.Status == w {
				return true
			}
		}
		switch got.Status {
		case "done", "failed", "skipped", "timed_out":
			s.t.Fatalf("task %d ended %s, want %v: %s %+v", id, got.Status, want, got.Result, got.Annotations)
		}
		return false
	})
	return got
}

// waitIdle waits for the project's run to be over.
func (s *scene) waitIdle(p *person) {
	s.t.Helper()
	s.waitFor("the project's run to end", 2*time.Minute, func() bool {
		var out struct {
			Projects []struct {
				Path    string `json:"path"`
				Status  string `json:"status"`
				Running bool   `json:"running"`
			} `json:"projects"`
		}
		r := p.call(http.MethodGet, "/api/projects", nil)
		if r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil {
			return false
		}
		for _, pr := range out.Projects {
			if pr.Path == s.proj {
				return !pr.Running && pr.Status != "running" && pr.Status != "starting" && pr.Status != "evolving"
			}
		}
		return false
	})
	// And the hub has nothing of the run left open: no handle, no open
	// session, no run owner.
	s.waitFor("the hub to settle the run", time.Minute, func() bool {
		return s.count(s.controlPlane(), `SELECT COUNT(*) FROM executor_handles`) == 0 &&
			s.count(s.controlPlane(), `SELECT COUNT(*) FROM hub_owners WHERE kind = 'run'`) == 0
	})
}

// ── the databases ────────────────────────────────────────────────────────────

func (s *scene) controlPlane() string { return filepath.Join(s.hubDir, ".cloop", "state.db") }
func (s *scene) projectDB() string    { return filepath.Join(s.proj, ".cloop", "state.db") }

// query runs a read-only query on the database at path and returns every row,
// each column as a string.
func (s *scene) query(path, q string, args ...any) [][]string {
	s.t.Helper()
	rows, err := tryQuery(path, q, args...)
	if err != nil {
		s.t.Fatalf("query %q on %s: %v", q, path, err)
	}
	return rows
}

func tryQuery(path, q string, args ...any) ([][]string, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out [][]string
	for rows.Next() {
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make([]string, len(cols))
		for i, v := range vals {
			row[i] = v.String
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// count runs a COUNT query; an error counts as -1.
func (s *scene) count(path, q string, args ...any) int {
	rows, err := tryQuery(path, q, args...)
	if err != nil || len(rows) != 1 {
		return -1
	}
	n, err := strconv.Atoi(rows[0][0])
	if err != nil {
		return -1
	}
	return n
}

// ── processes ────────────────────────────────────────────────────────────────

// workloadPIDs are the processes running in the device's work root: the
// `cloop run` a workload is, and anything it started there. Matched by
// working directory, never by command line, which would match the shell that
// looks.
func (s *scene) workloadPIDs() []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		cwd, err := os.Readlink(filepath.Join("/proc", e.Name(), "cwd"))
		if err == nil && (cwd == s.devRoot || strings.HasPrefix(cwd, s.devRoot+string(os.PathSeparator))) {
			out = append(out, pid)
		}
	}
	return out
}

// environ reads a process's environment, one variable per entry.
func environ(pid int) map[string]string {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, kv := range strings.Split(string(raw), "\x00") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[k] = v
		}
	}
	return out
}

// ── small things ─────────────────────────────────────────────────────────────

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func appendFile(t *testing.T, path, content string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
}

func randomHex(r *rand.Rand, n int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = digits[r.IntN(len(digits))]
	}
	return string(b)
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
