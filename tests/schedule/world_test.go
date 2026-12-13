package schedule_test

// world_test.go: the hub processes the suite starts, the people signed in to
// them, the stand-in harness, and the clock the hubs fire schedules by.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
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
	// The SQLite driver the suite reads the hubs' databases with.
	_ "github.com/blechschmidt/cloop/pkg/statedb"
)

// The people the suite signs in as.
const (
	// adminEmail administers the hub (ui.oidc.admin_emails).
	adminEmail = "admin@example.com"
	// mariaEmail is nobody on the hub until a project is shared with her.
	mariaEmail = "maria@example.com"
)

// holdMarker in a task's title makes the stand-in harness hold that task
// while .e2e/hold exists in the project.
const holdMarker = "[hold]"

// stubClaude stands in for Claude Code. Asked for its sign-in, it says it is
// signed in. Given a task, it finds the task's id in the prompt, records the
// id and the Claude home it was given in .e2e/claude.log in the project,
// holds a task whose title carries holdMarker while .e2e/hold exists, and
// ends the turn with TASK_DONE. The project's directory is the one place a
// run on the hub's host may write, which is why everything goes there.
const stubClaude = `#!/bin/sh
if [ "$1" = auth ]; then
  echo '{"loggedIn": true, "authMethod": "claude.ai", "apiProvider": "firstParty"}'
  exit 0
fi
prompt=$(cat)
current=$(printf '%s\n' "$prompt" | sed -n '/^\*\*Task [0-9]/{p;q;}')
id=$(printf '%s\n' "$current" | sed -n 's/^\*\*Task \([0-9][0-9]*\):.*/\1/p')
[ -n "$id" ] || exit 0
mkdir -p .e2e
printf 'task=%s pid=%s home=%s\n' "$id" "$$" "${CLAUDE_CONFIG_DIR:-}" >> .e2e/claude.log
case "$current" in
*'` + holdMarker + `'*)
  if [ -e .e2e/hold ]; then
    printf '%s\n' "$id" > .e2e/holding
    while [ -e .e2e/hold ]; do sleep 1; done
  fi ;;
esac
echo "Did the scheduled work of task $id."
echo TASK_DONE
`

// world is the suite's hub, its projects and the people using it.
type world struct {
	t    *testing.T
	ctx  context.Context
	bin  string
	root string
	home string
	// hubDir is the hubs' directory: the control plane.
	hubDir string
	binDir string
	env    []string
	idp    *ssohubtest.IdP
	clock  *hubClock
	// projects are the projects the hubs serve, by name.
	projects map[string]string
	// signInPort is the port of the member the identity provider sends
	// people back to; a session is good on every member.
	signInPort int

	mu   sync.Mutex
	hubs []*hub
}

// hub is one `cloop ui` serving the hub directory.
type hub struct {
	port   int
	log    string
	cmd    *exec.Cmd
	exited chan struct{}
	// id is its member id, from /api/cluster.
	id string
}

func (h *hub) url() string { return fmt.Sprintf("http://127.0.0.1:%d", h.port) }

func (h *hub) String() string { return fmt.Sprintf("member :%d", h.port) }

// newWorld lays out the test's directory, the identity provider and the
// hub's control plane and projects. No hub is started.
func newWorld(t *testing.T, projects ...string) *world {
	t.Helper()
	optIn(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	root, err := os.MkdirTemp("", "cloop-schedule-")
	if err != nil {
		t.Fatal(err)
	}
	// Hubs key a project by its resolved path; compare against the same.
	if resolved, rerr := filepath.EvalSymlinks(root); rerr == nil {
		root = resolved
	}
	w := &world{t: t, ctx: ctx, bin: hubBinary(t), root: root, home: filepath.Join(root, "home"),
		hubDir: filepath.Join(root, "hub"), binDir: filepath.Join(root, "bin"), projects: map[string]string{}}
	t.Cleanup(w.cleanup)
	for _, d := range []string{w.home, w.hubDir, w.binDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	gitconfig := filepath.Join(w.home, ".gitconfig")
	writeFile(t, gitconfig, "[user]\n\tname = Schedules\n\temail = schedules@example.com\n"+
		"[init]\n\tdefaultBranch = main\n[safe]\n\tdirectory = *\n", 0o644)
	writeFile(t, filepath.Join(w.binDir, "claude"), stubClaude, 0o755)
	w.clock = &hubClock{t: t, path: filepath.Join(root, "clock")}
	w.clock.write()
	w.env = append(inherited(),
		"PATH="+w.binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+w.home,
		"CLOOP_HOME="+filepath.Join(w.home, ".cloop"),
		"NO_COLOR=1",
		"TERM=dumb",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+gitconfig,
		"GIT_TERMINAL_PROMPT=0",
		"CLOOP_SCHEDHUB_CLOCK_FILE="+w.clock.path,
	)

	w.idp = ssohubtest.NewIdP(t)
	w.signInPort = freePort(t)
	w.cli(w.hubDir, "init", "--provider", "mock", "--skip-clarify", "the hub's control plane")
	// The people sign in once, and the suite outlasts the windows a real hub
	// holds them to: sudo's, and the age of the claims a privileged call acts
	// on. The hubs run without CLOOP_SECRET_KEY, so they keep no refresh
	// token to re-check claims with, and past five minutes every admin call —
	// /api/cluster among them — is refused; a race build takes that long by
	// the two-member scene.
	appendFile(t, filepath.Join(w.hubDir, ".cloop", "config.yaml"), fmt.Sprintf(`
ui:
    oidc:
        enabled: true
        issuer: %s
        client_id: %s
        redirect_url: http://127.0.0.1:%d/auth/callback
        admin_emails: [%s]
        default_role: none
        sudo_max_age_minutes: 240
        max_claim_age_minutes: -1
`, w.idp.URL(), ssohubtest.ClientID, w.signInPort, adminEmail))
	for _, name := range projects {
		dir := filepath.Join(root, "projects", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		w.cli(dir, "init", "--provider", "claudecode", "--skip-clarify", "The "+name+" project")
		w.projects[name] = dir
	}
	return w
}

// inherited is the test's environment without anything that would make a
// spawned process behave differently from one on a fresh runner: cloop's own
// settings (an agent here inherits CLOOP_SECRET_KEY from the service it runs
// under), Claude, Copilot and GitHub credentials, proxies and trust roots.
func inherited() []string {
	var out []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(name)
		switch {
		case strings.HasPrefix(upper, "CLOOP_"), strings.HasPrefix(upper, "CLAUDE"),
			strings.HasPrefix(upper, "ANTHROPIC_"), strings.HasPrefix(upper, "COPILOT_"),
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

// cli runs a cloop command in dir to completion and returns what it printed;
// a failure fails the test.
func (w *world) cli(dir string, args ...string) string {
	w.t.Helper()
	ctx, cancel := context.WithTimeout(w.ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.bin, args...)
	cmd.Dir, cmd.Env = dir, w.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		w.t.Fatalf("cloop %s in %s: %v\n%s", strings.Join(args, " "), dir, err, out)
	}
	return string(out)
}

// startHub starts a member on port (0: a free one) and waits for it to
// answer. Every member serves every project.
func (w *world) startHub(port int) *hub {
	w.t.Helper()
	if port == 0 {
		port = freePort(w.t)
	}
	h := &hub{port: port, log: filepath.Join(w.root, fmt.Sprintf("hub-%d-%d.log", port, len(w.hubs)+1)),
		exited: make(chan struct{})}
	args := []string{"ui", "--listen", "127.0.0.1", "--port", strconv.Itoa(port), "--no-browser"}
	for _, name := range sortedKeys(w.projects) {
		args = append(args, "--projects", w.projects[name])
	}
	f, err := os.Create(h.log)
	if err != nil {
		w.t.Fatal(err)
	}
	cmd := exec.Command(w.bin, args...)
	cmd.Dir, cmd.Env = w.hubDir, w.env
	cmd.Stdout, cmd.Stderr = f, f
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		f.Close()
		w.t.Fatal(err)
	}
	h.cmd = cmd
	go func() {
		_ = cmd.Wait()
		f.Close()
		close(h.exited)
	}()
	w.mu.Lock()
	w.hubs = append(w.hubs, h)
	w.mu.Unlock()
	w.eventually(h.String()+" to answer", 90*time.Second, func() bool {
		select {
		case <-h.exited:
			w.t.Fatalf("%s exited while starting:\n%s", h, tail(readFile(h.log), 6000))
		default:
		}
		resp, err := http.Get(h.url() + "/healthz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	return h
}

// stopHub stops a member as an operator does, with SIGTERM, and waits for it
// to exit.
func (w *world) stopHub(h *hub) {
	w.t.Helper()
	_ = syscall.Kill(h.cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-h.exited:
	case <-time.After(60 * time.Second):
		w.t.Fatalf("%s did not exit within a minute of SIGTERM", h)
	}
}

// killHub kills a member outright, as a crash or an OOM kill would: the hub
// process alone.
func (w *world) killHub(h *hub) {
	w.t.Helper()
	_ = syscall.Kill(h.cmd.Process.Pid, syscall.SIGKILL)
	select {
	case <-h.exited:
	case <-time.After(30 * time.Second):
		w.t.Fatalf("%s did not exit after SIGKILL", h)
	}
}

func (w *world) cleanup() {
	w.mu.Lock()
	hubs := append([]*hub(nil), w.hubs...)
	w.mu.Unlock()
	for _, h := range hubs {
		if h.cmd == nil || h.cmd.Process == nil {
			continue
		}
		select {
		case <-h.exited:
			continue
		default:
		}
		// The group: the member and the runs it started.
		_ = syscall.Kill(-h.cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-h.exited:
		case <-time.After(20 * time.Second):
			_ = syscall.Kill(-h.cmd.Process.Pid, syscall.SIGKILL)
			<-h.exited
		}
	}
	for _, h := range hubs {
		if h.cmd != nil && h.cmd.Process != nil {
			_ = syscall.Kill(-h.cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	if w.t.Failed() {
		for _, h := range hubs {
			w.t.Logf("log of %s (%s):\n%s", h, filepath.Base(h.log), tail(readFile(h.log), 20000))
		}
		for name, dir := range w.projects {
			if log := readFile(filepath.Join(dir, ".e2e", "claude.log")); log != "" {
				w.t.Logf("the harness in %s:\n%s", name, log)
			}
		}
	}
	if os.Getenv(keepEnv) == "1" {
		w.t.Logf("kept the suite's directory at %s", w.root)
		return
	}
	_ = os.RemoveAll(w.root)
}

// eventually polls cond until it holds or timeout passes.
func (w *world) eventually(what string, timeout time.Duration, cond func() bool) {
	w.t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			w.t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		select {
		case <-w.ctx.Done():
			w.t.Fatalf("cancelled waiting for %s", what)
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// ── the clock ────────────────────────────────────────────────────────────────

// hubClock is the clock the hubs fire schedules by: the wall clock plus the
// offset its file holds, which schedhub reads at every look.
type hubClock struct {
	t      *testing.T
	path   string
	mu     sync.Mutex
	offset time.Duration
}

// now is the time the hubs fire schedules by.
func (c *hubClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset).UTC()
}

// moveTo moves the clock forward to at: from the moment it returns, the hubs
// read at, plus the wall-clock time since.
func (c *hubClock) moveTo(at time.Time) {
	c.t.Helper()
	c.mu.Lock()
	now := time.Now()
	if cur := now.Add(c.offset); !at.After(cur) {
		c.mu.Unlock()
		c.t.Fatalf("the clock only moves forward: it reads %s, and was asked for %s", cur.UTC(), at.UTC())
	}
	c.offset = at.Sub(now)
	c.mu.Unlock()
	c.write()
	c.t.Logf("clock: %s", at.UTC().Format(time.RFC3339))
}

// write replaces the clock's file in one rename, so a hub never reads half
// of it.
func (c *hubClock) write() {
	c.t.Helper()
	c.mu.Lock()
	text := strconv.FormatInt(int64(c.offset), 10)
	c.mu.Unlock()
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text+"\n"), 0o644); err != nil {
		c.t.Fatal(err)
	}
	if err := os.Rename(tmp, c.path); err != nil {
		c.t.Fatal(err)
	}
}

// ── people and requests ──────────────────────────────────────────────────────

// person is somebody signed in to the hub: a browser holding their session.
type person struct {
	w      *world
	email  string
	client *http.Client
}

// signIn signs email in at the member on signInPort through the identity
// provider and returns the browser. Cookies are per host, not per port, so
// the session it holds is presented to every member.
func (w *world) signIn(email string) *person {
	w.t.Helper()
	w.idp.SetIdentity(email)
	jar, err := cookiejar.New(nil)
	if err != nil {
		w.t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 3 * time.Minute}
	base := fmt.Sprintf("http://127.0.0.1:%d", w.signInPort)
	req, err := http.NewRequestWithContext(w.ctx, http.MethodGet, base+"/", nil)
	if err != nil {
		w.t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := c.Do(req)
	if err != nil {
		w.t.Fatalf("sign %s in: %v", email, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/" {
		w.t.Fatalf("signing %s in ended at %s with %d", email, resp.Request.URL, resp.StatusCode)
	}
	return &person{w: w, email: email, client: c}
}

// response is one answer from the hub.
type response struct {
	status int
	body   []byte
}

func (r response) String() string {
	return fmt.Sprintf("HTTP %d: %s", r.status, tail(string(r.body), 2000))
}

// decode reads the answer into out.
func (r response) decode(t *testing.T, out any) {
	t.Helper()
	if err := json.Unmarshal(r.body, out); err != nil {
		t.Fatalf("decode %s: %v", r, err)
	}
}

// call sends one request to the member at base as p, with the origin the
// member serves the dashboard at, as a browser does.
func (p *person) call(base, method, path string, body any) response {
	p.w.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			p.w.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(p.w.ctx, method, base+path, rd)
	if err != nil {
		p.w.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", base)
	resp, err := p.client.Do(req)
	if err != nil {
		return response{status: 0, body: []byte(err.Error())}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return response{status: resp.StatusCode, body: data}
}

// must is call that fails the test on any status but want.
func (p *person) must(want int, base, method, path string, body any) response {
	p.w.t.Helper()
	r := p.call(base, method, path, body)
	if r.status != want {
		p.w.t.Fatalf("%s %s as %s: %s, want HTTP %d", method, path, p.email, r, want)
	}
	return r
}

// projectIdx is the index the project answers to for p.
func (p *person) projectIdx(base, name string) int {
	p.w.t.Helper()
	path, ok := p.w.projects[name]
	if !ok {
		p.w.t.Fatalf("no project %s", name)
	}
	var out struct {
		Indices map[string]int `json:"indices"`
	}
	p.must(http.StatusOK, base, http.MethodGet, "/api/projects?indices=1", nil).decode(p.w.t, &out)
	idx, ok := out.Indices[path]
	if !ok {
		p.w.t.Fatalf("%s cannot see the project %s (%s): %v", p.email, name, path, out.Indices)
	}
	return idx
}

// ── schedules ────────────────────────────────────────────────────────────────

// scheduleSpec is a schedule as the API takes it.
type scheduleSpec struct {
	Name     string           `json:"name"`
	Cron     string           `json:"cron"`
	TZ       string           `json:"tz"`
	Enabled  bool             `json:"enabled"`
	Template scheduleTemplate `json:"template"`
	Overlap  string           `json:"overlap,omitempty"`
	Missed   string           `json:"missed,omitempty"`
}

type scheduleTemplate struct {
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// scheduleView is a schedule as the API shows it.
type scheduleView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Owner     string    `json:"owner"`
	Enabled   bool      `json:"enabled"`
	NextRunAt time.Time `json:"next_run_at"`
	Note      string    `json:"note"`
}

// firing is one firing as the schedule's history shows it.
type firing struct {
	FireAt    time.Time `json:"fire_at"`
	Outcome   string    `json:"outcome"`
	TaskID    int       `json:"task_id"`
	Run       string    `json:"run"`
	Reason    string    `json:"reason"`
	Late      bool      `json:"late"`
	Coalesced int       `json:"coalesced"`
	ActsFor   string    `json:"acts_for"`
}

func (f firing) String() string {
	s := fmt.Sprintf("%s %s", f.FireAt.UTC().Format(time.RFC3339), f.Outcome)
	if f.TaskID != 0 {
		s += fmt.Sprintf(" task %d", f.TaskID)
	}
	if f.Run != "" {
		s += " run " + f.Run
	}
	if f.Late {
		s += " late"
	}
	if f.Coalesced != 0 {
		s += fmt.Sprintf(" covering %d more", f.Coalesced)
	}
	if f.Reason != "" {
		s += " (" + f.Reason + ")"
	}
	return s
}

// schedules is one project's schedules, as one person sees them on one member.
type schedules struct {
	p    *person
	base string
	idx  int
	name string
}

// schedulesOf is project name's schedules, as p sees them on the member at
// base.
func (p *person) schedulesOf(base, name string) *schedules {
	return &schedules{p: p, base: base, idx: p.projectIdx(base, name), name: name}
}

func (s *schedules) path(rest string) string {
	return fmt.Sprintf("/api/projects/%d/schedules%s", s.idx, rest)
}

// create adds a schedule and returns it.
func (s *schedules) create(spec scheduleSpec) scheduleView {
	s.p.w.t.Helper()
	var out struct {
		Schedule scheduleView `json:"schedule"`
	}
	s.p.must(http.StatusCreated, s.base, http.MethodPost, s.path(""), spec).decode(s.p.w.t, &out)
	return out.Schedule
}

// get reads one schedule.
func (s *schedules) get(id string) scheduleView {
	s.p.w.t.Helper()
	var out struct {
		Schedule scheduleView `json:"schedule"`
	}
	s.p.must(http.StatusOK, s.base, http.MethodGet, s.path("/"+id), nil).decode(s.p.w.t, &out)
	return out.Schedule
}

// remove deletes a schedule, so it fires no more while later scenes move the
// clock.
func (s *schedules) remove(id string) {
	s.p.w.t.Helper()
	s.p.must(http.StatusOK, s.base, http.MethodDelete, s.path("/"+id), nil)
}

// history is a schedule's firings, oldest first.
func (s *schedules) history(id string) []firing {
	s.p.w.t.Helper()
	var out struct {
		Firings []firing `json:"firings"`
	}
	s.p.must(http.StatusOK, s.base, http.MethodGet, s.path("/"+id+"/history?limit=100"), nil).decode(s.p.w.t, &out)
	for i, j := 0, len(out.Firings)-1; i < j; i, j = i+1, j-1 {
		out.Firings[i], out.Firings[j] = out.Firings[j], out.Firings[i]
	}
	return out.Firings
}

// waitFiring waits for the schedule's firing at at to be settled — its
// outcome final and, for one that created a task, its run decided — and
// returns it.
func (s *schedules) waitFiring(id string, at time.Time) firing {
	s.p.w.t.Helper()
	var got firing
	s.p.w.eventually(fmt.Sprintf("schedule %s's firing at %s to be settled", id, at.UTC().Format(time.RFC3339)),
		90*time.Second, func() bool {
			for _, f := range s.history(id) {
				if !f.FireAt.Equal(at) {
					continue
				}
				got = f
				switch {
				case f.Outcome == "pending":
					return false
				case f.Outcome == "created":
					return f.Run != "" && f.Run != "due" && f.Run != "deciding"
				}
				return true
			}
			return false
		})
	s.p.w.t.Logf("%s: %s", s.name, got)
	return got
}

// ── what the databases hold ──────────────────────────────────────────────────

// queryRow runs a query on a database, read-only, and scans one row.
func queryRow(path, query string, args []any, dest ...any) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	return db.QueryRow(query, args...).Scan(dest...)
}

// controlPlane is the path of the hubs' own database.
func (w *world) controlPlane() string { return filepath.Join(w.hubDir, ".cloop", "state.db") }

// projectDB is the path of a project's database.
func (w *world) projectDB(name string) string {
	return filepath.Join(w.projects[name], ".cloop", "state.db")
}

// task is a task a schedule created, as its project's database holds it.
type task struct {
	ID       int
	Status   string
	Executor string
	FireAt   string
}

// scheduleTasks lists the tasks of a schedule in a project, by id.
func (w *world) scheduleTasks(name, scheduleID string) []task {
	w.t.Helper()
	db, err := sql.Open("sqlite", "file:"+w.projectDB(name)+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		w.t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT id, status, executor_id, COALESCE(fire_at, '') FROM plan_tasks WHERE schedule_id = ?
		ORDER BY id`,
		scheduleID)
	if err != nil {
		w.t.Fatalf("read %s's tasks: %v", name, err)
	}
	defer rows.Close()
	var out []task
	for rows.Next() {
		var tk task
		if err := rows.Scan(&tk.ID, &tk.Status, &tk.Executor, &tk.FireAt); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, tk)
	}
	if err := rows.Err(); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// waitTaskDone waits for a task of project name to be done.
func (w *world) waitTaskDone(name string, id int) {
	w.t.Helper()
	w.eventually(fmt.Sprintf("task %d of %s to be done", id, name), 2*time.Minute, func() bool {
		var status string
		err := queryRow(w.projectDB(name), `SELECT status FROM plan_tasks WHERE id = ?`, []any{id}, &status)
		return err == nil && status == "done"
	})
}

// waitNoRun waits until no member holds a run of project name.
func (w *world) waitNoRun(name string) {
	w.t.Helper()
	w.eventually("no run of "+name, 2*time.Minute, func() bool {
		var n int
		err := queryRow(w.controlPlane(), `SELECT COUNT(*) FROM hub_owners WHERE kind = 'run' AND key = ?`,
			[]any{w.projects[name]}, &n)
		return err == nil && n == 0
	})
}

// harnessRuns are the lines the stand-in harness logged in project name.
func (w *world) harnessRuns(name string) []string {
	var out []string
	for _, line := range strings.Split(readFile(filepath.Join(w.projects[name], ".e2e", "claude.log")), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// ── small things ─────────────────────────────────────────────────────────────

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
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
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
}

func readFile(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// escapePath escapes one path segment.
func escapePath(s string) string { return url.PathEscape(s) }
