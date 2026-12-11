package egressinject_test

// The scene: a hub, a project on its container executor, and the services
// upstream.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// sandboxUID is the uid the container driver runs a sandbox as when the hub
// runs as root: never root. The project's tree is handed to it.
const sandboxUID = 1000

// sandboxUser is the uid the sandbox runs as: the owner of the project's
// directory, which is this process's uid unless it runs as root.
func sandboxUser() int {
	if os.Geteuid() == 0 {
		return sandboxUID
	}
	return os.Getuid()
}

type scene struct {
	t   *testing.T
	bin string

	root     string // the test's directory
	home     string // the hub's HOME
	hubDir   string
	proj     string
	docs     string // the credentials' documents, until they are stored
	repos    string // the forges' repositories
	env      []string
	token    string
	port     int
	base     string
	hub      *exec.Cmd
	hubLog   *lockedBuffer
	image    string
	executor string
	up       *upstreams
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

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// bridgeGateway is the default docker bridge's address on this machine: a
// private address the hub reaches and a sandbox on an --internal network
// does not.
func bridgeGateway(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("docker", "network", "inspect", "bridge",
		"--format", "{{(index .IPAM.Config 0).Gateway}}").Output()
	ip := net.ParseIP(strings.TrimSpace(string(out)))
	if err != nil || ip == nil || ip.To4() == nil {
		t.Skipf("no default docker bridge to put the services on: %v %q", err, out)
	}
	return ip.String()
}

func newScene(t *testing.T) *scene {
	t.Helper()
	s := &scene{t: t, bin: cloopBinary(t), token: "egressinject-" + randomHex(t, 16), hubLog: &lockedBuffer{}}
	s.root = t.TempDir()
	if os.Getenv("CLOOP_EGRESSINJECT_KEEP") == "1" {
		dir, err := os.MkdirTemp("", "cloop-egressinject-keep-*")
		if err != nil {
			t.Fatal(err)
		}
		s.root = dir
		t.Logf("keeping the test's directory: %s", dir)
	}
	s.home = filepath.Join(s.root, "home")
	s.hubDir = filepath.Join(s.root, "hub")
	s.proj = filepath.Join(s.root, "shop")
	s.docs = filepath.Join(s.root, "credential-documents")
	s.repos = filepath.Join(s.root, "forges")
	for _, d := range []string{s.home, s.hubDir, s.proj, s.docs, s.repos} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(s.docs, 0o700); err != nil {
		t.Fatal(err)
	}
	gitconfig := filepath.Join(s.home, ".gitconfig")
	writeFile(t, gitconfig, "[user]\n\tname = E2E\n\temail = e2e@egressinject.invalid\n[safe]\n\tdirectory = *\n")
	// Nothing of the environment this runs in: no inherited CLOOP_*, Claude
	// or GitHub variable — an agent running the suite inherits its own hub's
	// secret key — and a secret key of the hub's own, which it needs to seal
	// what it stores.
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(name, "CLOOP_"), strings.HasPrefix(name, "CLAUDE_"), strings.HasPrefix(name, "ANTHROPIC_"),
			strings.HasPrefix(name, "COPILOT_"), name == "GH_TOKEN", name == "GITHUB_TOKEN", name == "HOME",
			strings.HasPrefix(strings.ToUpper(name), "HTTP_PROXY"), strings.HasPrefix(strings.ToUpper(name), "HTTPS_PROXY"),
			strings.HasPrefix(strings.ToUpper(name), "NO_PROXY"), strings.HasPrefix(strings.ToUpper(name), "ALL_PROXY"):
			continue
		}
		s.env = append(s.env, kv)
	}
	s.env = append(s.env,
		"HOME="+s.home,
		// The hub trusts the upstreams' CA among its system roots, as an
		// organisation's hub trusts its own CA: a request to a bound host
		// that no binding covers is verified against the system roots alone,
		// and without this would never reach the service to show what it
		// carried.
		"SSL_CERT_FILE="+filepath.Join(s.root, "hub-roots.pem"),
		"CLOOP_HOME="+filepath.Join(s.home, ".cloop"),
		"CLOOP_UI_TOKEN="+s.token,
		"CLOOP_SECRET_KEY=egressinject-"+randomHex(t, 24),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+gitconfig,
		"NO_COLOR=1",
	)
	return s
}

// cloop runs the cloop under test in dir and returns its output.
func (s *scene) cloop(dir string, args ...string) string {
	s.t.Helper()
	out, err := s.cloopErr(dir, args...)
	if err != nil {
		s.t.Fatalf("cloop %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (s *scene) cloopErr(dir string, args ...string) (string, error) {
	cmd := exec.Command(s.bin, args...)
	cmd.Dir, cmd.Env = dir, s.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// hubArgs are the flags that send a terminal command to the scene's hub.
func (s *scene) hubArgs() []string { return []string{"--hub", s.base, "--token", s.token} }

// startHub configures and starts the hub: strict, a container executor whose
// sandboxes are on an internal network, and the egress proxy on every
// interface — the address an internal bridge's gateway answers on. The
// dashboard itself listens on loopback.
func (s *scene) startHub() {
	t := s.t
	s.cloop(s.hubDir, "init", "--provider", "mock", "--skip-clarify", "hub")
	f, err := os.OpenFile(filepath.Join(s.hubDir, ".cloop", "config.yaml"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, "\nexecutors:\n"+
		"    allow_host_process: false\n"+
		"    container:\n        enabled: true\n        runtime: docker\n        image: %s\n        network: bridge\n"+
		"        egress_filter:\n            enabled: true\n            internal: true\n"+
		"    egress:\n        enabled: true\n        listen_addr: \"0.0.0.0:0\"\n        max_session_minutes: 30\n"+
		"        default_max_bytes_down: 64m\n        default_max_bytes_up: 64m\n", s.image)
	_ = f.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.port = ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	s.base = "http://127.0.0.1:" + strconv.Itoa(s.port)
	cmd := exec.Command(s.bin, "ui", "--listen", "127.0.0.1", "--port", strconv.Itoa(s.port), "--no-browser",
		"--rate-limit", "500", "--rate-burst", "2000", "--projects", s.proj)
	cmd.Dir, cmd.Env = s.hubDir, s.env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout, cmd.Stderr = s.hubLog, s.hubLog
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s.hub = cmd
	t.Cleanup(s.stopHub)
	s.waitFor("the hub to answer", 90*time.Second, func() bool {
		code, _, _ := s.call("GET", "/api/executors", nil)
		return code == http.StatusOK
	})
	_, body, _ := s.call("GET", "/api/executors", nil)
	for _, e := range list(body, "executors") {
		if e["kind"] == "container" {
			s.executor = fmt.Sprint(e["id"])
		}
	}
	if s.executor == "" {
		t.Fatalf("the hub registered no container executor: %v", body)
	}
}

// stopHub stops the hub and whatever sandbox it left, and says what the hub
// logged if the test failed.
func (s *scene) stopHub() {
	if s.hub == nil || s.hub.Process == nil {
		return
	}
	_ = syscall.Kill(-s.hub.Process.Pid, syscall.SIGTERM)
	done := make(chan struct{})
	go func() { _, _ = s.hub.Process.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		_ = syscall.Kill(-s.hub.Process.Pid, syscall.SIGKILL)
		<-done
	}
	s.hub = nil
	if out, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=cloop.project="+s.proj).Output(); len(out) > 0 {
		for _, id := range strings.Fields(string(out)) {
			_ = exec.Command("docker", "rm", "-f", id).Run()
		}
	}
	if s.executor != "" {
		out, _ := exec.Command("docker", "network", "ls", "-q", "--filter", "name=cloop-sbx-").Output()
		for _, id := range strings.Fields(string(out)) {
			name, _ := exec.Command("docker", "network", "inspect", id, "--format", "{{.Name}}").Output()
			if strings.Contains(string(name), networkName(s.executor)) {
				_ = exec.Command("docker", "network", "rm", id).Run()
			}
		}
	}
	if s.t.Failed() {
		log := s.hubLog.String()
		if len(log) > 16000 {
			log = "…" + log[len(log)-16000:]
		}
		s.t.Logf("hub log:\n%s", log)
	}
}

// networkName mirrors the container driver's network naming closely enough
// to find the bridges this test's executor created.
func networkName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// call makes one request to the hub with its token.
func (s *scene) call(method, path string, body any) (int, map[string]any, string) {
	s.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, s.base+path, rd)
	req.Header.Set("Authorization", "Bearer "+s.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 2 * time.Minute}).Do(req)
	if err != nil {
		return 0, nil, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, string(raw)
}

func (s *scene) mustCall(want int, method, path string, body any) map[string]any {
	s.t.Helper()
	code, out, raw := s.call(method, path, body)
	if code != want {
		s.t.Fatalf("%s %s = HTTP %d, want %d: %s", method, path, code, want, raw)
	}
	return out
}

func list(m map[string]any, key string) []map[string]any {
	raw, _ := m[key].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		if e, ok := r.(map[string]any); ok {
			out = append(out, e)
		}
	}
	return out
}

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
		time.Sleep(250 * time.Millisecond)
	}
	return true
}

// idx is the project's index on the hub.
func (s *scene) idx() int {
	s.t.Helper()
	_, body, _ := s.call("GET", "/api/projects", nil)
	for i, p := range list(body, "projects") {
		if p["path"] == s.proj {
			if n, ok := p["idx"].(float64); ok {
				return int(n)
			}
			return i
		}
	}
	s.t.Fatalf("%s is not among the hub's projects: %v", s.proj, body)
	return -1
}

// setUpProject creates the project, gives the stand-in harness its targets,
// and hands the tree to the sandbox's user.
func (s *scene) setUpProject() {
	roots, _ := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	writeFile(s.t, filepath.Join(s.root, "hub-roots.pem"), string(roots)+"\n"+s.up.ca.pem)
	s.cloop(s.proj, "init", "--provider", "claudecode", "--skip-clarify", "Use the services this project's credentials are bound to")
	writeFile(s.t, filepath.Join(s.proj, ".e2e", "targets.sh"), s.up.targets())
	writeFile(s.t, filepath.Join(s.proj, ".e2e", "fakes-ca.pem"), s.up.ca.pem)
	s.ownProject()
}

// ownProject hands the project's tree to the sandbox's user, when this runs
// as root: the sandbox never runs as root.
func (s *scene) ownProject() {
	if os.Geteuid() != 0 {
		return
	}
	err := filepath.WalkDir(s.proj, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(path, sandboxUID, sandboxUID)
	})
	if err != nil {
		s.t.Fatal(err)
	}
}

// grantHarness gives the project the Claude credential a sandboxed claudecode
// run needs, as an operator does; the stand-in harness ignores it. It is
// made of parts, so no literal here looks like a token to a secret scanner.
func (s *scene) grantHarness() {
	token := "sk-" + "ant-oat01-" + strings.Repeat("egressInject", 4) + "Qx7_Lm2-Pz9"
	payload, _ := json.Marshal(map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": token})
	s.cloop(s.hubDir, "secret", "mint", "egressinject-claude", "--kind", "env", "--value", string(payload))
	s.cloop(s.hubDir, "secret", "grant", "egressinject-claude", "--to", "project:"+s.proj,
		"--env-keys", "CLAUDE_CODE_OAUTH_TOKEN", "--ttl", "2h")
}

// grantEgress grants the project the upstreams' address and ports: they are
// private, and the proxy dials a private address only where a grant names
// it.
func (s *scene) grantEgress() {
	ports := make([]string, 0, len(s.up.ports()))
	for _, p := range s.up.ports() {
		ports = append(ports, strconv.Itoa(p))
	}
	s.cloop(s.hubDir, "egress", "grant", "--to", "project:"+s.proj, "--cidrs", s.up.host+"/32",
		"--ports", strings.Join(ports, ","), "--ttl", "2h")
}

// store stores a proxy-only credential through the hub, from a document the
// way `cloop secret add --egress-only --file` takes one, and removes the
// document.
func (s *scene) store(name string, doc map[string]any) {
	s.t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		s.t.Fatal(err)
	}
	path := filepath.Join(s.docs, name+".json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		s.t.Fatal(err)
	}
	defer os.Remove(path)
	s.cloop(s.root, append([]string{"secret", "add", name, "--egress-only", "--shared", "--file", path}, s.hubArgs()...)...)
}

// bind binds a stored credential to the project's destinations, through the
// hub.
func (s *scene) bind(name string, dests ...string) {
	s.t.Helper()
	s.cloop(s.root, append(append([]string{"project", "egress", "bind", s.proj, name}, dests...), s.hubArgs()...)...)
}

// task is one task as the hub reports it.
type task struct {
	ID     int    `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Result string `json:"result"`
}

func (s *scene) tasks() []task {
	s.t.Helper()
	code, _, raw := s.call("GET", fmt.Sprintf("/api/state?project_idx=%d", s.idx()), nil)
	if code != http.StatusOK {
		s.t.Fatalf("read the project's state = HTTP %d: %s", code, raw)
	}
	var st struct {
		Plan struct {
			Tasks []task `json:"tasks"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		s.t.Fatalf("read the project's state: %v", err)
	}
	return st.Plan.Tasks
}

// addTask adds a task through the hub and returns its id.
func (s *scene) addTask(title string) int {
	s.t.Helper()
	before := map[int]bool{}
	for _, tk := range s.tasks() {
		before[tk.ID] = true
	}
	s.mustCall(http.StatusOK, "POST", fmt.Sprintf("/api/tasks?project_idx=%d", s.idx()),
		map[string]any{"title": title, "description": "Use the bound services as the stand-in harness does."})
	for _, tk := range s.tasks() {
		if !before[tk.ID] && tk.Title == title {
			return tk.ID
		}
	}
	s.t.Fatalf("the hub did not add task %q", title)
	return 0
}

func (s *scene) taskByID(id int) task {
	for _, tk := range s.tasks() {
		if tk.ID == id {
			return tk
		}
	}
	return task{}
}

// run starts the project's run on its executor.
func (s *scene) run() {
	s.t.Helper()
	s.ownProject()
	s.mustCall(http.StatusOK, "POST", fmt.Sprintf("/api/projects/%d/run", s.idx()), map[string]any{})
}

// waitDone waits for task id to end done, and for the run to end.
func (s *scene) waitDone(id int, timeout time.Duration) {
	s.t.Helper()
	s.waitFor(fmt.Sprintf("task %d to end", id), timeout, func() bool {
		switch tk := s.taskByID(id); tk.Status {
		case "done":
			return true
		case "failed", "skipped", "timed_out":
			s.t.Fatalf("task %d ended %s: %s", id, tk.Status, tk.Result)
		}
		return false
	})
	s.waitFor("the run to end", 2*time.Minute, func() bool {
		_, body, _ := s.call("GET", "/api/projects", nil)
		for _, p := range list(body, "projects") {
			if p["path"] == s.proj {
				st := fmt.Sprint(p["status"])
				return st != "running" && st != "evolving" && st != "starting"
			}
		}
		return false
	})
}

// sandbox is the container the project's run is in.
func (s *scene) sandbox() string {
	s.t.Helper()
	out, err := exec.Command("docker", "ps", "-q", "--filter", "label=cloop.managed=true",
		"--filter", "label=cloop.project="+s.proj).Output()
	ids := strings.Fields(string(out))
	if err != nil || len(ids) != 1 {
		s.t.Fatalf("want one sandbox for the project, found %v (%v)", ids, err)
	}
	return ids[0]
}

// attachments are the task's attachments, read back through the hub, by
// name.
func (s *scene) attachments(id int) map[string][]byte {
	s.t.Helper()
	out := map[string][]byte{}
	idx := s.idx()
	body := s.mustCall(http.StatusOK, "GET", fmt.Sprintf("/api/tasks/%d/attachments?project_idx=%d", id, idx), nil)
	for _, a := range list(body, "attachments") {
		req, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/tasks/%d/attachments/%v?project_idx=%d", s.base, id,
			a["id"], idx), nil)
		req.Header.Set("Authorization", "Bearer "+s.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			s.t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			s.t.Fatalf("download attachment %v = HTTP %d: %s", a["name"], resp.StatusCode, data)
		}
		out[fmt.Sprint(a["name"])] = data
	}
	return out
}
