package e2e_test

// A project that exposes thinking shows what its agent thinks and does while it
// works (Task 20559).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestE2EExposeThinkingIsTheProjectsOwnSetting: the flag switches the option on
// for this run and every later one, `cloop status` says so, and it is switched
// off the same way.
func TestE2EExposeThinkingIsTheProjectsOwnSetting(t *testing.T) {
	dir := newWorkDir(t)
	mustRun(t, dir, "init", "--provider", "mock", "Watch it think")
	const responses = `rules:
- substring: Say hello
  thinking: |
    A greeting is enough here.
  response: |
    Hello from the agent.
    TASK_DONE
`
	if err := os.WriteFile(filepath.Join(dir, ".cloop", "mock_responses.yaml"), []byte(responses), 0o644); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		mustRun(t, dir, "task", "add", "--no-ai", "Say hello")
	}
	exposed := func() bool {
		t.Helper()
		var st struct {
			On bool `json:"expose_thinking"`
		}
		if err := json.Unmarshal([]byte(mustRun(t, dir, "status", "--json")), &st); err != nil {
			t.Fatal(err)
		}
		return st.On
	}

	// Opt-in: nothing is shown until somebody asks.
	out := mustRun(t, dir, "run", "--steps", "1")
	assertContains(t, out, "Hello from the agent.")
	assertNotContains(t, out, "💭")
	if exposed() {
		t.Error("a new project exposes thinking")
	}
	assertNotContains(t, mustRun(t, dir, "status"), "Thinking:")

	out = mustRun(t, dir, "run", "--steps", "1", "--expose-thinking")
	assertContains(t, out, "  💭#2 A greeting is enough here.\n  💬#2 Hello from the agent.\n  💬#2 TASK_DONE\n")
	if !exposed() {
		t.Error("the option was not stored with the project")
	}
	assertContains(t, mustRun(t, dir, "status"), "Thinking: shown live while the agent works")

	// Later runs need no flag.
	out = mustRun(t, dir, "run", "--steps", "1")
	assertContains(t, out, "💭#3 A greeting is enough here.")

	out = mustRun(t, dir, "run", "--steps", "1", "--expose-thinking=false")
	assertContains(t, out, "Hello from the agent.")
	assertNotContains(t, out, "💭")
	if exposed() {
		t.Error("the option was not switched off with the project")
	}

	other := newWorkDir(t)
	if out, err := run(t, other, "run", "--expose-thinking"); err == nil {
		t.Errorf("--expose-thinking was accepted without a project:\n%s", out)
	} else {
		assertContains(t, out, "cloop init")
	}
}

// thinkingStub stands in for a Claude Code that thinks: once as it starts, and
// once more each time the test lets it go on. It thinks aloud only when it is
// asked for its events, as the real one does.
const thinkingStub = `#!/bin/bash
case " $* " in *" --output-format stream-json "*) events=1 ;; *) events= ;; esac
cat > /dev/null
echo "$$ $(pwd)" >> "@LOG@"
event() { [ -z "$events" ] || printf '{"type":"stream_event","event":%s,"parent_tool_use_id":null}\n' "$1"; }
block() {
  event '{"type":"content_block_start","index":0,"content_block":{"type":"'"$1"'"}}'
  event '{"type":"content_block_delta","index":0,"delta":{"type":"'"$1"'_delta","'"$1"'":"'"$2"'"}}'
  event '{"type":"content_block_stop","index":0}'
}
go_on() { read -r -t 600 -u 3 line || { echo "stub claude: never released" >&2; exit 1; }; }
exec 3<>"@FIFO@"
block thinking "First I read the loader."
go_on
block thinking "Now the tests."
go_on
block thinking "That is all of it."
block text "The loader knows the key.\\nTASK_DONE"
if [ -n "$events" ]; then
  echo '{"type":"result","subtype":"success","is_error":false,"result":"The loader knows the key.\nTASK_DONE"}'
else
  printf 'The loader knows the key.\nTASK_DONE\n'
fi
`

// expose switches the option of the scene's project, as the dashboard does.
func (s *restartScene) expose(on bool) {
	s.t.Helper()
	code, body := s.call("POST", fmt.Sprintf("/api/options/toggle?project_idx=%d", s.projectIdx(s.proj)),
		map[string]any{"flag": "expose_thinking", "value": on})
	if code != http.StatusOK || body["expose_thinking"] != on {
		s.t.Fatalf("switch expose_thinking to %v = %d %v", on, code, body)
	}
}

// liveOutput is what the dashboard shows of the scene's project.
func (s *restartScene) liveOutput() string {
	_, body := s.call("GET", fmt.Sprintf("/api/livelog?project_idx=%d", s.projectIdx(s.proj)), nil)
	lines, _ := body["lines"].([]any)
	var b strings.Builder
	for _, l := range lines {
		fmt.Fprint(&b, l)
	}
	return b.String()
}

// waitForOutput waits until the dashboard shows text.
func (s *restartScene) waitForOutput(text string) {
	s.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for !strings.Contains(s.liveOutput(), text) {
		if time.Now().After(deadline) {
			s.t.Fatalf("the live output never had %q; it has\n%s", text, s.liveOutput())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestE2EThinkingIsWatchedLiveAcrossAHubRestart: what an agent on the hub's host
// thinks is in the project's live output while it is still at it. The hub is
// restarted under the run, as every deploy does, and goes on showing it, without
// the credential the run was lent, which no process of the hub knows any more.
// The option is switched off under it, and it stops.
func TestE2EThinkingIsWatchedLiveAcrossAHubRestart(t *testing.T) {
	s := newRestartSceneWith(t, restartOptions{stub: thinkingStub})
	cfg := filepath.Join(s.hubDir, ".cloop", "config.yaml")
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// This run is a process of the hub's host, with the stand-in on its PATH.
	writeTestFile(t, cfg, strings.Replace(string(data), "allow_host_process: false", "allow_host_process: true", 1))
	s.hubEnv = []string{"PATH=" + filepath.Join(s.root, "device-bin") + string(os.PathListSeparator) + os.Getenv("PATH")}
	t.Cleanup(func() {
		// It outlives the hub that started it, and so the scene's own cleanup.
		for _, pid := range processesIn(s.proj) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	s.cloop(s.proj, "task", "add", "Teach the loader a key", "--no-ai", "--auto")
	// The run prints a task's title as it starts it, without looking at it.
	s.cloop(s.proj, "task", "add", "Say what "+harnessCredentialToken()+" opens", "--no-ai", "--auto")
	s.startHub()
	s.expose(true)
	if code, body := s.call("POST", fmt.Sprintf("/api/projects/%d/run", s.projectIdx(s.proj)), map[string]any{}); code != http.StatusOK {
		t.Fatalf("start the run = %d %v", code, body)
	}
	s.waitForOutput("  💭#1 First I read the loader.\n")
	if got := s.taskStatus(s.proj, 1); got != "in_progress" {
		t.Errorf("the thought was shown when the task was %s, not while its agent worked", got)
	}

	// systemd stops the hub's own process and leaves its runs alone.
	before, _ := s.runOwner(s.proj)
	if err := s.hub.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	<-s.hubDone
	s.startHub()
	s.waitFor("the restarted hub to follow the run", 60*time.Second, func() bool {
		owner, meta := s.runOwner(s.proj)
		return owner != "" && owner != before && meta["handler"] == "adopted"
	})
	s.waitForOutput("its live output continues here")
	s.releaseHarness(true)
	s.waitForOutput("  💭#1 Now the tests.\n")

	s.expose(false)
	time.Sleep(5 * time.Second) // the run looks every three
	s.releaseHarness(true)
	s.waitFor("the task to be done", 60*time.Second, func() bool { return s.taskStatus(s.proj, 1) == "done" })
	s.waitForOutput("The loader knows the key.")
	out := s.liveOutput()
	if strings.Contains(out, "That is all of it.") || strings.Contains(out, "💬") {
		t.Errorf("a thought was shown after the option had been switched off:\n%s", out)
	}
	if strings.Count(out, "The loader knows the key.") != 1 {
		t.Errorf("the answer is not in the output once:\n%s", out)
	}

	s.waitForOutput("Task 2/2: ")
	s.releaseHarness(true)
	s.releaseHarness(true)
	s.waitFor("the second task to be done", 60*time.Second, func() bool { return s.taskStatus(s.proj, 2) == "done" })
	s.waitForOutput("Task 2 complete")
	if out := s.liveOutput(); strings.Contains(out, harnessCredentialToken()) || !strings.Contains(out, "Task 2/2: Say what [redacted] opens") {
		t.Errorf("the restarted hub does not scrub the run's output of what the run was lent:\n%s", out)
	}
	if n := s.stubStarts(); n != 2 {
		t.Errorf("the harness was started %d times for two tasks", n)
	}
	// The thoughts are for whoever may see the project, not for the hub's log.
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, log := range s.hubLogs {
		if strings.Contains(log.String(), "First I read the loader.") || strings.Contains(log.String(), "Now the tests.") {
			t.Errorf("hub process %d wrote a thought into its own log", i+1)
		}
	}
}

// TestE2EThinkingIsWatchedLiveOnADevice: the same from a run the hub cannot see
// into. The option travels with the project, and what it shows comes back the
// way all output does.
func TestE2EThinkingIsWatchedLiveOnADevice(t *testing.T) {
	s := newRestartSceneWith(t, restartOptions{stub: thinkingStub})
	s.cloop(s.proj, "task", "add", "Teach the loader a key", "--no-ai", "--auto")
	s.startHub()
	s.startAgent()
	s.bind()
	s.expose(true)
	if code, body := s.call("POST", fmt.Sprintf("/api/run?project_idx=%d", s.projectIdx(s.proj)), nil); code != http.StatusOK {
		t.Fatalf("start the run = %d %v", code, body)
	}
	s.waitForOutput("  💭#1 First I read the loader.\n")
	s.releaseHarness(true)
	s.waitForOutput("  💭#1 Now the tests.\n")
	s.releaseHarness(true)
	s.waitForOutput("  💭#1 That is all of it.\n  💬#1 The loader knows the key.\n  💬#1 TASK_DONE\n")
	s.waitFor("task 1 to be done in the hub's copy", 90*time.Second, func() bool { return s.taskStatus(s.proj, 1) == "done" })
	if got := s.query(s.proj, "SELECT result FROM plan_tasks WHERE id = 1"); len(got) != 1 || !strings.HasPrefix(got[0][0], "The loader knows the key.") {
		t.Errorf("the task's result is %q; watching it must not change what it is", got)
	}
}

// processesIn lists the processes whose working directory is dir.
func processesIn(dir string) []int {
	entries, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		if cwd, err := os.Readlink(filepath.Join("/proc", e.Name(), "cwd")); err == nil && cwd == dir {
			out = append(out, pid)
		}
	}
	return out
}
