package e2e_test

// A device's run outlives its agent (Task 57).
//
// On 2026-12-25 two projects ran on one device overnight. At 04:39 the hub
// restarted for its nightly build and took both runs over. At 06:11 an
// unattended security update on the device restarted the agent's service, which
// killed both runs. In the morning both projects were idle, with no pause and
// no reason, and one of them had lost every task it had finished: its plan had
// been made on the device, the hub had only ever held it in memory, and the
// device had not said it again since the hub came back because nothing in it
// had changed.
//
// This replays that night on loopback, in the hub-restart test's scene. The
// project is dispatched with a goal and no tasks, so the plan is the device's
// own. One task is finished and the next is being worked on when the hub is
// restarted; then the agent and everything it started are killed, as systemd
// stops a unit, and the agent is started again. What an operator must find:
//
//   - the plan, with the finished task done, once the new hub process follows
//     the run and again once the agent is back;
//   - the finished task's account — its journal, its steps, its cost, the file
//     it attached — on the hub, recorded once;
//   - the project running again without anyone pressing Run, on the task that
//     was interrupted and not on the one that was finished;
//   - a journal row saying what happened.

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// agentRestartStub answers the planning prompt with a plan of three tasks, and
// every other prompt as restartStub does: it records which task it was started
// for, waits on the scene's FIFO, and finishes. Task 1 leaves a file for its
// task, as a harness told to attach a result does.
const agentRestartStub = `#!/bin/bash
prompt=$(cat)
if grep -q "decompose a project goal into" <<<"$prompt"; then
  echo '{"tasks":[{"id":1,"title":"Port the parser","description":"first","priority":1,"depends_on":[]},{"id":2,"title":"Port the CLI","description":"second","priority":2,"depends_on":[1]},{"id":3,"title":"Write the docs","description":"third","priority":3,"depends_on":[2]}]}'
  exit 0
fi
task=$(grep -o -m1 '\*\*Task [0-9]*' <<<"$prompt" | grep -o '[0-9]*')
echo "$$ $task $(pwd)" >> "@LOG@"
exec 3<>"@FIFO@"
if ! read -r -t 600 -u 3 line; then
  echo "stub claude: never released" >&2
  exit 1
fi
if [ "$task" = 1 ] && [ -n "$CLOOP_TASK_ATTACHMENTS" ]; then
  echo "the parser is ported" > "$CLOOP_TASK_ATTACHMENTS/notes.txt"
fi
echo "work of task $task" >> "work-$task.txt"
echo "stub claude: finished task $task"
echo TASK_DONE
`

// stubTasks lists the tasks the harness was started for, in order.
func (s *restartScene) stubTasks() []string {
	data, _ := os.ReadFile(s.stub)
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 1 {
			out = append(out, f[1])
		}
	}
	return out
}

// killDevice kills the agent and everything it started, as systemd ends a unit:
// the agent first, then whatever is left in its cgroup.
func (s *restartScene) killDevice(sig syscall.Signal) {
	s.t.Helper()
	s.mu.Lock()
	agent := s.agent
	s.mu.Unlock()
	pids := append(s.workloadPIDs(), s.stubPIDs()...)
	_ = syscall.Kill(-agent.Process.Pid, sig)
	_ = agent.Wait()
	for _, pid := range pids {
		if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	s.waitFor("everything on the device to be gone", 30*time.Second, func() bool {
		return len(s.workloadPIDs()) == 0
	})
}

// startAgentAgain starts the enrolled device's agent again, with the
// credential it was issued.
func (s *restartScene) startAgentAgain() {
	s.t.Helper()
	cmd := exec.Command(s.deviceBin(), "executor", "agent",
		"--credential", filepath.Join(s.root, "agent.json"),
		"--workdir-root", filepath.Join(s.root, "device"))
	cmd.Env = append(append(withPath(s.env, filepath.Join(s.root, "device-bin")),
		"HOME="+filepath.Join(s.root, "device-home")), s.agentEnv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	w := &syncWriter{w: s.agentLog}
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	s.mu.Lock()
	s.agent = cmd
	s.mu.Unlock()
	s.waitAgentOnline()
}

// listedTask is a task as the dashboard's task list shows it.
func (s *restartScene) listedTask(idx, id int) map[string]any {
	_, body := s.call("GET", fmt.Sprintf("/api/state?project_idx=%d", idx), nil)
	plan, _ := body["plan"].(map[string]any)
	tasks, _ := plan["tasks"].([]any)
	for _, raw := range tasks {
		if task, _ := raw.(map[string]any); task != nil && task["id"] == float64(id) {
			return task
		}
	}
	return nil
}

func (s *restartScene) listedStatus(idx, id int) string {
	if t := s.listedTask(idx, id); t != nil {
		return fmt.Sprint(t["status"])
	}
	return ""
}

func TestE2EDeviceRunSurvivesItsAgentRestarting(t *testing.T) {
	s := newRestartSceneWith(t, restartOptions{stub: agentRestartStub})
	s.startHub()
	s.startAgent()
	s.bind()
	idx := s.projectIdx(s.proj)
	if code, body := s.call("POST", fmt.Sprintf("/api/run?project_idx=%d", idx), nil); code != http.StatusOK {
		t.Fatalf("start the run = %d %v", code, body)
	}

	// Task 1 is finished on the device, and task 2 is being worked on.
	s.waitFor("the harness to be running task 1 on the device", 90*time.Second, func() bool {
		return s.stubStarts() == 1
	})
	s.releaseHarness(true)
	s.waitFor("the harness to be running task 2 on the device", 90*time.Second, func() bool {
		return s.stubStarts() == 2
	})
	s.waitFor("task 1 to read done in the task list", 60*time.Second, func() bool {
		return s.listedStatus(idx, 1) == "done" && s.listedStatus(idx, 2) == "in_progress"
	})
	if got := s.taskStatus(s.proj, 1); got != "" {
		t.Fatalf("task 1 is %q in the hub's copy; this test means something only while the plan is the device's", got)
	}

	// 04:39: the hub is restarted, and takes the run over. Nothing changes on
	// the device from here on.
	s.stopHub(syscall.SIGTERM)
	s.startHub()
	s.waitAgentOnline()
	s.waitFor("the plan to be shown again once the hub has restarted", 60*time.Second, func() bool {
		return s.listedStatus(idx, 1) == "done" && s.listedStatus(idx, 2) == "in_progress" &&
			s.listedStatus(idx, 3) == "pending"
	})

	// 06:11: the agent's service is restarted, which kills the run.
	s.killDevice(syscall.SIGTERM)
	s.startAgentAgain()

	s.waitFor("task 1 to be done in the hub's copy", 60*time.Second, func() bool {
		return s.taskStatus(s.proj, 1) == "done"
	})
	s.waitFor("the run to be started again on task 2", 90*time.Second, func() bool {
		return s.stubStarts() == 3
	})
	if got := strings.Join(s.stubTasks(), " "); got != "1 2 2" {
		t.Errorf("the harness was started for tasks %s, want 1 2 2: the interrupted task again, the finished one not", got)
	}
	s.assertListedRunning(s.proj, "once the agent is back")
	if rows := s.query(s.proj, `SELECT message FROM events WHERE message LIKE '%agent%restarted%'`); len(rows) == 0 {
		t.Errorf("no journal row says the agent restarted: %v", s.query(s.proj, `SELECT type, message FROM events`))
	}

	// The rest of the plan is worked through as if nothing had happened.
	s.releaseHarness(true)
	s.waitFor("the harness to be running task 3 on the device", 90*time.Second, func() bool {
		return s.stubStarts() == 4
	})
	s.releaseHarness(true)
	s.waitFor("the plan to be finished in the hub's copy", 90*time.Second, func() bool {
		return s.taskStatus(s.proj, 1) == "done" && s.taskStatus(s.proj, 2) == "done" && s.taskStatus(s.proj, 3) == "done"
	})
	s.waitFor("the run's control-plane rows to be cleared", 60*time.Second, func() bool {
		return len(s.leftovers()) == 0
	})
	if rows := s.query(s.proj, `SELECT id, title FROM plan_tasks ORDER BY id`); len(rows) != 3 {
		t.Errorf("the plan holds %d tasks, want its three: %v", len(rows), rows)
	}

	// What the run did before it was killed is on the hub, once.
	for task := 1; task <= 3; task++ {
		if rows := s.query(s.proj, `SELECT id FROM costs WHERE task_id = ?`, task); len(rows) != 1 {
			t.Errorf("cost rows for task %d = %d, want exactly 1", task, len(rows))
		}
		if rows := s.query(s.proj, `SELECT step FROM steps WHERE output LIKE ?`, fmt.Sprintf("%%finished task %d%%", task)); len(rows) != 1 {
			t.Errorf("steps recorded for task %d = %d, want exactly 1", task, len(rows))
		}
	}
	if rows := s.query(s.proj, `SELECT name FROM task_attachments WHERE task_id = 1`); len(rows) != 1 || rows[0][0] != "notes.txt" {
		t.Errorf("task 1's attachments = %v, want its notes.txt", rows)
	}
	// The device's working copy was carried on in, not started over.
	if got := s.query(s.hubDir, `SELECT count(DISTINCT project_path) FROM executor_sessions`); got[0][0] != "1" {
		t.Errorf("the runs worked in %s directories, want one", got[0][0])
	}
}
