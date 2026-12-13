package cluster_test

// schedules_test.go: a hub cluster of two fires each schedule firing exactly
// once (Task 20545), when the leader dies between claiming a firing and
// creating its task, and when a leader stalls there and resumes after the next
// leader has fired it.
//
// The dispatcher runs on the leader alone, so "both members race" is what a
// leadership change makes of one firing: the claim, by the member that led;
// the task, by the member that leads next, which finishes the claim; and, for
// the stalled leader, its own late attempt to create the same task once it
// runs again. Holding the project's database write lock is what stops the
// leader exactly between the two steps: its claim lands in the control plane,
// and the task it then tries to create waits on the lock until the test has
// killed or frozen it. Each scene ends with one task for the firing, recorded
// on the ledger, and its run decided.

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func TestAScheduleFiresOnceWhenItsLeaderDiesOrStalls(t *testing.T) {
	if os.Getenv(enableEnv) == "" {
		t.Skipf("%s is not set; this builds cloop and runs a cluster of hub processes", enableEnv)
	}
	w := newWorld(t)
	// A mock project: a firing's run completes without a model.
	w.run(w.hubDir, "init", "--provider", "mock", "--skip-clarify", "hub cluster control plane")
	w.run(w.projDir, "init", "--provider", "mock", "--skip-clarify", "a scheduled project")
	first, second := w.startHub(), w.startHub()
	st := w.waitClusterVia(first, "two live members and a leader", func(s clusterStatus) bool {
		return s.live() == 2 && s.Leader != ""
	})
	first.id, second.id = w.memberFor(st, first.port), w.memberFor(st, second.port)
	leader := w.hubByID(st.Leader)
	follower := first
	if leader == first {
		follower = second
	}
	t.Logf("leader %s, follower %s", short(leader.id), short(follower.id))

	// ── 1. The leader dies between the claim and the task ──────────────────
	release := w.lockProject()
	sc := w.createSchedule("Leader dies mid-tick")
	by := w.waitPendingClaim(sc.ID)
	if by != leader.id {
		t.Fatalf("the firing was claimed by %s, want the leader %s", short(by), short(leader.id))
	}
	w.kill(leader, syscall.SIGKILL)
	<-leader.exited
	release()
	w.waitClusterVia(follower, "the follower to lead", func(s clusterStatus) bool { return s.Leader == follower.id })
	w.waitFiredOnce(sc, "the dead leader's firing")
	// The run the firing started ends before the next scene, which freezes
	// a leader: a run frozen in the middle of saving its plan, and resumed
	// with it, writes over tasks added meanwhile — a hazard of every task
	// added beside a run, not of the dispatcher.
	w.waitNoRun("the first firing's run to end")

	// ── 2. A leader stalls between the claim and the task, and resumes ─────
	third := w.startHub()
	st = w.waitClusterVia(follower, "a second member beside the new leader", func(s clusterStatus) bool {
		return s.live() == 2 && s.Leader == follower.id
	})
	third.id = w.memberFor(st, third.port)
	stalled := follower
	release = w.lockProject()
	sc2 := w.createSchedule("Leader stalls mid-tick")
	if by := w.waitPendingClaim(sc2.ID); by != stalled.id {
		t.Fatalf("the firing was claimed by %s, want the leader %s", short(by), short(stalled.id))
	}
	// The hub process alone — a leader stalled, not the runs it started.
	freeze := func(sig syscall.Signal) {
		if stalled.cmd != nil && stalled.cmd.Process != nil {
			_ = syscall.Kill(stalled.cmd.Process.Pid, sig)
		}
	}
	freeze(syscall.SIGSTOP)
	stopped := true
	defer func() {
		if stopped {
			freeze(syscall.SIGCONT)
		}
	}()
	release()
	// The frozen leader's lease runs out (a minute) and the third member
	// takes the lead, and the firing with it.
	w.eventually("the third member to lead", 3*time.Minute, func() bool {
		s, ok := w.status(third.url())
		return ok && s.Leader == third.id
	})
	task := w.waitFiredOnce(sc2, "the stalled leader's firing")
	// The stalled leader runs again, in the middle of creating the task the
	// third member has created since. It finds it, and creates none.
	freeze(syscall.SIGCONT)
	stopped = false
	w.eventually("the resumed member to serve again", 2*time.Minute, func() bool {
		s, ok := w.status(stalled.url())
		return ok && s.alive(stalled.id) && s.Leader == third.id
	})
	// Let it finish whatever it was doing, then count again.
	w.eventually("the resumed member to settle", time.Minute, func() bool {
		s, ok := w.status(third.url())
		return ok && s.alive(stalled.id)
	})
	time.Sleep(8 * time.Second)
	if again := w.waitFiredOnce(sc2, "the stalled leader's firing, after it resumed"); again != task {
		t.Fatalf("the firing's task is %d now, %d before", again, task)
	}
}

// lockProject takes the project database's write lock and returns what
// releases it. A hub's write to the project waits on it, for its busy
// timeout, and fails.
func (w *world) lockProject() func() {
	w.t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(w.projDir, ".cloop", "state.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		w.t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		w.t.Fatal(err)
	}
	done := false
	release := func() {
		if done {
			return
		}
		done = true
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		_ = conn.Close()
		_ = db.Close()
	}
	w.t.Cleanup(release)
	return release
}

// createSchedule gives the project a schedule due now and on time: daily, at
// the minute that just began, so the scene has one firing however long it
// waits — the next is a day away.
func (w *world) createSchedule(name string) statedb.Schedule {
	w.t.Helper()
	cp, err := statedb.Open(filepath.Join(w.hubDir, ".cloop", "state.db"))
	if err != nil {
		w.t.Fatal(err)
	}
	defer cp.Close()
	due := time.Now().UTC().Truncate(time.Minute)
	sc, err := cp.AsControlPlane().CreateSchedule(w.projDir, schedule.LocalOwner, schedule.Spec{
		Name: name, Cron: fmt.Sprintf("%d %d * * *", due.Minute(), due.Hour()), TZ: "UTC", Enabled: true,
		Template: schedule.Template{Title: name, Description: "A task the cluster's schedule created."},
	}, statedb.ScheduleChange{Actor: "cluster-e2e", Now: due.Add(-time.Minute)})
	if err != nil {
		w.t.Fatal(err)
	}
	if !sc.NextRunAt.Equal(due) {
		w.t.Fatalf("the schedule's first firing is %s, want %s", sc.NextRunAt, due)
	}
	return sc
}

// waitPendingClaim waits for a member to claim the schedule's firing and
// returns which. While the test holds the project's write lock the claimant
// cannot create the firing's task, so the claim stays pending.
func (w *world) waitPendingClaim(id string) string {
	w.t.Helper()
	var by string
	w.eventually("a member to claim schedule "+id+"'s firing", 90*time.Second, func() bool {
		v, err := w.queryControlPlane(`SELECT claimed_by FROM schedule_firings WHERE schedule_id = ? AND outcome = 'pending'`, id)
		if err != nil {
			return false
		}
		by = v
		return by != ""
	})
	return by
}

// waitFiredOnce waits for the schedule's one firing to have created its task
// and decided its run, checks there is exactly one task of that firing and the
// ledger names it, and returns the task's id.
func (w *world) waitFiredOnce(sc statedb.Schedule, what string) int {
	w.t.Helper()
	var task int
	w.eventually(what+" to create its task and decide its run", 3*time.Minute, func() bool {
		row, err := w.queryControlPlane(`SELECT outcome || '|' || task_id || '|' || run FROM schedule_firings
			WHERE schedule_id = ?`, sc.ID)
		if err != nil {
			return false
		}
		parts := strings.Split(row, "|")
		if len(parts) != 3 || parts[0] != string(schedule.OutcomeCreated) {
			return false
		}
		if _, err := fmt.Sscanf(parts[1], "%d", &task); err != nil || task == 0 {
			return false
		}
		return parts[2] != "" && parts[2] != string(schedule.RunDue)
	})
	n, err := w.queryProject(`SELECT COUNT(*) FROM plan_tasks WHERE schedule_id = ?`, sc.ID)
	if err != nil || n != "1" {
		w.t.Fatalf("%s: %s tasks of the schedule (%v), want exactly one", what, n, err)
	}
	id, err := w.queryProject(`SELECT id FROM plan_tasks WHERE schedule_id = ?`, sc.ID)
	if err != nil || id != fmt.Sprint(task) {
		w.t.Fatalf("%s: the schedule's task is %s, the ledger names %d (%v)", what, id, task, err)
	}
	rows, err := w.queryControlPlane(`SELECT COUNT(*) FROM schedule_firings WHERE schedule_id = ?`, sc.ID)
	if err != nil || rows != "1" {
		w.t.Fatalf("%s: %s ledger rows (%v), want one", what, rows, err)
	}
	return task
}

// waitNoRun waits until no member holds a run of the project.
func (w *world) waitNoRun(what string) {
	w.t.Helper()
	w.eventually(what, 3*time.Minute, func() bool {
		n, err := w.queryControlPlane(`SELECT COUNT(*) FROM hub_owners WHERE kind = 'run' AND key = ?`, w.projDir)
		return err == nil && n == "0"
	})
}
