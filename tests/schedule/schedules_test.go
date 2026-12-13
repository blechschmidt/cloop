package schedule_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/claudecodeauth"
)

// The projects the hub serves, one per scene.
const (
	projOnTime   = "nightly"
	projOverlap  = "scan"
	projDowntime = "mirror"
	projShared   = "shared"
	projCustomer = "acme-site"
	projCluster  = "deploy"
)

func TestSchedulesEndToEnd(t *testing.T) {
	w := newWorld(t, projOnTime, projOverlap, projDowntime, projShared, projCustomer, projCluster)
	first := w.startHub(w.signInPort)
	admin := w.signIn(adminEmail)

	// The administrator signs in to Claude on the hub, which gives them the
	// Claude home their runs on its host use.
	var auth struct {
		PerUser bool `json:"per_user"`
	}
	admin.must(http.StatusOK, first.url(), http.MethodGet, "/api/claudecode/auth/status", nil).decode(t, &auth)
	if !auth.PerUser {
		t.Fatalf("the hub has no Claude home per person: %+v", auth)
	}
	// Every project that runs is bound to the hub's own host, by name.
	var execs struct {
		Executors []struct {
			ID string `json:"id"`
		} `json:"executors"`
	}
	admin.must(http.StatusOK, first.url(), http.MethodGet, "/api/executors", nil).decode(t, &execs)
	hasLocal := false
	for _, e := range execs.Executors {
		hasLocal = hasLocal || e.ID == "local"
	}
	if !hasLocal {
		t.Fatalf("the hub has no executor on its own host to bind the projects to: %+v", execs)
	}
	for _, name := range []string{projOnTime, projOverlap, projDowntime, projCustomer, projCluster} {
		idx := admin.projectIdx(first.url(), name)
		admin.must(http.StatusOK, first.url(), http.MethodPost, fmt.Sprintf("/api/projects/%d/executor", idx),
			map[string]string{"executor_id": "local"})
	}

	scene := func(name string, f func()) bool {
		return t.Run(name, func(st *testing.T) {
			prev, prevClock := w.t, w.clock.t
			w.t, w.clock.t = st, st
			defer func() { w.t, w.clock.t = prev, prevClock }()
			f()
		})
	}
	ok := scene("on-time", func() { w.onTime(admin, first) }) &&
		scene("overlap", func() { w.overlap(admin, first) }) &&
		scene("downtime", func() { first = w.downtime(admin, first) }) &&
		scene("owner-removed", func() { w.ownerRemoved(admin, first) }) &&
		scene("held-and-spent", func() { w.heldAndSpent(admin, first) }) &&
		scene("two-members", func() { w.twoMembers(admin, first) })
	if !ok {
		t.Fatal("a scene failed; the scenes after it did not run")
	}
}

// onTime: a schedule fires when its time comes, creates exactly one task, and
// the run it starts for that task acts for the schedule's owner and finishes
// it on the executor the project is bound to. Nothing fires before its time,
// and nothing fires again before the next one.
func (w *world) onTime(admin *person, h *hub) {
	t := w.t
	s := admin.schedulesOf(h.url(), projOnTime)
	before := w.clock.now()
	sc := s.create(scheduleSpec{
		Name: "Nightly report", Cron: "*/5 * * * *", TZ: "UTC", Enabled: true,
		Template: scheduleTemplate{Title: "Write the nightly report", Description: "Summarise what changed."},
		Overlap:  "skip", Missed: "run_once",
	})
	if sc.Owner != adminEmail {
		t.Fatalf("the schedule acts for %q, want its creator %s", sc.Owner, adminEmail)
	}
	at := sc.NextRunAt
	if at.Minute()%5 != 0 || at.Second() != 0 || !at.After(before) || at.Sub(before) > 5*time.Minute {
		t.Fatalf("the first firing of */5 created at %s is %s", before.Format(time.RFC3339), at)
	}
	// Creating it woke the leader's dispatcher, which found nothing due.
	time.Sleep(1500 * time.Millisecond)
	if h := s.history(sc.ID); len(h) != 0 {
		t.Fatalf("the schedule fired before its time: %v", h)
	}

	w.clock.moveTo(at.Add(time.Second))
	f := s.waitFiring(sc.ID, at)
	if f.Outcome != "created" || f.TaskID == 0 || f.Run != "started" || f.Late || f.ActsFor != adminEmail {
		t.Fatalf("the firing at %s: %s, acting for %q; want a task created and a run started for %s",
			at, f, f.ActsFor, adminEmail)
	}
	w.waitTaskDone(projOnTime, f.TaskID)
	w.waitNoRun(projOnTime)

	tasks := w.scheduleTasks(projOnTime, sc.ID)
	if len(tasks) != 1 || tasks[0].ID != f.TaskID || tasks[0].Status != "done" {
		t.Fatalf("the schedule's tasks: %+v, want task %d, done", tasks, f.TaskID)
	}
	if tasks[0].Executor != "local" {
		t.Fatalf("task %d ran on executor %q, not the one the project is bound to (local)", f.TaskID, tasks[0].Executor)
	}
	// The harness ran once, for that task, on the owner's Claude account.
	runs := w.harnessRuns(projOnTime)
	if len(runs) != 1 || !strings.HasPrefix(runs[0], fmt.Sprintf("task=%d ", f.TaskID)) {
		t.Fatalf("the harness ran %d times: %q, want once for task %d", len(runs), runs, f.TaskID)
	}
	home := runs[0][strings.Index(runs[0], "home=")+len("home="):]
	if filepath.Base(home) != claudecodeauth.IdentitySlug(adminEmail) || !strings.HasPrefix(home, w.home+"/") {
		t.Fatalf("the run used the Claude home %q, not the schedule owner's (%s) under the hub's home",
			home, claudecodeauth.IdentitySlug(adminEmail))
	}

	// Passes before the next firing create nothing.
	for _, d := range []time.Duration{90 * time.Second, 3 * time.Minute, 4*time.Minute + 50*time.Second} {
		w.clock.moveTo(at.Add(d))
		time.Sleep(1200 * time.Millisecond)
	}
	if h := s.history(sc.ID); len(h) != 1 {
		t.Fatalf("one fire time, %d firings: %v", len(h), h)
	}
	if n := len(w.scheduleTasks(projOnTime, sc.ID)); n != 1 {
		t.Fatalf("one fire time, %d tasks", n)
	}
	if next := s.get(sc.ID).NextRunAt; !next.Equal(at.Add(5 * time.Minute)) {
		t.Fatalf("the next firing is %s, want %s", next, at.Add(5*time.Minute))
	}
	s.remove(sc.ID)
}

// overlap: while the task of one firing runs, the next firing is skipped and
// creates nothing; once that task is done, the firing after creates one.
func (w *world) overlap(admin *person, h *hub) {
	t := w.t
	hold := filepath.Join(w.projects[projOverlap], ".e2e", "hold")
	writeFile(t, hold, "", 0o644)
	s := admin.schedulesOf(h.url(), projOverlap)
	sc := s.create(scheduleSpec{
		Name: "Dependency scan", Cron: "*/5 * * * *", TZ: "UTC", Enabled: true,
		Template: scheduleTemplate{Title: "Scan the dependencies " + holdMarker},
		Overlap:  "skip", Missed: "run_once",
	})
	at := sc.NextRunAt

	w.clock.moveTo(at.Add(time.Second))
	f1 := s.waitFiring(sc.ID, at)
	if f1.Outcome != "created" || f1.Run != "started" {
		t.Fatalf("the first firing: %s, want a task and a run", f1)
	}
	w.eventually(fmt.Sprintf("task %d to be held in its run", f1.TaskID), 2*time.Minute, func() bool {
		return strings.TrimSpace(readFile(filepath.Join(w.projects[projOverlap], ".e2e", "holding"))) ==
			fmt.Sprint(f1.TaskID)
	})

	next := at.Add(5 * time.Minute)
	w.clock.moveTo(next.Add(time.Second))
	f2 := s.waitFiring(sc.ID, next)
	if f2.Outcome != "skipped_overlap" || f2.TaskID != 0 {
		t.Fatalf("the firing while task %d runs: %s, want skipped_overlap and no task", f1.TaskID, f2)
	}
	if tasks := w.scheduleTasks(projOverlap, sc.ID); len(tasks) != 1 || tasks[0].Status != "in_progress" {
		t.Fatalf("while the first task runs, the schedule's tasks are %+v, want that one task in progress", tasks)
	}

	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	w.waitTaskDone(projOverlap, f1.TaskID)
	w.waitNoRun(projOverlap)

	after := next.Add(5 * time.Minute)
	w.clock.moveTo(after.Add(time.Second))
	f3 := s.waitFiring(sc.ID, after)
	if f3.Outcome != "created" || f3.Run != "started" {
		t.Fatalf("the firing after the first task finished: %s, want a task and a run", f3)
	}
	w.waitTaskDone(projOverlap, f3.TaskID)
	w.waitNoRun(projOverlap)

	tasks := w.scheduleTasks(projOverlap, sc.ID)
	if len(tasks) != 2 || tasks[0].ID != f1.TaskID || tasks[1].ID != f3.TaskID {
		t.Fatalf("the schedule's tasks: %+v, want %d and %d", tasks, f1.TaskID, f3.TaskID)
	}
	if got := outcomes(s.history(sc.ID)); got != "created skipped_overlap created" {
		t.Fatalf("the firings: %s", got)
	}
	s.remove(sc.ID)
}

// downtime: a hub stopped across two fire times creates one task for them
// when it starts again under the run_once policy, and none under skip; each
// schedule then goes on from its next fire time.
func (w *world) downtime(admin *person, h *hub) *hub {
	t := w.t
	s := admin.schedulesOf(h.url(), projDowntime)
	once := s.create(scheduleSpec{
		Name: "Mirror sync", Cron: "0 * * * *", TZ: "UTC", Enabled: true,
		Template: scheduleTemplate{Title: "Sync the package mirror"},
		Overlap:  "skip", Missed: "run_once",
	})
	skip := s.create(scheduleSpec{
		Name: "Cache refresh", Cron: "0 * * * *", TZ: "UTC", Enabled: true,
		Template: scheduleTemplate{Title: "Refresh the build cache"},
		Overlap:  "skip", Missed: "skip",
	})
	h1 := once.NextRunAt
	if h1.Minute() != 0 || !skip.NextRunAt.Equal(h1) {
		t.Fatalf("hourly schedules first fire at %s and %s", h1, skip.NextRunAt)
	}

	// Both fire on time while the hub is up.
	w.clock.moveTo(h1.Add(time.Second))
	for _, sc := range []scheduleView{once, skip} {
		f := s.waitFiring(sc.ID, h1)
		if f.Outcome != "created" {
			t.Fatalf("%s at %s: %s", sc.Name, h1, f)
		}
		w.waitTaskDone(projDowntime, f.TaskID)
	}
	w.waitNoRun(projDowntime)

	// The hub is down from before the next fire time until after the one
	// after it.
	w.stopHub(h)
	h2, h3 := h1.Add(time.Hour), h1.Add(2*time.Hour)
	w.clock.moveTo(h3.Add(2 * time.Minute))
	h = w.startHub(h.port)

	c := s.waitFiring(once.ID, h2)
	if c.Outcome != "created" || !c.Late || c.Coalesced != 1 || c.Run != "started" {
		t.Fatalf("run_once after missing %s and %s: %s, want one late task covering both and a run", h2, h3, c)
	}
	m := s.waitFiring(skip.ID, h2)
	if m.Outcome != "skipped_missed" || !m.Late || m.Coalesced != 1 || m.TaskID != 0 {
		t.Fatalf("skip after missing %s and %s: %s, want skipped_missed covering both", h2, h3, m)
	}
	w.waitTaskDone(projDowntime, c.TaskID)
	w.waitNoRun(projDowntime)

	// More passes before the next fire time add nothing.
	for _, d := range []time.Duration{10 * time.Minute, 40 * time.Minute} {
		w.clock.moveTo(h3.Add(d))
		time.Sleep(1200 * time.Millisecond)
	}
	if got := outcomes(s.history(once.ID)); got != "created created" {
		t.Fatalf("run_once's firings: %s, want one on time and one catch-up", got)
	}
	if got := outcomes(s.history(skip.ID)); got != "created skipped_missed" {
		t.Fatalf("skip's firings: %s", got)
	}
	if n := len(w.scheduleTasks(projDowntime, once.ID)); n != 2 {
		t.Fatalf("run_once made %d tasks for three fire times, two of them while the hub was down; want 2", n)
	}
	if n := len(w.scheduleTasks(projDowntime, skip.ID)); n != 1 {
		t.Fatalf("skip made %d tasks, want only the one on time", n)
	}
	for _, sc := range []scheduleView{once, skip} {
		if next := s.get(sc.ID).NextRunAt; !next.Equal(h3.Add(time.Hour)) {
			t.Fatalf("%s's next firing is %s, want %s", sc.Name, next, h3.Add(time.Hour))
		}
		s.remove(sc.ID)
	}
	return h
}

// ownerRemoved: a person made a maintainer of a project creates a schedule;
// removed from the project, they are no longer someone the hub acts for
// there, so the schedule fires nothing and is turned off.
func (w *world) ownerRemoved(admin *person, h *hub) {
	t := w.t
	idx := admin.projectIdx(h.url(), projShared)
	add := admin.call(h.url(), http.MethodPost, fmt.Sprintf("/api/projects/%d/members", idx),
		map[string]string{"identity": mariaEmail, "role": "maintainer"})
	if add.status != http.StatusOK && add.status != http.StatusCreated {
		t.Fatalf("share the project with %s: %s", mariaEmail, add)
	}
	maria := w.signIn(mariaEmail)
	ms := maria.schedulesOf(h.url(), projShared)
	sc := ms.create(scheduleSpec{
		Name: "Weekly digest", Cron: "*/5 * * * *", TZ: "UTC", Enabled: true,
		Template: scheduleTemplate{Title: "Write the weekly digest"},
		Overlap:  "skip", Missed: "run_once",
	})
	if sc.Owner != mariaEmail {
		t.Fatalf("maria's schedule acts for %q", sc.Owner)
	}
	admin.must(http.StatusOK, h.url(), http.MethodDelete,
		fmt.Sprintf("/api/projects/%d/members?identity=%s", idx, url.QueryEscape(mariaEmail)), nil)

	at := sc.NextRunAt
	w.clock.moveTo(at.Add(time.Second))
	s := admin.schedulesOf(h.url(), projShared)
	f := s.waitFiring(sc.ID, at)
	if f.Outcome != "skipped_owner" || f.TaskID != 0 || !strings.Contains(f.Reason, mariaEmail) ||
		!strings.Contains(f.Reason, "no longer a maintainer") {
		t.Fatalf("the firing after its owner was removed: %s, want skipped_owner naming %s", f, mariaEmail)
	}
	v := s.get(sc.ID)
	if v.Enabled || v.Note == "" {
		t.Fatalf("the schedule is enabled=%v with note %q, want turned off with the reason", v.Enabled, v.Note)
	}
	for _, d := range []time.Duration{5 * time.Minute, 10 * time.Minute} {
		w.clock.moveTo(at.Add(d + time.Second))
		time.Sleep(1200 * time.Millisecond)
	}
	if hist := s.history(sc.ID); len(hist) != 1 {
		t.Fatalf("a schedule turned off went on firing: %v", hist)
	}
	if tasks := w.scheduleTasks(projShared, sc.ID); len(tasks) != 0 {
		t.Fatalf("the schedule created tasks for an owner the hub no longer acts for: %+v", tasks)
	}
	// And maria no longer sees the project at all.
	var list struct {
		Indices map[string]int `json:"indices"`
	}
	maria.must(http.StatusOK, h.url(), http.MethodGet, "/api/projects?indices=1", nil).decode(t, &list)
	if _, sees := list.Indices[w.projects[projShared]]; sees {
		t.Fatalf("%s still sees the project she was removed from", mariaEmail)
	}
	s.remove(sc.ID)
}

// heldAndSpent: a firing is skipped, saying why, while the project's customer
// is held, while the schedule owner's daily budget is spent, and while the
// project's own daily budget is spent; once none is, the next firing creates
// its task and its run finishes it.
func (w *world) heldAndSpent(admin *person, h *hub) {
	t := w.t
	dir := w.projects[projCustomer]
	w.cli(w.hubDir, "customer", "create", "acme", "--name", "Acme", "--reason", "a customer of the hub")
	w.cli(w.hubDir, "customer", "assign", "acme", "--project", dir, "--reason", "the customer's site")
	w.eventually("the hub to know the customer", time.Minute, func() bool {
		r := admin.call(h.url(), http.MethodGet, "/api/customers", nil)
		return r.status == http.StatusOK && strings.Contains(string(r.body), `"acme"`)
	})
	s := admin.schedulesOf(h.url(), projCustomer)
	sc := s.create(scheduleSpec{
		Name: "Site check", Cron: "*/5 * * * *", TZ: "UTC", Enabled: true,
		Template: scheduleTemplate{Title: "Check the customer's site"},
		Overlap:  "skip", Missed: "run_once",
	})
	at := sc.NextRunAt
	fire := func(when time.Time) firing {
		w.clock.moveTo(when.Add(time.Second))
		return s.waitFiring(sc.ID, when)
	}
	skipped := func(f firing, why, want string) {
		t.Helper()
		if f.Outcome != "skipped_refused" || f.TaskID != 0 || !strings.Contains(f.Reason, want) {
			t.Fatalf("the firing %s: %s, want skipped_refused saying %q", why, f, want)
		}
		if n := len(w.scheduleTasks(projCustomer, sc.ID)); n != 0 {
			t.Fatalf("the firing %s created %d tasks", why, n)
		}
	}

	// The customer's budget is a cap of 0 this month: it is held.
	w.cli(w.hubDir, "customer", "budget", "set", "acme", "--total", "0", "--reason", "the contract is paused")
	skipped(fire(at), "while the customer is held", "acme's runs are held")
	w.cli(w.hubDir, "customer", "budget", "set", "acme", "--clear", "total", "--reason", "the contract resumed")

	// The owner's daily budget is spent: a limit of 0 has no room.
	quota := "/api/quotas/" + escapePath(adminEmail)
	admin.must(http.StatusOK, h.url(), http.MethodPut, quota,
		map[string]any{"limits": map[string]float64{"daily_cost_usd": 0}})
	skipped(fire(at.Add(5*time.Minute)), "while its owner's daily budget is spent", "used up their daily budget")
	admin.must(http.StatusOK, h.url(), http.MethodDelete, quota, nil)

	// The project's daily budget is spent: today's ledger holds more than it.
	idx := admin.projectIdx(h.url(), projCustomer)
	budget := fmt.Sprintf("/api/budget/project?project_idx=%d", idx)
	admin.must(http.StatusOK, h.url(), http.MethodPut, budget, map[string]any{"daily_usd_limit": 1.0})
	spent, err := json.Marshal(map[string]any{"timestamp": time.Now().UTC(), "task_title": "An earlier run",
		"provider": "claudecode", "model": "claude-sonnet-5-5", "input_tokens": 100000, "output_tokens": 20000,
		"estimated_usd": 2.5, "identity": adminEmail})
	if err != nil {
		t.Fatal(err)
	}
	appendFile(t, filepath.Join(dir, ".cloop", "costs.jsonl"), string(spent)+"\n")
	skipped(fire(at.Add(10*time.Minute)), "while the project's daily budget is spent", "daily USD budget exceeded")
	admin.must(http.StatusOK, h.url(), http.MethodPut, budget, map[string]any{"daily_usd_limit": 0})

	// Nothing holds it any more.
	f := fire(at.Add(15 * time.Minute))
	if f.Outcome != "created" || f.Run != "started" {
		t.Fatalf("the firing once nothing held it: %s, want a task and a run", f)
	}
	w.waitTaskDone(projCustomer, f.TaskID)
	w.waitNoRun(projCustomer)
	if got := outcomes(s.history(sc.ID)); got != "skipped_refused skipped_refused skipped_refused created" {
		t.Fatalf("the firings: %s", got)
	}
	s.remove(sc.ID)
}

// twoMembers: with two hub processes serving one control plane, each fire time
// creates one task and runs it once: one the leader fires; one the leader had
// claimed when it was killed, which the other member finishes; and one the
// leader had claimed when it stalled, which the other member fires while it
// is frozen and which the stalled one, running again in the middle of
// creating that same task, finds and leaves alone.
func (w *world) twoMembers(admin *person, first *hub) {
	t := w.t
	second := w.startHub(0)
	st := w.waitCluster(admin, first, "two live members and a leader", time.Minute, func(s clusterStatus) bool {
		return s.live() == 2 && s.Leader != ""
	})
	first.id, second.id = st.memberOn(t, first.port), st.memberOn(t, second.port)
	leader, follower := first, second
	if st.Leader == second.id {
		leader, follower = second, first
	}
	t.Logf("leader %s (%s), follower %s (%s)", leader, leader.id, follower, follower.id)

	// A schedule made on the follower is fired by the leader.
	s := admin.schedulesOf(follower.url(), projCluster)
	sc := s.create(scheduleSpec{
		Name: "Deployment check", Cron: "*/5 * * * *", TZ: "UTC", Enabled: true,
		Template: scheduleTemplate{Title: "Check the deployment"},
		Overlap:  "skip", Missed: "run_once",
	})
	at := sc.NextRunAt
	w.clock.moveTo(at.Add(time.Second))
	f1 := s.waitFiring(sc.ID, at)
	if f1.Outcome != "created" {
		t.Fatalf("the first firing: %s", f1)
	}
	if by := w.claimant(sc.ID, at); by != leader.id {
		t.Fatalf("the first firing was claimed by %s, not the leader %s", by, leader.id)
	}
	w.waitTaskDone(projCluster, f1.TaskID)
	w.waitNoRun(projCluster)

	// The leader claims the next firing and is killed before its task
	// exists: holding the project's write lock keeps it between the two.
	release := w.lockProject(projCluster)
	killedAt := at.Add(5 * time.Minute)
	w.clock.moveTo(killedAt.Add(time.Second))
	w.eventually("the leader to claim the firing at "+killedAt.Format(time.RFC3339), 90*time.Second, func() bool {
		return w.claimant(sc.ID, killedAt) == leader.id
	})
	w.killHub(leader)
	release()
	w.waitCluster(admin, follower, "the follower to lead", 2*time.Minute, func(s clusterStatus) bool {
		return s.Leader == follower.id
	})
	f2 := s.waitFiring(sc.ID, killedAt)
	if f2.Outcome != "created" {
		t.Fatalf("the firing the killed leader had claimed: %s", f2)
	}
	w.waitTaskDone(projCluster, f2.TaskID)
	w.waitNoRun(projCluster)

	// The killed member comes back as the follower, and the next fire time
	// is one task again.
	back := w.startHub(leader.port)
	st = w.waitCluster(admin, follower, "two live members again", time.Minute, func(s clusterStatus) bool {
		return s.live() == 2
	})
	back.id = st.memberOn(t, back.port)
	t.Logf("%s came back as %s", back, back.id)
	leader, follower = follower, back
	if st.Leader != leader.id {
		t.Fatalf("the member that came back took the lead from %s: %+v", leader, st)
	}
	afterAt := killedAt.Add(5 * time.Minute)
	w.clock.moveTo(afterAt.Add(time.Second))
	f3 := s.waitFiring(sc.ID, afterAt)
	if f3.Outcome != "created" {
		t.Fatalf("the firing after the member came back: %s", f3)
	}
	w.waitTaskDone(projCluster, f3.TaskID)
	w.waitNoRun(projCluster)

	// The leader claims the next firing and stalls there: frozen, the hub
	// process alone, until its lease has run out and the other member has
	// taken the lead and fired it. Then it runs again.
	release = w.lockProject(projCluster)
	stalledAt := afterAt.Add(5 * time.Minute)
	w.clock.moveTo(stalledAt.Add(time.Second))
	w.eventually("the leader to claim the firing at "+stalledAt.Format(time.RFC3339), 90*time.Second, func() bool {
		return w.claimant(sc.ID, stalledAt) == leader.id
	})
	stalled := leader
	freeze := func(sig syscall.Signal) { _ = syscall.Kill(stalled.cmd.Process.Pid, sig) }
	frozen := true
	defer func() {
		if frozen {
			freeze(syscall.SIGCONT)
		}
	}()
	w.freezeOutsideAWrite(stalled)
	release()
	w.waitCluster(admin, follower, "the other member to lead once the frozen leader's lease runs out", 3*time.Minute,
		func(s clusterStatus) bool { return s.Leader == follower.id })
	live := admin.schedulesOf(follower.url(), projCluster)
	f4 := live.waitFiring(sc.ID, stalledAt)
	if f4.Outcome != "created" {
		t.Fatalf("the firing the stalled leader had claimed: %s", f4)
	}
	w.waitTaskDone(projCluster, f4.TaskID)
	w.waitNoRun(projCluster)
	freeze(syscall.SIGCONT)
	frozen = false
	w.waitCluster(admin, follower, "the resumed member to serve again", 2*time.Minute, func(s clusterStatus) bool {
		return s.live() == 2 && s.Leader == follower.id
	})
	// Let it finish whatever it was doing when it froze, then count.
	time.Sleep(8 * time.Second)

	tasks := w.scheduleTasks(projCluster, sc.ID)
	if len(tasks) != 4 {
		t.Fatalf("four fire times, %d tasks: %+v", len(tasks), tasks)
	}
	seen := map[string]bool{}
	for _, tk := range tasks {
		if seen[tk.FireAt] {
			t.Fatalf("two tasks for the fire time %s: %+v", tk.FireAt, tasks)
		}
		seen[tk.FireAt] = true
	}
	if got := outcomes(live.history(sc.ID)); got != "created created created created" {
		t.Fatalf("the firings: %s", got)
	}
	runs := w.harnessRuns(projCluster)
	if len(runs) != len(tasks) {
		t.Fatalf("%d tasks, the harness ran %d times: %q", len(tasks), len(runs), runs)
	}
	for i, tk := range tasks {
		if !strings.HasPrefix(runs[i], fmt.Sprintf("task=%d ", tk.ID)) {
			t.Fatalf("the harness ran %q, want each of the tasks %+v once, in order", runs, tasks)
		}
	}
}

// ── helpers of the scenes ────────────────────────────────────────────────────

// outcomes lists the firings' outcomes, oldest first.
func outcomes(fs []firing) string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Outcome)
	}
	return strings.Join(out, " ")
}

// claimant is the member that claimed the schedule's firing at at, "" while
// none has.
func (w *world) claimant(scheduleID string, at time.Time) string {
	db, err := sql.Open("sqlite", "file:"+w.controlPlane()+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return ""
	}
	defer db.Close()
	rows, err := db.Query(`SELECT fire_at, claimed_by FROM schedule_firings WHERE schedule_id = ?`, scheduleID)
	if err != nil {
		return ""
	}
	defer rows.Close()
	for rows.Next() {
		var fireAt, by string
		if rows.Scan(&fireAt, &by) != nil {
			return ""
		}
		if t, err := time.Parse(time.RFC3339Nano, fireAt); err == nil && t.Equal(at) {
			return by
		}
	}
	return ""
}

// freezeOutsideAWrite stops the hub process h with SIGSTOP at a moment it
// holds no write lock on the control plane. Every member writes there to take
// the lead, and a process frozen inside a write transaction would hold the
// lock, and the whole cluster, until it ran again: SQLite's behaviour, not
// the dispatcher's. So the freeze is tried again until the control plane is
// writable with h stopped.
func (w *world) freezeOutsideAWrite(h *hub) {
	w.t.Helper()
	pid := h.cmd.Process.Pid
	for attempt := 1; ; attempt++ {
		_ = syscall.Kill(pid, syscall.SIGSTOP)
		w.eventually(fmt.Sprintf("%s to stop", h), 10*time.Second, func() bool { return processStopped(pid) })
		if w.controlPlaneWritable() {
			return
		}
		_ = syscall.Kill(pid, syscall.SIGCONT)
		if attempt == 30 {
			w.t.Fatalf("%s held the control plane's write lock each of %d times it was stopped", h, attempt)
		}
		time.Sleep(time.Duration(100+50*attempt) * time.Millisecond)
	}
}

// processStopped reports whether pid is stopped by a signal.
func processStopped(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// pid (comm) state …: the comm may hold spaces, so read after its ")".
	rest := string(b)
	if i := strings.LastIndexByte(rest, ')'); i >= 0 {
		rest = rest[i+1:]
	}
	fields := strings.Fields(rest)
	return len(fields) > 0 && (fields[0] == "T" || fields[0] == "t")
}

// controlPlaneWritable reports whether a write transaction on the control
// plane can begin within a few seconds.
func (w *world) controlPlaneWritable() bool {
	db, err := sql.Open("sqlite", "file:"+w.controlPlane()+"?_pragma=busy_timeout(3000)")
	if err != nil {
		return false
	}
	defer db.Close()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return false
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return false
	}
	_, _ = conn.ExecContext(ctx, "ROLLBACK")
	return true
}

// lockProject takes the project database's write lock and returns what
// releases it: a hub writing the project's tasks waits on it, for its busy
// timeout, and fails.
func (w *world) lockProject(name string) func() {
	w.t.Helper()
	db, err := sql.Open("sqlite", "file:"+w.projectDB(name)+"?_pragma=busy_timeout(10000)")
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

// clusterStatus is GET /api/cluster.
type clusterStatus struct {
	Leader  string `json:"leader"`
	Members []struct {
		ID           string `json:"id"`
		AdvertiseURL string `json:"advertise_url"`
		Alive        bool   `json:"alive"`
	} `json:"members"`
}

func (s clusterStatus) live() int {
	n := 0
	for _, m := range s.Members {
		if m.Alive {
			n++
		}
	}
	return n
}

// memberOn is the id of the live member that advertises port. A process that
// served the port before it is listed too for a while, as not alive.
func (s clusterStatus) memberOn(t *testing.T, port int) string {
	t.Helper()
	suffix := fmt.Sprintf(":%d", port)
	for _, m := range s.Members {
		if m.Alive && strings.HasSuffix(m.AdvertiseURL, suffix) {
			return m.ID
		}
	}
	t.Fatalf("no live member advertises port %d: %+v", port, s)
	return ""
}

// waitCluster waits until the cluster, as the member at h reports it to p,
// satisfies cond.
func (w *world) waitCluster(p *person, h *hub, what string, timeout time.Duration,
	cond func(clusterStatus) bool) clusterStatus {
	w.t.Helper()
	var (
		last clusterStatus
		// answered is what h said last, for a wait that times out: which
		// members it saw alive and whom it took for the leader.
		answered string
		done     bool
	)
	defer func() {
		if !done {
			w.t.Logf("%s last answered /api/cluster with %s", h, answered)
		}
	}()
	w.eventually(what, timeout, func() bool {
		r := p.call(h.url(), http.MethodGet, "/api/cluster", nil)
		answered = fmt.Sprintf("HTTP %d %s", r.status, r.body)
		if r.status != http.StatusOK {
			return false
		}
		var st clusterStatus
		if json.Unmarshal(r.body, &st) != nil {
			return false
		}
		last = st
		return cond(st)
	})
	done = true
	return last
}
