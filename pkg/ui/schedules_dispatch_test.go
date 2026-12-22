package ui

// The hub fires schedules (Task 20545), against the resume rig: a hub with
// single sign-on and a role policy whose own project runs on the host, with a
// stand-in `cloop run` that runs a stub `claude` recording whose Claude home
// it ran on. Every firing here is a pass of the hub's own dispatcher, so what
// is under test is what the leader does: whom it acts for, which gates refuse,
// and what it tells whom.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/oidcauth"
	"github.com/blechschmidt/cloop/pkg/pausereason"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/scheduler"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// newScheduleHub is the resume rig with engineers maintaining every project,
// so alice and bob may own schedules, and a dispatcher that passes at once.
func newScheduleHub(t *testing.T) *resumeHub {
	t.Helper()
	h := newResumeHubWith(t, true)
	setScheduleRoles(t, h, authz.RoleMaintainer)
	h.srv.schedules.tune = func(o *scheduler.Options) { o.StartDelay = -1 }
	return h
}

// setScheduleRoles gives engineers role on every project, root staying admin.
func setScheduleRoles(t *testing.T, h *resumeHub, role authz.Role) {
	t.Helper()
	resolver, err := authz.New(authz.Config{Bindings: []authz.Binding{
		{Claim: authz.ClaimGroup, Value: "engineers", Role: role},
		{Claim: authz.ClaimGroup, Value: "owners", Role: authz.RoleAdmin},
	}})
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Authz = resolver
}

// project is the hub's own project as a schedule names it.
func (h *resumeHub) project(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// addSchedule gives the hub's project a schedule owned by owner, firing every
// five minutes, the first a minute or more ago: due at once, on time.
func (h *resumeHub) addSchedule(t *testing.T, owner, name string) statedb.Schedule {
	t.Helper()
	cp, err := h.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	spec := schedule.Spec{Name: name, Cron: "*/5 * * * *", TZ: "UTC", Enabled: true,
		Template: schedule.Template{Title: name + " task", Description: "What " + name + " does."}}
	sc, err := cp.CreateSchedule(h.project(t), owner, spec,
		statedb.ScheduleChange{Actor: owner, Now: time.Now().Add(-6 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if sc.NextRunAt.After(time.Now()) {
		t.Fatalf("the schedule is not due: next %s", sc.NextRunAt)
	}
	return sc
}

func (h *resumeHub) pass(t *testing.T) scheduler.Report {
	t.Helper()
	rep := h.srv.scheduleDispatcher().Pass(context.Background())
	if rep.Err != nil {
		t.Fatalf("pass: %v", rep.Err)
	}
	return rep
}

func (h *resumeHub) readSchedule(t *testing.T, id string) (statedb.Schedule, []statedb.Firing) {
	t.Helper()
	cp, err := h.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	sc, err := cp.Schedule(h.project(t), id)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := cp.ScheduleFirings(h.project(t), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	return sc, fs
}

func (h *resumeHub) scheduleTasks(t *testing.T, id string) []*pm.Task {
	t.Helper()
	st, err := state.Load(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []*pm.Task
	if st.Plan == nil {
		return nil
	}
	for _, task := range st.Plan.Tasks {
		if task.ScheduleID == id {
			out = append(out, task)
		}
	}
	return out
}

func (h *resumeHub) controlAudit(t *testing.T, action auditaction.Action) []map[string]any {
	t.Helper()
	cp, err := h.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	rows, _, err := cp.ListAuditEvents(statedb.AuditFilter{EventType: string(action)})
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, r := range rows {
		var p map[string]any
		_ = json.Unmarshal([]byte(r.Payload), &p)
		out = append(out, p)
	}
	return out
}

func (h *resumeHub) notices(t *testing.T) []statedb.ApprovalNotice {
	t.Helper()
	cp, err := h.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	out, err := cp.ApprovalNoticesAfter(0, 50)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// expireSessions ends every sign-in session of the rig: nobody has a live
// sign-in whose claims the hub could read.
func (h *resumeHub) expireSessions(t *testing.T) {
	t.Helper()
	conn, err := statedb.OpenConn(state.DBPath(h.dir), statedb.ReadWrite)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Exec(`UPDATE sessions SET expires_at = ?`,
		time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
}

func onlyFiringOf(t *testing.T, fs []statedb.Firing) statedb.Firing {
	t.Helper()
	if len(fs) != 1 {
		t.Fatalf("firings = %+v, want one", fs)
	}
	return fs[0]
}

// The core path. alice owns a schedule of a project she maintains; the
// leader's pass creates its task and starts a run through the Run button's
// primitives, on her own Claude home with the hub's ambient token cleared,
// records her as the run's starter, audits the firing and counts it.
func TestAFiringStartsARunActingForItsOwner(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice") // her own run first: she has a Claude home on this hub
	runsBefore := len(h.claudeRuns(t))
	sc := h.addSchedule(t, resumeAlice, "Nightly scan")

	rep := h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeCreated) ||
		rep.Firings[0].Run != schedule.RunStarted {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	h.settle(t)

	tasks := h.scheduleTasks(t, sc.ID)
	if len(tasks) != 1 || tasks[0].Title != "Nightly scan task" {
		t.Fatalf("tasks = %+v", tasks)
	}
	_, fs := h.readSchedule(t, sc.ID)
	if f := onlyFiringOf(t, fs); f.Outcome != string(schedule.OutcomeCreated) || f.Run != string(schedule.RunStarted) ||
		f.TaskID != tasks[0].ID {
		t.Fatalf("ledger = %+v", f)
	}
	if got := len(h.claudeRuns(t)); got != runsBefore+1 {
		t.Fatalf("claude ran %d times for the firing, want once", got-runsBefore)
	}
	h.lastRanFor(t, resumeAlice, "the scheduled run")
	if rec := readRecord(t, h.dir); rec.Identity != resumeAlice || rec.Basis != actedForStarter {
		t.Errorf("the run's record = %+v; want alice as its starter, so a resume acts for her", rec)
	}
	if rows := h.controlAudit(t, auditaction.ActionScheduleFired); len(rows) != 1 || rows[0]["owner"] != resumeAlice {
		t.Errorf("schedule.fired = %v", rows)
	}
	metrics := h.srv.gatherMetrics()
	for _, want := range []string{`cloop_schedule_firings_total{outcome="created"}`,
		`cloop_schedule_runs_total{run="started"}`, `cloop_schedule_lag_seconds_count`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("the scrape has no %s", want)
		}
	}
}

// An owner who is no longer a maintainer — engineers are operators here, and
// alice has a live sign-in that says so — loses the schedule: nothing is
// created, nothing runs, the schedule is disabled saying why, and the
// notifier has a schedule.disabled notice for the hub's channels.
func TestAnOwnerWhoIsNoLongerAMaintainerLosesTheSchedule(t *testing.T) {
	h := newResumeHubWith(t, true) // engineers are operators
	h.srv.schedules.tune = func(o *scheduler.Options) { o.StartDelay = -1 }
	runsBefore := len(h.claudeRuns(t))
	sc := h.addSchedule(t, resumeAlice, "Deploy")

	rep := h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeSkippedOwner) {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	got, fs := h.readSchedule(t, sc.ID)
	if got.Enabled || !strings.Contains(got.Note, "no longer a maintainer of the project") {
		t.Fatalf("schedule = %+v", got)
	}
	if f := onlyFiringOf(t, fs); f.Outcome != string(schedule.OutcomeSkippedOwner) {
		t.Fatalf("ledger = %+v", f)
	}
	if n := len(h.scheduleTasks(t, sc.ID)); n != 0 {
		t.Fatalf("%d tasks were created for an owner who lost the project", n)
	}
	if n := len(h.claudeRuns(t)); n != runsBefore {
		t.Fatal("a run was started for an owner who lost the project")
	}
	var found bool
	for _, n := range h.notices(t) {
		if n.Event == config.NotifyEventScheduleDisabled && strings.Contains(n.Payload, sc.ID) &&
			strings.Contains(n.Payload, "no longer a maintainer") {
			found = true
		}
	}
	if !found {
		t.Errorf("no schedule.disabled notice: %+v", h.notices(t))
	}
	if rows := h.controlAudit(t, auditaction.ActionScheduleDisabled); len(rows) != 1 || rows[0]["cause"] != "owner" {
		t.Errorf("schedule.disabled = %v", rows)
	}
}

// Where a maintainer's role comes from a group claim and they have no live
// sign-in, the hub can confirm nothing: the firing is refused this time and
// the schedule kept. Once they sign in again it fires.
func TestAnOwnerTheHubCannotConfirmIsRefusedNotDisabled(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice")
	sc := h.addSchedule(t, resumeAlice, "Scan")
	h.expireSessions(t)

	rep := h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeSkippedRefused) ||
		!strings.Contains(rep.Firings[0].Reason, "cannot confirm") {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	if got, _ := h.readSchedule(t, sc.ID); !got.Enabled {
		t.Fatalf("an owner the hub could not confirm lost the schedule: %+v", got)
	}
	if n := len(h.scheduleTasks(t, sc.ID)); n != 0 {
		t.Fatalf("%d tasks were created for an unconfirmed owner", n)
	}
}

// An offboarded owner's schedule is disabled at its next firing, in words
// that do not say they were offboarded.
func TestAnOffboardedOwnersScheduleIsDisabled(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice")
	sc := h.addSchedule(t, resumeAlice, "Patch")
	h.offboard(t, resumeAlice)

	rep := h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeSkippedOwner) {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	got, _ := h.readSchedule(t, sc.ID)
	if got.Enabled || !strings.Contains(got.Note, "may no longer be acted for on this project") ||
		strings.Contains(got.Note, "left the company") || strings.Contains(got.Note, "offboard") {
		t.Fatalf("schedule = %+v", got)
	}
}

// The starter rules: an owner with no Claude login the hub may use on the
// executor the run would take — alice never signed in to Claude here — has
// the firing refused, with the reason, and the schedule kept.
func TestAFiringWithoutTheOwnersClaudeLoginIsRefused(t *testing.T) {
	h := newScheduleHub(t)
	sc := h.addSchedule(t, resumeAlice, "Scan")
	rep := h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeSkippedRefused) ||
		!strings.Contains(rep.Firings[0].Reason, "no Claude Code login on this hub") {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	if got, _ := h.readSchedule(t, sc.ID); !got.Enabled {
		t.Fatal("a refused firing disabled the schedule")
	}
	if rows := h.controlAudit(t, auditaction.ActionScheduleSkipped); len(rows) != 1 ||
		rows[0]["outcome"] != string(schedule.OutcomeSkippedRefused) {
		t.Errorf("schedule.skipped = %v", rows)
	}
	if n := len(h.claudeRuns(t)); n != 0 {
		t.Fatalf("claude ran %d times", n)
	}
}

// On a hub that refuses host processes, a firing of a project bound to the
// host is refused at the same resolution every run meets: no harness starts
// on the hub's host, and the firing says why.
func TestAFiringNeverStartsAHarnessOnAHubThatRefusesHostProcesses(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice")
	runsBefore := len(h.claudeRuns(t))
	denyHostExecution(t)
	sc := h.addSchedule(t, resumeAlice, "Scan")

	rep := h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeSkippedRefused) ||
		!strings.Contains(rep.Firings[0].Reason, "host execution is disabled") {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	h.settle(t)
	if n := len(h.claudeRuns(t)); n != runsBefore {
		t.Fatalf("a firing started %d harnesses on a hub that refuses host processes", n-runsBefore)
	}
	if n := len(h.scheduleTasks(t, sc.ID)); n != 0 {
		t.Fatalf("%d tasks were created for a refused firing", n)
	}
}

// The schedule_instance message goes to every dashboard whose credential may
// read the project — on its page or on the projects page — and to nobody
// else's.
func TestTheScheduleInstanceMessageReachesOnlyItsReaders(t *testing.T) {
	h := newScheduleHub(t)
	project := h.project(t)
	join := func(room string, id *oidcauth.Identity) *hubClient {
		hc := &hubClient{ch: make(chan wsMessage, 4), resync: make(chan struct{}, 1), user: id}
		h.srv.hubMu.Lock()
		if h.srv.hubClients[room] == nil {
			h.srv.hubClients[room] = map[*hubClient]struct{}{}
		}
		h.srv.hubClients[room][hc] = struct{}{}
		h.srv.hubMu.Unlock()
		return hc
	}
	alice := join(project, &oidcauth.Identity{Email: resumeAlice, Sub: "sub-alice", Groups: []string{"engineers"}})
	bobOnProjects := join(hubRoomGlobal, &oidcauth.Identity{Email: resumeBob, Sub: "sub-bob", Groups: []string{"engineers"}})
	eve := join(hubRoomGlobal, &oidcauth.Identity{Email: "eve@example.com", Sub: "sub-eve"})

	h.srv.pushScheduleInstance(statedb.Firing{Project: project, ScheduleID: "sch_000000000000000000000001",
		ScheduleName: "Scan", FireAt: time.Now(), TaskID: 7, Task: &pm.Task{ID: 7, Title: "Scan task"}})
	for name, hc := range map[string]*hubClient{"alice": alice, "bob on the projects page": bobOnProjects} {
		select {
		case msg := <-hc.ch:
			var ev scheduleInstanceEvent
			if msg.Type != "schedule_instance" || json.Unmarshal(msg.Data, &ev) != nil || ev.TaskID != 7 ||
				ev.Project != project || ev.Schedule != "Scan" || ev.Title != "Scan task" {
				t.Errorf("%s got %s %s", name, msg.Type, msg.Data)
			}
		default:
			t.Errorf("%s, who may read the project, was not told", name)
		}
	}
	if len(eve.ch) != 0 {
		t.Error("eve, who may not read the project, was told of its task")
	}
}

// TestRemovingAProjectDeletesItsSchedules: a project leaving the hub takes its
// schedules with it — keyed by path, one left standing would fire, as its
// owner, in whatever is registered there next — and another project's stand.
func TestRemovingAProjectDeletesItsSchedules(t *testing.T) {
	f, other := newReadersFixture(t)
	db, err := statedb.Open(state.DBPath(f.srv.WorkDir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cp := db.AsControlPlane()
	add := func(project string) statedb.Schedule {
		t.Helper()
		abs, _ := filepath.Abs(project)
		sc, err := cp.CreateSchedule(abs, "alice@example.com", schedule.Spec{Name: "Nightly", Cron: "0 2 * * *",
			TZ: "UTC", Enabled: true, Template: schedule.Template{Title: "Scan"}}, statedb.ScheduleChange{Actor: "test"})
		if err != nil {
			t.Fatal(err)
		}
		return sc
	}
	gone, kept := add(f.project), add(other)
	if code, body := f.call(t, f.alice, http.MethodDelete, "/api/projects/"+itoa(f.idx(t, f.alice, f.project)), nil); code != http.StatusOK {
		t.Fatalf("remove the project: %d %v", code, body)
	}
	if sc, err := cp.Schedule(gone.Project, gone.ID); err != nil || sc.Live() || sc.Enabled || !sc.NextRunAt.IsZero() {
		t.Errorf("the removed project's schedule: %+v, %v", sc, err)
	}
	if due, _ := cp.DueSchedules(time.Now().Add(48*time.Hour), 0); len(due) != 1 || due[0].ID != kept.ID {
		t.Errorf("due after the removal = %+v; want only the other project's", due)
	}
}

// An executor's access list is met by a scheduled run as by its owner's own
// Run: restricted to a group alice is not in, the firing is refused, saying
// so, though a resume of a run she was already admitted to would be let
// through; admitted by name, it fires.
func TestAScheduledRunMeetsTheExecutorsAccessList(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice")
	ex, err := executor.Resolve(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := h.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	if err := cp.AddExecutorAudience(ex.ID(), "group", "ml-team", "root"); err != nil {
		t.Fatal(err)
	}
	sc := h.addSchedule(t, resumeAlice, "Scan")
	rep := h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeSkippedRefused) ||
		!strings.Contains(rep.Firings[0].Reason, "not on its access list") {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	if n := len(h.scheduleTasks(t, sc.ID)); n != 0 {
		t.Fatalf("%d tasks for a refused firing", n)
	}
	if err := cp.AddExecutorAudience(ex.ID(), "user", resumeAlice, "root"); err != nil {
		t.Fatal(err)
	}
	// The next firing, five minutes on, is due once the clock passes it.
	got, _ := h.readSchedule(t, sc.ID)
	h.srv.nowFn = func() time.Time { return got.NextRunAt.Add(time.Second) }
	h.srv.schedules.mu.Lock()
	h.srv.schedules.dispatcher = nil
	h.srv.schedules.tune = func(o *scheduler.Options) {
		o.StartDelay = -1
		o.Clock = fixedClock{at: got.NextRunAt.Add(time.Second)}
	}
	h.srv.schedules.mu.Unlock()
	rep = h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeCreated) {
		t.Fatalf("admitted by name: pass = %+v", rep.Firings)
	}
	h.settle(t)
}

// A person stopped the project: a firing creates its task, and the run waits
// for someone to start it — the hub does not undo a person's Stop.
func TestAFiringDoesNotUndoAPersonsStop(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice")
	runsBefore := len(h.claudeRuns(t))
	setPauseReason(t, h.dir, pausereason.New(pausereason.CodeOperator, "stopped by alice"))
	sc := h.addSchedule(t, resumeAlice, "Scan")
	rep := h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeCreated) ||
		rep.Firings[0].Run != schedule.RunHeld || !strings.Contains(rep.Firings[0].Reason, "stopped the project") {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	if n := len(h.scheduleTasks(t, sc.ID)); n != 1 {
		t.Fatalf("%d tasks, want the firing's", n)
	}
	h.settle(t)
	if n := len(h.claudeRuns(t)); n != runsBefore {
		t.Fatal("a firing started a run of a project a person stopped")
	}
}

// A schedule of a project this member does not list stays due — a registry
// that cannot be read just now disables nothing — and fires once it is listed.
func TestAScheduleOfAProjectNotListedStaysDue(t *testing.T) {
	h := newScheduleHub(t)
	cp, err := h.srv.controlPlaneDB()
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	// A project's directory with its database, which this hub does not list.
	elsewhere := t.TempDir()
	if err := os.MkdirAll(filepath.Join(elsewhere, ".cloop"), 0o755); err != nil {
		t.Fatal(err)
	}
	pdb, err := statedb.Open(state.DBPath(elsewhere))
	if err != nil {
		t.Fatal(err)
	}
	pdb.Close()
	sc, err := cp.CreateSchedule(elsewhere, resumeAlice, schedule.Spec{Name: "Elsewhere", Cron: "*/5 * * * *", TZ: "UTC",
		Enabled: true, Template: schedule.Template{Title: "Elsewhere"}},
		statedb.ScheduleChange{Now: time.Now().Add(-6 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	rep := h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Err == nil ||
		!strings.Contains(rep.Firings[0].Err.Error(), "not a project registered on this hub member") {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	got, err := cp.Schedule(elsewhere, sc.ID)
	if err != nil || !got.Enabled || !got.NextRunAt.Equal(sc.NextRunAt) {
		t.Fatalf("the schedule = %+v, %v; want it enabled and still due", got, err)
	}
	if fs, _ := cp.ScheduleFirings(elsewhere, sc.ID, 0); len(fs) != 0 {
		t.Fatalf("firings = %+v; want none claimed", fs)
	}
}

// fixedClock is a scheduler clock stopped at one moment.
type fixedClock struct{ at time.Time }

func (c fixedClock) Now() time.Time { return c.at }

func (c fixedClock) Timer(d time.Duration) (<-chan time.Time, func() bool) {
	t := time.NewTimer(d)
	return t.C, t.Stop
}

// A run on the hub's own filesystem takes a task created while it runs at its
// next task boundary, but not one created as it was ending, having found
// nothing left to do. A firing that judged such a task joined the run gets a
// run of its own once that run has ended, acting for the schedule's owner, and
// is decided again only once: the end of the run started for it decides
// nothing more, though the task is still waiting (the fixture's stand-in for
// a run never finishes one).
func TestAFiringThatJoinedAnEndingRunGetsARunWhenItEnds(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice") // her own run first: she has a Claude home on this hub
	runsBefore := len(h.claudeRuns(t))
	sc := h.addSchedule(t, resumeAlice, "Late joiner")
	since := time.Now()

	// A run of the project is under way when the firing's run is decided.
	if !h.srv.beginRunStart(h.dir) {
		t.Fatal("could not mark a start of the project")
	}
	rep := h.pass(t)
	h.srv.endRunStart(h.dir)
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeCreated) ||
		rep.Firings[0].Run != schedule.RunJoined {
		t.Fatalf("pass = %+v; want the task joined to the run under way", rep.Firings)
	}
	tasks := h.scheduleTasks(t, sc.ID)
	if len(tasks) != 1 || tasks[0].Status != pm.TaskPending {
		t.Fatalf("tasks = %+v", tasks)
	}

	// That run ends without having taken the task: it gets a run of its own.
	h.srv.redecideJoinedFirings(h.dir, since)
	h.settle(t)
	_, fs := h.readSchedule(t, sc.ID)
	if f := onlyFiringOf(t, fs); f.Run != string(schedule.RunStarted) || f.TaskID != tasks[0].ID {
		t.Fatalf("ledger = %+v; want the run decided again and started", f)
	}
	if got := len(h.claudeRuns(t)); got != runsBefore+1 {
		t.Fatalf("claude ran %d times for the task, want once", got-runsBefore)
	}
	h.lastRanFor(t, resumeAlice, "the run decided again for the firing")

	// The run started for it has ended too: nothing is decided a third time.
	h.srv.redecideJoinedFirings(h.dir, since)
	h.settle(t)
	if got := len(h.claudeRuns(t)); got != runsBefore+1 {
		t.Fatalf("claude ran %d times for the task, want once", got-runsBefore)
	}
	if _, fs := h.readSchedule(t, sc.ID); onlyFiringOf(t, fs).Run != string(schedule.RunStarted) {
		t.Fatalf("ledger = %+v", fs)
	}
}

// A firing whose task joined a run is left alone when a run that began after
// it was decided ends, and when the run it joined took the task.
func TestAFiringWhoseJoinedRunTookTheTaskIsLeftAlone(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice")
	runs := len(h.claudeRuns(t))
	sc := h.addSchedule(t, resumeAlice, "Taken in turn")
	before := time.Now()
	if !h.srv.beginRunStart(h.dir) {
		t.Fatal("could not mark a start of the project")
	}
	rep := h.pass(t)
	h.srv.endRunStart(h.dir)
	if len(rep.Firings) != 1 || rep.Firings[0].Run != schedule.RunJoined {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	// A run followed only since after the firing was decided ends.
	h.srv.redecideJoinedFirings(h.dir, time.Now().Add(time.Minute))
	_, fs := h.readSchedule(t, sc.ID)
	if f := onlyFiringOf(t, fs); f.Run != string(schedule.RunJoined) {
		t.Fatalf("a later run's end decided the firing again: %+v", f)
	}
	// The run it joined took the task, and ends.
	st, err := state.Load(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	taken := false
	for _, task := range st.Plan.Tasks {
		if task.ScheduleID == sc.ID {
			task.Status, taken = pm.TaskDone, true
		}
	}
	if !taken {
		t.Fatal("the firing's task is not in the plan")
	}
	if err := st.SaveDirect(); err != nil {
		t.Fatal(err)
	}
	h.srv.redecideJoinedFirings(h.dir, before)
	h.settle(t)
	_, fs = h.readSchedule(t, sc.ID)
	if f := onlyFiringOf(t, fs); f.Run != string(schedule.RunJoined) {
		t.Fatalf("a firing whose task was taken was decided again: %+v", f)
	}
	if got := len(h.claudeRuns(t)); got != runs {
		t.Fatalf("claude ran %d more times for a task that was done", got-runs)
	}
}

// The same, through the path every run's end takes: a run this member follows
// is under way when the firing is decided, so the task joins it; the run ends
// without having taken it, and settling it starts one for the task.
func TestARunEndingWithAJoinedTaskItNeverTookIsFollowedByOne(t *testing.T) {
	h := newScheduleHub(t)
	h.run(t, "alice") // her own run first: she has a Claude home on this hub
	runsBefore := len(h.claudeRuns(t))
	sc := h.addSchedule(t, resumeAlice, "Joined at the end")

	ending := &endingExecutor{}
	h.srv.trackRunWithCancel(h.dir, ending, "h-ending", func() {})
	rep := h.pass(t)
	if len(rep.Firings) != 1 || rep.Firings[0].Run != schedule.RunJoined {
		t.Fatalf("pass = %+v; want the task joined to the run under way", rep.Firings)
	}

	ending.ended.Store(true)
	h.srv.runEnded(h.dir, ending, "h-ending")
	h.settle(t)
	_, fs := h.readSchedule(t, sc.ID)
	if f := onlyFiringOf(t, fs); f.Run != string(schedule.RunStarted) {
		t.Fatalf("ledger = %+v; want a run started for the task when the run it joined ended", f)
	}
	if got := len(h.claudeRuns(t)); got != runsBefore+1 {
		t.Fatalf("claude ran %d times for the task, want once", got-runsBefore)
	}
	h.lastRanFor(t, resumeAlice, "the run that followed the one the task joined")
}

// The run a firing's task joins ends, and is settled, between the
// dispatcher's look at the project and its record of the answer (Task 20556).
// Settling looked for the firings that joined the run before this one was
// one, so nothing would have decided it again. Once its record is in, the
// dispatcher finds the project has no run any more and starts one for the
// task, acting for the schedule's owner.
func TestAJoinedRunSettledBeforeTheRecordIsFollowedByOne(t *testing.T) {
	h := newScheduleHub(t)
	ending := &endingExecutor{}
	var settled atomic.Bool
	h.srv.schedules.tune = func(o *scheduler.Options) {
		o.StartDelay = -1
		o.Host = endsTheRunOnJoining{Host: o.Host, end: func() {
			if settled.CompareAndSwap(false, true) {
				ending.ended.Store(true)
				h.srv.runEnded(h.dir, ending, "h-ending")
			}
		}}
	}
	h.run(t, "alice") // her own run first: she has a Claude home on this hub
	runsBefore := len(h.claudeRuns(t))
	sc := h.addSchedule(t, resumeAlice, "Joined as it ended")

	h.srv.trackRunWithCancel(h.dir, ending, "h-ending", func() {})
	rep := h.pass(t)
	if !settled.Load() {
		t.Fatal("the firing's task never joined the run under way")
	}
	if len(rep.Firings) != 1 || rep.Firings[0].Run != schedule.RunStarted {
		t.Fatalf("pass = %+v; want the run decided again and started", rep.Firings)
	}
	h.settle(t)
	_, fs := h.readSchedule(t, sc.ID)
	if f := onlyFiringOf(t, fs); f.Run != string(schedule.RunStarted) {
		t.Fatalf("ledger = %+v; want a run started for the task", f)
	}
	if got := len(h.claudeRuns(t)); got != runsBefore+1 {
		t.Fatalf("claude ran %d times for the task, want once", got-runsBefore)
	}
	h.lastRanFor(t, resumeAlice, "the run started for a task that joined a run as it ended")
}

// endsTheRunOnJoining is the hub as the dispatcher asks it, except that when
// Dispatch answers that a task joined the project's run, end is called — the
// run ends and is settled — before the answer is returned to be recorded.
type endsTheRunOnJoining struct {
	scheduler.Host
	end func()
}

func (h endsTheRunOnJoining) Dispatch(ctx context.Context, f statedb.Firing) scheduler.Decision {
	dec := h.Host.Dispatch(ctx, f)
	if dec.Run == schedule.RunJoined {
		h.end()
	}
	return dec
}

// endingExecutor follows one run, running until the test says it has ended.
type endingExecutor struct {
	stubExecutor
	ended atomic.Bool
}

func (e *endingExecutor) Status(context.Context, string) (executor.Status, error) {
	if e.ended.Load() {
		return executor.Status{State: executor.StateExited}, nil
	}
	return executor.Status{State: executor.StateRunning}, nil
}
