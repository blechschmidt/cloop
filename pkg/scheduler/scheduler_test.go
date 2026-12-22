package scheduler_test

// The dispatcher against real databases — a control plane and project
// databases from statedbtest — a fake clock and a fake hub (Task 20545).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/scheduler"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	projA = "/srv/projects/alpha"
	projB = "/srv/projects/beta"
	owner = "alice@example.com"
)

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

// ── the fake clock ──────────────────────────────────────────────────────────

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	at      time.Time
	c       chan time.Time
	stopped bool
	fired   bool
}

func newClock(t time.Time) *fakeClock { return &fakeClock{now: t} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Timer(d time.Duration) (<-chan time.Time, func() bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{at: c.now.Add(d), c: make(chan time.Time, 1)}
	if d <= 0 {
		t.fired = true
		t.c <- c.now
	}
	c.timers = append(c.timers, t)
	return t.c, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.stopped && !t.fired
		t.stopped = true
		return was
	}
}

// Advance moves the clock and fires every timer now due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	for _, t := range c.timers {
		if !t.stopped && !t.fired && !t.at.After(c.now) {
			t.fired = true
			t.c <- c.now
		}
	}
}

// Set moves the clock to t without firing anything: a pass called by hand.
func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// waiting reports how many timers are armed: a Run loop asleep.
func (c *fakeClock) waiting() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if !t.stopped && !t.fired {
			n++
		}
	}
	return n
}

// ── the fake hub ────────────────────────────────────────────────────────────

type fakeHost struct {
	mu         sync.Mutex
	verdicts   map[string]scheduler.OwnerVerdict // by schedule id
	refusal    string
	preErr     error
	decide     func(f statedb.Firing) scheduler.Decision
	active     func(project string) bool // RunActive; nil: a run is in progress
	actives    int                       // how often RunActive was asked
	panicOn    string                    // a schedule id whose Owner panics
	preflights int
	dispatched []statedb.Firing
	created    []statedb.Firing
	disabled   []string
}

func (h *fakeHost) Owner(_ context.Context, sc statedb.Schedule) scheduler.OwnerVerdict {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sc.ID == h.panicOn {
		panic("the owner check of " + sc.ID + " blew up")
	}
	return h.verdicts[sc.ID]
}

func (h *fakeHost) Preflight(_ context.Context, _ statedb.Schedule) scheduler.Preflight {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.preflights++
	return scheduler.Preflight{Refused: h.refusal, Err: h.preErr}
}

func (h *fakeHost) Dispatch(_ context.Context, f statedb.Firing) scheduler.Decision {
	h.mu.Lock()
	h.dispatched = append(h.dispatched, f)
	decide := h.decide
	h.mu.Unlock()
	if decide != nil {
		return decide(f)
	}
	return scheduler.Decision{Run: schedule.RunStarted}
}

func (h *fakeHost) RunActive(_ context.Context, project string) bool {
	h.mu.Lock()
	h.actives++
	active := h.active
	h.mu.Unlock()
	return active == nil || active(project)
}

func (h *fakeHost) Notice(sc statedb.Schedule, reason string, at time.Time) *statedb.ScheduleNotice {
	payload, _ := json.Marshal(map[string]string{"schedule": sc.ID, "reason": reason})
	return &statedb.ScheduleNotice{Key: "schedule.disabled:" + sc.ID + "@" + sc.NextRunAt.Format(time.RFC3339),
		Event: "schedule.disabled", Payload: string(payload)}
}

func (h *fakeHost) Created(f statedb.Firing) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.created = append(h.created, f)
}

func (h *fakeHost) Disabled(sc statedb.Schedule, _ string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.disabled = append(h.disabled, sc.ID)
}

func (h *fakeHost) counts() (dispatched, created, disabled, preflights int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.dispatched), len(h.created), len(h.disabled), h.preflights
}

// ── the world ───────────────────────────────────────────────────────────────

// world is a hub's control plane and two projects' databases.
type world struct {
	t       *testing.T
	cpPath  string
	pdbPath map[string]string
	cp      *statedb.DB
	clock   *fakeClock
}

func newWorld(t *testing.T, now time.Time) *world {
	t.Helper()
	w := &world{t: t, cpPath: statedbtest.Path(t), clock: newClock(now),
		pdbPath: map[string]string{projA: statedbtest.Path(t), projB: statedbtest.Path(t)}}
	w.cp = w.open(w.cpPath).AsControlPlane()
	return w
}

func (w *world) open(path string) *statedb.DB {
	w.t.Helper()
	db, err := statedb.Open(path)
	if err != nil {
		w.t.Fatalf("open %s: %v", path, err)
	}
	w.t.Cleanup(func() { _ = db.Close() })
	return db
}

// project opens project p's database for the test's own reads, closed when
// the test ends.
func (w *world) project(p string) *statedb.DB { return w.open(w.pdbPath[p]).AsProject() }

// withProject runs fn on a handle of project p's database closed as it returns,
// for reads in a loop.
func (w *world) withProject(p string, fn func(*statedb.DB)) {
	w.t.Helper()
	db, err := statedb.Open(w.pdbPath[p])
	if err != nil {
		w.t.Fatalf("open %s: %v", p, err)
	}
	defer db.Close() //nolint:errcheck
	fn(db.AsProject())
}

func (w *world) dispatcher(member string, host scheduler.Host, alive func(string) bool) *scheduler.Dispatcher {
	return scheduler.New(scheduler.Options{
		Member: member,
		OpenControlPlane: func() (*statedb.DB, error) {
			db, err := statedb.Open(w.cpPath)
			if err != nil {
				return nil, err
			}
			return db.AsControlPlane(), nil
		},
		OpenProject: func(p string) (*statedb.DB, error) {
			path, ok := w.pdbPath[p]
			if !ok {
				return nil, fmt.Errorf("no project %s", p)
			}
			db, err := statedb.Open(path)
			if err != nil {
				return nil, err
			}
			return db.AsProject(), nil
		},
		Host:       host,
		Alive:      alive,
		Clock:      w.clock,
		StartDelay: -1,
		Logf:       func(format string, args ...any) { w.t.Logf(format, args...) },
	})
}

func (w *world) schedule(project, name, cron string, edit func(*schedule.Spec)) statedb.Schedule {
	w.t.Helper()
	spec := schedule.Spec{Name: name, Cron: cron, TZ: "UTC", Enabled: true,
		Template: schedule.Template{Title: name + " task", Description: "Do what " + name + " does."}}
	if edit != nil {
		edit(&spec)
	}
	sc, err := w.cp.CreateSchedule(project, owner, spec, statedb.ScheduleChange{Actor: owner, Now: w.clock.Now()})
	if err != nil {
		w.t.Fatalf("CreateSchedule(%s): %v", name, err)
	}
	return sc
}

func (w *world) tasks(project, scheduleID string) []*pm.Task {
	w.t.Helper()
	var st *statedb.State
	var err error
	w.withProject(project, func(db *statedb.DB) { st, err = db.LoadState() })
	if err != nil {
		w.t.Fatalf("LoadState: %v", err)
	}
	var out []*pm.Task
	if st.Plan == nil {
		return nil
	}
	for _, t := range st.Plan.Tasks {
		if t.ScheduleID == scheduleID {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (w *world) firings(project, id string) []statedb.Firing {
	w.t.Helper()
	fs, err := w.cp.ScheduleFirings(project, id, 0)
	if err != nil {
		w.t.Fatalf("ScheduleFirings: %v", err)
	}
	return fs
}

func (w *world) audit(action auditaction.Action) []map[string]any {
	w.t.Helper()
	rows, _, err := w.cp.ListAuditEvents(statedb.AuditFilter{EventType: string(action)})
	if err != nil {
		w.t.Fatalf("ListAuditEvents: %v", err)
	}
	var out []map[string]any
	for _, r := range rows {
		var p map[string]any
		_ = json.Unmarshal([]byte(r.Payload), &p)
		out = append(out, p)
	}
	return out
}

func (w *world) setStatus(project string, id int, status pm.TaskStatus) {
	w.t.Helper()
	w.withProject(project, func(pdb *statedb.DB) {
		t, err := pdb.LoadTask(id)
		if err != nil {
			w.t.Fatalf("LoadTask(%d): %v", id, err)
		}
		t.Status = status
		if err := pdb.UpsertTask(t); err != nil {
			w.t.Fatalf("UpsertTask: %v", err)
		}
	})
}

func onlyFiring(t *testing.T, fs []statedb.Firing) statedb.Firing {
	t.Helper()
	if len(fs) != 1 {
		t.Fatalf("firings = %+v, want one", fs)
	}
	return fs[0]
}

// ── the tests ───────────────────────────────────────────────────────────────

// TestAFiringCreatesItsTaskAndStartsARun: a due firing creates one task from
// the template, records it, starts a run once, and the schedule moves on.
func TestAFiringCreatesItsTaskAndStartsARun(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{}
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Nightly scan", "0 2 * * *", nil)

	w.clock.Set(at("2026-12-13T01:59:00Z"))
	if rep := d.Pass(context.Background()); len(rep.Firings) != 0 || !rep.Next.Equal(at("2026-12-13T02:00:00Z")) {
		t.Fatalf("a pass before the firing settled %+v, next %s", rep.Firings, rep.Next)
	}

	w.clock.Set(at("2026-12-13T02:00:03Z"))
	rep := d.Pass(context.Background())
	if rep.Err != nil || len(rep.Firings) != 1 {
		t.Fatalf("pass = %+v", rep)
	}
	r := rep.Firings[0]
	if r.Outcome != string(schedule.OutcomeCreated) || r.Run != schedule.RunStarted || r.TaskID == 0 {
		t.Fatalf("result = %+v", r)
	}
	tasks := w.tasks(projA, sc.ID)
	if len(tasks) != 1 || tasks[0].Title != "Nightly scan task" || tasks[0].Status != pm.TaskPending ||
		tasks[0].FireAt == nil || !tasks[0].FireAt.Equal(at("2026-12-13T02:00:00Z")) {
		t.Fatalf("tasks = %+v", tasks)
	}
	f := onlyFiring(t, w.firings(projA, sc.ID))
	if f.Outcome != string(schedule.OutcomeCreated) || f.TaskID != tasks[0].ID || f.Run != string(schedule.RunStarted) ||
		f.ClaimedBy != "hub-a" || f.Late {
		t.Fatalf("ledger = %+v", f)
	}
	if n, c, _, p := host.counts(); n != 1 || c != 1 || p != 1 {
		t.Fatalf("dispatched %d, created %d, preflights %d; want 1 each", n, c, p)
	}
	if rows := w.audit(auditaction.ActionScheduleFired); len(rows) != 1 || rows[0]["task_id"] != float64(tasks[0].ID) {
		t.Fatalf("schedule.fired rows = %v", rows)
	}
	if !rep.Next.Equal(at("2026-12-14T02:00:00Z")) {
		t.Fatalf("next = %s, want tomorrow 02:00", rep.Next)
	}

	// The same moment again: nothing more is due.
	if rep := d.Pass(context.Background()); len(rep.Firings) != 0 {
		t.Fatalf("a second pass settled %+v", rep.Firings)
	}
	if got := len(w.tasks(projA, sc.ID)); got != 1 {
		t.Fatalf("%d tasks after the second pass, want 1", got)
	}
}

// TestOverlapSkipsWhileTheLastTaskIsUnfinished: with the skip policy a
// firing finding the schedule's task still pending or running creates
// nothing, says why, and audits it; once the task is done the next firing
// creates. With queue_one a firing queues behind a running task, never two.
func TestOverlapSkipsWhileTheLastTaskIsUnfinished(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{}
	d := w.dispatcher("hub-a", host, nil)
	skip := w.schedule(projA, "Skip", "0 * * * *", nil)
	queue := w.schedule(projB, "Queue", "0 * * * *", func(s *schedule.Spec) { s.Overlap = schedule.OverlapQueueOne })

	w.clock.Set(at("2026-12-13T02:00:01Z"))
	d.Pass(context.Background())
	first := w.tasks(projA, skip.ID)
	if len(first) != 1 || len(w.tasks(projB, queue.ID)) != 1 {
		t.Fatal("the first firings created no tasks")
	}

	// 03:00 — skip's task is still pending; queue's is pending too.
	w.clock.Set(at("2026-12-13T03:00:01Z"))
	d.Pass(context.Background())
	if got := len(w.tasks(projA, skip.ID)); got != 1 {
		t.Fatalf("skip: %d tasks, want 1", got)
	}
	if got := len(w.tasks(projB, queue.ID)); got != 1 {
		t.Fatalf("queue_one queued behind a task that has not started: %d tasks", got)
	}
	f := w.firings(projA, skip.ID)[0]
	if f.Outcome != string(schedule.OutcomeSkippedOverlap) || !strings.Contains(f.Reason, "still pending or running") {
		t.Fatalf("skip's 03:00 firing = %+v", f)
	}
	rows := w.audit(auditaction.ActionScheduleSkipped)
	if len(rows) != 2 || rows[0]["outcome"] != string(schedule.OutcomeSkippedOverlap) {
		t.Fatalf("schedule.skipped rows = %v", rows)
	}

	// 04:00 — skip's task finished; queue's is running.
	w.setStatus(projA, first[0].ID, pm.TaskDone)
	w.setStatus(projB, w.tasks(projB, queue.ID)[0].ID, pm.TaskInProgress)
	w.clock.Set(at("2026-12-13T04:00:01Z"))
	d.Pass(context.Background())
	if got := len(w.tasks(projA, skip.ID)); got != 2 {
		t.Fatalf("skip after its task finished: %d tasks, want 2", got)
	}
	if got := len(w.tasks(projB, queue.ID)); got != 2 {
		t.Fatalf("queue_one behind a running task: %d tasks, want 2", got)
	}

	// 05:00 — queue has one running and one queued: no third.
	w.clock.Set(at("2026-12-13T05:00:01Z"))
	d.Pass(context.Background())
	if got := len(w.tasks(projB, queue.ID)); got != 2 {
		t.Fatalf("queue_one queued a second task: %d tasks", got)
	}
}

// TestCatchUpAfterDowntimeFiresOnce: a hub that was down for three hours
// fires a run_once schedule exactly once when it comes back — late, standing
// for the firings it missed — and a skip schedule not at all; neither bursts.
func TestCatchUpAfterDowntimeFiresOnce(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{}
	d := w.dispatcher("hub-a", host, nil)
	once := w.schedule(projA, "Once", "*/5 * * * *", func(s *schedule.Spec) { s.Missed = schedule.MissedRunOnce })
	skip := w.schedule(projB, "Skip", "*/5 * * * *", nil)

	// Down from 01:00 until 04:00:30.
	w.clock.Set(at("2026-12-13T04:00:30Z"))
	for i := 0; i < 3; i++ {
		d.Pass(context.Background())
	}
	if got := w.tasks(projA, once.ID); len(got) != 1 {
		t.Fatalf("run_once after downtime: %d tasks, want exactly 1", len(got))
	}
	f := onlyFiring(t, w.firings(projA, once.ID))
	if f.Outcome != string(schedule.OutcomeCreated) || !f.Late || f.Coalesced < 30 {
		t.Fatalf("catch-up firing = %+v; want late, standing for the ~36 missed", f)
	}
	if got := w.tasks(projB, skip.ID); len(got) != 0 {
		t.Fatalf("skip after downtime created %d tasks", len(got))
	}
	g := onlyFiring(t, w.firings(projB, skip.ID))
	if g.Outcome != string(schedule.OutcomeSkippedMissed) || !strings.Contains(g.Reason, "missed-run policy") {
		t.Fatalf("missed firing = %+v", g)
	}
	// Both go on from the next firing after now, on time.
	for _, id := range []struct{ p, id string }{{projA, once.ID}, {projB, skip.ID}} {
		sc, err := w.cp.Schedule(id.p, id.id)
		if err != nil || !sc.NextRunAt.Equal(at("2026-12-13T04:05:00Z")) {
			t.Fatalf("next of %s = %v, %v; want 04:05", id.id, sc.NextRunAt, err)
		}
	}
}

// TestAGateRefusalSkipsTheFiringAndCreatesNothing: a gate the run would have
// to pass refuses it, so the firing is recorded skipped with the gate's
// reason, no task exists and nothing was dispatched; the schedule stays
// enabled, and the next firing, with the gate open, creates its task.
func TestAGateRefusalSkipsTheFiringAndCreatesNothing(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{refusal: "daily cost budget exceeded: alice@example.com spent $5.00 of $5.00"}
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Patch", "0 * * * *", nil)

	w.clock.Set(at("2026-12-13T02:00:01Z"))
	rep := d.Pass(context.Background())
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeSkippedRefused) {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	if got := w.tasks(projA, sc.ID); len(got) != 0 {
		t.Fatalf("a refused firing created %d tasks", len(got))
	}
	f := onlyFiring(t, w.firings(projA, sc.ID))
	if f.Outcome != string(schedule.OutcomeSkippedRefused) || !strings.Contains(f.Reason, "daily cost budget exceeded") {
		t.Fatalf("ledger = %+v", f)
	}
	if n, _, _, _ := host.counts(); n != 0 {
		t.Fatalf("a refused firing was dispatched %d times", n)
	}
	rows := w.audit(auditaction.ActionScheduleSkipped)
	if len(rows) != 1 || rows[0]["outcome"] != string(schedule.OutcomeSkippedRefused) ||
		!strings.Contains(fmt.Sprint(rows[0]["reason"]), "budget") {
		t.Fatalf("schedule.skipped = %v", rows)
	}
	if got, err := w.cp.Schedule(projA, sc.ID); err != nil || !got.Enabled {
		t.Fatalf("the schedule after a refusal: %+v, %v", got, err)
	}

	host.mu.Lock()
	host.refusal = ""
	host.mu.Unlock()
	w.clock.Set(at("2026-12-13T03:00:01Z"))
	d.Pass(context.Background())
	if got := w.tasks(projA, sc.ID); len(got) != 1 {
		t.Fatalf("after the gate opened: %d tasks, want 1", len(got))
	}
}

// TestAPreflightThatCannotAnswerLeavesTheFiringDue: an answer the hub could
// not reach claims nothing; the firing is fired once the answer comes.
func TestAPreflightThatCannotAnswerLeavesTheFiringDue(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{preErr: errors.New("database is locked")}
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Patch", "0 * * * *", nil)
	w.clock.Set(at("2026-12-13T02:00:01Z"))
	rep := d.Pass(context.Background())
	if len(rep.Firings) != 1 || rep.Firings[0].Err == nil || len(w.firings(projA, sc.ID)) != 0 {
		t.Fatalf("pass = %+v, ledger %+v", rep.Firings, w.firings(projA, sc.ID))
	}
	host.mu.Lock()
	host.preErr = nil
	host.mu.Unlock()
	w.clock.Set(at("2026-12-13T02:00:20Z"))
	d.Pass(context.Background())
	if f := onlyFiring(t, w.firings(projA, sc.ID)); f.Outcome != string(schedule.OutcomeCreated) {
		t.Fatalf("ledger = %+v", f)
	}
}

// TestOwnerLossDisablesTheScheduleAndNotifies: an owner the hub may no longer
// act for gets nothing created; the firing is skipped_owner, the schedule is
// disabled with a note in the same transaction, the notifier's notice is
// recorded once, and both schedule.skipped and schedule.disabled are audited.
func TestOwnerLossDisablesTheScheduleAndNotifies(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{verdicts: map[string]scheduler.OwnerVerdict{}}
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Deploy", "0 * * * *", nil)
	why := "its owner, alice@example.com, may no longer be acted for on this hub"
	host.verdicts[sc.ID] = scheduler.OwnerVerdict{Lost: why}

	w.clock.Set(at("2026-12-13T02:00:01Z"))
	rep := d.Pass(context.Background())
	if len(rep.Firings) != 1 || rep.Firings[0].Outcome != string(schedule.OutcomeSkippedOwner) {
		t.Fatalf("pass = %+v", rep.Firings)
	}
	if got := w.tasks(projA, sc.ID); len(got) != 0 {
		t.Fatalf("an owner the hub may not act for got %d tasks", len(got))
	}
	got, err := w.cp.Schedule(projA, sc.ID)
	if err != nil || got.Enabled || !got.NextRunAt.IsZero() || !strings.Contains(got.Note, why) {
		t.Fatalf("schedule = %+v, %v; want disabled with a note", got, err)
	}
	if n, _, dis, p := host.counts(); n != 0 || dis != 1 || p != 0 {
		t.Fatalf("dispatched %d, disabled %d, preflights %d", n, dis, p)
	}
	notices, err := w.cp.ApprovalNoticesAfter(0, 10)
	if err != nil || len(notices) != 1 || notices[0].Event != "schedule.disabled" {
		t.Fatalf("notices = %+v, %v", notices, err)
	}
	if rows := w.audit(auditaction.ActionScheduleDisabled); len(rows) != 1 || rows[0]["cause"] != "owner" ||
		rows[0]["reason"] != why {
		t.Fatalf("schedule.disabled = %v", rows)
	}
	if rows := w.audit(auditaction.ActionScheduleSkipped); len(rows) != 1 ||
		rows[0]["outcome"] != string(schedule.OutcomeSkippedOwner) {
		t.Fatalf("schedule.skipped = %v", rows)
	}
	// Disabled: nothing fires again, however late it gets.
	w.clock.Set(at("2026-12-14T02:00:01Z"))
	if rep := d.Pass(context.Background()); len(rep.Firings) != 0 {
		t.Fatalf("a disabled schedule fired: %+v", rep.Firings)
	}
}

// TestAnUnconfirmedOwnerIsRefusedAndKeepsTheSchedule: an owner whose role
// the hub cannot confirm without a sign-in gets nothing this time, and the
// schedule stays as it is for the next firing.
func TestAnUnconfirmedOwnerIsRefusedAndKeepsTheSchedule(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{verdicts: map[string]scheduler.OwnerVerdict{}}
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Deploy", "0 * * * *", nil)
	host.verdicts[sc.ID] = scheduler.OwnerVerdict{Unconfirmed: "the hub cannot confirm that its owner is a maintainer"}
	w.clock.Set(at("2026-12-13T02:00:01Z"))
	d.Pass(context.Background())
	f := onlyFiring(t, w.firings(projA, sc.ID))
	if f.Outcome != string(schedule.OutcomeSkippedRefused) || !strings.Contains(f.Reason, "cannot confirm") {
		t.Fatalf("ledger = %+v", f)
	}
	if got, _ := w.cp.Schedule(projA, sc.ID); !got.Enabled || !got.NextRunAt.Equal(at("2026-12-13T03:00:00Z")) {
		t.Fatalf("schedule = %+v; want enabled, next 03:00", got)
	}
	if _, _, dis, p := host.counts(); dis != 0 || p != 0 {
		t.Fatalf("disabled %d, preflights %d", dis, p)
	}
}

// TestAReviewGateTemplateStartsNoRun: a firing whose template is a review
// gate creates the gate and decides no run — no preflight, no dispatch.
func TestAReviewGateTemplateStartsNoRun(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{}
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Weekly sign-off", "0 * * * *", func(s *schedule.Spec) { s.Template.HumanGate = true })
	w.clock.Set(at("2026-12-13T02:00:01Z"))
	d.Pass(context.Background())
	tasks := w.tasks(projA, sc.ID)
	if len(tasks) != 1 || tasks[0].Kind != pm.KindHumanGate {
		t.Fatalf("tasks = %+v", tasks)
	}
	if f := onlyFiring(t, w.firings(projA, sc.ID)); f.Run != string(schedule.RunGate) {
		t.Fatalf("ledger = %+v", f)
	}
	if n, c, _, p := host.counts(); n != 0 || p != 0 || c != 1 {
		t.Fatalf("dispatched %d, preflights %d, created %d", n, p, c)
	}
}

// TestADeadClaimantsFiringIsFinishedOnce: a member that claimed a firing and
// died before creating its task leaves the claim pending; the next pass of a
// member that knows it is dead creates the task, once, and decides its run.
func TestADeadClaimantsFiringIsFinishedOnce(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	sc := w.schedule(projA, "Scan", "0 * * * *", nil)
	slot := at("2026-12-13T02:00:00Z")
	inst, _ := w.project(projA).ScheduleInstances(sc.ID)
	f, err := w.cp.ClaimFiring(projA, sc.ID, slot, inst, statedb.ClaimOptions{
		Now: at("2026-12-13T02:00:01Z"), ClaimedBy: "hub-dead", DecideRun: true})
	if err != nil || f.Outcome != statedb.FiringPending {
		t.Fatalf("claim = %+v, %v", f, err)
	}

	host := &fakeHost{}
	alive := func(id string) bool { return id != "hub-dead" }
	d := w.dispatcher("hub-b", host, alive)
	w.clock.Set(at("2026-12-13T02:00:05Z")) // four seconds later: young, but its claimant is gone
	rep := d.Pass(context.Background())
	tasks := w.tasks(projA, sc.ID)
	if len(tasks) != 1 {
		t.Fatalf("after recovery: %d tasks, want 1 (pass %+v)", len(tasks), rep.Firings)
	}
	got := onlyFiring(t, w.firings(projA, sc.ID))
	if got.Outcome != string(schedule.OutcomeCreated) || got.TaskID != tasks[0].ID || got.Run != string(schedule.RunStarted) {
		t.Fatalf("ledger = %+v", got)
	}
	if n, c, _, _ := host.counts(); n != 1 || c != 1 {
		t.Fatalf("dispatched %d, created %d; want 1 each", n, c)
	}
	// Nothing more for anyone to do.
	d.Pass(context.Background())
	w.dispatcher("hub-c", &fakeHost{}, alive).Pass(context.Background())
	if n, _, _, _ := host.counts(); n != 1 || len(w.tasks(projA, sc.ID)) != 1 {
		t.Fatal("a finished firing was finished again")
	}
}

// TestALiveClaimantsYoungClaimIsLeftAlone: a claim another live member made a
// moment ago is its own to finish; only after RecoverAfter does anyone else.
func TestALiveClaimantsYoungClaimIsLeftAlone(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	sc := w.schedule(projA, "Scan", "0 * * * *", nil)
	inst, _ := w.project(projA).ScheduleInstances(sc.ID)
	if _, err := w.cp.ClaimFiring(projA, sc.ID, at("2026-12-13T02:00:00Z"), inst, statedb.ClaimOptions{
		Now: at("2026-12-13T02:00:01Z"), ClaimedBy: "hub-a", DecideRun: true}); err != nil {
		t.Fatal(err)
	}
	host := &fakeHost{}
	d := w.dispatcher("hub-b", host, func(string) bool { return true })
	w.clock.Set(at("2026-12-13T02:00:10Z"))
	d.Pass(context.Background())
	if got := len(w.tasks(projA, sc.ID)); got != 0 {
		t.Fatalf("a live member's young claim was finished by another: %d tasks", got)
	}
	w.clock.Set(at("2026-12-13T02:01:30Z"))
	d.Pass(context.Background())
	if got := len(w.tasks(projA, sc.ID)); got != 1 {
		t.Fatalf("a claim older than RecoverAfter was not finished: %d tasks", got)
	}
}

// TestAnUndecidedRunIsDecidedByTheNextPass: a claimant that created the task
// and stopped before starting its run leaves the run due; the next pass
// decides it — and a task that someone ran meanwhile is settled, not run
// again.
func TestAnUndecidedRunIsDecidedByTheNextPass(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{}
	d := w.dispatcher("hub-b", host, func(id string) bool { return id != "hub-dead" })
	claim := func(sc statedb.Schedule, slot time.Time) statedb.Firing {
		pdb := w.project(sc.Project)
		inst, _ := pdb.ScheduleInstances(sc.ID)
		f, err := w.cp.ClaimFiring(sc.Project, sc.ID, slot, inst, statedb.ClaimOptions{
			Now: slot.Add(time.Second), ClaimedBy: "hub-dead", DecideRun: true})
		if err != nil {
			t.Fatal(err)
		}
		f, err = statedb.FinishFiring(w.cp, pdb, f, "scheduler")
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	a := w.schedule(projA, "A", "0 * * * *", nil)
	b := w.schedule(projB, "B", "0 * * * *", nil)
	fa := claim(a, at("2026-12-13T02:00:00Z"))
	fb := claim(b, at("2026-12-13T02:00:00Z"))
	w.setStatus(projB, fb.TaskID, pm.TaskDone) // someone ran B's task meanwhile

	w.clock.Set(at("2026-12-13T02:00:05Z"))
	d.Pass(context.Background())
	if got := onlyFiring(t, w.firings(projA, a.ID)); got.Run != string(schedule.RunStarted) || got.TaskID != fa.TaskID {
		t.Fatalf("A's ledger = %+v", got)
	}
	if got := onlyFiring(t, w.firings(projB, b.ID)); got.Run != string(schedule.RunSettled) ||
		!strings.Contains(got.Reason, "done") {
		t.Fatalf("B's ledger = %+v", got)
	}
	if n, _, _, _ := host.counts(); n != 1 {
		t.Fatalf("dispatched %d times, want once (A's)", n)
	}
}

// TestTwoDispatchersRacingCreateOneTaskPerFiring: two members' dispatchers
// over one control plane — what a leader that stalled while another was
// elected amounts to — pass side by side over many firings. Every firing
// creates exactly one task and is dispatched exactly once.
func TestTwoDispatchersRacingCreateOneTaskPerFiring(t *testing.T) {
	w := newWorld(t, at("2026-12-13T00:00:00Z"))
	scs := []statedb.Schedule{
		w.schedule(projA, "A1", "*/5 * * * *", nil),
		w.schedule(projA, "A2", "*/5 * * * *", func(s *schedule.Spec) { s.Overlap = schedule.OverlapQueueOne }),
		w.schedule(projB, "B1", "*/5 * * * *", nil),
	}
	var dispatches atomic.Int64
	settle := func(f statedb.Firing) scheduler.Decision {
		dispatches.Add(1)
		// The run does its task at once, so the next firing is not skipped
		// for overlap and every slot has a task to count.
		pdb, err := statedb.Open(w.pdbPath[f.Project])
		if err == nil {
			if t, err := pdb.AsProject().LoadTask(f.TaskID); err == nil {
				t.Status = pm.TaskDone
				_ = pdb.UpsertTask(t)
			}
			_ = pdb.Close()
		}
		return scheduler.Decision{Run: schedule.RunStarted}
	}
	hostA, hostB := &fakeHost{decide: settle}, &fakeHost{decide: settle}
	alive := func(string) bool { return true }
	da, db := w.dispatcher("hub-a", hostA, alive), w.dispatcher("hub-b", hostB, alive)

	const slots = 12
	for i := 1; i <= slots; i++ {
		w.clock.Set(at("2026-12-13T00:00:00Z").Add(time.Duration(i)*5*time.Minute + time.Second))
		var wg sync.WaitGroup
		for _, d := range []*scheduler.Dispatcher{da, db, da, db} {
			wg.Add(1)
			go func(d *scheduler.Dispatcher) {
				defer wg.Done()
				d.Pass(context.Background())
			}(d)
		}
		wg.Wait()
	}
	for _, sc := range scs {
		tasks := w.tasks(sc.Project, sc.ID)
		seen := map[time.Time]int{}
		for _, task := range tasks {
			seen[task.FireAt.UTC()]++
		}
		if len(tasks) != slots {
			t.Errorf("%s: %d tasks over %d firings", sc.Name, len(tasks), slots)
		}
		for when, n := range seen {
			if n != 1 {
				t.Errorf("%s: %d tasks for the firing at %s", sc.Name, n, when)
			}
		}
		for _, f := range w.firings(sc.Project, sc.ID) {
			if f.Outcome != string(schedule.OutcomeCreated) || f.Run != string(schedule.RunStarted) {
				t.Errorf("%s: firing %+v", sc.Name, f)
			}
		}
	}
	if got := dispatches.Load(); got != int64(slots*len(scs)) {
		t.Errorf("dispatched %d times, want %d: once per firing", got, slots*len(scs))
	}
}

// TestAPanickingCheckStopsNeitherTheOthersNorTheDispatcher: one schedule's
// owner check panics; the project's other schedule and the other project's
// fire, and the pass returns.
func TestAPanickingCheckStopsNeitherTheOthersNorTheDispatcher(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	bad := w.schedule(projA, "Bad", "0 * * * *", nil)
	good := w.schedule(projA, "Good", "0 * * * *", nil)
	other := w.schedule(projB, "Other", "0 * * * *", nil)
	host := &fakeHost{panicOn: bad.ID}
	d := w.dispatcher("hub-a", host, nil)
	w.clock.Set(at("2026-12-13T02:00:01Z"))
	rep := d.Pass(context.Background())
	if rep.Err != nil {
		t.Fatalf("pass: %v", rep.Err)
	}
	if len(w.tasks(projA, good.ID)) != 1 || len(w.tasks(projB, other.ID)) != 1 || len(w.tasks(projA, bad.ID)) != 0 {
		t.Fatal("a panic in one schedule's check stopped the others")
	}
}

// TestRunFiresOnTimeWakesAndStopsWithoutLeaks: the loop sleeps until the
// next firing and fires it, a Wake makes it read a schedule created while it
// slept, and cancelling it returns with no goroutine left behind.
func TestRunFiresOnTimeWakesAndStopsWithoutLeaks(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:59:50Z"))
	host := &fakeHost{}
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Scan", "0 2 * * *", nil)
	before := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.Run(ctx)
	}()
	waitFor(t, "the loop to sleep after its first pass", func() bool { return w.clock.waiting() > 0 })
	w.clock.Advance(11 * time.Second) // 02:00:01: the timer set for the firing goes off
	waitFor(t, "the 02:00 firing", func() bool { return len(w.tasks(projA, sc.ID)) == 1 })

	// A schedule made now is due at once; Wake rather than the poll finds it.
	later := w.schedule(projB, "Later", "0 3 * * *", nil)
	if _, err := w.cp.UpdateSchedule(projB, later.ID, schedule.Spec{Name: "Later", Cron: "* * * * *", TZ: "UTC",
		Enabled: true, Template: schedule.Template{Title: "Later task"}},
		statedb.ScheduleChange{Limits: schedule.Limits{MinInterval: time.Minute}, Now: at("2026-12-13T01:59:30Z")}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the loop to sleep again", func() bool { return w.clock.waiting() > 0 })
	d.Wake()
	waitFor(t, "the woken pass", func() bool { return len(w.tasks(projB, later.ID)) == 1 })

	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
	waitFor(t, "the goroutines to go", func() bool { return runtime.NumGoroutine() <= before })
}

// TestRunRecoversFromAPanickingPass: a host that panics in the middle of the
// loop costs one schedule's firing, not the loop.
func TestRunRecoversFromAPanickingPass(t *testing.T) {
	w := newWorld(t, at("2026-12-13T02:00:01Z"))
	bad := w.schedule(projA, "Bad", "0 * * * *", nil)
	w.clock.Set(at("2026-12-13T03:00:01Z"))
	host := &fakeHost{panicOn: bad.ID}
	d := w.dispatcher("hub-a", host, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.Run(ctx)
	}()
	good := w.schedule(projB, "Good", "0 * * * *", nil)
	w.clock.Set(at("2026-12-13T04:00:01Z"))
	d.Wake()
	waitFor(t, "the good schedule's firing", func() bool { return len(w.tasks(projB, good.ID)) == 1 })
	cancel()
	<-done
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestALastingProblemIsLoggedWhenItChangesAndHourly: a project whose database
// cannot be opened leaves its firing due and fails every pass; that is logged
// once, again an hour on, not every fifteen seconds.
func TestALastingProblemIsLoggedWhenItChangesAndHourly(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	const gone = "/srv/projects/gone"
	if _, err := w.cp.CreateSchedule(gone, owner, schedule.Spec{Name: "Orphan", Cron: "0 * * * *", TZ: "UTC",
		Enabled: true, Template: schedule.Template{Title: "Orphan"}}, statedb.ScheduleChange{Now: w.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var lines []string
	d := scheduler.New(scheduler.Options{
		Member: "hub-a",
		OpenControlPlane: func() (*statedb.DB, error) {
			db, err := statedb.Open(w.cpPath)
			if err != nil {
				return nil, err
			}
			return db.AsControlPlane(), nil
		},
		OpenProject: func(p string) (*statedb.DB, error) { return nil, errors.New("the project's database is gone") },
		Host:        &fakeHost{},
		Clock:       w.clock,
		StartDelay:  -1,
		Logf: func(format string, args ...any) {
			mu.Lock()
			lines = append(lines, fmt.Sprintf(format, args...))
			mu.Unlock()
		},
	})
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, l := range lines {
			if strings.Contains(l, gone) {
				n++
			}
		}
		return n
	}
	w.clock.Set(at("2026-12-13T02:00:01Z"))
	for i := 0; i < 4; i++ {
		d.Pass(context.Background())
		w.clock.Set(w.clock.Now().Add(15 * time.Second))
	}
	if n := count(); n != 1 {
		t.Fatalf("logged %d times over four passes, want once: %q", n, lines)
	}
	w.clock.Set(at("2026-12-13T03:01:00Z"))
	d.Pass(context.Background())
	if n := count(); n != 2 {
		t.Fatalf("logged %d times after an hour, want twice", n)
	}
}

// TestDispatchersThatTakeEachOtherForGoneStillFireOnce: two dispatchers that
// each believe the other dead — a stalled leader and the one elected beside
// it — finish each other's claims and take each other's decisions while both
// are in the middle of them, pass after pass. Every firing still has exactly
// one task, and its run is decided — and dispatched — exactly once.
func TestDispatchersThatTakeEachOtherForGoneStillFireOnce(t *testing.T) {
	w := newWorld(t, at("2026-12-13T00:00:00Z"))
	scs := []statedb.Schedule{
		w.schedule(projA, "A1", "*/5 * * * *", nil),
		w.schedule(projB, "B1", "*/5 * * * *", nil),
	}
	var dispatches atomic.Int64
	settle := func(f statedb.Firing) scheduler.Decision {
		dispatches.Add(1)
		pdb, err := statedb.Open(w.pdbPath[f.Project])
		if err == nil {
			if t, err := pdb.AsProject().LoadTask(f.TaskID); err == nil {
				t.Status = pm.TaskDone
				_ = pdb.UpsertTask(t)
			}
			_ = pdb.Close()
		}
		return scheduler.Decision{Run: schedule.RunStarted}
	}
	gone := func(string) bool { return false } // everybody else is dead
	da := w.dispatcher("hub-a", &fakeHost{decide: settle}, gone)
	db := w.dispatcher("hub-b", &fakeHost{decide: settle}, gone)

	const slots = 10
	for i := 1; i <= slots; i++ {
		w.clock.Set(at("2026-12-13T00:00:00Z").Add(time.Duration(i)*5*time.Minute + time.Second))
		var wg sync.WaitGroup
		for _, d := range []*scheduler.Dispatcher{da, db} {
			for j := 0; j < 3; j++ {
				wg.Add(1)
				go func(d *scheduler.Dispatcher) {
					defer wg.Done()
					d.Pass(context.Background())
				}(d)
			}
		}
		wg.Wait()
	}
	// A last pass of each settles anything one of them gave back.
	da.Pass(context.Background())
	db.Pass(context.Background())
	for _, sc := range scs {
		seen := map[time.Time]int{}
		for _, task := range w.tasks(sc.Project, sc.ID) {
			seen[task.FireAt.UTC()]++
		}
		if len(seen) != slots {
			t.Errorf("%s: tasks for %d firings, want %d", sc.Name, len(seen), slots)
		}
		for when, n := range seen {
			if n != 1 {
				t.Errorf("%s: %d tasks for the firing at %s", sc.Name, n, when)
			}
		}
		for _, f := range w.firings(sc.Project, sc.ID) {
			if f.Outcome != string(schedule.OutcomeCreated) || f.Run != string(schedule.RunStarted) {
				t.Errorf("%s: firing %+v", sc.Name, f)
			}
		}
	}
	if got := dispatches.Load(); got != int64(slots*len(scs)) {
		t.Errorf("dispatched %d times, want %d: once per firing", got, slots*len(scs))
	}
}

// TestARecoveredRunIsNotDecidedForAnotherTask: the task a firing created was
// deleted, and its id given to a person's task, before a recovery came to
// decide its run. That task is not the firing's, and is not run.
func TestARecoveredRunIsNotDecidedForAnotherTask(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	sc := w.schedule(projA, "Scan", "0 * * * *", nil)
	slot := at("2026-12-13T02:00:00Z")
	var f statedb.Firing
	w.withProject(projA, func(pdb *statedb.DB) {
		inst, _ := pdb.ScheduleInstances(sc.ID)
		claim, err := w.cp.ClaimFiring(projA, sc.ID, slot, inst, statedb.ClaimOptions{
			Now: slot, ClaimedBy: "hub-gone", DecideRun: true})
		if err != nil {
			t.Fatal(err)
		}
		if f, err = statedb.FinishFiring(w.cp, pdb, claim, "scheduler"); err != nil {
			t.Fatal(err)
		}
		if err := pdb.DeleteTask(f.TaskID); err != nil {
			t.Fatal(err)
		}
		if err := pdb.UpsertTask(&pm.Task{ID: f.TaskID, Title: "A person's own task", Status: pm.TaskPending}); err != nil {
			t.Fatal(err)
		}
	})
	host := &fakeHost{}
	d := w.dispatcher("hub-b", host, func(id string) bool { return id != "hub-gone" })
	w.clock.Set(slot.Add(5 * time.Second))
	d.Pass(context.Background())
	if n, _, _, _ := host.counts(); n != 0 {
		t.Fatalf("a person's task was dispatched as the firing's (%d dispatches)", n)
	}
	if got := onlyFiring(t, w.firings(projA, sc.ID)); got.Run != string(schedule.RunSettled) {
		t.Fatalf("ledger = %+v; want settled", got)
	}
}

// TestSettledHearsEveryFiringAndRunNowIsDecidedAtOnce: the hub is told of each
// firing a pass deals with — created or skipped — and a firing a person asked
// for out of turn has its run decided by its claimant at once, acting for
// that person, with nothing left for a pass (Task 20546).
func TestSettledHearsEveryFiringAndRunNowIsDecidedAtOnce(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{}
	var (
		mu      sync.Mutex
		settled []scheduler.Result
	)
	d := scheduler.New(scheduler.Options{
		Member: "hub-a",
		OpenControlPlane: func() (*statedb.DB, error) {
			db, err := statedb.Open(w.cpPath)
			if err != nil {
				return nil, err
			}
			return db.AsControlPlane(), nil
		},
		OpenProject: func(p string) (*statedb.DB, error) {
			db, err := statedb.Open(w.pdbPath[p])
			if err != nil {
				return nil, err
			}
			return db.AsProject(), nil
		},
		Host: host, Clock: w.clock, StartDelay: -1,
		Settled: func(r scheduler.Result) {
			mu.Lock()
			settled = append(settled, r)
			mu.Unlock()
		},
	})
	sc := w.schedule(projA, "Hourly", "0 * * * *", nil)
	w.clock.Set(at("2026-12-13T02:00:01Z"))
	d.Pass(context.Background())
	w.clock.Set(at("2026-12-13T03:00:01Z")) // the first task is still pending: skipped
	d.Pass(context.Background())
	mu.Lock()
	got := append([]scheduler.Result(nil), settled...)
	mu.Unlock()
	if len(got) != 2 || got[0].Outcome != string(schedule.OutcomeCreated) || got[0].ScheduleID != sc.ID ||
		got[1].Outcome != string(schedule.OutcomeSkippedOverlap) || got[1].Project != projA {
		t.Fatalf("settled = %+v", got)
	}

	// Run now, for bob, once the first task is done.
	w.setStatus(projA, w.tasks(projA, sc.ID)[0].ID, pm.TaskDone)
	host.decide = func(f statedb.Firing) scheduler.Decision {
		if f.Owner != "bob@example.com" {
			return scheduler.Decision{Run: schedule.RunRefused, Reason: "acted for " + f.Owner}
		}
		return scheduler.Decision{Run: schedule.RunStarted}
	}
	var dec scheduler.Decision
	w.withProject(projA, func(pdb *statedb.DB) {
		inst, err := pdb.ScheduleInstances(sc.ID)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := w.cp.FireNow(projA, sc.ID, inst, statedb.RunNowOptions{Now: w.clock.Now(), ClaimedBy: "hub-a",
			RequestedBy: "bob@example.com", DecideRun: true})
		if err != nil {
			t.Fatal(err)
		}
		done, err := statedb.FinishFiring(w.cp, pdb, claim, "bob@example.com")
		if err != nil {
			t.Fatal(err)
		}
		dec = d.DecideRun(context.Background(), w.cp, done)
	})
	if dec.Run != schedule.RunStarted {
		t.Fatalf("run now's run = %+v", dec)
	}
	fs := w.firings(projA, sc.ID)
	if fs[0].RequestedBy != "bob@example.com" || fs[0].Run != string(schedule.RunStarted) || fs[0].DecidedBy != "hub-a" {
		t.Fatalf("the firing out of turn = %+v", fs[0])
	}
	if und, _ := w.cp.UndecidedRuns(w.clock.Now().Add(time.Hour), 0); len(und) != 0 {
		t.Fatalf("left undecided: %+v", und)
	}
}

// ── a task recorded as joining a run that had ended (Task 20556) ────────────

// joinedThenStarted answers RunJoined the first time it is asked, as a host
// that saw the project's run in progress, and RunStarted after that.
func joinedThenStarted() func(statedb.Firing) scheduler.Decision {
	var mu sync.Mutex
	asked := 0
	return func(statedb.Firing) scheduler.Decision {
		mu.Lock()
		defer mu.Unlock()
		asked++
		if asked == 1 {
			return scheduler.Decision{Run: schedule.RunJoined}
		}
		return scheduler.Decision{Run: schedule.RunStarted}
	}
}

// TestAJoinedRunThatEndedBeforeTheRecordIsDecidedAgain: the run a firing's task
// joined has ended by the time the decision is recorded, and its end looked for
// the firings that joined it before this one was one. The dispatcher looks
// again once its record is in, finds no run, and decides the firing again: a
// run is started for the task rather than it waiting for someone to press Run.
func TestAJoinedRunThatEndedBeforeTheRecordIsDecidedAgain(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{decide: joinedThenStarted(), active: func(string) bool { return false }}
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Mirror sync", "0 2 * * *", nil)

	w.clock.Set(at("2026-12-13T02:00:03Z"))
	rep := d.Pass(context.Background())
	if len(rep.Firings) != 1 || rep.Firings[0].Run != schedule.RunStarted {
		t.Fatalf("pass = %+v; want the firing's run decided again and started", rep.Firings)
	}
	f := onlyFiring(t, w.firings(projA, sc.ID))
	if f.Run != string(schedule.RunStarted) || f.DecidedBy != "hub-a" {
		t.Fatalf("ledger = %+v; want started", f)
	}
	if n, _, _, _ := host.counts(); n != 2 {
		t.Fatalf("dispatched %d times, want twice: joined, then started", n)
	}
}

// TestAJoinedRunStillInProgressIsLeftToItsEnd: the run the task joined is
// still there once the decision is recorded, so its end finds the record, and
// the firing is not decided again now.
func TestAJoinedRunStillInProgressIsLeftToItsEnd(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{decide: joinedThenStarted()}
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Mirror sync", "0 2 * * *", nil)

	w.clock.Set(at("2026-12-13T02:00:03Z"))
	if rep := d.Pass(context.Background()); len(rep.Firings) != 1 || rep.Firings[0].Run != schedule.RunJoined {
		t.Fatalf("pass = %+v; want joined", rep.Firings)
	}
	if f := onlyFiring(t, w.firings(projA, sc.ID)); f.Run != string(schedule.RunJoined) {
		t.Fatalf("ledger = %+v; want joined", f)
	}
	host.mu.Lock()
	dispatched, actives := len(host.dispatched), host.actives
	host.mu.Unlock()
	if dispatched != 1 || actives != 1 {
		t.Fatalf("dispatched %d, asked about the run %d times; want once each", dispatched, actives)
	}
}

// TestTheRunsEndAndTheLookAgainDecideAJoinedFiringOnce: the run's end decides
// the joined firing (RedecideJoined) at the moment the dispatcher looks again.
// The decision is a compare-and-swap from joined, so exactly one of the two
// decides it: one run is started, not two.
func TestTheRunsEndAndTheLookAgainDecideAJoinedFiringOnce(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	var d *scheduler.Dispatcher
	var ended []scheduler.Result
	host := &fakeHost{decide: joinedThenStarted()}
	host.active = func(project string) bool {
		// The run's settling, on the member that followed it, gets there first.
		ended = d.RedecideJoined(context.Background(), w.cp, project, at("2026-12-13T02:00:00Z"))
		return false
	}
	d = w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Mirror sync", "0 2 * * *", nil)

	w.clock.Set(at("2026-12-13T02:00:03Z"))
	d.Pass(context.Background())
	if len(ended) != 1 || ended[0].Run != schedule.RunStarted {
		t.Fatalf("the run's end decided %+v; want the joined firing's run started", ended)
	}
	if f := onlyFiring(t, w.firings(projA, sc.ID)); f.Run != string(schedule.RunStarted) {
		t.Fatalf("ledger = %+v; want started", f)
	}
	if n, _, _, _ := host.counts(); n != 2 {
		t.Fatalf("dispatched %d times, want twice: joined, then the one run started", n)
	}
}

// TestAJoinedTaskTheRunTookIsNotDecidedAgain: the run the task joined took it
// and finished it before it ended. There is no run any more, and nothing for
// one to do: the firing stays joined.
func TestAJoinedTaskTheRunTookIsNotDecidedAgain(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	host := &fakeHost{}
	host.decide = func(f statedb.Firing) scheduler.Decision {
		w.setStatus(projA, f.TaskID, pm.TaskDone) // taken in its turn, and done
		return scheduler.Decision{Run: schedule.RunJoined}
	}
	host.active = func(string) bool { return false }
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Mirror sync", "0 2 * * *", nil)

	w.clock.Set(at("2026-12-13T02:00:03Z"))
	d.Pass(context.Background())
	if f := onlyFiring(t, w.firings(projA, sc.ID)); f.Run != string(schedule.RunJoined) {
		t.Fatalf("ledger = %+v; want joined", f)
	}
	if n, _, _, _ := host.counts(); n != 1 {
		t.Fatalf("dispatched %d times, want once", n)
	}
}

// TestAJoinedFiringWhosePassEndedIsGivenBack: the dispatcher stops leading as
// it finds the run its firing's task joined gone. It starts nothing, and gives
// the decision back, due, so the next pass of whichever member leads decides
// it — the firing is not left joined to a run that no longer exists.
func TestAJoinedFiringWhosePassEndedIsGivenBack(t *testing.T) {
	w := newWorld(t, at("2026-12-13T01:00:00Z"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host := &fakeHost{decide: joinedThenStarted()}
	host.active = func(string) bool {
		cancel() // no longer leading
		return false
	}
	d := w.dispatcher("hub-a", host, nil)
	sc := w.schedule(projA, "Mirror sync", "0 2 * * *", nil)

	w.clock.Set(at("2026-12-13T02:00:03Z"))
	d.Pass(ctx)
	if f := onlyFiring(t, w.firings(projA, sc.ID)); f.Run != string(schedule.RunDue) || f.DecidedBy != "" {
		t.Fatalf("ledger = %+v; want the decision given back, due", f)
	}
	if n, _, _, _ := host.counts(); n != 1 {
		t.Fatalf("dispatched %d times, want once", n)
	}

	host.mu.Lock()
	host.active = nil
	host.mu.Unlock()
	w.clock.Set(at("2026-12-13T02:01:00Z"))
	d.Pass(context.Background())
	if f := onlyFiring(t, w.firings(projA, sc.ID)); f.Run != string(schedule.RunStarted) {
		t.Fatalf("ledger after the next pass = %+v; want started", f)
	}
}
