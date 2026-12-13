package statedb_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/internal/statedbtest"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/requirements"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	projA = "/srv/projects/alpha"
	projB = "/srv/projects/beta"
)

// schedFixture is a hub's control plane and one project's database, each
// opened as what it is, so an audit row sent to the wrong chain panics.
type schedFixture struct {
	cp, pdb         *statedb.DB
	cpPath, pdbPath string
}

func newSchedFixture(t *testing.T) schedFixture {
	t.Helper()
	f := schedFixture{cpPath: statedbtest.Path(t), pdbPath: statedbtest.Path(t)}
	f.cp, f.pdb = openAs(t, f.cpPath).AsControlPlane(), openAs(t, f.pdbPath).AsProject()
	return f
}

func openAs(t *testing.T, path string) *statedb.DB {
	t.Helper()
	db, err := statedb.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func scheduleSpec(name, cron string) schedule.Spec {
	return schedule.Spec{Name: name, Cron: cron, TZ: "UTC", Enabled: true,
		Template: schedule.Template{Title: "Scan the dependencies", Description: "Run the scanner."}}
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

func (f schedFixture) create(t *testing.T, project string, spec schedule.Spec, now time.Time) statedb.Schedule {
	t.Helper()
	s, err := f.cp.CreateSchedule(project, "alice@example.com", spec,
		statedb.ScheduleChange{Actor: "alice@example.com", ProjectDB: f.pdb, Now: now})
	if err != nil {
		t.Fatalf("CreateSchedule(%q): %v", spec.Name, err)
	}
	return s
}

func auditRows(t *testing.T, db *statedb.DB, action auditaction.Action) []map[string]any {
	t.Helper()
	rows, _, err := db.ListAuditEvents(statedb.AuditFilter{EventType: string(action)})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	var out []map[string]any
	for _, r := range rows {
		var p map[string]any
		if err := json.Unmarshal([]byte(r.Payload), &p); err != nil {
			t.Fatalf("payload of %s: %v", action, err)
		}
		out = append(out, p)
	}
	return out
}

func scheduleTasks(t *testing.T, db *statedb.DB, id string) []*pm.Task {
	t.Helper()
	st, err := db.LoadState()
	if err != nil {
		t.Fatalf("LoadState: %v", err)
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

func TestCreateScheduleStoresItAndItsNextFiring(t *testing.T) {
	f := newSchedFixture(t)
	now := at("2026-12-12T10:03:00Z")
	spec := scheduleSpec("Nightly scan", "*/5 * * * *")
	spec.Template.Tags = []string{"security"}
	s := f.create(t, projA, spec, now)

	if !statedb.ValidScheduleID(s.ID) {
		t.Errorf("id %q is not a schedule id", s.ID)
	}
	if !s.NextRunAt.Equal(at("2026-12-12T10:05:00Z")) {
		t.Errorf("NextRunAt = %s, want 10:05", s.NextRunAt)
	}
	got, err := f.cp.Schedule(projA, s.ID)
	if err != nil {
		t.Fatalf("Schedule: %v", err)
	}
	if got.Owner != "alice@example.com" || got.Name != "Nightly scan" || got.Cron != "*/5 * * * *" || got.TZ != "UTC" ||
		!got.Enabled || got.Template.Title != "Scan the dependencies" || len(got.Template.Tags) != 1 ||
		got.Overlap != schedule.OverlapSkip || got.Missed != schedule.MissedSkip || !got.NextRunAt.Equal(s.NextRunAt) ||
		!got.CreatedAt.Equal(now) || got.CreatedBy != "alice@example.com" {
		t.Errorf("stored schedule = %+v", got)
	}
	rows := auditRows(t, f.cp, auditaction.ActionScheduleCreate)
	if len(rows) != 1 || rows[0]["id"] != s.ID || rows[0]["owner"] != "alice@example.com" || rows[0]["cron"] != "*/5 * * * *" {
		t.Errorf("schedule.create rows = %v", rows)
	}
}

func TestCreateScheduleValidatesEveryInput(t *testing.T) {
	f := newSchedFixture(t)
	if _, err := f.pdb.AddRequirement(requirements.Requirement{Title: "Scans pass"}, "alice"); err != nil {
		t.Fatal(err)
	}
	f.create(t, projA, scheduleSpec("Taken", "0 * * * *"), time.Now())

	for _, tc := range []struct {
		name, project, owner string
		edit                 func(*schedule.Spec)
		noProjectDB          bool
		want                 error
		status               int
	}{
		{name: "a relative project", project: "projects/alpha", want: schedule.ErrInvalid, status: http.StatusBadRequest},
		{name: "an uncleaned project", project: "/srv/projects/../alpha", want: schedule.ErrInvalid, status: http.StatusBadRequest},
		{name: "no owner", owner: " ", want: schedule.ErrInvalid, status: http.StatusBadRequest},
		{name: "an owner with a line break", owner: "a\nb", want: schedule.ErrInvalid, status: http.StatusBadRequest},
		{name: "a bad expression", edit: func(s *schedule.Spec) { s.Cron = "0 0 31 2 *" }, want: schedule.ErrInvalid, status: http.StatusBadRequest},
		{name: "under the floor", edit: func(s *schedule.Spec) { s.Cron = "* * * * *" }, want: schedule.ErrInvalid, status: http.StatusBadRequest},
		{name: "a zone", edit: func(s *schedule.Spec) { s.TZ = "Local" }, want: schedule.ErrInvalid, status: http.StatusBadRequest},
		{name: "a policy", edit: func(s *schedule.Spec) { s.Missed = "later" }, want: schedule.ErrInvalid, status: http.StatusBadRequest},
		{name: "a requirement the project lacks", edit: func(s *schedule.Spec) { s.Template.Requirements = []int{1, 7} },
			want: schedule.ErrInvalid, status: http.StatusBadRequest},
		{name: "requirements with no project database", noProjectDB: true,
			edit: func(s *schedule.Spec) { s.Template.Requirements = []int{1} }, want: schedule.ErrInvalid, status: http.StatusBadRequest},
		{name: "a name taken, in another case", edit: func(s *schedule.Spec) { s.Name = "TAKEN" },
			want: statedb.ErrScheduleNameTaken, status: http.StatusConflict},
	} {
		project, owner := projA, "alice@example.com"
		if tc.project != "" {
			project = tc.project
		}
		if tc.owner != "" {
			owner = tc.owner
		}
		spec := scheduleSpec("Fresh", "0 * * * *")
		if tc.edit != nil {
			tc.edit(&spec)
		}
		ch := statedb.ScheduleChange{Actor: "alice", ProjectDB: f.pdb}
		if tc.noProjectDB {
			ch.ProjectDB = nil
		}
		_, err := f.cp.CreateSchedule(project, owner, spec, ch)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: CreateSchedule = %v, want %v", tc.name, err, tc.want)
			continue
		}
		if got := statedb.HTTPStatus(err); got != tc.status {
			t.Errorf("%s: HTTPStatus = %d, want %d", tc.name, got, tc.status)
		}
	}
	if err := func() error {
		spec := scheduleSpec("Needs R-7", "0 * * * *")
		spec.Template.Requirements = []int{1, 7}
		_, err := f.cp.CreateSchedule(projA, "alice", spec, statedb.ScheduleChange{ProjectDB: f.pdb})
		return err
	}(); err == nil || !strings.Contains(err.Error(), "R-7") || strings.Contains(err.Error(), "R-1,") {
		t.Errorf("the refusal should name the missing requirement and only it: %v", err)
	}
	// The same requirement the project has is accepted.
	spec := scheduleSpec("Linked", "0 * * * *")
	spec.Template.Requirements = []int{1}
	f.create(t, projA, spec, time.Now())
	// A name is the project's: another project may use it.
	f.create(t, projB, scheduleSpec("Taken", "0 * * * *"), time.Now())
}

func TestAProjectHoldsAtMostSoManySchedules(t *testing.T) {
	f := newSchedFixture(t)
	for i := 0; i < statedb.MaxSchedulesPerProject; i++ {
		f.create(t, projA, scheduleSpec("s"+strings.Repeat("x", i), "0 * * * *"), time.Now())
	}
	_, err := f.cp.CreateSchedule(projA, "alice", scheduleSpec("one more", "0 * * * *"), statedb.ScheduleChange{ProjectDB: f.pdb})
	if !errors.Is(err, schedule.ErrInvalid) || !strings.Contains(err.Error(), "at most 100") {
		t.Fatalf("schedule 101 = %v", err)
	}
}

func TestUpdateScheduleKeepsTheNextFiringUnlessTheTimingChanges(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T10:30:00Z"))
	if !s.NextRunAt.Equal(at("2026-12-12T11:00:00Z")) {
		t.Fatalf("NextRunAt = %s", s.NextRunAt)
	}
	ch := statedb.ScheduleChange{Actor: "bob", ProjectDB: f.pdb, Now: at("2026-12-12T11:20:00Z")}

	// A new title: the 11:00 firing, already due, is not skipped.
	spec := s.Spec
	spec.Template.Title = "Scan everything"
	u, err := f.cp.UpdateSchedule(projA, s.ID, spec, ch)
	if err != nil {
		t.Fatal(err)
	}
	if !u.NextRunAt.Equal(at("2026-12-12T11:00:00Z")) || u.Template.Title != "Scan everything" || u.UpdatedBy != "bob" ||
		u.Owner != "alice@example.com" {
		t.Errorf("after a title change: %+v", u)
	}
	// A new expression starts from now.
	spec.Cron = "30 * * * *"
	if u, err = f.cp.UpdateSchedule(projA, s.ID, spec, ch); err != nil {
		t.Fatal(err)
	}
	if !u.NextRunAt.Equal(at("2026-12-12T11:30:00Z")) {
		t.Errorf("after an expression change NextRunAt = %s, want 11:30", u.NextRunAt)
	}
	// Disabled: no next firing.
	spec.Enabled = false
	if u, err = f.cp.UpdateSchedule(projA, s.ID, spec, ch); err != nil {
		t.Fatal(err)
	}
	if !u.NextRunAt.IsZero() || u.Enabled {
		t.Errorf("disabled schedule: %+v", u)
	}
	rows := auditRows(t, f.cp, auditaction.ActionScheduleUpdate)
	if len(rows) != 3 || rows[0]["changed"].([]any)[0] != "title" || rows[1]["changed"].([]any)[0] != "cron" {
		t.Errorf("schedule.update rows = %v", rows)
	}
	// A name another schedule of the project holds.
	f.create(t, projA, scheduleSpec("Other", "0 * * * *"), time.Now())
	spec.Name = "other"
	if _, err := f.cp.UpdateSchedule(projA, s.ID, spec, ch); !errors.Is(err, statedb.ErrScheduleNameTaken) {
		t.Errorf("renaming onto another schedule's name = %v", err)
	}
	// Another project cannot change it.
	if _, err := f.cp.UpdateSchedule(projB, s.ID, spec, ch); !errors.Is(err, statedb.ErrScheduleNotFound) {
		t.Errorf("updating it as another project's = %v", err)
	}
}

func TestSetScheduleEnabled(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T10:30:00Z"))
	off, err := f.cp.SetScheduleEnabled(projA, s.ID, false, statedb.ScheduleChange{Now: at("2026-12-12T10:31:00Z")})
	if err != nil || off.Enabled || !off.NextRunAt.IsZero() {
		t.Fatalf("disable = %+v, %v", off, err)
	}
	// Disabling again changes nothing and leaves the database usable.
	if _, err := f.cp.SetScheduleEnabled(projA, s.ID, false, statedb.ScheduleChange{}); err != nil {
		t.Fatal(err)
	}
	on, err := f.cp.SetScheduleEnabled(projA, s.ID, true, statedb.ScheduleChange{Now: at("2026-12-12T13:10:00Z")})
	if err != nil || !on.Enabled || !on.NextRunAt.Equal(at("2026-12-12T14:00:00Z")) {
		t.Fatalf("enable = %+v, %v", on, err)
	}
	// Enabling is held to the floor in force.
	off, _ = f.cp.SetScheduleEnabled(projA, s.ID, false, statedb.ScheduleChange{})
	if _, err := f.cp.SetScheduleEnabled(projA, s.ID, true, statedb.ScheduleChange{
		Limits: schedule.Limits{MinInterval: 2 * time.Hour}}); !errors.Is(err, schedule.ErrInvalid) {
		t.Errorf("enabling an hourly schedule under a two-hour floor = %v", err)
	}
	if n := len(auditRows(t, f.cp, auditaction.ActionScheduleUpdate)); n != 3 {
		t.Errorf("%d schedule.update rows, want 3: off, on, off", n)
	}
}

func TestDeleteScheduleKeepsItsRow(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), time.Now())
	gone, err := f.cp.DeleteSchedule(projA, s.ID, statedb.ScheduleChange{Actor: "bob"})
	if err != nil || gone.Live() || gone.DeletedBy != "bob" {
		t.Fatalf("DeleteSchedule = %+v, %v", gone, err)
	}
	if live, _ := f.cp.Schedules(projA); len(live) != 0 {
		t.Errorf("a deleted schedule is still listed: %v", live)
	}
	kept, err := f.cp.Schedule(projA, s.ID)
	if err != nil || kept.Live() || kept.Enabled || !kept.NextRunAt.IsZero() {
		t.Errorf("the deleted row = %+v, %v", kept, err)
	}
	if _, err := f.cp.DeleteSchedule(projA, s.ID, statedb.ScheduleChange{}); !errors.Is(err, statedb.ErrScheduleNotFound) {
		t.Errorf("deleting it twice = %v", err)
	}
	// Its name is free again.
	f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), time.Now())
	if due, _ := f.cp.DueSchedules(time.Now().Add(48*time.Hour), 0); len(due) != 1 {
		t.Errorf("DueSchedules lists %d, want only the live one", len(due))
	}
}

func TestSchedulesAreTheirProjects(t *testing.T) {
	f := newSchedFixture(t)
	a := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), time.Now())
	if _, err := f.cp.Schedule(projB, a.ID); !errors.Is(err, statedb.ErrScheduleNotFound) {
		t.Errorf("reading A's schedule as B's = %v", err)
	}
	if _, err := f.cp.ClaimFiring(projB, a.ID, a.NextRunAt, schedule.Instances{},
		statedb.ClaimOptions{Now: a.NextRunAt}); !errors.Is(err, statedb.ErrScheduleNotFound) {
		t.Errorf("claiming A's firing as B's = %v", err)
	}
	if _, err := f.cp.Schedule(projA, "sch_nope"); !errors.Is(err, statedb.ErrScheduleNotFound) {
		t.Errorf("a malformed id = %v", err)
	}
	if list, _ := f.cp.Schedules(projB); len(list) != 0 {
		t.Errorf("B lists A's schedule: %v", list)
	}
}

func TestDueSchedulesAndTheNextFiringAcrossProjects(t *testing.T) {
	f := newSchedFixture(t)
	now := at("2026-12-12T10:00:00Z")
	a := f.create(t, projA, scheduleSpec("Hourly", "0 * * * *"), now) // 11:00
	b := f.create(t, projB, scheduleSpec("Half", "30 * * * *"), now)  // 10:30
	off := scheduleSpec("Off", "15 * * * *")
	off.Enabled = false
	f.create(t, projB, off, now)

	next, ok, err := f.cp.NextScheduleRunAt()
	if err != nil || !ok || !next.Equal(b.NextRunAt) {
		t.Errorf("NextScheduleRunAt = %s, %v, %v; want %s", next, ok, err, b.NextRunAt)
	}
	due, err := f.cp.DueSchedules(at("2026-12-12T11:00:00Z"), 0)
	if err != nil || len(due) != 2 || due[0].ID != b.ID || due[1].ID != a.ID {
		t.Errorf("DueSchedules at 11:00 = %v, %v", due, err)
	}
	if due, _ := f.cp.DueSchedules(at("2026-12-12T10:29:59Z"), 0); len(due) != 0 {
		t.Errorf("DueSchedules before anything is due = %v", due)
	}
}

func TestCreateInstanceCreatesATaskForTheFiring(t *testing.T) {
	f := newSchedFixture(t)
	if _, err := f.pdb.AddRequirement(requirements.Requirement{Title: "Scans pass"}, "alice"); err != nil {
		t.Fatal(err)
	}
	// Existing work, so the firing's task goes to the end of the queue.
	for _, task := range []*pm.Task{{ID: 1, Title: "a", Priority: 3, Status: pm.TaskDone}, {ID: 4, Title: "b", Priority: 2, Status: pm.TaskPending}} {
		if err := f.pdb.UpsertTask(task); err != nil {
			t.Fatal(err)
		}
	}
	spec := scheduleSpec("Scan", "0 * * * *")
	spec.TZ = "Europe/Berlin"
	spec.Template.Tags, spec.Template.Requirements, spec.Template.MaxMinutes = []string{"security"}, []int{1}, 30
	s := f.create(t, projA, spec, at("2026-12-12T09:30:00Z"))
	slot := s.NextRunAt // 10:00 UTC

	fire, err := statedb.CreateInstance(f.cp, f.pdb, projA, s.ID, slot,
		statedb.ClaimOptions{Now: slot.Add(20 * time.Second), ClaimedBy: "hub_a", Actor: "scheduler"})
	if err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}
	if fire.Outcome != "created" || fire.Task == nil || fire.TaskID != 5 || fire.Late || fire.Coalesced != 0 ||
		!fire.NextRunAt.Equal(slot.Add(time.Hour)) {
		t.Fatalf("firing = %+v", fire)
	}
	task, err := f.pdb.LoadTask(5)
	if err != nil {
		t.Fatal(err)
	}
	if task.Title != "Scan the dependencies" || task.Description != "Run the scanner." || task.Status != pm.TaskPending ||
		task.Priority != 4 || task.ScheduleID != s.ID || task.FireAt == nil || !task.FireAt.Equal(slot) ||
		task.MaxMinutes != 30 || len(task.Tags) != 1 || len(task.Requirements) != 1 || !task.IsWork() {
		t.Errorf("the firing's task = %+v", task)
	}
	if len(task.Annotations) != 1 || !strings.Contains(task.Annotations[0].Text, "11:00 CET") {
		t.Errorf("annotation = %v, want the firing in the schedule's zone", task.Annotations)
	}
	got, _ := f.cp.Schedule(projA, s.ID)
	if !got.NextRunAt.Equal(slot.Add(time.Hour)) || !got.LastFiredAt.Equal(slot) || got.LastInstanceTaskID != 5 {
		t.Errorf("the schedule after its firing: %+v", got)
	}
	ledger, err := f.cp.ScheduleFirings(projA, s.ID, 0)
	if err != nil || len(ledger) != 1 || ledger[0].Outcome != "created" || ledger[0].TaskID != 5 ||
		ledger[0].ClaimedBy != "hub_a" || ledger[0].Template != nil {
		t.Errorf("ledger = %+v, %v", ledger, err)
	}
	if rows := auditRows(t, f.cp, auditaction.ActionScheduleFired); len(rows) != 1 || rows[0]["task_id"] != float64(5) {
		t.Errorf("schedule.fired rows = %v", rows)
	}
	if rows := auditRows(t, f.pdb, auditaction.ActionTaskUpsert); len(rows) != 3 {
		t.Errorf("%d task.upsert rows in the project's chain, want the two seeded tasks and the firing's", len(rows))
	}
	// The firing is the schedule's no longer: claimed once.
	if _, err := statedb.CreateInstance(f.cp, f.pdb, projA, s.ID, slot, statedb.ClaimOptions{Now: slot.Add(time.Minute)}); !errors.Is(err, statedb.ErrFiringClaimed) {
		t.Errorf("claiming it again = %v, want ErrFiringClaimed", err)
	}
	if n := len(scheduleTasks(t, f.pdb, s.ID)); n != 1 {
		t.Errorf("%d tasks carry the schedule, want 1", n)
	}
}

func TestClaimRefusesAFutureOrStaleFiring(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	if _, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{},
		statedb.ClaimOptions{Now: s.NextRunAt.Add(-time.Second)}); !errors.Is(err, statedb.ErrFiringNotDue) {
		t.Errorf("a claim a second early = %v", err)
	}
	if _, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt.Add(-time.Hour), schedule.Instances{},
		statedb.ClaimOptions{Now: s.NextRunAt}); !errors.Is(err, statedb.ErrFiringClaimed) {
		t.Errorf("a claim of a firing that is not the next = %v", err)
	}
	if _, err := f.cp.SetScheduleEnabled(projA, s.ID, false, statedb.ScheduleChange{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{},
		statedb.ClaimOptions{Now: s.NextRunAt}); !errors.Is(err, statedb.ErrFiringClaimed) {
		t.Errorf("a claim on a schedule disabled since it was read = %v", err)
	}
	if got := statedb.HTTPStatus(statedb.ErrFiringClaimed); got != http.StatusConflict {
		t.Errorf("HTTPStatus(ErrFiringClaimed) = %d", got)
	}
}

// TestRacingHubsCreateExactlyOneTask: hub members, each with its own handles
// on the control plane and the project's database, all claim the same firing
// at once. One claims it, the rest are told it was claimed, and one task
// exists for it.
func TestRacingHubsCreateExactlyOneTask(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "*/5 * * * *"), at("2026-12-12T09:58:00Z"))
	const members = 8
	type member struct{ cp, pdb *statedb.DB }
	var ms []member
	for i := 0; i < members; i++ {
		ms = append(ms, member{openAs(t, f.cpPath).AsControlPlane(), openAs(t, f.pdbPath).AsProject()})
	}
	var (
		start   = make(chan struct{})
		wg      sync.WaitGroup
		mu      sync.Mutex
		won     []statedb.Firing
		claimed int
		other   []error
	)
	for i, m := range ms {
		wg.Add(1)
		go func(i int, m member) {
			defer wg.Done()
			<-start
			fire, err := statedb.CreateInstance(m.cp, m.pdb, projA, s.ID, s.NextRunAt,
				statedb.ClaimOptions{Now: s.NextRunAt.Add(time.Second), ClaimedBy: string(rune('a' + i))})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				won = append(won, fire)
			case errors.Is(err, statedb.ErrFiringClaimed):
				claimed++
			default:
				other = append(other, err)
			}
		}(i, m)
	}
	close(start)
	wg.Wait()
	if len(other) > 0 {
		t.Fatalf("unexpected errors: %v", other)
	}
	if len(won) != 1 || claimed != members-1 {
		t.Fatalf("%d members created the task and %d were told it was claimed; want 1 and %d", len(won), claimed, members-1)
	}
	if tasks := scheduleTasks(t, f.pdb, s.ID); len(tasks) != 1 || tasks[0].ID != won[0].TaskID {
		t.Fatalf("tasks of the firing: %v", tasks)
	}
}

func TestOverlapPolicies(t *testing.T) {
	for _, tc := range []struct {
		overlap   schedule.Overlap
		firstIs   pm.TaskStatus
		wantTasks int
		want      string
	}{
		{schedule.OverlapSkip, pm.TaskPending, 1, "skipped_overlap"},
		{schedule.OverlapSkip, pm.TaskInProgress, 1, "skipped_overlap"},
		{schedule.OverlapSkip, pm.TaskDone, 2, "created"},
		{schedule.OverlapSkip, pm.TaskFailed, 2, "created"},
		{schedule.OverlapQueueOne, pm.TaskInProgress, 2, "created"},
		{schedule.OverlapQueueOne, pm.TaskPending, 1, "skipped_overlap"},
	} {
		f := newSchedFixture(t)
		spec := scheduleSpec("Scan", "0 * * * *")
		spec.Overlap = tc.overlap
		s := f.create(t, projA, spec, at("2026-12-12T09:30:00Z"))
		first, err := statedb.CreateInstance(f.cp, f.pdb, projA, s.ID, s.NextRunAt, statedb.ClaimOptions{Now: s.NextRunAt})
		if err != nil {
			t.Fatal(err)
		}
		task := first.Task
		task.Status = tc.firstIs
		if err := f.pdb.UpsertTask(task); err != nil {
			t.Fatal(err)
		}
		slot := s.NextRunAt.Add(time.Hour)
		second, err := statedb.CreateInstance(f.cp, f.pdb, projA, s.ID, slot, statedb.ClaimOptions{Now: slot})
		if err != nil {
			t.Fatal(err)
		}
		if second.Outcome != tc.want || len(scheduleTasks(t, f.pdb, s.ID)) != tc.wantTasks {
			t.Errorf("%s with the first task %s: outcome %s and %d tasks, want %s and %d",
				tc.overlap, tc.firstIs, second.Outcome, len(scheduleTasks(t, f.pdb, s.ID)), tc.want, tc.wantTasks)
		}
		got, _ := f.cp.Schedule(projA, s.ID)
		if !got.NextRunAt.Equal(slot.Add(time.Hour)) {
			t.Errorf("%s: a skipped firing still moves the schedule on: next %s", tc.overlap, got.NextRunAt)
		}
	}
}

func TestMissedPolicies(t *testing.T) {
	for _, missed := range []schedule.Missed{schedule.MissedSkip, schedule.MissedRunOnce} {
		f := newSchedFixture(t)
		spec := scheduleSpec("Scan", "*/5 * * * *")
		spec.Missed = missed
		s := f.create(t, projA, spec, at("2026-12-12T09:58:00Z"))
		// The hub was down for two hours.
		now := s.NextRunAt.Add(2*time.Hour + 30*time.Second)
		fire, err := statedb.CreateInstance(f.cp, f.pdb, projA, s.ID, s.NextRunAt, statedb.ClaimOptions{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		tasks := scheduleTasks(t, f.pdb, s.ID)
		switch missed {
		case schedule.MissedSkip:
			if fire.Outcome != "skipped_missed" || len(tasks) != 0 {
				t.Errorf("skip: %+v, %d tasks", fire, len(tasks))
			}
		case schedule.MissedRunOnce:
			if fire.Outcome != "created" || len(tasks) != 1 || !fire.Late || fire.Coalesced != 24 ||
				!strings.Contains(tasks[0].Annotations[0].Text, "24 more") {
				t.Errorf("run once: %+v, %d tasks", fire, len(tasks))
			}
		}
		if !fire.NextRunAt.Equal(at("2026-12-12T12:05:00Z")) {
			t.Errorf("%s: next firing %s, want the first after now", missed, fire.NextRunAt)
		}
	}
}

func TestRecoverInstancesFinishesAnAbandonedClaim(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	// A member claims the firing and dies before creating the task.
	claim, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{Now: s.NextRunAt})
	if err != nil || claim.Outcome != statedb.FiringPending || claim.Template == nil {
		t.Fatalf("claim = %+v, %v", claim, err)
	}
	// Too fresh to recover.
	if done, err := statedb.RecoverInstances(f.cp, f.pdb, projA, statedb.RecoverOptions{Now: s.NextRunAt.Add(10 * time.Second)}); err != nil || len(done) != 0 {
		t.Fatalf("recovering a fresh claim = %v, %v", done, err)
	}
	// The template it claimed is what the task is made from, whatever the
	// schedule says now.
	spec := s.Spec
	spec.Template.Title = "Changed afterwards"
	if _, err := f.cp.UpdateSchedule(projA, s.ID, spec, statedb.ScheduleChange{ProjectDB: f.pdb}); err != nil {
		t.Fatal(err)
	}
	done, err := statedb.RecoverInstances(f.cp, f.pdb, projA, statedb.RecoverOptions{Now: s.NextRunAt.Add(5 * time.Minute)})
	if err != nil || len(done) != 1 || done[0].Task == nil || done[0].Task.Title != "Scan the dependencies" {
		t.Fatalf("RecoverInstances = %+v, %v", done, err)
	}
	if again, err := statedb.RecoverInstances(f.cp, f.pdb, projA, statedb.RecoverOptions{Now: s.NextRunAt.Add(10 * time.Minute)}); err != nil || len(again) != 0 {
		t.Errorf("a second recovery = %v, %v", again, err)
	}
	if n := len(scheduleTasks(t, f.pdb, s.ID)); n != 1 {
		t.Errorf("%d tasks for the firing, want 1", n)
	}
	got, _ := f.cp.Schedule(projA, s.ID)
	if got.LastInstanceTaskID != done[0].TaskID {
		t.Errorf("the schedule's last task = %d, want %d", got.LastInstanceTaskID, done[0].TaskID)
	}
}

func TestMaterializeInstanceIsIdempotent(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	claim, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{Now: s.NextRunAt})
	if err != nil {
		t.Fatal(err)
	}
	a, created, err := f.pdb.MaterializeInstance(claim, "x")
	if err != nil || !created {
		t.Fatalf("first = %v, %v", created, err)
	}
	// A second process finishing the same claim, through its own handle.
	other := openAs(t, f.pdbPath).AsProject()
	b, created, err := other.MaterializeInstance(claim, "y")
	if err != nil || created || b.ID != a.ID {
		t.Fatalf("second = %+v, %v, %v; want task %d again, not created", b, created, err, a.ID)
	}
	if recorded, err := f.cp.RecordInstance(projA, s.ID, claim.FireAt, a.ID, "x"); err != nil || !recorded {
		t.Fatalf("RecordInstance = %v, %v", recorded, err)
	}
	if recorded, err := f.cp.RecordInstance(projA, s.ID, claim.FireAt, a.ID, "y"); err != nil || recorded {
		t.Errorf("recording it twice = %v, %v", recorded, err)
	}
}

func TestAGateScheduleCreatesAGate(t *testing.T) {
	f := newSchedFixture(t)
	spec := scheduleSpec("Weekly review", "0 9 * * 1")
	spec.Template = schedule.Template{Title: "Review the week", HumanGate: true}
	s := f.create(t, projA, spec, at("2026-12-12T09:30:00Z"))
	fire, err := statedb.CreateInstance(f.cp, f.pdb, projA, s.ID, s.NextRunAt, statedb.ClaimOptions{Now: s.NextRunAt})
	if err != nil {
		t.Fatal(err)
	}
	if !fire.Task.IsHumanGate() || !fire.Task.GateClosed() {
		t.Fatalf("the firing's task = %+v, want a closed gate", fire.Task)
	}
	inst, _ := f.pdb.ScheduleInstances(s.ID)
	if inst.Active != 1 || inst.Queued != 1 {
		t.Errorf("a closed gate counts as %+v", inst)
	}
	fire.Task.Approved = true
	if err := f.pdb.UpsertTask(fire.Task); err != nil {
		t.Fatal(err)
	}
	if inst, _ = f.pdb.ScheduleInstances(s.ID); inst.Active != 0 {
		t.Errorf("an approved gate counts as %+v", inst)
	}
}

func TestADeletedRequirementIsLeftOutOfTheTask(t *testing.T) {
	f := newSchedFixture(t)
	r, err := f.pdb.AddRequirement(requirements.Requirement{Title: "Scans pass"}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	spec := scheduleSpec("Scan", "0 * * * *")
	spec.Template.Requirements = []int{r.ID}
	s := f.create(t, projA, spec, at("2026-12-12T09:30:00Z"))
	if _, _, err := f.pdb.DeleteRequirement(r.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	fire, err := statedb.CreateInstance(f.cp, f.pdb, projA, s.ID, s.NextRunAt, statedb.ClaimOptions{Now: s.NextRunAt})
	if err != nil {
		t.Fatal(err)
	}
	if len(fire.Task.Requirements) != 0 {
		t.Errorf("the task implements %v, a requirement the project no longer has", fire.Task.Requirements)
	}
}

func TestAScheduleThatCannotFireIsDisabled(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	conn, err := statedb.OpenConn(f.cpPath, statedb.ReadWrite)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`UPDATE project_schedules SET tz = 'Mars/Olympus_Mons' WHERE id = ?`, s.ID); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	_, err = f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{Now: s.NextRunAt})
	if err == nil || !errors.Is(err, schedule.ErrInvalid) {
		t.Fatalf("claiming a schedule whose zone is gone = %v", err)
	}
	got, _ := f.cp.Schedule(projA, s.ID)
	if got.Enabled || !got.NextRunAt.IsZero() || !strings.Contains(got.Note, "cannot fire") {
		t.Errorf("the schedule afterwards: %+v", got)
	}
	if due, _ := f.cp.DueSchedules(s.NextRunAt.Add(time.Hour), 0); len(due) != 0 {
		t.Errorf("it is still due: %v", due)
	}
	// Task 20545: the error names what happened, and cloop's disabling is
	// audited as schedule.disabled, not as a person's update.
	if !errors.Is(err, statedb.ErrScheduleCannotFire) || statedb.HTTPStatus(err) != http.StatusConflict {
		t.Errorf("err = %v; want ErrScheduleCannotFire, 409", err)
	}
	if rows := auditRows(t, f.cp, auditaction.ActionScheduleDisabled); len(rows) != 1 || rows[0]["cause"] != "cannot_fire" {
		t.Errorf("schedule.disabled rows = %v", rows)
	}
}

func TestTheLedgerIsBounded(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "*/5 * * * *"), at("2026-12-12T09:58:00Z"))
	conn, err := statedb.OpenConn(f.cpPath, statedb.ReadWrite)
	if err != nil {
		t.Fatal(err)
	}
	old := at("2020-01-01T00:00:00Z")
	tx, err := conn.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1100; i++ {
		if _, err := tx.Exec(`INSERT INTO schedule_firings (schedule_id, fire_at, outcome, claimed_at)
			VALUES (?, ?, 'created', '')`, s.ID, old.Add(time.Duration(i)*time.Minute).Format("2006-01-02T15:04:05.000000Z")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(`INSERT INTO schedule_firings (schedule_id, fire_at, outcome, claimed_at)
		VALUES (?, '2019-01-01T00:00:00.000000Z', 'pending', '')`, s.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if _, err := statedb.CreateInstance(f.cp, f.pdb, projA, s.ID, s.NextRunAt, statedb.ClaimOptions{Now: s.NextRunAt}); err != nil {
		t.Fatal(err)
	}
	all, err := f.cp.ScheduleFirings(projA, s.ID, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1000 || all[0].FireAt != s.NextRunAt {
		t.Errorf("%d firings kept, newest %s; want 1000, newest the one just claimed", len(all), all[0].FireAt)
	}
	pending, _ := f.cp.PendingFirings(projA, time.Now())
	if len(pending) != 1 {
		t.Errorf("the pending claim was trimmed with the rest: %v", pending)
	}
}

// TestTheHubsOwnProjectIsBothDatabases: the hub's directory is a project as
// well, and one handle may be both the control plane and its database.
func TestTheHubsOwnProjectIsBothDatabases(t *testing.T) {
	db := statedbtest.Open(t)
	s, err := db.CreateSchedule(projA, "local", scheduleSpec("Scan", "0 * * * *"),
		statedb.ScheduleChange{ProjectDB: db, Now: at("2026-12-12T09:30:00Z")})
	if err != nil {
		t.Fatal(err)
	}
	fire, err := statedb.CreateInstance(db, db, projA, s.ID, s.NextRunAt, statedb.ClaimOptions{Now: s.NextRunAt})
	if err != nil || fire.Task == nil {
		t.Fatalf("CreateInstance on one handle = %+v, %v", fire, err)
	}
}

func TestMaxTaskMinutesIsTheTaskAPIs(t *testing.T) {
	if schedule.MaxTaskMinutes != config.OrchestratorTaskTimeoutMinutesUpper {
		t.Fatalf("schedule.MaxTaskMinutes = %d, config.OrchestratorTaskTimeoutMinutesUpper = %d",
			schedule.MaxTaskMinutes, config.OrchestratorTaskTimeoutMinutesUpper)
	}
}

// ── the dispatcher's bookkeeping (Task 20545) ──────────────────────────────

// TestARefusedClaimCreatesNothingAndSaysWhy: a claim carrying a gate's refusal
// skips a firing that would have created its task, records the reason on the
// ledger and in a schedule.skipped row, and moves the schedule on; one the
// overlap policy skips keeps the policy's own outcome and reason.
func TestARefusedClaimCreatesNothingAndSaysWhy(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	got, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{
		Now: s.NextRunAt, Refusal: "the owner's daily budget is spent", DecideRun: true})
	if err != nil || got.Outcome != string(schedule.OutcomeSkippedRefused) || got.Run != "" ||
		got.Reason != "the owner's daily budget is spent" || got.Template != nil {
		t.Fatalf("claim = %+v, %v", got, err)
	}
	ledger, _ := f.cp.ScheduleFirings(projA, s.ID, 0)
	if len(ledger) != 1 || ledger[0].Reason != got.Reason || ledger[0].Outcome != got.Outcome {
		t.Fatalf("ledger = %+v", ledger)
	}
	if rows := auditRows(t, f.cp, auditaction.ActionScheduleSkipped); len(rows) != 1 ||
		rows[0]["outcome"] != string(schedule.OutcomeSkippedRefused) || rows[0]["reason"] != got.Reason {
		t.Fatalf("schedule.skipped = %v", rows)
	}
	after, _ := f.cp.Schedule(projA, s.ID)
	if !after.Enabled || !after.NextRunAt.Equal(at("2026-12-12T11:00:00Z")) {
		t.Fatalf("schedule = %+v", after)
	}
	// A firing its overlap policy skips is that, whatever the gate said.
	got, err = f.cp.ClaimFiring(projA, s.ID, after.NextRunAt, schedule.Instances{Active: 1, Queued: 1},
		statedb.ClaimOptions{Now: after.NextRunAt, Refusal: "anything"})
	if err != nil || got.Outcome != string(schedule.OutcomeSkippedOverlap) || got.Reason == "anything" ||
		!strings.Contains(got.Reason, "overlap policy") {
		t.Fatalf("overlapping claim = %+v, %v", got, err)
	}
}

// TestALostOwnerDisablesTheScheduleWithItsNoticeInOneTransaction: the claim
// disables the schedule, notes why, records the notifier's notice under its
// key once and audits the disabling; a second process reaching the same
// firing claims nothing and records no second notice.
func TestALostOwnerDisablesTheScheduleWithItsNoticeInOneTransaction(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Deploy", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	notice := &statedb.ScheduleNotice{Key: "schedule.disabled:" + s.ID, Event: "schedule.disabled", Payload: `{}`}
	opts := statedb.ClaimOptions{Now: s.NextRunAt, OwnerLost: "its owner was offboarded", Notice: notice, ClaimedBy: "a"}
	got, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{}, opts)
	if err != nil || got.Outcome != string(schedule.OutcomeSkippedOwner) || !got.NextRunAt.IsZero() {
		t.Fatalf("claim = %+v, %v", got, err)
	}
	opts.ClaimedBy = "b"
	if _, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{}, opts); !errors.Is(err, statedb.ErrFiringClaimed) {
		t.Fatalf("the second claim = %v, want ErrFiringClaimed", err)
	}
	after, _ := f.cp.Schedule(projA, s.ID)
	if after.Enabled || !after.NextRunAt.IsZero() || !strings.Contains(after.Note, "its owner was offboarded") ||
		after.UpdatedBy != "cloop" {
		t.Fatalf("schedule = %+v", after)
	}
	notices, err := f.cp.ApprovalNoticesAfter(0, 10)
	if err != nil || len(notices) != 1 || notices[0].Key != notice.Key {
		t.Fatalf("notices = %+v, %v", notices, err)
	}
	if rows := auditRows(t, f.cp, auditaction.ActionScheduleDisabled); len(rows) != 1 || rows[0]["cause"] != "owner" {
		t.Fatalf("schedule.disabled = %v", rows)
	}
	// Enabling it again by hand starts it from its next firing.
	if again, err := f.cp.SetScheduleEnabled(projA, s.ID, true, statedb.ScheduleChange{Actor: "bob@example.com",
		Now: at("2026-12-12T12:30:00Z")}); err != nil || !again.Enabled || again.Note != "" {
		t.Fatalf("re-enable = %+v, %v", again, err)
	}
}

// TestRunsAreRecordedAndUndecidedOnesFound: a claim that asks for a run to be
// decided is found by UndecidedRuns once its task exists, with its project
// and owner. Of two processes taking its decision exactly one does; only it
// records the decision, once; a decision given back is due again, and one a
// process took and abandoned is taken over by compare-and-swap.
func TestRunsAreRecordedAndUndecidedOnesFound(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	claim, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{
		Now: s.NextRunAt, DecideRun: true, ClaimedBy: "hub-a"})
	if err != nil || claim.Run != string(schedule.RunDue) {
		t.Fatalf("claim = %+v, %v", claim, err)
	}
	if projects, err := f.cp.ProjectsWithPendingFirings(); err != nil || len(projects) != 1 || projects[0] != projA {
		t.Fatalf("pending projects = %v, %v", projects, err)
	}
	if und, _ := f.cp.UndecidedRuns(s.NextRunAt.Add(time.Minute), 0); len(und) != 0 {
		t.Fatalf("a pending claim is no undecided run: %+v", und)
	}
	done, err := statedb.FinishFiring(f.cp, f.pdb, claim, "scheduler")
	if err != nil || !done.Recorded {
		t.Fatalf("FinishFiring = %+v, %v", done, err)
	}
	if projects, _ := f.cp.ProjectsWithPendingFirings(); len(projects) != 0 {
		t.Fatalf("pending projects after finishing = %v", projects)
	}
	und, err := f.cp.UndecidedRuns(s.NextRunAt.Add(time.Minute), 0)
	if err != nil || len(und) != 1 || und[0].TaskID != done.TaskID || und[0].Owner != "alice@example.com" ||
		und[0].Project != projA || und[0].ClaimedBy != "hub-a" || und[0].Run != string(schedule.RunDue) {
		t.Fatalf("undecided = %+v, %v", und, err)
	}
	now := s.NextRunAt.Add(2 * time.Second)
	// Two processes race for the decision: one gets it.
	a, errA := f.cp.ClaimFiringRun(projA, s.ID, und[0], "hub-a", now)
	b, errB := f.cp.ClaimFiringRun(projA, s.ID, und[0], "hub-b", now)
	if errA != nil || errB != nil || !a || b {
		t.Fatalf("decision claims = %v %v (%v %v); want hub-a's alone", a, b, errA, errB)
	}
	if ok, err := f.cp.RecordFiringRun(projA, s.ID, s.NextRunAt, "hub-b", schedule.RunStarted, ""); err != nil || ok {
		t.Fatalf("a process without the decision recorded one: %v, %v", ok, err)
	}
	// Given back, it is due again, and hub-b takes it.
	if err := f.cp.ReleaseFiringRun(projA, s.ID, s.NextRunAt, "hub-a"); err != nil {
		t.Fatal(err)
	}
	und, _ = f.cp.UndecidedRuns(now, 0)
	if len(und) != 1 || und[0].Run != string(schedule.RunDue) {
		t.Fatalf("after the release = %+v", und)
	}
	if ok, err := f.cp.ClaimFiringRun(projA, s.ID, und[0], "hub-b", now); err != nil || !ok {
		t.Fatalf("hub-b's claim = %v, %v", ok, err)
	}
	// hub-b stops while deciding; hub-c takes the decision it abandoned, by
	// the state it read — and a stale read of that state takes nothing.
	und, _ = f.cp.UndecidedRuns(now, 0)
	if len(und) != 1 || und[0].Run != statedb.RunDeciding || und[0].DecidedBy != "hub-b" {
		t.Fatalf("while deciding = %+v", und)
	}
	stale := und[0]
	if ok, err := f.cp.ClaimFiringRun(projA, s.ID, stale, "hub-c", now.Add(2*time.Minute)); err != nil || !ok {
		t.Fatalf("taking over an abandoned decision = %v, %v", ok, err)
	}
	if ok, _ := f.cp.ClaimFiringRun(projA, s.ID, stale, "hub-d", now.Add(2*time.Minute)); ok {
		t.Fatal("a stale read took the decision from the process that took it over")
	}
	if _, err := f.cp.RecordFiringRun(projA, s.ID, s.NextRunAt, "hub-c", "", "x"); !errors.Is(err, schedule.ErrInvalid) {
		t.Fatalf("an empty run = %v", err)
	}
	if ok, err := f.cp.RecordFiringRun(projB, s.ID, s.NextRunAt, "hub-c", schedule.RunStarted, ""); err != nil || ok {
		t.Fatalf("another project's firing = %v, %v", ok, err)
	}
	if ok, err := f.cp.RecordFiringRun(projA, s.ID, s.NextRunAt, "hub-c", schedule.RunRefused, "a held customer"); err != nil || !ok {
		t.Fatalf("RecordFiringRun = %v, %v", ok, err)
	}
	if ok, _ := f.cp.RecordFiringRun(projA, s.ID, s.NextRunAt, "hub-c", schedule.RunStarted, ""); ok {
		t.Fatal("a decision was recorded twice")
	}
	if und, _ := f.cp.UndecidedRuns(s.NextRunAt.Add(time.Hour), 0); len(und) != 0 {
		t.Fatalf("a decided run is still undecided: %+v", und)
	}
	ledger, _ := f.cp.ScheduleFirings(projA, s.ID, 0)
	if ledger[0].Run != string(schedule.RunRefused) || ledger[0].Reason != "a held customer" || ledger[0].DecidedBy != "hub-c" {
		t.Fatalf("ledger = %+v", ledger[0])
	}
}

// TestAJoinedRunIsFoundAndDecidedAgainOnce: a firing whose task joined a run
// in progress is found by JoinedFirings for a run that began before it was
// decided, and not for a later run or another project; its decision is taken
// again by one process alone, by the row as it was read; and once decided
// again it is joined no more.
func TestAJoinedRunIsFoundAndDecidedAgainOnce(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	claim, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{
		Now: s.NextRunAt, DecideRun: true, ClaimedBy: "hub-a"})
	if err != nil {
		t.Fatal(err)
	}
	done, err := statedb.FinishFiring(f.cp, f.pdb, claim, "scheduler")
	if err != nil || !done.Recorded {
		t.Fatalf("FinishFiring = %+v, %v", done, err)
	}
	decided := s.NextRunAt.Add(time.Second)
	und, _ := f.cp.UndecidedRuns(decided, 0)
	if ok, err := f.cp.ClaimFiringRun(projA, s.ID, und[0], "hub-a", decided); err != nil || !ok {
		t.Fatalf("ClaimFiringRun = %v, %v", ok, err)
	}
	if ok, err := f.cp.RecordFiringRun(projA, s.ID, s.NextRunAt, "hub-a", schedule.RunJoined, ""); err != nil || !ok {
		t.Fatalf("RecordFiringRun = %v, %v", ok, err)
	}

	runStart := s.NextRunAt.Add(-time.Minute)
	joined, err := f.cp.JoinedFirings(projA, runStart)
	if err != nil || len(joined) != 1 || joined[0].TaskID != done.TaskID || joined[0].Owner != "alice@example.com" ||
		joined[0].Project != projA || joined[0].Run != string(schedule.RunJoined) || joined[0].DecidedBy != "hub-a" {
		t.Fatalf("JoinedFirings = %+v, %v", joined, err)
	}
	if later, _ := f.cp.JoinedFirings(projA, decided.Add(time.Second)); len(later) != 0 {
		t.Fatalf("a run that began after the firing was decided found it: %+v", later)
	}
	if other, _ := f.cp.JoinedFirings(projB, runStart); len(other) != 0 {
		t.Fatalf("another project's run found it: %+v", other)
	}

	// Two processes settle the run that ended: one takes the decision.
	now := decided.Add(time.Minute)
	a, errA := f.cp.ClaimFiringRun(projA, s.ID, joined[0], "hub-b", now)
	b, errB := f.cp.ClaimFiringRun(projA, s.ID, joined[0], "hub-c", now)
	if errA != nil || errB != nil || !a || b {
		t.Fatalf("decision claims = %v %v (%v %v); want hub-b's alone", a, b, errA, errB)
	}
	if ok, err := f.cp.RecordFiringRun(projA, s.ID, s.NextRunAt, "hub-b", schedule.RunStarted, ""); err != nil || !ok {
		t.Fatalf("RecordFiringRun = %v, %v", ok, err)
	}
	if again, _ := f.cp.JoinedFirings(projA, runStart); len(again) != 0 {
		t.Fatalf("a firing decided again is still joined: %+v", again)
	}
	if ok, _ := f.cp.ClaimFiringRun(projA, s.ID, joined[0], "hub-d", now); ok {
		t.Fatal("a stale read of the joined row took the decision again")
	}
	ledger, _ := f.cp.ScheduleFirings(projA, s.ID, 0)
	if ledger[0].Run != string(schedule.RunStarted) || ledger[0].DecidedBy != "hub-b" {
		t.Fatalf("ledger = %+v", ledger[0])
	}
}

// TestDeletingAScheduleSettlesWhatItLeft: a schedule deleted with a claim
// pending and another firing's run undecided leaves nothing for a recovery to
// finish — no task is created and no run decided for it — whether it was
// deleted alone or with its project.
func TestDeletingAScheduleSettlesWhatItLeft(t *testing.T) {
	for _, whole := range []bool{false, true} {
		f := newSchedFixture(t)
		s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T09:30:00Z"))
		first, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{
			Now: s.NextRunAt, DecideRun: true, ClaimedBy: "hub-gone"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := statedb.FinishFiring(f.cp, f.pdb, first, "scheduler"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.cp.ClaimFiring(projA, s.ID, first.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{
			Now: first.NextRunAt, DecideRun: true, ClaimedBy: "hub-gone"}); err != nil {
			t.Fatal(err)
		}
		if whole {
			_, err = f.cp.DeleteProjectSchedules(projA, statedb.ScheduleChange{Now: first.NextRunAt})
		} else {
			_, err = f.cp.DeleteSchedule(projA, s.ID, statedb.ScheduleChange{Now: first.NextRunAt})
		}
		if err != nil {
			t.Fatal(err)
		}
		later := first.NextRunAt.Add(time.Hour)
		if projects, _ := f.cp.ProjectsWithPendingFirings(); len(projects) != 0 {
			t.Errorf("whole=%v: pending projects = %v", whole, projects)
		}
		if und, _ := f.cp.UndecidedRuns(later, 0); len(und) != 0 {
			t.Errorf("whole=%v: undecided = %+v", whole, und)
		}
		got, err := statedb.RecoverInstances(f.cp, f.pdb, projA, statedb.RecoverOptions{Now: later})
		if err != nil || len(got) != 0 {
			t.Errorf("whole=%v: a recovery finished %+v (%v)", whole, got, err)
		}
		ledger, _ := f.cp.ScheduleFirings(projA, s.ID, 0)
		for _, l := range ledger {
			if l.Outcome == statedb.FiringPending || l.Run == string(schedule.RunDue) || l.Run == statedb.RunDeciding {
				t.Errorf("whole=%v: left unsettled: %+v", whole, l)
			}
		}
		if n := len(scheduleTasks(t, f.pdb, s.ID)); n != 1 {
			t.Errorf("whole=%v: %d tasks, want the first firing's alone", whole, n)
		}
	}
}

// TestAClaimJudgedOnAStaleScheduleIsRefused: a schedule changed between the
// caller's read and its claim — its template no longer a review gate — is not
// claimed with verdicts made for the old definition.
func TestAClaimJudgedOnAStaleScheduleIsRefused(t *testing.T) {
	f := newSchedFixture(t)
	read := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	spec := read.Spec
	spec.Template.Title = "Scan everything"
	if _, err := f.cp.UpdateSchedule(projA, read.ID, spec, statedb.ScheduleChange{Now: at("2026-12-12T09:45:00Z")}); err != nil {
		t.Fatal(err)
	}
	_, err := f.cp.ClaimFiring(projA, read.ID, read.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{
		Now: read.NextRunAt, UpdatedAt: read.UpdatedAt})
	if !errors.Is(err, statedb.ErrFiringClaimed) {
		t.Fatalf("a claim on a stale read = %v, want ErrFiringClaimed", err)
	}
	fresh, _ := f.cp.Schedule(projA, read.ID)
	if _, err := f.cp.ClaimFiring(projA, read.ID, fresh.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{
		Now: fresh.NextRunAt, UpdatedAt: fresh.UpdatedAt}); err != nil {
		t.Fatalf("a claim on a fresh read = %v", err)
	}
}

// TestAnOrphanedClaimIsRecoveredWhateverItsAge: RecoverOptions.Orphaned frees
// a young claim of a claimant known to be gone; a young claim of anyone else
// waits for its age.
func TestAnOrphanedClaimIsRecoveredWhateverItsAge(t *testing.T) {
	f := newSchedFixture(t)
	s := f.create(t, projA, scheduleSpec("Scan", "0 * * * *"), at("2026-12-12T09:30:00Z"))
	if _, err := f.cp.ClaimFiring(projA, s.ID, s.NextRunAt, schedule.Instances{}, statedb.ClaimOptions{
		Now: s.NextRunAt, ClaimedBy: "hub-gone"}); err != nil {
		t.Fatal(err)
	}
	now := s.NextRunAt.Add(5 * time.Second)
	got, err := statedb.RecoverInstances(f.cp, f.pdb, projA, statedb.RecoverOptions{Now: now,
		Orphaned: func(by string) bool { return by == "someone-else" }})
	if err != nil || len(got) != 0 {
		t.Fatalf("a young claim of a live claimant was recovered: %+v, %v", got, err)
	}
	got, err = statedb.RecoverInstances(f.cp, f.pdb, projA, statedb.RecoverOptions{Now: now,
		Orphaned: func(by string) bool { return by == "hub-gone" }})
	if err != nil || len(got) != 1 || got[0].TaskID == 0 {
		t.Fatalf("an orphaned claim was not recovered: %+v, %v", got, err)
	}
}

// TestTheJanitorPrunesOldScheduleHistory: PruneScheduleHistory deletes
// firings due before the cut but never a pending claim, and the rows of
// schedules deleted before the cut once no firing names them; a dry run only
// counts.
func TestTheJanitorPrunesOldScheduleHistory(t *testing.T) {
	f := newSchedFixture(t)
	old := f.create(t, projA, scheduleSpec("Old", "0 * * * *"), at("2026-06-01T09:30:00Z"))
	live := f.create(t, projA, scheduleSpec("Live", "0 * * * *"), at("2026-06-01T09:30:00Z"))
	// Two old firings of each, the second of live's left pending.
	for _, sc := range []statedb.Schedule{old, live} {
		cur, _ := f.cp.Schedule(projA, sc.ID)
		for i := 0; i < 2; i++ {
			got, err := f.cp.ClaimFiring(projA, sc.ID, cur.NextRunAt, schedule.Instances{Active: 1},
				statedb.ClaimOptions{Now: cur.NextRunAt})
			if err != nil {
				t.Fatal(err)
			}
			cur.NextRunAt = got.NextRunAt
		}
	}
	cur, _ := f.cp.Schedule(projA, live.ID)
	if _, err := f.cp.ClaimFiring(projA, live.ID, cur.NextRunAt, schedule.Instances{},
		statedb.ClaimOptions{Now: cur.NextRunAt}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.cp.DeleteSchedule(projA, old.ID, statedb.ScheduleChange{Now: at("2026-06-02T00:00:00Z")}); err != nil {
		t.Fatal(err)
	}
	cut := at("2026-09-01T00:00:00Z")
	dry, err := f.cp.PruneScheduleHistory(cut, true)
	if err != nil || dry.Firings != 4 || dry.Schedules != 1 {
		t.Fatalf("dry run = %+v, %v; want 4 firings and 1 schedule", dry, err)
	}
	if n, _ := f.cp.ScheduleFirings(projA, old.ID, 0); len(n) != 2 {
		t.Fatal("a dry run deleted firings")
	}
	got, err := f.cp.PruneScheduleHistory(cut, false)
	if err != nil || got.Firings != 4 || got.Schedules != 1 {
		t.Fatalf("prune = %+v, %v", got, err)
	}
	left, _ := f.cp.ScheduleFirings(projA, live.ID, 0)
	if len(left) != 1 || left[0].Outcome != statedb.FiringPending {
		t.Fatalf("live's firings after the prune = %+v; want only the pending claim", left)
	}
	if _, err := f.cp.Schedule(projA, old.ID); !errors.Is(err, statedb.ErrScheduleNotFound) {
		t.Fatalf("the deleted schedule's row = %v, want gone", err)
	}
	if _, err := f.cp.Schedule(projA, live.ID); err != nil {
		t.Fatalf("the live schedule: %v", err)
	}
	if again, err := f.cp.PruneScheduleHistory(time.Time{}, false); err != nil || again.Rows() != 0 {
		t.Fatalf("a zero cut = %+v, %v", again, err)
	}
}

// TestDeleteProjectSchedulesDeletesEveryLiveOne: a project leaving the hub
// takes all of its schedules — one transaction, one schedule.delete row each —
// and leaves another project's alone.
func TestDeleteProjectSchedulesDeletesEveryLiveOne(t *testing.T) {
	f := newSchedFixture(t)
	now := at("2026-12-12T09:30:00Z")
	a1 := f.create(t, projA, scheduleSpec("One", "0 * * * *"), now)
	a2 := f.create(t, projA, scheduleSpec("Two", "0 * * * *"), now)
	b := f.create(t, projB, scheduleSpec("Other", "0 * * * *"), now)
	gone, err := f.cp.DeleteProjectSchedules(projA, statedb.ScheduleChange{Actor: "root@example.com", Now: now})
	if err != nil || len(gone) != 2 {
		t.Fatalf("DeleteProjectSchedules = %+v, %v", gone, err)
	}
	for _, id := range []string{a1.ID, a2.ID} {
		if sc, err := f.cp.Schedule(projA, id); err != nil || sc.Live() || sc.DeletedBy != "root@example.com" {
			t.Errorf("%s after the deletion: %+v, %v", id, sc, err)
		}
	}
	if sc, _ := f.cp.Schedule(projB, b.ID); !sc.Live() || !sc.Enabled {
		t.Errorf("the other project's schedule: %+v", sc)
	}
	if n := len(auditRows(t, f.cp, auditaction.ActionScheduleDelete)); n != 2 {
		t.Errorf("%d schedule.delete rows, want 2", n)
	}
	if again, err := f.cp.DeleteProjectSchedules(projA, statedb.ScheduleChange{Now: now}); err != nil || len(again) != 0 {
		t.Errorf("a second deletion = %+v, %v", again, err)
	}
}
