package statedb

// schedules_legacy.go moves the legacy recurrence into schedules (Task 20544).
//
// Before schedules, a task could carry a cron expression (plan_tasks.recurrence,
// Task 86), and a running orchestrator reset that one task to pending when the
// expression came due, writing over its last outcome; nothing fired while the
// project was idle. MigrateLegacyRecurrence turns each such task into a
// schedule of its project that creates a new task per firing, and clears the
// task's recurrence — once per task:
//
//   - the schedule records the task it came from (legacy_task_id), unique per
//     project whether or not the schedule was later deleted, so two hub
//     members migrating at once, or a migration that died before clearing
//     the task, never produce a second one;
//   - the task's recurrence is cleared only while it still is the expression
//     migrated, so one an older build wrote back in between is migrated by a
//     later pass — and finds its schedule already there, and is cleared.
//
// The schedule keeps what the old reset did. Its template is the task as it
// stands, its first task is the task itself (schedule_id is set on it, so its
// overlap policy sees it running), it fires on the task's next trigger if one
// was computed, it skips a firing while its task is unfinished — the reset
// touched only a finished task — and it runs a missed firing once, as the
// reset did at the orchestrator's next look. An expression pkg/schedule
// refuses — every minute, say, which pkg/pm allowed — is migrated disabled,
// with a note saying why.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/schedule"
)

// LegacyRecurrenceOptions are a migration's.
type LegacyRecurrenceOptions struct {
	// Owner is whom the schedules act for: the project's owner. Empty means
	// schedule.LocalOwner.
	Owner string
	// TZ is the zone the legacy expressions were read in, which was the
	// local zone of whatever ran the orchestrator. Empty means the zone of
	// this process (schedule.HostZone).
	TZ string
	// Actor is whom the audit rows name; empty is "cloop".
	Actor string
	// Limits is the floor in force; an expression under it is migrated
	// disabled.
	Limits schedule.Limits
	// Now is the time of the migration; zero means the clock.
	Now time.Time
}

// LegacyRecurringTasks returns the project's tasks that still carry a legacy
// recurrence, by id.
func (d *DB) LegacyRecurringTasks() ([]*pm.Task, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(taskSelect + ` WHERE recurrence <> '' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("statedb: read recurring tasks: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []*pm.Task
	sc := newTaskScanner()
	for rows.Next() {
		t, err := sc.scan(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: read recurring tasks: %w", classifyDriverErr(err))
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: read recurring tasks: %w", classifyDriverErr(err))
	}
	return out, nil
}

// HasLegacyRecurrence reports whether any task of the project still carries a
// legacy recurrence: whether MigrateLegacyRecurrence has anything to do.
func (d *DB) HasLegacyRecurrence() (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var n int
	if err := d.conn.QueryRow(`SELECT COUNT(*) FROM plan_tasks WHERE recurrence <> ''`).Scan(&n); err != nil {
		return false, fmt.Errorf("statedb: look for recurring tasks: %w", classifyDriverErr(err))
	}
	return n > 0, nil
}

// clearLegacyRecurrence clears task id's recurrence and next trigger, if its
// recurrence still is expr, and makes it a task of schedule sid unless it
// already is some schedule's. It reports whether it changed the task.
func (d *DB) clearLegacyRecurrence(id int, expr, sid, actor string) (bool, error) {
	var t *pm.Task
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return false, fmt.Errorf("statedb: clear task %d's recurrence: %w", id, classifyDriverErr(err))
	}
	err = func() error {
		rows, err := tx.Query(taskSelect+` WHERE id = ? AND recurrence = ?`, id, expr)
		if err != nil {
			return fmt.Errorf("statedb: read task %d: %w", id, classifyDriverErr(err))
		}
		if rows.Next() {
			t, err = newTaskScanner().scan(rows)
		}
		rows.Close()
		if err != nil {
			return fmt.Errorf("statedb: read task %d: %w", id, classifyDriverErr(err))
		}
		if t == nil {
			return nil
		}
		t.Recurrence, t.NextRunAt = "", nil
		if t.ScheduleID == "" {
			t.ScheduleID = sid
		}
		if _, err := tx.Exec(`UPDATE plan_tasks SET recurrence = '', next_run_at = NULL, schedule_id = ?
			WHERE id = ? AND recurrence = ?`, t.ScheduleID, id, expr); err != nil {
			return fmt.Errorf("statedb: clear task %d's recurrence: %w", id, classifyDriverErr(err))
		}
		if err := recordTaskFingerprintTx(tx, id, MarshalAuditPayload(t)); err != nil {
			return err
		}
		return tx.Commit()
	}()
	if err != nil || t == nil {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil {
		return false, err
	}
	if t != nil {
		auditTaskUpsert(d, t, actorOrSystem(actor))
	}
	return t != nil, nil
}

// scheduleByLegacyTask returns the project's schedule migrated from task id,
// deleted or not.
func (d *DB) scheduleByLegacyTask(project string, id int) (Schedule, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	ss, err := querySchedules(d.conn, `WHERE project = ? AND legacy_task_id = ? ORDER BY created_at LIMIT 1`, project, id)
	if err != nil || len(ss) == 0 {
		return Schedule{}, false, err
	}
	return ss[0], true, nil
}

// MigrateLegacyRecurrence moves every task of project that still carries a
// legacy recurrence into a schedule in the control plane cp, owned by
// opts.Owner, and clears the recurrence in the project's database pdb. It
// returns the schedules it created; a task already migrated is only cleared.
// One task's failure does not stop the others: the errors are joined.
func MigrateLegacyRecurrence(cp, pdb *DB, project string, opts LegacyRecurrenceOptions) ([]Schedule, error) {
	if cp == nil || pdb == nil {
		return nil, errors.New("statedb: migrating recurring tasks needs the control plane and the project's database")
	}
	if err := checkScheduleProject(project); err != nil {
		return nil, err
	}
	pending, err := pdb.HasLegacyRecurrence()
	if err != nil || !pending {
		return nil, err
	}
	tasks, err := pdb.LegacyRecurringTasks()
	if err != nil {
		return nil, err
	}
	owner := strings.TrimSpace(opts.Owner)
	if owner == "" {
		owner = schedule.LocalOwner
	}
	if owner, err = checkScheduleOwner(owner); err != nil {
		return nil, err
	}
	tz := strings.TrimSpace(opts.TZ)
	if tz == "" {
		tz = schedule.HostZone()
	}
	if _, err := schedule.LoadZone(tz); err != nil {
		tz = schedule.DefaultZone
	}
	actor := strings.TrimSpace(opts.Actor)
	if actor == "" {
		actor = "cloop"
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

	var (
		out  []Schedule
		errs []error
	)
	for _, t := range tasks {
		s, err := migrateLegacyTask(cp, pdb, project, owner, tz, actor, t, opts.Limits, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("task %d: %w", t.ID, err))
		}
		if s != nil {
			out = append(out, *s)
		}
	}
	return out, errors.Join(errs...)
}

// migrateLegacyTask moves one task's recurrence into a schedule, or, if one
// was already made from it, only clears the task.
func migrateLegacyTask(cp, pdb *DB, project, owner, tz, actor string, t *pm.Task,
	lim schedule.Limits, now time.Time) (*Schedule, error) {
	if existing, ok, err := cp.scheduleByLegacyTask(project, t.ID); err != nil {
		return nil, err
	} else if ok {
		_, err := pdb.clearLegacyRecurrence(t.ID, t.Recurrence, existing.ID, actor)
		return nil, err
	}
	var reqs []int
	if !t.IsHumanGate() && len(t.Requirements) > 0 {
		var err error
		if reqs, err = pdb.ExistingRequirementIDs(t.Requirements); err != nil {
			return nil, err
		}
	}
	row := legacySchedule(project, owner, tz, actor, t, reqs, lim, now)
	var (
		s   Schedule
		err error
	)
	base := row.Name
	for attempt := 1; ; attempt++ {
		s, err = cp.insertSchedule(row, actor)
		if !errors.Is(err, ErrScheduleNameTaken) || attempt == 5 {
			break
		}
		suffix := fmt.Sprintf(" (%d)", attempt+1)
		row.Name = clipText(base, schedule.MaxNameBytes-len(suffix)) + suffix
	}
	if errors.Is(err, errLegacyMigrated) {
		// Another process made it between the look above and the insert.
		existing, ok, rerr := cp.scheduleByLegacyTask(project, t.ID)
		if rerr != nil || !ok {
			return nil, errors.Join(err, rerr)
		}
		_, cerr := pdb.clearLegacyRecurrence(t.ID, t.Recurrence, existing.ID, actor)
		return nil, cerr
	}
	if err != nil {
		return nil, err
	}
	if _, err := pdb.clearLegacyRecurrence(t.ID, t.Recurrence, s.ID, actor); err != nil {
		return &s, fmt.Errorf("made schedule %s from it, and could not clear its recurrence (the next pass will): %w", s.ID, err)
	}
	return &s, nil
}

// legacySchedule is the schedule task t's recurrence becomes.
func legacySchedule(project, owner, tz, actor string, t *pm.Task, reqs []int, lim schedule.Limits, now time.Time) Schedule {
	spec := ScheduleSpecFromTask(t, reqs)
	spec.Cron, spec.TZ = t.Recurrence, tz
	s := Schedule{
		Project: project, Owner: owner, LegacyTaskID: t.ID,
		CreatedAt: now, UpdatedAt: now, CreatedBy: actorOrSystem(actor), UpdatedBy: actorOrSystem(actor),
	}
	c, err := spec.Compile(lim)
	if err != nil {
		spec.Enabled = false
		spec.Cron = clipText(oneLine(t.Recurrence), schedule.MaxExprBytes)
		s.Spec = spec
		s.Note = fmt.Sprintf("cloop left this schedule disabled when it moved task %d's recurrence into it: %v. "+
			"Change the expression, then enable the schedule.", t.ID, err)
		return s
	}
	s.Spec = c.Spec
	if t.NextRunAt != nil && !t.NextRunAt.IsZero() {
		// The trigger the old reset was waiting for: a past one fires once,
		// as the reset would have at the orchestrator's next look.
		s.NextRunAt = t.NextRunAt.UTC()
	} else {
		s.NextRunAt, _ = c.Next(now)
	}
	return s
}

// ScheduleSpecFromTask is the schedule a task's recurrence becomes, without
// its expression and zone: named after the task, with the task as its
// template, skipping a firing while one of its tasks is unfinished and running
// a missed one once. reqs are the task's requirement ids the project still
// has. `cloop task recurring` makes its schedules from it.
func ScheduleSpecFromTask(t *pm.Task, reqs []int) schedule.Spec {
	return schedule.Spec{
		Name: legacyName(t), Enabled: true, Template: legacyTemplate(t, reqs),
		Overlap: schedule.OverlapSkip, Missed: schedule.MissedRunOnce,
	}
}

// LinkTaskToSchedule makes task id the first task of schedule sid, and clears
// any legacy recurrence it still carries — unless a schedule's firing created
// the task, which keeps the schedule that did. It reports whether it changed
// the task.
func (d *DB) LinkTaskToSchedule(id int, sid, actor string) (bool, error) {
	if !ValidScheduleID(sid) {
		return false, fmt.Errorf("schedule %q: %w", clipText(sid, 40), ErrScheduleNotFound)
	}
	var t *pm.Task
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return false, fmt.Errorf("statedb: link task %d to schedule %s: %w", id, sid, classifyDriverErr(err))
	}
	err = func() error {
		rows, err := tx.Query(taskSelect+` WHERE id = ? AND fire_at IS NULL`, id)
		if err != nil {
			return fmt.Errorf("statedb: read task %d: %w", id, classifyDriverErr(err))
		}
		if rows.Next() {
			t, err = newTaskScanner().scan(rows)
		}
		rows.Close()
		if err != nil {
			return fmt.Errorf("statedb: read task %d: %w", id, classifyDriverErr(err))
		}
		if t == nil || (t.ScheduleID == sid && t.Recurrence == "") {
			t = nil
			return nil
		}
		t.ScheduleID, t.Recurrence, t.NextRunAt = sid, "", nil
		if _, err := tx.Exec(`UPDATE plan_tasks SET schedule_id = ?, recurrence = '', next_run_at = NULL
			WHERE id = ? AND fire_at IS NULL`, sid, id); err != nil {
			return fmt.Errorf("statedb: link task %d to schedule %s: %w", id, sid, classifyDriverErr(err))
		}
		if err := recordTaskFingerprintTx(tx, id, MarshalAuditPayload(t)); err != nil {
			return err
		}
		return tx.Commit()
	}()
	if err != nil || t == nil {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil {
		return false, err
	}
	if t != nil {
		auditTaskUpsert(d, t, actorOrSystem(actor))
	}
	return t != nil, nil
}

// legacyName names the schedule made from task t.
func legacyName(t *pm.Task) string {
	title := oneLine(t.Title)
	if title == "" {
		return fmt.Sprintf("Task %d", t.ID)
	}
	return clipText(fmt.Sprintf("Task %d: %s", t.ID, title), schedule.MaxNameBytes)
}

// legacyTemplate is the template made from task t, cleaned and clipped to
// what a template allows, so that a task the old code accepted always makes
// one. reqs are its requirement ids the project still has.
func legacyTemplate(t *pm.Task, reqs []int) schedule.Template {
	tmpl := schedule.Template{
		Title:       clipText(oneLine(t.Title), schedule.MaxTitleBytes),
		Description: clipText(strings.TrimSpace(strings.Map(textRune, t.Description)), schedule.MaxDescriptionBytes),
		Priority:    min(max(t.Priority, 0), schedule.MaxPriority),
		HumanGate:   t.IsHumanGate(),
		MaxMinutes:  min(max(t.MaxMinutes, 0), schedule.MaxTaskMinutes),
	}
	if tmpl.Title == "" {
		tmpl.Title = fmt.Sprintf("Task %d", t.ID)
	}
	for _, tag := range t.Tags {
		tag = clipText(oneLine(tag), schedule.MaxTagBytes)
		if tag != "" && len(tmpl.Tags) < schedule.MaxTags && !slices.Contains(tmpl.Tags, tag) {
			tmpl.Tags = append(tmpl.Tags, tag)
		}
	}
	if tmpl.HumanGate {
		tmpl.MaxMinutes = 0
	} else if len(reqs) > 0 {
		tmpl.Requirements = reqs[:min(len(reqs), schedule.MaxRequirements)]
	}
	if n, err := tmpl.Normalize(); err == nil {
		return n
	}
	return schedule.Template{Title: tmpl.Title}
}

// oneLine turns every control and bidirectional-override character of s into
// a space, and trims it.
func oneLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 || r == unicode.ReplacementChar {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, " ")))
}

// textRune keeps line breaks and tabs and turns any other control character
// into a space.
func textRune(r rune) rune {
	if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
		return ' '
	}
	return r
}
