package statedb

// schedules.go stores per-project schedules and fires them (Task 20544;
// migrations 0116 and 0117). pkg/schedule is the cron engine and the model.
//
// Two databases take part, and which holds what is the design:
//
//   - The hub's control plane holds the schedules (project_schedules) and the
//     ledger of their firings (schedule_firings), keyed by project path like
//     the project_readers and project_members rows. A schedule says whose it
//     is, and the hub acts on it as its owner — so it cannot live in the
//     project's own database, which a run that shares the project's directory
//     can write. The hub records a run's starter in its control plane for the
//     same reason (hub.harness.initiator, Task 20443).
//   - The project's database holds the tasks the firings create, in
//     plan_tasks, each carrying its schedule's id and its firing (0117), and
//     the requirements a template may name.
//
// One SQLite transaction cannot span the two, so a firing is three steps,
// each atomic, and the middle one idempotent:
//
//  1. ClaimFiring, in the control plane: compare-and-swap next_run_at from
//     the firing to the one after it, and insert the firing's ledger row,
//     whose primary key is (schedule_id, fire_at). Of the processes racing to
//     one firing exactly one gets past this step. The claim also decides what
//     the firing does — create a task, or skip under the schedule's overlap or
//     missed-run policy — and one that is to create a task is recorded
//     pending, with the template it claimed.
//  2. MaterializeInstance, in the project's database: in one transaction,
//     look for a task carrying the schedule's id and the firing, and create
//     one from the claimed template only if there is none.
//  3. RecordInstance, in the control plane: the ledger row becomes created,
//     naming the task, and the schedule's last_fired_at and
//     last_instance_task_id follow it.
//
// A process that dies after step 1 leaves a pending claim, and
// RecoverInstances finishes it — steps 2 and 3 again. Step 2 creating nothing
// the second time is what makes that safe: a firing creates one task, whoever
// finishes it. CreateInstance runs the three steps for one firing.
//
// The hub's own directory is a project too, so the two handles may be one
// database, or one *DB. No step holds one database's transaction while it
// uses the other, so that is safe.

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/pm"
	"github.com/blechschmidt/cloop/pkg/schedule"
)

const (
	// scheduleTimeFormat is how every time in the two control-plane tables
	// is stored: fixed width, so the columns order and compare as text.
	scheduleTimeFormat = "2006-01-02T15:04:05.000000Z"

	// MaxSchedulesPerProject bounds a project's live schedules.
	MaxSchedulesPerProject = 100
	// scheduleFiringsKept is how many firings a schedule's ledger keeps;
	// pending ones are kept whatever their age.
	scheduleFiringsKept = 1000

	maxScheduleOwnerBytes   = 256
	maxScheduleProjectBytes = 4096
	maxClaimedByBytes       = 128
	maxScheduleNoteBytes    = 1 << 10

	// FiringPending is a ledger row's outcome while the task its claim
	// decided to create is not recorded yet.
	FiringPending = "pending"

	// DefaultRecoverAfter is how old a pending claim must be before
	// RecoverInstances finishes it: long enough that the process that made
	// it has had every chance to finish it itself.
	DefaultRecoverAfter = time.Minute
)

// Schedule is one of a project's schedules.
type Schedule struct {
	ID      string `json:"id"`
	Project string `json:"project"`
	Owner   string `json:"owner"`
	schedule.Spec
	// NextRunAt is the next firing, zero while the schedule is disabled.
	NextRunAt time.Time `json:"next_run_at,omitzero"`
	// LastFiredAt and LastInstanceTaskID name the last firing that created
	// a task, and that task.
	LastFiredAt        time.Time `json:"last_fired_at,omitzero"`
	LastInstanceTaskID int       `json:"last_instance_task_id,omitempty"`
	// LegacyTaskID is the recurring task the schedule was migrated from.
	LegacyTaskID int `json:"legacy_task_id,omitempty"`
	// Note says why cloop left the schedule disabled.
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	DeletedAt time.Time `json:"deleted_at,omitzero"`
	DeletedBy string    `json:"deleted_by,omitempty"`
}

// Live reports whether the schedule has not been deleted.
func (s Schedule) Live() bool { return s.DeletedAt.IsZero() }

// compileForFiring compiles the stored definition as a firing reads it: under
// the engine's lowest floor, a minute, since the floor in force is a rule for
// writing a schedule, which this one passed when it was written.
func (s Schedule) compileForFiring() (*schedule.Compiled, error) {
	return s.Spec.Compile(schedule.Limits{MinInterval: time.Minute})
}

// Firing is one firing of a schedule: a row of its ledger, or what a claim
// returned.
type Firing struct {
	ScheduleID string    `json:"schedule_id"`
	FireAt     time.Time `json:"fire_at"`
	// Outcome is pending, created, skipped_overlap or skipped_missed.
	Outcome   string    `json:"outcome"`
	TaskID    int       `json:"task_id,omitempty"`
	Late      bool      `json:"late,omitempty"`
	Coalesced int       `json:"coalesced,omitempty"`
	ClaimedAt time.Time `json:"claimed_at"`
	ClaimedBy string    `json:"claimed_by,omitempty"`

	// What a claim knows of its schedule, and the ledger does not keep:
	// the project, name and zone, the template a pending firing creates its
	// task from, and the schedule's next firing after it.
	Project      string             `json:"project,omitempty"`
	ScheduleName string             `json:"schedule_name,omitempty"`
	TZ           string             `json:"tz,omitempty"`
	Template     *schedule.Template `json:"template,omitempty"`
	NextRunAt    time.Time          `json:"next_run_at,omitzero"`
	// Task is the task the firing created, on CreateInstance's and
	// RecoverInstances' results.
	Task *pm.Task `json:"-"`
}

// ScheduleChange says who changes a schedule, under which floor, and when.
type ScheduleChange struct {
	// Actor is who makes the change: an OwnerKey, or the CLI's operator.
	Actor string
	// Limits is the floor in force (schedule.Limits).
	Limits schedule.Limits
	// ProjectDB is the project's own database, which holds the requirements
	// a template may name. A template naming one is refused without it.
	ProjectDB *DB
	// Now is the time of the change; zero means the clock.
	Now time.Time
}

func (c ScheduleChange) now() time.Time {
	if c.Now.IsZero() {
		return time.Now().UTC()
	}
	return c.Now.UTC()
}

// ClaimOptions are the claimant's.
type ClaimOptions struct {
	// Now is when the claim is made; zero means the clock.
	Now time.Time
	// Grace is how late a firing may be claimed and still be on time; zero
	// means schedule.DefaultMissedGrace.
	Grace time.Duration
	// ClaimedBy names the claiming process: a hub member's instance id, or
	// the CLI's.
	ClaimedBy string
	// Actor is whom the audit rows name; empty is "scheduler".
	Actor string
}

func (o ClaimOptions) now() time.Time {
	if o.Now.IsZero() {
		return time.Now().UTC()
	}
	return o.Now.UTC()
}

func (o ClaimOptions) actor() string {
	if a := clipActor(o.Actor); a != "" {
		return a
	}
	return "scheduler"
}

// ── times, ids and checks ──────────────────────────────────────────────────

func formatScheduleTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(scheduleTimeFormat)
}

func parseScheduleTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(scheduleTimeFormat, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// newScheduleID returns "sch_" and 24 random hex digits.
func newScheduleID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("statedb: mint a schedule id: %w", err)
	}
	return "sch_" + hex.EncodeToString(b[:]), nil
}

// ValidScheduleID reports whether id has the shape newScheduleID gives one.
func ValidScheduleID(id string) bool {
	if len(id) != 28 || !strings.HasPrefix(id, "sch_") {
		return false
	}
	for _, c := range id[4:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// checkScheduleProject refuses a project that is not named by its absolute,
// cleaned path: the one identity a project keeps on the hub.
func checkScheduleProject(p string) error {
	if p == "" || len(p) > maxScheduleProjectBytes || !filepath.IsAbs(p) || filepath.Clean(p) != p ||
		!utf8.ValidString(p) || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: a schedule's project is named by its absolute, cleaned path on the hub, not %q",
			schedule.ErrInvalid, clipText(p, 120))
	}
	return nil
}

// checkScheduleOwner trims an owner and refuses one that is empty, too long or
// holds a control character.
func checkScheduleOwner(owner string) (string, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return "", fmt.Errorf("%w: a schedule needs an owner: the identity it acts for", schedule.ErrInvalid)
	}
	if len(owner) > maxScheduleOwnerBytes || !utf8.ValidString(owner) || strings.IndexFunc(owner, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: %q is not an identity a schedule can be owned by", schedule.ErrInvalid, clipText(owner, 64))
	}
	return owner, nil
}

// checkScheduleID refuses an id of the wrong shape as not found: no row has it.
func checkScheduleID(id string) error {
	if !ValidScheduleID(id) {
		return fmt.Errorf("schedule %q: %w", clipText(id, 40), ErrScheduleNotFound)
	}
	return nil
}

// ExistingRequirementIDs returns which of ids name a requirement of the
// project whose database d is, in ascending order.
func (d *DB) ExistingRequirementIDs(ids []int) ([]int, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT id FROM requirements`)
	if err != nil {
		return nil, fmt.Errorf("statedb: read the project's requirement ids: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	have := map[int]bool{}
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("statedb: read the project's requirement ids: %w", classifyDriverErr(err))
		}
		have[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: read the project's requirement ids: %w", classifyDriverErr(err))
	}
	var out []int
	for _, id := range ids {
		if have[id] && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out, nil
}

// checkTemplateRequirements refuses a template naming a requirement the
// project does not have.
func checkTemplateRequirements(pdb *DB, t schedule.Template) error {
	if len(t.Requirements) == 0 {
		return nil
	}
	if pdb == nil {
		return fmt.Errorf("%w: the template names requirements, and the project's database was not given to check them in",
			schedule.ErrInvalid)
	}
	have, err := pdb.ExistingRequirementIDs(t.Requirements)
	if err != nil {
		return err
	}
	var missing []string
	for _, id := range t.Requirements {
		if !slices.Contains(have, id) {
			missing = append(missing, fmt.Sprintf("R-%d", id))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: the project has no requirement %s", schedule.ErrInvalid, strings.Join(missing, ", "))
	}
	return nil
}

// ── reading ────────────────────────────────────────────────────────────────

const scheduleColumns = `id, project, owner, name, cron, tz, enabled, task_title, task_description,
	task_priority, task_tags, task_requirements, task_human_gate, task_max_minutes, overlap_policy,
	missed_policy, next_run_at, last_fired_at, last_instance_task_id, legacy_task_id, note,
	created_at, created_by, updated_at, updated_by, deleted_at, deleted_by`

func scanSchedule(r rowScanner) (Schedule, error) {
	var (
		s                                     Schedule
		enabled, gate                         int
		tags, reqs, overlap, missed           string
		next, last, created, updated, deleted string
	)
	err := r.Scan(&s.ID, &s.Project, &s.Owner, &s.Name, &s.Cron, &s.TZ, &enabled, &s.Template.Title,
		&s.Template.Description, &s.Template.Priority, &tags, &reqs, &gate, &s.Template.MaxMinutes,
		&overlap, &missed, &next, &last, &s.LastInstanceTaskID, &s.LegacyTaskID, &s.Note,
		&created, &s.CreatedBy, &updated, &s.UpdatedBy, &deleted, &s.DeletedBy)
	if err != nil {
		return Schedule{}, err
	}
	s.Enabled, s.Template.HumanGate = enabled == 1, gate == 1
	// Leniently: a damaged list reads as empty, and the template is
	// compiled again before anything fires from it.
	_ = json.Unmarshal([]byte(tags), &s.Template.Tags)
	_ = json.Unmarshal([]byte(reqs), &s.Template.Requirements)
	if len(s.Template.Tags) == 0 {
		s.Template.Tags = nil
	}
	if len(s.Template.Requirements) == 0 {
		s.Template.Requirements = nil
	}
	s.Overlap, s.Missed = schedule.Overlap(overlap), schedule.Missed(missed)
	s.NextRunAt, s.LastFiredAt = parseScheduleTime(next), parseScheduleTime(last)
	s.CreatedAt, s.UpdatedAt, s.DeletedAt = parseScheduleTime(created), parseScheduleTime(updated), parseScheduleTime(deleted)
	return s, nil
}

func querySchedules(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, where string, args ...any) ([]Schedule, error) {
	rows, err := q.Query(`SELECT `+scheduleColumns+` FROM project_schedules `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: read schedules: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []Schedule
	for rows.Next() {
		s, err := scanSchedule(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: read schedules: %w", classifyDriverErr(err))
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: read schedules: %w", classifyDriverErr(err))
	}
	return out, nil
}

// Schedule returns the project's schedule id, deleted or not: a deleted
// schedule's row stays, so its tasks can still say what created them.
func (d *DB) Schedule(project, id string) (Schedule, error) {
	if err := checkScheduleProject(project); err != nil {
		return Schedule{}, err
	}
	if err := checkScheduleID(id); err != nil {
		return Schedule{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return scheduleTx(d.conn, project, id, false)
}

// scheduleTx reads one schedule; live refuses a deleted one as not found.
func scheduleTx(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, project, id string, live bool) (Schedule, error) {
	where := `WHERE id = ? AND project = ?`
	if live {
		where += ` AND deleted_at = ''`
	}
	ss, err := querySchedules(q, where, id, project)
	if err != nil {
		return Schedule{}, err
	}
	if len(ss) == 0 {
		return Schedule{}, fmt.Errorf("schedule %s of %s: %w", id, project, ErrScheduleNotFound)
	}
	return ss[0], nil
}

// Schedules returns the project's live schedules, by name.
func (d *DB) Schedules(project string) ([]Schedule, error) {
	if err := checkScheduleProject(project); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return querySchedules(d.conn, `WHERE project = ? AND deleted_at = '' ORDER BY name COLLATE NOCASE, id`, project)
}

// DueSchedules returns the hub's enabled schedules whose next firing is at or
// before now, the earliest first, at most limit of them (0: 500).
func (d *DB) DueSchedules(now time.Time, limit int) ([]Schedule, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return querySchedules(d.conn, `WHERE enabled = 1 AND deleted_at = '' AND next_run_at <> '' AND next_run_at <= ?
		ORDER BY next_run_at, id LIMIT ?`, formatScheduleTime(now), limit)
}

// NextScheduleRunAt returns the earliest next firing among the hub's enabled
// schedules, and false when none is enabled: how long a dispatcher may sleep.
func (d *DB) NextScheduleRunAt() (time.Time, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var next sql.NullString
	err := d.conn.QueryRow(`SELECT MIN(next_run_at) FROM project_schedules
		WHERE enabled = 1 AND deleted_at = '' AND next_run_at <> ''`).Scan(&next)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("statedb: read the next schedule firing: %w", classifyDriverErr(err))
	}
	if !next.Valid || next.String == "" {
		return time.Time{}, false, nil
	}
	return parseScheduleTime(next.String), true, nil
}

// ScheduleFirings returns the newest firings of the project's schedule id,
// newest first, at most limit of them (0: 100).
func (d *DB) ScheduleFirings(project, id string, limit int) ([]Firing, error) {
	if err := checkScheduleProject(project); err != nil {
		return nil, err
	}
	if err := checkScheduleID(id); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > scheduleFiringsKept {
		limit = 100
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s, err := scheduleTx(d.conn, project, id, false)
	if err != nil {
		return nil, err
	}
	out, err := queryFirings(d.conn, `WHERE schedule_id = ? ORDER BY fire_at DESC LIMIT ?`, id, limit)
	for i := range out {
		out[i].Project, out[i].ScheduleName, out[i].TZ = s.Project, s.Name, s.TZ
	}
	return out, err
}

func queryFirings(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, where string, args ...any) ([]Firing, error) {
	rows, err := q.Query(`SELECT schedule_id, fire_at, outcome, task_id, template, late, coalesced, claimed_at, claimed_by
		FROM schedule_firings `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: read schedule firings: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []Firing
	for rows.Next() {
		var (
			f                       Firing
			fireAt, tmpl, claimedAt string
			late                    int
		)
		if err := rows.Scan(&f.ScheduleID, &fireAt, &f.Outcome, &f.TaskID, &tmpl, &late, &f.Coalesced, &claimedAt, &f.ClaimedBy); err != nil {
			return nil, fmt.Errorf("statedb: read schedule firings: %w", classifyDriverErr(err))
		}
		f.FireAt, f.ClaimedAt, f.Late = parseScheduleTime(fireAt), parseScheduleTime(claimedAt), late == 1
		if tmpl != "" {
			var t schedule.Template
			if json.Unmarshal([]byte(tmpl), &t) == nil {
				f.Template = &t
			}
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: read schedule firings: %w", classifyDriverErr(err))
	}
	return out, nil
}

// ── writing ────────────────────────────────────────────────────────────────

// CreateSchedule stores a new schedule of project, owned by owner, and returns
// it with its id and next firing. Every input is validated: the definition by
// spec.Compile under ch.Limits, the project's path, the owner, the template's
// requirement ids against the project's database (ch.ProjectDB), and the name
// against the project's other live schedules.
func (d *DB) CreateSchedule(project, owner string, spec schedule.Spec, ch ScheduleChange) (Schedule, error) {
	if err := checkScheduleProject(project); err != nil {
		return Schedule{}, err
	}
	owner, err := checkScheduleOwner(owner)
	if err != nil {
		return Schedule{}, err
	}
	c, err := spec.Compile(ch.Limits)
	if err != nil {
		return Schedule{}, err
	}
	if err := checkTemplateRequirements(ch.ProjectDB, c.Spec.Template); err != nil {
		return Schedule{}, err
	}
	now := ch.now()
	s := Schedule{Project: project, Owner: owner, Spec: c.Spec, CreatedAt: now, UpdatedAt: now,
		CreatedBy: actorOrSystem(ch.Actor), UpdatedBy: actorOrSystem(ch.Actor)}
	if c.Spec.Enabled {
		s.NextRunAt, _ = c.Next(now)
	}
	return d.insertSchedule(s, ch.Actor)
}

// insertSchedule stores s, prepared by its caller, giving it an id.
func (d *DB) insertSchedule(s Schedule, actor string) (Schedule, error) {
	id, err := newScheduleID()
	if err != nil {
		return Schedule{}, err
	}
	s.ID, s.Note = id, clipText(s.Note, maxScheduleNoteBytes)
	tags, _ := json.Marshal(nonNil(s.Template.Tags))
	reqs, _ := json.Marshal(nonNilInts(s.Template.Requirements))
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return Schedule{}, fmt.Errorf("statedb: add schedule: %w", classifyDriverErr(err))
	}
	err = func() error {
		var held int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM project_schedules WHERE project = ? AND deleted_at = ''`,
			s.Project).Scan(&held); err != nil {
			return fmt.Errorf("statedb: add schedule: %w", classifyDriverErr(err))
		}
		if held >= MaxSchedulesPerProject {
			return fmt.Errorf("%w: a project holds at most %d schedules", schedule.ErrInvalid, MaxSchedulesPerProject)
		}
		if s.LegacyTaskID > 0 {
			var n int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM project_schedules WHERE project = ? AND legacy_task_id = ?`,
				s.Project, s.LegacyTaskID).Scan(&n); err != nil {
				return fmt.Errorf("statedb: add schedule: %w", classifyDriverErr(err))
			}
			if n > 0 {
				return errLegacyMigrated
			}
		}
		if err := nameFreeTx(tx, s.Project, s.Name, ""); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO project_schedules (`+scheduleColumns+`)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			s.ID, s.Project, s.Owner, s.Name, s.Cron, s.TZ, boolInt(s.Enabled), s.Template.Title,
			s.Template.Description, s.Template.Priority, string(tags), string(reqs), boolInt(s.Template.HumanGate),
			s.Template.MaxMinutes, string(s.Overlap), string(s.Missed), formatScheduleTime(s.NextRunAt),
			formatScheduleTime(s.LastFiredAt), s.LastInstanceTaskID, s.LegacyTaskID, s.Note,
			formatScheduleTime(s.CreatedAt), s.CreatedBy, formatScheduleTime(s.UpdatedAt), s.UpdatedBy, "", "")
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint failed") {
				if strings.Contains(err.Error(), "legacy_task_id") {
					return errLegacyMigrated
				}
				return fmt.Errorf("schedule %q: %w", s.Name, ErrScheduleNameTaken)
			}
			return fmt.Errorf("statedb: add schedule: %w", classifyDriverErr(err))
		}
		return tx.Commit()
	}()
	if err != nil {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil {
		return Schedule{}, err
	}
	auditSchedule(d, auditaction.ActionScheduleCreate, s, actor, nil)
	return s, nil
}

// errLegacyMigrated says a recurring task already has its schedule.
var errLegacyMigrated = errors.New("statedb: the recurring task was already migrated into a schedule")

// nameFreeTx refuses name if another live schedule of project has it.
func nameFreeTx(tx *sql.Tx, project, name, except string) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM project_schedules
		WHERE project = ? AND name = ? COLLATE NOCASE AND deleted_at = '' AND id <> ?`,
		project, name, except).Scan(&n); err != nil {
		return fmt.Errorf("statedb: check the schedule's name: %w", classifyDriverErr(err))
	}
	if n > 0 {
		return fmt.Errorf("schedule %q: %w", name, ErrScheduleNameTaken)
	}
	return nil
}

// UpdateSchedule replaces the definition of the project's schedule id with
// spec, validated as CreateSchedule validates it. Its owner, its history and —
// unless the expression, the zone or whether it is enabled changed — its next
// firing are kept, so an edit to the template does not skip a firing that is
// due.
func (d *DB) UpdateSchedule(project, id string, spec schedule.Spec, ch ScheduleChange) (Schedule, error) {
	if err := checkScheduleProject(project); err != nil {
		return Schedule{}, err
	}
	if err := checkScheduleID(id); err != nil {
		return Schedule{}, err
	}
	c, err := spec.Compile(ch.Limits)
	if err != nil {
		return Schedule{}, err
	}
	if err := checkTemplateRequirements(ch.ProjectDB, c.Spec.Template); err != nil {
		return Schedule{}, err
	}
	now := ch.now()
	var before, after Schedule
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return Schedule{}, fmt.Errorf("statedb: update schedule: %w", classifyDriverErr(err))
	}
	err = func() error {
		var err error
		if before, err = scheduleTx(tx, project, id, true); err != nil {
			return err
		}
		if err := nameFreeTx(tx, project, c.Spec.Name, id); err != nil {
			return err
		}
		after = before
		after.Spec, after.Note = c.Spec, ""
		after.UpdatedAt, after.UpdatedBy = now, actorOrSystem(ch.Actor)
		switch {
		case !c.Spec.Enabled:
			after.NextRunAt = time.Time{}
		case before.Enabled && before.Cron == c.Spec.Cron && before.TZ == c.Spec.TZ && !before.NextRunAt.IsZero():
		default:
			after.NextRunAt, _ = c.Next(now)
		}
		return writeScheduleTx(tx, after)
	}()
	if err != nil {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil {
		return Schedule{}, err
	}
	auditSchedule(d, auditaction.ActionScheduleUpdate, after, ch.Actor, changedScheduleFields(before, after))
	return after, nil
}

// SetScheduleEnabled enables or disables the project's schedule id. Enabling
// one checks its definition again under ch.Limits — a schedule cloop left
// disabled has to be fixed first — and starts it from its next firing after
// now; disabling one clears its next firing.
func (d *DB) SetScheduleEnabled(project, id string, enabled bool, ch ScheduleChange) (Schedule, error) {
	if err := checkScheduleProject(project); err != nil {
		return Schedule{}, err
	}
	if err := checkScheduleID(id); err != nil {
		return Schedule{}, err
	}
	now := ch.now()
	var (
		before, after Schedule
		wrote         bool
	)
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return Schedule{}, fmt.Errorf("statedb: switch schedule: %w", classifyDriverErr(err))
	}
	err = func() error {
		var err error
		if before, err = scheduleTx(tx, project, id, true); err != nil {
			return err
		}
		after = before
		if before.Enabled == enabled {
			return nil
		}
		wrote = true
		after.Enabled = enabled
		after.UpdatedAt, after.UpdatedBy = now, actorOrSystem(ch.Actor)
		after.NextRunAt = time.Time{}
		if enabled {
			spec := before.Spec
			spec.Enabled = true
			c, err := spec.Compile(ch.Limits)
			if err != nil {
				return err
			}
			after.Spec, after.Note = c.Spec, ""
			after.NextRunAt, _ = c.Next(now)
		}
		return writeScheduleTx(tx, after)
	}()
	if err != nil || !wrote {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil {
		return Schedule{}, err
	}
	if wrote {
		auditSchedule(d, auditaction.ActionScheduleUpdate, after, ch.Actor, []string{"enabled"})
	}
	return after, nil
}

// DeleteSchedule deletes the project's schedule id: it fires no more, and its
// row stays, marked deleted, so the tasks it created still say what made them.
func (d *DB) DeleteSchedule(project, id string, ch ScheduleChange) (Schedule, error) {
	if err := checkScheduleProject(project); err != nil {
		return Schedule{}, err
	}
	if err := checkScheduleID(id); err != nil {
		return Schedule{}, err
	}
	now := ch.now()
	var gone Schedule
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return Schedule{}, fmt.Errorf("statedb: delete schedule: %w", classifyDriverErr(err))
	}
	err = func() error {
		var err error
		if gone, err = scheduleTx(tx, project, id, true); err != nil {
			return err
		}
		gone.Enabled, gone.NextRunAt = false, time.Time{}
		gone.DeletedAt, gone.DeletedBy = now, actorOrSystem(ch.Actor)
		if _, err := tx.Exec(`UPDATE project_schedules SET enabled = 0, next_run_at = '', deleted_at = ?, deleted_by = ?
			WHERE id = ? AND project = ? AND deleted_at = ''`,
			formatScheduleTime(now), gone.DeletedBy, id, project); err != nil {
			return fmt.Errorf("statedb: delete schedule: %w", classifyDriverErr(err))
		}
		return tx.Commit()
	}()
	if err != nil {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil {
		return Schedule{}, err
	}
	auditSchedule(d, auditaction.ActionScheduleDelete, gone, ch.Actor, nil)
	return gone, nil
}

// writeScheduleTx writes s's definition, state and update stamp over its row,
// and commits.
func writeScheduleTx(tx *sql.Tx, s Schedule) error {
	tags, _ := json.Marshal(nonNil(s.Template.Tags))
	reqs, _ := json.Marshal(nonNilInts(s.Template.Requirements))
	res, err := tx.Exec(`UPDATE project_schedules SET name = ?, cron = ?, tz = ?, enabled = ?, task_title = ?,
		task_description = ?, task_priority = ?, task_tags = ?, task_requirements = ?, task_human_gate = ?,
		task_max_minutes = ?, overlap_policy = ?, missed_policy = ?, next_run_at = ?, note = ?, updated_at = ?,
		updated_by = ? WHERE id = ? AND project = ? AND deleted_at = ''`,
		s.Name, s.Cron, s.TZ, boolInt(s.Enabled), s.Template.Title, s.Template.Description, s.Template.Priority,
		string(tags), string(reqs), boolInt(s.Template.HumanGate), s.Template.MaxMinutes, string(s.Overlap),
		string(s.Missed), formatScheduleTime(s.NextRunAt), clipText(s.Note, maxScheduleNoteBytes),
		formatScheduleTime(s.UpdatedAt), s.UpdatedBy, s.ID, s.Project)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return fmt.Errorf("schedule %q: %w", s.Name, ErrScheduleNameTaken)
		}
		return fmt.Errorf("statedb: write schedule %s: %w", s.ID, classifyDriverErr(err))
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("schedule %s of %s: %w", s.ID, s.Project, ErrScheduleNotFound)
	}
	return tx.Commit()
}

// changedScheduleFields names the definition fields that differ.
func changedScheduleFields(a, b Schedule) []string {
	var out []string
	add := func(name string, differ bool) {
		if differ {
			out = append(out, name)
		}
	}
	add("name", a.Name != b.Name)
	add("cron", a.Cron != b.Cron)
	add("tz", a.TZ != b.TZ)
	add("enabled", a.Enabled != b.Enabled)
	add("title", a.Template.Title != b.Template.Title)
	add("description", a.Template.Description != b.Template.Description)
	add("priority", a.Template.Priority != b.Template.Priority)
	add("tags", !slices.Equal(a.Template.Tags, b.Template.Tags))
	add("requirements", !slices.Equal(a.Template.Requirements, b.Template.Requirements))
	add("human_gate", a.Template.HumanGate != b.Template.HumanGate)
	add("max_minutes", a.Template.MaxMinutes != b.Template.MaxMinutes)
	add("overlap", a.Overlap != b.Overlap)
	add("missed", a.Missed != b.Missed)
	return out
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func nonNilInts(v []int) []int {
	if v == nil {
		return []int{}
	}
	return v
}

// auditSchedule records a schedule's creation, change or deletion in the
// control plane's chain.
func auditSchedule(d *DB, action auditaction.Action, s Schedule, actor string, changed []string) {
	payload := map[string]any{
		"id": s.ID, "project": s.Project, "owner": s.Owner, "name": s.Name, "cron": s.Cron, "tz": s.TZ,
		"enabled": s.Enabled, "overlap": s.Overlap, "missed": s.Missed, "title": s.Template.Title,
		"priority": s.Template.Priority, "tags": nonNil(s.Template.Tags),
		"requirements": nonNilInts(s.Template.Requirements), "human_gate": s.Template.HumanGate,
		"max_minutes": s.Template.MaxMinutes, "next_run_at": formatScheduleTime(s.NextRunAt),
	}
	if changed != nil {
		payload["changed"] = changed
	}
	if s.LegacyTaskID > 0 {
		payload["legacy_task_id"] = s.LegacyTaskID
	}
	if s.Note != "" {
		payload["note"] = s.Note
	}
	emit(d, &AuditEvent{
		Actor: actorOrSystem(actor), EventType: string(action),
		EntityType: "schedule", EntityID: s.ID, Payload: MarshalAuditPayload(payload),
	})
}

// ── firing ─────────────────────────────────────────────────────────────────

// ScheduleInstances counts the tasks of schedule id in the project whose
// database d is that have not finished: what its overlap policy decides by.
// A human review gate is unfinished until it is approved.
func (d *DB) ScheduleInstances(id string) (schedule.Instances, error) {
	var inst schedule.Instances
	if !ValidScheduleID(id) {
		return inst, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT status, kind, approved FROM plan_tasks WHERE schedule_id = ? AND schedule_id <> ''`, id)
	if err != nil {
		return inst, fmt.Errorf("statedb: read schedule %s's tasks: %w", id, classifyDriverErr(err))
	}
	defer rows.Close()
	for rows.Next() {
		var (
			status, kind string
			approved     int
		)
		if err := rows.Scan(&status, &kind, &approved); err != nil {
			return inst, fmt.Errorf("statedb: read schedule %s's tasks: %w", id, classifyDriverErr(err))
		}
		t := pm.Task{Status: pm.TaskStatus(status), Kind: pm.TaskKind(kind), Approved: approved == 1}
		if unfinished, queued := instanceState(&t); unfinished {
			inst.Active++
			if queued {
				inst.Queued++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return inst, fmt.Errorf("statedb: read schedule %s's tasks: %w", id, classifyDriverErr(err))
	}
	return inst, nil
}

// instanceState says whether t has not finished, and whether it is still
// waiting to start.
func instanceState(t *pm.Task) (unfinished, queued bool) {
	if !t.IsWork() {
		closed := t.GateClosed()
		return closed, closed
	}
	switch t.Status {
	case pm.TaskDone, pm.TaskSkipped, pm.TaskFailed, pm.TaskTimedOut:
		return false, false
	case pm.TaskPending:
		return true, true
	}
	return true, false
}

// ClaimFiring claims the firing of the project's schedule id at slot — which
// must be the schedule's next firing as the caller read it, and not after now
// — and decides what it does, given the schedule's unfinished tasks (inst, as
// ScheduleInstances counts them in the project's database).
//
// The claim is a compare-and-swap of next_run_at from slot to the firing after
// now, in one transaction with the firing's ledger row, so of the processes
// racing to one firing exactly one claims it; the others get
// ErrFiringClaimed, as does a caller whose read is stale because the schedule
// was changed, disabled or deleted since. A claim that is to create a task is
// pending, with the template to create it from; finish it with
// MaterializeInstance and RecordInstance, or let CreateInstance do all three.
//
// A schedule whose stored definition no longer compiles — a zone the zone
// database stopped knowing — is disabled, with a note saying why, and the
// error says so too: it would otherwise be due, and refused, forever.
func (d *DB) ClaimFiring(project, id string, slot time.Time, inst schedule.Instances, opts ClaimOptions) (Firing, error) {
	if err := checkScheduleProject(project); err != nil {
		return Firing{}, err
	}
	if err := checkScheduleID(id); err != nil {
		return Firing{}, err
	}
	now := opts.now()
	slot = slot.UTC()
	if slot.IsZero() {
		return Firing{}, fmt.Errorf("schedule %s: %w: no firing given", id, ErrFiringClaimed)
	}
	if slot.After(now) {
		return Firing{}, fmt.Errorf("schedule %s's firing at %s: %w", id, formatScheduleTime(slot), ErrFiringNotDue)
	}
	slotText := formatScheduleTime(slot)
	claimedBy := clipText(strings.TrimSpace(opts.ClaimedBy), maxClaimedByBytes)
	var (
		f        Firing
		disabled error
		healed   Schedule
	)
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return Firing{}, fmt.Errorf("statedb: claim schedule %s's firing: %w", id, classifyDriverErr(err))
	}
	err = func() error {
		s, err := scheduleTx(tx, project, id, true)
		if err != nil {
			return err
		}
		if !s.Enabled || formatScheduleTime(s.NextRunAt) != slotText {
			return fmt.Errorf("schedule %s's firing at %s: %w", id, slotText, ErrFiringClaimed)
		}
		c, err := s.compileForFiring()
		if err != nil {
			disabled = fmt.Errorf("schedule %s cannot fire, and is disabled: %w", id, err)
			healed = s
			healed.Enabled, healed.NextRunAt = false, time.Time{}
			healed.Note = clipText("cloop disabled this schedule at "+formatScheduleTime(now)+
				" because it cannot fire: "+err.Error(), maxScheduleNoteBytes)
			if _, uerr := tx.Exec(`UPDATE project_schedules SET enabled = 0, next_run_at = '', note = ?
				WHERE id = ? AND project = ? AND next_run_at = ?`,
				healed.Note, id, project, slotText); uerr != nil {
				return fmt.Errorf("statedb: disable schedule %s: %w", id, classifyDriverErr(uerr))
			}
			return tx.Commit()
		}
		dec := c.Decide(slot, now, opts.Grace, inst)
		f = Firing{
			ScheduleID: id, FireAt: slot, Outcome: string(dec.Outcome), Late: dec.Late, Coalesced: dec.Coalesced,
			ClaimedAt: now, ClaimedBy: claimedBy, Project: project, ScheduleName: s.Name, TZ: s.TZ,
			NextRunAt: dec.Next,
		}
		tmpl := ""
		if dec.Outcome == schedule.OutcomeCreated {
			f.Outcome = FiringPending
			t := c.Spec.Template
			f.Template = &t
			b, err := json.Marshal(t)
			if err != nil {
				return fmt.Errorf("statedb: claim schedule %s's firing: %w", id, err)
			}
			tmpl = string(b)
		}
		// The compare-and-swap. Within this transaction nothing else can
		// have moved the row since it was read above; the condition is what
		// makes the claim correct on its own, whatever the reading did.
		res, err := tx.Exec(`UPDATE project_schedules SET next_run_at = ?
			WHERE id = ? AND project = ? AND next_run_at = ? AND enabled = 1 AND deleted_at = ''`,
			formatScheduleTime(dec.Next), id, project, slotText)
		if err != nil {
			return fmt.Errorf("statedb: claim schedule %s's firing: %w", id, classifyDriverErr(err))
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("schedule %s's firing at %s: %w", id, slotText, ErrFiringClaimed)
		}
		// The ledger's key is the second fence: a firing whose slot a
		// clock gone back made next again is not claimed twice.
		if _, err := tx.Exec(`INSERT INTO schedule_firings
			(schedule_id, fire_at, outcome, task_id, template, late, coalesced, claimed_at, claimed_by)
			VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?)`,
			id, slotText, f.Outcome, tmpl, boolInt(f.Late), f.Coalesced, formatScheduleTime(now), claimedBy); err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint failed") {
				return fmt.Errorf("schedule %s's firing at %s: %w", id, slotText, ErrFiringClaimed)
			}
			return fmt.Errorf("statedb: record schedule %s's firing: %w", id, classifyDriverErr(err))
		}
		// Bounded by its writer, keeping every pending claim.
		if _, err := tx.Exec(`DELETE FROM schedule_firings WHERE schedule_id = ? AND outcome <> ?
			AND fire_at < (SELECT fire_at FROM schedule_firings WHERE schedule_id = ?
				ORDER BY fire_at DESC LIMIT 1 OFFSET ?)`,
			id, FiringPending, id, scheduleFiringsKept-1); err != nil {
			return fmt.Errorf("statedb: trim schedule %s's firings: %w", id, classifyDriverErr(err))
		}
		return tx.Commit()
	}()
	if err != nil {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil {
		return Firing{}, err
	}
	if disabled != nil {
		auditSchedule(d, auditaction.ActionScheduleUpdate, healed, "cloop", []string{"enabled"})
		return Firing{}, disabled
	}
	return f, nil
}

// MaterializeInstance creates the task of firing f, a pending claim, in the
// project whose database d is — unless a task of that schedule and firing is
// already there, which it returns instead, with created false. It is the step
// that may run twice: by the process that claimed the firing, and by one
// finishing a claim that process left.
//
// The task takes the claimed template, with any requirement id the project no
// longer has left out; priority 0 puts it at the end of the queue as `cloop
// task add` does, and its id is one past the highest the project holds.
func (d *DB) MaterializeInstance(f Firing, actor string) (t *pm.Task, created bool, err error) {
	if f.Template == nil || !ValidScheduleID(f.ScheduleID) || f.FireAt.IsZero() {
		return nil, false, fmt.Errorf("statedb: the firing to create a task for carries no template, schedule or time")
	}
	fireAt := f.FireAt.UTC()
	fireText := timeText(&fireAt)
	var dropped []string
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return nil, false, fmt.Errorf("statedb: create schedule %s's task: %w", f.ScheduleID, classifyDriverErr(err))
	}
	err = func() error {
		var existing int
		switch err := tx.QueryRow(`SELECT id FROM plan_tasks WHERE schedule_id = ? AND schedule_id <> '' AND fire_at = ?
			ORDER BY id LIMIT 1`, f.ScheduleID, fireText).Scan(&existing); {
		case err == nil:
			rows, err := tx.Query(taskSelect+` WHERE id = ?`, existing)
			if err != nil {
				return fmt.Errorf("statedb: read schedule %s's task %d: %w", f.ScheduleID, existing, classifyDriverErr(err))
			}
			defer rows.Close()
			if !rows.Next() {
				return fmt.Errorf("statedb: read schedule %s's task %d: %w", f.ScheduleID, existing, ErrTaskNotFound)
			}
			if t, err = newTaskScanner().scan(rows); err != nil {
				return fmt.Errorf("statedb: read schedule %s's task %d: %w", f.ScheduleID, existing, classifyDriverErr(err))
			}
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("statedb: look for schedule %s's task: %w", f.ScheduleID, classifyDriverErr(err))
		}
		var maxID, maxPriority int
		if err := tx.QueryRow(`SELECT COALESCE(MAX(id), 0), COALESCE(MAX(priority), 0) FROM plan_tasks`).
			Scan(&maxID, &maxPriority); err != nil {
			return fmt.Errorf("statedb: number schedule %s's task: %w", f.ScheduleID, classifyDriverErr(err))
		}
		reqs, err := existingRequirementsTx(tx, f.Template.Requirements)
		if err != nil {
			return err
		}
		t = &pm.Task{
			ID: maxID + 1, Title: f.Template.Title, Description: f.Template.Description,
			Priority: f.Template.Priority, Status: pm.TaskPending, Tags: slices.Clone(f.Template.Tags),
			Requirements: reqs, MaxMinutes: f.Template.MaxMinutes, ScheduleID: f.ScheduleID, FireAt: &fireAt,
		}
		if t.Priority <= 0 {
			t.Priority = maxPriority + 1
		}
		if f.Template.HumanGate {
			t.Kind = pm.KindHumanGate
		}
		pm.AddAnnotation(t, "schedule", instanceNote(f))
		// A new id may be one a deleted task had: what it left behind is not
		// this task's (DeleteTask's reasoning). Its audit fingerprint is
		// written over below.
		if err := forgetTaskRunTx(tx, t.ID); err != nil {
			return err
		}
		if dropped, err = deleteTaskAttachmentsTx(tx, t.ID); err != nil {
			return err
		}
		if err := upsertTaskTx(tx, t); err != nil {
			return fmt.Errorf("statedb: create schedule %s's task: %w", f.ScheduleID, classifyDriverErr(err))
		}
		if err := recordTaskFingerprintTx(tx, t.ID, MarshalAuditPayload(t)); err != nil {
			return err
		}
		created = true
		return tx.Commit()
	}()
	if err != nil || !created {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	if created {
		d.removeAttachmentFiles(dropped, []int{t.ID})
		auditTaskUpsert(d, t, actorOrSystem(actor))
	}
	return t, created, nil
}

// instanceNote is the annotation a firing's task opens with.
func instanceNote(f Firing) string {
	when := f.FireAt.UTC().Format("2006-01-02 15:04 MST")
	if loc, err := schedule.LoadZone(f.TZ); err == nil {
		when = f.FireAt.In(loc).Format("2006-01-02 15:04 MST")
	}
	note := fmt.Sprintf("Created by schedule %q (%s) for its firing at %s.", f.ScheduleName, f.ScheduleID, when)
	switch {
	case f.Late && f.Coalesced > 0:
		note += fmt.Sprintf(" The firing was claimed late, and stands for %d more that came due meanwhile.", f.Coalesced)
	case f.Late:
		note += " The firing was claimed late."
	case f.Coalesced > 0:
		note += fmt.Sprintf(" It stands for %d more firings that came due before it was claimed.", f.Coalesced)
	}
	return note
}

// existingRequirementsTx keeps the ids among ids that name a requirement.
func existingRequirementsTx(tx *sql.Tx, ids []int) ([]int, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	have, err := distinctInts(tx, `SELECT id FROM requirements`)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, id := range ids {
		if have[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

// RecordInstance records in the control plane that the pending firing of the
// project's schedule id at fireAt created task taskID, and reports whether
// this call recorded it: false when another process already had. The
// schedule's last firing moves only forward.
func (d *DB) RecordInstance(project, id string, fireAt time.Time, taskID int, actor string) (bool, error) {
	if err := checkScheduleProject(project); err != nil {
		return false, err
	}
	if err := checkScheduleID(id); err != nil {
		return false, err
	}
	fireText := formatScheduleTime(fireAt)
	var (
		recorded bool
		s        Schedule
	)
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return false, fmt.Errorf("statedb: record schedule %s's task: %w", id, classifyDriverErr(err))
	}
	err = func() error {
		var err error
		if s, err = scheduleTx(tx, project, id, false); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE schedule_firings SET outcome = ?, task_id = ?, template = ''
			WHERE schedule_id = ? AND fire_at = ? AND outcome = ?`,
			string(schedule.OutcomeCreated), taskID, id, fireText, FiringPending)
		if err != nil {
			return fmt.Errorf("statedb: record schedule %s's task: %w", id, classifyDriverErr(err))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		recorded = true
		if _, err := tx.Exec(`UPDATE project_schedules SET last_fired_at = ?, last_instance_task_id = ?
			WHERE id = ? AND project = ? AND last_fired_at <= ?`,
			fireText, taskID, id, project, fireText); err != nil {
			return fmt.Errorf("statedb: record schedule %s's task: %w", id, classifyDriverErr(err))
		}
		return tx.Commit()
	}()
	if err != nil || !recorded {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil {
		return false, err
	}
	if recorded {
		emit(d, &AuditEvent{
			Actor: actorOrSystem(actor), EventType: string(auditaction.ActionScheduleFire),
			EntityType: "schedule", EntityID: id,
			Payload: MarshalAuditPayload(map[string]any{
				"id": id, "project": project, "name": s.Name, "owner": s.Owner, "fire_at": fireText, "task_id": taskID,
			}),
		})
	}
	return recorded, nil
}

// PendingFirings returns the project's claims that were to create a task and
// are not recorded as having done so, claimed at or before before.
func (d *DB) PendingFirings(project string, before time.Time) ([]Firing, error) {
	if err := checkScheduleProject(project); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := queryFirings(d.conn, `WHERE outcome = ? AND claimed_at <= ?
		AND schedule_id IN (SELECT id FROM project_schedules WHERE project = ?) ORDER BY fire_at`,
		FiringPending, formatScheduleTime(before), project)
	if err != nil {
		return nil, err
	}
	names := map[string]Schedule{}
	for i := range rows {
		s, ok := names[rows[i].ScheduleID]
		if !ok {
			if s, err = scheduleTx(d.conn, project, rows[i].ScheduleID, false); err != nil {
				return nil, err
			}
			names[s.ID] = s
		}
		rows[i].Project, rows[i].ScheduleName, rows[i].TZ = project, s.Name, s.TZ
	}
	return rows, nil
}

// CreateInstance fires the project's schedule id at slot: it claims the
// firing in the control plane cp, creates its task in the project's database
// pdb if the claim decided to, and records it — the three steps the file
// comment describes. Of the processes racing to one firing, one gets a Firing
// back and the others ErrFiringClaimed, and the firing creates one task
// whoever finishes it.
//
// An error after the claim — the project's database could not be written —
// leaves the claim pending, returned with the error; RecoverInstances finishes
// it later.
func CreateInstance(cp, pdb *DB, project, id string, slot time.Time, opts ClaimOptions) (Firing, error) {
	if cp == nil || pdb == nil {
		return Firing{}, errors.New("statedb: firing a schedule needs the control plane and the project's database")
	}
	inst, err := pdb.ScheduleInstances(id)
	if err != nil {
		return Firing{}, err
	}
	f, err := cp.ClaimFiring(project, id, slot, inst, opts)
	if err != nil || f.Outcome != FiringPending {
		return f, err
	}
	return finishFiring(cp, pdb, f, opts.actor())
}

// finishFiring runs a pending claim's last two steps.
func finishFiring(cp, pdb *DB, f Firing, actor string) (Firing, error) {
	t, _, err := pdb.MaterializeInstance(f, actor)
	if err != nil {
		return f, fmt.Errorf("statedb: schedule %s claimed its firing at %s but could not create its task, "+
			"which a later recovery will: %w", f.ScheduleID, formatScheduleTime(f.FireAt), err)
	}
	f.TaskID, f.Task = t.ID, t
	if _, err := cp.RecordInstance(f.Project, f.ScheduleID, f.FireAt, t.ID, actor); err != nil {
		return f, fmt.Errorf("statedb: schedule %s's firing at %s created task %d but could not record it: %w",
			f.ScheduleID, formatScheduleTime(f.FireAt), t.ID, err)
	}
	f.Outcome, f.Template = string(schedule.OutcomeCreated), nil
	return f, nil
}

// RecoverOptions are a recovery's.
type RecoverOptions struct {
	// Now is the time of the recovery; zero means the clock.
	Now time.Time
	// After is how old a pending claim must be; zero means
	// DefaultRecoverAfter.
	After time.Duration
	// Actor is whom the audit rows name; empty is "scheduler".
	Actor string
}

// RecoverInstances finishes the project's pending claims older than
// opts.After: each one's task is created in pdb unless it already is, and the
// claim recorded. It returns the firings it finished.
func RecoverInstances(cp, pdb *DB, project string, opts RecoverOptions) ([]Firing, error) {
	if cp == nil || pdb == nil {
		return nil, errors.New("statedb: recovering firings needs the control plane and the project's database")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	after := opts.After
	if after <= 0 {
		after = DefaultRecoverAfter
	}
	pending, err := cp.PendingFirings(project, now.Add(-after))
	if err != nil {
		return nil, err
	}
	actor := ClaimOptions{Actor: opts.Actor}.actor()
	var (
		out  []Firing
		errs []error
	)
	for _, f := range pending {
		if f.Template == nil {
			errs = append(errs, fmt.Errorf("statedb: schedule %s's pending firing at %s carries no template",
				f.ScheduleID, formatScheduleTime(f.FireAt)))
			continue
		}
		done, err := finishFiring(cp, pdb, f, actor)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, done)
	}
	return out, errors.Join(errs...)
}
