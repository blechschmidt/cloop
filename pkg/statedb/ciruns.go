// ciruns.go stores the runs CI/CD pipelines start in the cloop sandboxes
// their rule names (Task 20548): the ci_runs rows of the hub's control plane,
// and the task such a run adds to its project's database.
//
// See migrations/0120_ci_runs.sql for what each column means.
package statedb

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/pm"
)

// ErrCIRunNotFound is a run id no row has.
var ErrCIRunNotFound = errors.New("statedb: no such CI pipeline run")

// ErrCIRunsSpent is a session that has started as many runs as it may.
var ErrCIRunsSpent = errors.New("statedb: the CI session has started all the runs it may")

// CIRunRow is one run a CI/CD pipeline started.
type CIRunRow struct {
	ID         string    `json:"id"`
	SessionID  string    `json:"session_id"`
	RuleID     string    `json:"rule_id"`
	RuleName   string    `json:"rule_name,omitempty"`
	Project    string    `json:"project"`
	TaskID     int       `json:"task_id"`
	Pipeline   string    `json:"pipeline,omitempty"`
	Repository string    `json:"repository,omitempty"`
	RunURL     string    `json:"run_url,omitempty"`
	ExecutorID string    `json:"executor_id,omitempty"`
	Decision   string    `json:"decision,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	DecidedAt  time.Time `json:"decided_at,omitzero"`
}

const ciRunColumns = `id, session_id, rule_id, rule_name, project, task_id, pipeline, repository,
	run_url, executor_id, decision, reason, created_at, decided_at`

// ReserveCIRun records a run a pipeline is starting, before its task exists:
// counted against the session in the transaction that writes it, so
// concurrent requests of one session never start more than limit runs (0: no
// limit). The id is new: a row is never written over. SetCIRunTask names the
// task once it exists.
func (d *DB) ReserveCIRun(row CIRunRow, limit int) error {
	if strings.TrimSpace(row.ID) == "" || strings.TrimSpace(row.SessionID) == "" ||
		strings.TrimSpace(row.RuleID) == "" || strings.TrimSpace(row.Project) == "" {
		return errors.New("statedb: a CI pipeline run needs an id, a session, a rule and a project")
	}
	if row.CreatedAt.IsZero() {
		row.CreatedAt = time.Now().UTC()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.conn.Begin()
	if err != nil {
		return fmt.Errorf("statedb: record CI pipeline run %s: %w", row.ID, classifyDriverErr(err))
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if limit > 0 {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM ci_runs WHERE session_id = ?`, row.SessionID).Scan(&n); err != nil {
			return fmt.Errorf("statedb: count CI pipeline runs: %w", classifyDriverErr(err))
		}
		if n >= limit {
			return fmt.Errorf("%w (%d)", ErrCIRunsSpent, limit)
		}
	}
	if _, err := tx.Exec(`INSERT INTO ci_runs (`+ciRunColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		row.ID, row.SessionID, row.RuleID, row.RuleName, row.Project, row.TaskID, row.Pipeline, row.Repository,
		row.RunURL, row.ExecutorID, row.Decision, row.Reason, formatTimeRFC(row.CreatedAt),
		formatTimeRFC(row.DecidedAt)); err != nil {
		return fmt.Errorf("statedb: record CI pipeline run %s: %w", row.ID, classifyDriverErr(err))
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("statedb: record CI pipeline run %s: %w", row.ID, classifyDriverErr(err))
	}
	return nil
}

// SetCIRunTask names the task run id added to its project.
func (d *DB) SetCIRunTask(id string, taskID int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(`UPDATE ci_runs SET task_id = ? WHERE id = ?`, taskID, id)
	if err != nil {
		return fmt.Errorf("statedb: name the task of CI pipeline run %s: %w", id, classifyDriverErr(err))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrCIRunNotFound, id)
	}
	return nil
}

// DecideCIRun records what became of run id: the executor it was decided for,
// the decision and why.
func (d *DB) DecideCIRun(id, executorID, decision, reason string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(`UPDATE ci_runs SET executor_id = ?, decision = ?, reason = ?, decided_at = ?
		WHERE id = ?`, executorID, decision, clipText(reason, 2000), formatTimeRFC(time.Now().UTC()), id)
	if err != nil {
		return fmt.Errorf("statedb: decide CI pipeline run %s: %w", id, classifyDriverErr(err))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrCIRunNotFound, id)
	}
	return nil
}

// GetCIRun reads run id.
func (d *DB) GetCIRun(id string) (CIRunRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+ciRunColumns+` FROM ci_runs WHERE id = ?`, id)
	if err != nil {
		return CIRunRow{}, fmt.Errorf("statedb: read CI pipeline run %s: %w", id, classifyDriverErr(err))
	}
	out, err := scanCIRuns(rows)
	if err != nil {
		return CIRunRow{}, err
	}
	if len(out) == 0 {
		return CIRunRow{}, fmt.Errorf("%w: %s", ErrCIRunNotFound, id)
	}
	return out[0], nil
}

// ListCIRuns returns the newest limit runs, newest first.
func (d *DB) ListCIRuns(limit int) ([]CIRunRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+ciRunColumns+` FROM ci_runs ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("statedb: list CI pipeline runs: %w", classifyDriverErr(err))
	}
	return scanCIRuns(rows)
}

// WaitingCIRuns returns the runs of project whose task waits for a run that
// a later event starts — it joined a run already going, or a review gate held
// it — oldest first.
func (d *DB) WaitingCIRuns(project string) ([]CIRunRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+ciRunColumns+` FROM ci_runs WHERE project = ?
		AND decision IN ('joined', 'held') AND task_id > 0 ORDER BY created_at ASC, id ASC`, project)
	if err != nil {
		return nil, fmt.Errorf("statedb: joined CI pipeline runs of %s: %w", project, classifyDriverErr(err))
	}
	return scanCIRuns(rows)
}

// PruneCIRuns deletes runs created before olderThan, except the newest keep:
// a run younger than the longest session lifetime is never pruned, so a
// session's count of its runs, and a pipeline still reading one back, are
// never cut short.
func (d *DB) PruneCIRuns(olderThan time.Time, keep int) (int, error) {
	if keep < 0 {
		keep = 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(`DELETE FROM ci_runs WHERE created_at < ? AND id NOT IN (
		SELECT id FROM ci_runs ORDER BY created_at DESC, id DESC LIMIT ?)`, formatTimeRFC(olderThan.UTC()), keep)
	if err != nil {
		return 0, fmt.Errorf("statedb: prune CI pipeline runs: %w", classifyDriverErr(err))
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func scanCIRuns(rows *sql.Rows) ([]CIRunRow, error) {
	defer rows.Close()
	var out []CIRunRow
	for rows.Next() {
		var (
			r                CIRunRow
			created, decided string
		)
		if err := rows.Scan(&r.ID, &r.SessionID, &r.RuleID, &r.RuleName, &r.Project, &r.TaskID, &r.Pipeline,
			&r.Repository, &r.RunURL, &r.ExecutorID, &r.Decision, &r.Reason, &created, &decided); err != nil {
			return nil, fmt.Errorf("statedb: scan CI pipeline run: %w", classifyDriverErr(err))
		}
		r.CreatedAt, r.DecidedAt = parseOptionalTime(created), parseOptionalTime(decided)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: read CI pipeline runs: %w", classifyDriverErr(err))
	}
	return out, nil
}

// PipelineTask is the task a CI/CD pipeline hands its project (Task 20548).
type PipelineTask struct {
	// RunID is the ci_runs row the task belongs to: its annotation names it,
	// so a task id a deleted pipeline task left and a person's task took is
	// never read back as the pipeline's (IsPipelineTaskOf).
	RunID       string
	Title       string
	Description string
	// Pipeline describes who sent it — repository@ref (workflow) — and RunURL
	// the Actions run, linked from the task.
	Pipeline string
	RunURL   string
	// Rule is the name of the rule that admitted the pipeline.
	Rule string
}

// Bounds on what a pipeline may put in a task.
const (
	MaxPipelineTaskTitle       = 200
	MaxPipelineTaskDescription = 32 << 10
)

// AddPipelineTask adds a pipeline's task to this project's plan, numbered in
// the transaction that writes it so two added at once never share an id. It
// carries the tag "ci", a link to the pipeline's run and an annotation saying
// which pipeline sent it; a pipeline sets nothing else about it — no
// dependency, priority above the plan's, gate, schedule or recurrence.
func (d *DB) AddPipelineTask(spec PipelineTask, actor string) (*pm.Task, error) {
	title := strings.TrimSpace(spec.Title)
	if title == "" {
		return nil, errors.New("statedb: a pipeline's task needs a title")
	}
	var (
		t       *pm.Task
		dropped []string
	)
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return nil, fmt.Errorf("statedb: add a pipeline's task: %w", classifyDriverErr(err))
	}
	err = func() error {
		var maxID, maxPriority int
		if err := tx.QueryRow(`SELECT COALESCE(MAX(id), 0), COALESCE(MAX(priority), 0) FROM plan_tasks`).
			Scan(&maxID, &maxPriority); err != nil {
			return fmt.Errorf("statedb: number a pipeline's task: %w", classifyDriverErr(err))
		}
		t = &pm.Task{
			ID: maxID + 1, Title: clipText(title, MaxPipelineTaskTitle),
			Description: clipText(spec.Description, MaxPipelineTaskDescription),
			Priority:    maxPriority + 1, Status: pm.TaskPending, Tags: []string{"ci"},
		}
		if u := strings.TrimSpace(spec.RunURL); u != "" {
			t.Links = []pm.Link{{URL: u, Label: clipText("CI run: "+spec.Pipeline, 200), Kind: pm.LinkKindArtifact}}
		}
		note := fmt.Sprintf("Added by the CI/CD pipeline %s, which rule %q admits.", spec.Pipeline, spec.Rule)
		if u := strings.TrimSpace(spec.RunURL); u != "" {
			note += " Run: " + u
		}
		pm.AddAnnotation(t, pipelineTaskAuthor, clipText(note, 900)+" "+pipelineTaskMark(spec.RunID))
		// A new id may be one a deleted task had: what it left behind is not
		// this task's (DeleteTask's reasoning).
		if err := forgetTaskRunTx(tx, t.ID); err != nil {
			return err
		}
		gone, err := deleteTaskAttachmentsTx(tx, t.ID)
		if err != nil {
			return err
		}
		dropped = gone
		if err := upsertTaskTx(tx, t); err != nil {
			return fmt.Errorf("statedb: add a pipeline's task: %w", classifyDriverErr(err))
		}
		if err := recordTaskFingerprintTx(tx, t.ID, MarshalAuditPayload(t)); err != nil {
			return err
		}
		return tx.Commit()
	}()
	if err != nil {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	d.removeAttachmentFiles(dropped, []int{t.ID})
	auditTaskUpsert(d, t, actorOrSystem(actor))
	return t, nil
}

// pipelineTaskAuthor writes a pipeline task's annotation.
const pipelineTaskAuthor = "ci"

// pipelineTaskMark is how a pipeline task's annotation names its run.
func pipelineTaskMark(runID string) string { return "[ci run " + strings.TrimSpace(runID) + "]" }

// IsPipelineTaskOf reports whether t is the task CI pipeline run runID added:
// tagged ci, and annotated by the pipeline with the run's id.
func IsPipelineTaskOf(t *pm.Task, runID string) bool {
	if t == nil || strings.TrimSpace(runID) == "" {
		return false
	}
	tagged := false
	for _, tag := range t.Tags {
		if tag == "ci" {
			tagged = true
		}
	}
	if !tagged {
		return false
	}
	mark := pipelineTaskMark(runID)
	for _, a := range t.Annotations {
		if a.Author == pipelineTaskAuthor && strings.Contains(a.Text, mark) {
			return true
		}
	}
	return false
}

// SkipPendingPipelineTask marks task id skipped, with why as its result, if it
// is still pending and is run runID's: a pipeline's task whose run was
// refused, which must not run later in a run somebody else starts. It reports
// whether it did.
func (d *DB) SkipPendingPipelineTask(id int, runID, why string) (bool, error) {
	var t *pm.Task
	d.mu.Lock()
	tx, err := d.conn.Begin()
	if err != nil {
		d.mu.Unlock()
		return false, fmt.Errorf("statedb: set a pipeline's task aside: %w", classifyDriverErr(err))
	}
	skipped, err := func() (bool, error) {
		rows, err := tx.Query(taskSelect+` WHERE id = ?`, id)
		if err != nil {
			return false, fmt.Errorf("statedb: read task %d: %w", id, classifyDriverErr(err))
		}
		if !rows.Next() {
			_ = rows.Close()
			return false, nil
		}
		t, err = newTaskScanner().scan(rows)
		_ = rows.Close()
		if err != nil {
			return false, fmt.Errorf("statedb: read task %d: %w", id, classifyDriverErr(err))
		}
		if t.Status != pm.TaskPending || !IsPipelineTaskOf(t, runID) {
			return false, nil
		}
		t.Status = pm.TaskSkipped
		t.Result = clipText(why, 2000)
		if err := upsertTaskTx(tx, t); err != nil {
			return false, fmt.Errorf("statedb: set task %d aside: %w", id, classifyDriverErr(err))
		}
		if err := recordTaskFingerprintTx(tx, t.ID, MarshalAuditPayload(t)); err != nil {
			return false, err
		}
		return true, tx.Commit()
	}()
	if err != nil || !skipped {
		_ = tx.Rollback()
	}
	d.mu.Unlock()
	if err != nil || !skipped {
		return false, err
	}
	auditTaskUpsert(d, t, "ci")
	return true, nil
}
