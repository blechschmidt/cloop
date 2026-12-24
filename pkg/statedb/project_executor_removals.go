// Where a project's work was when the hub stopped knowing.
//
// DeleteExecutor and DeleteVirtualExecutor drop every project_executors row
// that pointed at the executor they remove, so that no project is left
// pinned to an executor this hub no longer has. For a project bound to a
// device that cascade also erases the only record of where the project's
// work *is*: a device keeps the working copy under its own work root and
// sends the hub none of it, so a project whose binding is gone reads as
// unbound — which every later reader resolves to the default executor and
// the hub's own, usually empty, directory for the project.
//
// The rows here are that record, kept after the binding goes. They bind
// nothing: no run and no move resolves an executor through them. They exist
// so that a reader which finds nothing where a project's work should be can
// say where it was instead of treating an empty directory as the truth. The
// move preflight does exactly that (pkg/projectmove).

package statedb

import (
	"database/sql"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
)

// ProjectExecutorRemoval records a project whose executor binding was dropped
// because the executor itself was removed from the hub.
type ProjectExecutorRemoval struct {
	ProjectPath string `json:"project_path"`
	// ExecutorID, ExecutorName and ExecutorKind are the removed executor as
	// it was recorded; the name and kind are "" when the row was already
	// gone by the time the binding was read.
	ExecutorID   string `json:"executor_id"`
	ExecutorName string `json:"executor_name,omitempty"`
	ExecutorKind string `json:"executor_kind,omitempty"`
	// WorkDir is where the project's working copy was on the device, as far
	// as the hub could tell: the device's reported work root joined with the
	// directory name a device gives this project. "" when the device never
	// reported a root, or when the executor kept no working copy of its own.
	WorkDir string `json:"work_dir,omitempty"`
	// BoundAt is when the project was bound to the executor, RemovedAt when
	// the executor — and with it the binding — was removed.
	BoundAt   time.Time `json:"bound_at,omitempty"`
	RemovedAt time.Time `json:"removed_at,omitempty"`
}

// keepsWorkingCopy reports whether an executor of this kind keeps a working
// copy of the project the hub never sees. The hub's own filesystem is not
// one: a localprocess or container executor works in the project's directory
// on the hub, which is still there after the executor is gone.
func keepsWorkingCopy(kind string) bool {
	switch strings.TrimSpace(kind) {
	case executor.KindRemoteAgent, executor.KindVirtual:
		return true
	default:
		return false
	}
}

// recordProjectExecutorRemovals writes one row per project bound to
// executorID. It must run inside the transaction that deletes the bindings
// and before the DELETE: it reads the bindings it is recording.
//
// A project bound to an executor that kept no working copy of its own — the
// host, a container on the host — is not recorded: its work is in the hub's
// own directory for the project, where it stays.
func recordProjectExecutorRemovals(tx *sql.Tx, executorID string, at time.Time) error {
	executorID = strings.TrimSpace(executorID)
	if executorID == "" {
		return nil
	}
	var (
		name, kind, root string
	)
	err := tx.QueryRow(`SELECT name, kind, agent_workdir_root FROM executors WHERE id = ?`, executorID).
		Scan(&name, &kind, &root)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("statedb: read executor %q before removing its bindings: %w", executorID, classifyDriverErr(err))
	}
	if !keepsWorkingCopy(kind) {
		return nil
	}

	rows, err := tx.Query(`SELECT project_path, bound_at FROM project_executors WHERE executor_id = ?`, executorID)
	if err != nil {
		return fmt.Errorf("statedb: read %q's project bindings: %w", executorID, classifyDriverErr(err))
	}
	type binding struct{ path, boundAt string }
	var found []binding
	for rows.Next() {
		var b binding
		if err := rows.Scan(&b.path, &b.boundAt); err != nil {
			rows.Close()
			return fmt.Errorf("statedb: scan %q's project bindings: %w", executorID, err)
		}
		found = append(found, b)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("statedb: read %q's project bindings: %w", executorID, classifyDriverErr(err))
	}
	rows.Close()

	stamp := at.UTC().Format(time.RFC3339Nano)
	for _, b := range found {
		workDir := ""
		if r := strings.TrimSpace(root); r != "" {
			workDir = path.Join(r, executor.DeviceWorkDir(b.path))
		}
		if _, err := tx.Exec(
			`INSERT INTO project_executor_removals(
			     project_path, executor_id, executor_name, executor_kind, work_dir, bound_at, removed_at)
			 VALUES(?,?,?,?,?,?,?)
			 ON CONFLICT(project_path) DO UPDATE SET
			   executor_id   = excluded.executor_id,
			   executor_name = excluded.executor_name,
			   executor_kind = excluded.executor_kind,
			   work_dir      = excluded.work_dir,
			   bound_at      = excluded.bound_at,
			   removed_at    = excluded.removed_at`,
			b.path, executorID, name, kind, workDir, b.boundAt, stamp,
		); err != nil {
			return fmt.Errorf("statedb: record %q's removal from %q: %w", b.path, executorID, classifyDriverErr(err))
		}
	}
	return nil
}

const projectExecutorRemovalColumns = `project_path, executor_id, executor_name, executor_kind, work_dir, bound_at, removed_at`

func scanProjectExecutorRemoval(s interface{ Scan(...any) error }) (ProjectExecutorRemoval, error) {
	var (
		rec                ProjectExecutorRemoval
		boundAt, removedAt string
	)
	if err := s.Scan(&rec.ProjectPath, &rec.ExecutorID, &rec.ExecutorName, &rec.ExecutorKind,
		&rec.WorkDir, &boundAt, &removedAt); err != nil {
		return ProjectExecutorRemoval{}, err
	}
	rec.BoundAt = parseOptionalTime(boundAt)
	rec.RemovedAt = parseOptionalTime(removedAt)
	return rec, nil
}

// ProjectExecutorRemoval returns the record of the executor projectPath was
// bound to when that executor was removed from the hub. The boolean is false
// when there is none, which means the project never lost a binding this way —
// distinct from an error, which means the lookup failed and must not be read
// as "nothing was lost".
func (d *DB) ProjectExecutorRemoval(projectPath string) (ProjectExecutorRemoval, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	row := d.conn.QueryRow(
		`SELECT `+projectExecutorRemovalColumns+` FROM project_executor_removals WHERE project_path = ?`,
		projectPath)
	rec, err := scanProjectExecutorRemoval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ProjectExecutorRemoval{}, false, nil
	}
	if err != nil {
		return ProjectExecutorRemoval{}, false, fmt.Errorf(
			"statedb: executor removal for %q: %w", projectPath, classifyDriverErr(err))
	}
	return rec, true, nil
}

// ListProjectExecutorRemovals returns every record, ordered by project path.
func (d *DB) ListProjectExecutorRemovals() ([]ProjectExecutorRemoval, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(
		`SELECT ` + projectExecutorRemovalColumns + ` FROM project_executor_removals ORDER BY project_path ASC`)
	if err != nil {
		return nil, fmt.Errorf("statedb: list executor removals: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []ProjectExecutorRemoval
	for rows.Next() {
		rec, err := scanProjectExecutorRemoval(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan executor removal: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list executor removals: %w", classifyDriverErr(err))
	}
	return out, nil
}

// ProjectExecutorRemovalsOf returns the records written when executorID was
// removed, ordered by project path: the projects that lost their binding to
// it, and where their work was left.
func (d *DB) ProjectExecutorRemovalsOf(executorID string) ([]ProjectExecutorRemoval, error) {
	all, err := d.ListProjectExecutorRemovals()
	if err != nil {
		return nil, err
	}
	executorID = strings.TrimSpace(executorID)
	var out []ProjectExecutorRemoval
	for _, rec := range all {
		if rec.ExecutorID == executorID {
			out = append(out, rec)
		}
	}
	return out, nil
}
