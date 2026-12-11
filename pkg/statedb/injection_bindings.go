package statedb

// Injection bindings of proxy-only credentials (Task 20537, migration 0115).
//
// A row says the hub's egress proxy may present one egress_credential secret
// to the destinations it lists, for one project's runs. This file owns the
// SQL; pkg/secretbroker owns what a binding may name and who may write one,
// and pkg/secretstore joins the two.
//
// Rows are inserted and ended, never replaced or deleted: what was presented
// where, and until when, is history.

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// InjectionBindingRow is one row of secret_injection_bindings. Times are
// RFC 3339 UTC strings, empty when unset, as everywhere in this schema.
type InjectionBindingRow struct {
	ID        string
	SecretID  string
	ProjectID string
	// Destinations is the JSON array the broker wrote.
	Destinations  string
	Owner         string
	CreatedAt     string
	CreatedBy     string
	UnboundAt     string
	UnboundBy     string
	UnboundCause  string
	UnboundReason string
	SuspendedAt   string
	SuspendedBy   string
}

const injectionBindingColumns = `id, secret_id, project_id, destinations, owner, created_at, created_by,
	unbound_at, unbound_by, unbound_cause, unbound_reason, suspended_at, suspended_by`

// PutInjectionBinding inserts a binding, after check has seen the standing
// bindings of its project — read in the same transaction, which takes the
// write lock at BEGIN (see connpolicy.go), so a second hub process inserting a
// binding for the same project waits for this one and then sees it. An error
// from check is returned as it is and nothing is written; a nil check checks
// nothing.
//
// An id already present is an error — a binding is never rewritten — and so is
// a secret that does not exist, checked in the same statement so a binding
// racing its secret's deletion cannot outlive it.
func (d *DB) PutInjectionBinding(row InjectionBindingRow, check func(standing []InjectionBindingRow) error) error {
	row.ID = strings.TrimSpace(row.ID)
	row.SecretID = strings.TrimSpace(row.SecretID)
	row.ProjectID = strings.TrimSpace(row.ProjectID)
	if row.ID == "" || row.SecretID == "" || row.ProjectID == "" {
		return fmt.Errorf("statedb: an injection binding needs an id, a secret id and a project")
	}
	if strings.TrimSpace(row.Destinations) == "" {
		row.Destinations = "[]"
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	tx, err := d.conn.Begin()
	if err != nil {
		return fmt.Errorf("statedb: put injection binding %s: begin: %w", row.ID, classifyDriverErr(err))
	}
	defer tx.Rollback() //nolint:errcheck

	if check != nil {
		standing, err := queryInjectionBindings(tx,
			`SELECT `+injectionBindingColumns+` FROM secret_injection_bindings
			  WHERE project_id = ? AND unbound_at = '' ORDER BY created_at, id`, row.ProjectID)
		if err != nil {
			return err
		}
		if err := check(standing); err != nil {
			return err
		}
	}
	res, err := tx.Exec(
		`INSERT INTO secret_injection_bindings(`+injectionBindingColumns+`)
		 SELECT ?, ?, ?, ?, ?, ?, ?, '', '', '', '', '', ''
		  WHERE EXISTS (SELECT 1 FROM broker_secrets WHERE id = ?)`,
		row.ID, row.SecretID, row.ProjectID, row.Destinations, row.Owner, row.CreatedAt, row.CreatedBy,
		row.SecretID)
	if err != nil {
		return fmt.Errorf("statedb: put injection binding %s: %w", row.ID, classifyDriverErr(err))
	}
	if n, aerr := res.RowsAffected(); aerr == nil && n == 0 {
		return fmt.Errorf("%w: broker secret %q", ErrBrokerSecretNotFound, row.SecretID)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("statedb: put injection binding %s: commit: %w", row.ID, classifyDriverErr(err))
	}
	return nil
}

// ListStandingInjectionBindings returns one project's bindings that have not
// ended, by the project index: what the egress proxy reads per request.
func (d *DB) ListStandingInjectionBindings(projectID string) ([]InjectionBindingRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return queryInjectionBindings(d.conn,
		`SELECT `+injectionBindingColumns+` FROM secret_injection_bindings
		  WHERE project_id = ? AND unbound_at = '' ORDER BY created_at, id`, strings.TrimSpace(projectID))
}

func queryInjectionBindings(q queryer, query string, args ...any) ([]InjectionBindingRow, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list injection bindings: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []InjectionBindingRow
	for rows.Next() {
		row, err := scanInjectionBinding(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan injection binding: %w", classifyDriverErr(err))
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list injection bindings: %w", classifyDriverErr(err))
	}
	return out, nil
}

// GetInjectionBinding returns one binding, or a wrapped
// ErrInjectionBindingNotFound.
func (d *DB) GetInjectionBinding(id string) (InjectionBindingRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	row, err := scanInjectionBinding(d.conn.QueryRow(
		`SELECT `+injectionBindingColumns+` FROM secret_injection_bindings WHERE id = ?`, strings.TrimSpace(id)))
	if err == sql.ErrNoRows {
		return InjectionBindingRow{}, fmt.Errorf("%w: %q", ErrInjectionBindingNotFound, id)
	}
	if err != nil {
		return InjectionBindingRow{}, fmt.Errorf("statedb: get injection binding %s: %w", id, classifyDriverErr(err))
	}
	return row, nil
}

// ListInjectionBindings returns every binding, ended ones included, oldest
// first.
func (d *DB) ListInjectionBindings() ([]InjectionBindingRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return queryInjectionBindings(d.conn, `SELECT `+injectionBindingColumns+
		` FROM secret_injection_bindings ORDER BY created_at, id`)
}

// UnbindInjectionBinding ends a standing binding, reporting whether it was
// standing. One that already ended keeps its first record, and one that does
// not exist is a wrapped ErrInjectionBindingNotFound.
func (d *DB) UnbindInjectionBinding(id string, at time.Time, by, cause, reason string) (bool, error) {
	id = strings.TrimSpace(id)
	d.mu.Lock()
	defer d.mu.Unlock()

	res, err := d.conn.Exec(
		`UPDATE secret_injection_bindings
		    SET unbound_at = ?, unbound_by = ?, unbound_cause = ?, unbound_reason = ?
		  WHERE id = ? AND unbound_at = ''`,
		at.UTC().Format(time.RFC3339Nano), by, cause, reason, id)
	if err != nil {
		return false, fmt.Errorf("statedb: unbind injection binding %s: %w", id, classifyDriverErr(err))
	}
	if n, aerr := res.RowsAffected(); aerr == nil && n > 0 {
		return true, nil
	}
	var exists int
	if err := d.conn.QueryRow(`SELECT COUNT(*) FROM secret_injection_bindings WHERE id = ?`, id).Scan(&exists); err != nil {
		return false, fmt.Errorf("statedb: unbind injection binding %s: %w", id, classifyDriverErr(err))
	}
	if exists == 0 {
		return false, fmt.Errorf("%w: %q", ErrInjectionBindingNotFound, id)
	}
	return false, nil
}

func scanInjectionBinding(r rowScanner) (InjectionBindingRow, error) {
	var row InjectionBindingRow
	err := r.Scan(&row.ID, &row.SecretID, &row.ProjectID, &row.Destinations, &row.Owner,
		&row.CreatedAt, &row.CreatedBy, &row.UnboundAt, &row.UnboundBy, &row.UnboundCause,
		&row.UnboundReason, &row.SuspendedAt, &row.SuspendedBy)
	return row, err
}
