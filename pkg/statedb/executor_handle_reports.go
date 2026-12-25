package statedb

// executor_handle_reports.go keeps what a run on another machine last reported
// of its project (Task 57), so that a hub that restarts knows what the run has
// done, and not only that it is running. See
// migrations/0124_executor_handle_reports.sql for the night that asked for it.
//
// The document is opaque here: pkg/executor/projectseed owns its shape, and the
// ceilings on it are applied before it is stored (executor.MaxProjectResultBytes).

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ExecutorHandleReportRow is the latest report of one workload.
type ExecutorHandleReportRow struct {
	ExecutorID string
	HandleID   string
	// Interim marks a report sent while the run was going, rather than its
	// outcome.
	Interim bool
	Data    []byte
	// Error is why the executor could not read the project back, when that is
	// what it sent.
	Error      string
	ReceivedAt time.Time
}

// staleHandleReportAge is how long a report whose workload the hub no longer
// tracks is kept for somebody to collect.
const staleHandleReportAge = 30 * 24 * time.Hour

// PutExecutorHandleReport records a workload's latest report, replacing the one
// before it, and prunes what nobody collected: reports older than
// staleHandleReportAge whose workload has no executor_handles row any more. A
// workload still tracked keeps its report however long ago it said anything.
func (d *DB) PutExecutorHandleReport(row ExecutorHandleReportRow) error {
	if strings.TrimSpace(row.ExecutorID) == "" || strings.TrimSpace(row.HandleID) == "" {
		return errors.New("statedb: a handle report needs an executor id and a handle id")
	}
	if row.ReceivedAt.IsZero() {
		row.ReceivedAt = time.Now()
	}
	if row.Data == nil {
		row.Data = []byte{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.conn.Exec(
		`INSERT INTO executor_handle_reports(executor_id, handle_id, interim, data, error, received_at)
		 VALUES(?,?,?,?,?,?)
		 ON CONFLICT(executor_id, handle_id) DO UPDATE SET
		   interim     = excluded.interim,
		   data        = excluded.data,
		   error       = excluded.error,
		   received_at = excluded.received_at`,
		row.ExecutorID, row.HandleID, row.Interim, row.Data, row.Error,
		formatOptionalTime(row.ReceivedAt)); err != nil {
		return fmt.Errorf("statedb: put the report of handle %q: %w", row.HandleID, classifyDriverErr(err))
	}
	// received_at is RFC3339 in UTC, which sorts as text the way it sorts as
	// time.
	if _, err := d.conn.Exec(
		`DELETE FROM executor_handle_reports
		 WHERE received_at < ? AND handle_id NOT IN (SELECT handle_id FROM executor_handles)`,
		formatOptionalTime(row.ReceivedAt.Add(-staleHandleReportAge))); err != nil {
		return fmt.Errorf("statedb: prune stale handle reports: %w", classifyDriverErr(err))
	}
	return nil
}

// ExecutorHandleReport returns a workload's latest report, and whether there is
// one.
func (d *DB) ExecutorHandleReport(executorID, handleID string) (ExecutorHandleReportRow, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	row := ExecutorHandleReportRow{ExecutorID: executorID, HandleID: handleID}
	var receivedAt string
	err := d.conn.QueryRow(
		`SELECT interim, data, error, received_at FROM executor_handle_reports
		 WHERE executor_id = ? AND handle_id = ?`, executorID, handleID).
		Scan(&row.Interim, &row.Data, &row.Error, &receivedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ExecutorHandleReportRow{}, false, nil
	}
	if err != nil {
		return ExecutorHandleReportRow{}, false, fmt.Errorf("statedb: read the report of handle %q: %w",
			handleID, classifyDriverErr(err))
	}
	row.ReceivedAt = parseOptionalTime(receivedAt)
	return row, true, nil
}

// DeleteExecutorHandleReport forgets a workload's report. One that is not there
// is not an error.
func (d *DB) DeleteExecutorHandleReport(executorID, handleID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.conn.Exec(
		`DELETE FROM executor_handle_reports WHERE executor_id = ? AND handle_id = ?`,
		executorID, handleID); err != nil {
		return fmt.Errorf("statedb: delete the report of handle %q: %w", handleID, classifyDriverErr(err))
	}
	return nil
}
