package statedb

// Usage ledger storage (Task 20524). See migrations/0108_usage_ledger.sql for
// the tables, and pkg/metering for what is recorded in them and why.
//
// Everything here is shaped by one requirement: a fact is recorded once,
// however many hub processes observe it and however often one of them retries.
// Two mechanisms carry that, and every write below uses one or both:
//
//   - Events carry a deterministic id and are written INSERT OR IGNORE, so a
//     second write of the same fact is a no-op that reports itself as one.
//   - A position that moves — a project's cost cursor, a run's runtime meter,
//     the rollup's last folded event — moves in the same transaction as the
//     events it accounts for, with a compare-and-set on where it was. The
//     transaction takes SQLite's write lock at BEGIN (connpolicy.go), so two
//     processes advancing one position are serialised, and the second reads
//     where the first left it.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// UsageEvent is one usage_events row.
type UsageEvent struct {
	// Seq is the row's insertion order, set by the readers.
	Seq        int64
	ID         string
	CustomerID string
	Project    string
	RunID      string
	ExecutorID string
	Kind       string
	Quantity   float64
	Unit       string
	UnitPrice  float64
	Source     string
	OccurredAt time.Time
	RecordedAt time.Time
	RecordedBy string
}

// Runtime meter states and close reasons.
const (
	UsageMeterOpen   = "open"
	UsageMeterClosed = "closed"

	// UsageMeterSettled: the run ended and its last slice is recorded.
	UsageMeterSettled = "settled"
	// UsageMeterUnobserved: no hub process saw the run live for a long while,
	// so the meter was closed at the last time one did. Reopened if a process
	// still holds the run.
	UsageMeterUnobserved = "unobserved"
)

// UsageMeter is one usage_meters row: a run's runtime meter.
type UsageMeter struct {
	RunID          string
	Kind           string
	Source         string
	CustomerID     string
	Project        string
	ExecutorID     string
	HandleExecutor string
	HandleID       string
	UnitPrice      float64
	SliceSeconds   int
	StartedAt      time.Time
	MeteredTo      time.Time
	ObservedAt     time.Time
	ObservedBy     string
	State          string
	ClosedAt       time.Time
	CloseReason    string
}

// UsageMeterStep is what one advance of a runtime meter writes: the events for
// the time it records, and where the meter stands afterwards.
type UsageMeterStep struct {
	Events     []UsageEvent
	MeteredTo  time.Time
	ObservedAt time.Time
	ObservedBy string
	State      string
	ClosedAt   time.Time
	// CloseReason is UsageMeterSettled or UsageMeterUnobserved when State is
	// UsageMeterClosed, and empty otherwise.
	CloseReason string
}

// UsageCostCursor is the hub's booking position in one project directory's
// cost ledger, and the run its new rows are attributed to.
type UsageCostCursor struct {
	ProjectPath string
	LastCostRow int64
	RunID       string
	CustomerID  string
	Project     string
	ExecutorID  string
	// MirrorLedger: the hub writes the run's rows into its own cost ledger
	// in ~/.config/cloop, which the run's process does not reach.
	MirrorLedger bool
	// HubCaps: the hub holds the run to the host-wide daily caps, which its
	// process cannot read.
	HubCaps bool
	// Relayed: the model relay recorded the run's spend; its own rows are
	// moved past, not booked.
	Relayed bool
	// Payer is the identity the hub resolved for the run.
	Payer     string
	UpdatedAt time.Time
}

// UsageTotal is the usage of one customer, project, executor, kind and unit
// over a period.
type UsageTotal struct {
	CustomerID string
	Project    string
	ExecutorID string
	Kind       string
	Unit       string
	Quantity   float64
	AmountUSD  float64
	Events     int64
}

// UsagePoolStorage is the latest report a pool's controllers made of the
// pool's volumes.
type UsagePoolStorage struct {
	PoolID        string
	CustomerID    string
	BytesCapacity int64
	ReportedAt    time.Time
}

// usageRollupName is the usage_rollup_state row of the event rollups.
const usageRollupName = "events"

// usageColumns is the column list of every usage_events read.
const usageColumns = `seq, id, customer_id, project, run_id, executor_id, kind, quantity, unit, unit_price,
	source, occurred_at, recorded_at, recorded_by`

// usageMicros is t as the ledger stores it.
func usageMicros(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UTC().UnixMicro()
}

// usageTime reads a stored instant back.
func usageTime(us int64) time.Time {
	if us == 0 {
		return time.Time{}
	}
	return time.UnixMicro(us).UTC()
}

// usageTx runs fn in one write transaction.
func (d *DB) usageTx(what string, fn func(tx *sql.Tx) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.conn.Begin()
	if err != nil {
		return fmt.Errorf("statedb: %s: begin: %w", what, classifyDriverErr(err))
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("statedb: %s: commit: %w", what, classifyDriverErr(err))
	}
	return nil
}

// ── events ────────────────────────────────────────────────────────────────────

// InsertUsageEvents writes the events not recorded yet, in one transaction,
// and reports for each whether this call wrote it: false is an event some hub
// process recorded before.
func (d *DB) InsertUsageEvents(events []UsageEvent) ([]bool, error) {
	var inserted []bool
	err := d.usageTx("record usage", func(tx *sql.Tx) error {
		var err error
		inserted, err = insertUsageEventsTx(tx, events)
		return err
	})
	if err != nil {
		return nil, err
	}
	return inserted, nil
}

// insertUsageEventsTx is InsertUsageEvents inside tx.
func insertUsageEventsTx(tx *sql.Tx, events []UsageEvent) ([]bool, error) {
	out := make([]bool, len(events))
	if len(events) == 0 {
		return out, nil
	}
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO usage_events(id, customer_id, project, run_id, executor_id,
		kind, quantity, unit, unit_price, source, occurred_at, recorded_at, recorded_by)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return nil, fmt.Errorf("statedb: record usage: %w", classifyDriverErr(err))
	}
	defer stmt.Close() //nolint:errcheck // a prepared statement on a transaction
	for i, e := range events {
		if strings.TrimSpace(e.ID) == "" || e.OccurredAt.IsZero() {
			return nil, fmt.Errorf("statedb: record usage: an event needs an id and a time")
		}
		res, err := stmt.Exec(e.ID, e.CustomerID, e.Project, e.RunID, e.ExecutorID, e.Kind, e.Quantity, e.Unit,
			e.UnitPrice, e.Source, usageMicros(e.OccurredAt), usageMicros(e.RecordedAt), e.RecordedBy)
		if err != nil {
			return nil, fmt.Errorf("statedb: record usage event %s: %w", e.ID, classifyDriverErr(err))
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("statedb: record usage event %s: %w", e.ID, classifyDriverErr(err))
		}
		out[i] = n == 1
	}
	return out, nil
}

// UsageEventsFilter narrows ListUsageEvents.
type UsageEventsFilter struct {
	RunID      string
	CustomerID string
	Kind       string
	// From and To bound occurred_at: [From, To). Zero leaves a side open.
	From, To time.Time
	// Limit caps the rows returned; zero means 10,000.
	Limit int
}

// ListUsageEvents returns the events matching f, in insertion order.
func (d *DB) ListUsageEvents(f UsageEventsFilter) ([]UsageEvent, error) {
	where := []string{"1=1"}
	var args []any
	if f.RunID != "" {
		where, args = append(where, "run_id = ?"), append(args, f.RunID)
	}
	if f.CustomerID != "" {
		where, args = append(where, "customer_id = ?"), append(args, f.CustomerID)
	}
	if f.Kind != "" {
		where, args = append(where, "kind = ?"), append(args, f.Kind)
	}
	if !f.From.IsZero() {
		where, args = append(where, "occurred_at >= ?"), append(args, usageMicros(f.From))
	}
	if !f.To.IsZero() {
		where, args = append(where, "occurred_at < ?"), append(args, usageMicros(f.To))
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 10000
	}
	args = append(args, limit)
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+usageColumns+` FROM usage_events WHERE `+strings.Join(where, " AND ")+
		` ORDER BY seq LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list usage events: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []UsageEvent
	for rows.Next() {
		var e UsageEvent
		var occurred, recorded int64
		if err := rows.Scan(&e.Seq, &e.ID, &e.CustomerID, &e.Project, &e.RunID, &e.ExecutorID, &e.Kind,
			&e.Quantity, &e.Unit, &e.UnitPrice, &e.Source, &occurred, &recorded, &e.RecordedBy); err != nil {
			return nil, fmt.Errorf("statedb: scan a usage event: %w", classifyDriverErr(err))
		}
		e.OccurredAt, e.RecordedAt = usageTime(occurred), usageTime(recorded)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list usage events: %w", classifyDriverErr(err))
	}
	return out, nil
}

// ── cost cursors ──────────────────────────────────────────────────────────────

// LoadUsageCostCursor returns projectPath's cost cursor; ok is false when the
// hub has none for it.
func (d *DB) LoadUsageCostCursor(projectPath string) (UsageCostCursor, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return loadUsageCostCursor(d.conn, projectPath)
}

func loadUsageCostCursor(q customerQuerier, projectPath string) (UsageCostCursor, bool, error) {
	var c UsageCostCursor
	var mirror, caps, relayed int
	var updated int64
	err := q.QueryRow(`SELECT project_path, last_cost_row, run_id, customer_id, project, executor_id, mirror_ledger,
		hub_caps, relayed, payer, updated_at FROM usage_cost_cursors WHERE project_path = ?`, projectPath).Scan(
		&c.ProjectPath, &c.LastCostRow, &c.RunID, &c.CustomerID, &c.Project, &c.ExecutorID, &mirror, &caps, &relayed,
		&c.Payer, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return UsageCostCursor{}, false, nil
	}
	if err != nil {
		return UsageCostCursor{}, false, fmt.Errorf("statedb: read the usage cursor of %s: %w", projectPath, classifyDriverErr(err))
	}
	c.MirrorLedger, c.HubCaps, c.Relayed, c.UpdatedAt = mirror != 0, caps != 0, relayed != 0, usageTime(updated)
	return c, true, nil
}

// AttributeUsageCostCursor names the run c describes as the one projectPath's
// new cost rows belong to. A project with no cursor gets one at startAt — the
// end of its ledger when the run was dispatched, so nothing written before it
// is booked to it. An existing cursor keeps its position, unless that is past
// startAt: the project's ledger was made anew at the same path, its row ids
// started again, and its rows from startAt on are this run's.
func (d *DB) AttributeUsageCostCursor(c UsageCostCursor, startAt int64) error {
	if strings.TrimSpace(c.ProjectPath) == "" {
		return errors.New("statedb: a usage cursor needs a project path")
	}
	if startAt < 0 {
		startAt = 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec(`INSERT INTO usage_cost_cursors(project_path, last_cost_row, run_id, customer_id, project,
		executor_id, mirror_ledger, hub_caps, relayed, payer, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(project_path) DO UPDATE SET
			last_cost_row = MIN(usage_cost_cursors.last_cost_row, excluded.last_cost_row),
			run_id = excluded.run_id, customer_id = excluded.customer_id, project = excluded.project,
			executor_id = excluded.executor_id, mirror_ledger = excluded.mirror_ledger, hub_caps = excluded.hub_caps,
			relayed = excluded.relayed, payer = excluded.payer, updated_at = excluded.updated_at`,
		c.ProjectPath, startAt, c.RunID, c.CustomerID, c.Project, c.ExecutorID, boolInt(c.MirrorLedger),
		boolInt(c.HubCaps), boolInt(c.Relayed), c.Payer, usageMicros(time.Now()))
	if err != nil {
		return fmt.Errorf("statedb: attribute the usage cursor of %s: %w", c.ProjectPath, classifyDriverErr(err))
	}
	return nil
}

// BookUsageCostRows moves projectPath's cost cursor from from to to and writes
// events — the usage of the rows in between — in one transaction: both, or
// neither. won is false when the cursor was not at from: another hub process
// booked those rows first, and nothing is written.
func (d *DB) BookUsageCostRows(projectPath string, from, to int64, events []UsageEvent) (won bool, inserted []bool, err error) {
	err = d.usageTx("book cost rows as usage", func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE usage_cost_cursors SET last_cost_row = ?, updated_at = ?
			WHERE project_path = ? AND last_cost_row = ?`, to, usageMicros(time.Now()), projectPath, from)
		if err != nil {
			return fmt.Errorf("statedb: advance the usage cursor of %s: %w", projectPath, classifyDriverErr(err))
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("statedb: advance the usage cursor of %s: %w", projectPath, classifyDriverErr(err))
		}
		if n != 1 {
			return nil
		}
		won = true
		inserted, err = insertUsageEventsTx(tx, events)
		return err
	})
	if err != nil {
		return false, nil, err
	}
	return won, inserted, nil
}

// ── runtime meters ────────────────────────────────────────────────────────────

const usageMeterColumns = `run_id, kind, source, customer_id, project, executor_id, handle_executor, handle_id,
	unit_price, slice_seconds, started_at, metered_to, observed_at, observed_by, state, closed_at, close_reason`

func scanUsageMeter(row interface{ Scan(...any) error }) (UsageMeter, error) {
	var m UsageMeter
	var started, metered, observed, closed int64
	err := row.Scan(&m.RunID, &m.Kind, &m.Source, &m.CustomerID, &m.Project, &m.ExecutorID, &m.HandleExecutor,
		&m.HandleID, &m.UnitPrice, &m.SliceSeconds, &started, &metered, &observed, &m.ObservedBy, &m.State, &closed,
		&m.CloseReason)
	if err != nil {
		return UsageMeter{}, err
	}
	m.StartedAt, m.MeteredTo, m.ObservedAt, m.ClosedAt = usageTime(started), usageTime(metered), usageTime(observed),
		usageTime(closed)
	return m, nil
}

// OpenUsageMeter records m, open, unless a meter of its run exists; it
// reports whether it did.
func (d *DB) OpenUsageMeter(m UsageMeter) (bool, error) {
	if strings.TrimSpace(m.RunID) == "" || m.StartedAt.IsZero() {
		return false, errors.New("statedb: a runtime meter needs a run id and a start")
	}
	if m.MeteredTo.IsZero() {
		m.MeteredTo = m.StartedAt
	}
	if m.ObservedAt.IsZero() {
		m.ObservedAt = m.StartedAt
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(`INSERT OR IGNORE INTO usage_meters(`+usageMeterColumns+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		m.RunID, m.Kind, m.Source, m.CustomerID, m.Project, m.ExecutorID, m.HandleExecutor, m.HandleID, m.UnitPrice,
		m.SliceSeconds, usageMicros(m.StartedAt), usageMicros(m.MeteredTo), usageMicros(m.ObservedAt), m.ObservedBy,
		UsageMeterOpen, 0, "")
	if err != nil {
		return false, fmt.Errorf("statedb: open the runtime meter of run %s: %w", m.RunID, classifyDriverErr(err))
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("statedb: open the runtime meter of run %s: %w", m.RunID, classifyDriverErr(err))
	}
	return n == 1, nil
}

// GetUsageMeter returns run runID's meter.
func (d *DB) GetUsageMeter(runID string) (UsageMeter, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m, err := scanUsageMeter(d.conn.QueryRow(`SELECT `+usageMeterColumns+` FROM usage_meters WHERE run_id = ?`, runID))
	if errors.Is(err, sql.ErrNoRows) {
		return UsageMeter{}, false, nil
	}
	if err != nil {
		return UsageMeter{}, false, fmt.Errorf("statedb: read the runtime meter of run %s: %w", runID, classifyDriverErr(err))
	}
	return m, true, nil
}

// UsageMeterOfHandle returns the meter of the run whose workload is handleID
// on executor handleExecutor — the newest, should a handle id ever be reused.
func (d *DB) UsageMeterOfHandle(handleExecutor, handleID string) (UsageMeter, bool, error) {
	if handleExecutor == "" || handleID == "" {
		return UsageMeter{}, false, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	m, err := scanUsageMeter(d.conn.QueryRow(`SELECT `+usageMeterColumns+` FROM usage_meters
		WHERE handle_executor = ? AND handle_id = ? ORDER BY started_at DESC LIMIT 1`, handleExecutor, handleID))
	if errors.Is(err, sql.ErrNoRows) {
		return UsageMeter{}, false, nil
	}
	if err != nil {
		return UsageMeter{}, false, fmt.Errorf("statedb: read the runtime meter of workload %s on %s: %w",
			handleID, handleExecutor, classifyDriverErr(err))
	}
	return m, true, nil
}

// ListUsageMeters returns the meters in state, or every meter when state is
// "", oldest first.
func (d *DB) ListUsageMeters(state string) ([]UsageMeter, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	query := `SELECT ` + usageMeterColumns + ` FROM usage_meters`
	var args []any
	if state != "" {
		query, args = query+` WHERE state = ?`, []any{state}
	}
	rows, err := d.conn.Query(query+` ORDER BY started_at`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list runtime meters: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []UsageMeter
	for rows.Next() {
		m, err := scanUsageMeter(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a runtime meter: %w", classifyDriverErr(err))
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list runtime meters: %w", classifyDriverErr(err))
	}
	return out, nil
}

// AdvanceUsageMeter reads run runID's meter, asks step what to write, and
// writes it — the events and where the meter stands — in one transaction, so
// that hub processes advancing one meter at the same moment record each
// stretch of time once. step answering false writes nothing. It returns the
// meter as it stands afterwards, and which of the step's events this call
// wrote; found is false when the run has no meter.
//
// step runs with this handle's lock held and must not use the handle.
func (d *DB) AdvanceUsageMeter(runID string, step func(UsageMeter) (UsageMeterStep, bool)) (m UsageMeter, inserted []bool, found bool, err error) {
	err = d.usageTx("advance a runtime meter", func(tx *sql.Tx) error {
		cur, err := scanUsageMeter(tx.QueryRow(`SELECT `+usageMeterColumns+` FROM usage_meters WHERE run_id = ?`, runID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("statedb: read the runtime meter of run %s: %w", runID, classifyDriverErr(err))
		}
		found, m = true, cur
		next, ok := step(cur)
		if !ok {
			return nil
		}
		if next.MeteredTo.Before(cur.MeteredTo) {
			return fmt.Errorf("statedb: the runtime meter of run %s cannot go back from %s to %s", runID,
				cur.MeteredTo.Format(time.RFC3339Nano), next.MeteredTo.Format(time.RFC3339Nano))
		}
		if next.ObservedAt.IsZero() || next.ObservedAt.Before(cur.ObservedAt) {
			next.ObservedAt, next.ObservedBy = cur.ObservedAt, cur.ObservedBy
		}
		if next.State == "" {
			next.State = cur.State
		}
		if next.State != UsageMeterClosed {
			next.ClosedAt, next.CloseReason = time.Time{}, ""
		}
		res, err := tx.Exec(`UPDATE usage_meters SET metered_to = ?, observed_at = ?, observed_by = ?, state = ?,
			closed_at = ?, close_reason = ? WHERE run_id = ? AND metered_to = ? AND state = ?`,
			usageMicros(next.MeteredTo), usageMicros(next.ObservedAt), next.ObservedBy, next.State,
			usageMicros(next.ClosedAt), next.CloseReason, runID, usageMicros(cur.MeteredTo), cur.State)
		if err != nil {
			return fmt.Errorf("statedb: advance the runtime meter of run %s: %w", runID, classifyDriverErr(err))
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			// Under the write lock nothing else moved it; a miss here is a
			// row that does not say what was just read, and writing events
			// for it would be writing them for a position nobody holds.
			return fmt.Errorf("statedb: the runtime meter of run %s moved while it was advanced", runID)
		}
		if inserted, err = insertUsageEventsTx(tx, next.Events); err != nil {
			return err
		}
		m.MeteredTo, m.ObservedAt, m.ObservedBy, m.State = next.MeteredTo, next.ObservedAt, next.ObservedBy, next.State
		m.ClosedAt, m.CloseReason = next.ClosedAt, next.CloseReason
		return nil
	})
	if err != nil {
		return UsageMeter{}, nil, false, err
	}
	return m, inserted, found, nil
}

// ── rollups ───────────────────────────────────────────────────────────────────

// UsageRollupPosition returns the last usage_events.seq folded into the
// rollups, 0 when nothing has been.
func (d *DB) UsageRollupPosition() (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return usageRollupPositionTx(d.conn)
}

func usageRollupPositionTx(q customerQuerier) (int64, error) {
	var last int64
	err := q.QueryRow(`SELECT last_seq FROM usage_rollup_state WHERE name = ?`, usageRollupName).Scan(&last)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("statedb: read the usage rollup position: %w", classifyDriverErr(err))
	}
	return last, nil
}

// usageRollupInto folds the events in (after, upTo] into one rollup table, each
// added once: a row that is there already has the sums added to it.
func usageRollupInto(tx *sql.Tx, table string, bucketMicros int64, after, upTo int64, at time.Time) error {
	bucketSeconds := bucketMicros / int64(time.Second/time.Microsecond)
	_, err := tx.Exec(`INSERT INTO `+table+`(bucket, customer_id, project, executor_id, kind, unit, quantity,
			amount_usd, events, updated_at)
		SELECT (occurred_at / ?) * ?, customer_id, project, executor_id, kind, unit, SUM(quantity),
			SUM(quantity * unit_price), COUNT(*), ?
		FROM usage_events WHERE seq > ? AND seq <= ?
		GROUP BY 1, customer_id, project, executor_id, kind, unit
		ON CONFLICT(bucket, customer_id, project, executor_id, kind, unit) DO UPDATE SET
			quantity = quantity + excluded.quantity, amount_usd = amount_usd + excluded.amount_usd,
			events = events + excluded.events, updated_at = excluded.updated_at`,
		bucketMicros, bucketSeconds, usageMicros(at), after, upTo)
	if err != nil {
		return fmt.Errorf("statedb: fold usage into %s: %w", table, classifyDriverErr(err))
	}
	return nil
}

// RollUpUsage folds up to limit events past the last one folded into the hourly
// and daily rollups, and moves the position past them, in one transaction. It
// returns how many events it folded. by names the hub process, for the record.
func (d *DB) RollUpUsage(limit int, at time.Time, by string) (int, error) {
	if limit <= 0 {
		limit = 5000
	}
	folded := 0
	err := d.usageTx("roll up usage", func(tx *sql.Tx) error {
		after, err := usageRollupPositionTx(tx)
		if err != nil {
			return err
		}
		var upTo sql.NullInt64
		var n int
		if err := tx.QueryRow(`SELECT MAX(seq), COUNT(*) FROM (SELECT seq FROM usage_events WHERE seq > ?
			ORDER BY seq LIMIT ?)`, after, limit).Scan(&upTo, &n); err != nil {
			return fmt.Errorf("statedb: read the events to roll up: %w", classifyDriverErr(err))
		}
		if !upTo.Valid || n == 0 {
			return nil
		}
		hour := int64(time.Hour / time.Microsecond)
		if err := usageRollupInto(tx, "usage_rollup_hourly", hour, after, upTo.Int64, at); err != nil {
			return err
		}
		if err := usageRollupInto(tx, "usage_rollup_daily", 24*hour, after, upTo.Int64, at); err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO usage_rollup_state(name, last_seq, updated_at, updated_by) VALUES(?,?,?,?)
			ON CONFLICT(name) DO UPDATE SET last_seq = excluded.last_seq, updated_at = excluded.updated_at,
				updated_by = excluded.updated_by
			WHERE usage_rollup_state.last_seq = ?`, usageRollupName, upTo.Int64, usageMicros(at), by, after)
		if err != nil {
			return fmt.Errorf("statedb: move the usage rollup position: %w", classifyDriverErr(err))
		}
		if moved, err := res.RowsAffected(); err != nil || moved != 1 {
			return errors.New("statedb: the usage rollup position moved while it was rolled up")
		}
		folded = n
		return nil
	})
	if err != nil {
		return 0, err
	}
	return folded, nil
}

// ── retention ─────────────────────────────────────────────────────────────────

// PruneUsageEvents deletes the events folded into the rollups that occurred
// before cutoff, in batches, and returns how many went — or, with dryRun, how
// many would. An event not folded yet is kept whatever its age: the rollups
// are the only record of it once it goes.
func (d *DB) PruneUsageEvents(cutoff time.Time, dryRun bool) (int, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	return d.pruneUsageBatches(`usage_events`, `seq IN (SELECT seq FROM usage_events WHERE occurred_at < ?
		AND seq <= (SELECT COALESCE(MAX(last_seq), 0) FROM usage_rollup_state WHERE name = '`+usageRollupName+`')
		ORDER BY seq LIMIT ?)`, usageMicros(cutoff), dryRun)
}

// PruneUsageHourlyRollups deletes the hourly rollups of hours before cutoff;
// the daily rollups keep their sums.
func (d *DB) PruneUsageHourlyRollups(cutoff time.Time, dryRun bool) (int, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	return d.pruneUsageBatches(`usage_rollup_hourly`, `rowid IN (SELECT rowid FROM usage_rollup_hourly
		WHERE bucket < ? ORDER BY bucket LIMIT ?)`, cutoff.UTC().Unix(), dryRun)
}

// PruneUsageMeters deletes the runtime meters closed before cutoff.
func (d *DB) PruneUsageMeters(cutoff time.Time, dryRun bool) (int, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	return d.pruneUsageBatches(`usage_meters`, `run_id IN (SELECT run_id FROM usage_meters WHERE state = '`+
		UsageMeterClosed+`' AND closed_at > 0 AND closed_at < ? ORDER BY closed_at LIMIT ?)`, usageMicros(cutoff), dryRun)
}

// pruneUsageBatches deletes from table the rows where selects, which takes the
// cutoff and a batch size, one batch per transaction.
func (d *DB) pruneUsageBatches(table, selects string, cutoff int64, dryRun bool) (int, error) {
	if dryRun {
		d.mu.Lock()
		defer d.mu.Unlock()
		var n int
		err := d.conn.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE `+selects, cutoff, -1).Scan(&n)
		if err != nil {
			return 0, fmt.Errorf("statedb: count %s to prune: %w", table, classifyDriverErr(err))
		}
		return n, nil
	}
	total := 0
	for {
		var n int64
		err := d.usageTx("prune "+table, func(tx *sql.Tx) error {
			res, err := tx.Exec(`DELETE FROM `+table+` WHERE `+selects, cutoff, rowPruneBatch)
			if err != nil {
				return fmt.Errorf("statedb: prune %s: %w", table, classifyDriverErr(err))
			}
			n, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return total, err
		}
		total += int(n)
		if n < int64(rowPruneBatch) {
			return total, nil
		}
	}
}

// ── reads for reports ─────────────────────────────────────────────────────────

// UsageTotals sums usage in [from, to), for customerID or for every customer
// when it is "", by customer, project, executor, kind and unit. from and to
// are taken to whole hours (from down, to up). It reads in one transaction:
// the daily rollups for the whole UTC days in the range, the hourly rollups
// for the hours at either end, and the events not folded into either yet — so
// a rollup running at the same moment neither drops nor doubles anything.
func (d *DB) UsageTotals(customerID string, from, to time.Time) ([]UsageTotal, error) {
	from = from.UTC().Truncate(time.Hour)
	if t := to.UTC().Truncate(time.Hour); t.Before(to.UTC()) {
		to = t.Add(time.Hour)
	} else {
		to = t
	}
	if !to.After(from) {
		return nil, nil
	}
	// The whole days inside [from, to).
	dayFrom := from.Truncate(24 * time.Hour)
	if dayFrom.Before(from) {
		dayFrom = dayFrom.Add(24 * time.Hour)
	}
	dayTo := to.Truncate(24 * time.Hour)
	type key struct{ customer, project, executor, kind, unit string }
	sums := map[key]*UsageTotal{}
	var order []key
	add := func(rows *sql.Rows) error {
		defer rows.Close() //nolint:errcheck // read-only
		for rows.Next() {
			var t UsageTotal
			if err := rows.Scan(&t.CustomerID, &t.Project, &t.ExecutorID, &t.Kind, &t.Unit, &t.Quantity,
				&t.AmountUSD, &t.Events); err != nil {
				return fmt.Errorf("statedb: scan usage totals: %w", classifyDriverErr(err))
			}
			k := key{t.CustomerID, t.Project, t.ExecutorID, t.Kind, t.Unit}
			if s, ok := sums[k]; ok {
				s.Quantity, s.AmountUSD, s.Events = s.Quantity+t.Quantity, s.AmountUSD+t.AmountUSD, s.Events+t.Events
				continue
			}
			tt := t
			sums[k] = &tt
			order = append(order, k)
		}
		return rows.Err()
	}
	customerClause, customerArgs := "", []any(nil)
	if customerID != "" {
		customerClause, customerArgs = " AND customer_id = ?", []any{customerID}
	}
	const sumCols = `customer_id, project, executor_id, kind, unit, SUM(quantity), SUM(amount_usd), SUM(events)`
	const groupCols = ` GROUP BY customer_id, project, executor_id, kind, unit`
	rollup := func(tx *sql.Tx, table string, lo, hi time.Time) error {
		if !hi.After(lo) {
			return nil
		}
		args := append([]any{lo.Unix(), hi.Unix()}, customerArgs...)
		rows, err := tx.Query(`SELECT `+sumCols+` FROM `+table+` WHERE bucket >= ? AND bucket < ?`+customerClause+
			groupCols, args...)
		if err != nil {
			return fmt.Errorf("statedb: read %s: %w", table, classifyDriverErr(err))
		}
		return add(rows)
	}
	err := d.usageTx("read usage totals", func(tx *sql.Tx) error {
		if dayTo.After(dayFrom) {
			if err := rollup(tx, "usage_rollup_daily", dayFrom, dayTo); err != nil {
				return err
			}
			if err := rollup(tx, "usage_rollup_hourly", from, dayFrom); err != nil {
				return err
			}
			if err := rollup(tx, "usage_rollup_hourly", dayTo, to); err != nil {
				return err
			}
		} else if err := rollup(tx, "usage_rollup_hourly", from, to); err != nil {
			return err
		}
		last, err := usageRollupPositionTx(tx)
		if err != nil {
			return err
		}
		args := append([]any{last, usageMicros(from), usageMicros(to)}, customerArgs...)
		rows, err := tx.Query(`SELECT customer_id, project, executor_id, kind, unit, SUM(quantity),
			SUM(quantity * unit_price), COUNT(*) FROM usage_events WHERE seq > ? AND occurred_at >= ? AND occurred_at < ?`+
			customerClause+groupCols, args...)
		if err != nil {
			return fmt.Errorf("statedb: read the usage not rolled up yet: %w", classifyDriverErr(err))
		}
		return add(rows)
	})
	if err != nil {
		return nil, err
	}
	out := make([]UsageTotal, 0, len(order))
	for _, k := range order {
		out = append(out, *sums[k])
	}
	return out, nil
}

// ── what the meters read ──────────────────────────────────────────────────────

// PoolOfRunner returns the pool an executor pool's runner was minted for, ""
// for an executor that is no runner.
func (d *DB) PoolOfRunner(executorID string) (string, error) {
	if strings.TrimSpace(executorID) == "" {
		return "", nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var pool string
	err := d.conn.QueryRow(`SELECT pool_id FROM executor_pool_runners WHERE executor_id = ?
		ORDER BY minted_at DESC LIMIT 1`, strings.TrimSpace(executorID)).Scan(&pool)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("statedb: read the pool of runner %s: %w", executorID, classifyDriverErr(err))
	}
	return strings.TrimSpace(pool), nil
}

// UsagePoolStorageReports returns, for each pool whose controllers report its
// volumes, the latest report that names a capacity, with the pool's customer.
func (d *DB) UsagePoolStorageReports() ([]UsagePoolStorage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT s.pool_id, COALESCE(p.customer_id, ''), s.reported_at, s.storage_json
		FROM executor_pool_controller_status s JOIN executor_pools p ON p.id = s.pool_id
		WHERE s.storage_json != '' ORDER BY s.pool_id`)
	if err != nil {
		return nil, fmt.Errorf("statedb: read pool storage reports: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	latest := map[string]UsagePoolStorage{}
	var order []string
	for rows.Next() {
		var poolID, customer, reported, raw string
		if err := rows.Scan(&poolID, &customer, &reported, &raw); err != nil {
			return nil, fmt.Errorf("statedb: scan a pool storage report: %w", classifyDriverErr(err))
		}
		var doc struct {
			BytesCapacity int64 `json:"bytes_capacity"`
		}
		at, perr := time.Parse(time.RFC3339Nano, strings.TrimSpace(reported))
		if json.Unmarshal([]byte(raw), &doc) != nil || perr != nil || doc.BytesCapacity <= 0 {
			continue
		}
		rep := UsagePoolStorage{PoolID: poolID, CustomerID: strings.TrimSpace(customer),
			BytesCapacity: doc.BytesCapacity, ReportedAt: at.UTC()}
		prev, seen := latest[poolID]
		if !seen {
			order = append(order, poolID)
		}
		if !seen || rep.ReportedAt.After(prev.ReportedAt) {
			latest[poolID] = rep
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: read pool storage reports: %w", classifyDriverErr(err))
	}
	out := make([]UsagePoolStorage, 0, len(order))
	for _, id := range order {
		out = append(out, latest[id])
	}
	return out, nil
}
