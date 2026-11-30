package statedb

// Cloud cost storage (Task 20526). See migrations/0110_cloud_cost.sql for the
// tables, and pkg/cloudcost for what is decided with them and why.
//
// Like the usage ledger's own writes (usage.go), each step that records cloud
// cost reads where it stands and writes what it decided in one transaction,
// which takes SQLite's write lock at BEGIN: an estimate of a node's hours
// moves the node's cursor with the estimates' events; a sync of a day replaces
// the day's billed lines, reverses and posts the ledger's figures for it, and
// reverses the day's estimates, all at once. Two hub processes taking the same
// step one after the other therefore never decide it twice — the second reads
// what the first left — and a process that dies half-way leaves all or none.
//
// The decisions are the caller's: AdvanceCloudEstimate and ApplyCloudDay hand
// it what stands and write back what it answers, as AdvanceUsageMeter does.

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CloudPrice is a cloud_cost_prices row: the cloud's public price of a VM size
// in a region.
type CloudPrice struct {
	Provider string
	Region   string
	SKU      string
	Currency string
	// UnitPrice is per hour, in Currency.
	UnitPrice float64
	// Found is false for a size the cloud publishes no price for.
	Found       bool
	Meter       string
	Product     string
	EffectiveAt time.Time
	FetchedAt   time.Time
	FetchedBy   string
}

// CloudEstimate is a cloud_cost_estimates row: one estimate event.
type CloudEstimate struct {
	EventID    string
	Provider   string
	PoolID     string
	NodeUID    string
	NodeName   string
	CustomerID string
	ResourceID string
	VMSize     string
	Region     string
	// Day is the UTC day From falls in.
	Day      time.Time
	From, To time.Time
	Hours    float64
	// UnitPrice is USD per hour.
	UnitPrice  float64
	Priced     bool
	RecordedAt time.Time
	// ReversalID is the event that reversed it, "" while it stands.
	ReversalID    string
	ReversedAt    time.Time
	ReversedScope string
}

// Standing reports whether no billed figure has replaced the estimate.
func (e CloudEstimate) Standing() bool { return e.ReversalID == "" }

// CloudEstimateReversal marks an estimate reversed.
type CloudEstimateReversal struct {
	EventID    string
	ReversalID string
	At         time.Time
	Scope      string
}

// CloudCostDay is a cloud_cost_days row.
type CloudCostDay struct {
	Provider  string
	Scope     string
	Day       time.Time
	CoveredAt time.Time
	// FinalAt is when the day was asked about for the last time with
	// figures in; zero before.
	FinalAt  time.Time
	SyncedAt time.Time
	Revision int
	Lines    int
}

// Covered reports whether the scope reported figures for the day.
func (d CloudCostDay) Covered() bool { return !d.CoveredAt.IsZero() }

// Final reports whether the day's figures were asked about for the last time.
func (d CloudCostDay) Final() bool { return !d.FinalAt.IsZero() }

// CloudCostLine is a cloud_cost_lines row: what the cloud billed for one
// resource on one day, and whom the hub attributed it to.
type CloudCostLine struct {
	Provider    string
	Scope       string
	Day         time.Time
	ResourceID  string
	CustomerTag string
	PoolTag     string
	Currency    string
	Cost        float64
	CostUSD     float64
	USDKnown    bool
	CustomerID  string
	PoolID      string
	Attribution string
	SyncedAt    time.Time
}

// CloudPosting is a cloud_cost_postings row: what the usage ledger holds for
// one scope, day, customer, pool, currency and kind.
type CloudPosting struct {
	Provider      string
	Scope         string
	Day           time.Time
	CustomerID    string
	PoolID        string
	Currency      string
	Kind          string
	Revision      int
	Amount        float64
	USDRate       float64
	MarkupPercent float64
	// EventID is the standing posting's event, "" once it was reversed to
	// nothing.
	EventID  string
	PostedAt time.Time
}

// Key identifies the posting within its day.
func (p CloudPosting) Key() string {
	return p.CustomerID + "\x00" + p.PoolID + "\x00" + p.Currency + "\x00" + p.Kind
}

// CloudCostSync is a cloud_cost_syncs row.
type CloudCostSync struct {
	Provider       string
	Scope          string
	FirstAttemptAt time.Time
	LastAttemptAt  time.Time
	LastSuccessAt  time.Time
	LastError      string
	LastBy         string
	// LastFrom and LastTo are the UTC days the last successful sync asked
	// about, [LastFrom, LastTo).
	LastFrom, LastTo time.Time
	LastLines        int
	Throttled        int
	// RetryAt is the earliest the next sync is tried after one the cloud
	// asked to wait; zero for none.
	RetryAt time.Time
}

// cloudDay is a UTC day as the tables store it: unix seconds of its start.
func cloudDay(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UTC().Truncate(24 * time.Hour).Unix()
}

// cloudDayTime reads a stored day back.
func cloudDayTime(s int64) time.Time {
	if s == 0 {
		return time.Time{}
	}
	return time.Unix(s, 0).UTC()
}

// ── prices ────────────────────────────────────────────────────────────────────

// GetCloudPrice returns the cached price; ok is false when none is cached.
func (d *DB) GetCloudPrice(provider, region, sku, currency string) (CloudPrice, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var p CloudPrice
	var found int
	var effective, fetched int64
	err := d.conn.QueryRow(`SELECT provider, region, sku, currency, unit_price, found, meter, product, effective_at,
		fetched_at, fetched_by FROM cloud_cost_prices WHERE provider = ? AND region = ? AND sku = ? AND currency = ?`,
		provider, region, sku, currency).Scan(&p.Provider, &p.Region, &p.SKU, &p.Currency, &p.UnitPrice, &found,
		&p.Meter, &p.Product, &effective, &fetched, &p.FetchedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return CloudPrice{}, false, nil
	}
	if err != nil {
		return CloudPrice{}, false, fmt.Errorf("statedb: read the cached price of %s in %s: %w", sku, region,
			classifyDriverErr(err))
	}
	p.Found, p.EffectiveAt, p.FetchedAt = found != 0, usageTime(effective), usageTime(fetched)
	return p, true, nil
}

// PutCloudPrice caches p, over whatever was cached for its size and region.
func (d *DB) PutCloudPrice(p CloudPrice) error {
	if strings.TrimSpace(p.Provider) == "" || strings.TrimSpace(p.Region) == "" || strings.TrimSpace(p.SKU) == "" ||
		strings.TrimSpace(p.Currency) == "" {
		return errors.New("statedb: a cached price needs a provider, a region, a size and a currency")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec(`INSERT INTO cloud_cost_prices(provider, region, sku, currency, unit_price, found, meter,
		product, effective_at, fetched_at, fetched_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(provider, region, sku, currency) DO UPDATE SET unit_price = excluded.unit_price,
			found = excluded.found, meter = excluded.meter, product = excluded.product,
			effective_at = excluded.effective_at, fetched_at = excluded.fetched_at, fetched_by = excluded.fetched_by`,
		p.Provider, p.Region, p.SKU, p.Currency, p.UnitPrice, boolInt(p.Found), p.Meter, p.Product,
		usageMicros(p.EffectiveAt), usageMicros(p.FetchedAt), p.FetchedBy)
	if err != nil {
		return fmt.Errorf("statedb: cache the price of %s in %s: %w", p.SKU, p.Region, classifyDriverErr(err))
	}
	return nil
}

// ── estimates ─────────────────────────────────────────────────────────────────

// CloudNodeState is where one node's estimates stand, as AdvanceCloudEstimate
// hands it to its step.
type CloudNodeState struct {
	// EstimatedTo is how far the node's hours have been estimated; zero when
	// none have.
	EstimatedTo time.Time
	// Billed reports whether the cloud's figures stand in for an estimate of
	// pool's day already: the scope asked about the day for the last time,
	// or the ledger holds a billed figure of the pool's for it. It reads the
	// transaction the step runs in.
	Billed func(scope, pool string, day time.Time) (bool, error)
}

// CloudNodeWrite is what one advance of a node's estimates writes.
type CloudNodeWrite struct {
	// EstimatedTo is where the node's cursor moves to; never back.
	EstimatedTo time.Time
	Estimates   []CloudEstimate
	// Events are the estimates' events, the ones Estimates name.
	Events []UsageEvent
}

const cloudEstimateColumns = `event_id, provider, pool_id, node_uid, node_name, customer_id, resource_id, vm_size,
	region, day, from_at, to_at, hours, unit_price, priced, recorded_at, reversal_id, reversed_at, reversed_scope`

func scanCloudEstimate(row rowScanner) (CloudEstimate, error) {
	var e CloudEstimate
	var day, from, to, recorded, reversed int64
	var priced int
	err := row.Scan(&e.EventID, &e.Provider, &e.PoolID, &e.NodeUID, &e.NodeName, &e.CustomerID, &e.ResourceID,
		&e.VMSize, &e.Region, &day, &from, &to, &e.Hours, &e.UnitPrice, &priced, &recorded, &e.ReversalID, &reversed,
		&e.ReversedScope)
	if err != nil {
		return CloudEstimate{}, err
	}
	e.Day, e.From, e.To, e.RecordedAt, e.ReversedAt = cloudDayTime(day), usageTime(from), usageTime(to),
		usageTime(recorded), usageTime(reversed)
	e.Priced = priced != 0
	return e, nil
}

// billedInTx answers CloudNodeState.Billed, reading tx.
func billedInTx(tx *sql.Tx, provider string) func(scope, pool string, day time.Time) (bool, error) {
	seen := map[string]bool{}
	return func(scope, pool string, day time.Time) (bool, error) {
		key := scope + "\x00" + pool + "\x00" + fmt.Sprint(cloudDay(day))
		if v, ok := seen[key]; ok {
			return v, nil
		}
		billed := false
		if scope != "" {
			var final int64
			err := tx.QueryRow(`SELECT final_at FROM cloud_cost_days WHERE provider = ? AND scope = ? AND day = ?`,
				provider, scope, cloudDay(day)).Scan(&final)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return false, fmt.Errorf("statedb: read whether %s is billed for %s: %w", scope,
					day.UTC().Format("2006-01-02"), classifyDriverErr(err))
			}
			billed = final != 0
		}
		if !billed && pool != "" {
			var n int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM cloud_cost_postings WHERE provider = ? AND day = ? AND pool_id = ?
				AND kind = 'cloud_cost_actual' AND event_id != ''`, provider, cloudDay(day), pool).Scan(&n); err != nil {
				return false, fmt.Errorf("statedb: read whether pool %s is billed for %s: %w", pool,
					day.UTC().Format("2006-01-02"), classifyDriverErr(err))
			}
			billed = n > 0
		}
		seen[key] = billed
		return billed, nil
	}
}

// AdvanceCloudEstimate reads where node nodeUID of pool poolID stands, asks
// step what to estimate from there, and writes it — the estimates, their
// events and the node's new position — in one transaction. step answering
// false writes nothing. It returns which of the step's events this call wrote.
//
// step runs with this handle's lock held and must not use the handle.
func (d *DB) AdvanceCloudEstimate(provider, poolID, nodeUID string, step func(CloudNodeState) (CloudNodeWrite, bool)) ([]bool, error) {
	if strings.TrimSpace(provider) == "" || strings.TrimSpace(poolID) == "" || strings.TrimSpace(nodeUID) == "" {
		return nil, errors.New("statedb: an estimate needs a provider, a pool and a node")
	}
	var inserted []bool
	err := d.usageTx("estimate a node's hours", func(tx *sql.Tx) error {
		var to int64
		err := tx.QueryRow(`SELECT estimated_to FROM cloud_cost_estimate_cursors WHERE provider = ? AND pool_id = ?
			AND node_uid = ?`, provider, poolID, nodeUID).Scan(&to)
		had := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("statedb: read how far node %s is estimated: %w", nodeUID, classifyDriverErr(err))
		}
		next, ok := step(CloudNodeState{EstimatedTo: usageTime(to), Billed: billedInTx(tx, provider)})
		if !ok {
			return nil
		}
		nextTo := usageMicros(next.EstimatedTo)
		if nextTo < to {
			return fmt.Errorf("statedb: the estimate of node %s cannot go back from %s to %s", nodeUID,
				usageTime(to).Format(time.RFC3339Nano), next.EstimatedTo.Format(time.RFC3339Nano))
		}
		now := usageMicros(time.Now())
		if had {
			res, err := tx.Exec(`UPDATE cloud_cost_estimate_cursors SET estimated_to = ?, updated_at = ?
				WHERE provider = ? AND pool_id = ? AND node_uid = ? AND estimated_to = ?`, nextTo, now, provider,
				poolID, nodeUID, to)
			if err != nil {
				return fmt.Errorf("statedb: move the estimate of node %s: %w", nodeUID, classifyDriverErr(err))
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return fmt.Errorf("statedb: the estimate of node %s moved while it was advanced", nodeUID)
			}
		} else if _, err := tx.Exec(`INSERT INTO cloud_cost_estimate_cursors(provider, pool_id, node_uid, estimated_to,
			updated_at) VALUES(?,?,?,?,?)`, provider, poolID, nodeUID, nextTo, now); err != nil {
			return fmt.Errorf("statedb: start the estimate of node %s: %w", nodeUID, classifyDriverErr(err))
		}
		for _, e := range next.Estimates {
			if strings.TrimSpace(e.EventID) == "" || !e.To.After(e.From) {
				return fmt.Errorf("statedb: an estimate of node %s needs an event and a stretch of time", nodeUID)
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO cloud_cost_estimates(`+cloudEstimateColumns+`)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, e.EventID, provider, poolID, nodeUID, e.NodeName,
				e.CustomerID, e.ResourceID, e.VMSize, e.Region, cloudDay(e.From), usageMicros(e.From), usageMicros(e.To),
				e.Hours, e.UnitPrice, boolInt(e.Priced), usageMicros(e.RecordedAt), "", 0, ""); err != nil {
				return fmt.Errorf("statedb: record an estimate of node %s: %w", nodeUID, classifyDriverErr(err))
			}
		}
		inserted, err = insertUsageEventsTx(tx, next.Events)
		return err
	})
	if err != nil {
		return nil, err
	}
	return inserted, nil
}

// CloudEstimateFilter narrows ListCloudEstimates.
type CloudEstimateFilter struct {
	Provider   string
	CustomerID string
	// From and To bound the estimates' days: [From, To). Zero leaves a side
	// open.
	From, To time.Time
	// StandingOnly selects the estimates no billed figure replaced.
	StandingOnly bool
	// Limit bounds the rows; 0 is 100,000.
	Limit int
}

// ListCloudEstimates returns the estimates f selects, oldest first.
func (d *DB) ListCloudEstimates(f CloudEstimateFilter) ([]CloudEstimate, error) {
	where, args := []string{"1=1"}, []any{}
	if f.Provider != "" {
		where, args = append(where, "provider = ?"), append(args, f.Provider)
	}
	if f.CustomerID != "" {
		where, args = append(where, "customer_id = ?"), append(args, f.CustomerID)
	}
	if !f.From.IsZero() {
		where, args = append(where, "day >= ?"), append(args, cloudDay(f.From))
	}
	if !f.To.IsZero() {
		where, args = append(where, "day < ?"), append(args, cloudDay(f.To))
	}
	if f.StandingOnly {
		where = append(where, "reversal_id = ''")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100000
	}
	args = append(args, limit)
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+cloudEstimateColumns+` FROM cloud_cost_estimates WHERE `+
		strings.Join(where, " AND ")+` ORDER BY from_at, pool_id, node_uid LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list cloud cost estimates: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CloudEstimate
	for rows.Next() {
		e, err := scanCloudEstimate(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a cloud cost estimate: %w", classifyDriverErr(err))
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list cloud cost estimates: %w", classifyDriverErr(err))
	}
	return out, nil
}

// ── a day of billed figures ───────────────────────────────────────────────────

// CloudDayState is what stands for one scope and day, as ApplyCloudDay hands
// it to its plan.
type CloudDayState struct {
	// Day is the day's row; ok false when no sync asked about it before.
	Day   CloudCostDay
	DayOK bool
	// Postings are what the ledger holds for the day.
	Postings []CloudPosting
	// Estimates are the day's estimates no billed figure replaced yet, of
	// every scope: the plan picks those whose resources the scope bills.
	Estimates []CloudEstimate
	// Lines are the day's billed lines as the syncs of every scope left
	// them.
	Lines []CloudCostLine
}

// CloudDayWrite is what one sync of a day writes.
type CloudDayWrite struct {
	// Day is the day's row as it stands afterwards.
	Day CloudCostDay
	// ReplaceLines replaces the day's billed lines with Lines: every line of
	// the day not among them is deleted, whichever scope reported it. False
	// keeps the lines as they are — a sync that found nothing for the day
	// leaves what the last one found.
	ReplaceLines bool
	Lines        []CloudCostLine
	// Postings are written over the rows of the same key.
	Postings []CloudPosting
	// Reversed marks estimates reversed.
	Reversed []CloudEstimateReversal
	// Events are the reversals and postings.
	Events []UsageEvent
}

const cloudPostingColumns = `provider, scope, day, customer_id, pool_id, currency, kind, revision, amount, usd_rate,
	markup_percent, event_id, posted_at`

func scanCloudPosting(row rowScanner) (CloudPosting, error) {
	var p CloudPosting
	var day, posted int64
	err := row.Scan(&p.Provider, &p.Scope, &day, &p.CustomerID, &p.PoolID, &p.Currency, &p.Kind, &p.Revision,
		&p.Amount, &p.USDRate, &p.MarkupPercent, &p.EventID, &posted)
	if err != nil {
		return CloudPosting{}, err
	}
	p.Day, p.PostedAt = cloudDayTime(day), usageTime(posted)
	return p, nil
}

const cloudLineColumns = `provider, scope, day, resource_id, customer_tag, pool_tag, currency, cost, cost_usd,
	usd_known, customer_id, pool_id, attribution, synced_at`

func scanCloudLine(row rowScanner) (CloudCostLine, error) {
	var l CloudCostLine
	var day, synced int64
	var known int
	err := row.Scan(&l.Provider, &l.Scope, &day, &l.ResourceID, &l.CustomerTag, &l.PoolTag, &l.Currency, &l.Cost,
		&l.CostUSD, &known, &l.CustomerID, &l.PoolID, &l.Attribution, &synced)
	if err != nil {
		return CloudCostLine{}, err
	}
	l.Day, l.SyncedAt, l.USDKnown = cloudDayTime(day), usageTime(synced), known != 0
	return l, nil
}

const cloudDayColumns = `provider, scope, day, covered_at, final_at, synced_at, revision, lines`

func scanCloudDay(row rowScanner) (CloudCostDay, error) {
	var c CloudCostDay
	var day, covered, final, synced int64
	err := row.Scan(&c.Provider, &c.Scope, &day, &covered, &final, &synced, &c.Revision, &c.Lines)
	if err != nil {
		return CloudCostDay{}, err
	}
	c.Day, c.CoveredAt, c.FinalAt, c.SyncedAt = cloudDayTime(day), usageTime(covered), usageTime(final), usageTime(synced)
	return c, nil
}

// ApplyCloudDay reads what stands for scope's day, asks plan what to write,
// and writes it — the day's lines, postings, estimate reversals, events and
// row — in one transaction. plan answering false writes nothing. It returns
// which of the plan's events this call wrote.
//
// plan runs with this handle's lock held and must not use the handle.
func (d *DB) ApplyCloudDay(provider, scope string, day time.Time, plan func(CloudDayState) (CloudDayWrite, bool)) ([]bool, error) {
	if strings.TrimSpace(provider) == "" || strings.TrimSpace(scope) == "" || day.IsZero() {
		return nil, errors.New("statedb: a day of billed figures needs a provider, a scope and a day")
	}
	dayKey := cloudDay(day)
	var inserted []bool
	err := d.usageTx("record a day of billed cloud cost", func(tx *sql.Tx) error {
		var st CloudDayState
		dr, err := scanCloudDay(tx.QueryRow(`SELECT `+cloudDayColumns+` FROM cloud_cost_days WHERE provider = ?
			AND scope = ? AND day = ?`, provider, scope, dayKey))
		switch {
		case err == nil:
			st.Day, st.DayOK = dr, true
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("statedb: read the billed day %s: %w", day.UTC().Format("2006-01-02"), classifyDriverErr(err))
		}
		rows, err := tx.Query(`SELECT `+cloudPostingColumns+` FROM cloud_cost_postings WHERE provider = ? AND day = ?
			ORDER BY customer_id, pool_id, currency, kind`, provider, dayKey)
		if err != nil {
			return fmt.Errorf("statedb: read the day's postings: %w", classifyDriverErr(err))
		}
		for rows.Next() {
			p, err := scanCloudPosting(rows)
			if err != nil {
				rows.Close()
				return fmt.Errorf("statedb: scan a posting: %w", classifyDriverErr(err))
			}
			st.Postings = append(st.Postings, p)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("statedb: read the day's postings: %w", classifyDriverErr(err))
		}
		rows, err = tx.Query(`SELECT `+cloudEstimateColumns+` FROM cloud_cost_estimates WHERE provider = ? AND day = ?
			AND reversal_id = '' ORDER BY from_at, pool_id, node_uid`, provider, dayKey)
		if err != nil {
			return fmt.Errorf("statedb: read the day's estimates: %w", classifyDriverErr(err))
		}
		for rows.Next() {
			e, err := scanCloudEstimate(rows)
			if err != nil {
				rows.Close()
				return fmt.Errorf("statedb: scan an estimate: %w", classifyDriverErr(err))
			}
			st.Estimates = append(st.Estimates, e)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("statedb: read the day's estimates: %w", classifyDriverErr(err))
		}

		rows, err = tx.Query(`SELECT `+cloudLineColumns+` FROM cloud_cost_lines WHERE provider = ? AND day = ?
			ORDER BY resource_id, customer_tag, pool_tag, currency`, provider, dayKey)
		if err != nil {
			return fmt.Errorf("statedb: read the day's billed lines: %w", classifyDriverErr(err))
		}
		for rows.Next() {
			l, err := scanCloudLine(rows)
			if err != nil {
				rows.Close()
				return fmt.Errorf("statedb: scan a billed line: %w", classifyDriverErr(err))
			}
			st.Lines = append(st.Lines, l)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("statedb: read the day's billed lines: %w", classifyDriverErr(err))
		}

		w, ok := plan(st)
		if !ok {
			return nil
		}
		syncedAt := usageMicros(w.Day.SyncedAt)
		if w.ReplaceLines {
			if err := replaceCloudLinesTx(tx, provider, scope, dayKey, syncedAt, w.Lines); err != nil {
				return err
			}
		}
		for _, p := range w.Postings {
			if _, err := tx.Exec(`INSERT INTO cloud_cost_postings(`+cloudPostingColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
				ON CONFLICT(provider, day, customer_id, pool_id, currency, kind) DO UPDATE SET
					scope = excluded.scope, revision = excluded.revision, amount = excluded.amount,
					usd_rate = excluded.usd_rate, markup_percent = excluded.markup_percent,
					event_id = excluded.event_id, posted_at = excluded.posted_at`,
				provider, scope, dayKey, p.CustomerID, p.PoolID, p.Currency, p.Kind, p.Revision, p.Amount, p.USDRate,
				p.MarkupPercent, p.EventID, usageMicros(p.PostedAt)); err != nil {
				return fmt.Errorf("statedb: record a posting for %s: %w", p.CustomerID, classifyDriverErr(err))
			}
		}
		for _, r := range w.Reversed {
			res, err := tx.Exec(`UPDATE cloud_cost_estimates SET reversal_id = ?, reversed_at = ?, reversed_scope = ?
				WHERE event_id = ? AND reversal_id = ''`, r.ReversalID, usageMicros(r.At), r.Scope, r.EventID)
			if err != nil {
				return fmt.Errorf("statedb: mark estimate %s reversed: %w", r.EventID, classifyDriverErr(err))
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				// Under the write lock nothing else reversed it; a miss is a
				// row that is not what was just read.
				return fmt.Errorf("statedb: estimate %s was reversed while the day was recorded", r.EventID)
			}
		}
		if _, err := tx.Exec(`INSERT INTO cloud_cost_days(`+cloudDayColumns+`) VALUES(?,?,?,?,?,?,?,?)
			ON CONFLICT(provider, scope, day) DO UPDATE SET covered_at = excluded.covered_at,
				final_at = excluded.final_at, synced_at = excluded.synced_at, revision = excluded.revision,
				lines = excluded.lines`,
			provider, scope, dayKey, usageMicros(w.Day.CoveredAt), usageMicros(w.Day.FinalAt), syncedAt, w.Day.Revision,
			w.Day.Lines); err != nil {
			return fmt.Errorf("statedb: record the billed day %s: %w", day.UTC().Format("2006-01-02"), classifyDriverErr(err))
		}
		inserted, err = insertUsageEventsTx(tx, w.Events)
		return err
	})
	if err != nil {
		return nil, err
	}
	return inserted, nil
}

// replaceCloudLinesTx replaces the day's billed lines with lines, inside tx —
// each under its own scope, or scope when it names none:
// the lines first, then those the sync no longer found — an upsert followed by
// a delete of what is absent, never a delete that runs before the insert
// (tests/arch's rule against replacing rows).
func replaceCloudLinesTx(tx *sql.Tx, provider, scope string, dayKey, syncedAt int64, lines []CloudCostLine) error {
	keep := make(map[string]bool, len(lines))
	for _, l := range lines {
		// A line another scope reported keeps its scope and the time it was
		// read.
		lineScope, lineSynced := scope, syncedAt
		if strings.TrimSpace(l.Scope) != "" {
			lineScope = l.Scope
		}
		if !l.SyncedAt.IsZero() {
			lineSynced = usageMicros(l.SyncedAt)
		}
		if _, err := tx.Exec(`INSERT INTO cloud_cost_lines(`+cloudLineColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(provider, day, resource_id, customer_tag, pool_tag, currency) DO UPDATE SET
				scope = excluded.scope, cost = excluded.cost, cost_usd = excluded.cost_usd,
				usd_known = excluded.usd_known, customer_id = excluded.customer_id, pool_id = excluded.pool_id,
				attribution = excluded.attribution, synced_at = excluded.synced_at`,
			provider, lineScope, dayKey, l.ResourceID, l.CustomerTag, l.PoolTag, l.Currency, l.Cost, l.CostUSD,
			boolInt(l.USDKnown), l.CustomerID, l.PoolID, l.Attribution, lineSynced); err != nil {
			return fmt.Errorf("statedb: record a billed line of %s: %w", l.ResourceID, classifyDriverErr(err))
		}
		keep[l.ResourceID+"\x00"+l.CustomerTag+"\x00"+l.PoolTag+"\x00"+l.Currency] = true
	}
	stale, err := tx.Query(`SELECT resource_id, customer_tag, pool_tag, currency FROM cloud_cost_lines
		WHERE provider = ? AND day = ?`, provider, dayKey)
	if err != nil {
		return fmt.Errorf("statedb: read the day's billed lines: %w", classifyDriverErr(err))
	}
	var gone [][4]string
	for stale.Next() {
		var k [4]string
		if err := stale.Scan(&k[0], &k[1], &k[2], &k[3]); err != nil {
			stale.Close()
			return fmt.Errorf("statedb: scan a billed line: %w", classifyDriverErr(err))
		}
		if !keep[k[0]+"\x00"+k[1]+"\x00"+k[2]+"\x00"+k[3]] {
			gone = append(gone, k)
		}
	}
	if err := stale.Close(); err != nil {
		return fmt.Errorf("statedb: read the day's billed lines: %w", classifyDriverErr(err))
	}
	for _, k := range gone {
		if _, err := tx.Exec(`DELETE FROM cloud_cost_lines WHERE provider = ? AND day = ? AND resource_id = ?
			AND customer_tag = ? AND pool_tag = ? AND currency = ?`, provider, dayKey, k[0], k[1], k[2], k[3]); err != nil {
			return fmt.Errorf("statedb: drop a billed line of %s: %w", k[0], classifyDriverErr(err))
		}
	}
	return nil
}

// EarliestUnfinalCloudDay returns the earliest day since since that scope
// reported figures for and that was not yet asked about for the last time; ok
// is false when there is none.
func (d *DB) EarliestUnfinalCloudDay(provider, scope string, since time.Time) (time.Time, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var day sql.NullInt64
	err := d.conn.QueryRow(`SELECT MIN(day) FROM cloud_cost_days WHERE provider = ? AND scope = ? AND covered_at != 0
		AND final_at = 0 AND day >= ?`, provider, scope, cloudDay(since)).Scan(&day)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("statedb: read the days of %s not yet asked about for the last time: %w",
			scope, classifyDriverErr(err))
	}
	if !day.Valid {
		return time.Time{}, false, nil
	}
	return cloudDayTime(day.Int64), true, nil
}

// ListCloudCostDays returns the days of scope that syncs asked about in
// [from, to), oldest first; every scope's when scope is "".
func (d *DB) ListCloudCostDays(provider, scope string, from, to time.Time) ([]CloudCostDay, error) {
	where, args := []string{"provider = ?"}, []any{provider}
	if scope != "" {
		where, args = append(where, "scope = ?"), append(args, scope)
	}
	if !from.IsZero() {
		where, args = append(where, "day >= ?"), append(args, cloudDay(from))
	}
	if !to.IsZero() {
		where, args = append(where, "day < ?"), append(args, cloudDay(to))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+cloudDayColumns+` FROM cloud_cost_days WHERE `+strings.Join(where, " AND ")+
		` ORDER BY day, scope`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list billed days: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CloudCostDay
	for rows.Next() {
		c, err := scanCloudDay(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a billed day: %w", classifyDriverErr(err))
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list billed days: %w", classifyDriverErr(err))
	}
	return out, nil
}

// CloudPostingFilter narrows ListCloudPostings and ListCloudCostLines.
type CloudPostingFilter struct {
	Provider   string
	CustomerID string
	// From and To bound the days: [From, To). Zero leaves a side open.
	From, To time.Time
	// Limit bounds the rows; 0 is 100,000.
	Limit int
}

func (f CloudPostingFilter) where() ([]string, []any) {
	where, args := []string{"1=1"}, []any{}
	if f.Provider != "" {
		where, args = append(where, "provider = ?"), append(args, f.Provider)
	}
	if f.CustomerID != "" {
		where, args = append(where, "customer_id = ?"), append(args, f.CustomerID)
	}
	if !f.From.IsZero() {
		where, args = append(where, "day >= ?"), append(args, cloudDay(f.From))
	}
	if !f.To.IsZero() {
		where, args = append(where, "day < ?"), append(args, cloudDay(f.To))
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100000
	}
	return where, append(args, limit)
}

// ListCloudPostings returns the postings f selects, by day.
func (d *DB) ListCloudPostings(f CloudPostingFilter) ([]CloudPosting, error) {
	where, args := f.where()
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+cloudPostingColumns+` FROM cloud_cost_postings WHERE `+
		strings.Join(where, " AND ")+` ORDER BY day, customer_id, pool_id, currency, kind LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list cloud cost postings: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CloudPosting
	for rows.Next() {
		p, err := scanCloudPosting(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a cloud cost posting: %w", classifyDriverErr(err))
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list cloud cost postings: %w", classifyDriverErr(err))
	}
	return out, nil
}

// ListCloudCostLines returns the billed lines f selects, by day and resource.
func (d *DB) ListCloudCostLines(f CloudPostingFilter) ([]CloudCostLine, error) {
	where, args := f.where()
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+cloudLineColumns+` FROM cloud_cost_lines WHERE `+
		strings.Join(where, " AND ")+` ORDER BY day, customer_id, resource_id LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list billed lines: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CloudCostLine
	for rows.Next() {
		l, err := scanCloudLine(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a billed line: %w", classifyDriverErr(err))
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list billed lines: %w", classifyDriverErr(err))
	}
	return out, nil
}

// CloudPostedTotals sums provider's standing postings of customerID and kind
// on the days in [from, to), by currency.
func (d *DB) CloudPostedTotals(provider, customerID, kind string, from, to time.Time) (map[string]float64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT currency, SUM(amount) FROM cloud_cost_postings WHERE provider = ?
		AND customer_id = ? AND kind = ? AND day >= ? AND day < ? AND event_id != '' GROUP BY currency
		ORDER BY currency`, provider, customerID, kind, cloudDay(from), cloudDay(to))
	if err != nil {
		return nil, fmt.Errorf("statedb: sum the postings of %s: %w", customerID, classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	out := map[string]float64{}
	for rows.Next() {
		var currency string
		var amount float64
		if err := rows.Scan(&currency, &amount); err != nil {
			return nil, fmt.Errorf("statedb: scan the postings of %s: %w", customerID, classifyDriverErr(err))
		}
		out[currency] = amount
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: sum the postings of %s: %w", customerID, classifyDriverErr(err))
	}
	return out, nil
}

// ── sums for reports ──────────────────────────────────────────────────────────

// CloudEstimateTotal is one customer's estimates of one day: those still
// standing, or those a billed figure replaced.
type CloudEstimateTotal struct {
	CustomerID    string
	Day           time.Time
	Standing      bool
	Hours         float64
	USD           float64
	UnpricedHours float64
}

// CloudEstimateTotals sums provider's estimates on the days in [from, to), of
// customerID or of every customer when it is "", by customer, day and whether
// they stand.
func (d *DB) CloudEstimateTotals(provider, customerID string, from, to time.Time) ([]CloudEstimateTotal, error) {
	where, args := []string{"provider = ?", "day >= ?", "day < ?"}, []any{provider, cloudDay(from), cloudDay(to)}
	if customerID != "" {
		where, args = append(where, "customer_id = ?"), append(args, customerID)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT customer_id, day, reversal_id = '', SUM(hours), SUM(hours * unit_price),
		SUM(CASE WHEN priced = 0 THEN hours ELSE 0 END) FROM cloud_cost_estimates WHERE `+strings.Join(where, " AND ")+
		` GROUP BY customer_id, day, reversal_id = '' ORDER BY customer_id, day`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: sum cloud cost estimates: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CloudEstimateTotal
	for rows.Next() {
		var t CloudEstimateTotal
		var day int64
		var standing int
		if err := rows.Scan(&t.CustomerID, &day, &standing, &t.Hours, &t.USD, &t.UnpricedHours); err != nil {
			return nil, fmt.Errorf("statedb: scan cloud cost estimates: %w", classifyDriverErr(err))
		}
		t.Day, t.Standing = cloudDayTime(day), standing != 0
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: sum cloud cost estimates: %w", classifyDriverErr(err))
	}
	return out, nil
}

// CloudPostingTotal is one customer's standing billed figures of one kind and
// currency on one day.
type CloudPostingTotal struct {
	CustomerID string
	Day        time.Time
	Currency   string
	Kind       string
	Amount     float64
	USD        float64
	// USDKnown is false when some of it has no USD rate.
	USDKnown bool
	// MarkupMin and MarkupMax are the markup percentages it was charged at.
	MarkupMin, MarkupMax float64
}

// CloudPostingTotals sums provider's standing postings on the days in
// [from, to), of customerID or of every customer when it is "", by customer,
// day, currency and kind.
func (d *DB) CloudPostingTotals(provider, customerID string, from, to time.Time) ([]CloudPostingTotal, error) {
	where, args := []string{"provider = ?", "day >= ?", "day < ?", "event_id != ''"},
		[]any{provider, cloudDay(from), cloudDay(to)}
	if customerID != "" {
		where, args = append(where, "customer_id = ?"), append(args, customerID)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT customer_id, day, currency, kind, SUM(amount), SUM(amount * usd_rate),
		MIN(usd_rate > 0), MIN(markup_percent), MAX(markup_percent) FROM cloud_cost_postings WHERE `+
		strings.Join(where, " AND ")+` GROUP BY customer_id, day, currency, kind ORDER BY customer_id, day, currency, kind`,
		args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: sum cloud cost postings: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CloudPostingTotal
	for rows.Next() {
		var t CloudPostingTotal
		var day int64
		var known int
		if err := rows.Scan(&t.CustomerID, &day, &t.Currency, &t.Kind, &t.Amount, &t.USD, &known, &t.MarkupMin,
			&t.MarkupMax); err != nil {
			return nil, fmt.Errorf("statedb: scan cloud cost postings: %w", classifyDriverErr(err))
		}
		t.Day, t.USDKnown = cloudDayTime(day), known != 0
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: sum cloud cost postings: %w", classifyDriverErr(err))
	}
	return out, nil
}

// CloudLineTotal is the billed lines of one attribution and currency.
type CloudLineTotal struct {
	Attribution string
	Currency    string
	Cost        float64
	CostUSD     float64
	USDKnown    bool
	Lines       int
}

// CloudLineTotals sums provider's billed lines attributed to customerID on the
// days in [from, to), by attribution and currency.
func (d *DB) CloudLineTotals(provider, customerID string, from, to time.Time) ([]CloudLineTotal, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT attribution, currency, SUM(cost), SUM(cost_usd), MIN(usd_known), COUNT(*)
		FROM cloud_cost_lines WHERE provider = ? AND customer_id = ? AND day >= ? AND day < ?
		GROUP BY attribution, currency ORDER BY attribution, currency`, provider, customerID, cloudDay(from), cloudDay(to))
	if err != nil {
		return nil, fmt.Errorf("statedb: sum billed lines: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CloudLineTotal
	for rows.Next() {
		var t CloudLineTotal
		var known int
		if err := rows.Scan(&t.Attribution, &t.Currency, &t.Cost, &t.CostUSD, &known, &t.Lines); err != nil {
			return nil, fmt.Errorf("statedb: scan billed lines: %w", classifyDriverErr(err))
		}
		t.USDKnown = known != 0
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: sum billed lines: %w", classifyDriverErr(err))
	}
	return out, nil
}

// LargestCloudLines returns provider's limit largest billed lines attributed
// to customerID on the days in [from, to).
func (d *DB) LargestCloudLines(provider, customerID string, from, to time.Time, limit int) ([]CloudCostLine, error) {
	if limit <= 0 {
		limit = 20
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+cloudLineColumns+` FROM cloud_cost_lines WHERE provider = ? AND customer_id = ?
		AND day >= ? AND day < ? ORDER BY cost DESC, day, resource_id LIMIT ?`, provider, customerID, cloudDay(from),
		cloudDay(to), limit)
	if err != nil {
		return nil, fmt.Errorf("statedb: list the largest billed lines: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CloudCostLine
	for rows.Next() {
		l, err := scanCloudLine(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a billed line: %w", classifyDriverErr(err))
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list the largest billed lines: %w", classifyDriverErr(err))
	}
	return out, nil
}

// ── sync state ────────────────────────────────────────────────────────────────

const cloudSyncColumns = `provider, scope, first_attempt_at, last_attempt_at, last_success_at, last_error, last_by,
	last_from, last_to, last_lines, throttled, retry_at`

func scanCloudSync(row rowScanner) (CloudCostSync, error) {
	var s CloudCostSync
	var first, attempt, success, from, to, retry int64
	err := row.Scan(&s.Provider, &s.Scope, &first, &attempt, &success, &s.LastError, &s.LastBy, &from, &to,
		&s.LastLines, &s.Throttled, &retry)
	if err != nil {
		return CloudCostSync{}, err
	}
	s.FirstAttemptAt, s.LastAttemptAt, s.LastSuccessAt = usageTime(first), usageTime(attempt), usageTime(success)
	s.LastFrom, s.LastTo, s.RetryAt = cloudDayTime(from), cloudDayTime(to), usageTime(retry)
	return s, nil
}

// GetCloudCostSync returns how provider's syncs of scope went; ok is false
// when none was attempted.
func (d *DB) GetCloudCostSync(provider, scope string) (CloudCostSync, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s, err := scanCloudSync(d.conn.QueryRow(`SELECT `+cloudSyncColumns+` FROM cloud_cost_syncs WHERE provider = ?
		AND scope = ?`, provider, scope))
	if errors.Is(err, sql.ErrNoRows) {
		return CloudCostSync{}, false, nil
	}
	if err != nil {
		return CloudCostSync{}, false, fmt.Errorf("statedb: read the cloud cost sync of %s: %w", scope, classifyDriverErr(err))
	}
	return s, true, nil
}

// ListCloudCostSyncs returns every provider's and scope's sync state.
func (d *DB) ListCloudCostSyncs() ([]CloudCostSync, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT ` + cloudSyncColumns + ` FROM cloud_cost_syncs ORDER BY provider, scope`)
	if err != nil {
		return nil, fmt.Errorf("statedb: list cloud cost syncs: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CloudCostSync
	for rows.Next() {
		s, err := scanCloudSync(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a cloud cost sync: %w", classifyDriverErr(err))
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list cloud cost syncs: %w", classifyDriverErr(err))
	}
	return out, nil
}

// RecordCloudCostAttempt notes that a sync of scope started at at.
func (d *DB) RecordCloudCostAttempt(provider, scope string, at time.Time, by string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec(`INSERT INTO cloud_cost_syncs(provider, scope, first_attempt_at, last_attempt_at, last_by)
		VALUES(?,?,?,?,?) ON CONFLICT(provider, scope) DO UPDATE SET last_attempt_at = excluded.last_attempt_at,
			last_by = excluded.last_by`, provider, scope, usageMicros(at), usageMicros(at), by)
	if err != nil {
		return fmt.Errorf("statedb: record a cloud cost sync of %s: %w", scope, classifyDriverErr(err))
	}
	return nil
}

// RecordCloudCostOutcome records how the sync of scope started at attempt
// ended, at finished: syncErr nil for one that finished, covering the days
// [from, to) and finding lines billed lines; throttled is how often it was
// told to wait, and retryAt, for a sync the cloud asked to wait, the earliest
// the next may start. A failure keeps the last success's record. A sync
// another one started since records nothing: the later attempt's outcome is
// the one that stands.
func (d *DB) RecordCloudCostOutcome(provider, scope string, attempt, finished time.Time, syncErr error, from, to time.Time,
	lines, throttled int, retryAt time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var err error
	if syncErr == nil {
		_, err = d.conn.Exec(`UPDATE cloud_cost_syncs SET last_success_at = ?, last_error = '', last_from = ?,
			last_to = ?, last_lines = ?, throttled = ?, retry_at = 0 WHERE provider = ? AND scope = ?
			AND last_attempt_at = ?`,
			usageMicros(finished), cloudDay(from), cloudDay(to), lines, throttled, provider, scope, usageMicros(attempt))
	} else {
		msg := syncErr.Error()
		if len(msg) > 2000 {
			msg = msg[:2000]
		}
		_, err = d.conn.Exec(`UPDATE cloud_cost_syncs SET last_error = ?, throttled = ?, retry_at = ? WHERE provider = ?
			AND scope = ? AND last_attempt_at = ?`, msg, throttled, usageMicros(retryAt), provider, scope,
			usageMicros(attempt))
	}
	if err != nil {
		return fmt.Errorf("statedb: record how a cloud cost sync of %s ended: %w", scope, classifyDriverErr(err))
	}
	return nil
}

// ── retention ─────────────────────────────────────────────────────────────────

// PruneCloudCost deletes the cloud cost record of days before cutoff — its
// estimates, billed lines, postings and days — and the cursors of nodes
// estimated no further than cutoff, in batches, and returns how many rows went
// or, with dryRun, would. The usage events they decided are the ledger's, kept
// by its own retention; what is deleted here is what a sync or an estimate
// would read to decide a day again, so neither is ever asked about a day this
// old (pkg/cloudcost keeps their windows inside it).
func (d *DB) PruneCloudCost(cutoff time.Time, dryRun bool) (int, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	day := cloudDay(cutoff)
	total := 0
	for _, step := range []struct {
		table, selects string
		cut            int64
	}{
		{"cloud_cost_estimates", `rowid IN (SELECT rowid FROM cloud_cost_estimates WHERE day < ? ORDER BY day LIMIT ?)`, day},
		{"cloud_cost_lines", `rowid IN (SELECT rowid FROM cloud_cost_lines WHERE day < ? ORDER BY day LIMIT ?)`, day},
		{"cloud_cost_postings", `rowid IN (SELECT rowid FROM cloud_cost_postings WHERE day < ? ORDER BY day LIMIT ?)`, day},
		{"cloud_cost_days", `rowid IN (SELECT rowid FROM cloud_cost_days WHERE day < ? ORDER BY day LIMIT ?)`, day},
		{"cloud_cost_estimate_cursors", `rowid IN (SELECT rowid FROM cloud_cost_estimate_cursors
			WHERE estimated_to < ? ORDER BY estimated_to LIMIT ?)`, usageMicros(cutoff)},
	} {
		n, err := d.pruneUsageBatches(step.table, step.selects, step.cut, dryRun)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
