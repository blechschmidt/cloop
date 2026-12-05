package statedb

// Shared daily budgets (Task 20535). See migrations/0114_budget_shares.sql for
// the tables.
//
// Mechanical accessors only. Who may share with whom, what a cap means, and
// which budget a run's spend goes to belong to pkg/budgetshare and pkg/ui.
// This layer keeps each change to a share in the same commit as the audit row
// recording it: a share decides whose budget pays for somebody else's work,
// and one that changed with nothing on the trail is a change nobody can
// review.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// BudgetShareRow is one row of budget_shares: Owner lets Sharee's runs draw
// on Owner's daily budget, up to the caps (0 is no cap of the share's own).
type BudgetShareRow struct {
	Owner string
	// OwnerSub is the owner's identity-provider subject as of the last write,
	// "" when it was not known.
	OwnerSub      string
	Sharee        string
	DailyUSDCap   float64
	DailyTokenCap float64
	CreatedAt     time.Time
	CreatedBy     string
	UpdatedAt     time.Time
}

// BudgetShareUse is what a sharee drew on one share in one UTC day.
type BudgetShareUse struct {
	Owner  string
	Sharee string
	Day    string
	Tokens float64
	USD    float64
}

// BudgetShareAudit builds the audit events committed together with a change
// to a share: prev is the row before the change and next the row after it,
// either nil when there was none. Returning an error aborts the change.
type BudgetShareAudit func(prev, next *BudgetShareRow) ([]*AuditEvent, error)

const budgetShareColumns = `owner, owner_sub, sharee, daily_usd_cap, daily_token_cap, created_at, created_by, updated_at`

// checkBudgetSharePair refuses a row no list may hold: one naming nobody, or a
// person sharing with themselves. pkg/ui is where a pair is judged; this is
// the floor under it.
func checkBudgetSharePair(owner, sharee string) error {
	switch {
	case owner == "" || sharee == "":
		return errors.New("statedb: a budget share needs an owner and a person to share with")
	case owner == sharee:
		return fmt.Errorf("statedb: %s cannot share a budget with themselves", owner)
	}
	return nil
}

// checkBudgetShareCap refuses a cap no budget can be held to.
func checkBudgetShareCap(name string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return fmt.Errorf("statedb: a budget share's %s must be a finite number of zero or more", name)
	}
	return nil
}

// PutBudgetShare records row — a new share, or new caps on an existing one —
// and returns the row as stored. created reports whether the share is new.
// The row is updated in place rather than replaced, so its creation time and
// creator survive a change of caps. maxPerOwner, when above zero, refuses a
// new share once the owner already holds that many.
func (d *DB) PutBudgetShare(row BudgetShareRow, maxPerOwner int, audit BudgetShareAudit) (BudgetShareRow, bool, error) {
	row.Owner = strings.TrimSpace(row.Owner)
	row.OwnerSub = strings.TrimSpace(row.OwnerSub)
	row.Sharee = strings.TrimSpace(row.Sharee)
	row.CreatedBy = strings.TrimSpace(row.CreatedBy)
	if err := checkBudgetSharePair(row.Owner, row.Sharee); err != nil {
		return BudgetShareRow{}, false, err
	}
	if err := checkBudgetShareCap("daily dollar cap", row.DailyUSDCap); err != nil {
		return BudgetShareRow{}, false, err
	}
	if err := checkBudgetShareCap("daily token cap", row.DailyTokenCap); err != nil {
		return BudgetShareRow{}, false, err
	}
	now := row.UpdatedAt
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

	created := false
	err := d.budgetShareTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		prev, found, err := getBudgetShareTx(tx, row.Owner, row.Sharee)
		if err != nil {
			return nil, err
		}
		if found {
			row.CreatedAt, row.CreatedBy = prev.CreatedAt, prev.CreatedBy
			row.UpdatedAt = now
			if row.OwnerSub == "" {
				row.OwnerSub = prev.OwnerSub
			}
			if _, err := tx.Exec(`UPDATE budget_shares SET daily_usd_cap = ?, daily_token_cap = ?, owner_sub = ?,
				updated_at = ? WHERE owner = ? AND sharee = ?`,
				row.DailyUSDCap, row.DailyTokenCap, row.OwnerSub, budgetShareTime(now), row.Owner, row.Sharee); err != nil {
				return nil, fmt.Errorf("statedb: update budget share %s → %s: %w", row.Owner, row.Sharee,
					classifyDriverErr(err))
			}
			if audit == nil {
				return nil, nil
			}
			before, after := prev, row
			return audit(&before, &after)
		}
		if maxPerOwner > 0 {
			var n int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM budget_shares WHERE owner = ?`, row.Owner).Scan(&n); err != nil {
				return nil, fmt.Errorf("statedb: count budget shares: %w", classifyDriverErr(err))
			}
			if n >= maxPerOwner {
				return nil, &BudgetShareLimitError{Owner: row.Owner, Max: maxPerOwner}
			}
		}
		row.CreatedAt, row.UpdatedAt = now, now
		if _, err := tx.Exec(`INSERT INTO budget_shares (`+budgetShareColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			row.Owner, row.OwnerSub, row.Sharee, row.DailyUSDCap, row.DailyTokenCap, budgetShareTime(now), row.CreatedBy,
			budgetShareTime(now)); err != nil {
			return nil, fmt.Errorf("statedb: insert budget share %s → %s: %w", row.Owner, row.Sharee,
				classifyDriverErr(err))
		}
		created = true
		if audit == nil {
			return nil, nil
		}
		after := row
		return audit(nil, &after)
	})
	if err != nil {
		return BudgetShareRow{}, false, err
	}
	return row, created, nil
}

// BudgetShareLimitError refuses a share beyond the most one owner may hold.
type BudgetShareLimitError struct {
	Owner string
	Max   int
}

func (e *BudgetShareLimitError) Error() string {
	return fmt.Sprintf("statedb: %s already shares their budget with %d people, the most one person may", e.Owner, e.Max)
}

// RemoveBudgetShare removes the share owner made with sharee and returns it,
// or nil when there was none — in which case nothing is written and audit is
// not called.
func (d *DB) RemoveBudgetShare(owner, sharee string, audit BudgetShareAudit) (*BudgetShareRow, error) {
	owner, sharee = strings.TrimSpace(owner), strings.TrimSpace(sharee)
	if owner == "" || sharee == "" {
		return nil, errors.New("statedb: an owner and a person are required to remove a budget share")
	}
	var removed *BudgetShareRow
	err := d.budgetShareTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		prev, found, err := getBudgetShareTx(tx, owner, sharee)
		if err != nil || !found {
			return nil, err
		}
		if _, err := tx.Exec(`DELETE FROM budget_shares WHERE owner = ? AND sharee = ?`, owner, sharee); err != nil {
			return nil, fmt.Errorf("statedb: delete budget share %s → %s: %w", owner, sharee, classifyDriverErr(err))
		}
		removed = &prev
		if audit == nil {
			return nil, nil
		}
		before := prev
		return audit(&before, nil)
	})
	if err != nil {
		return nil, err
	}
	return removed, nil
}

// GetBudgetShare returns the share owner made with sharee.
func (d *DB) GetBudgetShare(owner, sharee string) (BudgetShareRow, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return getBudgetShareTx(d.conn, strings.TrimSpace(owner), strings.TrimSpace(sharee))
}

// BudgetSharesOf lists the shares owner made, by the person they name.
func (d *DB) BudgetSharesOf(owner string) ([]BudgetShareRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return queryBudgetShares(d.conn, `WHERE owner = ? ORDER BY sharee`, strings.TrimSpace(owner))
}

// BudgetSharesWith lists the shares naming any of keys — one person's
// spellings, an email and a subject — oldest first: the order a run spends
// them in once its person's own budget is gone.
func (d *DB) BudgetSharesWith(keys []string) ([]BudgetShareRow, error) {
	keys = nonEmptyKeys(keys)
	if len(keys) == 0 {
		return nil, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	where := `WHERE sharee IN (?` + strings.Repeat(`, ?`, len(keys)-1) + `)`
	args := make([]any, len(keys))
	for i, k := range keys {
		args[i] = k
	}
	rows, err := queryBudgetShares(d.conn, where, args...)
	if err != nil {
		return nil, err
	}
	// Ordered here rather than by the text column: a row another build wrote
	// may carry a timestamp of another width.
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		if a.Owner != b.Owner {
			return a.Owner < b.Owner
		}
		return a.Sharee < b.Sharee
	})
	return rows, nil
}

// ListBudgetShares lists every share on the hub, by owner and then sharee.
func (d *DB) ListBudgetShares() ([]BudgetShareRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return queryBudgetShares(d.conn, `ORDER BY owner, sharee`)
}

// AddBudgetShareUse adds what a sharee drew on owner's share to the day's
// count, and returns the day's count after it. Amounts below zero count as
// none: they come from a run's own report of its spend.
func (d *DB) AddBudgetShareUse(owner, sharee, day string, tokens, usd float64) (BudgetShareUse, error) {
	owner, sharee, day = strings.TrimSpace(owner), strings.TrimSpace(sharee), strings.TrimSpace(day)
	if err := checkBudgetSharePair(owner, sharee); err != nil {
		return BudgetShareUse{}, err
	}
	if day == "" {
		return BudgetShareUse{}, errors.New("statedb: a budget share's use needs a day")
	}
	tokens, usd = finiteNonNegative(tokens), finiteNonNegative(usd)
	d.mu.Lock()
	defer d.mu.Unlock()
	out := BudgetShareUse{Owner: owner, Sharee: sharee, Day: day}
	err := d.conn.QueryRow(`INSERT INTO budget_share_usage (owner, sharee, day, tokens, usd, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(owner, sharee, day) DO UPDATE SET
			tokens = tokens + excluded.tokens,
			usd = usd + excluded.usd,
			updated_at = excluded.updated_at
		RETURNING tokens, usd`,
		owner, sharee, day, tokens, usd, budgetShareTime(time.Now())).Scan(&out.Tokens, &out.USD)
	if err != nil {
		return BudgetShareUse{}, fmt.Errorf("statedb: count budget share use %s → %s: %w", owner, sharee,
			classifyDriverErr(err))
	}
	return out, nil
}

// BudgetShareUsesOn returns what was drawn on day on every share naming owner
// as its owner, or any of shareeKeys as its sharee, keyed by owner and
// sharee: what the Budget tab shows each side as used today.
func (d *DB) BudgetShareUsesOn(day, owner string, shareeKeys []string) (map[[2]string]BudgetShareUse, error) {
	day, owner = strings.TrimSpace(day), strings.TrimSpace(owner)
	shareeKeys = nonEmptyKeys(shareeKeys)
	out := map[[2]string]BudgetShareUse{}
	if day == "" || (owner == "" && len(shareeKeys) == 0) {
		return out, nil
	}
	var cond []string
	args := []any{day}
	if owner != "" {
		cond = append(cond, `owner = ?`)
		args = append(args, owner)
	}
	if len(shareeKeys) > 0 {
		cond = append(cond, `sharee IN (?`+strings.Repeat(`, ?`, len(shareeKeys)-1)+`)`)
		for _, k := range shareeKeys {
			args = append(args, k)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT owner, sharee, day, tokens, usd FROM budget_share_usage
		WHERE day = ? AND (`+strings.Join(cond, ` OR `)+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: read budget share use: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	for rows.Next() {
		var u BudgetShareUse
		if err := rows.Scan(&u.Owner, &u.Sharee, &u.Day, &u.Tokens, &u.USD); err != nil {
			return nil, fmt.Errorf("statedb: scan budget share use: %w", classifyDriverErr(err))
		}
		out[[2]string{u.Owner, u.Sharee}] = u
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: read budget share use: %w", classifyDriverErr(err))
	}
	return out, nil
}

// BudgetShareUseOn returns what sharee drew on owner's share on day.
func (d *DB) BudgetShareUseOn(owner, sharee, day string) (BudgetShareUse, error) {
	out := BudgetShareUse{Owner: strings.TrimSpace(owner), Sharee: strings.TrimSpace(sharee), Day: strings.TrimSpace(day)}
	d.mu.Lock()
	defer d.mu.Unlock()
	err := d.conn.QueryRow(`SELECT tokens, usd FROM budget_share_usage WHERE owner = ? AND sharee = ? AND day = ?`,
		out.Owner, out.Sharee, out.Day).Scan(&out.Tokens, &out.USD)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, fmt.Errorf("statedb: read budget share use %s → %s: %w", out.Owner, out.Sharee,
			classifyDriverErr(err))
	}
	return out, nil
}

// PruneBudgetShareUse deletes the counts of days before day (YYYY-MM-DD) and
// reports how many it deleted. A day that is over holds no share to anything.
func (d *DB) PruneBudgetShareUse(before string) (int64, error) {
	before = strings.TrimSpace(before)
	if before == "" {
		return 0, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(`DELETE FROM budget_share_usage WHERE day < ?`, before)
	if err != nil {
		return 0, fmt.Errorf("statedb: prune budget share use: %w", classifyDriverErr(err))
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// deleteBudgetSharesForIdentityTx removes every share any of keys made or is
// named on — an offboarding's half of a person's budget shares — and returns
// the rows removed.
func deleteBudgetSharesForIdentityTx(tx *sql.Tx, keys []string) ([]BudgetShareRow, error) {
	keys = nonEmptyKeys(keys)
	if len(keys) == 0 {
		return nil, nil
	}
	in := `(?` + strings.Repeat(`, ?`, len(keys)-1) + `)`
	args := make([]any, 0, 2*len(keys))
	for _, k := range keys {
		args = append(args, k)
	}
	for _, k := range keys {
		args = append(args, k)
	}
	rows, err := queryBudgetShares(tx, `WHERE owner IN `+in+` OR sharee IN `+in+` ORDER BY owner, sharee`, args...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	if _, err := tx.Exec(`DELETE FROM budget_shares WHERE owner IN `+in+` OR sharee IN `+in, args...); err != nil {
		return nil, fmt.Errorf("statedb: offboard: delete budget shares: %w", classifyDriverErr(err))
	}
	return rows, nil
}

func (d *DB) budgetShareTx(fn func(tx *sql.Tx) ([]*AuditEvent, error)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.conn.Begin()
	if err != nil {
		return fmt.Errorf("statedb: budget shares: begin: %w", classifyDriverErr(err))
	}
	defer tx.Rollback() //nolint:errcheck
	evs, err := fn(tx)
	if err != nil {
		return err
	}
	if len(evs) > 0 {
		d.assertAuditHome(evs)
		if err := appendAuditEventsTx(tx, evs); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("statedb: budget shares: commit: %w", classifyDriverErr(err))
	}
	return nil
}

// budgetShareQuerier is a connection or a transaction.
type budgetShareQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

func getBudgetShareTx(q budgetShareQuerier, owner, sharee string) (BudgetShareRow, bool, error) {
	rows, err := queryBudgetShares(q, `WHERE owner = ? AND sharee = ?`, owner, sharee)
	if err != nil {
		return BudgetShareRow{}, false, err
	}
	if len(rows) == 0 {
		return BudgetShareRow{}, false, nil
	}
	return rows[0], true, nil
}

func queryBudgetShares(q budgetShareQuerier, where string, args ...any) ([]BudgetShareRow, error) {
	rows, err := q.Query(`SELECT `+budgetShareColumns+` FROM budget_shares `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list budget shares: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []BudgetShareRow
	for rows.Next() {
		var (
			r                BudgetShareRow
			created, updated string
		)
		if err := rows.Scan(&r.Owner, &r.OwnerSub, &r.Sharee, &r.DailyUSDCap, &r.DailyTokenCap, &created, &r.CreatedBy,
			&updated); err != nil {
			return nil, fmt.Errorf("statedb: scan budget share: %w", classifyDriverErr(err))
		}
		r.CreatedAt, r.UpdatedAt = parseOptionalTime(created), parseOptionalTime(updated)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list budget shares: %w", classifyDriverErr(err))
	}
	return out, nil
}

// budgetShareTime renders t for budget_shares with a fraction of fixed width,
// so the stored text sorts as the time does.
func budgetShareTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

// nonEmptyKeys trims keys and drops the empty and repeated ones.
func nonEmptyKeys(keys []string) []string {
	seen := make(map[string]bool, len(keys))
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// finiteNonNegative is v, or 0 when v is below zero, NaN or infinite.
func finiteNonNegative(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

// SignInClaims is what one person's newest live sign-in session holds of
// their claims (Task 20535): the claims their identity provider asserted at
// sign-in, which no API token's request changes.
type SignInClaims struct {
	Subject  string
	Email    string
	Username string
	OID      string
	Groups   []string
	Roles    []string
	IssuedAt time.Time
}

// SignInClaimsFor returns the claims of the newest session, unexpired at now,
// whose owner key, email or "sub:"+subject is one of keys. It reads the
// claim columns alone; no sealed refresh token is touched.
func (d *DB) SignInClaimsFor(keys []string, now time.Time) (SignInClaims, bool, error) {
	keys = nonEmptyKeys(keys)
	if len(keys) == 0 {
		return SignInClaims{}, false, nil
	}
	in := `(?` + strings.Repeat(`, ?`, len(keys)-1) + `)`
	args := make([]any, 0, 3*len(keys))
	for range 3 {
		for _, k := range keys {
			args = append(args, k)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT subject, email, username, oid, groups_json, roles_json, issued_at, expires_at
		FROM sessions WHERE owner_key IN `+in+` OR lower(email) IN `+in+` OR ('sub:' || subject) IN `+in, args...)
	if err != nil {
		return SignInClaims{}, false, fmt.Errorf("statedb: read sign-in claims: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var (
		best  SignInClaims
		found bool
	)
	for rows.Next() {
		var (
			c                       SignInClaims
			groups, roles, iss, exp string
		)
		if err := rows.Scan(&c.Subject, &c.Email, &c.Username, &c.OID, &groups, &roles, &iss, &exp); err != nil {
			return SignInClaims{}, false, fmt.Errorf("statedb: scan sign-in claims: %w", classifyDriverErr(err))
		}
		if expires := parseOptionalTime(exp); !expires.IsZero() && !expires.After(now) {
			continue
		}
		c.IssuedAt = parseOptionalTime(iss)
		if json.Unmarshal([]byte(groups), &c.Groups) != nil || json.Unmarshal([]byte(roles), &c.Roles) != nil {
			continue // a row whose claims cannot be read says nothing certain
		}
		if !found || c.IssuedAt.After(best.IssuedAt) {
			best, found = c, true
		}
	}
	if err := rows.Err(); err != nil {
		return SignInClaims{}, false, fmt.Errorf("statedb: read sign-in claims: %w", classifyDriverErr(err))
	}
	return best, found, nil
}
