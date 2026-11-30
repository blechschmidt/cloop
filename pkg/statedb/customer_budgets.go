package statedb

// Customer budgets, credit, billing status and holds (Task 20527). See
// migrations/0111_customer_budgets.sql for the tables.
//
// Mechanical, like customers.go: what a budget means — which scopes exist, how
// spend is read from the usage ledger, when a customer is held — belongs to
// pkg/customerbudget and pkg/quota. What this layer guarantees is what only a
// transaction can:
//
//   - every change commits together with the audit rows that record it;
//   - nothing is written for a customer that does not exist, or is closed;
//   - a budget's currency never changes under amounts set in another one: its
//     customer's own caps and credit grants are all in the budget's currency;
//   - a hold moves from the state its writer last read, or not at all
//     (TransitionCustomerBudgetHold), so two cluster members deciding the same
//     change record it once.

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

// CustomerBudgetRow is one row of customer_budgets.
type CustomerBudgetRow struct {
	CustomerID string
	// Currency is the ISO 4217 code, lower case, of every amount below and of
	// the customer's credit.
	Currency string
	// Mode is hard_stop or allow_overage.
	Mode string
	// Caps are the provider's monthly caps by scope; InternalCaps the
	// customer's own.
	Caps         map[string]float64
	InternalCaps map[string]float64
	// Thresholds are the alert thresholds, percentages of a cap.
	Thresholds []int

	CreatedAt         time.Time
	CreatedBy         string
	UpdatedAt         time.Time
	UpdatedBy         string
	InternalUpdatedAt time.Time
	InternalUpdatedBy string
}

// CustomerCreditGrantRow is one row of customer_credit_grants.
type CustomerCreditGrantRow struct {
	ID         int64
	CustomerID string
	Amount     float64
	Currency   string
	Note       string
	GrantedAt  time.Time
	GrantedBy  string
}

// CustomerBillingRow is one row of customer_billing.
type CustomerBillingRow struct {
	CustomerID string
	// Status is active, past_due or suspended.
	Status    string
	Reason    string
	Source    string
	ChangedAt time.Time
	ChangedBy string
}

// Billing statuses as stored: pkg/quota's BillingStatuses.
const (
	CustomerBillingActive    = "active"
	CustomerBillingPastDue   = "past_due"
	CustomerBillingSuspended = "suspended"
)

// CustomerBudgetHoldRow is one row of customer_budget_holds.
type CustomerBudgetHoldRow struct {
	CustomerID string
	Code       string
	Reasons    []string
	Detail     string
	Period     string
	ResumesAt  time.Time
	Since      time.Time
	UpdatedAt  time.Time
	UpdatedBy  string
}

// Same reports whether h and o describe the same hold: the same reasons,
// lifting at the same time — which, for a hold of reached caps, is the end of
// the period it is in. The detail, the period of a hold the calendar does not
// lift, and who wrote it do not count: spend in a detail moves on every
// evaluation, and a past-due account held into the next month is the same
// hold.
func (h CustomerBudgetHoldRow) Same(o CustomerBudgetHoldRow) bool {
	if h.Code != o.Code || !h.ResumesAt.Equal(o.ResumesAt) || len(h.Reasons) != len(o.Reasons) {
		return false
	}
	for i := range h.Reasons {
		if h.Reasons[i] != o.Reasons[i] {
			return false
		}
	}
	return true
}

// CustomerBudgetChange is what a budget write did, for the audit rows
// committed with it. Exactly the fields the operation touched are set.
type CustomerBudgetChange struct {
	Customer CustomerRow
	// BudgetPrev and BudgetNext are the budget row before and after a change
	// of either half; BudgetPrev is nil for a budget that did not exist.
	BudgetPrev, BudgetNext *CustomerBudgetRow
	// Grant is a credit grant added.
	Grant *CustomerCreditGrantRow
	// BillingPrev and BillingNext are the billing row before and after;
	// BillingPrev is nil for an account that had no row (active).
	BillingPrev, BillingNext *CustomerBillingRow
	// HoldPrev and HoldNext are the hold before and after a transition; nil
	// is no hold.
	HoldPrev, HoldNext *CustomerBudgetHoldRow
}

// CustomerBudgetAudit builds the audit rows a budget write commits with.
type CustomerBudgetAudit func(CustomerBudgetChange) ([]*AuditEvent, error)

// ErrCustomerBudgetCurrency is returned for a write in a currency other than
// the budget's.
var ErrCustomerBudgetCurrency = errors.New("statedb: the customer's budget is in another currency")

// maxBudgetAmount bounds any stored amount: far above any real budget, far
// below where float64 loses cents.
const maxBudgetAmount = 1e12

// DefaultBudgetThresholds are the alert thresholds of a budget this layer
// creates on its own — for a customer granted credit, or given caps of its
// own, before the provider set a budget: pkg/customerbudget's
// DefaultThresholds, which its tests hold equal.
var DefaultBudgetThresholds = []int{50, 80, 100}

const customerBudgetColumns = `customer_id, currency, mode, caps, thresholds, internal_caps, created_at, created_by,
	updated_at, updated_by, internal_updated_at, internal_updated_by`

func scanCustomerBudget(sc interface{ Scan(...any) error }) (CustomerBudgetRow, error) {
	var (
		r                                    CustomerBudgetRow
		caps, thresholds, internal           string
		createdAt, updatedAt, internalAt     string
		createdBy, updatedBy, internalByWhom string
	)
	if err := sc.Scan(&r.CustomerID, &r.Currency, &r.Mode, &caps, &thresholds, &internal, &createdAt, &createdBy,
		&updatedAt, &updatedBy, &internalAt, &internalByWhom); err != nil {
		return CustomerBudgetRow{}, err
	}
	r.Caps, r.InternalCaps = decodeBudgetCaps(caps), decodeBudgetCaps(internal)
	_ = json.Unmarshal([]byte(thresholds), &r.Thresholds)
	r.CreatedAt, r.CreatedBy = parseOptionalTime(createdAt), createdBy
	r.UpdatedAt, r.UpdatedBy = parseOptionalTime(updatedAt), updatedBy
	r.InternalUpdatedAt, r.InternalUpdatedBy = parseOptionalTime(internalAt), internalByWhom
	return r, nil
}

// decodeBudgetCaps reads a stored caps object. Anything that is not a finite,
// non-negative amount is dropped: a cap the hub cannot read is no cap, and
// the write path refuses one in the first place.
func decodeBudgetCaps(s string) map[string]float64 {
	var raw map[string]float64
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		return map[string]float64{}
	}
	out := make(map[string]float64, len(raw))
	for k, v := range raw {
		if k = strings.TrimSpace(k); k != "" && !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 {
			out[k] = v
		}
	}
	return out
}

// encodeBudgetCaps stores caps, refusing an amount that is not finite, is
// negative, or is beyond maxBudgetAmount.
func encodeBudgetCaps(caps map[string]float64) (string, error) {
	out := make(map[string]float64, len(caps))
	for k, v := range caps {
		k = strings.TrimSpace(k)
		if k == "" {
			return "", errors.New("statedb: a budget cap needs a scope")
		}
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > maxBudgetAmount {
			return "", fmt.Errorf("statedb: budget cap %s must be between 0 and %.0f (got %v)", k, maxBudgetAmount, v)
		}
		out[k] = v
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("statedb: encode budget caps: %w", err)
	}
	return string(b), nil
}

func cloneBudgetCaps(m map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// GetCustomerBudget returns the customer's budget, and false when it has none.
func (d *DB) GetCustomerBudget(customerID string) (CustomerBudgetRow, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return getCustomerBudgetTx(d.conn, strings.TrimSpace(customerID))
}

func getCustomerBudgetTx(q customerQuerier, customerID string) (CustomerBudgetRow, bool, error) {
	r, err := scanCustomerBudget(q.QueryRow(`SELECT `+customerBudgetColumns+` FROM customer_budgets WHERE customer_id = ?`,
		customerID))
	if errors.Is(err, sql.ErrNoRows) {
		return CustomerBudgetRow{}, false, nil
	}
	if err != nil {
		return CustomerBudgetRow{}, false, fmt.Errorf("statedb: read the budget of customer %s: %w", customerID,
			classifyDriverErr(err))
	}
	return r, true, nil
}

// ListCustomerBudgets returns every customer's budget, by customer ID.
func (d *DB) ListCustomerBudgets() ([]CustomerBudgetRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT ` + customerBudgetColumns + ` FROM customer_budgets ORDER BY customer_id`)
	if err != nil {
		return nil, fmt.Errorf("statedb: list customer budgets: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CustomerBudgetRow
	for rows.Next() {
		r, err := scanCustomerBudget(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan customer budget: %w", classifyDriverErr(err))
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// writableBudgetCustomerTx reads the customer a budget write is for, refusing
// one that does not exist or is closed.
func writableBudgetCustomerTx(tx *sql.Tx, customerID string) (CustomerRow, error) {
	c, found, err := getCustomerTx(tx, customerID)
	if err != nil {
		return CustomerRow{}, err
	}
	if !found {
		return CustomerRow{}, fmt.Errorf("%w: %s", ErrCustomerNotFound, customerID)
	}
	if c.Status == CustomerStatusClosed {
		return CustomerRow{}, fmt.Errorf("%w: %s", ErrCustomerClosed, c.Slug)
	}
	return c, nil
}

// upsertCustomerBudgetTx writes row whole.
func upsertCustomerBudgetTx(tx *sql.Tx, row CustomerBudgetRow) error {
	caps, err := encodeBudgetCaps(row.Caps)
	if err != nil {
		return err
	}
	internal, err := encodeBudgetCaps(row.InternalCaps)
	if err != nil {
		return err
	}
	thresholds := row.Thresholds
	if thresholds == nil {
		thresholds = []int{}
	}
	tb, err := json.Marshal(thresholds)
	if err != nil {
		return fmt.Errorf("statedb: encode budget thresholds: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO customer_budgets(`+customerBudgetColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(customer_id) DO UPDATE SET currency = excluded.currency, mode = excluded.mode, caps = excluded.caps,
			thresholds = excluded.thresholds, internal_caps = excluded.internal_caps, updated_at = excluded.updated_at,
			updated_by = excluded.updated_by, internal_updated_at = excluded.internal_updated_at,
			internal_updated_by = excluded.internal_updated_by`,
		row.CustomerID, row.Currency, row.Mode, caps, string(tb), internal, formatOptionalTime(row.CreatedAt), row.CreatedBy,
		formatOptionalTime(row.UpdatedAt), row.UpdatedBy, formatOptionalTime(row.InternalUpdatedAt), row.InternalUpdatedBy,
	); err != nil {
		return fmt.Errorf("statedb: write the budget of customer %s: %w", row.CustomerID, classifyDriverErr(err))
	}
	return nil
}

// customerCreditInOtherCurrencyTx reports whether the customer holds any
// credit grant in a currency other than currency.
func customerCreditInOtherCurrencyTx(tx *sql.Tx, customerID, currency string) (bool, error) {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM customer_credit_grants WHERE customer_id = ? AND currency != ?`,
		customerID, currency).Scan(&n); err != nil {
		return false, fmt.Errorf("statedb: read the credit of customer %s: %w", customerID, classifyDriverErr(err))
	}
	return n > 0, nil
}

// PutCustomerBudget writes the provider's half of a customer's budget —
// currency, mode, caps and thresholds — keeping the customer's own caps. It
// returns the row as stored and the one it replaced (nil for none).
//
// The currency may change only while nothing else is held in the old one: no
// caps of the customer's own and no credit grant.
func (d *DB) PutCustomerBudget(row CustomerBudgetRow, at time.Time, audit CustomerBudgetAudit) (CustomerBudgetRow, *CustomerBudgetRow, error) {
	row.CustomerID, row.Currency, row.Mode = strings.TrimSpace(row.CustomerID), strings.TrimSpace(row.Currency), strings.TrimSpace(row.Mode)
	if row.CustomerID == "" || row.Currency == "" || row.Mode == "" {
		return CustomerBudgetRow{}, nil, errors.New("statedb: a customer budget needs a customer, a currency and a mode")
	}
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	var (
		next CustomerBudgetRow
		prev *CustomerBudgetRow
	)
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		c, err := writableBudgetCustomerTx(tx, row.CustomerID)
		if err != nil {
			return nil, err
		}
		existing, found, err := getCustomerBudgetTx(tx, row.CustomerID)
		if err != nil {
			return nil, err
		}
		next = row
		next.Caps = cloneBudgetCaps(row.Caps)
		next.InternalCaps = map[string]float64{}
		next.CreatedAt, next.CreatedBy = at, row.UpdatedBy
		next.UpdatedAt = at
		if found {
			before := existing
			prev = &before
			if existing.Currency != row.Currency {
				if len(existing.InternalCaps) > 0 {
					return nil, fmt.Errorf("%w: %s's own caps are in %s; clear them before changing the budget's currency",
						ErrCustomerBudgetCurrency, c.Slug, strings.ToUpper(existing.Currency))
				}
			}
			next.InternalCaps = cloneBudgetCaps(existing.InternalCaps)
			next.CreatedAt, next.CreatedBy = existing.CreatedAt, existing.CreatedBy
			next.InternalUpdatedAt, next.InternalUpdatedBy = existing.InternalUpdatedAt, existing.InternalUpdatedBy
		}
		if other, err := customerCreditInOtherCurrencyTx(tx, row.CustomerID, row.Currency); err != nil {
			return nil, err
		} else if other {
			return nil, fmt.Errorf("%w: %s holds credit in another currency than %s", ErrCustomerBudgetCurrency, c.Slug,
				strings.ToUpper(row.Currency))
		}
		if err := upsertCustomerBudgetTx(tx, next); err != nil {
			return nil, err
		}
		if audit == nil {
			return nil, nil
		}
		after := next
		return audit(CustomerBudgetChange{Customer: c, BudgetPrev: prev, BudgetNext: &after})
	})
	if err != nil {
		return CustomerBudgetRow{}, nil, err
	}
	return next, prev, nil
}

// PutCustomerInternalCaps writes the customer's own half of its budget: caps
// its administrators set at or below the provider's (pkg/customerbudget checks
// that). A customer with no budget gets one in currency, with no caps of the
// provider's and mode hard_stop; one with a budget must be asked in the
// budget's currency.
func (d *DB) PutCustomerInternalCaps(customerID, currency string, caps map[string]float64, by string, at time.Time,
	audit CustomerBudgetAudit) (CustomerBudgetRow, *CustomerBudgetRow, error) {
	customerID, currency = strings.TrimSpace(customerID), strings.TrimSpace(currency)
	if customerID == "" || currency == "" {
		return CustomerBudgetRow{}, nil, errors.New("statedb: a customer's own caps need a customer and a currency")
	}
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	var (
		next CustomerBudgetRow
		prev *CustomerBudgetRow
	)
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		c, err := writableBudgetCustomerTx(tx, customerID)
		if err != nil {
			return nil, err
		}
		existing, found, err := getCustomerBudgetTx(tx, customerID)
		if err != nil {
			return nil, err
		}
		if found {
			if existing.Currency != currency {
				return nil, fmt.Errorf("%w: %s's budget is in %s", ErrCustomerBudgetCurrency, c.Slug,
					strings.ToUpper(existing.Currency))
			}
			before := existing
			prev = &before
			next = existing
			next.Caps = cloneBudgetCaps(existing.Caps)
		} else {
			next = CustomerBudgetRow{CustomerID: customerID, Currency: currency, Mode: "hard_stop", Caps: map[string]float64{},
				Thresholds: append([]int(nil), DefaultBudgetThresholds...), CreatedAt: at, CreatedBy: by, UpdatedAt: at,
				UpdatedBy: by}
		}
		next.InternalCaps = cloneBudgetCaps(caps)
		next.InternalUpdatedAt, next.InternalUpdatedBy = at, by
		if err := upsertCustomerBudgetTx(tx, next); err != nil {
			return nil, err
		}
		if audit == nil {
			return nil, nil
		}
		after := next
		return audit(CustomerBudgetChange{Customer: c, BudgetPrev: prev, BudgetNext: &after})
	})
	if err != nil {
		return CustomerBudgetRow{}, nil, err
	}
	return next, prev, nil
}

// ── credit ───────────────────────────────────────────────────────────────────

// AddCustomerCredit records a credit grant in the budget's currency. A
// customer with no budget gets one in the grant's currency, with no caps and
// mode hard_stop. A negative grant corrects an earlier one and may not take the
// customer's grants below zero in total.
func (d *DB) AddCustomerCredit(g CustomerCreditGrantRow, audit CustomerBudgetAudit) (CustomerCreditGrantRow, error) {
	g.CustomerID, g.Currency = strings.TrimSpace(g.CustomerID), strings.TrimSpace(g.Currency)
	g.Note = strings.TrimSpace(g.Note)
	if g.CustomerID == "" || g.Currency == "" {
		return CustomerCreditGrantRow{}, errors.New("statedb: a credit grant needs a customer and a currency")
	}
	if math.IsNaN(g.Amount) || math.IsInf(g.Amount, 0) || g.Amount == 0 || math.Abs(g.Amount) > maxBudgetAmount {
		return CustomerCreditGrantRow{}, fmt.Errorf("statedb: a credit grant must be a non-zero amount within ±%.0f (got %v)",
			maxBudgetAmount, g.Amount)
	}
	if g.GrantedAt.IsZero() {
		g.GrantedAt = time.Now()
	}
	g.GrantedAt = g.GrantedAt.UTC()
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		c, err := writableBudgetCustomerTx(tx, g.CustomerID)
		if err != nil {
			return nil, err
		}
		existing, found, err := getCustomerBudgetTx(tx, g.CustomerID)
		if err != nil {
			return nil, err
		}
		var prev, next *CustomerBudgetRow
		if found {
			if existing.Currency != g.Currency {
				return nil, fmt.Errorf("%w: %s's budget is in %s", ErrCustomerBudgetCurrency, c.Slug,
					strings.ToUpper(existing.Currency))
			}
		} else {
			row := CustomerBudgetRow{CustomerID: g.CustomerID, Currency: g.Currency, Mode: "hard_stop",
				Caps: map[string]float64{}, InternalCaps: map[string]float64{},
				Thresholds: append([]int(nil), DefaultBudgetThresholds...), CreatedAt: g.GrantedAt,
				CreatedBy: g.GrantedBy, UpdatedAt: g.GrantedAt, UpdatedBy: g.GrantedBy}
			if err := upsertCustomerBudgetTx(tx, row); err != nil {
				return nil, err
			}
			next = &row
		}
		var total float64
		if err := tx.QueryRow(`SELECT COALESCE(SUM(amount), 0) FROM customer_credit_grants WHERE customer_id = ?`,
			g.CustomerID).Scan(&total); err != nil {
			return nil, fmt.Errorf("statedb: read the credit of customer %s: %w", c.Slug, classifyDriverErr(err))
		}
		if total+g.Amount < -1e-9 {
			return nil, fmt.Errorf("statedb: %s was granted %.2f %s in all, so a correction of %.2f would leave less than none",
				c.Slug, total, strings.ToUpper(g.Currency), g.Amount)
		}
		res, err := tx.Exec(`INSERT INTO customer_credit_grants(customer_id, amount, currency, note, granted_at, granted_by)
			VALUES(?,?,?,?,?,?)`, g.CustomerID, g.Amount, g.Currency, g.Note, formatOptionalTime(g.GrantedAt), g.GrantedBy)
		if err != nil {
			return nil, fmt.Errorf("statedb: record a credit grant for %s: %w", c.Slug, classifyDriverErr(err))
		}
		if g.ID, err = res.LastInsertId(); err != nil {
			return nil, fmt.Errorf("statedb: record a credit grant for %s: %w", c.Slug, classifyDriverErr(err))
		}
		if audit == nil {
			return nil, nil
		}
		grant := g
		return audit(CustomerBudgetChange{Customer: c, Grant: &grant, BudgetPrev: prev, BudgetNext: next})
	})
	if err != nil {
		return CustomerCreditGrantRow{}, err
	}
	return g, nil
}

// ListCustomerCreditGrants returns the customer's credit grants, oldest first.
func (d *DB) ListCustomerCreditGrants(customerID string) ([]CustomerCreditGrantRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT id, customer_id, amount, currency, note, granted_at, granted_by
		FROM customer_credit_grants WHERE customer_id = ? ORDER BY id`, strings.TrimSpace(customerID))
	if err != nil {
		return nil, fmt.Errorf("statedb: list the credit of customer %s: %w", customerID, classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CustomerCreditGrantRow
	for rows.Next() {
		var g CustomerCreditGrantRow
		var at string
		if err := rows.Scan(&g.ID, &g.CustomerID, &g.Amount, &g.Currency, &g.Note, &at, &g.GrantedBy); err != nil {
			return nil, fmt.Errorf("statedb: scan credit grant: %w", classifyDriverErr(err))
		}
		g.GrantedAt = parseOptionalTime(at)
		out = append(out, g)
	}
	return out, rows.Err()
}

// ── billing ──────────────────────────────────────────────────────────────────

const customerBillingColumns = `customer_id, status, reason, source, changed_at, changed_by`

func scanCustomerBilling(sc interface{ Scan(...any) error }) (CustomerBillingRow, error) {
	var r CustomerBillingRow
	var at string
	if err := sc.Scan(&r.CustomerID, &r.Status, &r.Reason, &r.Source, &at, &r.ChangedBy); err != nil {
		return CustomerBillingRow{}, err
	}
	r.ChangedAt = parseOptionalTime(at)
	return r, nil
}

// GetCustomerBilling returns the customer's billing status; an account with no
// row is active, and found is false.
func (d *DB) GetCustomerBilling(customerID string) (CustomerBillingRow, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return getCustomerBillingTx(d.conn, strings.TrimSpace(customerID))
}

func getCustomerBillingTx(q customerQuerier, customerID string) (CustomerBillingRow, bool, error) {
	r, err := scanCustomerBilling(q.QueryRow(`SELECT `+customerBillingColumns+` FROM customer_billing WHERE customer_id = ?`,
		customerID))
	if errors.Is(err, sql.ErrNoRows) {
		return CustomerBillingRow{CustomerID: customerID, Status: CustomerBillingActive}, false, nil
	}
	if err != nil {
		return CustomerBillingRow{}, false, fmt.Errorf("statedb: read the billing status of customer %s: %w", customerID,
			classifyDriverErr(err))
	}
	return r, true, nil
}

// ListCustomerBilling returns every billing row, by customer ID.
func (d *DB) ListCustomerBilling() ([]CustomerBillingRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT ` + customerBillingColumns + ` FROM customer_billing ORDER BY customer_id`)
	if err != nil {
		return nil, fmt.Errorf("statedb: list customer billing: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CustomerBillingRow
	for rows.Next() {
		r, err := scanCustomerBilling(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan customer billing: %w", classifyDriverErr(err))
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetCustomerBilling records the customer's billing status, returning the row
// as stored, the one it replaced, and whether anything changed: setting the
// status an account already has writes nothing, and audit is not called.
func (d *DB) SetCustomerBilling(row CustomerBillingRow, audit CustomerBudgetAudit) (CustomerBillingRow, CustomerBillingRow, bool, error) {
	row.CustomerID, row.Status = strings.TrimSpace(row.CustomerID), strings.TrimSpace(row.Status)
	row.Reason, row.Source = strings.TrimSpace(row.Reason), strings.TrimSpace(row.Source)
	switch row.Status {
	case CustomerBillingActive, CustomerBillingPastDue, CustomerBillingSuspended:
	default:
		return CustomerBillingRow{}, CustomerBillingRow{}, false, fmt.Errorf("statedb: unknown billing status %q", row.Status)
	}
	if row.ChangedAt.IsZero() {
		row.ChangedAt = time.Now()
	}
	row.ChangedAt = row.ChangedAt.UTC()
	var prev CustomerBillingRow
	changed := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		c, err := writableBudgetCustomerTx(tx, row.CustomerID)
		if err != nil {
			return nil, err
		}
		existing, found, err := getCustomerBillingTx(tx, row.CustomerID)
		if err != nil {
			return nil, err
		}
		prev = existing
		written, err := setCustomerBillingTx(tx, row, existing)
		if err != nil {
			return nil, fmt.Errorf("statedb: record the billing status of %s: %w", c.Slug, err)
		}
		if !written {
			return nil, nil
		}
		changed = true
		if audit == nil {
			return nil, nil
		}
		var before *CustomerBillingRow
		if found {
			b := existing
			before = &b
		}
		after := row
		return audit(CustomerBudgetChange{Customer: c, BillingPrev: before, BillingNext: &after})
	})
	if err != nil {
		return CustomerBillingRow{}, CustomerBillingRow{}, false, err
	}
	if !changed {
		return prev, prev, false, nil
	}
	return row, prev, true, nil
}

// setCustomerBillingTx writes row over existing, the row as the transaction
// read it, and reports whether it did: the status and reason an account has
// already are not written again. row.Status must be a billing status.
func setCustomerBillingTx(tx *sql.Tx, row, existing CustomerBillingRow) (bool, error) {
	if existing.Status == row.Status && existing.Reason == row.Reason {
		return false, nil
	}
	switch row.Status {
	case CustomerBillingActive, CustomerBillingPastDue, CustomerBillingSuspended:
	default:
		return false, fmt.Errorf("unknown billing status %q", row.Status)
	}
	if _, err := tx.Exec(`INSERT INTO customer_billing(`+customerBillingColumns+`) VALUES(?,?,?,?,?,?)
		ON CONFLICT(customer_id) DO UPDATE SET status = excluded.status, reason = excluded.reason,
			source = excluded.source, changed_at = excluded.changed_at, changed_by = excluded.changed_by`,
		row.CustomerID, row.Status, row.Reason, row.Source, formatOptionalTime(row.ChangedAt), row.ChangedBy,
	); err != nil {
		return false, classifyDriverErr(err)
	}
	return true, nil
}

// ── holds ────────────────────────────────────────────────────────────────────

const customerHoldColumns = `customer_id, code, reasons, detail, period, resumes_at, since, updated_at, updated_by`

func scanCustomerHold(sc interface{ Scan(...any) error }) (CustomerBudgetHoldRow, error) {
	var r CustomerBudgetHoldRow
	var reasons, resumes, since, updated string
	if err := sc.Scan(&r.CustomerID, &r.Code, &reasons, &r.Detail, &r.Period, &resumes, &since, &updated,
		&r.UpdatedBy); err != nil {
		return CustomerBudgetHoldRow{}, err
	}
	_ = json.Unmarshal([]byte(reasons), &r.Reasons)
	r.ResumesAt, r.Since, r.UpdatedAt = parseOptionalTime(resumes), parseOptionalTime(since), parseOptionalTime(updated)
	return r, nil
}

// GetCustomerBudgetHold returns the hold the hub keeps on the customer's runs,
// and false when it keeps none.
func (d *DB) GetCustomerBudgetHold(customerID string) (CustomerBudgetHoldRow, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return getCustomerHoldTx(d.conn, strings.TrimSpace(customerID))
}

func getCustomerHoldTx(q customerQuerier, customerID string) (CustomerBudgetHoldRow, bool, error) {
	r, err := scanCustomerHold(q.QueryRow(`SELECT `+customerHoldColumns+` FROM customer_budget_holds WHERE customer_id = ?`,
		customerID))
	if errors.Is(err, sql.ErrNoRows) {
		return CustomerBudgetHoldRow{}, false, nil
	}
	if err != nil {
		return CustomerBudgetHoldRow{}, false, fmt.Errorf("statedb: read the hold on customer %s: %w", customerID,
			classifyDriverErr(err))
	}
	return r, true, nil
}

// ListCustomerBudgetHolds returns every hold, by customer ID.
func (d *DB) ListCustomerBudgetHolds() ([]CustomerBudgetHoldRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT ` + customerHoldColumns + ` FROM customer_budget_holds ORDER BY customer_id`)
	if err != nil {
		return nil, fmt.Errorf("statedb: list customer holds: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CustomerBudgetHoldRow
	for rows.Next() {
		r, err := scanCustomerHold(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan customer hold: %w", classifyDriverErr(err))
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TransitionCustomerBudgetHold moves the hold on a customer's runs from expect
// — what the caller last read, nil for none — to next, nil to lift it, and
// reports whether it did. When the stored hold is no longer expect (another
// member moved it first), nothing is written and audit is not called. A next
// that is the same hold as the stored one (CustomerBudgetHoldRow.Same) updates
// its detail in place and is no transition: audit is not called and false is
// returned. A customer that is gone has its hold lifted.
func (d *DB) TransitionCustomerBudgetHold(customerID string, expect, next *CustomerBudgetHoldRow,
	audit CustomerBudgetAudit) (bool, error) {
	customerID = strings.TrimSpace(customerID)
	if customerID == "" {
		return false, errors.New("statedb: a hold needs a customer")
	}
	moved := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		current, held, err := getCustomerHoldTx(tx, customerID)
		if err != nil {
			return nil, err
		}
		switch {
		case expect == nil && held, expect != nil && !held:
			return nil, nil
		case expect != nil && held && !current.Same(*expect):
			return nil, nil
		}
		c, found, err := getCustomerTx(tx, customerID)
		if err != nil {
			return nil, err
		}
		if !found {
			c = CustomerRow{ID: customerID, Slug: customerID}
		}
		var prev *CustomerBudgetHoldRow
		if held {
			p := current
			prev = &p
		}
		if next == nil {
			if !held {
				return nil, nil
			}
			if _, err := tx.Exec(`DELETE FROM customer_budget_holds WHERE customer_id = ?`, customerID); err != nil {
				return nil, fmt.Errorf("statedb: lift the hold on %s: %w", c.Slug, classifyDriverErr(err))
			}
		} else {
			row := *next
			row.CustomerID = customerID
			if held && current.Same(row) {
				// The same hold, a newer detail: no transition to record.
				row.Since = current.Since
				if err := upsertCustomerHoldTx(tx, row); err != nil {
					return nil, err
				}
				return nil, nil
			}
			// A customer held for other reasons than before has been held all
			// along: the hold keeps the time it started.
			if held && !current.Since.IsZero() {
				row.Since = current.Since
			}
			if row.Since.IsZero() {
				row.Since = row.UpdatedAt
			}
			if err := upsertCustomerHoldTx(tx, row); err != nil {
				return nil, err
			}
		}
		moved = true
		if audit == nil {
			return nil, nil
		}
		return audit(CustomerBudgetChange{Customer: c, HoldPrev: prev, HoldNext: next})
	})
	if err != nil {
		return false, err
	}
	return moved, nil
}

func upsertCustomerHoldTx(tx *sql.Tx, row CustomerBudgetHoldRow) error {
	reasons := row.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	rb, err := json.Marshal(reasons)
	if err != nil {
		return fmt.Errorf("statedb: encode hold reasons: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO customer_budget_holds(`+customerHoldColumns+`) VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(customer_id) DO UPDATE SET code = excluded.code, reasons = excluded.reasons, detail = excluded.detail,
			period = excluded.period, resumes_at = excluded.resumes_at, since = excluded.since,
			updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		row.CustomerID, row.Code, string(rb), row.Detail, row.Period, formatOptionalTime(row.ResumesAt),
		formatOptionalTime(row.Since), formatOptionalTime(row.UpdatedAt), row.UpdatedBy,
	); err != nil {
		return fmt.Errorf("statedb: record the hold on customer %s: %w", row.CustomerID, classifyDriverErr(err))
	}
	return nil
}

// ── alerts ───────────────────────────────────────────────────────────────────

// CustomerBudgetAlertRow is one row of customer_budget_alerts.
type CustomerBudgetAlertRow struct {
	Key        string
	CustomerID string
	Period     string
	RecordedAt time.Time
	RecordedBy string
}

// RecordCustomerBudgetAlert records an alert once: the alert row, and — only
// when this call wrote it — the notifier's notice under noticeKey with event
// and payload, and the audit rows, all in one transaction. It reports whether
// it wrote the alert; false is an alert recorded before, by any member.
func (d *DB) RecordCustomerBudgetAlert(row CustomerBudgetAlertRow, noticeKey, event, payload string,
	audit CustomerBudgetAudit) (bool, error) {
	row.Key, row.CustomerID = strings.TrimSpace(row.Key), strings.TrimSpace(row.CustomerID)
	if row.Key == "" || row.CustomerID == "" || noticeKey == "" || event == "" {
		return false, errors.New("statedb: an alert needs a key, a customer, a notice key and an event")
	}
	if row.RecordedAt.IsZero() {
		row.RecordedAt = time.Now()
	}
	row.RecordedAt = row.RecordedAt.UTC()
	wrote := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		res, err := tx.Exec(`INSERT INTO customer_budget_alerts(alert_key, customer_id, period, recorded_at, recorded_by)
			VALUES(?,?,?,?,?) ON CONFLICT(alert_key) DO NOTHING`, row.Key, row.CustomerID, row.Period,
			formatOptionalTime(row.RecordedAt), row.RecordedBy)
		if err != nil {
			return nil, fmt.Errorf("statedb: record a budget alert of %s: %w", row.CustomerID, classifyDriverErr(err))
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO approval_notices (notice_key, event, payload, created_at) VALUES (?,?,?,?)
			ON CONFLICT(notice_key) DO NOTHING`, noticeKey, event, payload, formatNoticeTime(row.RecordedAt)); err != nil {
			return nil, fmt.Errorf("statedb: record the notice of a budget alert of %s: %w", row.CustomerID,
				classifyDriverErr(err))
		}
		wrote = true
		if audit == nil {
			return nil, nil
		}
		c, found, err := getCustomerTx(tx, row.CustomerID)
		if err != nil {
			return nil, err
		}
		if !found {
			c = CustomerRow{ID: row.CustomerID, Slug: row.CustomerID}
		}
		return audit(CustomerBudgetChange{Customer: c})
	})
	if err != nil {
		return false, err
	}
	return wrote, nil
}

// ListCustomerBudgetAlerts returns customerID's alerts of the budget period
// period ("2006-01") and of its credit, newest first, at most limit of them
// (0 is 100): what the Billing tab lists as the alerts sent (Task 20530).
func (d *DB) ListCustomerBudgetAlerts(customerID, period string, limit int) ([]CustomerBudgetAlertRow, error) {
	if limit <= 0 {
		limit = 100
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// Times are stored as RFC 3339 text, which does not sort as time: the
	// rows are ordered here. A period holds a few alerts per cap; 1,000 is a
	// bound, not a page.
	rows, err := d.conn.Query(`SELECT alert_key, customer_id, period, recorded_at, recorded_by
		FROM customer_budget_alerts WHERE customer_id = ? AND (period = ? OR period = 'credit')
		ORDER BY alert_key LIMIT 1000`, strings.TrimSpace(customerID), period)
	if err != nil {
		return nil, fmt.Errorf("statedb: list the budget alerts of %s: %w", customerID, classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CustomerBudgetAlertRow
	for rows.Next() {
		var r CustomerBudgetAlertRow
		var at string
		if err := rows.Scan(&r.Key, &r.CustomerID, &r.Period, &at, &r.RecordedBy); err != nil {
			return nil, fmt.Errorf("statedb: scan a budget alert: %w", classifyDriverErr(err))
		}
		r.RecordedAt = parseOptionalTime(at)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list the budget alerts of %s: %w", customerID, classifyDriverErr(err))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].RecordedAt.After(out[j].RecordedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// PruneCustomerBudgetAlerts deletes the alerts of budget periods before
// period ("2006-01"), at most limit of them: their thresholds are never
// evaluated again. The credit's alerts are kept for as long as its customer
// has credit grants.
func (d *DB) PruneCustomerBudgetAlerts(period string, limit int) (int, error) {
	if limit <= 0 {
		limit = 1000
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(`DELETE FROM customer_budget_alerts WHERE rowid IN (SELECT rowid FROM customer_budget_alerts
		WHERE period != 'credit' AND period < ? ORDER BY period LIMIT ?)`, period, limit)
	if err != nil {
		return 0, fmt.Errorf("statedb: prune budget alerts: %w", classifyDriverErr(err))
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// ── runs a hold stopped ──────────────────────────────────────────────────────

// CustomerBudgetStoppedRow is one row of customer_budget_stopped: a project
// directory whose run a customer's hold stopped, to be resumed once it lifts.
type CustomerBudgetStoppedRow struct {
	Project    string
	CustomerID string
	StoppedAt  time.Time
	StoppedBy  string
}

// RecordCustomerBudgetStopped notes that the hold on customerID stopped the
// run of the project directory project. A row already there is kept as it
// is: the first stop is the one the resume is for.
func (d *DB) RecordCustomerBudgetStopped(row CustomerBudgetStoppedRow) error {
	row.Project, row.CustomerID = strings.TrimSpace(row.Project), strings.TrimSpace(row.CustomerID)
	if row.Project == "" || row.CustomerID == "" {
		return errors.New("statedb: a stopped run needs a project and a customer")
	}
	if row.StoppedAt.IsZero() {
		row.StoppedAt = time.Now()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.conn.Exec(`INSERT INTO customer_budget_stopped(project, customer_id, stopped_at, stopped_by)
		VALUES(?,?,?,?) ON CONFLICT(project) DO NOTHING`, row.Project, row.CustomerID,
		formatOptionalTime(row.StoppedAt.UTC()), row.StoppedBy); err != nil {
		return fmt.Errorf("statedb: note the run a hold stopped in %s: %w", row.Project, classifyDriverErr(err))
	}
	return nil
}

// ListCustomerBudgetStopped returns the runs the hold on customerID stopped,
// or every customer's for "".
func (d *DB) ListCustomerBudgetStopped(customerID string) ([]CustomerBudgetStoppedRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	q, args := `SELECT project, customer_id, stopped_at, stopped_by FROM customer_budget_stopped`, []any(nil)
	if c := strings.TrimSpace(customerID); c != "" {
		q, args = q+` WHERE customer_id = ?`, []any{c}
	}
	rows, err := d.conn.Query(q+` ORDER BY project`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list the runs holds stopped: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []CustomerBudgetStoppedRow
	for rows.Next() {
		var r CustomerBudgetStoppedRow
		var at string
		if err := rows.Scan(&r.Project, &r.CustomerID, &at, &r.StoppedBy); err != nil {
			return nil, fmt.Errorf("statedb: scan a stopped run: %w", classifyDriverErr(err))
		}
		r.StoppedAt = parseOptionalTime(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// TakeCustomerBudgetStopped deletes the row of the project directory project
// and reports whether this call deleted it: whoever does resumes the run, so
// two members resuming the same customer resume each run once.
func (d *DB) TakeCustomerBudgetStopped(project string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(`DELETE FROM customer_budget_stopped WHERE project = ?`, strings.TrimSpace(project))
	if err != nil {
		return false, fmt.Errorf("statedb: take the run a hold stopped in %s: %w", project, classifyDriverErr(err))
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
