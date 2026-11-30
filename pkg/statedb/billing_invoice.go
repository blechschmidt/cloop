package statedb

// Invoices the hub makes itself, for a billing system that bills by invoice
// (Task 20529). See migrations/0113_billing_invoice_parts.sql for the table,
// and pkg/billing for what an invoice holds and when it is made.
//
// An invoice is one billing_sync row — one request, one idempotency key, one
// answer — that bills many days and kinds of usage. Its parts say which, and
// how much of each, and are written in the transaction that writes the row,
// or not at all: the planner, which bills what the ledger holds beyond what
// the parts billed, never sees a row without its parts or parts without their
// row.

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// BillingSyncInvoice is a journal row that makes and sends an invoice for
// one customer and billing period.
const BillingSyncInvoice = "invoice"

// Kinds of invoice parts.
const (
	// BillingPartUsage is usage the ledger recorded and priced: its amount in
	// USD.
	BillingPartUsage = "usage"
	// BillingPartPassThrough is cloud cost passed through, or its markup, in
	// the currency the cloud billed in.
	BillingPartPassThrough = "pass_through"
)

// BillingSyncPart is one billing_sync_parts row: what an invoice bills of one
// subject on one day.
type BillingSyncPart struct {
	// Key is the invoice row's; Part the part's number in it, from 1.
	Key  string
	Part int
	// Provider and CustomerID are the invoice row's.
	Provider   string
	CustomerID string
	// Kind is BillingPartUsage or BillingPartPassThrough; Subject the ledger's
	// kind of usage, or the pass-through subject.
	Kind    string
	Subject string
	// PeriodStart and PeriodEnd bound the day the part covers.
	PeriodStart time.Time
	PeriodEnd   time.Time
	Revision    int
	// Quantity is what the part billed: USD for usage, Currency for
	// pass-through. Usage is the ledger's quantity, for the invoice's words.
	Quantity float64
	Usage    float64
	Currency string
	// Prior is what the planner read was billed of the subject and day
	// already, the part being the difference: it is planned only while that
	// is still so (PlanBillingInvoiceFor). Not stored.
	Prior float64
}

const billingPartColumns = `sync_key, part, provider, customer_id, kind, subject, period_start, period_end, revision,
	quantity, usage, currency`

func scanBillingPart(sc interface{ Scan(...any) error }) (BillingSyncPart, error) {
	var p BillingSyncPart
	var start, end int64
	if err := sc.Scan(&p.Key, &p.Part, &p.Provider, &p.CustomerID, &p.Kind, &p.Subject, &start, &end, &p.Revision,
		&p.Quantity, &p.Usage, &p.Currency); err != nil {
		return BillingSyncPart{}, err
	}
	if start != 0 {
		p.PeriodStart = time.Unix(start, 0).UTC()
	}
	if end != 0 {
		p.PeriodEnd = time.Unix(end, 0).UTC()
	}
	return p, nil
}

// ErrBillingPlanStale is returned when an invoice's parts were planned from
// what another invoice has billed since: the planner plans again from what
// is billed now.
var ErrBillingPlanStale = errors.New("statedb: another invoice billed some of these days meanwhile")

// PlanBillingInvoiceFor writes an invoice row planned for account a and its
// parts, in one transaction, provided a is still what it was planned from —
// linked, to the same account at the billing system, in the same generation —
// the row's key is not there already, and every part's day is still billed
// as much as the planner read (Prior). It reports whether it wrote them, and
// whether a was current: a customer unlinked or linked anew meanwhile gets
// nothing, a row another hub process planned first keeps its own parts, and
// a part whose day another invoice billed since — a closing invoice beside a
// month's, two hub processes planning at once — is refused with
// ErrBillingPlanStale, so no day is billed twice.
func (d *DB) PlanBillingInvoiceFor(a BillingAccount, row BillingSyncRow, parts []BillingSyncPart) (inserted, current bool, err error) {
	if row.Kind != BillingSyncInvoice {
		return false, false, fmt.Errorf("statedb: %q is not an invoice row", row.Kind)
	}
	for i, p := range parts {
		switch {
		case p.Kind != BillingPartUsage && p.Kind != BillingPartPassThrough:
			return false, false, fmt.Errorf("statedb: invoice part %d is of no kind %q", i+1, p.Kind)
		case strings.TrimSpace(p.Subject) == "" || p.PeriodStart.IsZero():
			return false, false, fmt.Errorf("statedb: invoice part %d names no subject or day", i+1)
		}
	}
	err = d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		now, found, err := getBillingAccountTx(tx, a.CustomerID)
		if err != nil {
			return nil, err
		}
		if !found || !now.Linked() || now.Provider != a.Provider || now.ProviderCustomerID != a.ProviderCustomerID ||
			now.LinkGen != a.LinkGen || row.Provider != a.Provider || row.CustomerID != a.CustomerID {
			return nil, nil
		}
		current = true
		if _, exists, err := getBillingSyncTx(tx, row.Key); err != nil || exists {
			// Planned already, by another hub process or an earlier pass: its
			// parts stand.
			return nil, err
		}
		// The write lock is held from BEGIN: what is read here is what the
		// parts are written over.
		for _, p := range parts {
			var billed float64
			if err := tx.QueryRow(`SELECT COALESCE(SUM(quantity), 0) FROM billing_sync_parts WHERE provider = ?
				AND customer_id = ? AND kind = ? AND subject = ? AND period_start = ?`, row.Provider, row.CustomerID, p.Kind,
				p.Subject, unixOrZero(p.PeriodStart)).Scan(&billed); err != nil {
				return nil, fmt.Errorf("statedb: read what was invoiced of %s: %w", p.Subject, classifyDriverErr(err))
			}
			if diff := billed - p.Prior; diff > 1e-9*max(1, abs(billed)) || -diff > 1e-9*max(1, abs(billed)) {
				return nil, fmt.Errorf("%w: %s on %s", ErrBillingPlanStale, p.Subject, p.PeriodStart.UTC().Format("2006-01-02"))
			}
		}
		ok, err := insertBillingSyncTx(tx, row)
		if err != nil || !ok {
			return nil, err
		}
		for i, p := range parts {
			if _, err := tx.Exec(`INSERT INTO billing_sync_parts(`+billingPartColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
				row.Key, i+1, row.Provider, row.CustomerID, p.Kind, p.Subject, unixOrZero(p.PeriodStart),
				unixOrZero(p.PeriodEnd), max(p.Revision, 1), p.Quantity, p.Usage, strings.ToLower(p.Currency)); err != nil {
				return nil, fmt.Errorf("statedb: write part %d of the invoice %s: %w", i+1, row.Key, classifyDriverErr(err))
			}
		}
		inserted = true
		return nil, nil
	})
	if err != nil {
		return false, false, err
	}
	return inserted, current, nil
}

// BillingPartsIn returns, by subject and day, what the parts of customerID's
// invoices at provider bill of kind for days starting in [from, to): summed
// over every part of every invoice row, whatever the row's state — what was
// billed, is being, or was settled as billed.
func (d *DB) BillingPartsIn(provider, customerID, kind string, from, to time.Time) ([]BillingReported, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT subject, period_start, SUM(quantity), MAX(revision), COUNT(*), SUM(usage)
		FROM billing_sync_parts WHERE provider = ? AND customer_id = ? AND kind = ? AND period_start >= ?
		AND period_start < ? GROUP BY subject, period_start ORDER BY period_start, subject`, provider, customerID, kind,
		unixOrZero(from), unixOrZero(to))
	if err != nil {
		return nil, fmt.Errorf("statedb: read what was invoiced: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []BillingReported
	for rows.Next() {
		var r BillingReported
		var start int64
		if err := rows.Scan(&r.Subject, &start, &r.Quantity, &r.Revision, &r.Rows, &r.Usage); err != nil {
			return nil, fmt.Errorf("statedb: scan what was invoiced: %w", classifyDriverErr(err))
		}
		r.PeriodStart = time.Unix(start, 0).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListBillingSyncParts returns the parts of the invoice row key, in order.
func (d *DB) ListBillingSyncParts(key string) ([]BillingSyncPart, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+billingPartColumns+` FROM billing_sync_parts WHERE sync_key = ? ORDER BY part`,
		key)
	if err != nil {
		return nil, fmt.Errorf("statedb: read the parts of the invoice %s: %w", key, classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []BillingSyncPart
	for rows.Next() {
		p, err := scanBillingPart(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a part of the invoice %s: %w", key, classifyDriverErr(err))
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func abs(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

// BillingSyncPlanned reports whether customerID has a journal row of kind at
// provider for the period [periodStart, periodEnd), in any state.
func (d *DB) BillingSyncPlanned(provider, customerID, kind string, periodStart, periodEnd time.Time) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var n int
	if err := d.conn.QueryRow(`SELECT COUNT(*) FROM billing_sync WHERE provider = ? AND customer_id = ? AND kind = ?
		AND period_start = ? AND period_end = ?`, provider, customerID, kind, unixOrZero(periodStart),
		unixOrZero(periodEnd)).Scan(&n); err != nil {
		return false, fmt.Errorf("statedb: read the billing journal of %s: %w", customerID, classifyDriverErr(err))
	}
	return n > 0, nil
}

// BillingInvoicedThrough returns the end of the latest period an invoice row
// of customerID's at provider billed anything for — one with parts, in any
// state — and zero when none has: what the invoices have billed up to.
func (d *DB) BillingInvoicedThrough(provider, customerID string) (time.Time, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var end sql.NullInt64
	if err := d.conn.QueryRow(`SELECT MAX(s.period_end) FROM billing_sync s WHERE s.provider = ? AND s.customer_id = ?
		AND s.kind = ? AND EXISTS (SELECT 1 FROM billing_sync_parts p WHERE p.sync_key = s.sync_key)`, provider,
		customerID, BillingSyncInvoice).Scan(&end); err != nil {
		return time.Time{}, fmt.Errorf("statedb: read what %s was invoiced through: %w", customerID, classifyDriverErr(err))
	}
	if !end.Valid || end.Int64 == 0 {
		return time.Time{}, nil
	}
	return time.Unix(end.Int64, 0).UTC(), nil
}

// LatestBillingInvoice returns customerID's latest invoice row at provider,
// by the end of its period and then when it was planned, in any state.
func (d *DB) LatestBillingInvoice(provider, customerID string) (BillingSyncRow, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, err := scanBillingSync(d.conn.QueryRow(`SELECT `+billingSyncColumns+` FROM billing_sync WHERE provider = ? AND
		customer_id = ? AND kind = ? ORDER BY period_end DESC, created_at DESC LIMIT 1`, provider, customerID,
		BillingSyncInvoice))
	if errors.Is(err, sql.ErrNoRows) {
		return BillingSyncRow{}, false, nil
	}
	if err != nil {
		return BillingSyncRow{}, false, fmt.Errorf("statedb: read the latest invoice of %s: %w", customerID,
			classifyDriverErr(err))
	}
	return r, true, nil
}

// NoteBillingSubscription records subscriptionID as the subscription
// customerID's linked account at provider is read from — one the hub opened
// for it, which the billing system cannot be asked to find by the customer —
// when the account is linked there and is read from no subscription yet. A
// subscription it is read from stays: one opened later, and not approved yet,
// must not stand in for one whose end the account's standing records — a
// customer suspended for cancelling would be released by opening another.
// The note counts as a read of the account: a read begun before it does not
// apply over it. It reports whether the account took the subscription.
func (d *DB) NoteBillingSubscription(customerID, provider, subscriptionID string, at time.Time, by string) (bool, error) {
	customerID, provider = strings.TrimSpace(customerID), strings.TrimSpace(provider)
	subscriptionID = strings.TrimSpace(subscriptionID)
	if customerID == "" || provider == "" || subscriptionID == "" {
		return false, errors.New("statedb: noting a subscription needs a customer, a provider and the subscription")
	}
	if at.IsZero() {
		at = time.Now()
	}
	noted := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		// SET's expressions read the row as it was: applied_seq takes the
		// number the read the note is counts as.
		res, err := tx.Exec(`UPDATE billing_accounts SET subscription_id = ?, sync_seq = sync_seq + 1,
			applied_seq = sync_seq + 1, updated_at = ?, updated_by = ?
			WHERE customer_id = ? AND provider = ? AND state = ? AND subscription_id = ''`, subscriptionID,
			usageMicros(at), by, customerID, provider, BillingAccountLinked)
		if err != nil {
			return nil, fmt.Errorf("statedb: note the subscription of %s: %w", customerID, classifyDriverErr(err))
		}
		n, err := res.RowsAffected()
		noted = err == nil && n == 1
		return nil, err
	})
	return noted, err
}

// UsageDay is one customer's usage of one kind on one UTC day, from the
// rollups.
type UsageDay struct {
	// Day is the day's start.
	Day  time.Time
	Kind string
	// Quantity is in the kind's unit; AmountUSD what the ledger priced it at.
	Quantity  float64
	AmountUSD float64
}

const usageDay = int64(24 * 60 * 60)

// UsageDaysOf returns customerID's usage of kinds per UTC day in [from, to),
// summed over projects, executors and units: from the daily rollup for whole
// days, and from the hourly one for the hours of a day the span starts or ends
// inside. from and to are taken to the hour.
func (d *DB) UsageDaysOf(customerID string, kinds []string, from, to time.Time) ([]UsageDay, error) {
	from, to = from.UTC().Truncate(time.Hour), to.UTC().Truncate(time.Hour)
	if len(kinds) == 0 || !to.After(from) {
		return nil, nil
	}
	lo, hi := from.Unix(), to.Unix()
	wholeLo := (lo + usageDay - 1) / usageDay * usageDay
	wholeHi := hi / usageDay * usageDay
	marks := strings.TrimSuffix(strings.Repeat("?,", len(kinds)), ",")
	type key struct {
		day  int64
		kind string
	}
	sums := map[key]*UsageDay{}
	var order []key
	read := func(query string, a, b int64) error {
		if b <= a {
			return nil
		}
		args := []any{customerID, a, b}
		for _, k := range kinds {
			args = append(args, k)
		}
		rows, err := d.conn.Query(query, args...)
		if err != nil {
			return fmt.Errorf("statedb: read the daily usage of %s: %w", customerID, classifyDriverErr(err))
		}
		defer rows.Close() //nolint:errcheck // read-only
		for rows.Next() {
			var day int64
			var u UsageDay
			if err := rows.Scan(&day, &u.Kind, &u.Quantity, &u.AmountUSD); err != nil {
				return fmt.Errorf("statedb: scan the daily usage: %w", classifyDriverErr(err))
			}
			k := key{day, u.Kind}
			if s, ok := sums[k]; ok {
				s.Quantity += u.Quantity
				s.AmountUSD += u.AmountUSD
				continue
			}
			u.Day = time.Unix(day, 0).UTC()
			sums[k] = &u
			order = append(order, k)
		}
		return rows.Err()
	}
	hourly := `SELECT (bucket / 86400) * 86400, kind, SUM(quantity), SUM(amount_usd) FROM usage_rollup_hourly
		WHERE customer_id = ? AND bucket >= ? AND bucket < ? AND kind IN (` + marks + `) GROUP BY 1, kind`
	daily := `SELECT bucket, kind, SUM(quantity), SUM(amount_usd) FROM usage_rollup_daily
		WHERE customer_id = ? AND bucket >= ? AND bucket < ? AND kind IN (` + marks + `) GROUP BY bucket, kind`
	d.mu.Lock()
	defer d.mu.Unlock()
	if wholeLo >= wholeHi {
		// Within one day, or two parts of two days: the hours alone.
		if err := read(hourly, lo, hi); err != nil {
			return nil, err
		}
	} else {
		for _, span := range []struct {
			q    string
			a, b int64
		}{{hourly, lo, wholeLo}, {daily, wholeLo, wholeHi}, {hourly, wholeHi, hi}} {
			if err := read(span.q, span.a, span.b); err != nil {
				return nil, err
			}
		}
	}
	out := make([]UsageDay, 0, len(order))
	for _, k := range order {
		out = append(out, *sums[k])
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Day.Equal(out[j].Day) {
			return out[i].Day.Before(out[j].Day)
		}
		return out[i].Kind < out[j].Kind
	})
	return out, nil
}
