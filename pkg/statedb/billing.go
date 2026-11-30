package statedb

// Billing storage (Task 20528). See migrations/0112_billing.sql for the
// tables, and pkg/billing for what is reported to a billing system and when.
//
// Mechanical, like customer_budgets.go. What this layer guarantees is what only
// a transaction can:
//
//   - a journal row is written once per key (INSERT OR IGNORE), and never
//     changes what it reports afterwards: the request and its idempotency key
//     are frozen at planning;
//   - a row is sent by one hub process at a time: a claim moves it from the
//     state its sender read, and only the claimant records the answer;
//   - an account's status moves only over an older read of it, and with it,
//     in the same transaction, the customer's billing status for cost control
//     and the audit rows that record both;
//   - a notification is acted on once by its event ID.

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Billing account states.
const (
	// BillingAccountPending: the hub asked the billing system to create the
	// customer and has not heard back.
	BillingAccountPending = "pending"
	// BillingAccountLinked: the customer has an account there.
	BillingAccountLinked = "linked"
)

// Journal kinds.
const (
	// BillingSyncCustomer creates the customer's account at the billing
	// system.
	BillingSyncCustomer = "customer"
	// BillingSyncUsage reports usage of one hour: a meter event.
	BillingSyncUsage = "usage"
	// BillingSyncPassThrough invoices a day's passed-through cloud cost: an
	// invoice item.
	BillingSyncPassThrough = "pass_through"
)

// Journal states.
const (
	// BillingSyncPending is a row to send.
	BillingSyncPending = "pending"
	// BillingSyncSent is a row the billing system confirmed.
	BillingSyncSent = "sent"
	// BillingSyncUnconfirmed is a row sent without an answer longer ago than
	// the billing system keeps idempotency keys: a person decides.
	BillingSyncUnconfirmed = "unconfirmed"
	// BillingSyncSkipped is a row a person decided is not to be sent. It
	// counts as reported, so it is never planned again.
	BillingSyncSkipped = "skipped"
)

// BillingSyncStates lists every journal state.
func BillingSyncStates() []string {
	return []string{BillingSyncPending, BillingSyncSent, BillingSyncUnconfirmed, BillingSyncSkipped}
}

// Webhook event states.
const (
	// BillingEventReceived: taken in; being acted on, or failed and waiting
	// for the billing system's retry.
	BillingEventReceived = "received"
	// BillingEventProcessed: acted on.
	BillingEventProcessed = "processed"
	// BillingEventIgnored: nothing to act on.
	BillingEventIgnored = "ignored"
)

// ErrBillingAccountNotFound is returned for a customer the hub does not bill.
var ErrBillingAccountNotFound = errors.New("statedb: the customer has no billing account")

// ErrBillingCustomerTaken is returned when the billing system's customer is
// another customer's account already.
var ErrBillingCustomerTaken = errors.New("statedb: that billing account is another customer's")

// ErrBillingSyncNotFound is returned for a journal row that does not exist.
var ErrBillingSyncNotFound = errors.New("statedb: no such billing journal row")

// BillingAccount is one billing_accounts row.
type BillingAccount struct {
	CustomerID         string
	Provider           string
	ProviderCustomerID string
	State              string
	LinkGen            int
	Status             string
	StatusDetail       string
	SubscriptionID     string
	StatusAt           time.Time
	SyncSeq            int64
	AppliedSeq         int64
	ReportFrom         time.Time
	LinkedAt           time.Time
	LinkedBy           string
	CreatedAt          time.Time
	CreatedBy          string
	UpdatedAt          time.Time
	UpdatedBy          string
}

// Linked reports whether the account exists at the billing system.
func (a BillingAccount) Linked() bool {
	return a.State == BillingAccountLinked && strings.TrimSpace(a.ProviderCustomerID) != ""
}

// BillingSyncRow is one billing_sync row.
type BillingSyncRow struct {
	Key            string
	Provider       string
	CustomerID     string
	Kind           string
	Subject        string
	PeriodStart    time.Time
	PeriodEnd      time.Time
	Revision       int
	Quantity       float64
	Currency       string
	Request        string
	IdempotencyKey string
	State          string
	Attempts       int
	FirstAttemptAt time.Time
	LastAttemptAt  time.Time
	NextAttemptAt  time.Time
	UncertainSince time.Time
	ClaimedBy      string
	ClaimedUntil   time.Time
	ProviderRef    string
	LastError      string
	CreatedAt      time.Time
	CreatedBy      string
	DoneAt         time.Time
	ResolvedBy     string
}

// BillingWebhookEvent is one billing_webhook_events row.
type BillingWebhookEvent struct {
	Provider string
	EventID  string
	// Type is the billing system's event type ("invoice.paid").
	Type        string
	Created     time.Time
	CustomerID  string
	State       string
	Outcome     string
	Attempts    int
	ReceivedAt  time.Time
	ReceivedBy  string
	ProcessedAt time.Time
	LastError   string
}

// Done reports whether the event was acted on, or had nothing to act on: a
// delivery of it again is a replay.
func (e BillingWebhookEvent) Done() bool {
	return e.State == BillingEventProcessed || e.State == BillingEventIgnored
}

// BillingChange is what a billing write did, for the audit rows committed with
// it. Exactly the fields the operation touched are set.
type BillingChange struct {
	Customer CustomerRow
	// AccountPrev and AccountNext are the account before and after; Prev is
	// nil for an account that did not exist, Next nil for one removed.
	AccountPrev, AccountNext *BillingAccount
	// Sync is a journal row settled, as it stands afterwards.
	Sync *BillingSyncRow
	// BillingPrev and BillingNext are the customer's billing status for cost
	// control, when the account's status moved it; Prev is nil for none
	// recorded (active).
	BillingPrev, BillingNext *CustomerBillingRow
}

// BillingAudit builds the audit rows a billing write commits with.
type BillingAudit func(BillingChange) ([]*AuditEvent, error)

// billingAuditRows calls audit when there is one.
func billingAuditRows(audit BillingAudit, c BillingChange) ([]*AuditEvent, error) {
	if audit == nil {
		return nil, nil
	}
	return audit(c)
}

// ── accounts ────────────────────────────────────────────────────────────────

const billingAccountColumns = `customer_id, provider, provider_customer_id, state, link_gen, status, status_detail,
	subscription_id, status_at, sync_seq, applied_seq, report_from, linked_at, linked_by, created_at, created_by,
	updated_at, updated_by`

func scanBillingAccount(sc interface{ Scan(...any) error }) (BillingAccount, error) {
	var a BillingAccount
	var statusAt, reportFrom, linkedAt, createdAt, updatedAt int64
	if err := sc.Scan(&a.CustomerID, &a.Provider, &a.ProviderCustomerID, &a.State, &a.LinkGen, &a.Status,
		&a.StatusDetail, &a.SubscriptionID, &statusAt, &a.SyncSeq, &a.AppliedSeq, &reportFrom, &linkedAt,
		&a.LinkedBy, &createdAt, &a.CreatedBy, &updatedAt, &a.UpdatedBy); err != nil {
		return BillingAccount{}, err
	}
	a.StatusAt, a.LinkedAt = usageTime(statusAt), usageTime(linkedAt)
	a.CreatedAt, a.UpdatedAt = usageTime(createdAt), usageTime(updatedAt)
	if reportFrom != 0 {
		a.ReportFrom = time.Unix(reportFrom, 0).UTC()
	}
	return a, nil
}

func getBillingAccountTx(q customerQuerier, customerID string) (BillingAccount, bool, error) {
	a, err := scanBillingAccount(q.QueryRow(`SELECT `+billingAccountColumns+` FROM billing_accounts WHERE customer_id = ?`,
		customerID))
	if errors.Is(err, sql.ErrNoRows) {
		return BillingAccount{}, false, nil
	}
	if err != nil {
		return BillingAccount{}, false, fmt.Errorf("statedb: read the billing account of customer %s: %w", customerID,
			classifyDriverErr(err))
	}
	return a, true, nil
}

// GetBillingAccount returns the customer's billing account, and false when
// the hub does not bill it.
func (d *DB) GetBillingAccount(customerID string) (BillingAccount, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return getBillingAccountTx(d.conn, strings.TrimSpace(customerID))
}

// FindBillingAccount returns the account the billing system calls
// providerCustomerID, and false when no customer is it.
func (d *DB) FindBillingAccount(provider, providerCustomerID string) (BillingAccount, bool, error) {
	provider, providerCustomerID = strings.TrimSpace(provider), strings.TrimSpace(providerCustomerID)
	if provider == "" || providerCustomerID == "" {
		return BillingAccount{}, false, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	a, err := scanBillingAccount(d.conn.QueryRow(`SELECT `+billingAccountColumns+` FROM billing_accounts
		WHERE provider = ? AND provider_customer_id = ? ORDER BY customer_id LIMIT 1`, provider, providerCustomerID))
	if errors.Is(err, sql.ErrNoRows) {
		return BillingAccount{}, false, nil
	}
	if err != nil {
		return BillingAccount{}, false, fmt.Errorf("statedb: find the billing account %s: %w", providerCustomerID,
			classifyDriverErr(err))
	}
	return a, true, nil
}

// ListBillingAccounts returns the billing accounts at provider, or every one
// for "", by customer ID.
func (d *DB) ListBillingAccounts(provider string) ([]BillingAccount, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	where, args := "", []any{}
	if p := strings.TrimSpace(provider); p != "" {
		where, args = ` WHERE provider = ?`, append(args, p)
	}
	rows, err := d.conn.Query(`SELECT `+billingAccountColumns+` FROM billing_accounts`+where+` ORDER BY customer_id`,
		args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list billing accounts: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []BillingAccount
	for rows.Next() {
		a, err := scanBillingAccount(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a billing account: %w", classifyDriverErr(err))
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// upsertBillingAccountTx writes a whole.
func upsertBillingAccountTx(tx *sql.Tx, a BillingAccount) error {
	reportFrom := int64(0)
	if !a.ReportFrom.IsZero() {
		reportFrom = a.ReportFrom.UTC().Unix()
	}
	_, err := tx.Exec(`INSERT INTO billing_accounts(`+billingAccountColumns+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(customer_id) DO UPDATE SET provider = excluded.provider,
			provider_customer_id = excluded.provider_customer_id, state = excluded.state, link_gen = excluded.link_gen,
			status = excluded.status, status_detail = excluded.status_detail, subscription_id = excluded.subscription_id,
			status_at = excluded.status_at, sync_seq = excluded.sync_seq, applied_seq = excluded.applied_seq,
			report_from = excluded.report_from, linked_at = excluded.linked_at, linked_by = excluded.linked_by,
			updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		a.CustomerID, a.Provider, a.ProviderCustomerID, a.State, a.LinkGen, a.Status, a.StatusDetail, a.SubscriptionID,
		usageMicros(a.StatusAt), a.SyncSeq, a.AppliedSeq, reportFrom, usageMicros(a.LinkedAt), a.LinkedBy,
		usageMicros(a.CreatedAt), a.CreatedBy, usageMicros(a.UpdatedAt), a.UpdatedBy)
	if err != nil {
		return fmt.Errorf("statedb: write the billing account of customer %s: %w", a.CustomerID, classifyDriverErr(err))
	}
	return nil
}

// BillingLinkRequest asks for a customer to be billed through a billing
// system.
type BillingLinkRequest struct {
	CustomerID string
	Provider   string
	// ReportFrom is the first hour whose usage is reported; zero is the hour
	// of At.
	ReportFrom time.Time
	At         time.Time
	By         string
}

// RequestBillingLink records that customerID is to be billed through
// req.Provider: a pending account, and — planned by plan, in the same
// transaction — the journal row that creates the customer there. It returns
// the account as it stands and whether this call changed it.
//
// A customer linked to the same provider already, or waiting to be, is left as
// it is. One linked to another provider is linked anew: the earlier account's
// status no longer speaks for it, and its link generation moves on, so the
// creation request is a new one.
func (d *DB) RequestBillingLink(req BillingLinkRequest, plan func(BillingAccount) BillingSyncRow, audit BillingAudit) (BillingAccount, bool, error) {
	req.CustomerID, req.Provider = strings.TrimSpace(req.CustomerID), strings.TrimSpace(req.Provider)
	if req.CustomerID == "" || req.Provider == "" || plan == nil {
		return BillingAccount{}, false, errors.New("statedb: a billing link needs a customer, a provider and a plan")
	}
	if req.At.IsZero() {
		req.At = time.Now()
	}
	req.At = req.At.UTC()
	if req.ReportFrom.IsZero() {
		req.ReportFrom = req.At
	}
	var out BillingAccount
	changed := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		c, err := writableBudgetCustomerTx(tx, req.CustomerID)
		if err != nil {
			return nil, err
		}
		prev, found, err := getBillingAccountTx(tx, req.CustomerID)
		if err != nil {
			return nil, err
		}
		if found && prev.Provider == req.Provider {
			// Linked, or being linked: left as it is. A pending account whose
			// creation request a person skipped — nothing will ever link it —
			// is linked anew, as a new generation.
			if prev.State != BillingAccountPending {
				out = prev
				return nil, nil
			}
			var state string
			switch err := tx.QueryRow(`SELECT state FROM billing_sync WHERE provider = ? AND customer_id = ? AND kind = ?
				AND revision = ?`, prev.Provider, prev.CustomerID, BillingSyncCustomer, prev.LinkGen).Scan(&state); {
			case err == nil && state != BillingSyncSkipped:
				out = prev
				return nil, nil
			case err != nil && !errors.Is(err, sql.ErrNoRows):
				return nil, fmt.Errorf("statedb: read the link of %s: %w", req.CustomerID, classifyDriverErr(err))
			}
		}
		// The generation moves past every earlier link of the customer to
		// this provider — one unlinked since, whose account row went, among
		// them — so the request creating the account is a new one.
		var lastGen int
		if err := tx.QueryRow(`SELECT COALESCE(MAX(revision), 0) FROM billing_sync WHERE provider = ? AND
			customer_id = ? AND kind = ?`, req.Provider, req.CustomerID, BillingSyncCustomer).Scan(&lastGen); err != nil {
			return nil, fmt.Errorf("statedb: read the earlier links of %s: %w", req.CustomerID, classifyDriverErr(err))
		}
		next := BillingAccount{CustomerID: req.CustomerID, Provider: req.Provider, State: BillingAccountPending,
			LinkGen: lastGen + 1, ReportFrom: req.ReportFrom.Truncate(time.Hour), CreatedAt: req.At, CreatedBy: req.By,
			UpdatedAt: req.At, UpdatedBy: req.By}
		if found {
			if prev.LinkGen >= next.LinkGen {
				next.LinkGen = prev.LinkGen + 1
			}
			next.CreatedAt, next.CreatedBy = prev.CreatedAt, prev.CreatedBy
			next.SyncSeq, next.AppliedSeq = prev.SyncSeq, prev.SyncSeq
			// What was still to send to the other provider's account is not
			// sent: the customer is billed there no longer. An invoice is
			// sent all the same: it bills what was used while the customer
			// was billed there, and goes to its billing contact, not to the
			// account (Task 20529).
			if _, err := tx.Exec(`UPDATE billing_sync SET state = ?, done_at = ?, resolved_by = ?, claimed_by = '',
				claimed_until = 0, last_error = 'the customer was linked to ' || ? || ' instead'
				WHERE customer_id = ? AND provider = ? AND state = ? AND kind != ?`, BillingSyncSkipped,
				usageMicros(req.At), req.By, req.Provider, req.CustomerID, prev.Provider, BillingSyncPending,
				BillingSyncInvoice); err != nil {
				return nil, fmt.Errorf("statedb: skip the pending billing rows of %s: %w", req.CustomerID,
					classifyDriverErr(err))
			}
		}
		if err := upsertBillingAccountTx(tx, next); err != nil {
			return nil, err
		}
		row := plan(next)
		if row.State == "" {
			row.State = BillingSyncPending
		}
		if _, err := insertBillingSyncTx(tx, row); err != nil {
			return nil, err
		}
		out, changed = next, true
		var before *BillingAccount
		if found {
			p := prev
			before = &p
		}
		after := next
		return billingAuditRows(audit, BillingChange{Customer: c, AccountPrev: before, AccountNext: &after})
	})
	if err != nil {
		return BillingAccount{}, false, err
	}
	return out, changed, nil
}

// CompleteBillingLink records the billing system's customer ID for the link
// generation gen of customerID's account at provider. It returns the account
// and whether this call linked it; a link that moved on meanwhile — another
// generation, another provider, an account removed — is left alone.
func (d *DB) CompleteBillingLink(customerID, provider string, gen int, providerCustomerID string, at time.Time, by string, audit BillingAudit) (BillingAccount, bool, error) {
	var out BillingAccount
	linked := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		a, ok, evs, err := completeBillingLinkTx(tx, customerID, provider, gen, providerCustomerID, at, by, audit)
		out, linked = a, ok
		return evs, err
	})
	if err != nil {
		return BillingAccount{}, false, err
	}
	return out, linked, nil
}

func completeBillingLinkTx(tx *sql.Tx, customerID, provider string, gen int, providerCustomerID string, at time.Time, by string, audit BillingAudit) (BillingAccount, bool, []*AuditEvent, error) {
	customerID, provider = strings.TrimSpace(customerID), strings.TrimSpace(provider)
	providerCustomerID = strings.TrimSpace(providerCustomerID)
	if providerCustomerID == "" {
		return BillingAccount{}, false, nil, errors.New("statedb: a billing link needs the billing system's customer ID")
	}
	if at.IsZero() {
		at = time.Now()
	}
	prev, found, err := getBillingAccountTx(tx, customerID)
	if err != nil {
		return BillingAccount{}, false, nil, err
	}
	if !found {
		return BillingAccount{}, false, nil, fmt.Errorf("%w: %s", ErrBillingAccountNotFound, customerID)
	}
	if prev.Provider != provider || prev.LinkGen != gen || prev.State != BillingAccountPending {
		return prev, false, nil, nil
	}
	var other string
	switch err := tx.QueryRow(`SELECT customer_id FROM billing_accounts WHERE provider = ? AND
		provider_customer_id = ? AND customer_id != ? LIMIT 1`, provider, providerCustomerID, customerID).Scan(&other); {
	case err == nil:
		return prev, false, nil, fmt.Errorf("%w: %s is another hub customer's", ErrBillingCustomerTaken, providerCustomerID)
	case !errors.Is(err, sql.ErrNoRows):
		return prev, false, nil, fmt.Errorf("statedb: check the billing account %s: %w", providerCustomerID,
			classifyDriverErr(err))
	}
	c, cfound, err := getCustomerTx(tx, customerID)
	if err != nil {
		return prev, false, nil, err
	}
	if !cfound {
		return prev, false, nil, fmt.Errorf("%w: %s", ErrCustomerNotFound, customerID)
	}
	next := prev
	next.ProviderCustomerID, next.State = providerCustomerID, BillingAccountLinked
	next.LinkedAt, next.LinkedBy, next.UpdatedAt, next.UpdatedBy = at.UTC(), by, at.UTC(), by
	if err := upsertBillingAccountTx(tx, next); err != nil {
		return prev, false, nil, err
	}
	p := prev
	evs, err := billingAuditRows(audit, BillingChange{Customer: c, AccountPrev: &p, AccountNext: &next})
	return next, true, evs, err
}

// UnlinkBillingAccount stops billing customerID: its account row goes, and
// with it, in the same transaction, every journal row of the customer still
// pending but an invoice, which is skipped — nothing more is sent for it. It reports whether
// there was an account. The customer's billing status for cost control is
// left as the account last set it.
func (d *DB) UnlinkBillingAccount(customerID string, at time.Time, by string, audit BillingAudit) (bool, error) {
	customerID = strings.TrimSpace(customerID)
	if at.IsZero() {
		at = time.Now()
	}
	removed := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		prev, found, err := getBillingAccountTx(tx, customerID)
		if err != nil || !found {
			return nil, err
		}
		c, cfound, err := getCustomerTx(tx, customerID)
		if err != nil {
			return nil, err
		}
		if !cfound {
			c = CustomerRow{ID: customerID, Slug: customerID}
		}
		if _, err := tx.Exec(`DELETE FROM billing_accounts WHERE customer_id = ?`, customerID); err != nil {
			return nil, fmt.Errorf("statedb: remove the billing account of %s: %w", customerID, classifyDriverErr(err))
		}
		// An invoice still to send is sent all the same (Task 20529): it bills
		// what was used while the customer was billed, and goes to its
		// billing contact, not to the account the unlink removes.
		if _, err := tx.Exec(`UPDATE billing_sync SET state = ?, done_at = ?, resolved_by = ?, claimed_by = '',
			claimed_until = 0, last_error = 'the customer is no longer billed through ' || provider
			WHERE customer_id = ? AND state = ? AND kind != ?`, BillingSyncSkipped, usageMicros(at), by, customerID,
			BillingSyncPending, BillingSyncInvoice); err != nil {
			return nil, fmt.Errorf("statedb: skip the pending billing rows of %s: %w", customerID, classifyDriverErr(err))
		}
		removed = true
		p := prev
		return billingAuditRows(audit, BillingChange{Customer: c, AccountPrev: &p})
	})
	return removed, err
}

// ── status ──────────────────────────────────────────────────────────────────

// BeginBillingStatusRead numbers a read of customerID's status at provider
// before it is made: ApplyBillingStatus takes the number back, and applies the
// read only over every read numbered before it. It returns the account as it
// stands and the read's number.
func (d *DB) BeginBillingStatusRead(customerID, provider string) (BillingAccount, int64, error) {
	customerID, provider = strings.TrimSpace(customerID), strings.TrimSpace(provider)
	var out BillingAccount
	var seq int64
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		res, err := tx.Exec(`UPDATE billing_accounts SET sync_seq = sync_seq + 1 WHERE customer_id = ? AND provider = ?
			AND state = ?`, customerID, provider, BillingAccountLinked)
		if err != nil {
			return nil, fmt.Errorf("statedb: number a billing status read of %s: %w", customerID, classifyDriverErr(err))
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return nil, fmt.Errorf("%w: %s is not linked to %s", ErrBillingAccountNotFound, customerID, provider)
		}
		a, found, err := getBillingAccountTx(tx, customerID)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("%w: %s", ErrBillingAccountNotFound, customerID)
		}
		out, seq = a, a.SyncSeq
		return nil, nil
	})
	if err != nil {
		return BillingAccount{}, 0, err
	}
	return out, seq, nil
}

// BillingStatusUpdate is a status read to apply.
type BillingStatusUpdate struct {
	CustomerID string
	Provider   string
	// Seq is the read's number, from BeginBillingStatusRead.
	Seq            int64
	Status         string
	Detail         string
	SubscriptionID string
	At             time.Time
	By             string
	// CostControl maps an account status to the customer's billing status for
	// cost control (active, past_due or suspended), "" for a status that says
	// nothing about it.
	CostControl func(status string) string
	// Reason is the cost-control status's reason when this read moves it.
	Reason string
}

// BillingStatusApplied is what ApplyBillingStatus did.
type BillingStatusApplied struct {
	// Applied: the read stands. False for an account removed, linked anew or
	// to another provider meanwhile, or a read older than the one standing.
	Applied bool
	// Changed: the account's status changed.
	Changed bool
	// Prev and Next are the account before and after.
	Prev, Next BillingAccount
	// BillingChanged: the customer's billing status for cost control
	// changed, to BillingNext.
	BillingChanged bool
	BillingNext    CustomerBillingRow
}

// ApplyBillingStatus applies a status read to the customer's account, over
// every older read, and — when the status moved into another standing for
// cost control (CostControl), or is the account's first — the customer's
// billing status, in the same transaction, with the audit rows recording both.
//
// The billing status follows the account's status only when that moves, so an
// administrator's own setting stands until the billing system says something
// new. A closed customer's billing status is not written.
func (d *DB) ApplyBillingStatus(u BillingStatusUpdate, audit BillingAudit) (BillingStatusApplied, error) {
	u.CustomerID, u.Provider = strings.TrimSpace(u.CustomerID), strings.TrimSpace(u.Provider)
	if u.At.IsZero() {
		u.At = time.Now()
	}
	u.At = u.At.UTC()
	var out BillingStatusApplied
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		prev, found, err := getBillingAccountTx(tx, u.CustomerID)
		if err != nil {
			return nil, err
		}
		if !found || prev.Provider != u.Provider || prev.State != BillingAccountLinked || prev.AppliedSeq >= u.Seq ||
			u.Seq > prev.SyncSeq {
			out.Prev, out.Next = prev, prev
			return nil, nil
		}
		next := prev
		next.Status, next.StatusDetail, next.SubscriptionID = u.Status, u.Detail, u.SubscriptionID
		next.StatusAt, next.AppliedSeq, next.UpdatedAt, next.UpdatedBy = u.At, u.Seq, u.At, u.By
		if err := upsertBillingAccountTx(tx, next); err != nil {
			return nil, err
		}
		out.Applied, out.Prev, out.Next = true, prev, next
		out.Changed = prev.Status != next.Status
		if !out.Changed {
			return nil, nil
		}
		c, cfound, err := getCustomerTx(tx, u.CustomerID)
		if err != nil {
			return nil, err
		}
		if !cfound {
			c = CustomerRow{ID: u.CustomerID, Slug: u.CustomerID}
		}
		change := BillingChange{Customer: c, AccountPrev: &prev, AccountNext: &next}
		cc := ""
		if u.CostControl != nil {
			cc = u.CostControl(next.Status)
		}
		moves := cc != "" && (prev.Status == "" || u.CostControl(prev.Status) != cc)
		if moves && cfound && c.Status != CustomerStatusClosed {
			before, bfound, err := getCustomerBillingTx(tx, u.CustomerID)
			if err != nil {
				return nil, err
			}
			// A status somebody else set — a hub administrator by hand — is
			// only ever tightened by the billing system, never loosened: what
			// a customer's own people do at the billing system's pages must
			// not lift a hold the hub's administrators put on it.
			if bfound && before.Source != u.Provider && billingStrictness(cc) <= billingStrictness(before.Status) {
				return billingAuditRows(audit, change)
			}
			row := CustomerBillingRow{CustomerID: u.CustomerID, Status: cc, Reason: u.Reason, Source: u.Provider,
				ChangedAt: u.At, ChangedBy: u.By}
			written, err := setCustomerBillingTx(tx, row, before)
			if err != nil {
				return nil, err
			}
			if written {
				out.BillingChanged, out.BillingNext = true, row
				if bfound {
					b := before
					change.BillingPrev = &b
				}
				change.BillingNext = &row
			}
		}
		return billingAuditRows(audit, change)
	})
	return out, err
}

// billingStrictness orders the billing statuses for cost control by how much
// they hold back.
func billingStrictness(status string) int {
	switch status {
	case CustomerBillingSuspended:
		return 2
	case CustomerBillingPastDue:
		return 1
	}
	return 0
}

// ── the journal ─────────────────────────────────────────────────────────────

const billingSyncColumns = `sync_key, provider, customer_id, kind, subject, period_start, period_end, revision,
	quantity, currency, request, idempotency_key, state, attempts, first_attempt_at, last_attempt_at,
	next_attempt_at, uncertain_since, claimed_by, claimed_until, provider_ref, last_error, created_at, created_by,
	done_at, resolved_by`

func scanBillingSync(sc interface{ Scan(...any) error }) (BillingSyncRow, error) {
	var r BillingSyncRow
	var periodStart, periodEnd, first, last, next, uncertain, claimedUntil, created, done int64
	if err := sc.Scan(&r.Key, &r.Provider, &r.CustomerID, &r.Kind, &r.Subject, &periodStart, &periodEnd, &r.Revision,
		&r.Quantity, &r.Currency, &r.Request, &r.IdempotencyKey, &r.State, &r.Attempts, &first, &last, &next,
		&uncertain, &r.ClaimedBy, &claimedUntil, &r.ProviderRef, &r.LastError, &created, &r.CreatedBy, &done,
		&r.ResolvedBy); err != nil {
		return BillingSyncRow{}, err
	}
	if periodStart != 0 {
		r.PeriodStart = time.Unix(periodStart, 0).UTC()
	}
	if periodEnd != 0 {
		r.PeriodEnd = time.Unix(periodEnd, 0).UTC()
	}
	r.FirstAttemptAt, r.LastAttemptAt, r.NextAttemptAt = usageTime(first), usageTime(last), usageTime(next)
	r.UncertainSince, r.ClaimedUntil = usageTime(uncertain), usageTime(claimedUntil)
	r.CreatedAt, r.DoneAt = usageTime(created), usageTime(done)
	return r, nil
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UTC().Unix()
}

// insertBillingSyncTx writes r unless its key is there already, and reports
// whether it did.
func insertBillingSyncTx(tx *sql.Tx, r BillingSyncRow) (bool, error) {
	if strings.TrimSpace(r.Key) == "" || strings.TrimSpace(r.IdempotencyKey) == "" {
		return false, errors.New("statedb: a billing journal row needs a key and an idempotency key")
	}
	if r.State == "" {
		r.State = BillingSyncPending
	}
	if r.Request == "" {
		r.Request = "{}"
	}
	res, err := tx.Exec(`INSERT OR IGNORE INTO billing_sync(`+billingSyncColumns+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Key, r.Provider, r.CustomerID, r.Kind, r.Subject, unixOrZero(r.PeriodStart), unixOrZero(r.PeriodEnd),
		r.Revision, r.Quantity, r.Currency, r.Request, r.IdempotencyKey, r.State, r.Attempts,
		usageMicros(r.FirstAttemptAt), usageMicros(r.LastAttemptAt), usageMicros(r.NextAttemptAt),
		usageMicros(r.UncertainSince), r.ClaimedBy, usageMicros(r.ClaimedUntil), r.ProviderRef, r.LastError,
		usageMicros(r.CreatedAt), r.CreatedBy, usageMicros(r.DoneAt), r.ResolvedBy)
	if err != nil {
		return false, fmt.Errorf("statedb: write the billing journal row %s: %w", r.Key, classifyDriverErr(err))
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("statedb: write the billing journal row %s: %w", r.Key, classifyDriverErr(err))
	}
	return n == 1, nil
}

// PlanBillingSyncFor writes rows planned for account a, as PlanBillingSync
// does, provided a is still what it was planned from — linked, to the same
// account at the billing system, in the same generation — and reports
// whether it was. A customer unlinked or linked anew while its rows were being
// planned gets none of them.
func (d *DB) PlanBillingSyncFor(a BillingAccount, rows []BillingSyncRow) ([]bool, bool, error) {
	out := make([]bool, len(rows))
	current := false
	if len(rows) == 0 {
		return out, true, nil
	}
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		now, found, err := getBillingAccountTx(tx, a.CustomerID)
		if err != nil {
			return nil, err
		}
		if !found || !now.Linked() || now.Provider != a.Provider || now.ProviderCustomerID != a.ProviderCustomerID ||
			now.LinkGen != a.LinkGen {
			return nil, nil
		}
		current = true
		for i, r := range rows {
			ok, err := insertBillingSyncTx(tx, r)
			if err != nil {
				return nil, err
			}
			out[i] = ok
		}
		return nil, nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, current, nil
}

// PlanBillingSync writes the journal rows rows plans, in one transaction, each
// unless its key is there already, and reports which it wrote.
func (d *DB) PlanBillingSync(rows []BillingSyncRow) ([]bool, error) {
	out := make([]bool, len(rows))
	if len(rows) == 0 {
		return out, nil
	}
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		for i, r := range rows {
			ok, err := insertBillingSyncTx(tx, r)
			if err != nil {
				return nil, err
			}
			out[i] = ok
		}
		return nil, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// BillingReported is what the journal holds of one subject and period.
type BillingReported struct {
	Subject     string
	PeriodStart time.Time
	// Quantity is the sum over every row, in every state: what was reported,
	// is being, or was settled as reported.
	Quantity float64
	// Revision is the highest revision written.
	Revision int
	Rows     int
	// Usage is, for invoice parts, the sum of the ledger's quantity they
	// billed; 0 for journal rows.
	Usage float64
}

// BillingReportedIn returns, by subject and period, what the journal holds for
// customerID's rows of kind at provider whose period starts in [from, to).
func (d *DB) BillingReportedIn(provider, customerID, kind string, from, to time.Time) ([]BillingReported, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT subject, period_start, SUM(quantity), MAX(revision), COUNT(*) FROM billing_sync
		WHERE provider = ? AND customer_id = ? AND kind = ? AND period_start >= ? AND period_start < ?
		GROUP BY subject, period_start ORDER BY period_start, subject`, provider, customerID, kind,
		unixOrZero(from), unixOrZero(to))
	if err != nil {
		return nil, fmt.Errorf("statedb: read what was billed: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []BillingReported
	for rows.Next() {
		var r BillingReported
		var start int64
		if err := rows.Scan(&r.Subject, &start, &r.Quantity, &r.Revision, &r.Rows); err != nil {
			return nil, fmt.Errorf("statedb: scan what was billed: %w", classifyDriverErr(err))
		}
		r.PeriodStart = time.Unix(start, 0).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetBillingSync returns the journal row key names.
func (d *DB) GetBillingSync(key string) (BillingSyncRow, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return getBillingSyncTx(d.conn, key)
}

func getBillingSyncTx(q customerQuerier, key string) (BillingSyncRow, bool, error) {
	r, err := scanBillingSync(q.QueryRow(`SELECT `+billingSyncColumns+` FROM billing_sync WHERE sync_key = ?`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return BillingSyncRow{}, false, nil
	}
	if err != nil {
		return BillingSyncRow{}, false, fmt.Errorf("statedb: read the billing journal row %s: %w", key,
			classifyDriverErr(err))
	}
	return r, true, nil
}

// BillingSyncFilter narrows ListBillingSync.
type BillingSyncFilter struct {
	Provider   string
	CustomerID string
	Kind       string
	State      string
	// Due keeps the pending rows due at Due and unclaimed then; zero keeps
	// rows whatever their schedule.
	Due time.Time
	// Limit bounds the rows; 0 is 1000.
	Limit int
}

// ListBillingSync returns the journal rows f selects: due rows customer rows
// first and oldest first, others newest first.
func (d *DB) ListBillingSync(f BillingSyncFilter) ([]BillingSyncRow, error) {
	where, args := []string{"1=1"}, []any{}
	for _, c := range []struct{ col, v string }{{"provider", f.Provider}, {"customer_id", f.CustomerID},
		{"kind", f.Kind}, {"state", f.State}} {
		if v := strings.TrimSpace(c.v); v != "" {
			where, args = append(where, c.col+" = ?"), append(args, v)
		}
	}
	order := `created_at DESC, sync_key`
	if !f.Due.IsZero() {
		now := usageMicros(f.Due)
		where = append(where, "state = ?", "next_attempt_at <= ?", "claimed_until <= ?")
		args = append(args, BillingSyncPending, now, now)
		order = `CASE kind WHEN '` + BillingSyncCustomer + `' THEN 0 ELSE 1 END, created_at, sync_key`
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 1000
	}
	args = append(args, limit)
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+billingSyncColumns+` FROM billing_sync WHERE `+strings.Join(where, " AND ")+
		` ORDER BY `+order+` LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list the billing journal: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []BillingSyncRow
	for rows.Next() {
		r, err := scanBillingSync(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a billing journal row: %w", classifyDriverErr(err))
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ClaimBillingSync claims the pending row key for by until until, if it is due
// at now and no other process holds it, counting the attempt the claimant is
// about to make. It returns the row as claimed and whether by holds it.
//
// A row whose last claim lapsed — every outcome recorded clears the claim, so
// a claim still set is an attempt whose sender died before it heard back —
// becomes uncertain since that attempt, if it was not already: the billing
// system may have applied it, and the window in which sending it again under
// its key is safe runs from then.
func (d *DB) ClaimBillingSync(key, by string, now, until time.Time) (BillingSyncRow, bool, error) {
	var out BillingSyncRow
	claimed := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		n := usageMicros(now)
		// SET's expressions read the row as it was: uncertain_since takes the
		// lapsed claim's attempt, not this one's.
		res, err := tx.Exec(`UPDATE billing_sync SET claimed_by = ?, claimed_until = ?, attempts = attempts + 1,
			uncertain_since = CASE WHEN uncertain_since = 0 AND claimed_until > 0 AND last_attempt_at > 0
				THEN last_attempt_at ELSE uncertain_since END,
			last_attempt_at = ?, first_attempt_at = CASE WHEN first_attempt_at = 0 THEN ? ELSE first_attempt_at END
			WHERE sync_key = ? AND state = ? AND next_attempt_at <= ? AND claimed_until <= ?`,
			by, usageMicros(until), n, n, key, BillingSyncPending, n, n)
		if err != nil {
			return nil, fmt.Errorf("statedb: claim the billing journal row %s: %w", key, classifyDriverErr(err))
		}
		if c, err := res.RowsAffected(); err != nil || c != 1 {
			return nil, err
		}
		r, found, err := getBillingSyncTx(tx, key)
		if err != nil || !found {
			return nil, err
		}
		out, claimed = r, true
		return nil, nil
	})
	if err != nil {
		return BillingSyncRow{}, false, err
	}
	return out, claimed, nil
}

// BillingSyncOutcome is what came of sending a claimed row.
type BillingSyncOutcome struct {
	// Sent: the billing system confirmed it, as ProviderRef.
	Sent        bool
	ProviderRef string
	// Unconfirmed: it is not to be sent again without a person.
	Unconfirmed bool
	// Otherwise it is tried again at Retry.
	Retry time.Time
	// Uncertain: the attempt's outcome is unknown — it may have been applied.
	Uncertain bool
	// RestartWindow starts the row's window of uncertainty afresh — at this
	// attempt when it is uncertain, else not at all — because what earlier
	// attempts did is known now: the billing system was asked, and does not
	// have it.
	RestartWindow bool
	Error         string
	At            time.Time
}

// FinishBillingSync records what came of the attempt by made at the row key it
// claimed. It reports whether it did: a claimant whose claim lapsed and was
// taken by another process, or a row a person settled meanwhile, records
// nothing. audit, when set, is called for a row that was sent or
// unconfirmed.
func (d *DB) FinishBillingSync(key, by string, o BillingSyncOutcome, audit BillingAudit) (bool, error) {
	if o.At.IsZero() {
		o.At = time.Now()
	}
	at := usageMicros(o.At)
	done := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		var res sql.Result
		var err error
		uncertain := int64(0)
		if o.Uncertain {
			uncertain = at
		}
		window := `CASE WHEN uncertain_since = 0 THEN ? ELSE uncertain_since END`
		if o.RestartWindow {
			window = `?`
		}
		switch {
		case o.Sent:
			res, err = tx.Exec(`UPDATE billing_sync SET state = ?, provider_ref = ?, done_at = ?, claimed_until = 0,
				last_error = '' WHERE sync_key = ? AND claimed_by = ? AND state = ?`,
				BillingSyncSent, strings.TrimSpace(o.ProviderRef), at, key, by, BillingSyncPending)
		case o.Unconfirmed:
			res, err = tx.Exec(`UPDATE billing_sync SET state = ?, last_error = ?, claimed_until = 0,
				uncertain_since = `+window+` WHERE sync_key = ? AND claimed_by = ? AND state = ?`,
				BillingSyncUnconfirmed, o.Error, uncertain, key, by, BillingSyncPending)
		default:
			res, err = tx.Exec(`UPDATE billing_sync SET next_attempt_at = ?, last_error = ?, claimed_until = 0,
				uncertain_since = `+window+` WHERE sync_key = ? AND claimed_by = ? AND state = ?`,
				usageMicros(o.Retry), o.Error, uncertain, key, by, BillingSyncPending)
		}
		if err != nil {
			return nil, fmt.Errorf("statedb: record the billing journal row %s: %w", key, classifyDriverErr(err))
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return nil, err
		}
		done = true
		if audit == nil || (!o.Sent && !o.Unconfirmed) {
			return nil, nil
		}
		r, found, err := getBillingSyncTx(tx, key)
		if err != nil || !found {
			return nil, err
		}
		c, cfound, err := getCustomerTx(tx, r.CustomerID)
		if err != nil {
			return nil, err
		}
		if !cfound {
			c = CustomerRow{ID: r.CustomerID, Slug: r.CustomerID}
		}
		return audit(BillingChange{Customer: c, Sync: &r})
	})
	return done, err
}

// SettleBillingSync moves an unsent row — pending, or unconfirmed — to state,
// as a hub process or a person (by) decided without sending it: sent with
// providerRef (the billing system has it), skipped (it is not to be sent), or
// pending again (send it, as a new request: a person checked that the billing
// system does not have it). It returns the row as it stands.
//
// A customer row settled as sent links the customer to the account
// providerRef names in the same transaction (link audits it); without a
// providerRef it is refused.
func (d *DB) SettleBillingSync(key, state, providerRef, reason, by string, at time.Time, audit BillingAudit, link ...BillingAudit) (BillingSyncRow, error) {
	switch state {
	case BillingSyncSent, BillingSyncSkipped, BillingSyncPending, BillingSyncUnconfirmed:
	default:
		return BillingSyncRow{}, fmt.Errorf("statedb: no billing journal state %q", state)
	}
	if at.IsZero() {
		at = time.Now()
	}
	var out BillingSyncRow
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		r, found, err := getBillingSyncTx(tx, key)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("%w: %s", ErrBillingSyncNotFound, key)
		}
		if r.State != BillingSyncPending && r.State != BillingSyncUnconfirmed {
			return nil, fmt.Errorf("statedb: the billing journal row %s is %s already", key, r.State)
		}
		if r.State == state {
			out = r
			return nil, nil
		}
		var linkEvents []*AuditEvent
		if r.Kind == BillingSyncCustomer && state == BillingSyncSent {
			// The account was created, or found, at the billing system: the
			// customer is linked to it with the row, or the row is not
			// settled — a sent creation row whose account stayed pending
			// would leave the customer billed by nothing for good.
			if strings.TrimSpace(providerRef) == "" {
				return nil, fmt.Errorf("statedb: settling the creation of %s's account as delivered needs the "+
					"billing system's customer ID", r.CustomerID)
			}
			var linkAudit BillingAudit
			if len(link) > 0 {
				linkAudit = link[0]
			}
			_, _, evs, err := completeBillingLinkTx(tx, r.CustomerID, r.Provider, r.Revision, providerRef, at, by,
				linkAudit)
			if err != nil {
				return nil, err
			}
			linkEvents = evs
		}
		n := usageMicros(at)
		switch state {
		case BillingSyncPending:
			// A person found the billing system without it: it is sent
			// again from scratch, as a row never attempted.
			_, err = tx.Exec(`UPDATE billing_sync SET state = ?, uncertain_since = 0, first_attempt_at = 0,
				next_attempt_at = 0, claimed_by = '', claimed_until = 0, last_error = ?, resolved_by = ?
				WHERE sync_key = ?`, state, reason, by, key)
		case BillingSyncUnconfirmed:
			_, err = tx.Exec(`UPDATE billing_sync SET state = ?, claimed_by = '', claimed_until = 0, last_error = ?
				WHERE sync_key = ?`, state, reason, key)
		default:
			_, err = tx.Exec(`UPDATE billing_sync SET state = ?, provider_ref = CASE WHEN ? != '' THEN ?
				ELSE provider_ref END, done_at = ?, claimed_by = '', claimed_until = 0, last_error = ?, resolved_by = ?
				WHERE sync_key = ?`, state, providerRef, providerRef, n, reason, by, key)
		}
		if err != nil {
			return nil, fmt.Errorf("statedb: settle the billing journal row %s: %w", key, classifyDriverErr(err))
		}
		next, _, err := getBillingSyncTx(tx, key)
		if err != nil {
			return nil, err
		}
		out = next
		c, cfound, err := getCustomerTx(tx, r.CustomerID)
		if err != nil {
			return nil, err
		}
		if !cfound {
			c = CustomerRow{ID: r.CustomerID, Slug: r.CustomerID}
		}
		evs, err := billingAuditRows(audit, BillingChange{Customer: c, Sync: &next})
		return append(linkEvents, evs...), err
	})
	if err != nil {
		return BillingSyncRow{}, err
	}
	return out, nil
}

// BillingSyncSummary counts the journal rows at provider by state, with the
// oldest pending row's first attempt (zero for none attempted).
type BillingSyncSummary struct {
	Counts map[string]int
	// OldestPendingAttempt is the earliest first attempt of a pending row.
	OldestPendingAttempt time.Time
	// OldestPendingCreated is the earliest planning of a pending row.
	OldestPendingCreated time.Time
}

// SummarizeBillingSync counts the journal at provider ("" for every one), of
// customerID ("" for every customer).
func (d *DB) SummarizeBillingSync(provider, customerID string) (BillingSyncSummary, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	conds, args := []string{"1=1"}, []any{}
	if p := strings.TrimSpace(provider); p != "" {
		conds, args = append(conds, "provider = ?"), append(args, p)
	}
	if c := strings.TrimSpace(customerID); c != "" {
		conds, args = append(conds, "customer_id = ?"), append(args, c)
	}
	where := ` WHERE ` + strings.Join(conds, " AND ")
	out := BillingSyncSummary{Counts: map[string]int{}}
	rows, err := d.conn.Query(`SELECT state, COUNT(*) FROM billing_sync`+where+` GROUP BY state`, args...)
	if err != nil {
		return out, fmt.Errorf("statedb: count the billing journal: %w", classifyDriverErr(err))
	}
	for rows.Next() {
		var state string
		var n int
		if err := rows.Scan(&state, &n); err != nil {
			_ = rows.Close()
			return out, fmt.Errorf("statedb: count the billing journal: %w", classifyDriverErr(err))
		}
		out.Counts[state] = n
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	var attempt, created sql.NullInt64
	if err := d.conn.QueryRow(`SELECT MIN(NULLIF(first_attempt_at, 0)), MIN(created_at) FROM billing_sync`+
		where+` AND state = ?`, append(args, BillingSyncPending)...).Scan(&attempt, &created); err != nil {
		return out, fmt.Errorf("statedb: read the oldest pending billing row: %w", classifyDriverErr(err))
	}
	out.OldestPendingAttempt, out.OldestPendingCreated = usageTime(attempt.Int64), usageTime(created.Int64)
	return out, nil
}

// PruneBillingSync deletes the sent and skipped journal rows of periods that
// started before cutoff, and returns how many went. The planner never looks
// that far back, so nothing it decides by is lost.
func (d *DB) PruneBillingSync(cutoff time.Time) (int, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	n := 0
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		// An invoice's parts go with it (0113): the planner reads them only
		// for days it still looks at, which a pruned row's are not.
		if _, err := tx.Exec(`DELETE FROM billing_sync_parts WHERE sync_key IN (SELECT sync_key FROM billing_sync
			WHERE period_start > 0 AND period_start < ? AND state IN (?, ?))`, cutoff.UTC().Unix(), BillingSyncSent,
			BillingSyncSkipped); err != nil {
			return nil, fmt.Errorf("statedb: prune the billing journal's invoice parts: %w", classifyDriverErr(err))
		}
		res, err := tx.Exec(`DELETE FROM billing_sync WHERE period_start > 0 AND period_start < ? AND state IN (?, ?)`,
			cutoff.UTC().Unix(), BillingSyncSent, BillingSyncSkipped)
		if err != nil {
			return nil, fmt.Errorf("statedb: prune the billing journal: %w", classifyDriverErr(err))
		}
		c, err := res.RowsAffected()
		n = int(c)
		return nil, err
	})
	return n, err
}

// ── notifications ───────────────────────────────────────────────────────────

const billingEventColumns = `provider, event_id, event_type, created, customer_id, state, outcome, attempts,
	received_at, received_by, processed_at, last_error`

func scanBillingEvent(sc interface{ Scan(...any) error }) (BillingWebhookEvent, error) {
	var e BillingWebhookEvent
	var created, received, processed int64
	if err := sc.Scan(&e.Provider, &e.EventID, &e.Type, &created, &e.CustomerID, &e.State, &e.Outcome,
		&e.Attempts, &received, &e.ReceivedBy, &processed, &e.LastError); err != nil {
		return BillingWebhookEvent{}, err
	}
	if created != 0 {
		e.Created = time.Unix(created, 0).UTC()
	}
	e.ReceivedAt, e.ProcessedAt = usageTime(received), usageTime(processed)
	return e, nil
}

// TakeBillingWebhookEvent records a delivery of e. It returns the event as it
// stands — e itself the first time, the stored one after — and whether this
// delivery is to be acted on: the first delivery, or another of an event whose
// earlier delivery was not acted on through (it failed, and the billing system
// retried). A delivery of an event that was processed or ignored is a replay,
// and returns false.
func (d *DB) TakeBillingWebhookEvent(e BillingWebhookEvent) (BillingWebhookEvent, bool, error) {
	e.Provider, e.EventID = strings.TrimSpace(e.Provider), strings.TrimSpace(e.EventID)
	if e.Provider == "" || e.EventID == "" {
		return BillingWebhookEvent{}, false, errors.New("statedb: a billing notification needs a provider and an event ID")
	}
	if e.ReceivedAt.IsZero() {
		e.ReceivedAt = time.Now()
	}
	var out BillingWebhookEvent
	act := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		res, err := tx.Exec(`INSERT OR IGNORE INTO billing_webhook_events(`+billingEventColumns+`)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, e.Provider, e.EventID, e.Type, unixOrZero(e.Created), e.CustomerID,
			BillingEventReceived, "", 1, usageMicros(e.ReceivedAt), e.ReceivedBy, 0, "")
		if err != nil {
			return nil, fmt.Errorf("statedb: record the billing notification %s: %w", e.EventID, classifyDriverErr(err))
		}
		if n, err := res.RowsAffected(); err == nil && n == 1 {
			out, act = e, true
			out.State, out.Attempts = BillingEventReceived, 1
			return nil, nil
		}
		stored, err := scanBillingEvent(tx.QueryRow(`SELECT `+billingEventColumns+` FROM billing_webhook_events
			WHERE provider = ? AND event_id = ?`, e.Provider, e.EventID))
		if err != nil {
			return nil, fmt.Errorf("statedb: read the billing notification %s: %w", e.EventID, classifyDriverErr(err))
		}
		if stored.Done() {
			out = stored
			return nil, nil
		}
		if _, err := tx.Exec(`UPDATE billing_webhook_events SET attempts = attempts + 1 WHERE provider = ? AND
			event_id = ?`, e.Provider, e.EventID); err != nil {
			return nil, fmt.Errorf("statedb: count the billing notification %s: %w", e.EventID, classifyDriverErr(err))
		}
		stored.Attempts++
		out, act = stored, true
		return nil, nil
	})
	if err != nil {
		return BillingWebhookEvent{}, false, err
	}
	return out, act, nil
}

// FinishBillingWebhookEvent records what acting on a notification did: state
// processed or ignored with its outcome, or received with lastErr for one
// that failed and waits for the billing system's retry.
func (d *DB) FinishBillingWebhookEvent(provider, eventID, state, outcome, customerID, lastErr string, at time.Time) error {
	switch state {
	case BillingEventProcessed, BillingEventIgnored, BillingEventReceived:
	default:
		return fmt.Errorf("statedb: no billing notification state %q", state)
	}
	if at.IsZero() {
		at = time.Now()
	}
	processed := int64(0)
	if state != BillingEventReceived {
		processed = usageMicros(at)
	}
	return d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		if _, err := tx.Exec(`UPDATE billing_webhook_events SET state = ?, outcome = ?, customer_id = CASE WHEN ? != ''
			THEN ? ELSE customer_id END, processed_at = ?, last_error = ? WHERE provider = ? AND event_id = ?
			AND state = ?`, state, outcome, customerID, customerID, processed, lastErr, provider, eventID,
			BillingEventReceived); err != nil {
			return nil, fmt.Errorf("statedb: record the billing notification %s: %w", eventID, classifyDriverErr(err))
		}
		return nil, nil
	})
}

// ListBillingWebhookEvents returns the latest limit notifications from
// provider ("" for every one), newest first.
func (d *DB) ListBillingWebhookEvents(provider string, limit int) ([]BillingWebhookEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	where, args := "", []any{}
	if p := strings.TrimSpace(provider); p != "" {
		where, args = ` WHERE provider = ?`, append(args, p)
	}
	args = append(args, limit)
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+billingEventColumns+` FROM billing_webhook_events`+where+
		` ORDER BY received_at DESC, event_id LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list billing notifications: %w", classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []BillingWebhookEvent
	for rows.Next() {
		e, err := scanBillingEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan a billing notification: %w", classifyDriverErr(err))
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneBillingWebhookEvents deletes the notifications received before cutoff
// that were acted on or ignored, and returns how many went. A notification
// older than the billing system retries is not delivered again, so its ID
// guards nothing any more; replays of it are refused by the age of their
// signature.
func (d *DB) PruneBillingWebhookEvents(cutoff time.Time) (int, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	n := 0
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		res, err := tx.Exec(`DELETE FROM billing_webhook_events WHERE received_at < ? AND state IN (?, ?)`,
			usageMicros(cutoff), BillingEventProcessed, BillingEventIgnored)
		if err != nil {
			return nil, fmt.Errorf("statedb: prune billing notifications: %w", classifyDriverErr(err))
		}
		c, err := res.RowsAffected()
		n = int(c)
		return nil, err
	})
	return n, err
}

// ── what is billed ──────────────────────────────────────────────────────────

// UsageHour is one customer's usage of one kind in one hour, from the hourly
// rollups.
type UsageHour struct {
	Hour     time.Time
	Kind     string
	Quantity float64
}

// UsageHoursOf returns customerID's usage of kinds per hour in [from, to), as
// the hourly rollups hold it: summed over projects, executors and units. Usage
// recorded but not folded into the rollups yet is not in it; it is, once the
// rollup folds it, and a later read reports the difference.
func (d *DB) UsageHoursOf(customerID string, kinds []string, from, to time.Time) ([]UsageHour, error) {
	if len(kinds) == 0 || !to.After(from) {
		return nil, nil
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(kinds)), ",")
	args := []any{customerID, from.UTC().Unix(), to.UTC().Unix()}
	for _, k := range kinds {
		args = append(args, k)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT bucket, kind, SUM(quantity) FROM usage_rollup_hourly WHERE customer_id = ?
		AND bucket >= ? AND bucket < ? AND kind IN (`+marks+`) GROUP BY bucket, kind ORDER BY bucket, kind`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: read the hourly usage of %s: %w", customerID, classifyDriverErr(err))
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []UsageHour
	for rows.Next() {
		var h UsageHour
		var bucket int64
		if err := rows.Scan(&bucket, &h.Kind, &h.Quantity); err != nil {
			return nil, fmt.Errorf("statedb: scan the hourly usage: %w", classifyDriverErr(err))
		}
		h.Hour = time.Unix(bucket, 0).UTC()
		out = append(out, h)
	}
	return out, rows.Err()
}
