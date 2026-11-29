package statedb

// Customer invitations (Task 20523). See migrations/0107_customer_invitations.sql.
//
// A customer's administrators invite people by email; the person joins when
// they follow the link and sign in as that address. pkg/customer mints the
// token and decides who may invite; this layer keeps what only a transaction
// can:
//
//   - an invitation is used at most once: the acceptance that adds the person
//     to customer_members marks the row accepted in the same commit, and an
//     acceptance that finds it accepted, withdrawn or expired adds nobody;
//   - only the address it was sent to accepts it;
//   - a customer that is suspended or closed takes nobody in, and a closed one
//     is sent no invitation;
//   - every change commits together with the audit rows that record it.
//
// The token is never stored: token_hash is its SHA-256, looked up through a
// unique index.

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Invitation statuses. StatusAt reports the first four; InvitationVoid is a
// pending invitation whose sender no longer administers the customer, which
// only a reader that knows the customer's people can tell.
const (
	InvitationPending  = "pending"
	InvitationAccepted = "accepted"
	InvitationRevoked  = "revoked"
	InvitationExpired  = "expired"
	InvitationVoid     = "void"
)

// CustomerInvitationRow is one row of customer_invitations.
type CustomerInvitationRow struct {
	ID         string
	CustomerID string
	Email      string
	Role       string
	TokenHash  string
	// SenderKey is the member key of the customer.admin who sent it, "" for
	// a hub administrator or the operator.
	SenderKey  string
	CreatedAt  time.Time
	CreatedBy  string
	ExpiresAt  time.Time
	AcceptedAt time.Time
	AcceptedBy string
	RevokedAt  time.Time
	RevokedBy  string
}

// StatusAt is the invitation's status at t: accepted and revoked are final,
// and a pending one past its expiry is expired.
func (r CustomerInvitationRow) StatusAt(t time.Time) string {
	switch {
	case !r.AcceptedAt.IsZero():
		return InvitationAccepted
	case !r.RevokedAt.IsZero():
		return InvitationRevoked
	case !r.ExpiresAt.IsZero() && !t.Before(r.ExpiresAt):
		return InvitationExpired
	}
	return InvitationPending
}

// CustomerInvitationChange is what an invitation write did, for the audit
// rows committed with it. Exactly the fields the operation touched are set.
type CustomerInvitationChange struct {
	// Invitation is the row as the change left it.
	Invitation *CustomerInvitationRow
	// Superseded are the pending invitations to the same address that a new
	// one replaced.
	Superseded []CustomerInvitationRow
	// MemberPrev and MemberNext are the person's named membership before and
	// after an acceptance; MemberPrev is nil for somebody new to the customer.
	MemberPrev, MemberNext *CustomerMemberRow
}

// CustomerInvitationAudit builds the audit events committed together with an
// invitation change. Returning an error aborts the change.
type CustomerInvitationAudit func(CustomerInvitationChange) ([]*AuditEvent, error)

// Refusals of an invitation write.
var (
	// ErrInvitationNotFound: no invitation has that id, or that token.
	ErrInvitationNotFound = errors.New("statedb: invitation not found")
	// ErrInvitationUsed: the invitation was accepted already.
	ErrInvitationUsed = errors.New("statedb: invitation already used")
	// ErrInvitationRevoked: an administrator withdrew it, or a newer
	// invitation to the same address replaced it.
	ErrInvitationRevoked = errors.New("statedb: invitation withdrawn")
	// ErrInvitationExpired: it is past its expiry.
	ErrInvitationExpired = errors.New("statedb: invitation expired")
	// ErrInvitationForSomeoneElse: the signed-in identity's email is not the
	// address the invitation was sent to.
	ErrInvitationForSomeoneElse = errors.New("statedb: invitation is for another address")
	// ErrCustomerSuspended: a suspended customer takes nobody in.
	ErrCustomerSuspended = errors.New("statedb: customer is suspended")
	// ErrCustomerMemberExists: the person is in the customer by name already.
	ErrCustomerMemberExists = errors.New("statedb: already a member of the customer by name")
	// ErrTooManyInvitations: the customer has as many pending invitations as
	// it may.
	ErrTooManyInvitations = errors.New("statedb: too many pending invitations")
	// ErrInvitationVoid: the customer's administrator who sent it no longer
	// administers the customer.
	ErrInvitationVoid = errors.New("statedb: invitation void: its sender no longer administers the customer")
)

const customerInvitationColumns = `id, customer_id, email, role, token_hash, sender_key, created_at, created_by, expires_at,
	accepted_at, accepted_by, revoked_at, revoked_by`

// CreateCustomerInvitation stores a new invitation and returns it with the
// pending invitations to the same address it replaced. It refuses, inside the
// transaction that would have written it, a customer that does not exist or
// is not active, a person in the customer by name already, and a customer
// with maxPending pending invitations (0 for no bound).
func (d *DB) CreateCustomerInvitation(row CustomerInvitationRow, maxPending int, audit CustomerInvitationAudit) (CustomerInvitationRow, []CustomerInvitationRow, error) {
	row.ID, row.CustomerID, row.SenderKey = strings.TrimSpace(row.ID), strings.TrimSpace(row.CustomerID), strings.TrimSpace(row.SenderKey)
	row.Email, row.Role, row.TokenHash = strings.ToLower(strings.TrimSpace(row.Email)), strings.TrimSpace(row.Role), strings.TrimSpace(row.TokenHash)
	switch {
	case row.ID == "" || row.CustomerID == "" || row.Email == "" || row.TokenHash == "":
		return CustomerInvitationRow{}, nil, errors.New("statedb: an invitation needs an id, a customer, an email and a token hash")
	case row.Role != CustomerRoleAdmin && row.Role != CustomerRoleMember:
		return CustomerInvitationRow{}, nil, fmt.Errorf("statedb: unknown customer role %q", row.Role)
	case row.ExpiresAt.IsZero():
		return CustomerInvitationRow{}, nil, errors.New("statedb: an invitation needs an expiry")
	}
	if row.CreatedAt.IsZero() {
		row.CreatedAt = time.Now()
	}
	row.CreatedAt, row.ExpiresAt = row.CreatedAt.UTC(), row.ExpiresAt.UTC()
	row.AcceptedAt, row.AcceptedBy, row.RevokedAt, row.RevokedBy = time.Time{}, "", time.Time{}, ""
	var superseded []CustomerInvitationRow
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		if err := requireActiveCustomerTx(tx, row.CustomerID); err != nil {
			return nil, err
		}
		if err := requireSenderTx(tx, row.CustomerID, row.SenderKey); err != nil {
			return nil, err
		}
		named, err := queryCustomerMembers(tx, `WHERE customer_id = ? AND identity_key = ?`, row.CustomerID, row.Email)
		if err != nil {
			return nil, err
		}
		if len(named) > 0 {
			return nil, fmt.Errorf("%w: %s is %s", ErrCustomerMemberExists, row.Email, named[0].Role)
		}
		// Expiry is judged here rather than in SQL: RFC 3339 with trimmed
		// fractions does not sort as text.
		open, err := queryCustomerInvitations(tx, `WHERE customer_id = ? AND accepted_at = '' AND revoked_at = ''`, row.CustomerID)
		if err != nil {
			return nil, err
		}
		others := 0
		for _, p := range open {
			if p.StatusAt(row.CreatedAt) != InvitationPending {
				continue
			}
			if p.Email == row.Email {
				superseded = append(superseded, p)
				continue
			}
			others++
		}
		if maxPending > 0 && others >= maxPending {
			return nil, fmt.Errorf("%w: %d are waiting — withdraw some first", ErrTooManyInvitations, others)
		}
		for i := range superseded {
			if _, err := tx.Exec(`UPDATE customer_invitations SET revoked_at = ?, revoked_by = ? WHERE id = ?`,
				formatOptionalTime(row.CreatedAt), row.CreatedBy, superseded[i].ID); err != nil {
				return nil, fmt.Errorf("statedb: replace invitation %s: %w", superseded[i].ID, classifyDriverErr(err))
			}
			superseded[i].RevokedAt, superseded[i].RevokedBy = row.CreatedAt, row.CreatedBy
		}
		if _, err := tx.Exec(`INSERT INTO customer_invitations (`+customerInvitationColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', '')`,
			row.ID, row.CustomerID, row.Email, row.Role, row.TokenHash, row.SenderKey,
			formatOptionalTime(row.CreatedAt), row.CreatedBy, formatOptionalTime(row.ExpiresAt),
		); err != nil {
			if isUniqueConstraintErr(err) {
				return nil, fmt.Errorf("statedb: an invitation with that id or token exists already: %w", classifyDriverErr(err))
			}
			return nil, fmt.Errorf("statedb: insert invitation %s: %w", row.ID, classifyDriverErr(err))
		}
		if audit == nil {
			return nil, nil
		}
		stored := row
		return audit(CustomerInvitationChange{Invitation: &stored, Superseded: superseded})
	})
	if err != nil {
		return CustomerInvitationRow{}, nil, err
	}
	return row, superseded, nil
}

// ListCustomerInvitations returns a customer's invitations, newest first, at
// most limit of them (0 for all).
func (d *DB) ListCustomerInvitations(customerID string, limit int) ([]CustomerInvitationRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// In the order they were written: created_at is RFC 3339 text with
	// trimmed fractions, which does not sort as time.
	where := `WHERE customer_id = ? ORDER BY rowid DESC`
	args := []any{strings.TrimSpace(customerID)}
	if limit > 0 {
		where += ` LIMIT ?`
		args = append(args, limit)
	}
	return queryCustomerInvitations(d.conn, where, args...)
}

// GetCustomerInvitation returns one of a customer's invitations by its id.
func (d *DB) GetCustomerInvitation(customerID, id string) (CustomerInvitationRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := queryCustomerInvitations(d.conn, `WHERE customer_id = ? AND id = ?`, strings.TrimSpace(customerID), strings.TrimSpace(id))
	if err != nil {
		return CustomerInvitationRow{}, err
	}
	if len(rows) == 0 {
		return CustomerInvitationRow{}, fmt.Errorf("%w: %s", ErrInvitationNotFound, id)
	}
	return rows[0], nil
}

// CustomerInvitationByToken returns the invitation whose token hashes to
// tokenHash.
func (d *DB) CustomerInvitationByToken(tokenHash string) (CustomerInvitationRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := queryCustomerInvitations(d.conn, `WHERE token_hash = ?`, strings.TrimSpace(tokenHash))
	if err != nil {
		return CustomerInvitationRow{}, err
	}
	if len(rows) == 0 {
		return CustomerInvitationRow{}, ErrInvitationNotFound
	}
	return rows[0], nil
}

// RevokeCustomerInvitation withdraws one of a customer's pending
// invitations, returning it as it was left and whether this call withdrew it:
// one withdrawn already is returned unchanged, and audit is not called. An
// accepted invitation is refused with ErrInvitationUsed: the person it let in
// is taken off the customer instead.
func (d *DB) RevokeCustomerInvitation(customerID, id, by string, at time.Time, audit CustomerInvitationAudit) (CustomerInvitationRow, bool, error) {
	customerID, id = strings.TrimSpace(customerID), strings.TrimSpace(id)
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	var out CustomerInvitationRow
	changed := false
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		rows, err := queryCustomerInvitations(tx, `WHERE customer_id = ? AND id = ?`, customerID, id)
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrInvitationNotFound, id)
		}
		out = rows[0]
		switch {
		case !out.AcceptedAt.IsZero():
			return nil, fmt.Errorf("%w: %s joined through it", ErrInvitationUsed, out.AcceptedBy)
		case !out.RevokedAt.IsZero():
			return nil, nil
		}
		if _, err := tx.Exec(`UPDATE customer_invitations SET revoked_at = ?, revoked_by = ? WHERE id = ?`,
			formatOptionalTime(at), by, out.ID); err != nil {
			return nil, fmt.Errorf("statedb: withdraw invitation %s: %w", out.ID, classifyDriverErr(err))
		}
		out.RevokedAt, out.RevokedBy, changed = at, by, true
		if audit == nil {
			return nil, nil
		}
		stored := out
		return audit(CustomerInvitationChange{Invitation: &stored})
	})
	if err != nil {
		return CustomerInvitationRow{}, false, err
	}
	return out, changed, nil
}

// AcceptCustomerInvitation uses the invitation whose token hashes to
// tokenHash: identityKey, signed in as email, joins its customer. In one
// transaction it checks the invitation is pending and for email, that the
// customer is active, names the person on the customer — at the invitation's
// role, or keeping a stronger one they hold already — and marks the
// invitation accepted, so a second use finds it used. It returns the
// invitation as accepted and the person's membership after and before.
func (d *DB) AcceptCustomerInvitation(tokenHash, identityKey, email string, at time.Time, audit CustomerInvitationAudit) (CustomerInvitationRow, CustomerMemberRow, *CustomerMemberRow, error) {
	tokenHash, identityKey = strings.TrimSpace(tokenHash), strings.TrimSpace(identityKey)
	email = strings.ToLower(strings.TrimSpace(email))
	if tokenHash == "" || identityKey == "" {
		return CustomerInvitationRow{}, CustomerMemberRow{}, nil, errors.New("statedb: accepting an invitation needs its token and a person")
	}
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	var (
		inv    CustomerInvitationRow
		member CustomerMemberRow
		prev   *CustomerMemberRow
	)
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		rows, err := queryCustomerInvitations(tx, `WHERE token_hash = ?`, tokenHash)
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return nil, ErrInvitationNotFound
		}
		inv = rows[0]
		switch inv.StatusAt(at) {
		case InvitationAccepted:
			return nil, ErrInvitationUsed
		case InvitationRevoked:
			return nil, ErrInvitationRevoked
		case InvitationExpired:
			return nil, ErrInvitationExpired
		}
		if email == "" || email != inv.Email {
			return nil, ErrInvitationForSomeoneElse
		}
		if err := requireActiveCustomerTx(tx, inv.CustomerID); err != nil {
			return nil, err
		}
		// What a customer's administrator sent stands while they still
		// administer the customer, read in this transaction.
		if err := requireSenderTx(tx, inv.CustomerID, inv.SenderKey); err != nil {
			return nil, ErrInvitationVoid
		}
		have, err := queryCustomerMembers(tx, `WHERE customer_id = ? AND identity_key = ?`, inv.CustomerID, identityKey)
		if err != nil {
			return nil, err
		}
		if len(have) > 0 {
			old := have[0]
			prev, member = &old, old
			if old.Role != CustomerRoleAdmin && inv.Role == CustomerRoleAdmin {
				member.Role = CustomerRoleAdmin
				if _, err := tx.Exec(`UPDATE customer_members SET role = ? WHERE customer_id = ? AND identity_key = ?`,
					member.Role, inv.CustomerID, identityKey); err != nil {
					return nil, fmt.Errorf("statedb: change %s's role on customer %s: %w", identityKey, inv.CustomerID, classifyDriverErr(err))
				}
			}
		} else {
			member = CustomerMemberRow{CustomerID: inv.CustomerID, IdentityKey: identityKey, Role: inv.Role,
				AddedAt: at, AddedBy: inv.CreatedBy}
			if _, err := tx.Exec(`INSERT INTO customer_members (`+customerMemberColumns+`) VALUES (?, ?, ?, ?, ?)`,
				member.CustomerID, member.IdentityKey, member.Role, formatOptionalTime(member.AddedAt), member.AddedBy,
			); err != nil {
				return nil, fmt.Errorf("statedb: add %s to customer %s: %w", identityKey, inv.CustomerID, classifyDriverErr(err))
			}
		}
		res, err := tx.Exec(`UPDATE customer_invitations SET accepted_at = ?, accepted_by = ?
			WHERE id = ? AND accepted_at = '' AND revoked_at = ''`, formatOptionalTime(at), identityKey, inv.ID)
		if err != nil {
			return nil, fmt.Errorf("statedb: mark invitation %s used: %w", inv.ID, classifyDriverErr(err))
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			// The row was read in this transaction a moment ago; nothing else
			// writes inside it. Refuse rather than add somebody twice.
			return nil, ErrInvitationUsed
		}
		inv.AcceptedAt, inv.AcceptedBy = at, identityKey
		if audit == nil {
			return nil, nil
		}
		stored, next := inv, member
		return audit(CustomerInvitationChange{Invitation: &stored, MemberPrev: prev, MemberNext: &next})
	})
	if err != nil {
		return CustomerInvitationRow{}, CustomerMemberRow{}, nil, err
	}
	return inv, member, prev, nil
}

// CustomerDepartureRow is one row of customer_departures: somebody a
// customer's administrator took off the customer, held at the boundary until
// a hub administrator lets them go.
type CustomerDepartureRow struct {
	CustomerID  string
	IdentityKey string
	DepartedAt  time.Time
	DepartedBy  string
}

// ListCustomerDepartures returns every hold, ordered by customer then
// identity: the whole table, for the cache in pkg/customer.
func (d *DB) ListCustomerDepartures() ([]CustomerDepartureRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return queryCustomerDepartures(d.conn, `ORDER BY customer_id, identity_key`)
}

// DepartCustomerMember takes a person off a customer as one of its
// administrators does (Task 20523): their named membership is removed and, in
// the same commit, a hold recorded, so they stay inside the customer
// boundary, reaching nothing, until a hub administrator lets them go. A
// person not named on the customer is refused with ErrCustomerMemberNotFound.
func (d *DB) DepartCustomerMember(customerID, identityKey, by string, at time.Time, audit CustomerAudit) (CustomerMemberRow, error) {
	customerID, identityKey = strings.TrimSpace(customerID), strings.TrimSpace(identityKey)
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	var removed CustomerMemberRow
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		have, err := queryCustomerMembers(tx, `WHERE customer_id = ? AND identity_key = ?`, customerID, identityKey)
		if err != nil {
			return nil, err
		}
		if len(have) == 0 {
			return nil, fmt.Errorf("%w: %s is not in %s by name", ErrCustomerMemberNotFound, identityKey, customerID)
		}
		removed = have[0]
		if _, err := tx.Exec(`DELETE FROM customer_members WHERE customer_id = ? AND identity_key = ?`, customerID, identityKey); err != nil {
			return nil, fmt.Errorf("statedb: remove %s from customer %s: %w", identityKey, customerID, classifyDriverErr(err))
		}
		if _, err := tx.Exec(`INSERT INTO customer_departures (customer_id, identity_key, departed_at, departed_by) VALUES (?, ?, ?, ?)
			ON CONFLICT(customer_id, identity_key) DO UPDATE SET departed_at = excluded.departed_at, departed_by = excluded.departed_by`,
			customerID, identityKey, formatOptionalTime(at), strings.TrimSpace(by)); err != nil {
			return nil, fmt.Errorf("statedb: hold %s at customer %s: %w", identityKey, customerID, classifyDriverErr(err))
		}
		if audit == nil {
			return nil, nil
		}
		prev := removed
		return audit(CustomerChange{MemberPrev: &prev, Held: true})
	})
	if err != nil {
		return CustomerMemberRow{}, err
	}
	return removed, nil
}

// ReleaseCustomerDeparture lets go a person a customer's administrator took
// off the customer, returning the hold it removed, or nil when there was none
// (nothing is written then, and audit is not called).
func (d *DB) ReleaseCustomerDeparture(customerID, identityKey string, audit CustomerAudit) (*CustomerDepartureRow, error) {
	customerID, identityKey = strings.TrimSpace(customerID), strings.TrimSpace(identityKey)
	var released *CustomerDepartureRow
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		have, err := queryCustomerDepartures(tx, `WHERE customer_id = ? AND identity_key = ?`, customerID, identityKey)
		if err != nil || len(have) == 0 {
			return nil, err
		}
		if _, err := tx.Exec(`DELETE FROM customer_departures WHERE customer_id = ? AND identity_key = ?`, customerID, identityKey); err != nil {
			return nil, fmt.Errorf("statedb: let %s go from customer %s: %w", identityKey, customerID, classifyDriverErr(err))
		}
		released = &have[0]
		if audit == nil {
			return nil, nil
		}
		return audit(CustomerChange{Released: released})
	})
	if err != nil {
		return nil, err
	}
	return released, nil
}

func queryCustomerDepartures(q memberQuerier, where string, args ...any) ([]CustomerDepartureRow, error) {
	rows, err := q.Query(`SELECT customer_id, identity_key, departed_at, departed_by FROM customer_departures `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list customer departures: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []CustomerDepartureRow
	for rows.Next() {
		var r CustomerDepartureRow
		var at string
		if err := rows.Scan(&r.CustomerID, &r.IdentityKey, &at, &r.DepartedBy); err != nil {
			return nil, fmt.Errorf("statedb: scan customer departure: %w", classifyDriverErr(err))
		}
		r.DepartedAt = parseOptionalTime(at)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list customer departures: %w", classifyDriverErr(err))
	}
	return out, nil
}

// ErrCustomerMemberNotFound is returned when a person is not in a customer by
// name.
var ErrCustomerMemberNotFound = errors.New("statedb: not a member of the customer by name")

// ChangeCustomerMemberRole sets the role of somebody in a customer by name,
// returning their row as stored and as it was. Unlike PutCustomerMember it
// never adds anybody: a person not named on the customer when the transaction
// reads it is refused with ErrCustomerMemberNotFound, so a change made by a
// customer's administrator — who may change roles but not name people (Task
// 20523) — cannot become an addition through a removal that raced it. Setting
// the role somebody holds writes nothing, and audit is not called.
func (d *DB) ChangeCustomerMemberRole(customerID, identityKey, role string, audit CustomerAudit) (CustomerMemberRow, CustomerMemberRow, error) {
	customerID, identityKey, role = strings.TrimSpace(customerID), strings.TrimSpace(identityKey), strings.TrimSpace(role)
	if role != CustomerRoleAdmin && role != CustomerRoleMember {
		return CustomerMemberRow{}, CustomerMemberRow{}, fmt.Errorf("statedb: unknown customer role %q", role)
	}
	var next, prev CustomerMemberRow
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		c, found, err := getCustomerTx(tx, customerID)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("%w: %s", ErrCustomerNotFound, customerID)
		}
		if c.Status == CustomerStatusClosed {
			return nil, fmt.Errorf("%w: %s", ErrCustomerClosed, c.Slug)
		}
		have, err := queryCustomerMembers(tx, `WHERE customer_id = ? AND identity_key = ?`, customerID, identityKey)
		if err != nil {
			return nil, err
		}
		if len(have) == 0 {
			return nil, fmt.Errorf("%w: %s is not in %s by name", ErrCustomerMemberNotFound, identityKey, c.Slug)
		}
		prev, next = have[0], have[0]
		if prev.Role == role {
			return nil, nil
		}
		next.Role = role
		if _, err := tx.Exec(`UPDATE customer_members SET role = ? WHERE customer_id = ? AND identity_key = ?`,
			role, customerID, identityKey); err != nil {
			return nil, fmt.Errorf("statedb: change %s's role on customer %s: %w", identityKey, c.Slug, classifyDriverErr(err))
		}
		if audit == nil {
			return nil, nil
		}
		before, after := prev, next
		return audit(CustomerChange{MemberPrev: &before, MemberNext: &after})
	})
	if err != nil {
		return CustomerMemberRow{}, CustomerMemberRow{}, err
	}
	return next, prev, nil
}

// requireSenderTx refuses an invitation sent as a customer's administrator by
// somebody who is not one: senderKey must be named on the customer at
// customer.admin. "" — a hub administrator, the operator — passes.
func requireSenderTx(tx *sql.Tx, customerID, senderKey string) error {
	if senderKey == "" {
		return nil
	}
	admins, err := queryCustomerMembers(tx, `WHERE customer_id = ? AND identity_key = ? AND role = ?`,
		customerID, senderKey, CustomerRoleAdmin)
	if err != nil {
		return err
	}
	if len(admins) == 0 {
		return fmt.Errorf("%w: %s", ErrInvitationVoid, senderKey)
	}
	return nil
}

// requireActiveCustomerTx refuses a customer that does not exist, is
// suspended or is closed.
func requireActiveCustomerTx(tx *sql.Tx, id string) error {
	c, found, err := getCustomerTx(tx, id)
	if err != nil {
		return err
	}
	switch {
	case !found:
		return fmt.Errorf("%w: %s", ErrCustomerNotFound, id)
	case c.Status == CustomerStatusClosed:
		return fmt.Errorf("%w: %s", ErrCustomerClosed, c.Slug)
	case c.Status != CustomerStatusActive:
		return fmt.Errorf("%w: %s", ErrCustomerSuspended, c.Slug)
	}
	return nil
}

func queryCustomerInvitations(q memberQuerier, where string, args ...any) ([]CustomerInvitationRow, error) {
	rows, err := q.Query(`SELECT `+customerInvitationColumns+` FROM customer_invitations `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list invitations: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []CustomerInvitationRow
	for rows.Next() {
		var r CustomerInvitationRow
		var created, expires, accepted, revoked string
		if err := rows.Scan(&r.ID, &r.CustomerID, &r.Email, &r.Role, &r.TokenHash, &r.SenderKey, &created, &r.CreatedBy, &expires,
			&accepted, &r.AcceptedBy, &revoked, &r.RevokedBy); err != nil {
			return nil, fmt.Errorf("statedb: scan invitation: %w", classifyDriverErr(err))
		}
		r.CreatedAt, r.ExpiresAt = parseOptionalTime(created), parseOptionalTime(expires)
		r.AcceptedAt, r.RevokedAt = parseOptionalTime(accepted), parseOptionalTime(revoked)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list invitations: %w", classifyDriverErr(err))
	}
	return out, nil
}
