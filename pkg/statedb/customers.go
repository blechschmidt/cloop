package statedb

// Customer storage (Task 20522). See migrations/0106_customers.sql for the
// tables.
//
// Mechanical accessors, like teams.go: what a customer means — who belongs to
// one through an identity-provider or SCIM group, which statuses exist and how
// one moves to the next, how slugs and identity keys are normalised — belongs
// to pkg/customer, and who may reach what to authz.CustomerAllows. What this
// layer guarantees is what only a transaction can:
//
//   - every change commits together with the audit rows that record it;
//   - a closed customer is never reopened, and nothing is assigned to one;
//   - no stored pairing joins two customers. A project bound to an executor or
//     an executor pool, a project shared with a team, and a project on another
//     project's readers list each pair two owners; when both are customers they
//     are the same customer. The writes that make a pairing (BindProjectExecutor,
//     BindProjectPool, PutProjectMember, AddProjectReader) and the assignment
//     that changes an owner (AssignCustomer) check it inside their own
//     transaction, so a race between two of them cannot leave one behind.
//
// A resource owned by no customer pairs with anything: what the hub's own
// operators lend a customer — a shared executor, say — is their decision, and
// people inside a customer cannot reach it to make it for them.

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Customer statuses as stored.
const (
	CustomerStatusActive    = "active"
	CustomerStatusSuspended = "suspended"
	CustomerStatusClosed    = "closed"
)

// Customer member roles as stored.
const (
	CustomerRoleAdmin  = "customer.admin"
	CustomerRoleMember = "customer.member"
)

// The kinds of resource a customer owns, as AssignCustomer names them.
const (
	CustomerResourceProject  = "project"
	CustomerResourceExecutor = "executor"
	CustomerResourcePool     = "pool"
	CustomerResourceTeam     = "team"
)

// CustomerRow is one row of customers.
type CustomerRow struct {
	ID              string
	Slug            string
	Name            string
	Status          string
	BillingContact  string
	IdPGroup        string
	SCIMGroup       string
	CreatedAt       time.Time
	CreatedBy       string
	UpdatedAt       time.Time
	UpdatedBy       string
	StatusChangedAt time.Time
	StatusChangedBy string
	StatusReason    string
	ClosedAt        time.Time
}

// CustomerMemberRow is one row of customer_members.
type CustomerMemberRow struct {
	CustomerID  string
	IdentityKey string
	Role        string
	AddedAt     time.Time
	AddedBy     string
}

// CustomerAssignment is one change of a resource's owner.
type CustomerAssignment struct {
	// Kind is one of the CustomerResource constants; ID the project's hub
	// path, the executor's or pool's ID, or the team's slug.
	Kind string
	ID   string
	// CustomerID is the new owner and PrevCustomerID the old one; "" is none.
	CustomerID     string
	PrevCustomerID string
	AssignedAt     time.Time
	AssignedBy     string
}

// CustomerOwnership is every resource a customer owns, by kind: resource → customer ID.
type CustomerOwnership struct {
	Projects  map[string]string
	Executors map[string]string
	Pools     map[string]string
	Teams     map[string]string
}

// CustomerChange is what a customer write did, for the audit rows committed
// with it. Exactly the fields the operation touched are set.
type CustomerChange struct {
	// Prev and Next are the customer row before and after; Prev is nil for a
	// creation.
	Prev, Next *CustomerRow
	// MemberPrev and MemberNext are the member row before and after an add, a
	// role change or a removal.
	MemberPrev, MemberNext *CustomerMemberRow
	// Assignment is set for a change of a resource's owner.
	Assignment *CustomerAssignment
	// Held is set for a removal by a customer's administrator, which leaves
	// the person held at the boundary (customer_departures); Released for a
	// hub administrator letting a held person go.
	Held     bool
	Released *CustomerDepartureRow
}

// CustomerAudit builds the audit events committed together with a customer
// change. Returning an error aborts the change: an access change with no
// record is treated as one that did not happen.
type CustomerAudit func(CustomerChange) ([]*AuditEvent, error)

// ErrCustomerNotFound is returned when a customer does not exist.
var ErrCustomerNotFound = errors.New("statedb: customer not found")

// ErrCustomerExists is returned when a slug is already taken.
var ErrCustomerExists = errors.New("statedb: customer already exists")

// ErrCustomerClosed is returned for a change a closed customer cannot take.
var ErrCustomerClosed = errors.New("statedb: customer is closed")

// ErrCustomerBoundary is wrapped by every refusal of a pairing that would join
// two customers; see CustomerBoundaryError.
var ErrCustomerBoundary = errors.New("statedb: that would join two customers")

// CustomerPairing is one stored pairing between two owners.
type CustomerPairing struct {
	// Kind is "binding" (a project bound to an executor or pool), "share" (a
	// project shared with a team) or "reader" (a project on another's readers
	// list).
	Kind string
	// Project is the project's hub path; Other the executor ID, "pool:<id>",
	// "team:<slug>" or the other project's path.
	Project string
	Other   string
	// ProjectCustomer and OtherCustomer are their owners.
	ProjectCustomer string
	OtherCustomer   string
}

func (p CustomerPairing) String() string {
	owner := func(c string) string {
		if c == "" {
			return "no customer"
		}
		return "customer " + c
	}
	switch p.Kind {
	case "binding":
		return fmt.Sprintf("%s (%s) is bound to %s (%s)", p.Project, owner(p.ProjectCustomer), p.Other, owner(p.OtherCustomer))
	case "share":
		return fmt.Sprintf("%s (%s) is shared with %s (%s)", p.Project, owner(p.ProjectCustomer), p.Other, owner(p.OtherCustomer))
	default:
		return fmt.Sprintf("%s (customer %s) and %s (customer %s) are on each other's readers list", p.Project, p.ProjectCustomer, p.Other, p.OtherCustomer)
	}
}

// CustomerBoundaryError is a refusal naming the pairings that would have
// joined two customers.
type CustomerBoundaryError struct {
	Pairings []CustomerPairing
}

func (e *CustomerBoundaryError) Error() string {
	parts := make([]string, 0, len(e.Pairings))
	for _, p := range e.Pairings {
		parts = append(parts, p.String())
	}
	return ErrCustomerBoundary.Error() + ": " + strings.Join(parts, "; ")
}

func (e *CustomerBoundaryError) Unwrap() error { return ErrCustomerBoundary }

const customerColumns = `id, slug, name, status, billing_contact, idp_group, scim_group, created_at, created_by,
	updated_at, updated_by, status_changed_at, status_changed_by, status_reason, closed_at`
const customerMemberColumns = `customer_id, identity_key, role, added_at, added_by`

// OwnerProjectPath is the project whose owner decides a path's: the path
// itself, or for a parallel feature or a worktree of a project, that project.
// A feature's feature is its outermost project's.
func OwnerProjectPath(path string) string {
	path = strings.TrimSpace(path)
	for _, marker := range []string{"/.cloop/features/", "/.cloop/worktrees/"} {
		if i := strings.Index(path, marker); i > 0 {
			path = path[:i]
		}
	}
	return path
}

// ── reads ────────────────────────────────────────────────────────────────────

// ListCustomers returns every customer, ordered by slug.
func (d *DB) ListCustomers() ([]CustomerRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return queryCustomers(d.conn, `ORDER BY slug`)
}

// ListCustomerMembers returns every named customer member, ordered by customer
// then identity. The whole table, for the cache in pkg/customer.
func (d *DB) ListCustomerMembers() ([]CustomerMemberRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return queryCustomerMembers(d.conn, `ORDER BY customer_id, identity_key`)
}

// GetCustomer returns the customer with id.
func (d *DB) GetCustomer(id string) (CustomerRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	row, found, err := getCustomerTx(d.conn, strings.TrimSpace(id))
	if err != nil {
		return CustomerRow{}, err
	}
	if !found {
		return CustomerRow{}, fmt.Errorf("%w: %s", ErrCustomerNotFound, id)
	}
	return row, nil
}

// CustomerOwnershipAll returns every owner column that names a customer. Only
// assigned rows are read, so it stays as small as what customers own.
func (d *DB) CustomerOwnershipAll() (CustomerOwnership, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := CustomerOwnership{Projects: map[string]string{}, Executors: map[string]string{},
		Pools: map[string]string{}, Teams: map[string]string{}}
	for _, src := range []struct {
		query string
		into  map[string]string
	}{
		{`SELECT project_path, customer_id FROM project_customers WHERE customer_id IS NOT NULL AND customer_id != ''`, out.Projects},
		{`SELECT id, customer_id FROM executors WHERE customer_id IS NOT NULL AND customer_id != ''`, out.Executors},
		{`SELECT id, customer_id FROM executor_pools WHERE customer_id IS NOT NULL AND customer_id != ''`, out.Pools},
		{`SELECT slug, customer_id FROM teams WHERE customer_id IS NOT NULL AND customer_id != ''`, out.Teams},
	} {
		rows, err := d.conn.Query(src.query)
		if err != nil {
			return CustomerOwnership{}, fmt.Errorf("statedb: read customer ownership: %w", classifyDriverErr(err))
		}
		for rows.Next() {
			var id, customer string
			if err := rows.Scan(&id, &customer); err != nil {
				rows.Close()
				return CustomerOwnership{}, fmt.Errorf("statedb: scan customer ownership: %w", classifyDriverErr(err))
			}
			src.into[id] = customer
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return CustomerOwnership{}, fmt.Errorf("statedb: read customer ownership: %w", classifyDriverErr(err))
		}
	}
	return out, nil
}

// ProjectCustomer returns the customer owning the project at path, or "".
func (d *DB) ProjectCustomer(path string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return customerOfProjectTx(d.conn, path)
}

// ExecutorCustomer returns the customer owning an executor, or "": a virtual
// executor's is its device's, and a pool runner's its pool's.
func (d *DB) ExecutorCustomer(id string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return customerOfExecutorTx(d.conn, id)
}

// ── writes ───────────────────────────────────────────────────────────────────

// CreateCustomer inserts a customer, active, refusing a slug or ID already
// taken with an error wrapping ErrCustomerExists.
func (d *DB) CreateCustomer(row CustomerRow, audit CustomerAudit) (CustomerRow, error) {
	row.ID, row.Slug = strings.TrimSpace(row.ID), strings.TrimSpace(row.Slug)
	if row.ID == "" || row.Slug == "" {
		return CustomerRow{}, errors.New("statedb: a customer needs an id and a slug")
	}
	if row.CreatedAt.IsZero() {
		row.CreatedAt = time.Now()
	}
	row.CreatedAt = row.CreatedAt.UTC()
	row.UpdatedAt, row.UpdatedBy = row.CreatedAt, row.CreatedBy
	row.Status = CustomerStatusActive
	row.StatusChangedAt, row.StatusChangedBy, row.StatusReason, row.ClosedAt = time.Time{}, "", "", time.Time{}
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		for _, q := range []struct{ where, arg string }{{`WHERE id = ?`, row.ID}, {`WHERE slug = ?`, row.Slug}} {
			have, err := queryCustomers(tx, q.where, q.arg)
			if err != nil {
				return nil, err
			}
			if len(have) > 0 {
				return nil, fmt.Errorf("%w: %s", ErrCustomerExists, q.arg)
			}
		}
		if _, err := tx.Exec(`INSERT INTO customers (`+customerColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			row.ID, row.Slug, row.Name, row.Status, row.BillingContact, row.IdPGroup, row.SCIMGroup,
			formatOptionalTime(row.CreatedAt), row.CreatedBy, formatOptionalTime(row.UpdatedAt), row.UpdatedBy,
			"", "", "", "",
		); err != nil {
			if isUniqueConstraintErr(err) {
				return nil, fmt.Errorf("%w: %s", ErrCustomerExists, row.Slug)
			}
			return nil, fmt.Errorf("statedb: insert customer %s: %w", row.Slug, classifyDriverErr(err))
		}
		if audit == nil {
			return nil, nil
		}
		stored := row
		return audit(CustomerChange{Next: &stored})
	})
	if err != nil {
		return CustomerRow{}, err
	}
	return row, nil
}

// UpdateCustomer replaces a customer's name, billing contact and group links,
// returning the row as stored and the one it replaced. Status is not touched:
// SetCustomerStatus is the only way it moves.
func (d *DB) UpdateCustomer(row CustomerRow, audit CustomerAudit) (CustomerRow, CustomerRow, error) {
	row.ID = strings.TrimSpace(row.ID)
	if row.UpdatedAt.IsZero() {
		row.UpdatedAt = time.Now()
	}
	row.UpdatedAt = row.UpdatedAt.UTC()
	var prev CustomerRow
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		existing, found, err := getCustomerTx(tx, row.ID)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("%w: %s", ErrCustomerNotFound, row.ID)
		}
		if existing.Status == CustomerStatusClosed {
			return nil, fmt.Errorf("%w: %s", ErrCustomerClosed, existing.Slug)
		}
		prev = existing
		next := existing
		next.Name, next.BillingContact, next.IdPGroup, next.SCIMGroup = row.Name, row.BillingContact, row.IdPGroup, row.SCIMGroup
		next.UpdatedAt, next.UpdatedBy = row.UpdatedAt, row.UpdatedBy
		if _, err := tx.Exec(
			`UPDATE customers SET name = ?, billing_contact = ?, idp_group = ?, scim_group = ?, updated_at = ?, updated_by = ? WHERE id = ?`,
			next.Name, next.BillingContact, next.IdPGroup, next.SCIMGroup, formatOptionalTime(next.UpdatedAt), next.UpdatedBy, next.ID,
		); err != nil {
			return nil, fmt.Errorf("statedb: update customer %s: %w", next.Slug, classifyDriverErr(err))
		}
		row = next
		if audit == nil {
			return nil, nil
		}
		before, after := existing, next
		return audit(CustomerChange{Prev: &before, Next: &after})
	})
	if err != nil {
		return CustomerRow{}, CustomerRow{}, err
	}
	return row, prev, nil
}

// SetCustomerStatus moves a customer to status, returning the row as stored
// and the one it replaced. pkg/customer decides which moves are allowed; this
// refuses only the one a database must never take — leaving closed — and a
// status it does not know.
func (d *DB) SetCustomerStatus(id, status, by, reason string, at time.Time, audit CustomerAudit) (CustomerRow, CustomerRow, error) {
	id, status = strings.TrimSpace(id), strings.TrimSpace(status)
	switch status {
	case CustomerStatusActive, CustomerStatusSuspended, CustomerStatusClosed:
	default:
		return CustomerRow{}, CustomerRow{}, fmt.Errorf("statedb: unknown customer status %q", status)
	}
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	var prev, next CustomerRow
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		existing, found, err := getCustomerTx(tx, id)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("%w: %s", ErrCustomerNotFound, id)
		}
		if existing.Status == CustomerStatusClosed {
			return nil, fmt.Errorf("%w: %s", ErrCustomerClosed, existing.Slug)
		}
		prev, next = existing, existing
		next.Status, next.StatusChangedAt, next.StatusChangedBy, next.StatusReason = status, at, by, reason
		next.UpdatedAt, next.UpdatedBy = at, by
		if status == CustomerStatusClosed {
			next.ClosedAt = at
		}
		if _, err := tx.Exec(`UPDATE customers SET status = ?, status_changed_at = ?, status_changed_by = ?, status_reason = ?,
			closed_at = ?, updated_at = ?, updated_by = ? WHERE id = ?`,
			next.Status, formatOptionalTime(next.StatusChangedAt), next.StatusChangedBy, next.StatusReason,
			formatOptionalTime(next.ClosedAt), formatOptionalTime(next.UpdatedAt), next.UpdatedBy, next.ID,
		); err != nil {
			return nil, fmt.Errorf("statedb: set customer %s %s: %w", existing.Slug, status, classifyDriverErr(err))
		}
		if audit == nil {
			return nil, nil
		}
		before, after := prev, next
		return audit(CustomerChange{Prev: &before, Next: &after})
	})
	if err != nil {
		return CustomerRow{}, CustomerRow{}, err
	}
	return next, prev, nil
}

// PutCustomerMember names a person on a customer at a role, returning the row
// as stored and the one it replaced (nil for a new member). Re-adding a person
// at the role they hold writes nothing, and audit is not called.
func (d *DB) PutCustomerMember(row CustomerMemberRow, audit CustomerAudit) (CustomerMemberRow, *CustomerMemberRow, error) {
	row.CustomerID, row.IdentityKey, row.Role = strings.TrimSpace(row.CustomerID), strings.TrimSpace(row.IdentityKey), strings.TrimSpace(row.Role)
	if row.CustomerID == "" || row.IdentityKey == "" {
		return CustomerMemberRow{}, nil, errors.New("statedb: a customer member needs a customer and an identity key")
	}
	if row.Role != CustomerRoleAdmin && row.Role != CustomerRoleMember {
		return CustomerMemberRow{}, nil, fmt.Errorf("statedb: unknown customer role %q", row.Role)
	}
	if row.AddedAt.IsZero() {
		row.AddedAt = time.Now()
	}
	row.AddedAt = row.AddedAt.UTC()
	var prev *CustomerMemberRow
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		c, found, err := getCustomerTx(tx, row.CustomerID)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("%w: %s", ErrCustomerNotFound, row.CustomerID)
		}
		if c.Status == CustomerStatusClosed {
			return nil, fmt.Errorf("%w: %s", ErrCustomerClosed, c.Slug)
		}
		have, err := queryCustomerMembers(tx, `WHERE customer_id = ? AND identity_key = ?`, row.CustomerID, row.IdentityKey)
		if err != nil {
			return nil, err
		}
		if len(have) > 0 {
			if have[0].Role == row.Role {
				row = have[0]
				prev = &have[0]
				return nil, nil
			}
			old := have[0]
			prev = &old
			row.AddedAt, row.AddedBy = old.AddedAt, old.AddedBy
			if _, err := tx.Exec(`UPDATE customer_members SET role = ? WHERE customer_id = ? AND identity_key = ?`,
				row.Role, row.CustomerID, row.IdentityKey); err != nil {
				return nil, fmt.Errorf("statedb: change %s's role on customer %s: %w", row.IdentityKey, c.Slug, classifyDriverErr(err))
			}
		} else if _, err := tx.Exec(`INSERT INTO customer_members (`+customerMemberColumns+`) VALUES (?, ?, ?, ?, ?)`,
			row.CustomerID, row.IdentityKey, row.Role, formatOptionalTime(row.AddedAt), row.AddedBy,
		); err != nil {
			return nil, fmt.Errorf("statedb: add %s to customer %s: %w", row.IdentityKey, c.Slug, classifyDriverErr(err))
		}
		if audit == nil {
			return nil, nil
		}
		stored := row
		return audit(CustomerChange{MemberPrev: prev, MemberNext: &stored})
	})
	if err != nil {
		return CustomerMemberRow{}, nil, err
	}
	return row, prev, nil
}

// RemoveCustomerMember takes a person off a customer by name and returns the
// row removed, or nil when there was none — nothing is written then and audit
// is not called.
func (d *DB) RemoveCustomerMember(customerID, identityKey string, audit CustomerAudit) (*CustomerMemberRow, error) {
	customerID, key := strings.TrimSpace(customerID), strings.TrimSpace(identityKey)
	var removed *CustomerMemberRow
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		have, err := queryCustomerMembers(tx, `WHERE customer_id = ? AND identity_key = ?`, customerID, key)
		if err != nil || len(have) == 0 {
			return nil, err
		}
		if _, err := tx.Exec(`DELETE FROM customer_members WHERE customer_id = ? AND identity_key = ?`, customerID, key); err != nil {
			return nil, fmt.Errorf("statedb: remove %s from customer %s: %w", key, customerID, classifyDriverErr(err))
		}
		// The removal a hub administrator — or the operator — makes lets the
		// person go: an earlier hold on them for this customer goes with it.
		if _, err := tx.Exec(`DELETE FROM customer_departures WHERE customer_id = ? AND identity_key = ?`, customerID, key); err != nil {
			return nil, fmt.Errorf("statedb: let %s go from customer %s: %w", key, customerID, classifyDriverErr(err))
		}
		removed = &have[0]
		if audit == nil {
			return nil, nil
		}
		return audit(CustomerChange{MemberPrev: removed})
	})
	if err != nil {
		return nil, err
	}
	return removed, nil
}

// AssignCustomer makes customerID ("" for none) the owner of a resource and
// returns what changed. It refuses, inside the transaction that would have
// done it:
//
//   - a customer that does not exist, or is closed;
//   - a resource that does not exist (an executor, pool or team), a revoked
//     pool, a virtual executor or a pool's runner — those always belong to
//     their device's and their pool's customer;
//   - an assignment that would leave a pairing joining two customers
//     (CustomerBoundaryError, naming every one).
//
// Assigning a resource to the customer that already owns it writes nothing,
// and audit is not called.
func (d *DB) AssignCustomer(kind, id, customerID, by string, at time.Time, audit CustomerAudit) (CustomerAssignment, error) {
	kind, id, customerID = strings.TrimSpace(kind), strings.TrimSpace(id), strings.TrimSpace(customerID)
	if id == "" {
		return CustomerAssignment{}, fmt.Errorf("statedb: assign a %s: which one is required", kind)
	}
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	a := CustomerAssignment{Kind: kind, ID: id, CustomerID: customerID, AssignedAt: at, AssignedBy: by}
	err := d.customerTx(func(tx *sql.Tx) ([]*AuditEvent, error) {
		if customerID != "" {
			c, found, err := getCustomerTx(tx, customerID)
			if err != nil {
				return nil, err
			}
			if !found {
				return nil, fmt.Errorf("%w: %s", ErrCustomerNotFound, customerID)
			}
			if c.Status == CustomerStatusClosed {
				return nil, fmt.Errorf("%w: %s takes on nothing new", ErrCustomerClosed, c.Slug)
			}
		}
		prev, err := currentOwnerTx(tx, kind, id)
		if err != nil {
			return nil, err
		}
		a.PrevCustomerID = prev
		if prev == customerID {
			return nil, nil
		}
		if kind == CustomerResourcePool {
			// A pool's runners were minted, and placed, for the customer that
			// owned it then (Task 20525): on that customer's dedicated nodes,
			// or on shared ones when no customer owned it. One moved while any
			// is live would hand the new owner's runs to runners placed for
			// somebody else — on another customer's nodes, or on nodes every
			// customer's runs share.
			live, err := countLivePoolRunners(tx, id, at)
			if err != nil {
				return nil, err
			}
			if live > 0 {
				return nil, fmt.Errorf("%w: executor pool %s has %d live runner(s); cordon it (cloop executor pool "+
					"cordon %s) and move it once they are gone", ErrExecutorPoolHasRunners, id, live, id)
			}
		}
		conflicts, err := assignmentConflictsTx(tx, kind, id, customerID)
		if err != nil {
			return nil, err
		}
		if len(conflicts) > 0 {
			return nil, &CustomerBoundaryError{Pairings: conflicts}
		}
		var value any
		if customerID != "" {
			value = customerID
		}
		switch kind {
		case CustomerResourceProject:
			_, err = tx.Exec(`INSERT INTO project_customers (project_path, customer_id, assigned_at, assigned_by) VALUES (?, ?, ?, ?)
				ON CONFLICT(project_path) DO UPDATE SET customer_id = excluded.customer_id,
				assigned_at = excluded.assigned_at, assigned_by = excluded.assigned_by`,
				id, value, formatOptionalTime(at), by)
		case CustomerResourceExecutor:
			_, err = tx.Exec(`UPDATE executors SET customer_id = ? WHERE id = ?`, value, id)
		case CustomerResourcePool:
			_, err = tx.Exec(`UPDATE executor_pools SET customer_id = ? WHERE id = ?`, value, id)
		case CustomerResourceTeam:
			_, err = tx.Exec(`UPDATE teams SET customer_id = ? WHERE slug = ?`, value, id)
		}
		if err != nil {
			return nil, fmt.Errorf("statedb: assign %s %s: %w", kind, id, classifyDriverErr(err))
		}
		if audit == nil {
			return nil, nil
		}
		stored := a
		return audit(CustomerChange{Assignment: &stored})
	})
	if err != nil {
		return CustomerAssignment{}, err
	}
	return a, nil
}

// ForgetProjectCustomer drops a removed project's owner row, so a project
// later created at the same path starts owned by whoever creates it rather
// than by a customer it never belonged to. The rows of its features go with
// it.
func (d *DB) ForgetProjectCustomer(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.conn.Exec(`DELETE FROM project_customers WHERE project_path = ? OR project_path LIKE ? ESCAPE '\'`,
		path, likePrefix(path+"/.cloop/")+"%"); err != nil {
		return fmt.Errorf("statedb: forget the customer of %s: %w", path, classifyDriverErr(err))
	}
	return nil
}

// customerTx runs fn in one write transaction and commits the audit events it
// returns in the same commit.
func (d *DB) customerTx(fn func(tx *sql.Tx) ([]*AuditEvent, error)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.conn.Begin()
	if err != nil {
		return fmt.Errorf("statedb: customers: begin: %w", classifyDriverErr(err))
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
		return fmt.Errorf("statedb: customers: commit: %w", classifyDriverErr(err))
	}
	return nil
}

// ── the boundary between customers ──────────────────────────────────────────

// customerQuerier is what every owner lookup reads through: the handle, or a
// transaction.
type customerQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
}

// customersMeet reports whether a pairing between resources owned by a and b
// stays within one customer: always where either belongs to none.
func customersMeet(a, b string) bool { return a == "" || b == "" || a == b }

// bindingAllowed reports whether a project owned by project may run on an
// executor or pool owned by exec. A customer's executor runs that customer's
// projects alone — not another customer's, and not the operator's own, whose
// source would land on a machine the customer controls — while one no
// customer owns may run anyone's: capacity the hub's administrators lend.
func bindingAllowed(project, exec string) bool { return exec == "" || exec == project }

// BindingAllowed is bindingAllowed for the hub's dispatch-time check of a
// project and the executor it resolved to.
func BindingAllowed(projectCustomer, executorCustomer string) bool {
	return bindingAllowed(projectCustomer, executorCustomer)
}

// customerOfColumnTx reads one nullable customer_id; a missing row is no
// customer.
func customerOfColumnTx(q customerQuerier, query, arg string) (string, error) {
	var c sql.NullString
	err := q.QueryRow(query, strings.TrimSpace(arg)).Scan(&c)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("statedb: read an owner: %w", classifyDriverErr(err))
	}
	return strings.TrimSpace(c.String), nil
}

// customerOfProjectTx returns the customer owning the project at path; a
// feature's and a worktree's is its project's.
func customerOfProjectTx(q customerQuerier, path string) (string, error) {
	return customerOfColumnTx(q, `SELECT customer_id FROM project_customers WHERE project_path = ?`, OwnerProjectPath(path))
}

// customerOfExecutorTx returns the customer owning an executor: a virtual
// executor's is its device's, a pool runner's its pool's, and a binding value
// "pool:<id>" names the pool itself.
func customerOfExecutorTx(q customerQuerier, id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", nil
	}
	if pool, ok := strings.CutPrefix(id, "pool:"); ok {
		return customerOfColumnTx(q, `SELECT customer_id FROM executor_pools WHERE id = ?`, pool)
	}
	var parent string
	err := q.QueryRow(`SELECT parent_id FROM virtual_executors WHERE id = ?`, id).Scan(&parent)
	switch {
	case err == nil && strings.TrimSpace(parent) != "":
		id = strings.TrimSpace(parent)
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return "", fmt.Errorf("statedb: read a virtual executor's device: %w", classifyDriverErr(err))
	}
	var pool string
	err = q.QueryRow(`SELECT pool_id FROM executor_pool_runners WHERE executor_id = ? ORDER BY minted_at DESC LIMIT 1`, id).Scan(&pool)
	switch {
	case err == nil && strings.TrimSpace(pool) != "":
		return customerOfColumnTx(q, `SELECT customer_id FROM executor_pools WHERE id = ?`, pool)
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return "", fmt.Errorf("statedb: read a runner's pool: %w", classifyDriverErr(err))
	}
	return customerOfColumnTx(q, `SELECT customer_id FROM executors WHERE id = ?`, id)
}

// customerOfShareTx returns the customer owning the grantee of a project
// share: a team's owner, the customer of a customer's built-in team, or ""
// for a person and for the hub's built-in team.
func customerOfShareTx(q customerQuerier, identityKey string) (string, error) {
	slug, ok := TeamSlugOfKey(identityKey)
	if !ok || slug == EveryoneTeam {
		return "", nil
	}
	// Everyone in a customer (Task 20523) is that customer's by its name.
	if id, builtin := CustomerOfBuiltinTeam(slug); builtin {
		return id, nil
	}
	return customerOfColumnTx(q, `SELECT customer_id FROM teams WHERE slug = ?`, slug)
}

// requireSameCustomerTx refuses a pairing of project with other (owned by
// otherCustomer) when the two belong to different customers.
func requireSameCustomerTx(q customerQuerier, kind, project, other, otherCustomer string) error {
	if otherCustomer == "" {
		return nil
	}
	pc, err := customerOfProjectTx(q, project)
	if err != nil {
		return err
	}
	if customersMeet(pc, otherCustomer) {
		return nil
	}
	return &CustomerBoundaryError{Pairings: []CustomerPairing{{Kind: kind, Project: project, Other: other,
		ProjectCustomer: pc, OtherCustomer: otherCustomer}}}
}

// requireBindingWithinCustomerTx refuses binding project to executor (an
// executor ID or "pool:<id>") another customer owns — or any customer, for a
// project no customer owns (bindingAllowed).
func requireBindingWithinCustomerTx(q customerQuerier, project, executor string) error {
	ec, err := customerOfExecutorTx(q, executor)
	if err != nil || ec == "" {
		return err
	}
	pc, err := customerOfProjectTx(q, project)
	if err != nil {
		return err
	}
	if bindingAllowed(pc, ec) {
		return nil
	}
	return &CustomerBoundaryError{Pairings: []CustomerPairing{{Kind: "binding", Project: project, Other: executor,
		ProjectCustomer: pc, OtherCustomer: ec}}}
}

// requireShareWithinCustomerTx refuses sharing project with a team a
// customer owns — one of its teams, or everyone in it — unless the project
// is that customer's too (Task 20523): a customer's team decides who is on it
// from inside the customer, so it reaches that customer's projects alone, as
// a customer's executor runs them alone (bindingAllowed).
func requireShareWithinCustomerTx(q customerQuerier, project, identityKey string) error {
	tc, err := customerOfShareTx(q, identityKey)
	if err != nil || tc == "" {
		return err
	}
	pc, err := customerOfProjectTx(q, project)
	if err != nil {
		return err
	}
	if bindingAllowed(pc, tc) {
		return nil
	}
	return &CustomerBoundaryError{Pairings: []CustomerPairing{{Kind: "share", Project: project, Other: identityKey,
		ProjectCustomer: pc, OtherCustomer: tc}}}
}

// requireReaderWithinCustomerTx refuses a readers-list entry joining two
// customers' projects.
func requireReaderWithinCustomerTx(q customerQuerier, project, reader string) error {
	rc, err := customerOfProjectTx(q, reader)
	if err != nil {
		return err
	}
	return requireSameCustomerTx(q, "reader", project, reader, rc)
}

// currentOwnerTx returns a resource's owner, refusing one AssignCustomer may
// not move.
func currentOwnerTx(tx *sql.Tx, kind, id string) (string, error) {
	switch kind {
	case CustomerResourceProject:
		if OwnerProjectPath(id) != id {
			return "", fmt.Errorf("statedb: %s is part of the project at %s, and belongs to its customer", id, OwnerProjectPath(id))
		}
		return customerOfProjectTx(tx, id)
	case CustomerResourceExecutor:
		var kindOf string
		var c sql.NullString
		err := tx.QueryRow(`SELECT kind, customer_id FROM executors WHERE id = ?`, id).Scan(&kindOf, &c)
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("%w: %q", ErrExecutorNotFound, id)
		}
		if err != nil {
			return "", fmt.Errorf("statedb: read executor %s: %w", id, classifyDriverErr(err))
		}
		if strings.TrimSpace(kindOf) == "localprocess" {
			return "", fmt.Errorf("statedb: %s runs workloads on the hub's own host, which belongs to the hub's operator and to no customer", id)
		}
		var parent string
		if err := tx.QueryRow(`SELECT parent_id FROM virtual_executors WHERE id = ?`, id).Scan(&parent); err == nil {
			return "", fmt.Errorf("statedb: %s is a virtual executor of %s, and belongs to its device's customer — assign the device", id, parent)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("statedb: read executor %s: %w", id, classifyDriverErr(err))
		}
		var pool string
		if err := tx.QueryRow(`SELECT pool_id FROM executor_pool_runners WHERE executor_id = ? LIMIT 1`, id).Scan(&pool); err == nil {
			return "", fmt.Errorf("statedb: %s is a runner of executor pool %s, and belongs to its pool's customer — assign the pool", id, pool)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("statedb: read executor %s: %w", id, classifyDriverErr(err))
		}
		return strings.TrimSpace(c.String), nil
	case CustomerResourcePool:
		row, err := getExecutorPool(tx, id)
		if err != nil {
			return "", err
		}
		if row.Revoked() {
			return "", fmt.Errorf("%w: %q", ErrExecutorPoolRevoked, id)
		}
		return customerOfColumnTx(tx, `SELECT customer_id FROM executor_pools WHERE id = ?`, id)
	case CustomerResourceTeam:
		if id == EveryoneTeam {
			return "", fmt.Errorf("statedb: %q is the built-in team of every signed-in identity and belongs to no customer", id)
		}
		if _, found, err := getTeamTx(tx, id); err != nil {
			return "", err
		} else if !found {
			return "", fmt.Errorf("%w: %s", ErrTeamNotFound, id)
		}
		return customerOfColumnTx(tx, `SELECT customer_id FROM teams WHERE slug = ?`, id)
	}
	return "", fmt.Errorf("statedb: a customer owns projects, executors, pools and teams, not %q", kind)
}

// assignmentConflictsTx lists the pairings that would join two customers if
// the resource (kind, id) belonged to customerID.
func assignmentConflictsTx(tx *sql.Tx, kind, id, customerID string) ([]CustomerPairing, error) {
	// An executor, pool or team moved to no customer pairs with anything; a
	// project moved to none may no longer run on a customer's executor.
	if customerID == "" && kind != CustomerResourceProject {
		return nil, nil
	}
	var out []CustomerPairing
	add := func(p CustomerPairing) {
		ok := customersMeet(p.ProjectCustomer, p.OtherCustomer)
		if p.Kind == "binding" || p.Kind == "share" {
			// A customer's executor, pool and team reach that customer's
			// projects alone (Task 20523 for teams).
			ok = bindingAllowed(p.ProjectCustomer, p.OtherCustomer)
		}
		if !ok {
			out = append(out, p)
		}
	}
	switch kind {
	case CustomerResourceProject:
		// Its bindings, and its features' — a feature runs where it is bound.
		bindings, err := queryPairs(tx, `SELECT project_path, executor_id FROM project_executors
			WHERE project_path = ? OR project_path LIKE ? ESCAPE '\'`, id, likePrefix(id+"/.cloop/")+"%")
		if err != nil {
			return nil, err
		}
		for _, b := range bindings {
			ec, err := customerOfExecutorTx(tx, b[1])
			if err != nil {
				return nil, err
			}
			add(CustomerPairing{Kind: "binding", Project: b[0], Other: b[1], ProjectCustomer: customerID, OtherCustomer: ec})
		}
		shares, err := queryPairs(tx, `SELECT project_path, identity_key FROM project_members
			WHERE project_path = ? AND identity_key LIKE 'team:%'`, id)
		if err != nil {
			return nil, err
		}
		for _, s := range shares {
			tc, err := customerOfShareTx(tx, s[1])
			if err != nil {
				return nil, err
			}
			add(CustomerPairing{Kind: "share", Project: s[0], Other: s[1], ProjectCustomer: customerID, OtherCustomer: tc})
		}
		readers, err := queryPairs(tx, `SELECT project_path, reader_path FROM project_readers WHERE project_path = ? OR reader_path = ?`, id, id)
		if err != nil {
			return nil, err
		}
		for _, r := range readers {
			other := r[1]
			if other == id {
				other = r[0]
			}
			oc, err := customerOfProjectTx(tx, other)
			if err != nil {
				return nil, err
			}
			add(CustomerPairing{Kind: "reader", Project: id, Other: other, ProjectCustomer: customerID, OtherCustomer: oc})
		}
	case CustomerResourceExecutor, CustomerResourcePool:
		values := []string{id}
		if kind == CustomerResourcePool {
			values = []string{poolBindingValue(id)}
		} else {
			virtuals, err := queryPairs(tx, `SELECT id, parent_id FROM virtual_executors WHERE parent_id = ?`, id)
			if err != nil {
				return nil, err
			}
			for _, v := range virtuals {
				values = append(values, v[0])
			}
		}
		for _, v := range values {
			bound, err := queryPairs(tx, `SELECT project_path, executor_id FROM project_executors WHERE executor_id = ?`, v)
			if err != nil {
				return nil, err
			}
			for _, b := range bound {
				pc, err := customerOfProjectTx(tx, b[0])
				if err != nil {
					return nil, err
				}
				add(CustomerPairing{Kind: "binding", Project: b[0], Other: b[1], ProjectCustomer: pc, OtherCustomer: customerID})
			}
		}
	case CustomerResourceTeam:
		shared, err := queryPairs(tx, `SELECT project_path, identity_key FROM project_members WHERE identity_key = ?`, TeamShareKey(id))
		if err != nil {
			return nil, err
		}
		for _, s := range shared {
			pc, err := customerOfProjectTx(tx, s[0])
			if err != nil {
				return nil, err
			}
			add(CustomerPairing{Kind: "share", Project: s[0], Other: s[1], ProjectCustomer: pc, OtherCustomer: customerID})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Project != out[j].Project {
			return out[i].Project < out[j].Project
		}
		return out[i].Other < out[j].Other
	})
	return out, nil
}

// queryPairs reads two text columns per row.
func queryPairs(q customerQuerier, query string, args ...any) ([][2]string, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: read pairings: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var a, b string
		if err := rows.Scan(&a, &b); err != nil {
			return nil, fmt.Errorf("statedb: scan pairing: %w", classifyDriverErr(err))
		}
		out = append(out, [2]string{a, b})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: read pairings: %w", classifyDriverErr(err))
	}
	return out, nil
}

// likePrefix escapes s for a LIKE pattern with ESCAPE '\'.
func likePrefix(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func queryCustomers(q memberQuerier, where string, args ...any) ([]CustomerRow, error) {
	rows, err := q.Query(`SELECT `+customerColumns+` FROM customers `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list customers: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []CustomerRow
	for rows.Next() {
		var r CustomerRow
		var created, updated, changed, closed string
		if err := rows.Scan(&r.ID, &r.Slug, &r.Name, &r.Status, &r.BillingContact, &r.IdPGroup, &r.SCIMGroup,
			&created, &r.CreatedBy, &updated, &r.UpdatedBy, &changed, &r.StatusChangedBy, &r.StatusReason, &closed); err != nil {
			return nil, fmt.Errorf("statedb: scan customer: %w", classifyDriverErr(err))
		}
		r.CreatedAt, r.UpdatedAt = parseOptionalTime(created), parseOptionalTime(updated)
		r.StatusChangedAt, r.ClosedAt = parseOptionalTime(changed), parseOptionalTime(closed)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list customers: %w", classifyDriverErr(err))
	}
	return out, nil
}

func queryCustomerMembers(q memberQuerier, where string, args ...any) ([]CustomerMemberRow, error) {
	rows, err := q.Query(`SELECT `+customerMemberColumns+` FROM customer_members `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list customer members: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []CustomerMemberRow
	for rows.Next() {
		var r CustomerMemberRow
		var added string
		if err := rows.Scan(&r.CustomerID, &r.IdentityKey, &r.Role, &added, &r.AddedBy); err != nil {
			return nil, fmt.Errorf("statedb: scan customer member: %w", classifyDriverErr(err))
		}
		r.AddedAt = parseOptionalTime(added)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list customer members: %w", classifyDriverErr(err))
	}
	return out, nil
}

func getCustomerTx(q memberQuerier, id string) (CustomerRow, bool, error) {
	rows, err := queryCustomers(q, `WHERE id = ?`, id)
	if err != nil || len(rows) == 0 {
		return CustomerRow{}, false, err
	}
	return rows[0], true, nil
}
