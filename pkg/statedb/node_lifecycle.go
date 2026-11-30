package statedb

// node_lifecycle.go: the record of the nodes customer-dedicated executor pools
// ran on (Task 20525). See migrations/0109_node_lifecycle.sql for the table.
//
// A pool's Kubernetes executor controller reports its pool's nodes; the hub
// keeps, per node, when it was created, became ready and went, and whose it
// was. What is whose is the hub's own record: RecordPoolNodes reads the
// customer from the pool's row in the transaction that writes the nodes,
// never from a report, and writes it once. A report can fill in what was not
// known yet and close a node that went; it never moves an instant a report
// recorded, reopens a node a report said went, or changes a node's customer —
// so a controller that holds a pool's credential can neither move another
// customer's nodes onto its own bill nor rewrite its own customer's history.
//
// A report that says it lists every live node closes the live rows it leaves
// out, as gone since they were last seen: rows its own credential reported
// last at once, and rows of a credential that is no longer one of the pool's
// live ones — revoked, as a rotation does — once they have gone unreported
// for notLiveReporterGrace. Two clusters serving one pool, each with its own
// credential, never close each other's nodes, and one whose credential is
// being rotated has the time to report again over its new one.
//
// Such a close is the hub's guess, and the only one a report may correct: a
// later report that lists the node live reopens it — it never went — and one
// that says when it went puts that time in place of the guess, unless the
// node was recorded for another pool since. A node relabelled away from its
// pool and back is counted as the pool's in between.

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// notLiveReporterGrace is how long a node last reported over a credential
// that is no longer one of its pool's live ones goes unreported before
// another credential's complete report may close it: two of a controller's
// refreshes, which come every ten minutes.
const notLiveReporterGrace = 20 * time.Minute

// How a node's going was learned.
const (
	// NodeDeletionObserved: the controller saw the node deleted.
	NodeDeletionObserved = "observed"
	// NodeDeletionInferred: a report of all the pool's live nodes no longer
	// listed it, so it went at some point after it was last seen; its
	// deleted_at is when that was, the earliest it can have gone.
	NodeDeletionInferred = "inferred"
	// NodeDeletionPoolRevoked: the pool was revoked; its controller deletes
	// its nodes and reports nothing after that, so the record ends then.
	NodeDeletionPoolRevoked = "pool_revoked"
)

// PoolNodeRow is one node of a pool's dedicated nodes.
type PoolNodeRow struct {
	PoolID       string
	NodeUID      string
	NodeName     string
	CustomerID   string
	CredentialID string
	Provisioner  string
	NodePool     string
	VMSize       string
	Region       string
	Zone         string
	ResourceID   string
	CreatedAt    time.Time
	ReadyAt      time.Time
	DeletedAt    time.Time
	Deletion     string
	FirstSeenAt  time.Time
	LastSeenAt   time.Time
}

// Live reports whether the node had not gone when it was last recorded.
func (r PoolNodeRow) Live() bool { return r.DeletedAt.IsZero() }

// PoolNodeReport is what RecordPoolNodes records: one controller's report of
// its pool's nodes.
type PoolNodeReport struct {
	// PoolID is the pool the reporting credential belongs to. The customer
	// that owns it, read from its row in the recording transaction, is
	// written on nodes recorded for the first time.
	PoolID string
	// CredentialID is the reporting controller credential.
	CredentialID string
	// Nodes are the nodes reported: live ones with a zero DeletedAt, gone
	// ones with the time they went. Their PoolID, CustomerID, CredentialID,
	// Deletion and seen times are ignored.
	Nodes []PoolNodeRow
	// Complete says Nodes lists every live node of the pool: a node recorded
	// live that it leaves out is closed as gone at the time it was last seen.
	Complete bool
	// At is when the hub received the report.
	At time.Time
}

// PoolNodeChanges counts what one report changed.
type PoolNodeChanges struct {
	// Recorded is how many nodes were recorded for the first time.
	Recorded int
	// Ready is how many became ready.
	Ready int
	// Observed is how many were closed as gone because the report said so;
	// Inferred how many because a complete report left them out.
	Observed int
	Inferred int
	// Corrected is how many closed by inference the report listed: live
	// again, or gone when it says.
	Corrected int
}

// Changed reports whether anything was recorded, closed or corrected.
func (c PoolNodeChanges) Changed() bool {
	return c.Recorded+c.Ready+c.Observed+c.Inferred+c.Corrected > 0
}

const poolNodeColumns = `pool_id, node_uid, node_name, customer_id, credential_id, provisioner, node_pool,
	vm_size, region, zone, resource_id, created_at, ready_at, deleted_at, deletion, first_seen_at, last_seen_at`

func scanPoolNode(sc rowScanner) (PoolNodeRow, error) {
	var (
		r                                               PoolNodeRow
		created, ready, deleted, firstSeen, lastSeenRaw int64
	)
	if err := sc.Scan(&r.PoolID, &r.NodeUID, &r.NodeName, &r.CustomerID, &r.CredentialID, &r.Provisioner, &r.NodePool,
		&r.VMSize, &r.Region, &r.Zone, &r.ResourceID, &created, &ready, &deleted, &r.Deletion, &firstSeen,
		&lastSeenRaw); err != nil {
		return PoolNodeRow{}, err
	}
	r.CreatedAt, r.ReadyAt, r.DeletedAt = usageTime(created), usageTime(ready), usageTime(deleted)
	r.FirstSeenAt, r.LastSeenAt = usageTime(firstSeen), usageTime(lastSeenRaw)
	return r, nil
}

// RecordPoolNodes records a report of a pool's nodes in one transaction and
// says what it changed. See the file header for what a report may change.
func (d *DB) RecordPoolNodes(rep PoolNodeReport) (PoolNodeChanges, error) {
	var out PoolNodeChanges
	poolID := strings.TrimSpace(rep.PoolID)
	if poolID == "" {
		return out, errors.New("statedb: a node report needs its pool")
	}
	at := rep.At
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	err := d.usageTx("record pool nodes", func(tx *sql.Tx) error {
		// Whose the nodes are, and whether the pool may still report, as the
		// pool's row says now: a move to another customer or a revocation
		// that commits first is seen here.
		pool, err := getExecutorPool(tx, poolID)
		if err != nil {
			return err
		}
		if pool.Revoked() {
			return fmt.Errorf("%w: %q", ErrExecutorPoolRevoked, poolID)
		}
		reported := map[string]bool{}
		for _, n := range rep.Nodes {
			uid := strings.TrimSpace(n.NodeUID)
			if uid == "" {
				return errors.New("statedb: a reported node needs its uid")
			}
			if reported[uid] {
				continue
			}
			reported[uid] = true
			have, err := scanPoolNode(tx.QueryRow(`SELECT `+poolNodeColumns+` FROM node_lifecycle
				WHERE pool_id = ? AND node_uid = ?`, poolID, uid))
			switch {
			case errors.Is(err, sql.ErrNoRows):
				if err := insertPoolNodeTx(tx, poolID, pool.CustomerID, rep, n, at); err != nil {
					return err
				}
				out.Recorded++
				if !n.ReadyAt.IsZero() {
					out.Ready++
				}
				if !n.DeletedAt.IsZero() {
					out.Observed++
				}
				continue
			case err != nil:
				return fmt.Errorf("statedb: read node %s of pool %s: %w", uid, poolID, classifyDriverErr(err))
			}
			changes, err := updatePoolNodeTx(tx, have, n, rep.CredentialID, at)
			if err != nil {
				return err
			}
			out.Ready += changes.Ready
			out.Observed += changes.Observed
			out.Corrected += changes.Corrected
		}
		if !rep.Complete {
			return nil
		}
		// A complete report lists every live node it can see: a live row it
		// does not list went since it was last seen — if the row is this
		// credential's, or, once unreported for notLiveReporterGrace, one no
		// live credential of the pool holds (revoked, as by a rotation);
		// never another live controller's, which reports its own cluster's
		// nodes.
		rows, err := tx.Query(`SELECT `+poolNodeColumns+` FROM node_lifecycle WHERE pool_id = ? AND deleted_at = 0
			AND (credential_id = ? OR (last_seen_at < ? AND credential_id NOT IN
				(SELECT id FROM executor_pool_credentials WHERE pool_id = ? AND revoked_at = '' AND id IS NOT NULL)))`,
			poolID, rep.CredentialID, usageMicros(at.Add(-notLiveReporterGrace)), poolID)
		if err != nil {
			return fmt.Errorf("statedb: list the live nodes of pool %s: %w", poolID, classifyDriverErr(err))
		}
		var gone []PoolNodeRow
		for rows.Next() {
			r, err := scanPoolNode(rows)
			if err != nil {
				rows.Close()
				return fmt.Errorf("statedb: scan a node of pool %s: %w", poolID, classifyDriverErr(err))
			}
			if !reported[r.NodeUID] {
				gone = append(gone, r)
			}
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("statedb: list the live nodes of pool %s: %w", poolID, classifyDriverErr(err))
		}
		for _, r := range gone {
			// Live when it was last seen, and gone by now: it is billed to
			// the earliest it can have gone, never past a report's word.
			when := r.LastSeenAt
			if when.IsZero() {
				when = r.FirstSeenAt
			}
			if when.IsZero() {
				when = at
			}
			if _, err := tx.Exec(`UPDATE node_lifecycle SET deleted_at = ?, deletion = ?
				WHERE pool_id = ? AND node_uid = ? AND deleted_at = 0`,
				usageMicros(when), NodeDeletionInferred, poolID, r.NodeUID); err != nil {
				return fmt.Errorf("statedb: close node %s of pool %s: %w", r.NodeUID, poolID, classifyDriverErr(err))
			}
			out.Inferred++
		}
		return nil
	})
	if err != nil {
		return PoolNodeChanges{}, err
	}
	return out, nil
}

// insertPoolNodeTx records a node the hub has not heard of before, as
// customer's.
func insertPoolNodeTx(tx *sql.Tx, poolID, customer string, rep PoolNodeReport, n PoolNodeRow, at time.Time) error {
	lastSeen, deletion := at, ""
	if !n.DeletedAt.IsZero() {
		// Heard of only once it had gone: it was last seen going.
		lastSeen, deletion = n.DeletedAt.UTC(), NodeDeletionObserved
	}
	_, err := tx.Exec(`INSERT INTO node_lifecycle(`+poolNodeColumns+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		poolID, strings.TrimSpace(n.NodeUID), n.NodeName, strings.TrimSpace(customer), rep.CredentialID,
		n.Provisioner, n.NodePool, n.VMSize, n.Region, n.Zone, n.ResourceID,
		usageMicros(n.CreatedAt), usageMicros(n.ReadyAt), usageMicros(n.DeletedAt), deletion,
		usageMicros(at), usageMicros(lastSeen))
	if err != nil {
		return fmt.Errorf("statedb: record node %s of pool %s: %w", n.NodeUID, poolID, classifyDriverErr(err))
	}
	return nil
}

// updatePoolNodeTx applies a report from credential to a node already
// recorded: it fills in what was unknown, marks it seen — and the reporting
// credential the one reporting it now, as after a rotation — and closes it
// when the report says it went. A node closed on a report's word, or with
// its pool's revocation, stays as it was closed; one closed by inference
// takes the report's word in place of the guess, unless it was recorded for
// another pool since.
func updatePoolNodeTx(tx *sql.Tx, have, n PoolNodeRow, credential string, at time.Time) (PoolNodeChanges, error) {
	var out PoolNodeChanges
	current := have
	if !have.Live() {
		if have.Deletion != NodeDeletionInferred {
			return out, nil
		}
		var elsewhere int
		if err := tx.QueryRow(`SELECT COUNT(1) FROM node_lifecycle WHERE node_uid = ? AND pool_id != ?
			AND (deleted_at = 0 OR deleted_at > ?)`, have.NodeUID, have.PoolID, usageMicros(have.DeletedAt)).Scan(&elsewhere); err != nil {
			return out, fmt.Errorf("statedb: read node %s of other pools: %w", have.NodeUID, classifyDriverErr(err))
		}
		if elsewhere > 0 {
			// Another pool's since it was left out: what it was in between
			// is that pool's record.
			return out, nil
		}
		current.DeletedAt, current.Deletion = time.Time{}, ""
		out.Corrected++
	}
	fill := func(cur, next string) string {
		if strings.TrimSpace(cur) != "" {
			return cur
		}
		return next
	}
	next := current
	next.NodeName = fill(have.NodeName, n.NodeName)
	next.Provisioner = fill(have.Provisioner, n.Provisioner)
	next.NodePool = fill(have.NodePool, n.NodePool)
	next.VMSize = fill(have.VMSize, n.VMSize)
	next.Region = fill(have.Region, n.Region)
	next.Zone = fill(have.Zone, n.Zone)
	next.ResourceID = fill(have.ResourceID, n.ResourceID)
	if have.CreatedAt.IsZero() {
		next.CreatedAt = n.CreatedAt
	}
	if have.ReadyAt.IsZero() && !n.ReadyAt.IsZero() {
		next.ReadyAt = n.ReadyAt
		out.Ready++
	}
	if n.DeletedAt.IsZero() {
		if at.After(have.LastSeenAt) {
			next.LastSeenAt = at
		}
	} else {
		next.DeletedAt, next.Deletion = n.DeletedAt.UTC(), NodeDeletionObserved
		if next.DeletedAt.Before(have.LastSeenAt) {
			// It cannot have gone before a report saw it live.
			next.DeletedAt = have.LastSeenAt
		}
		out.Observed++
	}
	if strings.TrimSpace(credential) != "" {
		next.CredentialID = credential
	}
	_, err := tx.Exec(`UPDATE node_lifecycle SET node_name = ?, provisioner = ?, node_pool = ?, vm_size = ?, region = ?,
		zone = ?, resource_id = ?, created_at = ?, ready_at = ?, deleted_at = ?, deletion = ?, last_seen_at = ?,
		credential_id = ?
		WHERE pool_id = ? AND node_uid = ? AND deleted_at = ?`,
		next.NodeName, next.Provisioner, next.NodePool, next.VMSize, next.Region, next.Zone, next.ResourceID,
		usageMicros(next.CreatedAt), usageMicros(next.ReadyAt), usageMicros(next.DeletedAt), next.Deletion,
		usageMicros(next.LastSeenAt), next.CredentialID, have.PoolID, have.NodeUID, usageMicros(have.DeletedAt))
	if err != nil {
		return PoolNodeChanges{}, fmt.Errorf("statedb: update node %s of pool %s: %w", have.NodeUID, have.PoolID,
			classifyDriverErr(err))
	}
	return out, nil
}

// NodeLifecycleFilter selects node rows. Zero fields select everything.
type NodeLifecycleFilter struct {
	PoolID     string
	CustomerID string
	// From and To select the nodes live at some time in [From, To): created
	// before To and not gone by From.
	From, To time.Time
	// LiveOnly selects the nodes not recorded as gone.
	LiveOnly bool
	// Limit bounds the rows; 0 is 10,000.
	Limit int
}

// ListNodeLifecycle returns the node rows f selects, newest first.
func (d *DB) ListNodeLifecycle(f NodeLifecycleFilter) ([]PoolNodeRow, error) {
	var where []string
	var args []any
	if v := strings.TrimSpace(f.PoolID); v != "" {
		where, args = append(where, "pool_id = ?"), append(args, v)
	}
	if v := strings.TrimSpace(f.CustomerID); v != "" {
		where, args = append(where, "customer_id = ?"), append(args, v)
	}
	if !f.To.IsZero() {
		where, args = append(where, "created_at < ?"), append(args, usageMicros(f.To))
	}
	if !f.From.IsZero() {
		where, args = append(where, "(deleted_at = 0 OR deleted_at > ?)"), append(args, usageMicros(f.From))
	}
	if f.LiveOnly {
		where = append(where, "deleted_at = 0")
	}
	limit := f.Limit
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	q := `SELECT ` + poolNodeColumns + ` FROM node_lifecycle`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` ORDER BY created_at DESC, node_uid LIMIT ?`
	args = append(args, limit)
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list node lifecycle: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []PoolNodeRow
	for rows.Next() {
		r, err := scanPoolNode(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan node lifecycle: %w", classifyDriverErr(err))
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list node lifecycle: %w", classifyDriverErr(err))
	}
	return out, nil
}

// CloseRevokedPoolNodes closes the live node rows of every revoked pool at
// the time it was revoked, and returns how many it closed. RevokeExecutorPool
// does that itself; this catches a pool revoked by a hub process older than
// the node record, which shares the control plane and knows nothing of it.
func (d *DB) CloseRevokedPoolNodes() (int, error) {
	total := 0
	err := d.usageTx("close revoked pools' nodes", func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, revoked_at FROM executor_pools WHERE revoked_at != '' AND id IN
			(SELECT DISTINCT pool_id FROM node_lifecycle WHERE deleted_at = 0)`)
		if err != nil {
			return fmt.Errorf("statedb: list revoked pools with live nodes: %w", classifyDriverErr(err))
		}
		type revoked struct {
			id string
			at time.Time
		}
		var pools []revoked
		for rows.Next() {
			var id, at string
			if err := rows.Scan(&id, &at); err != nil {
				rows.Close()
				return fmt.Errorf("statedb: scan a revoked pool: %w", classifyDriverErr(err))
			}
			if t := parseOptionalTime(at); !t.IsZero() {
				pools = append(pools, revoked{id: id, at: t})
			}
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("statedb: list revoked pools with live nodes: %w", classifyDriverErr(err))
		}
		for _, p := range pools {
			res, err := tx.Exec(`UPDATE node_lifecycle SET deleted_at = MAX(?, created_at, first_seen_at), deletion = ?
				WHERE pool_id = ? AND deleted_at = 0`, usageMicros(p.at), NodeDeletionPoolRevoked, p.id)
			if err != nil {
				return fmt.Errorf("statedb: close the nodes of revoked pool %s: %w", p.id, classifyDriverErr(err))
			}
			n, _ := res.RowsAffected()
			total += int(n)
		}
		return nil
	})
	return total, err
}

// PruneNodeLifecycle deletes the rows of nodes that went before cutoff, in
// batches, and returns how many went — or, with dryRun, how many would. A
// live node is kept whatever its age.
func (d *DB) PruneNodeLifecycle(cutoff time.Time, dryRun bool) (int, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	return d.pruneUsageBatches(`node_lifecycle`, `rowid IN (SELECT rowid FROM node_lifecycle
		WHERE deleted_at > 0 AND deleted_at < ? ORDER BY deleted_at LIMIT ?)`, usageMicros(cutoff), dryRun)
}

// NodeLifecycleCursor is a position in ListNodeLifecyclePage's order: by
// creation, then pool, then node.
type NodeLifecycleCursor struct {
	CreatedAt time.Time
	PoolID    string
	NodeUID   string
}

// ListNodeLifecyclePage returns up to limit node rows live at some time in
// [from, to) — created before to and not gone by from — after the cursor, in
// creation order, for a reader that must see every one (pkg/cloudcost): unlike
// ListNodeLifecycle, a long window is read whole, page by page. limit 0 is
// 2,000.
func (d *DB) ListNodeLifecyclePage(from, to time.Time, after NodeLifecycleCursor, limit int) ([]PoolNodeRow, error) {
	if limit <= 0 || limit > 10000 {
		limit = 2000
	}
	where := []string{"(created_at > ? OR (created_at = ? AND (pool_id > ? OR (pool_id = ? AND node_uid > ?))))"}
	at := usageMicros(after.CreatedAt)
	args := []any{at, at, after.PoolID, after.PoolID, after.NodeUID}
	if !to.IsZero() {
		where, args = append(where, "created_at < ?"), append(args, usageMicros(to))
	}
	if !from.IsZero() {
		where, args = append(where, "(deleted_at = 0 OR deleted_at > ?)"), append(args, usageMicros(from))
	}
	args = append(args, limit)
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT `+poolNodeColumns+` FROM node_lifecycle WHERE `+strings.Join(where, " AND ")+
		` ORDER BY created_at, pool_id, node_uid LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: page node lifecycle: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []PoolNodeRow
	for rows.Next() {
		r, err := scanPoolNode(rows)
		if err != nil {
			return nil, fmt.Errorf("statedb: scan node lifecycle: %w", classifyDriverErr(err))
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: page node lifecycle: %w", classifyDriverErr(err))
	}
	return out, nil
}

// EachNodeLifecycle calls fn with every node row live at some time in
// [from, to), in creation order, reading them a page at a time.
func (d *DB) EachNodeLifecycle(from, to time.Time, fn func(PoolNodeRow) error) error {
	var after NodeLifecycleCursor
	for {
		page, err := d.ListNodeLifecyclePage(from, to, after, 0)
		if err != nil {
			return err
		}
		for _, r := range page {
			if err := fn(r); err != nil {
				return err
			}
		}
		if len(page) < 2000 {
			return nil
		}
		last := page[len(page)-1]
		after = NodeLifecycleCursor{CreatedAt: last.CreatedAt, PoolID: last.PoolID, NodeUID: last.NodeUID}
	}
}
