package statedb

// Shares of personal secrets (Task 20533, migration 0105).
//
// A row says a personal secret's owner shared it with one person. This file
// owns the SQL; pkg/secretbroker owns who may write a row and what a row lets
// its person do, and pkg/secretstore joins the two.

import (
	"fmt"
	"strings"
)

// BrokerSecretShareRow is one row of broker_secret_shares.
type BrokerSecretShareRow struct {
	SecretID string
	// Identity is the person the secret is shared with, normalised the way
	// broker_secrets.owner is.
	Identity string
	SharedBy string
	// SharedAt is RFC 3339 UTC, as every time in this schema.
	SharedAt string
}

// PutBrokerSecretShare records a share, reporting whether it was new.
//
// Sharing again is not an error and changes nothing: the first record, with
// the time it was made, stands. The row is written only while the secret
// exists, checked in the same statement, so a share racing the secret's
// deletion cannot outlive it — the deletion removes the shares in its own
// transaction, and an insert after that finds no secret to attach to.
func (d *DB) PutBrokerSecretShare(row BrokerSecretShareRow) (bool, error) {
	row.SecretID = strings.TrimSpace(row.SecretID)
	row.Identity = strings.TrimSpace(row.Identity)
	if row.SecretID == "" || row.Identity == "" {
		return false, fmt.Errorf("statedb: a secret share needs a secret id and an identity")
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	res, err := d.conn.Exec(
		`INSERT INTO broker_secret_shares(secret_id, identity, shared_by, shared_at)
		 SELECT ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM broker_secrets WHERE id = ?)
		 ON CONFLICT(secret_id, identity) DO NOTHING`,
		row.SecretID, row.Identity, row.SharedBy, row.SharedAt, row.SecretID)
	if err != nil {
		return false, fmt.Errorf("statedb: share broker secret %s: %w", row.SecretID, classifyDriverErr(err))
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("statedb: share broker secret %s: %w", row.SecretID, classifyDriverErr(err))
	}
	if n > 0 {
		return true, nil
	}
	// Nothing inserted: either the share was already there, or the secret is
	// not. Only the second is an error.
	var exists int
	if err := d.conn.QueryRow(`SELECT COUNT(*) FROM broker_secrets WHERE id = ?`, row.SecretID).Scan(&exists); err != nil {
		return false, fmt.Errorf("statedb: share broker secret %s: %w", row.SecretID, classifyDriverErr(err))
	}
	if exists == 0 {
		return false, fmt.Errorf("%w: broker secret %q", ErrBrokerSecretNotFound, row.SecretID)
	}
	return false, nil
}

// DeleteBrokerSecretShare removes one share, reporting whether there was one.
func (d *DB) DeleteBrokerSecretShare(secretID, identity string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	res, err := d.conn.Exec(`DELETE FROM broker_secret_shares WHERE secret_id = ? AND identity = ?`,
		strings.TrimSpace(secretID), strings.TrimSpace(identity))
	if err != nil {
		return false, fmt.Errorf("statedb: stop sharing broker secret %s: %w", secretID, classifyDriverErr(err))
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("statedb: stop sharing broker secret %s: %w", secretID, classifyDriverErr(err))
	}
	return n > 0, nil
}

// ListBrokerSecretShares returns the shares of one secret, or of every secret
// when secretID is empty, ordered by secret and then identity.
func (d *DB) ListBrokerSecretShares(secretID string) ([]BrokerSecretShareRow, error) {
	q := `SELECT secret_id, identity, shared_by, shared_at FROM broker_secret_shares`
	var args []any
	if id := strings.TrimSpace(secretID); id != "" {
		q += ` WHERE secret_id = ?`
		args = append(args, id)
	}
	q += ` ORDER BY secret_id, identity`
	return d.queryBrokerSecretShares(q, args...)
}

// ListBrokerSecretSharesWith returns every share with one person.
func (d *DB) ListBrokerSecretSharesWith(identity string) ([]BrokerSecretShareRow, error) {
	return d.queryBrokerSecretShares(
		`SELECT secret_id, identity, shared_by, shared_at FROM broker_secret_shares
		  WHERE identity = ? ORDER BY secret_id`, strings.TrimSpace(identity))
}

func (d *DB) queryBrokerSecretShares(q string, args ...any) ([]BrokerSecretShareRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	rows, err := d.conn.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("statedb: list broker secret shares: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	var out []BrokerSecretShareRow
	for rows.Next() {
		var row BrokerSecretShareRow
		if err := rows.Scan(&row.SecretID, &row.Identity, &row.SharedBy, &row.SharedAt); err != nil {
			return nil, fmt.Errorf("statedb: scan broker secret share: %w", classifyDriverErr(err))
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list broker secret shares: %w", classifyDriverErr(err))
	}
	return out, nil
}
