// Package secretstore backs the secret broker with SQLite.
//
// It is a type-converting adapter, in the same shape and for the same
// reasons as pkg/executorstore: pkg/statedb owns the rows and the SQL,
// pkg/secretbroker owns the policy and the crypto, and this package joins
// them. Keeping the broker free of a SQLite dependency is what lets its
// constraint-enforcement logic — the part worth testing exhaustively — be
// tested against an in-memory store with no database file in sight.
//
// The payload crosses this boundary sealed in both directions. Nothing here
// holds a key or decrypts anything.
package secretstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Store implements secretbroker.Store over a *statedb.DB.
type Store struct {
	db *statedb.DB
}

// New wraps a database handle.
func New(db *statedb.DB) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("secretstore: nil database")
	}
	return &Store{db: db}, nil
}

// Compile-time proof that the adapter satisfies the broker's contract.
var _ secretbroker.Store = (*Store)(nil)

// PutSecret persists a sealed secret.
func (s *Store) PutSecret(sec secretbroker.Secret) error {
	meta, err := json.Marshal(sec.Metadata)
	if err != nil {
		return fmt.Errorf("secretstore: encode metadata for %s: %w", sec.ID, err)
	}
	return s.db.PutBrokerSecret(statedb.BrokerSecretRow{
		ID:           sec.ID,
		Kind:         string(sec.Kind),
		Name:         sec.Name,
		Payload:      sec.Sealed,
		KeyID:        sec.KeyID,
		WrappedDEK:   sec.WrappedDEK,
		MetadataJSON: string(meta),
		CreatedAt:    formatTime(sec.CreatedAt),
		CreatedBy:    sec.CreatedBy,
		Owner:        sec.Owner,
	})
}

// GetSecret returns one secret by ID, translating the storage sentinel into
// the broker's so callers can use a single errors.Is target. A personal
// secret's shares come with it (secretbroker.ShareStore).
func (s *Store) GetSecret(id string) (secretbroker.Secret, error) {
	row, err := s.db.GetBrokerSecret(id)
	if err != nil {
		return secretbroker.Secret{}, translateErr(err)
	}
	sec := toSecret(row)
	if sec.Personal() {
		shares, err := s.db.ListBrokerSecretShares(sec.ID)
		if err != nil {
			return secretbroker.Secret{}, translateErr(err)
		}
		for _, sh := range shares {
			sec.SharedWith = append(sec.SharedWith, sh.Identity)
		}
	}
	return sec, nil
}

// ListSecrets returns every stored secret, each with its shares.
func (s *Store) ListSecrets() ([]secretbroker.Secret, error) {
	rows, err := s.db.ListBrokerSecrets()
	if err != nil {
		return nil, translateErr(err)
	}
	// One read of every share rather than one per secret.
	shares, err := s.db.ListBrokerSecretShares("")
	if err != nil {
		return nil, translateErr(err)
	}
	sharedWith := map[string][]string{}
	for _, sh := range shares {
		sharedWith[sh.SecretID] = append(sharedWith[sh.SecretID], sh.Identity)
	}
	out := make([]secretbroker.Secret, 0, len(rows))
	for _, row := range rows {
		sec := toSecret(row)
		if sec.Personal() {
			sec.SharedWith = sharedWith[sec.ID]
		}
		out = append(out, sec)
	}
	return out, nil
}

// Compile-time proof that the adapter keeps shares (Task 20533).
var _ secretbroker.ShareStore = (*Store)(nil)

// PutSecretShare records a share.
func (s *Store) PutSecretShare(sh secretbroker.Share) (bool, error) {
	added, err := s.db.PutBrokerSecretShare(statedb.BrokerSecretShareRow{
		SecretID: sh.SecretID, Identity: sh.Identity, SharedBy: sh.SharedBy, SharedAt: formatTime(sh.SharedAt),
	})
	return added, translateErr(err)
}

// DeleteSecretShare removes a share.
func (s *Store) DeleteSecretShare(secretID, identity string) (bool, error) {
	removed, err := s.db.DeleteBrokerSecretShare(secretID, identity)
	return removed, translateErr(err)
}

// ListSecretShares lists the shares of one secret, or of all of them.
func (s *Store) ListSecretShares(secretID string) ([]secretbroker.Share, error) {
	rows, err := s.db.ListBrokerSecretShares(secretID)
	if err != nil {
		return nil, translateErr(err)
	}
	return toShares(rows), nil
}

// ListSharesWith lists every share with one person.
func (s *Store) ListSharesWith(identity string) ([]secretbroker.Share, error) {
	rows, err := s.db.ListBrokerSecretSharesWith(identity)
	if err != nil {
		return nil, translateErr(err)
	}
	return toShares(rows), nil
}

func toShares(rows []statedb.BrokerSecretShareRow) []secretbroker.Share {
	out := make([]secretbroker.Share, 0, len(rows))
	for _, row := range rows {
		out = append(out, secretbroker.Share{
			SecretID: row.SecretID, Identity: row.Identity, SharedBy: row.SharedBy, SharedAt: parseTime(row.SharedAt),
		})
	}
	return out
}

// DeleteSecret removes a secret.
func (s *Store) DeleteSecret(id string) error {
	return translateErr(s.db.DeleteBrokerSecret(id))
}

// Compile-time proof that deletions here leave a tombstone (Task 20400).
// Without it a renamed method would quietly turn every refusal of a deleted
// secret back into "points at missing secret".
var _ secretbroker.TombstoneStore = (*Store)(nil)

// DeleteSecretTombstoned removes a secret and records what it was, in one
// transaction.
func (s *Store) DeleteSecretTombstoned(id string, t secretbroker.Tombstone) error {
	return translateErr(s.db.DeleteBrokerSecretTombstoned(id, statedb.BrokerSecretTombstoneRow{
		Name:      t.Name,
		Kind:      string(t.Kind),
		Owner:     t.Owner,
		DeletedAt: formatTime(t.DeletedAt),
		DeletedBy: t.DeletedBy,
		Cause:     string(t.Cause),
		Reason:    t.Reason,
	}))
}

// GetTombstone returns what a deleted secret was.
func (s *Store) GetTombstone(secretID string) (secretbroker.Tombstone, error) {
	row, err := s.db.GetBrokerSecretTombstone(secretID)
	if err != nil {
		return secretbroker.Tombstone{}, translateErr(err)
	}
	cause := secretbroker.DeletionCause(row.Cause)
	if cause == "" {
		cause = secretbroker.CauseDeleted
	}
	return secretbroker.Tombstone{
		SecretID:  row.SecretID,
		Name:      row.Name,
		Kind:      secretbroker.Kind(row.Kind),
		Owner:     row.Owner,
		DeletedAt: parseTime(row.DeletedAt),
		DeletedBy: row.DeletedBy,
		Cause:     cause,
		Reason:    row.Reason,
	}, nil
}

// PutGrant persists a grant.
func (s *Store) PutGrant(g secretbroker.Grant) error {
	constraints, err := json.Marshal(g.Constraints)
	if err != nil {
		return fmt.Errorf("secretstore: encode constraints for %s: %w", g.ID, err)
	}
	return s.db.PutBrokerGrant(statedb.BrokerGrantRow{
		ID:              g.ID,
		SecretID:        g.SecretID,
		Scope:           g.Scope,
		SubjectType:     string(g.Subject.Type),
		SubjectValue:    encodeSubjectValue(g.Subject),
		ConstraintsJSON: string(constraints),
		ExpiresAt:       formatTime(g.ExpiresAt),
		CreatedAt:       formatTime(g.CreatedAt),
		CreatedBy:       g.CreatedBy,
		RevokedAt:       formatTime(g.RevokedAt),
		Owner:           g.Owner,
		RevokedCause:    string(g.RevokedCause),
		SupersededBy:    g.SupersededBy,
		SuspendedAt:     formatTime(g.SuspendedAt),
		SuspendedBy:     g.SuspendedBy,
		// Set on insert only; see SetUnguardedAck.
		UnguardedAckAt:     formatTime(g.UnguardedAck.At),
		UnguardedAckBy:     g.UnguardedAck.By,
		UnguardedAckReason: g.UnguardedAck.Reason,
		// Set on insert only, as who made a grant never changes.
		Delegate: g.Delegate,
	})
}

var _ secretbroker.UnguardedAcknowledger = (*Store)(nil)

// SetUnguardedAck records, or with a zero ack clears, the unguarded
// acknowledgement on grant id (secretbroker.UnguardedAcknowledger).
func (s *Store) SetUnguardedAck(id string, ack secretbroker.UnguardedAck) error {
	at := ""
	if ack.Recorded() {
		at = formatTime(ack.At)
	}
	if err := s.db.SetBrokerGrantUnguardedAck(id, at, ack.By, ack.Reason); err != nil {
		return translateErr(err)
	}
	return nil
}

// GetGrant returns one grant by ID.
func (s *Store) GetGrant(id string) (secretbroker.Grant, error) {
	row, err := s.db.GetBrokerGrant(id)
	if err != nil {
		return secretbroker.Grant{}, translateErr(err)
	}
	return toGrant(row)
}

// ListGrants returns every grant.
//
// A row whose constraints or subject cannot be decoded is skipped rather
// than failing the whole listing, but it is skipped in the deny direction:
// a grant the broker cannot read is a grant the broker will not honour, so a
// corrupt row silently loses access rather than silently keeping it.
func (s *Store) ListGrants() ([]secretbroker.Grant, error) {
	rows, err := s.db.ListBrokerGrants()
	if err != nil {
		return nil, translateErr(err)
	}
	out := make([]secretbroker.Grant, 0, len(rows))
	for _, row := range rows {
		g, gerr := toGrant(row)
		if gerr != nil {
			continue
		}
		out = append(out, g)
	}
	return out, nil
}

// RevokeGrant stamps a grant revoked.
func (s *Store) RevokeGrant(id string, at time.Time) error {
	return translateErr(s.db.RevokeBrokerGrant(id, at))
}

// Compile-time proof that a revocation here keeps its cause (Task 20400).
var _ secretbroker.CausedRevoker = (*Store)(nil)

// RevokeGrantWithCause stamps a grant revoked and records why.
func (s *Store) RevokeGrantWithCause(id string, at time.Time, cause secretbroker.RevocationCause) error {
	return translateErr(s.db.RevokeBrokerGrantWithCause(id, at, string(cause)))
}

// Compile-time proof that a supersession here names its successor (Task
// 20403).
var _ secretbroker.SupersedingRevoker = (*Store)(nil)

// RevokeGrantSuperseded stamps a grant revoked because successorID replaced it.
func (s *Store) RevokeGrantSuperseded(id string, at time.Time, successorID string) error {
	return translateErr(s.db.SupersedeBrokerGrant(id, at, successorID))
}

// Meta reads a broker-scoped metadata value.
func (s *Store) Meta(key string) (string, bool, error) {
	v, ok, err := s.db.BrokerMeta(key)
	return v, ok, translateErr(err)
}

// SetMeta writes a broker-scoped metadata value.
func (s *Store) SetMeta(key, value string) error {
	return translateErr(s.db.SetBrokerMeta(key, value))
}

// ---------------------------------------------------------------------------
// conversions
// ---------------------------------------------------------------------------

func toSecret(row statedb.BrokerSecretRow) secretbroker.Secret {
	var meta map[string]string
	if row.MetadataJSON != "" {
		_ = json.Unmarshal([]byte(row.MetadataJSON), &meta)
	}
	return secretbroker.Secret{
		ID:         row.ID,
		Kind:       secretbroker.Kind(row.Kind),
		Name:       row.Name,
		Sealed:     row.Payload,
		KeyID:      row.KeyID,
		WrappedDEK: row.WrappedDEK,
		Metadata:   meta,
		CreatedAt:  parseTime(row.CreatedAt),
		CreatedBy:  row.CreatedBy,
		Owner:      row.Owner,
	}
}

func toGrant(row statedb.BrokerGrantRow) (secretbroker.Grant, error) {
	var c secretbroker.Constraints
	if row.ConstraintsJSON != "" {
		if err := json.Unmarshal([]byte(row.ConstraintsJSON), &c); err != nil {
			return secretbroker.Grant{}, fmt.Errorf("secretstore: decode constraints for %s: %w", row.ID, err)
		}
	}
	subject, err := decodeSubject(row.SubjectType, row.SubjectValue)
	if err != nil {
		return secretbroker.Grant{}, err
	}
	return secretbroker.Grant{
		ID:           row.ID,
		SecretID:     row.SecretID,
		Scope:        row.Scope,
		Subject:      subject,
		Constraints:  c,
		ExpiresAt:    parseTime(row.ExpiresAt),
		CreatedAt:    parseTime(row.CreatedAt),
		CreatedBy:    row.CreatedBy,
		RevokedAt:    parseTime(row.RevokedAt),
		Owner:        row.Owner,
		RevokedCause: secretbroker.RevocationCause(row.RevokedCause),
		SupersededBy: row.SupersededBy,
		SuspendedAt:  parseTime(row.SuspendedAt),
		SuspendedBy:  row.SuspendedBy,
		UnguardedAck: secretbroker.UnguardedAck{
			At: parseTime(row.UnguardedAckAt), By: row.UnguardedAckBy, Reason: row.UnguardedAckReason,
		},
		Delegate: row.Delegate,
	}, nil
}

// encodeSubjectValue flattens a subject's payload into the single
// subject_value column: the project path or executor ID directly, and the
// label selector in its canonical "k=v,k2=v2" form.
func encodeSubjectValue(sub secretbroker.Subject) string {
	if sub.Type == secretbroker.SubjectLabel {
		// Subject.String() renders the canonical, sorted selector; strip
		// its "label:" prefix to get the bare value.
		return strings.TrimPrefix(sub.String(), "label:")
	}
	return sub.Value
}

// decodeSubject is the inverse. It routes through the broker's own parser
// rather than reconstructing the struct field by field, so the storage layer
// cannot produce a Subject the parser would have rejected — which is how a
// malformed row would otherwise turn into an over-broad match.
func decodeSubject(subjectType, value string) (secretbroker.Subject, error) {
	st := secretbroker.SubjectType(subjectType)
	if st == secretbroker.SubjectAny {
		return secretbroker.Subject{Type: secretbroker.SubjectAny}, nil
	}
	return secretbroker.ParseSubject(subjectType + ":" + value)
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// isErr is errors.Is, named locally so the key adapter reads the same way.
func isErr(err, target error) bool { return errors.Is(err, target) }

// translateErr maps storage sentinels onto broker sentinels so callers match
// against one set.
func translateErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, statedb.ErrBrokerSecretNotFound):
		return fmt.Errorf("%w: %v", secretbroker.ErrSecretNotFound, err)
	case errors.Is(err, statedb.ErrBrokerGrantNotFound):
		return fmt.Errorf("%w: %v", secretbroker.ErrGrantNotFound, err)
	case errors.Is(err, statedb.ErrGrantRequestNotFound):
		return fmt.Errorf("%w: %v", secretbroker.ErrRequestNotFound, err)
	case errors.Is(err, statedb.ErrSecretLeaseNotFound):
		return fmt.Errorf("%w: %v", secretbroker.ErrLeaseNotFound, err)
	default:
		return err
	}
}
