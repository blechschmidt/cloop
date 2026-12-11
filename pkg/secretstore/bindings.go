package secretstore

// Injection bindings (Task 20537): secretbroker.BindingStore over the
// secret_injection_bindings table.

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

var (
	_ secretbroker.BindingStore         = (*Store)(nil)
	_ secretbroker.ProjectBindingLister = (*Store)(nil)
)

// PutInjectionBinding inserts a binding, letting conflicts refuse it inside
// the write transaction.
func (s *Store) PutInjectionBinding(ib secretbroker.InjectionBinding, conflicts func([]secretbroker.InjectionBinding) error) error {
	dests, err := json.Marshal(ib.Destinations)
	if err != nil {
		return fmt.Errorf("secretstore: encode destinations of %s: %w", ib.ID, err)
	}
	var check func([]statedb.InjectionBindingRow) error
	if conflicts != nil {
		check = func(rows []statedb.InjectionBindingRow) error {
			standing := make([]secretbroker.InjectionBinding, 0, len(rows))
			for _, row := range rows {
				standing = append(standing, toInjectionBinding(row))
			}
			return conflicts(standing)
		}
	}
	err = s.db.PutInjectionBinding(statedb.InjectionBindingRow{
		ID:           ib.ID,
		SecretID:     ib.SecretID,
		ProjectID:    ib.ProjectID,
		Destinations: string(dests),
		Owner:        ib.Owner,
		CreatedAt:    formatTime(ib.CreatedAt),
		CreatedBy:    ib.CreatedBy,
	}, check)
	return translateBindingErr(err)
}

// ListProjectInjectionBindings returns one project's standing bindings.
func (s *Store) ListProjectInjectionBindings(projectID string) ([]secretbroker.InjectionBinding, error) {
	rows, err := s.db.ListStandingInjectionBindings(projectID)
	if err != nil {
		return nil, translateBindingErr(err)
	}
	out := make([]secretbroker.InjectionBinding, 0, len(rows))
	for _, row := range rows {
		out = append(out, toInjectionBinding(row))
	}
	return out, nil
}

// GetInjectionBinding returns one binding.
func (s *Store) GetInjectionBinding(id string) (secretbroker.InjectionBinding, error) {
	row, err := s.db.GetInjectionBinding(id)
	if err != nil {
		return secretbroker.InjectionBinding{}, translateBindingErr(err)
	}
	return toInjectionBinding(row), nil
}

// ListInjectionBindings returns every binding.
func (s *Store) ListInjectionBindings() ([]secretbroker.InjectionBinding, error) {
	rows, err := s.db.ListInjectionBindings()
	if err != nil {
		return nil, translateBindingErr(err)
	}
	out := make([]secretbroker.InjectionBinding, 0, len(rows))
	for _, row := range rows {
		out = append(out, toInjectionBinding(row))
	}
	return out, nil
}

// UnbindInjectionBinding ends a standing binding.
func (s *Store) UnbindInjectionBinding(id string, at time.Time, by string, cause secretbroker.UnbindCause, reason string) (bool, error) {
	ended, err := s.db.UnbindInjectionBinding(id, at, by, string(cause), reason)
	return ended, translateBindingErr(err)
}

// toInjectionBinding converts a row, failing closed on what does not parse: a
// destination list that is not JSON names no destination, and an end or a
// suspension stamped with something that is not a time still ended or
// suspended the binding — read as the epoch, never as "still standing".
func toInjectionBinding(row statedb.InjectionBindingRow) secretbroker.InjectionBinding {
	ib := secretbroker.InjectionBinding{
		ID:            row.ID,
		SecretID:      row.SecretID,
		ProjectID:     row.ProjectID,
		Owner:         row.Owner,
		CreatedAt:     parseTime(row.CreatedAt),
		CreatedBy:     row.CreatedBy,
		UnboundAt:     stampedTime(row.UnboundAt),
		UnboundBy:     row.UnboundBy,
		UnboundCause:  secretbroker.UnbindCause(row.UnboundCause),
		UnboundReason: row.UnboundReason,
		SuspendedAt:   stampedTime(row.SuspendedAt),
		SuspendedBy:   row.SuspendedBy,
	}
	var dests []secretbroker.Destination
	if err := json.Unmarshal([]byte(row.Destinations), &dests); err == nil {
		// Re-normalized on the way out: a row a person edited by hand is held
		// to the rules a binding was written under, and a destination that no
		// longer passes them is dropped rather than presented.
		for _, d := range dests {
			if n, nerr := d.Normalize(); nerr == nil {
				ib.Destinations = append(ib.Destinations, n)
			}
		}
	}
	return ib
}

// stampedTime parses a stamp whose presence is what matters: empty is zero,
// and anything else is a time — the epoch when it does not parse. Empty means
// exactly empty, as the SQL that writes and tests these columns reads it: a
// stamp of whitespace ended the binding as far as the database is concerned,
// and must not read here as one that stands.
func stampedTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t := parseTime(s); !t.IsZero() {
		return t
	}
	return time.Unix(0, 0).UTC()
}

func translateBindingErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, statedb.ErrInjectionBindingNotFound):
		return fmt.Errorf("%w: %v", secretbroker.ErrBindingNotFound, err)
	}
	return translateErr(err)
}
