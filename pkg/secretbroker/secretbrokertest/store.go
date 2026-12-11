package secretbrokertest

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

// Store is an in-memory secretbroker.Store. It also keeps access requests
// and tombstones, so a test can exercise the request path and see a deleted
// secret named in a refusal without a database (Task 20400).
type Store struct {
	mu         sync.Mutex
	secrets    map[string]secretbroker.Secret
	grants     map[string]secretbroker.Grant
	meta       map[string]string
	requests   map[string]secretbroker.AccessRequest
	uses       []secretbroker.RequestUse
	tombstones map[string]secretbroker.Tombstone
	// shares keeps the shares of personal secrets (Task 20533), by secret id
	// and then identity.
	shares map[string]map[string]secretbroker.Share
	// bindings keeps proxy-only credentials' injection bindings (Task 20537).
	bindings map[string]secretbroker.InjectionBinding
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{
		secrets:    map[string]secretbroker.Secret{},
		grants:     map[string]secretbroker.Grant{},
		meta:       map[string]string{},
		requests:   map[string]secretbroker.AccessRequest{},
		tombstones: map[string]secretbroker.Tombstone{},
		shares:     map[string]map[string]secretbroker.Share{},
		bindings:   map[string]secretbroker.InjectionBinding{},
	}
}

// PutInjectionBinding inserts a binding, letting conflicts refuse it while
// the store is locked; an id already present is an error.
func (s *Store) PutInjectionBinding(ib secretbroker.InjectionBinding, conflicts func([]secretbroker.InjectionBinding) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.bindings[ib.ID]; dup {
		return fmt.Errorf("injection binding %s already exists", ib.ID)
	}
	if _, ok := s.secrets[ib.SecretID]; !ok {
		return fmt.Errorf("%w: %s", secretbroker.ErrSecretNotFound, ib.SecretID)
	}
	if conflicts != nil {
		var standing []secretbroker.InjectionBinding
		for _, other := range s.bindings {
			if other.ProjectID == ib.ProjectID && other.Standing() {
				standing = append(standing, other)
			}
		}
		if err := conflicts(standing); err != nil {
			return err
		}
	}
	ib.Destinations = append([]secretbroker.Destination(nil), ib.Destinations...)
	s.bindings[ib.ID] = ib
	return nil
}

func (s *Store) GetInjectionBinding(id string) (secretbroker.InjectionBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ib, ok := s.bindings[id]
	if !ok {
		return secretbroker.InjectionBinding{}, fmt.Errorf("%w: %s", secretbroker.ErrBindingNotFound, id)
	}
	return ib, nil
}

func (s *Store) ListInjectionBindings() ([]secretbroker.InjectionBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]secretbroker.InjectionBinding, 0, len(s.bindings))
	for _, ib := range s.bindings {
		out = append(out, ib)
	}
	return out, nil
}

// UnbindInjectionBinding ends a standing binding, keeping the first end.
func (s *Store) UnbindInjectionBinding(id string, at time.Time, by string, cause secretbroker.UnbindCause, reason string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ib, ok := s.bindings[id]
	if !ok {
		return false, fmt.Errorf("%w: %s", secretbroker.ErrBindingNotFound, id)
	}
	if !ib.UnboundAt.IsZero() {
		return false, nil
	}
	ib.UnboundAt, ib.UnboundBy, ib.UnboundCause, ib.UnboundReason = at, by, cause, reason
	s.bindings[id] = ib
	return true, nil
}

// withShares fills sec.SharedWith, as a ShareStore must on every read. Called
// with s.mu held.
func (s *Store) withShares(sec secretbroker.Secret) secretbroker.Secret {
	sec.SharedWith = nil
	for who := range s.shares[sec.ID] {
		sec.SharedWith = append(sec.SharedWith, who)
	}
	sort.Strings(sec.SharedWith)
	return sec
}

func (s *Store) PutSecret(sec secretbroker.Secret) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[sec.ID] = sec
	return nil
}

func (s *Store) GetSecret(id string) (secretbroker.Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, ok := s.secrets[id]
	if !ok {
		return secretbroker.Secret{}, fmt.Errorf("%w: %s", secretbroker.ErrSecretNotFound, id)
	}
	return s.withShares(sec), nil
}

func (s *Store) ListSecrets() ([]secretbroker.Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]secretbroker.Secret, 0, len(s.secrets))
	for _, sec := range s.secrets {
		out = append(out, s.withShares(sec))
	}
	return out, nil
}

func (s *Store) DeleteSecret(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.secrets[id]; !ok {
		return fmt.Errorf("%w: %s", secretbroker.ErrSecretNotFound, id)
	}
	delete(s.secrets, id)
	delete(s.shares, id)
	return nil
}

var _ secretbroker.ShareStore = (*Store)(nil)

// PutSecretShare records a share; a share already there is kept.
func (s *Store) PutSecretShare(sh secretbroker.Share) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.secrets[sh.SecretID]; !ok {
		return false, fmt.Errorf("%w: %s", secretbroker.ErrSecretNotFound, sh.SecretID)
	}
	if s.shares[sh.SecretID] == nil {
		s.shares[sh.SecretID] = map[string]secretbroker.Share{}
	}
	if _, ok := s.shares[sh.SecretID][sh.Identity]; ok {
		return false, nil
	}
	s.shares[sh.SecretID][sh.Identity] = sh
	return true, nil
}

// DeleteSecretShare removes a share.
func (s *Store) DeleteSecretShare(secretID, identity string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.shares[secretID][identity]; !ok {
		return false, nil
	}
	delete(s.shares[secretID], identity)
	return true, nil
}

// ListSecretShares lists the shares of one secret, or of every secret.
func (s *Store) ListSecretShares(secretID string) ([]secretbroker.Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []secretbroker.Share
	for id, byWho := range s.shares {
		if secretID != "" && id != secretID {
			continue
		}
		for _, sh := range byWho {
			out = append(out, sh)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SecretID != out[j].SecretID {
			return out[i].SecretID < out[j].SecretID
		}
		return out[i].Identity < out[j].Identity
	})
	return out, nil
}

// ListSharesWith lists every share with one person.
func (s *Store) ListSharesWith(identity string) ([]secretbroker.Share, error) {
	all, err := s.ListSecretShares("")
	if err != nil {
		return nil, err
	}
	var out []secretbroker.Share
	for _, sh := range all {
		if sh.Identity == identity {
			out = append(out, sh)
		}
	}
	return out, nil
}

func (s *Store) PutGrant(g secretbroker.Grant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grants[g.ID] = g
	return nil
}

// SetUnguardedAck implements secretbroker.UnguardedAcknowledger.
func (s *Store) SetUnguardedAck(id string, ack secretbroker.UnguardedAck) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return fmt.Errorf("%w: %s", secretbroker.ErrGrantNotFound, id)
	}
	g.UnguardedAck = ack
	s.grants[id] = g
	return nil
}

func (s *Store) GetGrant(id string) (secretbroker.Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return secretbroker.Grant{}, fmt.Errorf("%w: %s", secretbroker.ErrGrantNotFound, id)
	}
	return g, nil
}

func (s *Store) ListGrants() ([]secretbroker.Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]secretbroker.Grant, 0, len(s.grants))
	for _, g := range s.grants {
		out = append(out, g)
	}
	return out, nil
}

// RevokeGrant marks a grant revoked, as another broker instance over the same
// database would: the broker holding a lease learns of it only by re-reading.
func (s *Store) RevokeGrant(id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return fmt.Errorf("%w: %s", secretbroker.ErrGrantNotFound, id)
	}
	if g.RevokedAt.IsZero() {
		g.RevokedAt = at.UTC()
		s.grants[id] = g
	}
	return nil
}

func (s *Store) Meta(key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.meta[key]
	return v, ok, nil
}

func (s *Store) SetMeta(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.meta[key] = value
	return nil
}

var _ secretbroker.Store = (*Store)(nil)

// DeleteSecretTombstoned removes a secret and remembers what it was.
func (s *Store) DeleteSecretTombstoned(id string, t secretbroker.Tombstone) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.secrets[id]; !ok {
		return fmt.Errorf("%w: %s", secretbroker.ErrSecretNotFound, id)
	}
	delete(s.secrets, id)
	delete(s.shares, id)
	t.SecretID = id
	s.tombstones[id] = t
	return nil
}

// GetTombstone returns what a deleted secret was.
func (s *Store) GetTombstone(secretID string) (secretbroker.Tombstone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tombstones[secretID]
	if !ok {
		return secretbroker.Tombstone{}, fmt.Errorf("%w: no tombstone for %s", secretbroker.ErrSecretNotFound, secretID)
	}
	return t, nil
}

var _ secretbroker.TombstoneStore = (*Store)(nil)

// RevokeGrantWithCause marks a grant revoked and records why.
func (s *Store) RevokeGrantWithCause(id string, at time.Time, cause secretbroker.RevocationCause) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return fmt.Errorf("%w: %s", secretbroker.ErrGrantNotFound, id)
	}
	if g.RevokedAt.IsZero() {
		g.RevokedAt, g.RevokedCause = at.UTC(), cause
		s.grants[id] = g
	}
	return nil
}

var _ secretbroker.CausedRevoker = (*Store)(nil)

// PutAccessRequest inserts or replaces a request.
func (s *Store) PutAccessRequest(r secretbroker.AccessRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests[r.ID] = r
	return nil
}

// GetAccessRequest returns one request.
func (s *Store) GetAccessRequest(id string) (secretbroker.AccessRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	if !ok {
		return secretbroker.AccessRequest{}, fmt.Errorf("%w: %s", secretbroker.ErrRequestNotFound, id)
	}
	return r, nil
}

// ListAccessRequests returns every request.
func (s *Store) ListAccessRequests() ([]secretbroker.AccessRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]secretbroker.AccessRequest, 0, len(s.requests))
	for _, r := range s.requests {
		out = append(out, r)
	}
	return out, nil
}

// ExpireAccessRequests moves lapsed pending requests to expired.
func (s *Store) ExpireAccessRequests(now time.Time) ([]secretbroker.AccessRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []secretbroker.AccessRequest
	for id, r := range s.requests {
		if r.State == secretbroker.RequestPending && !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt) {
			r.State = secretbroker.RequestExpired
			s.requests[id] = r
			out = append(out, r)
		}
	}
	return out, nil
}

// RecordRequestUse notes a lease redeeming an approved request's grant.
func (s *Store) RecordRequestUse(u secretbroker.RequestUse) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uses = append(s.uses, u)
	return nil
}

// ListRequestUses returns the uses of one request, or all of them.
func (s *Store) ListRequestUses(requestID string) ([]secretbroker.RequestUse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []secretbroker.RequestUse
	for _, u := range s.uses {
		if requestID == "" || u.RequestID == requestID {
			out = append(out, u)
		}
	}
	return out, nil
}

var _ secretbroker.RequestStore = (*Store)(nil)

// Recorder is a secretbroker.Auditor that keeps every event.
type Recorder struct {
	mu     sync.Mutex
	events []secretbroker.Event
}

// Audit implements secretbroker.Auditor.
func (r *Recorder) Audit(ev secretbroker.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

// Events returns the recorded events of one action, or all when action is "".
func (r *Recorder) Events(action secretbroker.Action) []secretbroker.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []secretbroker.Event
	for _, ev := range r.events {
		if action == "" || ev.Action == action {
			out = append(out, ev)
		}
	}
	return out
}
