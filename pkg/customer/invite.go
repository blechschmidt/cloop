package customer

// Invitations (Task 20523): how a customer's administrators bring people in.
//
// A customer.admin, or a hub administrator, invites a person by email at a
// role. The hub mints a token, shows it once in a link, and keeps nothing of
// it but its SHA-256. The person follows the link and signs in through the
// hub's identity provider; an identity whose email is the invited address may
// then accept, and joins the customer by name at that role. An invitation is
// single-use, expires (DefaultInvitationTTL, at most MaxInvitationTTL), is
// withdrawn by an administrator or replaced by a newer one to the same
// address, and is never accepted into a customer that is not active. statedb
// holds each of those inside the transaction that would break it.
//
// Joining by invitation rather than by being added is the point: belonging to
// a customer holds a person inside it, so a customer's administrator who could
// name anybody could shut a hub administrator, or another customer's person,
// out of everything they reach. Only the person themselves, signed in as the
// address, makes the membership.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	// InvitationTokenPrefix starts every invitation token: cloop_inv1_ and
	// 43 base64url characters (32 random bytes). pkg/redact knows the shape.
	InvitationTokenPrefix = "cloop_inv1_"
	// InvitationIDPrefix starts an invitation's id, which is not a secret.
	InvitationIDPrefix = "inv_"

	// DefaultInvitationTTL is how long an invitation stays open unless its
	// creator says otherwise; MinInvitationTTL and MaxInvitationTTL bound
	// what they may say.
	DefaultInvitationTTL = 7 * 24 * time.Hour
	MinInvitationTTL     = time.Hour
	MaxInvitationTTL     = 30 * 24 * time.Hour

	// MaxPendingInvitations bounds the invitations one customer may have
	// waiting at once.
	MaxPendingInvitations = 200

	// MaxEmailLen bounds an invited address (RFC 5321's path limit).
	MaxEmailLen = 320

	invitationSecretBytes = 32
)

// Invitation statuses. InvitationVoid is a pending invitation a customer's
// administrator sent who no longer administers the customer: it cannot be
// accepted, as if it had been withdrawn when they left.
const (
	InvitationPending  = statedb.InvitationPending
	InvitationAccepted = statedb.InvitationAccepted
	InvitationRevoked  = statedb.InvitationRevoked
	InvitationExpired  = statedb.InvitationExpired
	InvitationVoid     = statedb.InvitationVoid
)

// Refusals of an invitation, as statedb reports them.
var (
	ErrInvitationNotFound       = statedb.ErrInvitationNotFound
	ErrInvitationUsed           = statedb.ErrInvitationUsed
	ErrInvitationRevoked        = statedb.ErrInvitationRevoked
	ErrInvitationExpired        = statedb.ErrInvitationExpired
	ErrInvitationForSomeoneElse = statedb.ErrInvitationForSomeoneElse
	ErrInvitationVoid           = statedb.ErrInvitationVoid
)

// Invitation is one invitation as the rest of the hub sees it: never its
// token.
type Invitation struct {
	ID         string    `json:"id"`
	CustomerID string    `json:"customer_id"`
	Email      string    `json:"email"`
	Role       string    `json:"role"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by,omitempty"`
	// SentBy is the member key of the customer's administrator who sent it,
	// "" when a hub administrator or the operator did.
	SentBy     string    `json:"sent_by,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
	AcceptedAt time.Time `json:"accepted_at,omitzero"`
	AcceptedBy string    `json:"accepted_by,omitempty"`
	RevokedAt  time.Time `json:"revoked_at,omitzero"`
	RevokedBy  string    `json:"revoked_by,omitempty"`
}

// Pending reports whether the invitation can still be accepted.
func (i Invitation) Pending() bool { return i.Status == InvitationPending }

// InvitationAudit builds the audit events committed together with an
// invitation change.
type InvitationAudit = statedb.CustomerInvitationAudit

// invitationFrom is row as of now. c is its customer as the store last read
// it, which says whether a customer's administrator who sent it still is one;
// nil skips that check (a row just written by one).
func invitationFrom(row statedb.CustomerInvitationRow, now time.Time, c *Customer) Invitation {
	inv := Invitation{
		ID: row.ID, CustomerID: row.CustomerID, Email: row.Email, Role: row.Role, Status: row.StatusAt(now),
		CreatedAt: row.CreatedAt, CreatedBy: row.CreatedBy, SentBy: row.SenderKey, ExpiresAt: row.ExpiresAt,
		AcceptedAt: row.AcceptedAt, AcceptedBy: row.AcceptedBy, RevokedAt: row.RevokedAt, RevokedBy: row.RevokedBy,
	}
	if inv.Status == InvitationPending && row.SenderKey != "" && c != nil && !c.administeredBy(row.SenderKey) {
		inv.Status = InvitationVoid
	}
	return inv
}

// administeredBy reports whether key is named on c at customer.admin.
func (c Customer) administeredBy(key string) bool {
	for _, m := range c.Members {
		if m.IdentityKey == key && m.Role == RoleAdmin {
			return true
		}
	}
	return false
}

// NewInvitationToken mints a token and the hash the hub keeps of it.
func NewInvitationToken() (token, hash string, err error) {
	var b [invitationSecretBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", fmt.Errorf("customer: mint an invitation token: %w", err)
	}
	token = InvitationTokenPrefix + base64.RawURLEncoding.EncodeToString(b[:])
	return token, HashInvitationToken(token), nil
}

// HashInvitationToken is what the hub records of a token: its hex SHA-256.
func HashInvitationToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// wellFormedToken reports whether token has the shape the hub mints, so a
// malformed one is refused without a lookup.
func wellFormedToken(token string) bool {
	rest, ok := strings.CutPrefix(token, InvitationTokenPrefix)
	if !ok || len(rest) != base64.RawURLEncoding.EncodedLen(invitationSecretBytes) {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(rest)
	return err == nil
}

// newInvitationID mints an invitation id.
func newInvitationID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("customer: mint an invitation id: %w", err)
	}
	return InvitationIDPrefix + hex.EncodeToString(b[:]), nil
}

// ParseEmail normalises the address an invitation is sent to: lowercased and
// trimmed, an address-shaped string with no whitespace or control character,
// at most MaxEmailLen. A "sub:" key is not an address: a person the identity
// provider names by subject alone is added by name, by a hub administrator.
func ParseEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case email == "":
		return "", errors.New("customer: an invitation needs the email address of the person to invite")
	case len(email) > MaxEmailLen:
		return "", fmt.Errorf("customer: an email address is at most %d characters", MaxEmailLen)
	case strings.HasPrefix(email, "sub:") || strings.HasPrefix(email, statedb.TeamKeyPrefix):
		return "", fmt.Errorf("customer: %q is not an email address — an invitation is accepted by signing in as one", raw)
	}
	for _, r := range email {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("customer: %q contains whitespace or a control character", raw)
		}
	}
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 || strings.Count(email, "@") != 1 {
		return "", fmt.Errorf("customer: %q is not an email address", raw)
	}
	return email, nil
}

// ClampInvitationTTL turns a requested lifetime into the one an invitation
// gets: DefaultInvitationTTL for zero, refused outside Min..Max.
func ClampInvitationTTL(ttl time.Duration) (time.Duration, error) {
	switch {
	case ttl == 0:
		return DefaultInvitationTTL, nil
	case ttl < MinInvitationTTL:
		return 0, fmt.Errorf("customer: an invitation stays open for at least %s", MinInvitationTTL)
	case ttl > MaxInvitationTTL:
		return 0, fmt.Errorf("customer: an invitation stays open for at most %d days", int(MaxInvitationTTL/(24*time.Hour)))
	}
	return ttl, nil
}

// Invite creates an invitation into a customer for email at role, open for
// ttl (0 for DefaultInvitationTTL), and returns it with its token — which is
// never stored and never returned again — and the pending invitations to the
// same address it replaced. sender is the member key of the customer's
// administrator sending it, "" for a hub administrator or the operator: what a
// customer's administrator sends can be accepted only while they still
// administer the customer, and is refused now if they do not.
func (s *Store) Invite(idOrSlug, email, role string, ttl time.Duration, by, sender string, audit InvitationAudit) (Invitation, string, []Invitation, error) {
	c, ok := s.Get(idOrSlug)
	if !ok {
		return Invitation{}, "", nil, fmt.Errorf("customer: %w: %s", ErrNotFound, idOrSlug)
	}
	addr, err := ParseEmail(email)
	if err != nil {
		return Invitation{}, "", nil, err
	}
	if role, err = ParseRole(role); err != nil {
		return Invitation{}, "", nil, err
	}
	if ttl, err = ClampInvitationTTL(ttl); err != nil {
		return Invitation{}, "", nil, err
	}
	token, hash, err := NewInvitationToken()
	if err != nil {
		return Invitation{}, "", nil, err
	}
	id, err := newInvitationID()
	if err != nil {
		return Invitation{}, "", nil, err
	}
	now := s.now()
	row, superseded, err := s.db.CreateCustomerInvitation(statedb.CustomerInvitationRow{
		ID: id, CustomerID: c.ID, Email: addr, Role: role, TokenHash: hash, SenderKey: strings.TrimSpace(sender),
		CreatedAt: now, CreatedBy: strings.TrimSpace(by), ExpiresAt: now.Add(ttl),
	}, MaxPendingInvitations, audit)
	if err != nil {
		return Invitation{}, "", nil, fmt.Errorf("customer: invite %s to %s: %w", addr, c.Slug, err)
	}
	out := make([]Invitation, 0, len(superseded))
	for _, r := range superseded {
		out = append(out, invitationFrom(r, now, nil))
	}
	return invitationFrom(row, now, nil), token, out, nil
}

// Invitations returns a customer's invitations, newest first, at most limit
// (0 for all). Read from the database: they decide nobody's access until one
// is accepted, so they are not cached.
func (s *Store) Invitations(idOrSlug string, limit int) ([]Invitation, error) {
	c, ok := s.Get(idOrSlug)
	if !ok {
		return nil, fmt.Errorf("customer: %w: %s", ErrNotFound, idOrSlug)
	}
	rows, err := s.db.ListCustomerInvitations(c.ID, limit)
	if err != nil {
		return nil, fmt.Errorf("customer: list %s's invitations: %w", c.Slug, err)
	}
	now := s.now()
	out := make([]Invitation, 0, len(rows))
	for _, r := range rows {
		out = append(out, invitationFrom(r, now, &c))
	}
	return out, nil
}

// RevokeInvitation withdraws one of a customer's pending invitations,
// returning it and whether this call withdrew it. A used invitation is refused
// (ErrInvitationUsed): take the person it let in off the customer instead.
func (s *Store) RevokeInvitation(idOrSlug, id, by string, audit InvitationAudit) (Invitation, bool, error) {
	c, ok := s.Get(idOrSlug)
	if !ok {
		return Invitation{}, false, fmt.Errorf("customer: %w: %s", ErrNotFound, idOrSlug)
	}
	row, changed, err := s.db.RevokeCustomerInvitation(c.ID, id, strings.TrimSpace(by), s.now(), audit)
	if err != nil {
		return Invitation{}, false, fmt.Errorf("customer: withdraw invitation %s: %w", strings.TrimSpace(id), err)
	}
	return invitationFrom(row, s.now(), &c), changed, nil
}

// LookupInvitation returns the invitation a token opens, in any status. A
// token of the wrong shape, or one that opens nothing, is ErrInvitationNotFound.
func (s *Store) LookupInvitation(token string) (Invitation, error) {
	token = strings.TrimSpace(token)
	if !wellFormedToken(token) {
		return Invitation{}, ErrInvitationNotFound
	}
	row, err := s.db.CustomerInvitationByToken(HashInvitationToken(token))
	if err != nil {
		return Invitation{}, err
	}
	var c *Customer
	if found, ok := s.Get(row.CustomerID); ok {
		c = &found
	}
	return invitationFrom(row, s.now(), c), nil
}

// AcceptInvitation uses a token: the person whose member key is identityKey,
// signed in as email, joins the invitation's customer. It returns the
// invitation as accepted and their membership after and before. Like every
// other write through a Store it is in force in this process when it returns,
// and reported to the OnChange callback.
func (s *Store) AcceptInvitation(token, identityKey, email string, audit InvitationAudit) (Invitation, Member, *Member, error) {
	token = strings.TrimSpace(token)
	if !wellFormedToken(token) {
		return Invitation{}, Member{}, nil, ErrInvitationNotFound
	}
	key, err := ParseMemberKey(identityKey)
	if err != nil {
		return Invitation{}, Member{}, nil, err
	}
	inv, m, prev, err := s.db.AcceptCustomerInvitation(HashInvitationToken(token), key, email, s.now(), audit)
	if err != nil {
		return Invitation{}, Member{}, nil, err
	}
	s.afterWrite()
	out := Member{IdentityKey: m.IdentityKey, Role: m.Role, AddedAt: m.AddedAt, AddedBy: m.AddedBy}
	var before *Member
	if prev != nil {
		before = &Member{IdentityKey: prev.IdentityKey, Role: prev.Role, AddedAt: prev.AddedAt, AddedBy: prev.AddedBy}
	}
	return invitationFrom(inv, s.now(), nil), out, before, nil
}

// ChangeRole sets the role of somebody in a customer by name and returns the
// member as stored and as it was. It never adds anybody: a person not named on
// the customer is refused with an error wrapping ErrMemberNotFound, checked in
// the transaction that would write the change — which is what a customer's
// administrators, who may change roles but not name people, are given.
func (s *Store) ChangeRole(idOrSlug, identityKey, role string, audit Audit) (Member, Member, error) {
	c, ok := s.Get(idOrSlug)
	if !ok {
		return Member{}, Member{}, fmt.Errorf("customer: %w: %s", ErrNotFound, idOrSlug)
	}
	key, err := ParseMemberKey(identityKey)
	if err != nil {
		return Member{}, Member{}, err
	}
	if role, err = ParseRole(role); err != nil {
		return Member{}, Member{}, err
	}
	next, prev, err := s.db.ChangeCustomerMemberRole(c.ID, key, role, audit)
	if err != nil {
		return Member{}, Member{}, fmt.Errorf("customer: change %s's role on %s: %w", key, c.Slug, err)
	}
	s.afterWrite()
	return Member{IdentityKey: next.IdentityKey, Role: next.Role, AddedAt: next.AddedAt, AddedBy: next.AddedBy},
		Member{IdentityKey: prev.IdentityKey, Role: prev.Role, AddedAt: prev.AddedAt, AddedBy: prev.AddedBy}, nil
}

// ErrMemberNotFound reports a person who is not in a customer by name.
var ErrMemberNotFound = statedb.ErrCustomerMemberNotFound

// AdminOf returns the active customers f is a customer.admin of. Only a named
// membership carries that role: following a customer's group makes somebody a
// customer.member.
func (s *Store) AdminOf(f Facts) map[string]bool {
	out := map[string]bool{}
	for _, m := range s.MembershipsOf(f) {
		if m.Role == RoleAdmin && m.Status == StatusActive {
			out[m.CustomerID] = true
		}
	}
	return out
}
