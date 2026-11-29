package customer

// Invitations into a customer (Task 20523).

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestInvitationTokensAreKeptAsAHashOnly(t *testing.T) {
	s, db := openStore(t)
	acme := mustCreate(t, s, Customer{Slug: "acme"})
	inv, token, superseded, err := s.Invite("acme", " Bob@Acme.Test ", "", 0, "ada@acme.test", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, InvitationTokenPrefix) || len(token) != len(InvitationTokenPrefix)+43 || len(superseded) != 0 {
		t.Fatalf("token %q, superseded %v", token, superseded)
	}
	if inv.CustomerID != acme.ID || inv.Email != "bob@acme.test" || inv.Role != RoleMember || !inv.Pending() ||
		!strings.HasPrefix(inv.ID, InvitationIDPrefix) {
		t.Fatalf("invitation %+v", inv)
	}
	if got := inv.ExpiresAt.Sub(inv.CreatedAt); got != DefaultInvitationTTL {
		t.Fatalf("open for %s, want %s", got, DefaultInvitationTTL)
	}
	// Nothing of the token but its SHA-256 is anywhere in the table.
	raw, err := sql.Open("sqlite", db.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var dump string
	if err := raw.QueryRow(`SELECT group_concat(id || email || role || token_hash || created_by, '|') FROM customer_invitations`).Scan(&dump); err != nil {
		t.Fatal(err)
	}
	secret := strings.TrimPrefix(token, InvitationTokenPrefix)
	if strings.Contains(dump, secret) || strings.Contains(dump, token) {
		t.Fatal("the token was stored")
	}
	if !strings.Contains(dump, HashInvitationToken(token)) {
		t.Fatal("the token's hash was not stored")
	}
	got, err := s.LookupInvitation(token)
	if err != nil || got.ID != inv.ID {
		t.Fatalf("lookup: %+v %v", got, err)
	}
	for _, bad := range []string{"", "cloop_inv1_short", token + "x", strings.Replace(token, "cloop_inv1_", "cloop_pat_", 1)} {
		if _, err := s.LookupInvitation(bad); !errors.Is(err, ErrInvitationNotFound) {
			t.Errorf("lookup of %q: %v", bad, err)
		}
	}
	other, _, _ := NewInvitationToken()
	if _, err := s.LookupInvitation(other); !errors.Is(err, ErrInvitationNotFound) {
		t.Errorf("a well-formed token nobody minted: %v", err)
	}
}

func TestAcceptingAnInvitationMakesThePersonAMemberAtOnce(t *testing.T) {
	changed := make(chan Change, 8)
	s, _ := openStore(t, WithTTL(time.Hour), WithOnChange(func(c Change) { changed <- c }))
	acme := mustCreate(t, s, Customer{Slug: "acme"})
	<-changed
	_, token, _, err := s.Invite(acme.ID, "carol@acme.test", RoleAdmin, 48*time.Hour, "root", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ten := s.TenancyOf(Facts{Key: "carol@acme.test"}, false); ten.Confined {
		t.Fatal("an invitation alone made carol a member")
	}
	if _, _, _, err := s.AcceptInvitation(token, "mallory@evil.test", "mallory@evil.test", nil); !errors.Is(err, ErrInvitationForSomeoneElse) {
		t.Fatalf("somebody else accepted: %v", err)
	}
	inv, m, prev, err := s.AcceptInvitation(token, "carol@acme.test", "carol@acme.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Status != InvitationAccepted || m.Role != RoleAdmin || prev != nil {
		t.Fatalf("accepted %+v, member %+v, prev %v", inv, m, prev)
	}
	// In force at once, despite the hour-long TTL, and reported.
	if ten := s.TenancyOf(Facts{Key: "carol@acme.test"}, false); !ten.Confined || !ten.Customers[acme.ID] {
		t.Fatalf("carol's standing after accepting: %+v", ten)
	}
	if !s.AdminOf(Facts{Key: "carol@acme.test"})[acme.ID] {
		t.Fatal("carol is not acme's administrator")
	}
	select {
	case c := <-changed:
		if len(c.Customers) != 1 || c.Customers[0] != acme.ID {
			t.Fatalf("reported %+v", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the acceptance was not reported")
	}
	if _, _, _, err := s.AcceptInvitation(token, "carol@acme.test", "carol@acme.test", nil); !errors.Is(err, ErrInvitationUsed) {
		t.Fatalf("a second use: %v", err)
	}
}

func TestInvitationsAreBoundedAndCanBeWithdrawn(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	s, _ := openStore(t, WithClock(clock))
	mustCreate(t, s, Customer{Slug: "acme"})
	for _, ttl := range []time.Duration{time.Minute, MaxInvitationTTL + time.Hour} {
		if _, _, _, err := s.Invite("acme", "dan@acme.test", "", ttl, "root", "", nil); err == nil {
			t.Errorf("an invitation open for %s was accepted", ttl)
		}
	}
	for _, email := range []string{"", "sub:abc", "team:x", "no-at-sign", "a@b@c", "sp ace@acme.test", "@acme.test", "dan@"} {
		if _, _, _, err := s.Invite("acme", email, "", 0, "root", "", nil); err == nil {
			t.Errorf("invited %q", email)
		}
	}
	if _, _, _, err := s.Invite("nobody", "dan@acme.test", "", 0, "root", "", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("into no such customer: %v", err)
	}
	if _, _, _, err := s.Invite("acme", "dan@acme.test", "owner", 0, "root", "", nil); err == nil {
		t.Error("an unknown role was accepted")
	}
	first, oldToken, _, err := s.Invite("acme", "dan@acme.test", "", MinInvitationTTL, "root", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	second, token, superseded, err := s.Invite("acme", "dan@acme.test", RoleAdmin, 0, "root", "", nil)
	if err != nil || len(superseded) != 1 || superseded[0].ID != first.ID {
		t.Fatalf("re-invite: superseded %+v, %v", superseded, err)
	}
	if _, _, _, err := s.AcceptInvitation(oldToken, "dan@acme.test", "dan@acme.test", nil); !errors.Is(err, ErrInvitationRevoked) {
		t.Fatalf("the replaced link: %v", err)
	}
	got, changed, err := s.RevokeInvitation("acme", second.ID, "root", nil)
	if err != nil || !changed || got.Status != InvitationRevoked {
		t.Fatalf("withdraw: %+v %v %v", got, changed, err)
	}
	if _, _, _, err := s.AcceptInvitation(token, "dan@acme.test", "dan@acme.test", nil); !errors.Is(err, ErrInvitationRevoked) {
		t.Fatalf("a withdrawn link: %v", err)
	}
	// Past its expiry a link opens nothing.
	_, late, _, err := s.Invite("acme", "eve@acme.test", "", MinInvitationTTL, "root", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(MinInvitationTTL + time.Second)
	if _, _, _, err := s.AcceptInvitation(late, "eve@acme.test", "eve@acme.test", nil); !errors.Is(err, ErrInvitationExpired) {
		t.Fatalf("an expired link: %v", err)
	}
	list, err := s.Invitations("acme", 0)
	if err != nil || len(list) != 3 {
		t.Fatalf("list: %+v %v", list, err)
	}
	if list[0].Status != InvitationExpired || list[1].Status != InvitationRevoked || list[2].Status != InvitationRevoked {
		t.Fatalf("statuses, newest first: %s %s %s", list[0].Status, list[1].Status, list[2].Status)
	}
}

// An invitation a customer's administrator sent stands while they administer
// the customer, and is void once they do not; one a hub administrator sent
// stands on its own.
func TestAnInvitationDiesWithItsSendersStanding(t *testing.T) {
	s, _ := openStore(t)
	acme := mustCreate(t, s, Customer{Slug: "acme"})
	if _, _, err := s.PutMember("acme", "ada@acme.test", RoleAdmin, "root", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Invite("acme", "x@acme.test", "", 0, "mallory", "mallory@acme.test", nil); !errors.Is(err, ErrInvitationVoid) {
		t.Fatalf("an invitation sent as an administrator by somebody who is not one: %v", err)
	}
	_, fromAda, _, err := s.Invite("acme", "nia@acme.test", "", 0, "ada@acme.test", "ada@acme.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, fromHub, _, err := s.Invite("acme", "pat@acme.test", "", 0, "root", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ChangeRole("acme", "ada@acme.test", RoleMember, nil); err != nil {
		t.Fatal(err)
	}
	inv, err := s.LookupInvitation(fromAda)
	if err != nil || inv.Status != InvitationVoid || inv.SentBy != "ada@acme.test" {
		t.Fatalf("ada's invitation after her demotion: %+v %v", inv, err)
	}
	if _, _, _, err := s.AcceptInvitation(fromAda, "nia@acme.test", "nia@acme.test", nil); !errors.Is(err, ErrInvitationVoid) {
		t.Fatalf("accepting it: %v", err)
	}
	if _, _, _, err := s.AcceptInvitation(fromHub, "pat@acme.test", "pat@acme.test", nil); err != nil {
		t.Fatalf("the hub administrator's invitation: %v", err)
	}
	// Promoted again, what she sent stands again.
	if _, _, err := s.ChangeRole("acme", "ada@acme.test", RoleAdmin, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.AcceptInvitation(fromAda, "nia@acme.test", "nia@acme.test", nil); err != nil {
		t.Fatalf("after her promotion: %v", err)
	}
	if ten := s.TenancyOf(Facts{Key: "nia@acme.test"}, false); !ten.Customers[acme.ID] {
		t.Fatalf("nia is not in acme: %+v", ten)
	}
	if _, _, err := s.ChangeRole("acme", "ghost@acme.test", RoleAdmin, nil); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("a role change for somebody not named: %v", err)
	}
}

// Somebody a customer's administrator takes off the customer is held at the
// boundary — confined, acting in no customer — until a hub administrator lets
// them go: the removal never hands them what people in no customer hold.
func TestARemovedPersonIsHeldUntilLetGo(t *testing.T) {
	changed := make(chan Change, 8)
	s, _ := openStore(t, WithTTL(time.Hour), WithOnChange(func(c Change) { changed <- c }))
	acme := mustCreate(t, s, Customer{Slug: "acme"})
	if _, _, err := s.PutMember("acme", "ada@acme.test", RoleAdmin, "root", nil); err != nil {
		t.Fatal(err)
	}
	for len(changed) > 0 {
		<-changed
	}
	if _, err := s.Depart("acme", "ghost@acme.test", "mo", nil); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("departing somebody not named: %v", err)
	}
	if _, err := s.Depart("acme", "ada@acme.test", "mo", nil); err != nil {
		t.Fatal(err)
	}
	ten := s.TenancyOf(Facts{Key: "ada@acme.test"}, false)
	if !ten.Confined || len(ten.Customers) != 0 || !s.Held("ada@acme.test") {
		t.Fatalf("ada after her removal: %+v, held %v", ten, s.Held("ada@acme.test"))
	}
	if c, _ := s.Get("acme"); len(c.Held) != 1 || c.Held[0].IdentityKey != "ada@acme.test" || c.Held[0].DepartedBy != "mo" {
		t.Fatalf("acme's held people: %+v", c.Held)
	}
	select {
	case c := <-changed:
		if len(c.Customers) != 1 || c.Customers[0] != acme.ID {
			t.Fatalf("reported %+v", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the removal was not reported")
	}
	// An operator stands above it whatever happened.
	if ten := s.TenancyOf(Facts{Key: "ada@acme.test"}, true); !ten.HubWide {
		t.Fatalf("an operator was held: %+v", ten)
	}
	released, err := s.Release("acme", "ada@acme.test", nil)
	if err != nil || !released {
		t.Fatalf("release: %v %v", released, err)
	}
	if ten := s.TenancyOf(Facts{Key: "ada@acme.test"}, false); ten.Confined || s.Held("ada@acme.test") {
		t.Fatalf("ada after she was let go: %+v", ten)
	}
	if again, err := s.Release("acme", "ada@acme.test", nil); err != nil || again {
		t.Fatalf("releasing twice: %v %v", again, err)
	}
}
