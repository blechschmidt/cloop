package secretbroker

// Sharing a personal secret with named people (Task 20533).
//
// The properties under test: only the owner shares, and only an env secret; a
// share lets its person see the secret and spend it, never delete it or pass it
// on; a grant made through a share names its maker, who may see and revoke it;
// a share that ends takes every grant its person made with it, and nothing
// else; and a grant taken back from a live lease stays out of it on renewal.

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// ── the memStore's ShareStore half ───────────────────────────────────────────

func (m *memStore) PutSecretShare(sh Share) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.secrets[sh.SecretID]; !ok {
		return false, wrapf(ErrSecretNotFound, "%s", sh.SecretID)
	}
	if m.shares[sh.SecretID] == nil {
		m.shares[sh.SecretID] = map[string]Share{}
	}
	if _, ok := m.shares[sh.SecretID][sh.Identity]; ok {
		return false, nil
	}
	m.shares[sh.SecretID][sh.Identity] = sh
	return true, nil
}

func (m *memStore) DeleteSecretShare(secretID, identity string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.shares[secretID][identity]; !ok {
		return false, nil
	}
	delete(m.shares[secretID], identity)
	return true, nil
}

func (m *memStore) ListSecretShares(secretID string) ([]Share, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Share
	for id, byWho := range m.shares {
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

func (m *memStore) ListSharesWith(identity string) ([]Share, error) {
	all, _ := m.ListSecretShares("")
	var out []Share
	for _, sh := range all {
		if sh.Identity == identity {
			out = append(out, sh)
		}
	}
	return out, nil
}

func (m *memStore) SetLeaseWithhold(id, holder string, withhold map[string]string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.leases[id]
	if !ok || r.Holder != holder {
		return false, nil
	}
	r.Requester.Withhold = map[string]string{}
	for k, v := range withhold {
		r.Requester.Withhold[k] = v
	}
	m.leases[id] = r
	return true, nil
}

// ── helpers ──────────────────────────────────────────────────────────────────

const shareToken = "sk-ant-oat01-share-canary-0001"

func carol() Viewer { return Viewer{Identity: "carol@corp"} }

func mintClaude(t *testing.T, b *Broker, name, owner string) Secret {
	t.Helper()
	s, err := b.Mint(context.Background(), MintRequest{
		Name: name, Kind: KindEnv, Payload: []byte(`{"CLAUDE_CODE_OAUTH_TOKEN":"` + shareToken + `"}`),
		Actor: owner, Owner: owner, Personal: true,
	})
	if err != nil {
		t.Fatalf("mint %s: %v", name, err)
	}
	return s
}

func share(t *testing.T, b *Broker, secretID string, owner Viewer, with string) {
	t.Helper()
	if _, _, err := b.ShareSecret(context.Background(), ShareRequest{
		SecretRef: secretID, With: with, Viewer: owner, Actor: owner.Identity,
	}); err != nil {
		t.Fatalf("share %s with %s: %v", secretID, with, err)
	}
}

func grantAs(t *testing.T, b *Broker, v Viewer, secretID, project string) Grant {
	t.Helper()
	g, err := b.Grant(context.Background(), GrantRequest{
		Viewer: v, SecretRef: secretID, Subject: Subject{Type: SubjectProject, Value: project},
		Constraints: Constraints{EnvKeys: []string{"CLAUDE_CODE_OAUTH_TOKEN"}}, TTL: 2 * time.Hour, Actor: v.Identity,
	})
	if err != nil {
		t.Fatalf("%s grants %s to %s: %v", v.Identity, secretID, project, err)
	}
	return g
}

// ── tests ────────────────────────────────────────────────────────────────────

func TestOnlyTheOwnerSharesAPersonalEnvSecret(t *testing.T) {
	ctx := context.Background()
	b, _, audit, _ := newTestBroker(t)
	mine := mintClaude(t, b, "alice-claude", "alice@corp")
	org, err := b.Mint(ctx, MintRequest{Name: "org-claude", Kind: KindEnv,
		Payload: []byte(`{"CLAUDE_CODE_OAUTH_TOKEN":"x"}`), Actor: "maintainer"})
	if err != nil {
		t.Fatal(err)
	}
	pat := mintPersonal(t, b, "alice-pat", "alice@corp", "ghp_aliceaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

	sh, added, err := b.ShareSecret(ctx, ShareRequest{SecretRef: "alice-claude", With: " Bob@Corp ", Viewer: alice(), Actor: "alice@corp"})
	if err != nil || !added || sh.Identity != "bob@corp" || sh.SecretID != mine.ID {
		t.Fatalf("owner shares: %+v added=%v err=%v", sh, added, err)
	}
	if _, added, err := b.ShareSecret(ctx, ShareRequest{SecretRef: mine.ID, With: "bob@corp", Viewer: alice()}); err != nil || added {
		t.Fatalf("sharing again: added=%v err=%v, want an unchanged share", added, err)
	}

	for _, tc := range []struct {
		name   string
		req    ShareRequest
		wantIs error
	}{
		{"an admin may not share a colleague's credential", ShareRequest{SecretRef: mine.ID, With: "carol@corp", Viewer: admin()}, ErrNotOwner},
		{"the person it is shared with may not pass it on", ShareRequest{SecretRef: mine.ID, With: "carol@corp", Viewer: bob()}, ErrNotOwner},
		{"a stranger is told it does not exist", ShareRequest{SecretRef: mine.ID, With: "carol@corp", Viewer: carol()}, ErrSecretNotFound},
		{"the organisation's secret has no owner to share it", ShareRequest{SecretRef: org.ID, With: "carol@corp", Viewer: alice()}, ErrNotShareable},
		{"a GitHub token is not shareable", ShareRequest{SecretRef: pat.ID, With: "bob@corp", Viewer: alice()}, ErrNotShareable},
		{"not with its owner", ShareRequest{SecretRef: mine.ID, With: "ALICE@corp", Viewer: alice()}, ErrInvalidShare},
		{"not with nobody", ShareRequest{SecretRef: mine.ID, With: "  ", Viewer: alice()}, ErrInvalidShare},
		{"not with something that is no identity", ShareRequest{SecretRef: mine.ID, With: "bob corp", Viewer: alice()}, ErrInvalidShare},
		{"not with a team", ShareRequest{SecretRef: mine.ID, With: "team:platform", Viewer: alice()}, ErrInvalidShare},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := b.ShareSecret(ctx, tc.req); !errors.Is(err, tc.wantIs) {
				t.Fatalf("ShareSecret = %v, want %v", err, tc.wantIs)
			}
		})
	}
	if got, _ := b.store.GetSecret(mine.ID); !reflect.DeepEqual(got.SharedWith, []string{"bob@corp"}) {
		t.Fatalf("shared with %v after the refusals, want only bob", got.SharedWith)
	}
	var allowed, denied int
	for _, ev := range audit.byAction(ActionShare) {
		if ev.Decision == DecisionAllow {
			allowed++
			if ev.Subject != "person:bob@corp" || ev.SecretID != mine.ID {
				t.Errorf("allowed share row: %+v", ev)
			}
		} else {
			denied++
		}
		if strings.Contains(ev.Reason, shareToken) {
			t.Fatal("a share row carries the credential")
		}
	}
	if allowed != 2 || denied != 9 {
		t.Fatalf("share rows: %d allowed, %d denied; want 2 and 9 — every refusal is a row", allowed, denied)
	}
}

func TestASharedSecretIsVisibleAndSpendableByItsPersonOnly(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	mine := mintClaude(t, b, "alice-claude", "alice@corp")
	share(t, b, mine.ID, alice(), "bob@corp")
	sec, err := b.store.GetSecret(mine.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		who                         Viewer
		visible, spendable, deletes bool
	}{
		{alice(), true, true, true},
		{bob(), true, true, false},
		{carol(), false, false, false},
		// An admin sees it and may destroy it, and may still never spend it.
		{admin(), true, false, true},
		{Viewer{}, false, false, false},
	} {
		if got := sec.VisibleTo(tc.who); got != tc.visible {
			t.Errorf("%q VisibleTo = %v, want %v", tc.who.Identity, got, tc.visible)
		}
		if got := sec.SpendableBy(tc.who); got != tc.spendable {
			t.Errorf("%q SpendableBy = %v, want %v", tc.who.Identity, got, tc.spendable)
		}
		if got := sec.DeletableBy(tc.who); got != tc.deletes {
			t.Errorf("%q DeletableBy = %v, want %v", tc.who.Identity, got, tc.deletes)
		}
	}
	if err := b.DeleteSecretFor(context.Background(), mine.ID, bob()); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("bob deletes a secret shared with him: %v, want ErrNotOwner", err)
	}
	if list, _ := b.ListSecretsFor(bob()); len(list) != 1 || list[0].ID != mine.ID {
		t.Fatalf("bob's list = %+v, want the secret shared with him", list)
	}
	if list, _ := b.ListSecretsFor(carol()); len(list) != 0 {
		t.Fatalf("carol's list = %+v, want nothing", list)
	}
}

// TestAStrayShareOfAKindThatCannotBeSharedCountsForNothing: a share row is
// honoured only on a Shareable kind, whatever a store returns — a row written
// by hand for a GitHub token does not make it anybody else's to spend.
func TestAStrayShareOfAKindThatCannotBeSharedCountsForNothing(t *testing.T) {
	b, store, _, _ := newTestBroker(t)
	pat := mintPersonal(t, b, "alice-pat", "alice@corp", "ghp_aliceaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if _, err := store.PutSecretShare(Share{SecretID: pat.ID, Identity: "bob@corp"}); err != nil {
		t.Fatal(err)
	}
	sec, _ := store.GetSecret(pat.ID)
	if sec.SharedWithIdentity("bob@corp") || sec.VisibleTo(bob()) || sec.SpendableBy(bob()) {
		t.Fatal("a share row on a github_pat let bob see or spend it")
	}
}

func TestAGrantMadeThroughAShareNamesItsMaker(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	mine := mintClaude(t, b, "alice-claude", "alice@corp")
	if _, err := b.Grant(context.Background(), GrantRequest{
		Viewer: bob(), SecretRef: mine.ID, Subject: Subject{Type: SubjectProject, Value: "/srv/bob"}, Actor: "bob",
	}); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("bob grants before it is shared with him: %v, want ErrSecretNotFound", err)
	}
	share(t, b, mine.ID, alice(), "bob@corp")
	own := grantAs(t, b, alice(), mine.ID, "/srv/shared")
	made := grantAs(t, b, bob(), mine.ID, "/srv/bob")
	if own.Delegate != "" || own.Owner != "alice@corp" {
		t.Fatalf("alice's own grant: owner %q delegate %q", own.Owner, own.Delegate)
	}
	if made.Delegate != "bob@corp" || made.Owner != "alice@corp" {
		t.Fatalf("bob's grant: owner %q delegate %q, want alice's credential granted by bob", made.Owner, made.Delegate)
	}
	// A personal credential still names one project or executor, whoever
	// grants it.
	if _, err := b.Grant(context.Background(), GrantRequest{
		Viewer: bob(), SecretRef: mine.ID, Subject: Subject{Type: SubjectProject, Value: "*"}, Actor: "bob",
	}); !errors.Is(err, ErrPersonalWildcard) {
		t.Fatalf("bob grants it to every project: %v, want ErrPersonalWildcard", err)
	}
	// Bob sees and may revoke the grant he made, and not alice's.
	seen, err := b.ListGrantsFor(GrantFilter{}, bob())
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0].ID != made.ID {
		t.Fatalf("bob sees %+v, want only the grant he made", seen)
	}
	if mineToo, _ := b.ListGrantsFor(GrantFilter{}, alice()); len(mineToo) != 2 {
		t.Fatalf("alice sees %d grants of her credential, want both", len(mineToo))
	}
}

func TestStoppingAShareRevokesTheGrantsItsPersonMadeAndNothingElse(t *testing.T) {
	ctx := context.Background()
	b, _, audit, _ := newTestBroker(t)
	mine := mintClaude(t, b, "alice-claude", "alice@corp")
	other := mintClaude(t, b, "alice-claude-2", "alice@corp")
	share(t, b, mine.ID, alice(), "bob@corp")
	share(t, b, mine.ID, alice(), "carol@corp")
	share(t, b, other.ID, alice(), "bob@corp")
	own := grantAs(t, b, alice(), mine.ID, "/srv/shared")
	bobs := grantAs(t, b, bob(), mine.ID, "/srv/bob")
	carols := grantAs(t, b, carol(), mine.ID, "/srv/carol")
	bobsOther := grantAs(t, b, bob(), other.ID, "/srv/bob")

	un, err := b.UnshareSecret(ctx, UnshareRequest{SecretRef: mine.ID, With: "BOB@corp", Viewer: alice(), Actor: "alice@corp"})
	if err != nil || !un.Removed || un.Identity != "bob@corp" {
		t.Fatalf("UnshareSecret = %+v, %v", un, err)
	}
	if len(un.Revoked) != 1 || un.Revoked[0].GrantID != bobs.ID || un.Revoked[0].Cause != RevokedUnshared {
		t.Fatalf("revoked %+v, want bob's grant of this secret, as unshared", un.Revoked)
	}
	for _, g := range []Grant{own, carols, bobsOther} {
		got, _ := b.store.GetGrant(g.ID)
		if !got.RevokedAt.IsZero() {
			t.Errorf("grant %s (delegate %q, secret %s) was revoked too", g.ID, g.Delegate, g.SecretID)
		}
	}
	if got, _ := b.store.GetGrant(bobs.ID); got.RevokedCause != RevokedUnshared {
		t.Fatalf("bob's grant cause = %q, want %q", got.RevokedCause, RevokedUnshared)
	}
	if _, err := b.Grant(ctx, GrantRequest{Viewer: bob(), SecretRef: mine.ID,
		Subject: Subject{Type: SubjectProject, Value: "/srv/bob"}, Actor: "bob"}); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("bob grants it after the share ended: %v, want ErrSecretNotFound", err)
	}
	// Idempotent: the share is gone, and nothing more is revoked.
	again, err := b.UnshareSecret(ctx, UnshareRequest{SecretRef: mine.ID, With: "bob@corp", Viewer: alice()})
	if err != nil || again.Removed || len(again.Revoked) != 0 {
		t.Fatalf("stopping it again = %+v, %v", again, err)
	}
	if rows := audit.byAction(ActionUnshare); len(rows) != 2 || rows[0].Subject != "person:bob@corp" {
		t.Fatalf("unshare rows = %+v", rows)
	}
}

func TestAPersonMayGiveAShareBackAndEndNoOtherOne(t *testing.T) {
	ctx := context.Background()
	b, _, _, _ := newTestBroker(t)
	mine := mintClaude(t, b, "alice-claude", "alice@corp")
	share(t, b, mine.ID, alice(), "bob@corp")
	share(t, b, mine.ID, alice(), "carol@corp")
	made := grantAs(t, b, bob(), mine.ID, "/srv/bob")

	if _, err := b.UnshareSecret(ctx, UnshareRequest{SecretRef: mine.ID, With: "carol@corp", Viewer: bob()}); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("bob ends carol's share: %v, want ErrNotOwner", err)
	}
	if _, err := b.UnshareSecret(ctx, UnshareRequest{SecretRef: mine.ID, With: "bob@corp", Viewer: admin()}); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("an admin ends bob's share: %v, want ErrNotOwner — offboarding has its own path", err)
	}
	un, err := b.UnshareSecret(ctx, UnshareRequest{SecretRef: mine.ID, With: "bob@corp", Viewer: bob(), Actor: "bob@corp"})
	if err != nil || !un.Removed || len(un.Revoked) != 1 || un.Revoked[0].GrantID != made.ID {
		t.Fatalf("bob gives it back: %+v, %v", un, err)
	}
	sec, _ := b.store.GetSecret(mine.ID)
	if !reflect.DeepEqual(sec.SharedWith, []string{"carol@corp"}) {
		t.Fatalf("shared with %v, want carol only", sec.SharedWith)
	}
}

func TestDropSharesWithTakesEveryShareAndEveryGrantItsPersonMade(t *testing.T) {
	ctx := context.Background()
	b, _, _, _ := newTestBroker(t)
	a1 := mintClaude(t, b, "alice-claude", "alice@corp")
	c1 := mintClaude(t, b, "carol-claude", "carol@corp")
	share(t, b, a1.ID, alice(), "bob@corp")
	share(t, b, c1.ID, carol(), "bob@corp")
	share(t, b, a1.ID, alice(), "carol@corp")
	g1 := grantAs(t, b, bob(), a1.ID, "/srv/bob")
	g2 := grantAs(t, b, bob(), c1.ID, "/srv/bob")
	keep := grantAs(t, b, carol(), a1.ID, "/srv/carol")

	out, err := b.DropSharesWith(ctx, "Bob@Corp", "admin", "offboarded: left")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Shares) != 2 || len(out.Revoked) != 2 {
		t.Fatalf("dropped %d shares and revoked %d grants, want 2 and 2", len(out.Shares), len(out.Revoked))
	}
	for _, g := range []Grant{g1, g2} {
		if got, _ := b.store.GetGrant(g.ID); got.RevokedAt.IsZero() || got.RevokedCause != RevokedUnshared {
			t.Errorf("grant %s: revoked %v cause %q", g.ID, got.RevokedAt, got.RevokedCause)
		}
	}
	if got, _ := b.store.GetGrant(keep.ID); !got.RevokedAt.IsZero() {
		t.Error("carol's grant went with bob's shares")
	}
	if list, _ := b.ListSecretsFor(bob()); len(list) != 0 {
		t.Fatalf("bob still sees %+v", list)
	}
}

// TestAProjectIsToldWhyItsSharedCredentialIsGone: the grant a person made of a
// shared credential, revoked when the share ended, is told to the project's
// next lease — by name, with whose it was and why — as an offboarding is.
func TestAProjectIsToldWhyItsSharedCredentialIsGone(t *testing.T) {
	ctx := context.Background()
	b, _, _, _ := newTestBroker(t)
	mine := mintClaude(t, b, "alice-claude", "alice@corp")
	share(t, b, mine.ID, alice(), "bob@corp")
	grantAs(t, b, bob(), mine.ID, "/srv/bob")
	if _, err := b.UnshareSecret(ctx, UnshareRequest{SecretRef: mine.ID, With: "bob@corp", Viewer: alice()}); err != nil {
		t.Fatal(err)
	}
	lease, err := b.LeaseFor(ctx, Requester{ExecutorID: "dev1", ProjectID: "/srv/bob"}, "ui")
	if err != nil {
		t.Fatal(err)
	}
	if len(lease.Materials) != 0 {
		t.Fatal("the lease still carries the credential")
	}
	if len(lease.Refused) != 1 || !strings.Contains(lease.Refused[0].Reason, "no longer shared") ||
		!strings.Contains(lease.Refused[0].Reason, "alice@corp") {
		t.Fatalf("refused = %+v, want the unshared credential named with its owner", lease.Refused)
	}
}

// TestAGrantTakenBackFromALeaseStaysOutOfItsRenewal: a renewal re-reads every
// grant aimed at the lease's requester, so a grant taken back while it still
// stands — a credential no longer shared with the person the run acts for —
// must be withheld from the renewal, in memory and on the record a process
// taking the lease over reads.
func TestAGrantTakenBackFromALeaseStaysOutOfItsRenewal(t *testing.T) {
	ctx := context.Background()
	setup, store, clock, a, g1, g2, lease := twoGrantHeldLease(t)
	_ = clock
	if _, err := a.DropLeaseGrant(ctx, lease.ID, g1.ID, "no longer shared with bob@corp"); err != nil {
		t.Fatal(err)
	}
	rec, _ := store.leaseRecord(lease.ID)
	if rec.Requester.Withhold[g1.ID] != "no longer shared with bob@corp" {
		t.Fatalf("record withholds %v, want %s with the reason", rec.Requester.Withhold, g1.ID)
	}
	renewed, err := a.Renew(ctx, lease.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range renewed.Materials {
		got = append(got, m.GrantID)
	}
	if !reflect.DeepEqual(got, []string{g2.ID}) {
		t.Fatalf("the renewal carries %v, want only %s: the grant taken back came back", got, g2.ID)
	}
	_ = setup
}

// TestALeaseRecordsWhomItsRunActsFor, normalised, for the share that ends to
// find it.
func TestALeaseRecordsWhomItsRunActsFor(t *testing.T) {
	_, store, clock, _, _, _, _ := twoGrantHeldLease(t)
	a, _ := holderBroker(t, store, clock, "hub_b")
	r := NewRequester(RecordedExecutor{ID: "dev1"}, RequestScope{ProjectID: "/srv/app", ActsFor: " Bob@Corp "})
	if r.ActsFor != "bob@corp" {
		t.Fatalf("ActsFor = %q, want it normalised", r.ActsFor)
	}
	if r.Scope().ActsFor != "bob@corp" {
		t.Fatal("Scope drops ActsFor, so a relabeled lease would forget whom it acts for")
	}
	lease, err := a.LeaseFor(context.Background(), r, "ui")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := a.LeaseRecordFor(lease.ID)
	if err != nil || rec.Requester.ActsFor != "bob@corp" {
		t.Fatalf("record acts for %q (%v), want bob@corp", rec.Requester.ActsFor, err)
	}
}

// TestASharedCredentialCannotSignInAKnowledgeSource: a share is for its
// person's runs. A personal knowledge source signs in with its owner's own
// secrets only, so a shared Claude token is never sent to whichever site a
// source names.
func TestASharedCredentialCannotSignInAKnowledgeSource(t *testing.T) {
	b, _, _, _ := newTestBroker(t)
	mine := mintClaude(t, b, "alice-claude", "alice@corp")
	share(t, b, mine.ID, alice(), "bob@corp")
	if _, err := b.SourceCredential("alice-claude#CLAUDE_CODE_OAUTH_TOKEN", "bob@corp"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("bob's source signs in with alice's shared token: %v, want ErrSecretNotFound", err)
	}
	if got, err := b.SourceCredential("alice-claude#CLAUDE_CODE_OAUTH_TOKEN", "alice@corp"); err != nil || string(got) != shareToken {
		t.Fatalf("alice's own source: %q, %v", got, err)
	}
}

func TestValidShareIdentity(t *testing.T) {
	for in, want := range map[string]string{
		"Bob@Corp.example": "bob@corp.example",
		"SUB:AbC123":       "sub:AbC123",
		" sub:x|y ":        "sub:x|y",
	} {
		got, err := ValidShareIdentity(in)
		if err != nil || got != want {
			t.Errorf("ValidShareIdentity(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "sub:", "bob", "@corp", "bob@", "a@b@c", "bob @corp", "bob@co\nrp",
		strings.Repeat("a", 320) + "@corp"} {
		if _, err := ValidShareIdentity(in); !errors.Is(err, ErrInvalidShare) {
			t.Errorf("ValidShareIdentity(%q) = %v, want ErrInvalidShare", in, err)
		}
	}
}

// TestAGrantRacingTheEndOfItsShareDoesNotSurvive: a share that ends between
// the check a grant made through it passes and the grant's write has already
// listed the grants to revoke, without this one. The grant is withdrawn as it
// is made, so a share given again later does not bring it back to life.
func TestAGrantRacingTheEndOfItsShareDoesNotSurvive(t *testing.T) {
	ctx := context.Background()
	b, store, _, _ := newTestBroker(t)
	mine := mintClaude(t, b, "alice-claude", "alice@corp")
	share(t, b, mine.ID, alice(), "bob@corp")
	store.beforePutGrant = func() {
		if _, err := b.UnshareSecret(ctx, UnshareRequest{SecretRef: mine.ID, With: "bob@corp", Viewer: alice()}); err != nil {
			t.Errorf("unshare during the grant: %v", err)
		}
	}
	_, err := b.Grant(ctx, GrantRequest{Viewer: bob(), SecretRef: mine.ID,
		Subject: Subject{Type: SubjectProject, Value: "/srv/bob"}, TTL: time.Hour, Actor: "bob"})
	if !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("a grant whose share ended as it was made: %v, want ErrSecretNotFound", err)
	}
	grants, _ := b.ListGrants(GrantFilter{})
	for _, g := range grants {
		if g.Delegate == "bob@corp" && g.Standing(time.Now()) {
			t.Fatalf("grant %s outlived the share it was made through", g.ID)
		}
	}
	share(t, b, mine.ID, alice(), "bob@corp")
	if live, _ := b.ListGrants(GrantFilter{ActiveOnly: true}); len(live) != 0 {
		t.Fatalf("sharing again brought back %+v", live)
	}
}

// TestOffboardingTheOwnerEndsTheSharesOfTheirSecrets: DropSharesOf removes
// every share of a person's own secrets — what offboarding them under a legal
// hold, which keeps the secrets, has to do — and leaves other people's alone.
func TestOffboardingTheOwnerEndsTheSharesOfTheirSecrets(t *testing.T) {
	ctx := context.Background()
	b, _, audit, _ := newTestBroker(t)
	mine := mintClaude(t, b, "alice-claude", "alice@corp")
	theirs := mintClaude(t, b, "carol-claude", "carol@corp")
	share(t, b, mine.ID, alice(), "bob@corp")
	share(t, b, theirs.ID, carol(), "bob@corp")
	dropped, err := b.DropSharesOf(ctx, "ALICE@corp", "admin", "offboarded: left")
	if err != nil {
		t.Fatal(err)
	}
	if len(dropped) != 1 || dropped[0].SecretID != mine.ID || dropped[0].Identity != "bob@corp" {
		t.Fatalf("dropped %+v, want alice's one share", dropped)
	}
	if sec, _ := b.store.GetSecret(mine.ID); len(sec.SharedWith) != 0 {
		t.Fatalf("alice's secret is still shared with %v", sec.SharedWith)
	}
	if sec, _ := b.store.GetSecret(theirs.ID); len(sec.SharedWith) != 1 {
		t.Fatal("carol's share went with alice's offboarding")
	}
	if rows := audit.byAction(ActionUnshare); len(rows) != 1 || rows[0].Reason != "offboarded: left" {
		t.Fatalf("unshare rows = %+v", rows)
	}
}
