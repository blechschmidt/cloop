package statedb

// The storage half of sharing a personal secret (Task 20533, migration 0105).

import (
	"errors"
	"strings"
	"testing"
)

func TestSecretSharesMigrationIsAdditive(t *testing.T) {
	m := embeddedMigration(t, 105)
	if got := classifyMigration(m.SQL); got != CompatAdditive {
		t.Fatalf("0105 classifies as %q, want additive: every older build on the host — the stable UI "+
			"sharing this control plane among them — must keep opening the database", got)
	}
	for table := range rewrittenTables {
		if strings.Contains(m.SQL, table) {
			t.Fatalf("0105 touches %s, a table older builds rewrite", table)
		}
	}
}

func putShareSecret(t *testing.T, db *DB, id, owner string) {
	t.Helper()
	if err := db.PutBrokerSecret(BrokerSecretRow{
		ID: id, Kind: "env", Name: id + "-name", Payload: []byte("ct"), Owner: owner,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestBrokerSecretSharesRoundTrip(t *testing.T) {
	db := openFresh(t)
	putShareSecret(t, db, "sec_a", "alice@example.com")
	putShareSecret(t, db, "sec_b", "alice@example.com")

	first := BrokerSecretShareRow{SecretID: "sec_a", Identity: "bob@example.com", SharedBy: "alice@example.com",
		SharedAt: "2026-11-29T10:00:00Z"}
	added, err := db.PutBrokerSecretShare(first)
	if err != nil || !added {
		t.Fatalf("first share: added=%v err=%v", added, err)
	}
	// Sharing again keeps the first record, time included.
	again := first
	again.SharedAt, again.SharedBy = "2026-11-29T11:00:00Z", "someone-else"
	if added, err := db.PutBrokerSecretShare(again); err != nil || added {
		t.Fatalf("repeated share: added=%v err=%v, want false, nil", added, err)
	}
	if _, err := db.PutBrokerSecretShare(BrokerSecretShareRow{SecretID: "sec_b", Identity: "bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PutBrokerSecretShare(BrokerSecretShareRow{SecretID: "sec_a", Identity: "carol@example.com"}); err != nil {
		t.Fatal(err)
	}

	got, err := db.ListBrokerSecretShares("sec_a")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != first || got[1].Identity != "carol@example.com" {
		t.Fatalf("shares of sec_a = %+v, want bob's first record then carol's", got)
	}
	all, err := db.ListBrokerSecretShares("")
	if err != nil || len(all) != 3 {
		t.Fatalf("all shares = %+v (%v), want 3", all, err)
	}
	withBob, err := db.ListBrokerSecretSharesWith("bob@example.com")
	if err != nil || len(withBob) != 2 || withBob[0].SecretID != "sec_a" || withBob[1].SecretID != "sec_b" {
		t.Fatalf("shares with bob = %+v (%v)", withBob, err)
	}

	removed, err := db.DeleteBrokerSecretShare("sec_a", "bob@example.com")
	if err != nil || !removed {
		t.Fatalf("remove: removed=%v err=%v", removed, err)
	}
	if removed, err := db.DeleteBrokerSecretShare("sec_a", "bob@example.com"); err != nil || removed {
		t.Fatalf("remove again: removed=%v err=%v, want false, nil", removed, err)
	}
}

// TestAShareNeedsItsSecret: a share is written only while its secret exists, in
// the same statement, so one racing the secret's deletion cannot outlive it.
func TestAShareNeedsItsSecret(t *testing.T) {
	db := openFresh(t)
	_, err := db.PutBrokerSecretShare(BrokerSecretShareRow{SecretID: "sec_gone", Identity: "bob@example.com"})
	if !errors.Is(err, ErrBrokerSecretNotFound) {
		t.Fatalf("share of a missing secret: %v, want ErrBrokerSecretNotFound", err)
	}
	if rows, _ := db.ListBrokerSecretShares(""); len(rows) != 0 {
		t.Fatalf("a share of a missing secret was written: %+v", rows)
	}
}

// TestDeletingASecretRemovesItsShares, in the transaction that deletes it.
func TestDeletingASecretRemovesItsShares(t *testing.T) {
	db := openFresh(t)
	putShareSecret(t, db, "sec_a", "alice@example.com")
	putShareSecret(t, db, "sec_b", "alice@example.com")
	for _, id := range []string{"sec_a", "sec_b"} {
		if _, err := db.PutBrokerSecretShare(BrokerSecretShareRow{SecretID: id, Identity: "bob@example.com"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.DeleteBrokerSecretTombstoned("sec_a", BrokerSecretTombstoneRow{Name: "sec_a-name", Kind: "env"}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteBrokerSecret("sec_b"); err != nil {
		t.Fatal(err)
	}
	if rows, err := db.ListBrokerSecretShares(""); err != nil || len(rows) != 0 {
		t.Fatalf("shares outlived their secrets: %+v (%v)", rows, err)
	}
}

// TestAGrantsDelegateIsWrittenOnceAndKept: who made a grant is set when it is
// inserted, and a later write of the same grant — a revocation stamp, a
// supersession — cannot change it.
func TestAGrantsDelegateIsWrittenOnceAndKept(t *testing.T) {
	db := openFresh(t)
	putShareSecret(t, db, "sec_a", "alice@example.com")
	row := BrokerGrantRow{
		ID: "grant_1", SecretID: "sec_a", SubjectType: "project", SubjectValue: "/srv/p",
		CreatedAt: "2026-11-29T10:00:00Z", Owner: "alice@example.com", Delegate: "bob@example.com",
	}
	if err := db.PutBrokerGrant(row); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetBrokerGrant("grant_1")
	if err != nil || got.Delegate != "bob@example.com" {
		t.Fatalf("delegate = %q (%v), want bob@example.com", got.Delegate, err)
	}
	row.Delegate = ""
	row.Scope = "edited"
	if err := db.PutBrokerGrant(row); err != nil {
		t.Fatal(err)
	}
	list, err := db.ListBrokerGrants()
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %+v (%v)", list, err)
	}
	if list[0].Delegate != "bob@example.com" || list[0].Scope != "edited" {
		t.Fatalf("after a second write: delegate %q scope %q, want the delegate kept and the edit applied",
			list[0].Delegate, list[0].Scope)
	}
}
