package secretstore_test

// Sharing a personal secret over the SQLite store (Task 20533): what only a
// real database shows — the shares come back with every read of the secret,
// across a process boundary; a grant made through a share keeps its maker; a
// lease keeps whom it acts for and what it withholds; and deleting the secret
// leaves no share behind.

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

func TestSharesSurviveTheProcessAndGoWithTheirSecret(t *testing.T) {
	ctx := context.Background()
	db, path := openTestDB(t)
	b := newBroker(t, db)
	if !b.KeepsShares() {
		t.Fatal("the SQLite store keeps no shares")
	}
	alice := secretbroker.Viewer{Identity: "alice@corp"}
	bob := secretbroker.Viewer{Identity: "bob@corp"}
	sec, err := b.Mint(ctx, secretbroker.MintRequest{
		Name: "alice-claude", Kind: secretbroker.KindEnv,
		Payload: []byte(`{"CLAUDE_CODE_OAUTH_TOKEN":"` + testEnvVal + `"}`), Actor: "alice@corp",
		Owner: "alice@corp", Personal: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.ShareSecret(ctx, secretbroker.ShareRequest{SecretRef: sec.ID, With: "bob@corp", Viewer: alice, Actor: "alice@corp"}); err != nil {
		t.Fatal(err)
	}
	g, err := b.Grant(ctx, secretbroker.GrantRequest{
		Viewer: bob, SecretRef: sec.ID, Subject: secretbroker.Subject{Type: secretbroker.SubjectProject, Value: "/srv/bob"},
		TTL: time.Hour, Actor: "bob@corp",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Another process: a fresh handle on the same file.
	other, err := statedb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	b2 := newBroker(t, other)
	seen, err := b2.DescribeSecretFor(sec.ID, bob)
	if err != nil {
		t.Fatalf("bob describes the secret shared with him: %v", err)
	}
	if !reflect.DeepEqual(seen.SharedWith, []string{"bob@corp"}) {
		t.Fatalf("shared with %v, want bob", seen.SharedWith)
	}
	list, err := b2.ListSecretsFor(bob)
	if err != nil || len(list) != 1 || !list[0].SharedWithIdentity("bob@corp") {
		t.Fatalf("bob's list = %+v (%v)", list, err)
	}
	got, err := b2.LookupGrant(g.ID)
	if err != nil || got.Delegate != "bob@corp" || got.Owner != "alice@corp" {
		t.Fatalf("grant read back: owner %q delegate %q (%v)", got.Owner, got.Delegate, err)
	}

	if err := b2.DeleteSecretFor(ctx, sec.ID, alice); err != nil {
		t.Fatal(err)
	}
	if rows, err := other.ListBrokerSecretShares(""); err != nil || len(rows) != 0 {
		t.Fatalf("shares outlived their secret: %+v (%v)", rows, err)
	}
}

func TestALeaseRecordKeepsWhomItActsForAndWhatItWithholds(t *testing.T) {
	ctx := context.Background()
	db, _ := openTestDB(t)
	setup := newBroker(t, db)
	for _, name := range []string{"one", "two"} {
		sec, err := setup.Mint(ctx, secretbroker.MintRequest{
			Name: name, Kind: secretbroker.KindEnv, Payload: []byte(`{"` + name + `_TOKEN":"` + testEnvVal + `"}`), Actor: "test",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := setup.Grant(ctx, secretbroker.GrantRequest{
			SecretRef: sec.ID, Subject: secretbroker.Subject{Type: secretbroker.SubjectProject, Value: "/srv/app"},
			TTL: time.Hour, Actor: "test",
		}); err != nil {
			t.Fatal(err)
		}
	}
	a := holderBroker(t, db, "hub_a")
	r := secretbroker.NewRequester(secretbroker.RecordedExecutor{ID: "dev1"},
		secretbroker.RequestScope{ProjectID: "/srv/app", ActsFor: "Bob@Corp"})
	lease, err := a.LeaseFor(ctx, r, "ui")
	if err != nil || len(lease.Materials) != 2 {
		t.Fatalf("lease: %+v, %v", lease, err)
	}
	dropped := lease.Materials[0].GrantID
	if _, err := a.DropLeaseGrant(ctx, lease.ID, dropped, "no longer shared with bob@corp"); err != nil {
		t.Fatal(err)
	}
	rec, err := holderBroker(t, db, "hub_b").LeaseRecordFor(lease.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Requester.ActsFor != "bob@corp" {
		t.Fatalf("record acts for %q, want bob@corp", rec.Requester.ActsFor)
	}
	if rec.Requester.Withhold[dropped] != "no longer shared with bob@corp" {
		t.Fatalf("record withholds %v, want the grant taken back", rec.Requester.Withhold)
	}
	if len(rec.GrantIDs) != 1 || rec.GrantIDs[0] == dropped {
		t.Fatalf("record carries %v", rec.GrantIDs)
	}
}
