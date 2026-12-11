package statedb

// The storage half of proxy-only credential bindings (Task 20537, migration
// 0115).

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestInjectionBindingsMigrationIsAdditive(t *testing.T) {
	m := embeddedMigration(t, 115)
	if got := classifyMigration(m.SQL); got != CompatAdditive {
		t.Fatalf("0115 classifies as %q, want additive: every older build on the host — the stable UI "+
			"sharing this control plane among them — must keep opening the database", got)
	}
	if got := migrationVerdict(m); got != CompatAdditive {
		t.Fatalf("0115 is recorded %q, want additive", got)
	}
	for table := range rewrittenTables {
		if strings.Contains(m.SQL, table) {
			t.Fatalf("0115 touches %s, a table older builds rewrite", table)
		}
	}
}

func TestInjectionBindingsRoundTrip(t *testing.T) {
	db := openFresh(t)
	putShareSecret(t, db, "sec_a", "")
	putShareSecret(t, db, "sec_b", "alice@example.com")

	row := InjectionBindingRow{ID: "ibd_1", SecretID: "sec_a", ProjectID: "/srv/app",
		Destinations: `[{"scheme":"https","host":"api.example.com","port":443}]`,
		CreatedAt:    "2026-12-11T10:00:00Z", CreatedBy: "maintainer@example.com"}
	if err := db.PutInjectionBinding(row, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.PutInjectionBinding(row, nil); err == nil {
		t.Fatal("a second insert of the same id was accepted; a binding is never rewritten")
	}
	if err := db.PutInjectionBinding(InjectionBindingRow{ID: "ibd_2", SecretID: "sec_gone", ProjectID: "/srv/app"}, nil); !errors.Is(err, ErrBrokerSecretNotFound) {
		t.Fatalf("binding a missing secret: %v, want ErrBrokerSecretNotFound", err)
	}
	if err := db.PutInjectionBinding(InjectionBindingRow{ID: "ibd_3", SecretID: "sec_b", ProjectID: "/srv/other",
		Owner: "alice@example.com", CreatedAt: "2026-12-11T11:00:00Z"}, nil); err != nil {
		t.Fatal(err)
	}

	got, err := db.GetInjectionBinding("ibd_1")
	if err != nil || got.ProjectID != "/srv/app" || got.Destinations != row.Destinations || got.UnboundAt != "" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	if _, err := db.GetInjectionBinding("ibd_nope"); !errors.Is(err, ErrInjectionBindingNotFound) {
		t.Fatalf("get missing: %v", err)
	}
	all, err := db.ListInjectionBindings()
	if err != nil || len(all) != 2 || all[0].ID != "ibd_1" || all[1].Owner != "alice@example.com" {
		t.Fatalf("list = %+v, %v", all, err)
	}
	// A destination list left empty is stored as an empty array, not ''.
	if all[1].Destinations != "[]" {
		t.Errorf("empty destinations stored as %q", all[1].Destinations)
	}

	at := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	ended, err := db.UnbindInjectionBinding("ibd_1", at, "alice", "", "rotating")
	if err != nil || !ended {
		t.Fatalf("unbind: %v, %v", ended, err)
	}
	again, err := db.UnbindInjectionBinding("ibd_1", at.Add(time.Hour), "bob", "secret_deleted", "later")
	if err != nil || again {
		t.Fatalf("second unbind: %v, %v; want false, nil", again, err)
	}
	got, _ = db.GetInjectionBinding("ibd_1")
	if got.UnboundBy != "alice" || got.UnboundReason != "rotating" || !strings.HasPrefix(got.UnboundAt, "2026-12-11T12:00:00") {
		t.Errorf("the first end was not kept: %+v", got)
	}
	if _, err := db.UnbindInjectionBinding("ibd_nope", at, "x", "", ""); !errors.Is(err, ErrInjectionBindingNotFound) {
		t.Errorf("unbind missing: %v", err)
	}
}

// TestDeletingASecretEndsItsInjectionBindings is the backstop in the delete's
// own transaction: whatever the broker did first, no binding stands over a
// secret that is gone, and the ended rows stay as the record.
func TestDeletingASecretEndsItsInjectionBindings(t *testing.T) {
	db := openFresh(t)
	putShareSecret(t, db, "sec_a", "")
	putShareSecret(t, db, "sec_keep", "")
	for i, id := range []string{"ibd_a1", "ibd_a2"} {
		if err := db.PutInjectionBinding(InjectionBindingRow{ID: id, SecretID: "sec_a",
			ProjectID: []string{"/srv/one", "/srv/two"}[i]}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.PutInjectionBinding(InjectionBindingRow{ID: "ibd_keep", SecretID: "sec_keep", ProjectID: "/srv/one"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteBrokerSecretTombstoned("sec_a", BrokerSecretTombstoneRow{
		Name: "a", Kind: "egress_credential", DeletedAt: "2026-12-11T13:00:00Z", DeletedBy: "admin",
	}); err != nil {
		t.Fatal(err)
	}
	all, err := db.ListInjectionBindings()
	if err != nil || len(all) != 3 {
		t.Fatalf("list = %d rows, %v; ended rows stay", len(all), err)
	}
	for _, r := range all {
		switch r.ID {
		case "ibd_keep":
			if r.UnboundAt != "" {
				t.Errorf("another secret's binding ended: %+v", r)
			}
		default:
			if r.UnboundAt != "2026-12-11T13:00:00Z" || r.UnboundBy != "admin" || r.UnboundCause != "secret_deleted" {
				t.Errorf("binding %s after its secret's deletion: %+v", r.ID, r)
			}
		}
	}
}

// TestPutInjectionBindingChecksInItsOwnTransaction: the check sees the
// project's standing bindings — not another project's, not ended ones — and
// refusing writes nothing.
func TestPutInjectionBindingChecksInItsOwnTransaction(t *testing.T) {
	db := openFresh(t)
	putShareSecret(t, db, "sec_a", "")
	for _, r := range []InjectionBindingRow{
		{ID: "ibd_1", SecretID: "sec_a", ProjectID: "/srv/app"},
		{ID: "ibd_2", SecretID: "sec_a", ProjectID: "/srv/app"},
		{ID: "ibd_3", SecretID: "sec_a", ProjectID: "/srv/other"},
	} {
		if err := db.PutInjectionBinding(r, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.UnbindInjectionBinding("ibd_2", time.Now(), "t", "", ""); err != nil {
		t.Fatal(err)
	}
	var seen []string
	refuse := errors.New("conflict")
	err := db.PutInjectionBinding(InjectionBindingRow{ID: "ibd_4", SecretID: "sec_a", ProjectID: "/srv/app"},
		func(standing []InjectionBindingRow) error {
			for _, r := range standing {
				seen = append(seen, r.ID)
			}
			return refuse
		})
	if !errors.Is(err, refuse) {
		t.Fatalf("err = %v, want the check's own error", err)
	}
	if len(seen) != 1 || seen[0] != "ibd_1" {
		t.Errorf("the check saw %v, want the project's standing binding alone", seen)
	}
	if _, err := db.GetInjectionBinding("ibd_4"); !errors.Is(err, ErrInjectionBindingNotFound) {
		t.Errorf("a refused binding was written: %v", err)
	}
	standing, err := db.ListStandingInjectionBindings("/srv/app")
	if err != nil || len(standing) != 1 || standing[0].ID != "ibd_1" {
		t.Errorf("standing = %+v, %v", standing, err)
	}
}
