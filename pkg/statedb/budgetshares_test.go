package statedb

// Shared daily budgets (Task 20535): 0114 is additive for older hubs, a share
// is one row per pair updated in place, its day counts add up and prune, and
// an offboarding removes every share naming the person either way.

import (
	"errors"
	"math"
	"regexp"
	"strings"
	"testing"
	"time"
)

func budgetSharesMigration(t *testing.T) migration {
	t.Helper()
	all, err := loadMigrations()
	if err != nil {
		t.Fatalf("loadMigrations: %v", err)
	}
	for _, m := range all {
		if m.Name == "0114_budget_shares.sql" {
			return m
		}
	}
	t.Fatal("0114_budget_shares.sql is not embedded")
	return migration{}
}

// TestBudgetSharesMigrationIsAdditive: 0114 only creates objects no older
// binary names, each guarded, so every older hub sharing the control plane
// keeps opening it.
func TestBudgetSharesMigrationIsAdditive(t *testing.T) {
	m := budgetSharesMigration(t)
	if got := classifyMigration(m.SQL); got != CompatAdditive {
		t.Fatalf("0114 classifies as %q, want %q", got, CompatAdditive)
	}
	if got := migrationVerdict(m); got != CompatAdditive {
		t.Fatalf("0114 is recorded %q, want %q", got, CompatAdditive)
	}
	guarded := regexp.MustCompile(`(?i)^CREATE\s+(TABLE|INDEX)\s+IF\s+NOT\s+EXISTS\s`)
	for _, s := range splitStatements(m.SQL) {
		if !guarded.MatchString(s) {
			t.Errorf("0114 holds a statement that is not a guarded CREATE: %q", s)
		}
	}
	_, conn := migratedDB(t)
	latest, err := LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	for name, tolerable := range map[string]func(MigrationCompat) bool{
		"a hub built before 0114":                     MigrationCompat.Tolerable,
		"a hub built before the additive-columns cut": preColumnsTolerable,
	} {
		blocking, err := versionsAheadNotTolerated(conn, m.Version-1, latest, tolerable)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, b := range blocking {
			if b.Version == m.Version {
				t.Errorf("%s refuses the database because of 0114", name)
			}
		}
	}
}

func TestBudgetShareIsOneRowUpdatedInPlace(t *testing.T) {
	db := openTestDB(t)
	var audits []string
	audit := func(prev, next *BudgetShareRow) ([]*AuditEvent, error) {
		switch {
		case prev == nil:
			audits = append(audits, "add "+next.Sharee)
		default:
			audits = append(audits, "change "+next.Sharee)
		}
		return nil, nil
	}
	first, created, err := db.PutBudgetShare(BudgetShareRow{Owner: "alice@corp.example", Sharee: "bob@corp.example",
		DailyUSDCap: 5, CreatedBy: "alice@corp.example"}, 0, audit)
	if err != nil || !created {
		t.Fatalf("first share: created=%v err=%v", created, err)
	}
	time.Sleep(2 * time.Millisecond)
	second, created, err := db.PutBudgetShare(BudgetShareRow{Owner: "alice@corp.example", Sharee: "bob@corp.example",
		DailyUSDCap: 8, DailyTokenCap: 100000, CreatedBy: "someone-else"}, 0, audit)
	if err != nil || created {
		t.Fatalf("second put: created=%v err=%v, want an update", created, err)
	}
	if second.DailyUSDCap != 8 || second.DailyTokenCap != 100000 {
		t.Errorf("caps after the update: %+v", second)
	}
	if !second.CreatedAt.Equal(first.CreatedAt) || second.CreatedBy != "alice@corp.example" {
		t.Errorf("an update rewrote who made the share and when: first %+v second %+v", first, second)
	}
	if !second.UpdatedAt.After(first.UpdatedAt) {
		t.Errorf("updated_at did not move: %v then %v", first.UpdatedAt, second.UpdatedAt)
	}
	rows, err := db.BudgetSharesOf("alice@corp.example")
	if err != nil || len(rows) != 1 {
		t.Fatalf("shares of alice: %+v err=%v", rows, err)
	}
	if strings.Join(audits, ",") != "add bob@corp.example,change bob@corp.example" {
		t.Errorf("audit calls: %v", audits)
	}
}

func TestBudgetShareRefusesWhatNoListMayHold(t *testing.T) {
	db := openTestDB(t)
	for name, row := range map[string]BudgetShareRow{
		"self":         {Owner: "a@x.example", Sharee: "a@x.example"},
		"no owner":     {Sharee: "a@x.example"},
		"negative cap": {Owner: "a@x.example", Sharee: "b@x.example", DailyUSDCap: -1},
		"NaN cap":      {Owner: "a@x.example", Sharee: "b@x.example", DailyTokenCap: math.NaN()},
		"infinite cap": {Owner: "a@x.example", Sharee: "b@x.example", DailyUSDCap: math.Inf(1)},
	} {
		if _, _, err := db.PutBudgetShare(row, 0, nil); err == nil {
			t.Errorf("%s: stored %+v", name, row)
		}
	}
	if rows, _ := db.ListBudgetShares(); len(rows) != 0 {
		t.Errorf("refused shares were stored: %+v", rows)
	}
}

func TestBudgetSharesPerOwnerAreBounded(t *testing.T) {
	db := openTestDB(t)
	for _, who := range []string{"b@x.example", "c@x.example"} {
		if _, _, err := db.PutBudgetShare(BudgetShareRow{Owner: "a@x.example", Sharee: who}, 2, nil); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := db.PutBudgetShare(BudgetShareRow{Owner: "a@x.example", Sharee: "d@x.example"}, 2, nil)
	var limit *BudgetShareLimitError
	if !errors.As(err, &limit) || limit.Max != 2 {
		t.Fatalf("a third share past a bound of 2: %v", err)
	}
	// Changing an existing share's caps is not a new share.
	if _, _, err := db.PutBudgetShare(BudgetShareRow{Owner: "a@x.example", Sharee: "c@x.example", DailyUSDCap: 3}, 2, nil); err != nil {
		t.Errorf("changing a share at the bound: %v", err)
	}
	// Another owner is not held to a's count.
	if _, _, err := db.PutBudgetShare(BudgetShareRow{Owner: "z@x.example", Sharee: "d@x.example"}, 2, nil); err != nil {
		t.Errorf("another owner's first share: %v", err)
	}
}

func TestBudgetSharesWithEverySpellingOldestFirst(t *testing.T) {
	db := openTestDB(t)
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for i, row := range []BudgetShareRow{
		{Owner: "carol@x.example", Sharee: "sub:bob-7"},
		{Owner: "alice@x.example", Sharee: "bob@x.example"},
		{Owner: "dave@x.example", Sharee: "erin@x.example"},
	} {
		row.UpdatedAt = at.Add(time.Duration(i) * time.Hour)
		if _, _, err := db.PutBudgetShare(row, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.BudgetSharesWith([]string{"bob@x.example", "sub:bob-7", "", "bob@x.example"})
	if err != nil {
		t.Fatal(err)
	}
	var owners []string
	for _, r := range rows {
		owners = append(owners, r.Owner)
	}
	if strings.Join(owners, ",") != "carol@x.example,alice@x.example" {
		t.Errorf("shares with bob, oldest first: %v", owners)
	}
	if rows, err := db.BudgetSharesWith(nil); err != nil || len(rows) != 0 {
		t.Errorf("shares with nobody: %+v err=%v", rows, err)
	}
}

func TestBudgetShareUseAddsUpPerDayAndPrunes(t *testing.T) {
	db := openTestDB(t)
	if _, err := db.AddBudgetShareUse("a@x.example", "b@x.example", "2026-12-03", 10, 1.5); err != nil {
		t.Fatal(err)
	}
	u, err := db.AddBudgetShareUse("a@x.example", "b@x.example", "2026-12-04", 100, 0.25)
	if err != nil {
		t.Fatal(err)
	}
	u, err = db.AddBudgetShareUse("a@x.example", "b@x.example", "2026-12-04", 50, -9)
	if err != nil {
		t.Fatal(err)
	}
	if u.Tokens != 150 || u.USD != 0.25 {
		t.Errorf("after two draws on one day (one reporting a negative cost): %+v", u)
	}
	if _, err := db.AddBudgetShareUse("a@x.example", "c@x.example", "2026-12-04", 7, 0.5); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddBudgetShareUse("z@x.example", "b@x.example", "2026-12-04", 1, 0.01); err != nil {
		t.Fatal(err)
	}
	byOwner, err := db.BudgetShareUsesOn("2026-12-04", "a@x.example", nil)
	if err != nil || len(byOwner) != 2 {
		t.Fatalf("a's shares used on the 4th: %+v err=%v", byOwner, err)
	}
	bySharee, err := db.BudgetShareUsesOn("2026-12-04", "", []string{"b@x.example"})
	if err != nil || len(bySharee) != 2 || bySharee[[2]string{"z@x.example", "b@x.example"}].USD != 0.01 {
		t.Fatalf("shares b used on the 4th: %+v err=%v", bySharee, err)
	}
	one, err := db.BudgetShareUseOn("a@x.example", "b@x.example", "2026-12-03")
	if err != nil || one.Tokens != 10 || one.USD != 1.5 {
		t.Errorf("the 3rd: %+v err=%v", one, err)
	}
	none, err := db.BudgetShareUseOn("a@x.example", "b@x.example", "2026-11-01")
	if err != nil || none.Tokens != 0 || none.USD != 0 {
		t.Errorf("a day with no draw: %+v err=%v", none, err)
	}
	n, err := db.PruneBudgetShareUse("2026-12-04")
	if err != nil || n != 1 {
		t.Errorf("pruned %d before the 4th (err %v), want the one row of the 3rd", n, err)
	}
	if left, _ := db.BudgetShareUseOn("a@x.example", "b@x.example", "2026-12-03"); left.Tokens != 0 {
		t.Errorf("the 3rd survived the prune: %+v", left)
	}
	if _, err := db.AddBudgetShareUse("a@x.example", "a@x.example", "2026-12-04", 1, 1); err == nil {
		t.Error("counted a draw on a share with oneself")
	}
}

func TestRemoveBudgetShare(t *testing.T) {
	db := openTestDB(t)
	if _, _, err := db.PutBudgetShare(BudgetShareRow{Owner: "a@x.example", Sharee: "b@x.example", DailyUSDCap: 2}, 0, nil); err != nil {
		t.Fatal(err)
	}
	var audited *BudgetShareRow
	removed, err := db.RemoveBudgetShare("a@x.example", "b@x.example", func(prev, next *BudgetShareRow) ([]*AuditEvent, error) {
		if next != nil {
			t.Errorf("a removal audited with a row after it: %+v", next)
		}
		audited = prev
		return nil, nil
	})
	if err != nil || removed == nil || removed.DailyUSDCap != 2 {
		t.Fatalf("removed %+v err=%v", removed, err)
	}
	if audited == nil || audited.Sharee != "b@x.example" {
		t.Errorf("audit saw %+v", audited)
	}
	again, err := db.RemoveBudgetShare("a@x.example", "b@x.example", func(*BudgetShareRow, *BudgetShareRow) ([]*AuditEvent, error) {
		t.Error("audited the removal of a share that was gone")
		return nil, nil
	})
	if err != nil || again != nil {
		t.Errorf("removing it again: %+v err=%v", again, err)
	}
}

func TestOffboardingRemovesBudgetSharesBothWays(t *testing.T) {
	db := openTestDB(t)
	for _, row := range []BudgetShareRow{
		{Owner: "bob@corp.example", Sharee: "carol@corp.example"},
		{Owner: "alice@corp.example", Sharee: "sub:bob-7"},
		{Owner: "alice@corp.example", Sharee: "carol@corp.example"},
	} {
		if _, _, err := db.PutBudgetShare(row, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	applied, err := db.OffboardIdentity(OffboardWrite{
		IdentityKey: "bob@corp.example",
		MemberKeys:  []string{"bob@corp.example", "sub:bob-7"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(applied.BudgetShares) != 2 || !applied.Severed() {
		t.Fatalf("offboarding bob removed %+v, want his share and the one naming him", applied.BudgetShares)
	}
	left, _ := db.ListBudgetShares()
	if len(left) != 1 || left[0].Owner != "alice@corp.example" || left[0].Sharee != "carol@corp.example" {
		t.Errorf("after offboarding bob the shares are %+v", left)
	}
}
