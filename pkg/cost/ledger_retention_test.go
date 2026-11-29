package cost

// Retention and the JSONL mirror (Task 20524).

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

// The janitor prunes the oldest cost rows from the table; the JSONL mirror
// keeps them. Reading the ledger must not add them back as new rows — which
// the hub would then book as new spend, to the payer's quota and to the usage
// ledger — while an entry the table never had is still migrated.
func TestReadLedgerDoesNotBringBackPrunedRows(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".cloop"), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := statedb.Open(filepath.Join(dir, stateDBFile))
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	base := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		if err := AppendLedger(dir, LedgerEntry{Timestamp: base.Add(time.Duration(i) * time.Hour), TaskID: i + 1,
			InputTokens: 100, EstimatedUSD: 0.1}); err != nil {
			t.Fatal(err)
		}
	}
	db, err = statedb.Open(filepath.Join(dir, stateDBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.PruneCosts(statedb.RowRetention{MaxRows: 2}, time.Now(), false); err != nil {
		t.Fatal(err)
	}
	maxBefore, _ := db.MaxCostRowID()
	entries, err := ReadLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("ReadLedger returned %d entries after retention kept 2: pruned rows came back", len(entries))
	}
	if maxAfter, _ := db.MaxCostRowID(); maxAfter != maxBefore {
		t.Fatalf("reading the ledger added rows %d..%d", maxBefore+1, maxAfter)
	}
	// An entry only the JSONL has, newer than what the table holds, is
	// still migrated.
	f, err := os.OpenFile(filepath.Join(dir, ledgerFile), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"timestamp":"2026-11-01T20:00:00Z","task_id":9,"input_tokens":5,"estimated_usd":0.01}` + "\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if entries, _ = ReadLedger(dir); len(entries) != 3 {
		t.Fatalf("ReadLedger returned %d entries, want the JSONL-only one migrated too", len(entries))
	}
}
