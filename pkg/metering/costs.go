package metering

// costs.go: model spend from a run's outcome — the cost rows its project's
// ledger gains.
//
// A run reports its spend by writing one row per task into the cost ledger of
// the project it worked in: on the hub's own host directly, and for a run on
// an executor that works in a copy of the project, by the hub merging the rows
// its result carried back. Either way the rows the hub reads are in the hub's
// copy of the project. The amounts are the run's own claim — the model relay
// exists to measure them instead, and the rows of a run the relay served are
// moved past here for that reason, as the hub recorded at its dispatch — but
// who they are billed to is not: a row is attributed to the run and the
// customer the hub recorded for the project when it dispatched, never to
// anything the row says.
//
// The hub reads a project's ledger from a cursor (statedb.UsageCostCursor),
// and books each batch of rows in the transaction that moves the cursor past
// them. Each row's events also carry an id derived from the row, so a second
// booking of a row, however it came about, would write nothing.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// costBatch bounds one booking transaction.
const costBatch = 500

// CostCursor attributes a project directory's new cost rows to a run.
type CostCursor struct {
	// Dir is the directory whose ledger is read: a project's, or a feature's
	// inside it.
	Dir        string
	RunID      string
	CustomerID string
	// Project is the hub path the usage is recorded under: Dir's project.
	Project    string
	ExecutorID string
	// MirrorLedger: the hub writes the run's rows into its own cost ledger
	// in ~/.config/cloop, which the run's process does not reach.
	MirrorLedger bool
	// HubCaps: the hub holds the run to the host-wide daily caps, which its
	// process cannot read.
	HubCaps bool
	// Relayed: the model relay recorded the run's spend from the API's own
	// counts, so its rows are moved past rather than booked.
	Relayed bool
	// Payer is the identity the hub resolved for the run.
	Payer string
}

// AttributeCosts names the run c describes as the one Dir's new cost rows
// belong to. A directory the hub has no cursor for gets one at startAt — the
// end of its ledger now — so nothing written before the run is booked to it.
func (l *Ledger) AttributeCosts(c CostCursor, startAt int64) error {
	if l == nil || l.db == nil {
		return errors.New("metering: no ledger to attribute costs in")
	}
	return l.db.AttributeUsageCostCursor(statedb.UsageCostCursor{
		ProjectPath: c.Dir, RunID: c.RunID, CustomerID: Bucket(c.CustomerID), Project: c.Project,
		ExecutorID: c.ExecutorID, MirrorLedger: c.MirrorLedger, HubCaps: c.HubCaps, Relayed: c.Relayed, Payer: c.Payer,
	}, startAt)
}

// BookedRow is a cost row this call booked as usage, or moved past.
type BookedRow struct {
	Row statedb.CostEntry
	// Cursor is the attribution it was booked under.
	Cursor statedb.UsageCostCursor
	// Passed: the row belongs to a run the model relay served, and was moved
	// past without being recorded.
	Passed bool
}

// CostRowEvents returns the usage of one cost row of dir's ledger, attributed
// as cur says. Negative amounts — written inside a sandbox, where anything
// can be — count as nothing, row by row, so one cannot cancel the rest.
func CostRowEvents(dir string, row statedb.CostEntry, cur statedb.UsageCostCursor) []Event {
	tokens := nonNegative(int64(row.InputTokens)) + nonNegative(int64(row.OutputTokens)) +
		nonNegative(int64(row.ThinkingTokens))
	usd := row.EstimatedUSD
	if usd < 0 {
		usd = 0
	}
	at := row.Timestamp
	if at.IsZero() {
		at = time.Now()
	}
	return ModelEvents(ModelCall{
		CustomerID: cur.CustomerID, Project: cur.Project, RunID: cur.RunID, ExecutorID: cur.ExecutorID,
		Source: SourceRunOutcome,
		Key:    []string{dir, strconv.FormatInt(row.RowID, 10), micros(row.Timestamp)},
		Tokens: tokens, USD: usd, OccurredAt: at,
	})
}

func nonNegative(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

// BookCosts books the cost rows dir's ledger (pdb) gained past the cursor as
// usage, batch by batch, each in the transaction that moves the cursor. The
// rows of a run the model relay served — the cursor says so, as the hub
// recorded at the run's dispatch — are moved past and nothing is recorded: the
// relay recorded that spend from the API's own counts. It returns the rows it
// booked or moved past, each once; a directory with no cursor books nothing.
func (l *Ledger) BookCosts(pdb *statedb.DB, dir string) ([]BookedRow, error) {
	if l == nil || l.db == nil || pdb == nil {
		return nil, errors.New("metering: no ledger to book costs in")
	}
	var booked []BookedRow
	for {
		cur, ok, err := l.db.LoadUsageCostCursor(dir)
		if err != nil || !ok {
			return booked, err
		}
		rows, err := pdb.ReadCostsAfterID(cur.LastCostRow, costBatch)
		if err != nil {
			return booked, fmt.Errorf("metering: read the cost ledger of %s: %w", dir, err)
		}
		if len(rows) == 0 {
			return booked, nil
		}
		next := cur.LastCostRow
		var events []Event
		var owners []int
		for i, r := range rows {
			if r.RowID > next {
				next = r.RowID
			}
			if cur.Relayed {
				continue
			}
			for _, e := range CostRowEvents(dir, r, cur) {
				if e.Validate() != nil {
					dropped(e.Kind, hubmetrics.UsageDroppedInvalid)
					continue
				}
				events = append(events, e)
				owners = append(owners, i)
			}
		}
		now := l.now()
		recs := make([]statedb.UsageEvent, len(events))
		for i, e := range events {
			recs[i] = e.row(now, l.by)
		}
		won, inserted, err := l.db.BookUsageCostRows(dir, cur.LastCostRow, next, recs)
		if err != nil {
			// Nothing was written and the cursor did not move: the rows are
			// read again on the next booking, so nothing is dropped.
			return booked, fmt.Errorf("metering: book the cost rows of %s: %w", dir, err)
		}
		if !won {
			// Another hub process booked these rows; it reads on from where
			// it left the cursor.
			return booked, nil
		}
		var res Result
		res.add(events, inserted)
		newRow := map[int]bool{}
		for i := range events {
			if i < len(inserted) && inserted[i] {
				newRow[owners[i]] = true
			}
		}
		for i, r := range rows {
			// This call won the cursor past every row of the batch, so a
			// row moved past is this call's to report, once.
			if newRow[i] || cur.Relayed {
				booked = append(booked, BookedRow{Row: r, Cursor: cur, Passed: cur.Relayed})
			}
		}
		if len(rows) < costBatch {
			return booked, nil
		}
	}
}

// Attribution reads dir's cost cursor: the run its new rows are booked to.
func (l *Ledger) Attribution(dir string) (statedb.UsageCostCursor, bool, error) {
	if l == nil || l.db == nil {
		return statedb.UsageCostCursor{}, false, errors.New("metering: no ledger")
	}
	return l.db.LoadUsageCostCursor(strings.TrimSpace(dir))
}
