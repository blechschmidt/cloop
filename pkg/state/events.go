// Event journal helpers (Task 20118).
//
// Wraps statedb.RecordEvent / ListEvents in a workdir-resolving API so callers
// don't need to manage statedb handles directly. RecordEvent is best-effort:
// failures are logged to stderr but never returned, matching the orchestrator's
// invariant that observability code paths must not fail user work.

package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

// EventRow is re-exported for callers that don't want to import statedb
// directly (the orchestrator uses pkg/state already).
type EventRow = statedb.EventRow

// EventType is re-exported for the same reason.
type EventType = statedb.EventType

// NoStep is the EventRow.Step value for events not bound to any step.
// Steps are 0-based, so 0 is a real step number — callers must set Step to
// NoStep explicitly when an event has no associated step.
const NoStep = statedb.NoStep

// Re-exported event-type constants. Keep this list in sync with
// pkg/statedb/events.go.
const (
	EventSessionStarted    = statedb.EventSessionStarted
	EventSessionPaused     = statedb.EventSessionPaused
	EventSessionFailed     = statedb.EventSessionFailed
	EventPlanComplete      = statedb.EventPlanComplete
	EventTaskStarted       = statedb.EventTaskStarted
	EventTaskDone          = statedb.EventTaskDone
	EventTaskFailed        = statedb.EventTaskFailed
	EventTaskSkipped       = statedb.EventTaskSkipped
	EventTaskHeal          = statedb.EventTaskHeal
	EventTaskKilled        = statedb.EventTaskKilled
	EventTaskAdded         = statedb.EventTaskAdded
	EventTaskAddedExternal = statedb.EventTaskAddedExternal
	EventTaskDeleted       = statedb.EventTaskDeleted
	EventTaskStatusChange  = statedb.EventTaskStatusChange
	EventTaskBackground    = statedb.EventTaskBackground
	EventTaskReview        = statedb.EventTaskReview
	EventTaskAborted       = statedb.EventTaskAborted
	EventTaskInterrupted   = statedb.EventTaskInterrupted
	EventEvolveRoundStart  = statedb.EventEvolveRoundStart
	EventEvolveDiscovered  = statedb.EventEvolveDiscovered
	EventEvolveNoOp        = statedb.EventEvolveNoOp
	EventResourceCeiling   = statedb.EventResourceCeiling
	EventProjectSeed       = statedb.EventProjectSeed
	EventProjectResult     = statedb.EventProjectResult
	EventFeatureCreated    = statedb.EventFeatureCreated
	EventFeatureRemoved    = statedb.EventFeatureRemoved
	EventFeaturePR         = statedb.EventFeaturePR
	EventWriteBack         = statedb.EventWriteBack
	EventFirewall          = statedb.EventFirewall
	EventCredentialRefresh = statedb.EventCredentialRefresh
	EventCredentialRefused = statedb.EventCredentialRefused
	EventEgress            = statedb.EventEgress
	EventFailover          = statedb.EventFailover
	EventDiskLimit         = statedb.EventDiskLimit
	EventTaskAttachments   = statedb.EventTaskAttachments
	EventModelRelay        = statedb.EventModelRelay
	EventKnowledge         = statedb.EventKnowledge
	EventRunReexecuted     = statedb.EventRunReexecuted
	EventRunAdoption       = statedb.EventRunAdoption
	EventGitPushRefused    = statedb.EventGitPushRefused
	EventNetworkBlocked    = statedb.EventNetworkBlocked
	EventIsolationEvidence = statedb.EventIsolationEvidence
	EventImageProvenance   = statedb.EventImageProvenance
	EventLeaseTakeover     = statedb.EventLeaseTakeover
	// Task 20461.
	EventTaskRequirements      = statedb.EventTaskRequirements
	EventRequirementRegression = statedb.EventRequirementRegression
	// Task 20477.
	EventReviewGate = statedb.EventReviewGate
	// Task 20527.
	EventCustomerBudget = statedb.EventCustomerBudget
)

// LogEvent appends one row to the project's event journal. Best-effort: any
// persistence error is reported to stderr and otherwise swallowed so that
// observability never blocks the orchestrator's work.
//
// Pass workDir as the project root (or a session dir); it is resolved through
// the same effectiveDBPath the rest of the package uses. The Timestamp field
// of row will be set to time.Now() if zero. Events without an associated step
// must set row.Step to NoStep — steps are 0-based, so 0 is a real step number.
func LogEvent(workDir string, row EventRow) {
	if workDir == "" {
		return
	}
	dir := ActiveDir(workDir)
	dbPath := effectiveDBPath(dir)
	// Don't auto-create the .cloop dir from observability code — if no project
	// exists, just drop the event.
	if _, err := os.Stat(filepath.Dir(dbPath)); err != nil {
		return
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[events] open %s: %v\n", dbPath, err)
		return
	}
	defer db.Close()
	if row.Timestamp.IsZero() {
		row.Timestamp = time.Now()
	}
	if err := db.RecordEvent(row); err != nil {
		fmt.Fprintf(os.Stderr, "[events] record %s: %v\n", row.Type, err)
	}
}

// LogEventDetails serialises v as the row's Details JSON before recording. v
// may be nil (no details). Marshal failures fall back to recording without
// details rather than dropping the event entirely.
func LogEventDetails(workDir string, row EventRow, v any) {
	if v != nil {
		if b, err := json.Marshal(v); err == nil {
			row.Details = string(b)
		}
	}
	LogEvent(workDir, row)
}

// ListEvents returns up to limit events starting at offset, latest-first,
// along with the total event count. Returns (nil, 0, nil) for projects that
// don't have a state.db yet.
func ListEvents(workDir string, offset, limit int) ([]EventRow, int, error) {
	if workDir == "" {
		return nil, 0, nil
	}
	dir := ActiveDir(workDir)
	dbPath := effectiveDBPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, 0, nil
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, 0, err
	}
	defer db.Close()
	return db.ListEvents(offset, limit)
}

// ListEventsOfType returns the newest limit events of one type, latest first.
// Returns nil for a project that has no state.db yet.
func ListEventsOfType(workDir string, t EventType, limit int) ([]EventRow, error) {
	if workDir == "" {
		return nil, nil
	}
	dbPath := effectiveDBPath(ActiveDir(workDir))
	if _, err := os.Stat(dbPath); err != nil {
		return nil, nil
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return db.ListEventsOfType(t, limit)
}

// EventHistory reads one page of the project's journal — its steps and events
// as one feed, newest first — through a single database handle (Task 20384).
// It never loads the project: a page reads the rows it shows and no others.
// A project with no state database is statedb.ErrProjectNotFound.
func EventHistory(workDir string, q statedb.HistoryQuery) (statedb.HistoryPage, error) {
	var page statedb.HistoryPage
	err := withJournal(workDir, func(db *statedb.DB) (err error) {
		page, err = db.History(q)
		return err
	})
	return page, err
}

// EventHistoryTop returns the newest step and event in the project's journal.
func EventHistoryTop(workDir string) (statedb.HistoryCursor, error) {
	var top statedb.HistoryCursor
	err := withJournal(workDir, func(db *statedb.DB) (err error) {
		top, err = db.HistoryTop()
		return err
	})
	return top, err
}

// EventHistoryRow returns one journal row whole — step n when isStep, else
// event n — or ok=false when there is no such row.
func EventHistoryRow(workDir string, isStep bool, n int64) (row statedb.HistoryRow, ok bool, err error) {
	err = withJournal(workDir, func(db *statedb.DB) error {
		if isStep {
			st, err := db.HistoryStep(n)
			row.Step, ok = st, st != nil
			return err
		}
		ev, err := db.HistoryEvent(n)
		row.Event, ok = ev, ev != nil
		return err
	})
	return row, ok, err
}

// withJournal opens the project's state database once for fn. Unlike Load it
// neither migrates a legacy state.json nor creates a database that is not
// there: a read of the journal has no business doing either.
func withJournal(workDir string, fn func(*statedb.DB) error) error {
	if workDir == "" {
		return statedb.ErrProjectNotFound
	}
	dbPath := effectiveDBPath(ActiveDir(workDir))
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return statedb.UserErrorf(statedb.ErrProjectNotFound, "no cloop project found")
		}
		return err
	}
	db, err := statedb.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	return fn(db)
}
