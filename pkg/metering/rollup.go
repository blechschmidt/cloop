package metering

// rollup.go: the hourly and daily rollups, and how long raw events are kept.
//
// The cluster leader folds new events into the rollups (RollUp): each event is
// added to its hour's and its day's sums once, in the transaction that moves
// the rollups' position past it. Because the sums are added to rather than
// recomputed, a rollup still holds every event retention has since deleted, and
// an event recorded late — a run's last slice, a device's cost rows merged at
// its end — lands in the bucket of when it happened.
//
// The janitor applies retention (Prune): raw events older than the raw window
// go, but only those folded already; hourly rollups older than the hourly
// window go, the daily ones keeping their sums; runtime meters closed longer
// ago than the raw window go too.

import (
	"errors"
	"fmt"
	"time"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

// rollupBatch is how many events one rollup transaction folds.
const rollupBatch = 5000

// rollupMaxBatches bounds one RollUp call, so a backlog is worked through over
// several passes rather than in one long one.
const rollupMaxBatches = 40

// RollUp folds every event not rolled up yet into the hourly and daily
// rollups, batch by batch, and returns how many it folded. Only the cluster
// leader calls it; a second process doing so at the same moment folds nothing
// twice — each batch moves the position it read, or fails.
func (l *Ledger) RollUp() (int, error) {
	if l == nil || l.db == nil {
		return 0, errors.New("metering: no ledger to roll up")
	}
	total := 0
	for i := 0; i < rollupMaxBatches; i++ {
		n, err := l.db.RollUpUsage(rollupBatch, l.now(), l.by)
		total += n
		if err != nil {
			return total, fmt.Errorf("metering: roll up usage: %w", err)
		}
		if n < rollupBatch {
			return total, nil
		}
	}
	return total, nil
}

// Retention says how long the ledger keeps what.
type Retention struct {
	// RawMaxAge is how long raw events, and closed runtime meters, are kept;
	// zero or less keeps them.
	RawMaxAge time.Duration
	// HourlyMaxAge is how long hourly rollups are kept; zero or less keeps
	// them. The daily rollups are kept for good: they are the record.
	HourlyMaxAge time.Duration
}

// Defaults for Retention.
const (
	DefaultRawMaxAge    = 90 * 24 * time.Hour
	DefaultHourlyMaxAge = 400 * 24 * time.Hour
)

// PruneResult says what one retention pass deleted, or would have.
type PruneResult struct {
	Events, Hourly, Meters int
	// Nodes are dedicated nodes' records (Task 20525), kept as long as the
	// hourly rollups: they are what a cloud bill is attributed by.
	Nodes int
	// CloudCost is rows of the cloud cost record (Task 20526): estimates,
	// billed lines, postings, synced days and nodes' estimate cursors.
	CloudCost int
}

// Rows is every row the pass deleted.
func (r PruneResult) Rows() int { return r.Events + r.Hourly + r.Meters + r.Nodes + r.CloudCost }

// CloudCostMinKeep is the shortest time the cloud cost record is kept, however
// short the raw window: longer than any day a sync or an estimate asks about
// again (pkg/cloudcost's MaxBackfillDays and its estimate horizon), because the
// record is what makes each of those steps happen once — a day whose record
// was gone would be posted, or its estimates replaced, a second time.
const CloudCostMinKeep = 70 * 24 * time.Hour

// Prune applies r to db at now. It deletes only events the cluster leader has
// folded into the rollups already: an event not folded yet is never deleted,
// whatever its age. It folds nothing itself — that is the leader's alone.
func Prune(db *statedb.DB, r Retention, now time.Time, dryRun bool) (PruneResult, error) {
	var res PruneResult
	if db == nil {
		return res, errors.New("metering: no ledger to prune")
	}
	var errs []error
	if r.RawMaxAge > 0 {
		n, err := db.PruneUsageEvents(now.Add(-r.RawMaxAge), dryRun)
		res.Events = n
		if err != nil {
			errs = append(errs, err)
		}
		n, err = db.PruneUsageMeters(now.Add(-r.RawMaxAge), dryRun)
		res.Meters = n
		if err != nil {
			errs = append(errs, err)
		}
		// The cloud cost record goes with the raw events, but never inside
		// the days a sync may still ask about.
		keep := r.RawMaxAge
		if keep < CloudCostMinKeep {
			keep = CloudCostMinKeep
		}
		n, err = db.PruneCloudCost(now.Add(-keep), dryRun)
		res.CloudCost = n
		if err != nil {
			errs = append(errs, err)
		}
	}
	if r.HourlyMaxAge > 0 {
		n, err := db.PruneUsageHourlyRollups(now.Add(-r.HourlyMaxAge), dryRun)
		res.Hourly = n
		if err != nil {
			errs = append(errs, err)
		}
		// A node's record outlives its node by as long as the hourly
		// rollups do; a live node's is never deleted.
		n, err = db.PruneNodeLifecycle(now.Add(-r.HourlyMaxAge), dryRun)
		res.Nodes = n
		if err != nil {
			errs = append(errs, err)
		}
	}
	return res, errors.Join(errs...)
}
