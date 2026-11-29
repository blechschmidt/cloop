package metering

// storage.go: what an executor pool's runner volumes hold, by the hour.
//
// A pool whose controller gives its runners persistent volumes keeps that
// storage provisioned whether or not a runner is using it, and the hub learns
// its size from the controller's health reports (executor_pool_controller_status
// .storage_json, the volumes' total capacity). Each complete hour is recorded
// once per pool as the capacity the controller reported closest after it,
// charged to the pool's customer, or to the provider for a pool no customer
// owns: the volumes of a shared pool hold several customers' projects, and the
// hub knows only their total.
//
// An hour is recorded only when a report falls within StorageReportGrace of its
// end: the reports are the only record of a pool's storage, and the hub keeps
// the latest one alone. A pool whose controller stopped reporting records
// nothing for the hours nobody reported on, rather than repeating an old
// figure — and a report older than StorageReportMaxAge records nothing at all,
// so the hours it stood for are never written a second time once retention has
// deleted their events.

import (
	"errors"
	"fmt"
	"time"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

// StorageReportGrace is how long after an hour ends a controller's report
// still stands for it.
const StorageReportGrace = 30 * time.Minute

// StorageReportMaxAge is how old a report may be and still be recorded from:
// long enough to outlast a leader's restart, far shorter than the shortest
// retention of raw events (a day), so no hour is recorded again after its
// event is gone.
const StorageReportMaxAge = 6 * time.Hour

// PoolStorageEvent returns the event for one pool's provisioned capacity over
// the hour starting at hour.
func PoolStorageEvent(poolID, customerID string, hour time.Time, capacityBytes int64, price float64) Event {
	hour = floorTo(hour, time.Hour)
	return Event{
		ID:         EventID(SourcePoolStorage, poolID, KindStorageGBHours, micros(hour)),
		CustomerID: customerID, ExecutorID: "pool:" + poolID, Kind: KindStorageGBHours,
		Quantity: float64(capacityBytes) / GiB, UnitPrice: clampPrice(price), Source: SourcePoolStorage,
		OccurredAt: hour,
	}
}

// RecordPoolStorage records, for every pool whose controller reported its
// volumes' capacity within StorageReportMaxAge, the hours that report stands
// for: the one it was made in, once that is over, and the one before when it
// came within StorageReportGrace of its end. Hours recorded before are not
// written again; a store error is returned, and the next pass writes them.
func (l *Ledger) RecordPoolStorage(prices Prices) (Result, error) {
	if l == nil || l.db == nil {
		return Result{}, errors.New("metering: no ledger to record storage in")
	}
	reports, err := l.db.UsagePoolStorageReports()
	if err != nil {
		return Result{}, fmt.Errorf("metering: read pool storage: %w", err)
	}
	now := l.now().UTC()
	var events []Event
	for _, r := range reports {
		events = append(events, storageHours(r, now, prices)...)
	}
	if len(events) == 0 {
		return Result{}, nil
	}
	return l.TryRecord(events...)
}

// storageHours returns the events r stands for at now.
func storageHours(r statedb.UsagePoolStorage, now time.Time, prices Prices) []Event {
	if r.BytesCapacity <= 0 || r.ReportedAt.IsZero() || now.Sub(r.ReportedAt) > StorageReportMaxAge {
		return nil
	}
	var out []Event
	// The hour the report was made in is over only once now has passed it;
	// the hour before stands on it when the report came within the grace of
	// its end.
	for _, hour := range []time.Time{floorTo(r.ReportedAt, time.Hour).Add(-time.Hour), floorTo(r.ReportedAt, time.Hour)} {
		end := hour.Add(time.Hour)
		if end.After(now) {
			continue
		}
		if r.ReportedAt.Before(hour) || r.ReportedAt.Sub(end) > StorageReportGrace {
			continue
		}
		out = append(out, PoolStorageEvent(r.PoolID, r.CustomerID, hour, r.BytesCapacity, prices.StorageGBHour()))
	}
	return out
}
