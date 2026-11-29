package metering

// meter.go: a run's runtime meter — how long it held its executor.
//
// A run is metered from the moment the hub dispatched it to the moment a hub
// process settled it. The hub process that holds the run — the one streaming
// its output — marks the meter alive every minute (KeepAlive) and records each
// slice of time once it is over: by default an hour, so a run is one event per
// hour it ran, plus the last part of an hour when it ends. Slices are aligned to
// the clock, so a slice never spans two of the hourly rollup's buckets.
//
// What makes this exact across hub processes is that the meter is one row and
// every write to it is a transaction that reads where it stands, records the
// time after that, and moves it on (statedb.AdvanceUsageMeter). So:
//
//   - two processes holding the run at once — a handover in progress — record
//     each slice once: the second finds the first's work done;
//   - a process that adopts the run after the one holding it died carries on
//     from the last slice recorded. Its first keepalive records the time in
//     between too: the run was live through it, or it would not have been
//     adopted live;
//   - a run nobody is seen holding for UnobservedAfter is closed by the
//     cluster leader at the last time a process saw it (SweepUnobserved), so a
//     run that died with its hub process is not billed for time nobody saw.
//     If a process turns out to hold it after all, its next keepalive reopens
//     the meter and records the time it missed.
//
// Each slice's event id is derived from the run and the slice's start, so even
// a write the transaction would refuse to repeat could not produce a second
// event for the same time.

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

// DefaultSlice is how much of a run's time one runtime event records.
const DefaultSlice = time.Hour

// UnobservedAfter is how long a meter may go without a hub process marking it
// alive before the cluster leader closes it: well past the time a cluster takes
// to notice a dead member and another to adopt its runs.
const UnobservedAfter = 15 * time.Minute

// SettleGrace is how far past the last time a hub process marked a run alive
// its settlement may bill: two keepalives' worth. A run settled long after
// anyone last saw it — one that ended while every hub process was down, or
// whose meter was closed as unobserved — is billed to its last sight and this
// much, whatever time its executor says it finished.
const SettleGrace = 2 * time.Minute

// ValidSlice reports whether d may slice a run's time: a whole number of
// seconds that divides an hour, so slices line up with the hourly rollups.
func ValidSlice(d time.Duration) bool {
	if d < time.Second || d > time.Hour || d%time.Second != 0 {
		return false
	}
	return time.Hour%d == 0
}

// RunMeter opens a run's runtime meter.
type RunMeter struct {
	RunID      string
	CustomerID string
	Project    string
	// ExecutorID is what the run's events name: the executor, or
	// "pool:<id>" for a pool's runner.
	ExecutorID string
	// HandleExecutor and HandleID are the workload as the hub's executors
	// know it, which is how the process holding the run finds its meter.
	HandleExecutor string
	HandleID       string
	// UnitPrice is the price of an executor-second when the run started.
	UnitPrice float64
	// Slice is how much time one event records; zero is DefaultSlice.
	Slice time.Duration
	// StartedAt is when the hub dispatched the run.
	StartedAt time.Time
}

// ErrNoMeter is returned for a run the ledger has no runtime meter for.
var ErrNoMeter = errors.New("metering: no runtime meter for the run")

// OpenRunMeter records m's runtime meter, open, unless the run has one; it
// reports whether this call opened it.
func (l *Ledger) OpenRunMeter(m RunMeter) (bool, error) {
	if l == nil || l.db == nil {
		return false, errors.New("metering: no ledger to open a runtime meter in")
	}
	slice := m.Slice
	if !ValidSlice(slice) {
		slice = DefaultSlice
	}
	if strings.TrimSpace(m.RunID) == "" || m.StartedAt.IsZero() {
		return false, errors.New("metering: a runtime meter needs a run id and a start")
	}
	start := m.StartedAt.UTC()
	return l.db.OpenUsageMeter(statedb.UsageMeter{
		RunID: m.RunID, Kind: KindExecutorSeconds, Source: SourceRunMeter, CustomerID: Bucket(m.CustomerID),
		Project: strings.TrimSpace(m.Project), ExecutorID: strings.TrimSpace(m.ExecutorID),
		HandleExecutor: strings.TrimSpace(m.HandleExecutor), HandleID: strings.TrimSpace(m.HandleID),
		UnitPrice: clampPrice(m.UnitPrice), SliceSeconds: int(slice / time.Second),
		StartedAt: start, MeteredTo: start, ObservedAt: start, ObservedBy: l.by,
	})
}

// slicePeriod is a meter's slice.
func slicePeriod(m statedb.UsageMeter) time.Duration {
	d := time.Duration(m.SliceSeconds) * time.Second
	if !ValidSlice(d) {
		return DefaultSlice
	}
	return d
}

// floorTo is t rounded down to a multiple of d since the Unix epoch.
func floorTo(t time.Time, d time.Duration) time.Time {
	us := t.UTC().UnixMicro()
	step := d.Microseconds()
	if step <= 0 {
		return t.UTC()
	}
	return time.UnixMicro(us - us%step).UTC()
}

// span is one stretch of a run's time.
type span struct{ from, to time.Time }

// spans splits [from, to) at multiples of slice.
func spans(from, to time.Time, slice time.Duration) []span {
	var out []span
	for from.Before(to) {
		next := floorTo(from, slice).Add(slice)
		if next.After(to) {
			next = to
		}
		out = append(out, span{from, next})
		from = next
	}
	return out
}

// meterEventsBy returns the events for [from, to) of m's run, recorded at now
// by the hub process by.
func meterEventsBy(m statedb.UsageMeter, from, to, now time.Time, by string) []statedb.UsageEvent {
	var out []statedb.UsageEvent
	for _, s := range spans(from, to, slicePeriod(m)) {
		secs := s.to.Sub(s.from).Seconds()
		if secs <= 0 {
			continue
		}
		e := Event{
			ID: EventID(m.Source, m.RunID, m.Kind, micros(s.from)), CustomerID: m.CustomerID, Project: m.Project,
			RunID: m.RunID, ExecutorID: m.ExecutorID, Kind: m.Kind, Quantity: secs, UnitPrice: m.UnitPrice,
			Source: m.Source, OccurredAt: s.from,
		}
		out = append(out, e.row(now, by))
	}
	return out
}

// MeterResult says what one advance of a runtime meter did.
type MeterResult struct {
	// Found is false when the run has no meter.
	Found bool
	// Meter is the meter as it stands afterwards.
	Meter statedb.UsageMeter
	// Result counts the events this call wrote.
	Result
	// Reopened: the meter had been closed as unobserved and is open again.
	Reopened bool
}

// advance runs step against runID's meter and counts what it wrote.
func (l *Ledger) advance(runID string, step func(statedb.UsageMeter, time.Time) (statedb.UsageMeterStep, bool)) (MeterResult, error) {
	if l == nil || l.db == nil {
		return MeterResult{}, errors.New("metering: no ledger to advance a runtime meter in")
	}
	now := l.now().UTC()
	var reopened bool
	var wrote []statedb.UsageEvent
	m, inserted, found, err := l.db.AdvanceUsageMeter(runID, func(cur statedb.UsageMeter) (statedb.UsageMeterStep, bool) {
		next, ok := step(cur, now)
		if ok {
			reopened = cur.State == statedb.UsageMeterClosed && next.State == statedb.UsageMeterOpen
			wrote = next.Events
		}
		return next, ok
	})
	res := MeterResult{Found: found, Meter: m, Reopened: reopened}
	if err != nil {
		// Nothing was written and the meter did not move: its next advance
		// records the same time, so nothing is dropped.
		return res, fmt.Errorf("metering: advance the runtime meter of run %s: %w", runID, err)
	}
	for i, e := range wrote {
		if i < len(inserted) {
			res.Result.add([]Event{{Kind: e.Kind, Source: e.Source}}, inserted[i:i+1])
		}
	}
	return res, nil
}

// KeepAlive marks run runID's meter as seen live at now by this hub process,
// and records every slice of its time that is over. A meter closed as
// unobserved is reopened, and the time it missed is recorded from where it
// stopped; a settled meter is left alone.
func (l *Ledger) KeepAlive(runID string) (MeterResult, error) {
	return l.advance(runID, func(cur statedb.UsageMeter, now time.Time) (statedb.UsageMeterStep, bool) {
		if cur.State == statedb.UsageMeterClosed && cur.CloseReason != statedb.UsageMeterUnobserved {
			return statedb.UsageMeterStep{}, false
		}
		next := statedb.UsageMeterStep{MeteredTo: cur.MeteredTo, ObservedAt: now, ObservedBy: l.by,
			State: statedb.UsageMeterOpen}
		if over := floorTo(now, slicePeriod(cur)); over.After(cur.MeteredTo) {
			next.Events = meterEventsBy(cur, cur.MeteredTo, over, now, l.by)
			next.MeteredTo = over
		}
		return next, true
	})
}

// KeepAliveHandle is KeepAlive for the run whose workload is handleID on
// executor handleExecutor.
func (l *Ledger) KeepAliveHandle(handleExecutor, handleID string) (MeterResult, error) {
	if l == nil || l.db == nil {
		return MeterResult{}, errors.New("metering: no ledger to keep a runtime meter alive in")
	}
	m, ok, err := l.db.UsageMeterOfHandle(handleExecutor, handleID)
	if err != nil || !ok {
		return MeterResult{}, err
	}
	return l.KeepAlive(m.RunID)
}

// Close records the rest of run runID's time up to end and closes its meter as
// settled. end is held between the time already recorded and the earlier of
// now and SettleGrace past the last time a hub process saw the run live: the
// time a workload's executor reports it finished is its own claim, and the hub
// bills neither time before what it recorded nor time nobody observed. A
// zero end is now, under the same bound. A meter already settled is left as
// it is.
func (l *Ledger) Close(runID string, end time.Time) (MeterResult, error) {
	return l.advance(runID, func(cur statedb.UsageMeter, now time.Time) (statedb.UsageMeterStep, bool) {
		if cur.State == statedb.UsageMeterClosed && cur.CloseReason == statedb.UsageMeterSettled {
			return statedb.UsageMeterStep{}, false
		}
		e := end.UTC()
		if e.IsZero() || e.After(now) {
			e = now
		}
		if !cur.ObservedAt.IsZero() {
			if bound := cur.ObservedAt.Add(SettleGrace); e.After(bound) {
				e = bound
			}
		}
		if e.Before(cur.MeteredTo) {
			e = cur.MeteredTo
		}
		return statedb.UsageMeterStep{
			Events: meterEventsBy(cur, cur.MeteredTo, e, now, l.by), MeteredTo: e, ObservedAt: now,
			ObservedBy: l.by, State: statedb.UsageMeterClosed, ClosedAt: now, CloseReason: statedb.UsageMeterSettled,
		}, true
	})
}

// CloseHandle is Close for the run whose workload is handleID on executor
// handleExecutor; found is false when no meter names it.
func (l *Ledger) CloseHandle(handleExecutor, handleID string, end time.Time) (MeterResult, error) {
	if l == nil || l.db == nil {
		return MeterResult{}, errors.New("metering: no ledger to close a runtime meter in")
	}
	m, ok, err := l.db.UsageMeterOfHandle(handleExecutor, handleID)
	if err != nil || !ok {
		return MeterResult{}, err
	}
	return l.Close(m.RunID, end)
}

// SweepUnobserved closes, as unobserved, every open meter no hub process has
// marked alive for after: at the last time one did, recording the time up to
// it. It is the cluster leader's job, and returns how many it closed.
func (l *Ledger) SweepUnobserved(after time.Duration) (int, error) {
	if l == nil || l.db == nil {
		return 0, errors.New("metering: no ledger to sweep")
	}
	if after <= 0 {
		after = UnobservedAfter
	}
	open, err := l.db.ListUsageMeters(statedb.UsageMeterOpen)
	if err != nil {
		return 0, fmt.Errorf("metering: list open runtime meters: %w", err)
	}
	closed := 0
	var errs []error
	for _, m := range open {
		if l.now().Sub(m.ObservedAt) < after {
			continue
		}
		res, err := l.advance(m.RunID, func(cur statedb.UsageMeter, now time.Time) (statedb.UsageMeterStep, bool) {
			// Read again under the lock: a keepalive may have landed since
			// the list.
			if cur.State != statedb.UsageMeterOpen || now.Sub(cur.ObservedAt) < after {
				return statedb.UsageMeterStep{}, false
			}
			end := cur.ObservedAt
			if end.Before(cur.MeteredTo) {
				end = cur.MeteredTo
			}
			return statedb.UsageMeterStep{
				Events: meterEventsBy(cur, cur.MeteredTo, end, now, l.by), MeteredTo: end,
				State: statedb.UsageMeterClosed, ClosedAt: now, CloseReason: statedb.UsageMeterUnobserved,
			}, true
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if res.Found && res.Meter.State == statedb.UsageMeterClosed && res.Meter.CloseReason == statedb.UsageMeterUnobserved {
			closed++
		}
	}
	return closed, errors.Join(errs...)
}

// HelperSpan records the time a synchronous helper workload — a dashboard
// model call, a requirements check — held its executor, as one event.
type HelperSpan struct {
	RunID, CustomerID, Project, ExecutorID string
	Start, End                             time.Time
	UnitPrice                              float64
}

// HelperEvent returns h's event, false when it spans no time.
func HelperEvent(h HelperSpan) (Event, bool) {
	if strings.TrimSpace(h.RunID) == "" || h.Start.IsZero() || !h.End.After(h.Start) {
		return Event{}, false
	}
	return Event{
		ID: EventID(SourceHelper, h.RunID, KindExecutorSeconds), CustomerID: h.CustomerID, Project: h.Project,
		RunID: h.RunID, ExecutorID: h.ExecutorID, Kind: KindExecutorSeconds,
		Quantity: h.End.Sub(h.Start).Seconds(), UnitPrice: clampPrice(h.UnitPrice), Source: SourceHelper,
		OccurredAt: h.Start.UTC(),
	}, true
}

// CloseHandleAtLastSight closes, as settled, the meter of a run whose executor
// was lost — the workload handleID on handleExecutor — at the last time a hub
// process saw the run live: what happened after is nobody's to bill.
func (l *Ledger) CloseHandleAtLastSight(handleExecutor, handleID string) (MeterResult, error) {
	if l == nil || l.db == nil {
		return MeterResult{}, errors.New("metering: no ledger to close a runtime meter in")
	}
	m, ok, err := l.db.UsageMeterOfHandle(handleExecutor, handleID)
	if err != nil || !ok {
		return MeterResult{}, err
	}
	return l.Close(m.RunID, m.ObservedAt)
}
