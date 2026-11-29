package metering

import (
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	recordedFamily = "cloop_usage_events_recorded_total"
	droppedFamily  = "cloop_usage_events_dropped_total"
)

func openDB(t *testing.T, name string) *statedb.DB {
	t.Helper()
	db, err := statedb.Open(filepath.Join(t.TempDir(), name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// clock is a settable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

func ledgerAt(db *statedb.DB, by string, c *clock) *Ledger { return New(db, by).WithClock(c.now) }

// counter reads one series of the default registry, 0 when absent; labels
// are given in the family's declared order.
func counter(t *testing.T, name string, labels ...string) float64 {
	t.Helper()
	series := name
	if len(labels) > 0 {
		var parts []string
		for i := 0; i+1 < len(labels); i += 2 {
			parts = append(parts, labels[i]+`="`+labels[i+1]+`"`)
		}
		series += "{" + strings.Join(parts, ",") + "}"
	}
	for _, line := range strings.Split(hubmetrics.Default.Gather(), "\n") {
		if rest, ok := strings.CutPrefix(line, series+" "); ok {
			v, err := strconv.ParseFloat(strings.TrimSpace(rest), 64)
			if err != nil {
				t.Fatalf("parse %q: %v", line, err)
			}
			return v
		}
	}
	return 0
}

func runtimeEvents(t *testing.T, db *statedb.DB, runID string) []statedb.UsageEvent {
	t.Helper()
	evs, err := db.ListUsageEvents(statedb.UsageEventsFilter{RunID: runID, Kind: KindExecutorSeconds})
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].OccurredAt.Before(evs[j].OccurredAt) })
	return evs
}

// contiguous checks that evs tile [from, to) exactly: no gap, no overlap.
func contiguous(t *testing.T, evs []statedb.UsageEvent, from, to time.Time) {
	t.Helper()
	at := from
	for _, e := range evs {
		if !e.OccurredAt.Equal(at) {
			t.Fatalf("an event starts at %s, want %s: the slices have a gap or overlap", e.OccurredAt.Format(time.TimeOnly),
				at.Format(time.TimeOnly))
		}
		at = at.Add(time.Duration(math.Round(e.Quantity * float64(time.Second))))
	}
	if !at.Equal(to) {
		t.Fatalf("the slices end at %s, want %s", at.Format(time.TimeOnly), to.Format(time.TimeOnly))
	}
}

func TestEventIDsAreDeterministicAndDistinct(t *testing.T) {
	a := EventID(SourceModelRelay, "rs_1", "req_1", KindModelTokens)
	if a != EventID(SourceModelRelay, "rs_1", "req_1", KindModelTokens) {
		t.Fatal("the same fact gave two ids")
	}
	for _, other := range []string{
		EventID(SourceModelRelay, "rs_1", "req_1", KindModelCostUSD),
		EventID(SourceCIRelay, "rs_1", "req_1", KindModelTokens),
		EventID(SourceModelRelay, "rs_1req_1", "", KindModelTokens),
	} {
		if other == a {
			t.Fatalf("two facts share id %s", a)
		}
	}
}

func TestRecordWritesEachEventOnce(t *testing.T) {
	db := openDB(t, "cp.db")
	c := &clock{t: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)}
	a, b := ledgerAt(db, "member-a", c), ledgerAt(db, "member-b", c)
	call := ModelCall{CustomerID: "cus_acme", Project: "/srv/acme", RunID: "run-1", Source: SourceModelRelay,
		Key: []string{"rs_1", "req_1"}, Tokens: 1200, USD: 0.03, OccurredAt: c.now()}
	before := counter(t, recordedFamily, "kind", KindModelTokens, "source", SourceModelRelay)
	res, err := a.Record(ModelEvents(call)...)
	if err != nil || res.Recorded != 2 || res.Duplicates != 0 {
		t.Fatalf("first record = %+v, %v; want both events written", res, err)
	}
	// The same response, recorded again by another member and by a retry.
	for _, l := range []*Ledger{b, a} {
		res, err = l.Record(ModelEvents(call)...)
		if err != nil || res.Recorded != 0 || res.Duplicates != 2 {
			t.Fatalf("second record = %+v, %v; want two duplicates", res, err)
		}
	}
	if got := counter(t, recordedFamily, "kind", KindModelTokens, "source", SourceModelRelay) - before; got != 1 {
		t.Fatalf("recorded counter moved by %v for one tokens event, want 1", got)
	}
	evs, _ := db.ListUsageEvents(statedb.UsageEventsFilter{})
	if len(evs) != 2 || evs[0].RecordedBy != "member-a" {
		t.Fatalf("ledger = %+v, want two events written by member-a", evs)
	}
}

func TestRecordDropsInvalidEventsAndKeepsTheRest(t *testing.T) {
	db := openDB(t, "cp.db")
	l := New(db, "m")
	now := time.Now()
	good := Event{ID: "ue_good", Kind: KindEgressBytes, Quantity: 10, Source: SourceEgressProxy, OccurredAt: now}
	bad := []Event{
		{ID: "ue_neg", Kind: KindEgressBytes, Quantity: -1, Source: SourceEgressProxy, OccurredAt: now},
		{ID: "ue_nan", Kind: KindEgressBytes, Quantity: math.NaN(), Source: SourceEgressProxy, OccurredAt: now},
		{ID: "ue_kind", Kind: "cpu", Quantity: 1, Source: SourceEgressProxy, OccurredAt: now},
		{ID: "", Kind: KindEgressBytes, Quantity: 1, Source: SourceEgressProxy, OccurredAt: now},
		{ID: "ue_unit", Kind: KindEgressBytes, Unit: UnitSeconds, Quantity: 1, Source: SourceEgressProxy, OccurredAt: now},
	}
	before := counter(t, droppedFamily, "kind", KindEgressBytes, "reason", hubmetrics.UsageDroppedInvalid)
	res, err := l.Record(append(bad, good)...)
	if err != nil || res.Recorded != 1 || res.Dropped != len(bad) {
		t.Fatalf("record = %+v, %v; want the good event written and %d dropped", res, err, len(bad))
	}
	if got := counter(t, droppedFamily, "kind", KindEgressBytes, "reason", hubmetrics.UsageDroppedInvalid) - before; got != 4 {
		t.Fatalf("dropped counter for egress_bytes moved by %v, want 4 (the unknown kind counts as unknown)", got)
	}
	evs, _ := db.ListUsageEvents(statedb.UsageEventsFilter{})
	if len(evs) != 1 || evs[0].CustomerID != ProviderBucket || evs[0].Unit != UnitBytes {
		t.Fatalf("ledger = %+v, want the one good event under the provider's bucket, in bytes", evs)
	}
}

// A run dispatched on member A, kept alive there, then adopted by member B
// after A died, with both touching the meter for a while: the time recorded is
// exactly the run's time, once.
func TestRuntimeMeterCountsAFailedOverRunOnce(t *testing.T) {
	db := openDB(t, "cp.db")
	c := &clock{}
	a, b := ledgerAt(db, "member-a", c), ledgerAt(db, "member-b", c)
	start := time.Date(2026, 11, 29, 10, 0, 10, 0, time.UTC)
	c.set(start)
	if ok, err := a.OpenRunMeter(RunMeter{RunID: "run-1", CustomerID: "cus_acme", Project: "/srv/acme",
		ExecutorID: "dev-1", HandleExecutor: "dev-1", HandleID: "h-1", Slice: time.Minute, UnitPrice: 0.001,
		StartedAt: start}); err != nil || !ok {
		t.Fatalf("open = %v, %v", ok, err)
	}
	// B opening the same run's meter (it saw the dispatch too) changes nothing.
	if ok, _ := b.OpenRunMeter(RunMeter{RunID: "run-1", StartedAt: start.Add(time.Hour)}); ok {
		t.Fatal("a second open replaced the run's meter")
	}
	keep := func(l *Ledger, at time.Time) MeterResult {
		t.Helper()
		c.set(at)
		res, err := l.KeepAliveHandle("dev-1", "h-1")
		if err != nil || !res.Found {
			t.Fatalf("keepalive at %s = %+v, %v", at.Format(time.TimeOnly), res, err)
		}
		return res
	}
	if r := keep(a, start.Add(30*time.Second)); r.Recorded != 0 {
		t.Fatalf("a keepalive inside the first slice recorded %d events", r.Recorded)
	}
	if r := keep(a, time.Date(2026, 11, 29, 10, 2, 20, 0, time.UTC)); r.Recorded != 2 {
		t.Fatalf("A recorded %d events for 10:00:10–10:02:00, want 2", r.Recorded)
	}
	// A dies. B adopts the run five minutes later and carries on from the
	// last slice A recorded: the minutes in between were live time.
	if r := keep(b, time.Date(2026, 11, 29, 10, 7, 30, 0, time.UTC)); r.Recorded != 5 {
		t.Fatalf("B recorded %d events for 10:02–10:07, want 5", r.Recorded)
	}
	// A, not dead after all, and B both keep the run alive in the same
	// minute: the slice is recorded once.
	ra := keep(a, time.Date(2026, 11, 29, 10, 8, 5, 0, time.UTC))
	rb := keep(b, time.Date(2026, 11, 29, 10, 8, 6, 0, time.UTC))
	if ra.Recorded+rb.Recorded != 1 {
		t.Fatalf("A and B recorded %d and %d events for 10:07–10:08, want one between them", ra.Recorded, rb.Recorded)
	}
	// B settles it: the executor says it finished at 10:08:20.
	c.set(time.Date(2026, 11, 29, 10, 8, 30, 0, time.UTC))
	end := time.Date(2026, 11, 29, 10, 8, 20, 0, time.UTC)
	if r, err := b.CloseHandle("dev-1", "h-1", end); err != nil || r.Recorded != 1 {
		t.Fatalf("close = %+v, %v; want the last 20 seconds recorded", r, err)
	}
	// A late keepalive, and a second settlement, change nothing.
	if r := keep(a, time.Date(2026, 11, 29, 10, 9, 5, 0, time.UTC)); r.Recorded != 0 || r.Meter.State != statedb.UsageMeterClosed {
		t.Fatalf("a keepalive after the settlement = %+v", r)
	}
	if r, _ := a.CloseHandle("dev-1", "h-1", time.Time{}); r.Recorded != 0 {
		t.Fatalf("a second settlement recorded %d events", r.Recorded)
	}
	evs := runtimeEvents(t, db, "run-1")
	contiguous(t, evs, start, end)
	var total float64
	by := map[string]bool{}
	for _, e := range evs {
		total += e.Quantity
		by[e.RecordedBy] = true
		if e.CustomerID != "cus_acme" || e.Project != "/srv/acme" || e.ExecutorID != "dev-1" || e.UnitPrice != 0.001 {
			t.Fatalf("event %+v lost the run's attribution", e)
		}
	}
	if want := end.Sub(start).Seconds(); math.Abs(total-want) > 1e-6 {
		t.Fatalf("recorded %.1f s for a run of %.1f s", total, want)
	}
	if !by["member-a"] || !by["member-b"] {
		t.Fatalf("events were recorded by %v; the test means both members to have recorded some", by)
	}
}

func TestSlicesNeverSpanAnHour(t *testing.T) {
	start := time.Date(2026, 11, 29, 9, 59, 30, 0, time.UTC)
	got := spans(start, start.Add(2*time.Hour+time.Minute), time.Hour)
	if len(got) != 4 {
		t.Fatalf("spans = %v", got)
	}
	for _, s := range got {
		if !floorTo(s.from, time.Hour).Equal(floorTo(s.to.Add(-time.Nanosecond), time.Hour)) {
			t.Fatalf("slice %s–%s spans two hours", s.from.Format(time.TimeOnly), s.to.Format(time.TimeOnly))
		}
	}
	for _, d := range []time.Duration{time.Second, 5 * time.Second, time.Minute, 15 * time.Minute, time.Hour} {
		if !ValidSlice(d) {
			t.Errorf("%s should be a valid slice", d)
		}
	}
	for _, d := range []time.Duration{0, 7 * time.Second, 7 * time.Minute, 2 * time.Hour, 1500 * time.Millisecond} {
		if ValidSlice(d) {
			t.Errorf("%s should not be a valid slice", d)
		}
	}
}

func TestAnUnobservedMeterClosesAtLastSightAndReopens(t *testing.T) {
	db := openDB(t, "cp.db")
	c := &clock{}
	l, leader := ledgerAt(db, "member-a", c), ledgerAt(db, "leader", c)
	start := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	c.set(start)
	if _, err := l.OpenRunMeter(RunMeter{RunID: "run-1", HandleExecutor: "dev", HandleID: "h", Slice: time.Minute,
		StartedAt: start}); err != nil {
		t.Fatal(err)
	}
	c.set(start.Add(3*time.Minute + 10*time.Second))
	if _, err := l.KeepAlive("run-1"); err != nil {
		t.Fatal(err)
	}
	// Nobody keeps it alive any more. The leader closes it once it has been
	// unobserved long enough, at the last time it was seen.
	c.set(start.Add(10 * time.Minute))
	if n, err := leader.SweepUnobserved(15 * time.Minute); err != nil || n != 0 {
		t.Fatalf("swept %d (%v) before the meter was unobserved long enough", n, err)
	}
	c.set(start.Add(30 * time.Minute))
	if n, err := leader.SweepUnobserved(15 * time.Minute); err != nil || n != 1 {
		t.Fatalf("swept %d (%v), want the meter closed", n, err)
	}
	evs := runtimeEvents(t, db, "run-1")
	contiguous(t, evs, start, start.Add(3*time.Minute+10*time.Second))
	// A member turns out to hold the run after all: its keepalive reopens
	// the meter and records the time it missed.
	c.set(start.Add(31*time.Minute + 5*time.Second))
	res, err := l.KeepAlive("run-1")
	if err != nil || !res.Reopened || res.Meter.State != statedb.UsageMeterOpen {
		t.Fatalf("keepalive after the sweep = %+v, %v; want the meter reopened", res, err)
	}
	contiguous(t, runtimeEvents(t, db, "run-1"), start, start.Add(31*time.Minute))
}

func TestALostRunStopsAtLastSight(t *testing.T) {
	db := openDB(t, "cp.db")
	c := &clock{}
	l := ledgerAt(db, "m", c)
	start := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	c.set(start)
	if _, err := l.OpenRunMeter(RunMeter{RunID: "run-1", HandleExecutor: "dev", HandleID: "h", Slice: time.Minute,
		StartedAt: start}); err != nil {
		t.Fatal(err)
	}
	c.set(start.Add(4*time.Minute + 30*time.Second))
	if _, err := l.KeepAlive("run-1"); err != nil {
		t.Fatal(err)
	}
	c.set(start.Add(20 * time.Minute))
	if _, err := l.CloseHandleAtLastSight("dev", "h"); err != nil {
		t.Fatal(err)
	}
	contiguous(t, runtimeEvents(t, db, "run-1"), start, start.Add(4*time.Minute+30*time.Second))
}

// Two hub processes book one project's cost rows at the same moment: each row
// is booked once, and its usage carries the attribution the hub recorded at
// dispatch, not what the row says.
func TestCostRowsAreBookedOnceAcrossMembers(t *testing.T) {
	cp, proj := openDB(t, "cp.db"), openDB(t, "proj.db")
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	// Rows written before the run: never its.
	if err := proj.AppendCost(statedb.CostEntry{Timestamp: now.Add(-time.Hour), TaskID: 1, InputTokens: 999, EstimatedUSD: 9}); err != nil {
		t.Fatal(err)
	}
	startAt, _ := proj.MaxCostRowID()
	c := &clock{t: now}
	a, b := ledgerAt(cp, "member-a", c), ledgerAt(cp, "member-b", c)
	if err := a.AttributeCosts(CostCursor{Dir: "/srv/acme", RunID: "run-1", CustomerID: "cus_acme",
		Project: "/srv/acme", ExecutorID: "dev-1"}, startAt); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 520; i++ {
		if err := proj.AppendCost(statedb.CostEntry{Timestamp: now.Add(time.Duration(i) * time.Second), TaskID: 2,
			InputTokens: 10, OutputTokens: 5, EstimatedUSD: 0.01, Identity: "mallory@evil.example"}); err != nil {
			t.Fatal(err)
		}
	}
	// One row a sandbox wrote to cancel the rest.
	if err := proj.AppendCost(statedb.CostEntry{Timestamp: now, TaskID: 3, InputTokens: -1000000, EstimatedUSD: -100}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	booked := make([][]BookedRow, 2)
	for i, l := range []*Ledger{a, b} {
		wg.Add(1)
		go func(i int, l *Ledger) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				rows, err := l.BookCosts(proj, "/srv/acme")
				if err != nil {
					t.Error(err)
				}
				booked[i] = append(booked[i], rows...)
			}
		}(i, l)
	}
	wg.Wait()
	if n := len(booked[0]) + len(booked[1]); n != 520 {
		t.Fatalf("booked %d rows between the two members, want 520 (the hostile row books nothing)", n)
	}
	evs, err := cp.ListUsageEvents(statedb.UsageEventsFilter{CustomerID: "cus_acme", Limit: 100000})
	if err != nil {
		t.Fatal(err)
	}
	var tokens, usd float64
	for _, e := range evs {
		switch e.Kind {
		case KindModelTokens:
			tokens += e.Quantity
		case KindModelCostUSD:
			usd += e.Quantity
		}
		if e.RunID != "run-1" || e.Project != "/srv/acme" || e.Source != SourceRunOutcome {
			t.Fatalf("event %+v lost the attribution recorded at dispatch", e)
		}
	}
	if tokens != 520*15 || math.Abs(usd-5.2) > 1e-6 {
		t.Fatalf("booked %v tokens and $%v, want 7800 and $5.20", tokens, usd)
	}
	// The next run is one the model relay serves: its rows are moved past,
	// reported once as passed, and record nothing — as the hub recorded at its
	// dispatch, whatever the relay's own mark says by the time they are read.
	max, _ := proj.MaxCostRowID()
	if err := a.AttributeCosts(CostCursor{Dir: "/srv/acme", RunID: "run-2", CustomerID: "cus_acme",
		Project: "/srv/acme", Relayed: true}, max); err != nil {
		t.Fatal(err)
	}
	if err := proj.AppendCost(statedb.CostEntry{Timestamp: now, TaskID: 4, InputTokens: 50, EstimatedUSD: 1}); err != nil {
		t.Fatal(err)
	}
	rows, err := a.BookCosts(proj, "/srv/acme")
	if err != nil || len(rows) != 1 || !rows[0].Passed || rows[0].Cursor.RunID != "run-2" {
		t.Fatalf("a relayed run's booking = %+v, %v; want its row passed once", rows, err)
	}
	if rows, _ := b.BookCosts(proj, "/srv/acme"); len(rows) != 0 {
		t.Fatalf("the relayed run's row was passed a second time: %+v", rows)
	}
	if again, _ := cp.ListUsageEvents(statedb.UsageEventsFilter{Limit: 100000}); len(again) != len(evs) {
		t.Fatalf("a relayed run's row was recorded")
	}
}

func TestRollUpRetentionAndTheReport(t *testing.T) {
	db := openDB(t, "cp.db")
	if _, err := db.CreateCustomer(statedb.CustomerRow{ID: "cus_acme", Slug: "acme", Name: "Acme Corp"}, nil); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
	l := ledgerAt(db, "leader", c)
	var events []Event
	for d := 0; d < 30; d++ {
		at := time.Date(2026, 11, 1+d, 12, 0, 0, 0, time.UTC)
		events = append(events,
			Event{ID: fmt.Sprintf("ue_rt_%d", d), CustomerID: "cus_acme", Project: "/srv/acme", Kind: KindExecutorSeconds,
				Quantity: 3600, UnitPrice: 0.0001, Source: SourceRunMeter, OccurredAt: at},
			Event{ID: fmt.Sprintf("ue_usd_%d", d), CustomerID: "cus_acme", Project: "/srv/acme-api", Kind: KindModelCostUSD,
				Quantity: 2, UnitPrice: 1, Source: SourceRunOutcome, OccurredAt: at},
			Event{ID: fmt.Sprintf("ue_pr_%d", d), Kind: KindStorageGBHours, Quantity: 10, UnitPrice: 0.01,
				ExecutorID: "pool:p1", Source: SourcePoolStorage, OccurredAt: at})
	}
	if _, err := l.Record(events...); err != nil {
		t.Fatal(err)
	}
	if n, err := l.RollUp(); err != nil || n != 90 {
		t.Fatalf("rolled up %d (%v), want 90", n, err)
	}
	if n, _ := l.RollUp(); n != 0 {
		t.Fatalf("a second rollup folded %d events again", n)
	}
	// Ninety days on, retention deletes the raw events; the report still
	// reads November from the daily rollups.
	now := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	res, err := Prune(db, Retention{RawMaxAge: 90 * 24 * time.Hour, HourlyMaxAge: 400 * 24 * time.Hour}, now, false)
	if err != nil || res.Events != 90 {
		t.Fatalf("prune = %+v, %v; want the 90 raw events deleted", res, err)
	}
	rep, err := BuildReport(db, Query{From: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		To: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Customers) != 2 || rep.Customers[0].Slug != "acme" || rep.Customers[1].CustomerID != ProviderBucket {
		t.Fatalf("customers = %+v, want acme then the provider", rep.Customers)
	}
	acme := rep.Customers[0]
	want := map[string]float64{KindExecutorSeconds: 30 * 3600, KindModelCostUSD: 60}
	for _, k := range acme.Usage {
		if math.Abs(k.Quantity-want[k.Kind]) > 1e-6 {
			t.Fatalf("acme's %s = %v, want %v", k.Kind, k.Quantity, want[k.Kind])
		}
	}
	if math.Abs(acme.AmountUSD-(60+30*3600*0.0001)) > 1e-6 || len(acme.Projects) != 2 {
		t.Fatalf("acme = %+v, want $70.80 over two projects", acme)
	}
	if math.Abs(rep.AmountUSD-(70.8+30*10*0.01)) > 1e-6 {
		t.Fatalf("total = %v, want $73.80", rep.AmountUSD)
	}
	// One customer alone.
	rep, _ = BuildReport(db, Query{CustomerID: "cus_acme", From: time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC),
		To: time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)}, now)
	if len(rep.Customers) != 1 || math.Abs(rep.Customers[0].AmountUSD-2.36) > 1e-6 {
		t.Fatalf("acme on 2026-11-10 = %+v, want $2.36", rep.Customers)
	}
	if _, err := BuildReport(db, Query{From: now, To: now.Add(-time.Hour)}, now); err != ErrEmptyPeriod {
		t.Fatalf("an empty period = %v, want ErrEmptyPeriod", err)
	}
}

func TestPoolStorageIsRecordedPerCompleteHour(t *testing.T) {
	r := statedb.UsagePoolStorage{PoolID: "p1", CustomerID: "cus_acme", BytesCapacity: 50 * GiB,
		ReportedAt: time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC)}
	prices := Prices{StorageGBHourUSD: 0.01}
	// At 10:30 only 09:00–10:00 is over: the report came five minutes
	// after its end.
	evs := storageHours(r, time.Date(2026, 11, 29, 10, 30, 0, 0, time.UTC), prices)
	if len(evs) != 1 || !evs[0].OccurredAt.Equal(time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)) || evs[0].Quantity != 50 {
		t.Fatalf("events at 10:30 = %+v", evs)
	}
	// At 11:01 the report's own hour is over too.
	evs = storageHours(r, time.Date(2026, 11, 29, 11, 1, 0, 0, time.UTC), prices)
	if len(evs) != 2 || evs[1].CustomerID != "cus_acme" || evs[1].ExecutorID != "pool:p1" || evs[1].UnitPrice != 0.01 {
		t.Fatalf("events at 11:01 = %+v", evs)
	}
	// A report made late in its hour does not stand for the hour before.
	r.ReportedAt = time.Date(2026, 11, 29, 10, 45, 0, 0, time.UTC)
	if evs = storageHours(r, time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), prices); len(evs) != 1 {
		t.Fatalf("a 10:45 report stood for %d hours, want 10:00–11:00 alone", len(evs))
	}
	// A pool whose controller stopped reporting stops being recorded: its
	// last report is the only one the hub keeps, and an hour recorded from
	// it must never be written again once retention has deleted its event.
	if evs = storageHours(r, r.ReportedAt.Add(StorageReportMaxAge+time.Minute), prices); len(evs) != 0 {
		t.Fatalf("a report older than %s still recorded %+v", StorageReportMaxAge, evs)
	}
}

// Retention deletes a pool's storage events after the raw window; the next
// leader passes must not write them again, or the daily rollup that keeps them
// for good would count them twice.
func TestPoolStorageIsNotRecordedAgainAfterRetention(t *testing.T) {
	db := openDB(t, "cp.db")
	if err := db.CreateExecutorPool(statedb.ExecutorPoolRow{ID: "p1", Name: "p1", Capabilities: "{}", MaxRunners: 1,
		CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	reported := time.Date(2026, 11, 1, 10, 5, 0, 0, time.UTC)
	if err := db.PutPoolControllerStatus(statedb.PoolControllerStatusRow{PoolID: "p1", CredentialID: "c1", Healthy: true,
		ReportedAt: reported, Storage: `{"bytes_capacity":10737418240}`}); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: reported.Add(time.Hour)}
	leader := ledgerAt(db, "leader", c)
	if res, err := leader.RecordPoolStorage(Prices{}); err != nil || res.Recorded != 2 {
		t.Fatalf("first pass = %+v, %v; want the two hours the report stands for", res, err)
	}
	if _, err := leader.RollUp(); err != nil {
		t.Fatal(err)
	}
	// The controller never reports again. Ninety days on, retention deletes
	// the events; the leader keeps passing.
	c.set(reported.Add(91 * 24 * time.Hour))
	if res, err := Prune(db, Retention{RawMaxAge: DefaultRawMaxAge}, c.now(), false); err != nil || res.Events != 2 {
		t.Fatalf("prune = %+v, %v", res, err)
	}
	for i := 0; i < 3; i++ {
		if res, err := leader.RecordPoolStorage(Prices{}); err != nil || res.Recorded != 0 {
			t.Fatalf("pass %d after retention = %+v, %v; the old hours were written again", i, res, err)
		}
		if _, err := leader.RollUp(); err != nil {
			t.Fatal(err)
		}
	}
	tot, err := db.UsageTotals("", reported.Add(-24*time.Hour), reported.Add(24*time.Hour))
	if err != nil || len(tot) != 1 || tot[0].Quantity != 20 {
		t.Fatalf("totals = %+v, %v; want 20 GiB-hours, counted once", tot, err)
	}
}

// A run that ended while no hub process watched it is billed to the last time
// one saw it live, plus SettleGrace — not to whenever a process came back and
// settled it, nor to the finish time its executor reports.
func TestASettlementBillsNoMoreThanTheLastSightAllows(t *testing.T) {
	db := openDB(t, "cp.db")
	c := &clock{}
	l := ledgerAt(db, "m", c)
	start := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	c.set(start)
	if _, err := l.OpenRunMeter(RunMeter{RunID: "run-1", HandleExecutor: "dev", HandleID: "h", Slice: time.Minute,
		StartedAt: start}); err != nil {
		t.Fatal(err)
	}
	c.set(start.Add(10 * time.Minute))
	if _, err := l.KeepAlive("run-1"); err != nil {
		t.Fatal(err)
	}
	// Six hours later a hub process comes back, finds the workload over and
	// settles it; the executor claims it finished a minute ago.
	c.set(start.Add(6 * time.Hour))
	if _, err := l.CloseHandle("dev", "h", start.Add(6*time.Hour-time.Minute)); err != nil {
		t.Fatal(err)
	}
	contiguous(t, runtimeEvents(t, db, "run-1"), start, start.Add(10*time.Minute+SettleGrace))
	// A run settled straight after its last keepalive is billed to its end.
	c.set(start)
	if _, err := l.OpenRunMeter(RunMeter{RunID: "run-2", HandleExecutor: "dev", HandleID: "h2", Slice: time.Minute,
		StartedAt: start}); err != nil {
		t.Fatal(err)
	}
	c.set(start.Add(5*time.Minute + 30*time.Second))
	if _, err := l.KeepAlive("run-2"); err != nil {
		t.Fatal(err)
	}
	c.set(start.Add(6 * time.Minute))
	if _, err := l.CloseHandle("dev", "h2", start.Add(5*time.Minute+50*time.Second)); err != nil {
		t.Fatal(err)
	}
	contiguous(t, runtimeEvents(t, db, "run-2"), start, start.Add(5*time.Minute+50*time.Second))
}
