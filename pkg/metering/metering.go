// Package metering is the hub's per-customer usage ledger (Task 20524).
//
// A hub that serves several customers has to say what each of them used:
// model spend, executor time, storage and egress. This package decides what is
// recorded, under which idempotency key, and how it is rolled up and reported;
// pkg/statedb stores it (migration 0108), and pkg/ui records it from the
// places the hub observes usage itself:
//
//   - model spend at the model relay and the CI relay, from the API's own
//     counts as each response passes (SourceModelRelay, SourceCIRelay), and
//     from the cost rows a run's outcome adds to its project's ledger
//     (SourceRunOutcome) for runs the relay did not serve;
//   - executor time from a run's dispatch to its settlement, by the runtime
//     meter the hub process holding the run keeps alive (SourceRunMeter), and
//     a dashboard helper's whole call (SourceHelper);
//   - storage from the capacity of an executor pool's runner volumes, as its
//     controller reports it (SourcePoolStorage);
//   - egress from the bytes a run's session on the hub's egress proxy moved
//     (SourceEgressProxy).
//
// Never from a file an executor wrote about itself: a run's own report of its
// spend is read from the cost rows the hub holds for the project — written on
// the hub's host, or merged into the hub's copy of the project from the run's
// result — and attributed to the customer the hub has on record for the
// project, never to anything the row says.
//
// # Exactly once
//
// Every event has an id derived from the fact it records (EventID): a relayed
// response's request id, a cost row's place in its ledger, a run's slice of
// time, a pool's hour. Two hub processes recording the same fact derive the
// same id, and the ledger writes each id once (INSERT OR IGNORE). Positions
// that move — a project's cost cursor, a run's runtime meter, the rollups'
// last folded event — move in the transaction that writes the events they
// account for, so a hub process that dies half-way leaves both or neither.
package metering

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Kinds of usage.
const (
	// KindModelTokens is model tokens: input, output and cache tokens alike.
	// It carries no price; the call's cost is the KindModelCostUSD event
	// recorded beside it, priced per model and per kind of token.
	KindModelTokens = "model_tokens"
	// KindModelCostUSD is the estimated USD cost of model calls.
	KindModelCostUSD = "model_cost_usd"
	// KindExecutorSeconds is the time a run held its executor.
	KindExecutorSeconds = "executor_seconds"
	// KindStorageGBHours is GiB of provisioned volume capacity held for an
	// hour.
	KindStorageGBHours = "storage_gb_hours"
	// KindEgressBytes is bytes a run moved through the hub's egress proxy, up
	// and down.
	KindEgressBytes = "egress_bytes"
)

// Units, one per kind.
const (
	UnitTokens  = "tokens"
	UnitUSD     = "usd"
	UnitSeconds = "seconds"
	UnitGBHours = "gb_hours"
	UnitBytes   = "bytes"
)

// Sources: the part of the hub that recorded an event.
const (
	SourceModelRelay  = "model_relay"
	SourceCIRelay     = "ci_relay"
	SourceRunOutcome  = "run_outcome"
	SourceRunMeter    = "run_meter"
	SourceHelper      = "helper"
	SourcePoolStorage = "pool_storage"
	SourceEgressProxy = "egress_proxy"
)

// ProviderBucket is the customer id of usage no customer owns: the projects,
// pools and CI rules of the hub's provider. Cloud cost the hub could not
// attribute at all is OverheadBucket's instead.
const ProviderBucket = "provider"

// kindUnits is the unit each kind is recorded in. The kinds in the currency a
// cloud billed in (InCurrency) have no fixed unit: each event names its own.
var kindUnits = map[string]string{
	KindModelTokens:          UnitTokens,
	KindModelCostUSD:         UnitUSD,
	KindExecutorSeconds:      UnitSeconds,
	KindStorageGBHours:       UnitGBHours,
	KindEgressBytes:          UnitBytes,
	KindCloudComputeEstimate: UnitNodeHours,
}

// Kinds returns every kind, in the order reports list them.
func Kinds() []string {
	return []string{KindModelCostUSD, KindModelTokens, KindExecutorSeconds, KindStorageGBHours, KindEgressBytes,
		KindCloudCostActual, KindCloudCostMarkup, KindCloudComputeEstimate}
}

// Sources returns every source.
func Sources() []string {
	return []string{SourceModelRelay, SourceCIRelay, SourceRunOutcome, SourceRunMeter, SourceHelper,
		SourcePoolStorage, SourceEgressProxy, SourceCloudEstimate, SourceCloudBilling}
}

// UnitOf returns the unit kind is recorded in: "" for an unknown kind, and
// for a kind in the currency a cloud billed in, whose events each name theirs.
func UnitOf(kind string) string { return kindUnits[kind] }

// Bucket returns the customer id usage of a resource owned by customerID is
// recorded under: customerID itself, or ProviderBucket for none.
func Bucket(customerID string) string {
	if c := strings.TrimSpace(customerID); c != "" {
		return c
	}
	return ProviderBucket
}

// Event is one metered fact.
type Event struct {
	// ID is the idempotency key, EventID of what the event records.
	ID string
	// CustomerID is the customer the usage belongs to; empty is recorded as
	// ProviderBucket.
	CustomerID string
	// Project is the hub path of the project, a feature's being its
	// project's; empty for usage of no project.
	Project string
	// RunID is the run, empty for none.
	RunID string
	// ExecutorID is the executor, or "pool:<id>" for a pool's runner or
	// volumes; empty for none.
	ExecutorID string
	Kind       string
	Quantity   float64
	// Unit is the kind's unit; set from the kind when empty.
	Unit string
	// UnitPrice is USD per unit; Quantity * UnitPrice is the event's amount.
	UnitPrice float64
	Source    string
	// OccurredAt is when the usage happened; for a span, when it began.
	OccurredAt time.Time
}

// Amount is the event's price in USD.
func (e Event) Amount() float64 { return e.Quantity * e.UnitPrice }

// EventID derives an event's idempotency key from its source and the parts
// that identify the fact it records. The same fact gives the same id on every
// hub process, which is what lets the ledger write it once.
func EventID(source string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte("cloop-usage/v1"))
	for _, p := range append([]string{source}, parts...) {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return "ue_" + hex.EncodeToString(h.Sum(nil)[:16])
}

// micros renders an instant for an event id.
func micros(t time.Time) string { return strconv.FormatInt(t.UTC().UnixMicro(), 10) }

// knownSource reports whether s is one of Sources.
func knownSource(s string) bool {
	for _, k := range Sources() {
		if s == k {
			return true
		}
	}
	return false
}

// ErrInvalidEvent is wrapped by Validate's refusals.
var ErrInvalidEvent = errors.New("metering: invalid usage event")

// Validate reports what is wrong with e, nil when it may be recorded.
func (e Event) Validate() error {
	switch {
	case strings.TrimSpace(e.ID) == "":
		return fmt.Errorf("%w: no id", ErrInvalidEvent)
	case !KnownKind(e.Kind):
		return fmt.Errorf("%w: unknown kind %q", ErrInvalidEvent, e.Kind)
	case InCurrency(e.Kind) && !IsCurrencyUnit(e.Unit):
		return fmt.Errorf("%w: %s is recorded in the currency billed, an ISO 4217 code in lower case, not %q",
			ErrInvalidEvent, e.Kind, e.Unit)
	case !InCurrency(e.Kind) && e.Unit != "" && e.Unit != UnitOf(e.Kind):
		return fmt.Errorf("%w: %s is recorded in %s, not %s", ErrInvalidEvent, e.Kind, UnitOf(e.Kind), e.Unit)
	case !knownSource(e.Source):
		return fmt.Errorf("%w: unknown source %q", ErrInvalidEvent, e.Source)
	case e.OccurredAt.IsZero():
		return fmt.Errorf("%w: no time", ErrInvalidEvent)
	case math.IsNaN(e.Quantity) || math.IsInf(e.Quantity, 0) || (e.Quantity < 0 && !Signed(e.Kind)):
		// Only a cloud cost may be negative: the reversal of an estimate or
		// a figure the cloud revised, or a credit it billed.
		return fmt.Errorf("%w: quantity %v", ErrInvalidEvent, e.Quantity)
	case math.IsNaN(e.UnitPrice) || math.IsInf(e.UnitPrice, 0) || e.UnitPrice < 0:
		return fmt.Errorf("%w: unit price %v", ErrInvalidEvent, e.UnitPrice)
	}
	return nil
}

// Row turns e into the ledger's row, recorded now by by, for a caller that
// writes it in a transaction of its own (pkg/cloudcost); Validate it first.
func (e Event) Row(now time.Time, by string) statedb.UsageEvent { return e.row(now, by) }

// Count counts what a write of events did, inserted saying which of them it
// wrote, as Record counts its own.
func Count(events []Event, inserted []bool) Result {
	var r Result
	r.add(events, inserted)
	return r
}

// row turns e into the ledger's row, recorded now by by.
func (e Event) row(now time.Time, by string) statedb.UsageEvent {
	unit := e.Unit
	if unit == "" {
		unit = UnitOf(e.Kind)
	}
	return statedb.UsageEvent{
		ID: e.ID, CustomerID: Bucket(e.CustomerID), Project: strings.TrimSpace(e.Project),
		RunID: strings.TrimSpace(e.RunID), ExecutorID: strings.TrimSpace(e.ExecutorID), Kind: e.Kind,
		Quantity: e.Quantity, Unit: unit, UnitPrice: e.UnitPrice, Source: e.Source,
		OccurredAt: e.OccurredAt.UTC(), RecordedAt: now.UTC(), RecordedBy: by,
	}
}

// Result says what one recording did.
type Result struct {
	// Recorded is how many events this call wrote.
	Recorded int
	// Duplicates is how many were in the ledger already, written by an
	// earlier call or another hub process.
	Duplicates int
	// Dropped is how many were refused as invalid or lost to a store error.
	Dropped int
}

// Ledger records usage into one control-plane database, as one hub process.
type Ledger struct {
	db *statedb.DB
	// by names the hub process in what it records: its cluster member id.
	by  string
	now func() time.Time
}

// New returns a Ledger over db for the hub process by.
func New(db *statedb.DB, by string) *Ledger {
	return &Ledger{db: db, by: strings.TrimSpace(by), now: time.Now}
}

// WithClock returns l reading time from now, for tests.
func (l *Ledger) WithClock(now func() time.Time) *Ledger {
	c := *l
	c.now = now
	return &c
}

// DB returns the database l records into.
func (l *Ledger) DB() *statedb.DB { return l.db }

// By returns the hub process l records as.
func (l *Ledger) By() string { return l.by }

// Record writes events, each once: an event whose id the ledger holds already
// is counted as a duplicate, not written again. An invalid event is dropped and
// counted; the rest are still written. A store error drops the whole call's
// events and is returned.
func (l *Ledger) Record(events ...Event) (Result, error) {
	return l.record(events, true)
}

// TryRecord is Record for a caller that will try again: a store error is
// returned without counting the events dropped, which the caller does if it
// gives up (Dropped). Their stable ids make another attempt safe.
func (l *Ledger) TryRecord(events ...Event) (Result, error) {
	return l.record(events, false)
}

func (l *Ledger) record(events []Event, final bool) (Result, error) {
	var res Result
	if l == nil || l.db == nil {
		if final {
			for _, e := range events {
				dropped(e.Kind, hubmetrics.UsageDroppedStoreError)
			}
			res.Dropped = len(events)
		}
		return res, errors.New("metering: no ledger to record usage in")
	}
	now := l.now()
	var keep []Event
	var rows []statedb.UsageEvent
	for _, e := range events {
		if err := e.Validate(); err != nil {
			dropped(e.Kind, hubmetrics.UsageDroppedInvalid)
			res.Dropped++
			continue
		}
		keep = append(keep, e)
		rows = append(rows, e.row(now, l.by))
	}
	if len(rows) == 0 {
		return res, nil
	}
	inserted, err := l.db.InsertUsageEvents(rows)
	if err != nil {
		if final {
			for _, e := range keep {
				dropped(e.Kind, hubmetrics.UsageDroppedStoreError)
			}
			res.Dropped += len(keep)
		}
		return res, fmt.Errorf("metering: record usage: %w", err)
	}
	res.add(keep, inserted)
	return res, nil
}

// add counts what an insert did.
func (r *Result) add(events []Event, inserted []bool) {
	for i, e := range events {
		if i < len(inserted) && inserted[i] {
			r.Recorded++
			hubmetrics.UsageEventsRecorded.Inc(e.Kind, e.Source)
			continue
		}
		r.Duplicates++
	}
}

// dropped counts usage that was not recorded.
func dropped(kind, reason string) {
	if !KnownKind(kind) {
		// The label is a closed set: whatever an invalid event named is
		// counted as one more value, never as itself.
		kind = "unknown"
	}
	hubmetrics.UsageEventsDropped.Inc(kind, reason)
}

// Dropped counts events that were observed and will not be recorded, for a
// caller that could not even build them — the ledger unreachable before a
// Record call was possible.
func Dropped(reason string, kinds ...string) {
	for _, k := range kinds {
		dropped(k, reason)
	}
}

// ── model usage ───────────────────────────────────────────────────────────────

// ModelCall describes one priced model call or cost row.
type ModelCall struct {
	CustomerID, Project, RunID, ExecutorID string
	Source                                 string
	// Key identifies the call within its source: a relay session and the
	// upstream's request id, a cost row's ledger and row.
	Key        []string
	Tokens     int64
	USD        float64
	OccurredAt time.Time
}

// ModelEvents returns the usage of one model call: its tokens, and its cost
// in USD. A zero part is left out: it records nothing.
func ModelEvents(c ModelCall) []Event {
	base := Event{CustomerID: c.CustomerID, Project: c.Project, RunID: c.RunID, ExecutorID: c.ExecutorID,
		Source: c.Source, OccurredAt: c.OccurredAt}
	var out []Event
	if c.Tokens > 0 {
		e := base
		e.ID = EventID(c.Source, append(append([]string{}, c.Key...), KindModelTokens)...)
		e.Kind, e.Quantity = KindModelTokens, float64(c.Tokens)
		out = append(out, e)
	}
	if c.USD > 0 && !math.IsInf(c.USD, 0) {
		e := base
		e.ID = EventID(c.Source, append(append([]string{}, c.Key...), KindModelCostUSD)...)
		e.Kind, e.Quantity, e.UnitPrice = KindModelCostUSD, c.USD, 1
		out = append(out, e)
	}
	return out
}

// ── prices ────────────────────────────────────────────────────────────────────

// Prices are the rates the hub records its own executor time, storage and
// egress at. Model spend is priced per model by pkg/cost instead. Zero records
// the usage at no price.
type Prices struct {
	ExecutorHourUSD  float64
	StorageGBHourUSD float64
	EgressGBUSD      float64
}

// ExecutorSecond is the price of one executor-second.
func (p Prices) ExecutorSecond() float64 { return clampPrice(p.ExecutorHourUSD) / 3600 }

// StorageGBHour is the price of one GiB held for an hour.
func (p Prices) StorageGBHour() float64 { return clampPrice(p.StorageGBHourUSD) }

// EgressByte is the price of one byte through the egress proxy.
func (p Prices) EgressByte() float64 { return clampPrice(p.EgressGBUSD) / (1 << 30) }

func clampPrice(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

// GiB is the byte count of the gigabyte storage is metered in.
const GiB = 1 << 30
