package cloudcost

// estimate.go: the provisional half — each dedicated node's hours, priced at
// the cloud's public rate, recorded as they pass.
//
// A node's hours are estimated from its record in node_lifecycle: from when it
// was created to when it went, or, while it lives, to the last whole hour
// before a controller last reported it. Hours nobody saw are not estimated: a
// controller that stops reporting stops the estimate at its last report, and a
// report saying when the node went (or a later one finding it live after all)
// lets the estimate catch up. Each node's position is a cursor moved in the
// transaction that records its hours, so an hour is estimated once whoever
// estimates it, and the events are one per node per hour, aligned to the clock
// like the rollups' buckets.
//
// An hour the cloud's figures already stand in for is not estimated at all:
// one of a day the ledger holds a billed figure of the node's pool for, or of
// a day the scope was asked about for the last time. An estimate recorded
// after them would stand beside them. The check is made in the same
// transaction as the write, against the record ApplyCloudDay keeps, so a sync
// and an estimate of the same day can come in either order.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// EstimateHorizon is how far back node-hours are estimated: a leader that was
// down for a while catches up with this much, and the billed figures cover
// what lies further back.
const EstimateHorizon = 7 * 24 * time.Hour

// Settings is how the engine passes a bill through.
type Settings struct {
	// RequeryDays is how many past days each sync asks about again; 0 is 3.
	RequeryDays int
	// BackfillDays is how far back a first sync asks about; 0 is 31.
	BackfillDays int
	// Markup is the percentage charged on each customer's billed cloud
	// cost, by customer ID.
	Markup map[string]float64
}

// Engine records one provider's bill in a hub's usage ledger, as one hub
// process.
type Engine struct {
	db       *statedb.DB
	provider Provider
	by       string
	settings Settings
	now      func() time.Time
}

// NewEngine returns an engine recording p's bill into db for hub process by.
func NewEngine(db *statedb.DB, p Provider, by string, s Settings) *Engine {
	return &Engine{db: db, provider: p, by: strings.TrimSpace(by), settings: s, now: engineClock()}
}

// defaultClock is the clock SetClock gave the engines made after it; nil, the
// wall clock, in cloop itself.
var defaultClock struct {
	sync.Mutex
	now func() time.Time
}

// SetClock makes every engine made after it in this process read the time
// from now instead of the wall clock. The cloop binary never calls it. It is
// for a test build of the whole CLI (tests/serviceprovider), whose `cloop
// cost cloud sync` has to sync a day as if it were over: a sync never asks
// Cost Management about the day in progress, and a test cannot wait for one
// to end.
func SetClock(now func() time.Time) {
	defaultClock.Lock()
	defer defaultClock.Unlock()
	defaultClock.now = now
}

// engineClock is SetClock's clock, or the wall clock.
func engineClock() func() time.Time {
	defaultClock.Lock()
	defer defaultClock.Unlock()
	if defaultClock.now != nil {
		return defaultClock.now
	}
	return time.Now
}

// WithClock returns e reading time from now, for tests.
func (e *Engine) WithClock(now func() time.Time) *Engine {
	c := *e
	c.now = now
	return &c
}

// EstimateResult says what one pass of estimates did.
type EstimateResult struct {
	// Nodes is how many nodes' records were read.
	Nodes int `json:"nodes"`
	// Recorded is how many estimate events were written.
	Recorded int `json:"recorded"`
	// Hours is the node-hours estimated, Unpriced how many of them the cloud
	// publishes no price for.
	Hours    float64 `json:"hours"`
	Unpriced float64 `json:"unpriced_hours"`
	// Billed is the node-hours not estimated because the cloud's figures
	// stand in for them already.
	Billed float64 `json:"billed_hours"`
	// Waiting are the VM sizes whose price could not be read this pass; their
	// nodes' hours wait for the next.
	Waiting []string `json:"waiting,omitempty"`
}

// priceKey is a VM size in a region.
type priceKey struct{ region, size string }

// priceResult is what a pass knows of a size's price.
type priceResult struct {
	usd    float64
	priced bool
	err    error
}

// Estimate records the hours of every dedicated node that lived in the last
// EstimateHorizon and are not estimated yet.
func (e *Engine) Estimate(ctx context.Context) (EstimateResult, error) {
	var res EstimateResult
	if e == nil || e.db == nil || e.provider == nil {
		return res, errors.New("cloudcost: no ledger or provider to estimate with")
	}
	now := e.now().UTC()
	since := now.Add(-EstimateHorizon).Truncate(time.Hour)
	var nodes []statedb.PoolNodeRow
	if err := e.db.EachNodeLifecycle(since, now, func(n statedb.PoolNodeRow) error {
		nodes = append(nodes, n)
		return nil
	}); err != nil {
		return res, fmt.Errorf("cloudcost: read the dedicated nodes: %w", err)
	}
	res.Nodes = len(nodes)
	prices := map[priceKey]priceResult{}
	for _, n := range nodes {
		k, ok := keyOf(n)
		if !ok {
			continue
		}
		if _, seen := prices[k]; seen {
			continue
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
		prices[k] = e.lookupPrice(ctx, k, now)
	}
	var errs []error
	waiting := map[string]bool{}
	for _, n := range nodes {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		pr := priceResult{}
		if k, ok := keyOf(n); ok {
			pr = prices[k]
			if pr.err != nil {
				if !waiting[k.size+" in "+k.region] {
					waiting[k.size+" in "+k.region] = true
					res.Waiting = append(res.Waiting, k.size+" in "+k.region)
				}
				continue
			}
		}
		if err := e.estimateNode(n, pr, since, now, &res); err != nil {
			errs = append(errs, err)
		}
	}
	for _, pr := range prices {
		if pr.err != nil {
			// One is enough to say the price list could not be read; the
			// sizes it held up are in Waiting.
			errs = append(errs, pr.err)
			break
		}
	}
	return res, errors.Join(errs...)
}

// keyOf is the price a node is estimated at; ok false for a node whose record
// names no size or region.
func keyOf(n statedb.PoolNodeRow) (priceKey, bool) {
	region, size := strings.ToLower(strings.TrimSpace(n.Region)), strings.TrimSpace(n.VMSize)
	if region == "" || size == "" {
		return priceKey{}, false
	}
	return priceKey{region: region, size: size}, true
}

// lookupPrice returns the size's price: cached today, or read from the cloud
// and cached. A price list that cannot be read falls back on the last price
// cached, however old — an estimate at yesterday's price beats none — and
// failing that, the size's nodes wait.
func (e *Engine) lookupPrice(ctx context.Context, k priceKey, now time.Time) priceResult {
	name := e.provider.Name()
	cached, ok, err := e.db.GetCloudPrice(name, k.region, k.size, metering.UnitUSD)
	if err != nil {
		return priceResult{err: err}
	}
	if ok && day(cached.FetchedAt).Equal(day(now)) {
		return priceResult{usd: cached.UnitPrice, priced: cached.Found}
	}
	p, perr := e.provider.Price(ctx, k.region, k.size)
	row := statedb.CloudPrice{Provider: name, Region: k.region, SKU: k.size, Currency: metering.UnitUSD,
		FetchedAt: now, FetchedBy: e.by}
	switch {
	case perr == nil:
		row.UnitPrice, row.Found, row.Meter, row.Product, row.EffectiveAt = p.USDPerHour, true, p.Meter, p.Product, p.EffectiveAt
	case errors.Is(perr, ErrNoPrice):
		row.Found = false
	default:
		if ok {
			return priceResult{usd: cached.UnitPrice, priced: cached.Found}
		}
		return priceResult{err: fmt.Errorf("cloudcost: the price of %s in %s: %w", k.size, k.region, perr)}
	}
	if err := e.db.PutCloudPrice(row); err != nil {
		return priceResult{err: err}
	}
	return priceResult{usd: row.UnitPrice, priced: row.Found}
}

// knownUntil is how far node n's life is known: to when it went, or, while it
// lives, to the last whole hour before it was last seen — never past now.
func knownUntil(n statedb.PoolNodeRow, now time.Time) time.Time {
	if !n.DeletedAt.IsZero() {
		return earliest(n.DeletedAt.UTC(), now)
	}
	seen := n.LastSeenAt
	if seen.IsZero() {
		seen = n.FirstSeenAt
	}
	return earliest(seen.UTC(), now).Truncate(time.Hour)
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func latest(ts ...time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.After(out) {
			out = t
		}
	}
	return out
}

// segment is a stretch of time within one hour.
type segment struct{ from, to time.Time }

// hourSegments splits [from, to) at the hours.
func hourSegments(from, to time.Time) []segment {
	var out []segment
	for t := from; t.Before(to); {
		next := earliest(t.Truncate(time.Hour).Add(time.Hour), to)
		out = append(out, segment{from: t, to: next})
		t = next
	}
	return out
}

// estimateNode records n's hours from where its estimate stands.
func (e *Engine) estimateNode(n statedb.PoolNodeRow, pr priceResult, since, now time.Time, res *EstimateResult) error {
	if n.CreatedAt.IsZero() || strings.TrimSpace(n.PoolID) == "" || strings.TrimSpace(n.NodeUID) == "" {
		return nil
	}
	name := e.provider.Name()
	// Which figures can stand in for the node's hours: the scope's, for a
	// node inside it (its last re-query, or its pool's figure), and its
	// pool's figure for a node of no known resource. A node outside the
	// scope is in no figure the hub reads, and is always estimated.
	scope, pool := "", ""
	switch {
	case e.provider.Covers(n.ResourceID):
		scope, pool = e.provider.Scope(), n.PoolID
	case NormalizeResourceID(n.ResourceID) == "":
		pool = n.PoolID
	}
	var stepErr error
	var events []metering.Event
	var hours, unpriced, billed float64
	inserted, err := e.db.AdvanceCloudEstimate(name, n.PoolID, n.NodeUID, func(st statedb.CloudNodeState) (statedb.CloudNodeWrite, bool) {
		end := knownUntil(n, now)
		start := latest(n.CreatedAt.UTC(), since, st.EstimatedTo)
		if !end.After(start) {
			return statedb.CloudNodeWrite{}, false
		}
		w := statedb.CloudNodeWrite{EstimatedTo: end}
		for _, seg := range hourSegments(start, end) {
			h := seg.to.Sub(seg.from).Hours()
			done, err := st.Billed(scope, pool, day(seg.from))
			if err != nil {
				stepErr = err
				return statedb.CloudNodeWrite{}, false
			}
			if done {
				billed += h
				continue
			}
			ev := metering.Event{
				ID:         metering.EventID(metering.SourceCloudEstimate, name, n.PoolID, n.NodeUID, micros(seg.from)),
				CustomerID: n.CustomerID, ExecutorID: "pool:" + n.PoolID, Kind: metering.KindCloudComputeEstimate,
				Quantity: h, Unit: metering.UnitNodeHours, Source: metering.SourceCloudEstimate, OccurredAt: seg.from,
			}
			if pr.priced {
				ev.UnitPrice = pr.usd
			}
			if err := ev.Validate(); err != nil {
				stepErr = err
				return statedb.CloudNodeWrite{}, false
			}
			events = append(events, ev)
			w.Events = append(w.Events, ev.Row(now, e.by))
			w.Estimates = append(w.Estimates, statedb.CloudEstimate{EventID: ev.ID, NodeName: n.NodeName,
				CustomerID: metering.Bucket(n.CustomerID), ResourceID: NormalizeResourceID(n.ResourceID),
				VMSize: n.VMSize, Region: strings.ToLower(n.Region), From: seg.from, To: seg.to, Hours: h,
				UnitPrice: ev.UnitPrice, Priced: pr.priced, RecordedAt: now})
			hours += h
			if !pr.priced {
				unpriced += h
			}
		}
		return w, true
	})
	if stepErr != nil {
		return stepErr
	}
	if err != nil {
		return fmt.Errorf("cloudcost: estimate node %s of pool %s: %w", n.NodeName, n.PoolID, err)
	}
	r := metering.Count(events, inserted)
	res.Recorded += r.Recorded
	res.Hours += hours
	res.Unpriced += unpriced
	res.Billed += billed
	return nil
}

// micros renders an instant for an event id.
func micros(t time.Time) string { return fmt.Sprint(t.UTC().UnixMicro()) }
