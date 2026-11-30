package cloudcost

// sync.go: the actual half — what the cloud billed each day, attributed,
// recorded, and put in the place of the day's estimates.
//
// # Which days
//
// The cloud's billing reports a day late and revises it for days after, so
// every sync asks about the last RequeryDays days again, and a sync after a gap
// starts RequeryDays before the end of the last successful one, so each day is
// asked about that many times however the syncs fall. The first sync asks about
// BackfillDays. Today is never asked about: its figures are still coming in,
// and its estimates are the better guess until tomorrow.
//
// # Whose it is
//
// The hub's own record decides first: a billed resource that is the scale set
// (or the machine) the hub recorded a pool's nodes on that day goes to the
// pool's customer that day, whatever its tags say ("record"). Re-tagging a
// customer's nodes cannot move their cost.
//
// Any other line carries the resource's cloop-customer and cloop-pool tags,
// which the executor controller's provisioner puts on what it creates. The tags
// say whose the resource is; the hub's own record says whose the pool was on
// that day — the customer its nodes were recorded for (node_lifecycle), or,
// with no node that day, the pool's owner now. A line goes to a customer only
// when the two agree:
//
//   - a pool tag naming a pool the hub knows goes to that pool's customer that
//     day (attribution "tags" when a customer tag agrees, "pool" without one);
//     a customer tag that names somebody else (tag_mismatch), a pool whose nodes
//     belonged to two customers that day (pool_moved) and a pool the hub has
//     no record of (unknown_pool) go to nobody;
//   - a customer tag alone goes to that customer if the hub knows it
//     ("customer"), "provider" to the provider's own usage, and anything else
//     to nobody (unknown_customer);
//   - a resource with neither tag goes to nobody (untagged), as does one whose
//     tags changed during the day in a way the answer does not untangle
//     (ambiguous).
//
// "Nobody" is the provider's overhead (metering.OverheadBucket): recorded and
// reported as such, never spread over the customers, so a customer is billed
// only for what is provably theirs and the provider sees what it carries.
//
// # How a day is recorded
//
// Per day, in one transaction (statedb.ApplyCloudDay): the day's billed lines
// replace what the last sync read; the ledger's figure for each customer, pool
// and currency — the actual, and the markup beside it — is compared with what
// it holds, and a figure that changed is reversed and posted again.
//
// Estimates are replaced by the figures that match them: a pool's estimates of
// the day as soon as the day's figures name the pool, for its nodes inside the
// scope or of no known resource (a node outside the scope is not in its
// figures). On the day's last re-query the estimates no figure matched are
// replaced too, for the nodes inside the scope — the cloud has said all it
// will about the day, and what it did not attribute to the pool is the
// provider's overhead, not the customer's estimate. A day the cloud never
// reported keeps its estimates, and a sync that finds nothing for a day keeps
// its lines and whatever was posted, so an empty answer never reverses a
// figure to nothing.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Defaults of Settings.
const (
	DefaultRequeryDays  = 3
	DefaultBackfillDays = 31
	// MaxBackfillDays bounds how far back any sync asks; with
	// metering.CloudCostMinKeep it keeps every sync inside the window whose
	// record the janitor keeps.
	MaxBackfillDays = 62
)

// amountEpsilon is the difference below which two figures are the same: far
// below the smallest unit any currency bills in.
const amountEpsilon = 1e-6

// SyncOptions shape one sync.
type SyncOptions struct {
	// Days asks about this many past days, whatever the window would be.
	Days int
	// DryRun reads and attributes the cloud's figures and writes nothing.
	DryRun bool
}

// SyncResult says what one sync did.
type SyncResult struct {
	Provider string    `json:"provider"`
	Scope    string    `json:"scope"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	DryRun   bool      `json:"dry_run,omitempty"`
	// Lines is how many billed lines the cloud reported.
	Lines int `json:"lines"`
	// Days are the days asked about.
	Days []DayResult `json:"days"`
	// Reversed is how many estimates were replaced, Posted and Withdrawn how
	// many figures were posted and reversed.
	Reversed  int `json:"estimates_replaced"`
	Posted    int `json:"posted"`
	Withdrawn int `json:"withdrawn"`
	// Unattributed is the provider's overhead the cloud billed on the days
	// asked about, by currency.
	Unattributed map[string]float64 `json:"unattributed"`
	Throttled    int                `json:"throttled"`
	Notes        []string           `json:"notes,omitempty"`
}

// DayResult is one day of a sync.
type DayResult struct {
	Day time.Time `json:"day"`
	// Lines is how many billed lines the day has.
	Lines int `json:"lines"`
	// Covered says the cloud reported figures for the day; Final that it
	// was asked about for the last time.
	Covered bool `json:"covered"`
	Final   bool `json:"final,omitempty"`
	// Customers are the day's figures, by customer, currency and kind.
	Customers []DayFigure `json:"customers"`
}

// DayFigure is one customer's billed figure on a day.
type DayFigure struct {
	CustomerID string  `json:"customer_id"`
	PoolID     string  `json:"pool_id,omitempty"`
	Currency   string  `json:"currency"`
	Kind       string  `json:"kind"`
	Amount     float64 `json:"amount"`
	USDRate    float64 `json:"usd_rate,omitempty"`
}

// requery and backfill are the settings, defaulted.
func (s Settings) requery() int {
	if s.RequeryDays < 1 || s.RequeryDays > 14 {
		return DefaultRequeryDays
	}
	return s.RequeryDays
}

func (s Settings) backfill() int {
	if s.BackfillDays < 1 || s.BackfillDays > MaxBackfillDays {
		return DefaultBackfillDays
	}
	return s.BackfillDays
}

// window is the days a sync asks about at now, [from, to). unfinal is the
// earliest day the scope reported figures for and that was not yet asked
// about for the last time, zero for none: the window reaches back to it, so
// every such day gets its last re-query however the syncs before fell.
func (e *Engine) window(now time.Time, last statedb.CloudCostSync, hadLast bool, days int, unfinal time.Time) (time.Time, time.Time) {
	today := day(now)
	requery, backfill := e.settings.requery(), e.settings.backfill()
	var from time.Time
	switch {
	case days > 0:
		from = today.AddDate(0, 0, -days)
	case !hadLast || last.LastSuccessAt.IsZero() || last.LastTo.IsZero():
		from = today.AddDate(0, 0, -backfill)
	default:
		// The last RequeryDays days, and after a gap the days the last sync
		// asked about that have not yet been asked RequeryDays times: with a
		// sync a day, each day is asked about RequeryDays times.
		from = today.AddDate(0, 0, -requery)
		if gap := last.LastTo.AddDate(0, 0, -(requery - 1)); gap.Before(from) {
			from = gap
		}
	}
	if !unfinal.IsZero() && unfinal.Before(from) && days <= 0 {
		from = unfinal
	}
	if floor := today.AddDate(0, 0, -MaxBackfillDays); from.Before(floor) {
		from = floor
	}
	if !from.Before(today) {
		from = today.AddDate(0, 0, -1)
	}
	return from, today
}

// Sync asks the cloud what it billed on the days the window holds, attributes
// it and records it, replacing the estimates it matches.
func (e *Engine) Sync(ctx context.Context, opts SyncOptions) (SyncResult, error) {
	if e == nil || e.db == nil || e.provider == nil {
		return SyncResult{}, errors.New("cloudcost: no ledger or provider to sync")
	}
	name, scope := e.provider.Name(), e.provider.Scope()
	res := SyncResult{Provider: name, Scope: scope, DryRun: opts.DryRun, Unattributed: map[string]float64{}}
	now := e.now().UTC()
	last, hadLast, err := e.db.GetCloudCostSync(name, scope)
	if err != nil {
		return res, err
	}
	unfinal, _, err := e.db.EarliestUnfinalCloudDay(name, scope, day(now).AddDate(0, 0, -MaxBackfillDays))
	if err != nil {
		return res, err
	}
	res.From, res.To = e.window(now, last, hadLast, opts.Days, unfinal)
	if !opts.DryRun {
		if err := e.db.RecordCloudCostAttempt(name, scope, now, e.by); err != nil {
			return res, err
		}
	}
	err = e.sync(ctx, now, &res, opts.DryRun)
	if err != nil && ctx.Err() != nil {
		// What was recorded before stands; the rest is the next sync's.
		err = fmt.Errorf("cloudcost: the sync was interrupted (the hub process stopped, or stopped leading its "+
			"cluster): %w", ctx.Err())
	}
	if !opts.DryRun {
		outcome := hubmetrics.CloudCostSyncOK
		var retryAt time.Time
		var throttled *ThrottledError
		switch {
		case errors.As(err, &throttled):
			outcome = hubmetrics.CloudCostSyncThrottled
			retryAt = e.now().UTC().Add(throttled.RetryAfter)
		case err != nil:
			outcome = hubmetrics.CloudCostSyncError
		}
		hubmetrics.CloudCostSyncs.Inc(name, outcome)
		if rerr := e.db.RecordCloudCostOutcome(name, scope, now, e.now().UTC(), err, res.From, res.To, res.Lines,
			res.Throttled, retryAt); rerr != nil && err == nil {
			err = rerr
		}
	}
	return res, err
}

// sync is Sync's work.
func (e *Engine) sync(ctx context.Context, now time.Time, res *SyncResult, dryRun bool) error {
	costs, err := e.provider.Costs(ctx, res.From, res.To)
	res.Throttled = costs.Throttled
	res.Notes = append(res.Notes, costs.Notes...)
	if err != nil {
		return err
	}
	res.Lines = len(costs.Lines)
	att, err := e.attributor(res.From, res.To)
	if err != nil {
		return err
	}
	byDay := map[time.Time][]CostLine{}
	for _, l := range costs.Lines {
		d := day(l.Day)
		byDay[d] = append(byDay[d], l)
	}
	// The oldest day a sync normally asks about: asked about for the last
	// time now. One older than that is in the window only after a gap, and
	// asked for the last time too.
	requeryFloor := day(now).AddDate(0, 0, -e.settings.requery())
	var errs []error
	for d := res.From; d.Before(res.To); d = d.AddDate(0, 0, 1) {
		if err := ctx.Err(); err != nil {
			return err
		}
		lines := att.attributeAll(d, byDay[d])
		// A day is the cloud's once it reported anything for it, and final
		// when that day is asked about for the last time. A day the cloud
		// never reported keeps its estimates: no figure came to replace them.
		atFloor := !d.After(requeryFloor)
		dr := DayResult{Day: d, Lines: len(lines), Covered: len(lines) > 0, Final: len(lines) > 0 && atFloor}
		wants := e.figures(lines)
		for _, w := range wants {
			dr.Customers = append(dr.Customers, DayFigure{CustomerID: w.CustomerID, PoolID: w.PoolID,
				Currency: w.Currency, Kind: w.Kind, Amount: w.Amount, USDRate: w.USDRate})
			if w.CustomerID == metering.OverheadBucket && w.Kind == metering.KindCloudCostActual {
				res.Unattributed[w.Currency] += w.Amount
			}
		}
		res.Days = append(res.Days, dr)
		if dryRun {
			continue
		}
		if err := e.applyDay(d, now, lines, atFloor, att, res); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ── attribution ───────────────────────────────────────────────────────────────

// nodeKey is one node of one pool.
type nodeKey struct{ pool, uid string }

// attributor knows what the hub knows of the customers, pools and nodes.
type attributor struct {
	customers map[string]bool
	// pools is each pool's owner now, "" for none; a pool missing is one the
	// hub has no record of.
	pools map[string]string
	// onDay is the customers each pool's nodes were recorded for, per day.
	onDay map[string]map[time.Time]map[string]bool
	// machines is, per day, the pools whose nodes the hub recorded on each
	// cloud resource: the node's machine, and the scale set it belongs to.
	machines map[time.Time]map[string]map[string]bool
	// resources is each node's cloud resource ID as the hub has it now.
	resources map[nodeKey]string
}

// scaleSetOf is the scale set a VM scale set instance's resource ID belongs
// to, "" for any other resource.
func scaleSetOf(id string) string {
	const vmss, vm = "/virtualmachinescalesets/", "/virtualmachines/"
	i := strings.Index(id, vmss)
	if i < 0 {
		return ""
	}
	rest := id[i+len(vmss):]
	j := strings.Index(rest, vm)
	if j <= 0 {
		return ""
	}
	return id[:i+len(vmss)+j]
}

// attributor reads the hub's record for [from, to).
func (e *Engine) attributor(from, to time.Time) (*attributor, error) {
	a := &attributor{customers: map[string]bool{}, pools: map[string]string{},
		onDay: map[string]map[time.Time]map[string]bool{}, machines: map[time.Time]map[string]map[string]bool{},
		resources: map[nodeKey]string{}}
	customers, err := e.db.ListCustomers()
	if err != nil {
		return nil, fmt.Errorf("cloudcost: read the hub's customers: %w", err)
	}
	for _, c := range customers {
		a.customers[c.ID] = true
	}
	pools, err := e.db.ListExecutorPools()
	if err != nil {
		return nil, fmt.Errorf("cloudcost: read the hub's executor pools: %w", err)
	}
	for _, p := range pools {
		a.pools[p.ID] = strings.TrimSpace(p.CustomerID)
	}
	// From the earliest day a standing estimate of the window can be of: a
	// node's resource ID is read for every estimate a sync may replace.
	err = e.db.EachNodeLifecycle(from, to, func(n statedb.PoolNodeRow) error {
		id := NormalizeResourceID(n.ResourceID)
		if id != "" {
			a.resources[nodeKey{n.PoolID, n.NodeUID}] = id
		}
		end := n.DeletedAt
		if end.IsZero() || end.After(to) {
			end = to
		}
		for d := day(latest(n.CreatedAt, from)); d.Before(end); d = d.AddDate(0, 0, 1) {
			byDay := a.onDay[n.PoolID]
			if byDay == nil {
				byDay = map[time.Time]map[string]bool{}
				a.onDay[n.PoolID] = byDay
			}
			if byDay[d] == nil {
				byDay[d] = map[string]bool{}
			}
			byDay[d][strings.TrimSpace(n.CustomerID)] = true
			if id == "" {
				continue
			}
			if a.machines[d] == nil {
				a.machines[d] = map[string]map[string]bool{}
			}
			// A node's own machine is its own. Its scale set is the pool's
			// only when the aks provisioner made it, one per pool: a node an
			// operator labelled may sit in a scale set others share.
			machines := []string{id}
			if strings.EqualFold(strings.TrimSpace(n.Provisioner), "aks") {
				machines = append(machines, scaleSetOf(id))
			}
			for _, m := range machines {
				if m == "" {
					continue
				}
				if a.machines[d][m] == nil {
					a.machines[d][m] = map[string]bool{}
				}
				a.machines[d][m][n.PoolID] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("cloudcost: read the dedicated nodes: %w", err)
	}
	return a, nil
}

// ownerOn is pool's customer on day d by the hub's record, and whether the
// record names exactly one; known is false for a pool the hub has no record
// of.
func (a *attributor) ownerOn(pool string, d time.Time) (owner string, one, known bool) {
	owners := a.onDay[pool][d]
	if len(owners) == 0 {
		owner, known := a.pools[pool]
		return owner, known, known
	}
	if len(owners) > 1 {
		return "", false, true
	}
	for o := range owners {
		owner = o
	}
	return owner, true, true
}

// attribute says whom l, billed on day d, goes to, and why.
func (a *attributor) attribute(d time.Time, l CostLine) (customer, pool, why string) {
	// The hub's record of the machines first: a resource it recorded one
	// pool's nodes on that day is that pool's, whatever its tags say.
	if pools := a.machines[d][NormalizeResourceID(l.ResourceID)]; len(pools) == 1 {
		var p string
		for x := range pools {
			p = x
		}
		owner, one, _ := a.ownerOn(p, d)
		now, known := a.pools[p]
		switch {
		case !one:
			return metering.OverheadBucket, "", AttrPoolMoved
		case !known || now == owner:
			return metering.Bucket(owner), p, AttrRecord
		}
		// The nodes were recorded for a customer the pool no longer has: a
		// pool moved while its nodes stayed, whose record cannot say when.
		// The tags decide, against that record, and a disagreement is
		// nobody's.
	}
	ctag, ptag := strings.TrimSpace(l.CustomerTag), strings.TrimSpace(l.PoolTag)
	if l.Ambiguous {
		return metering.OverheadBucket, "", AttrAmbiguous
	}
	if ptag != "" {
		owner, one, known := a.ownerOn(ptag, d)
		switch {
		case !known:
			return metering.OverheadBucket, "", AttrUnknownPool
		case !one:
			return metering.OverheadBucket, "", AttrPoolMoved
		}
		if ctag == "" {
			return metering.Bucket(owner), ptag, AttrPool
		}
		want := ctag
		if want == TagCustomerProvider {
			want = ""
		}
		if want != owner {
			return metering.OverheadBucket, "", AttrTagMismatch
		}
		return metering.Bucket(owner), ptag, AttrTags
	}
	switch {
	case ctag == "":
		return metering.OverheadBucket, "", AttrUntagged
	case ctag == TagCustomerProvider:
		return metering.ProviderBucket, "", AttrCustomer
	case a.customers[ctag]:
		return ctag, "", AttrCustomer
	}
	return metering.OverheadBucket, "", AttrUnknownCustomer
}

// attributeAll attributes day d's lines.
func (a *attributor) attributeAll(d time.Time, lines []CostLine) []statedb.CloudCostLine {
	out := make([]statedb.CloudCostLine, 0, len(lines))
	for _, l := range lines {
		customer, pool, why := a.attribute(d, l)
		out = append(out, statedb.CloudCostLine{ResourceID: NormalizeResourceID(l.ResourceID),
			CustomerTag: strings.TrimSpace(l.CustomerTag), PoolTag: strings.TrimSpace(l.PoolTag),
			Currency: metering.CurrencyUnit(l.Currency), Cost: l.Cost, CostUSD: l.CostUSD, USDKnown: l.USDKnown,
			CustomerID: customer, PoolID: pool, Attribution: why})
	}
	return out
}

// resourceOf is the cloud resource of an estimate's node: as the hub has it
// now, or as it had it when the estimate was made.
func (a *attributor) resourceOf(est statedb.CloudEstimate) string {
	if id := a.resources[nodeKey{est.PoolID, est.NodeUID}]; id != "" {
		return id
	}
	return est.ResourceID
}

// ── figures ───────────────────────────────────────────────────────────────────

// figure is what the ledger should hold for one customer, pool, currency and
// kind on a day.
type figure struct {
	CustomerID, PoolID, Currency, Kind string
	Amount, USDRate, MarkupPercent     float64
}

func (f figure) key() string {
	return f.CustomerID + "\x00" + f.PoolID + "\x00" + f.Currency + "\x00" + f.Kind
}

// figures sums a day's attributed lines into the ledger's figures: the actual
// per customer, pool and currency, and a markup beside each for a customer
// charged one.
func (e *Engine) figures(lines []statedb.CloudCostLine) []figure {
	type sum struct {
		cost, usd float64
		known     bool
	}
	sums := map[string]*sum{}
	base := map[string]figure{}
	var order []string
	for _, l := range lines {
		if l.Currency == "" {
			continue
		}
		f := figure{CustomerID: l.CustomerID, PoolID: l.PoolID, Currency: l.Currency, Kind: metering.KindCloudCostActual}
		k := f.key()
		s := sums[k]
		if s == nil {
			s = &sum{known: true}
			sums[k] = s
			base[k] = f
			order = append(order, k)
		}
		s.cost += l.Cost
		s.usd += l.CostUSD
		s.known = s.known && l.USDKnown
	}
	var out []figure
	for _, k := range order {
		f, s := base[k], sums[k]
		f.Amount = s.cost
		f.USDRate = usdRate(f.Currency, s.cost, s.usd, s.known)
		out = append(out, f)
		pct := e.settings.Markup[f.CustomerID]
		if pct > 0 && f.CustomerID != metering.ProviderBucket && f.CustomerID != metering.OverheadBucket {
			m := f
			m.Kind = metering.KindCloudCostMarkup
			m.Amount = f.Amount * pct / 100
			m.MarkupPercent = pct
			out = append(out, m)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out
}

// usdRate is USD per unit of currency, as the cloud converted it: 1 for usd,
// the cloud's own ratio when it gave a USD figure for every line, 0 otherwise.
func usdRate(currency string, cost, usd float64, known bool) float64 {
	if currency == metering.UnitUSD {
		return 1
	}
	if !known || cost == 0 {
		return 0
	}
	r := usd / cost
	if math.IsNaN(r) || math.IsInf(r, 0) || r < 0 {
		return 0
	}
	return r
}

// same reports whether two figures are equal for the ledger's purposes.
func same(a, b float64) bool { return math.Abs(a-b) <= amountEpsilon }

// ── recording a day ───────────────────────────────────────────────────────────

// applyDay records day d from lines, what this scope's sync found for it.
//
// The day's billed lines are the union of every scope's: this scope's lines
// supersede what any scope reported for the resources this scope covers, and
// another scope's lines outside it stand, so a hub whose scope changed, or two
// scopes the members of a cluster disagree on, neither double nor drop a
// figure. The ledger's figures follow that union. A sync that found nothing
// for the day changes neither.
//
// Estimates are replaced by the figures that match them: those of a pool the
// day's lines name, for nodes inside the scope or of no known resource; and,
// when the day — reported by the cloud at some sync — is asked about for the
// last time (atFloor), every remaining one of a node inside the scope.
func (e *Engine) applyDay(d, now time.Time, lines []statedb.CloudCostLine, atFloor bool, att *attributor, res *SyncResult) error {
	name, scope := e.provider.Name(), e.provider.Scope()
	var events []metering.Event
	var stepErr error
	var reversed, posted, withdrawn int
	inserted, err := e.db.ApplyCloudDay(name, scope, d, func(st statedb.CloudDayState) (statedb.CloudDayWrite, bool) {
		events, reversed, posted, withdrawn = nil, 0, 0, 0
		w := statedb.CloudDayWrite{Day: st.Day}
		w.Day.Provider, w.Day.Scope, w.Day.Day = name, scope, d
		w.Day.SyncedAt = now
		covered := len(lines) > 0 || st.Day.Covered()
		final := covered && atFloor
		changed := false
		union := st.Lines
		if len(lines) > 0 {
			union = nil
			reported := map[string]bool{}
			for _, l := range lines {
				l.Provider, l.Scope, l.Day, l.SyncedAt = name, scope, d, now
				union = append(union, l)
				reported[l.ResourceID] = true
			}
			for _, l := range st.Lines {
				// Another scope's line stands for a resource outside this
				// scope that this sync did not report itself.
				if l.Scope != scope && !e.provider.Covers(l.ResourceID) && !reported[l.ResourceID] {
					union = append(union, l)
				}
			}
			w.ReplaceLines, w.Lines = true, union
			w.Day.Lines = len(lines)
			have := map[string]statedb.CloudPosting{}
			for _, p := range st.Postings {
				have[p.Key()] = p
			}
			want := map[string]figure{}
			for _, f := range e.figures(union) {
				want[f.key()] = f
			}
			keys := make([]string, 0, len(have)+len(want))
			for k := range have {
				keys = append(keys, k)
			}
			for k := range want {
				if _, ok := have[k]; !ok {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				h, hok := have[k]
				f, fok := want[k]
				if hok && fok && h.EventID != "" && same(h.Amount, f.Amount) && same(h.USDRate, f.USDRate) {
					continue // the ledger holds this figure already
				}
				if hok && !fok && h.EventID == "" {
					continue // withdrawn before, still absent
				}
				if hok && fok && h.EventID == "" && same(f.Amount, 0) {
					continue // nothing then, nothing now
				}
				p := h
				if !hok {
					p = statedb.CloudPosting{Provider: name, Day: d, CustomerID: f.CustomerID, PoolID: f.PoolID,
						Currency: f.Currency, Kind: f.Kind}
				}
				p.Scope = scope
				if h.EventID != "" {
					ev := e.reversal(h.EventID, h.Kind, h.CustomerID, h.PoolID, h.Currency, -h.Amount, h.USDRate, d)
					if err := ev.Validate(); err != nil {
						stepErr = err
						return statedb.CloudDayWrite{}, false
					}
					events = append(events, ev)
					withdrawn++
				}
				p.Revision++
				p.PostedAt = now
				p.EventID, p.Amount, p.USDRate, p.MarkupPercent = "", 0, 0, 0
				if fok && !same(f.Amount, 0) {
					ev := metering.Event{
						ID: metering.EventID(metering.SourceCloudBilling, name, strconv.FormatInt(d.Unix(), 10),
							f.CustomerID, f.PoolID, f.Currency, f.Kind, "rev", strconv.Itoa(p.Revision)),
						CustomerID: f.CustomerID, ExecutorID: poolExecutor(f.PoolID), Kind: f.Kind, Quantity: f.Amount,
						Unit: f.Currency, UnitPrice: f.USDRate, Source: metering.SourceCloudBilling, OccurredAt: d,
					}
					if err := ev.Validate(); err != nil {
						stepErr = err
						return statedb.CloudDayWrite{}, false
					}
					events = append(events, ev)
					p.EventID, p.Amount, p.USDRate, p.MarkupPercent = ev.ID, f.Amount, f.USDRate, f.MarkupPercent
					posted++
				}
				w.Postings = append(w.Postings, p)
				changed = true
			}
		}
		// The pools the day's figures name: their estimates are replaced.
		matched := map[string]bool{}
		for _, l := range union {
			if l.PoolID != "" {
				matched[l.PoolID] = true
			}
		}
		for _, est := range st.Estimates {
			resource := att.resourceOf(est)
			inScope := e.provider.Covers(resource)
			switch {
			case matched[est.PoolID] && (inScope || resource == ""):
			case final && inScope:
			default:
				continue
			}
			ev := e.reversal(est.EventID, metering.KindCloudComputeEstimate, est.CustomerID, est.PoolID,
				metering.UnitNodeHours, -est.Hours, est.UnitPrice, est.From)
			if err := ev.Validate(); err != nil {
				stepErr = err
				return statedb.CloudDayWrite{}, false
			}
			events = append(events, ev)
			w.Reversed = append(w.Reversed, statedb.CloudEstimateReversal{EventID: est.EventID, ReversalID: ev.ID,
				At: now, Scope: scope})
			reversed++
			changed = true
		}
		if len(lines) > 0 && w.Day.CoveredAt.IsZero() {
			w.Day.CoveredAt = now
		}
		if final && w.Day.FinalAt.IsZero() {
			w.Day.FinalAt = now
		}
		if changed {
			w.Day.Revision++
		}
		for _, ev := range events {
			w.Events = append(w.Events, ev.Row(now, e.by))
		}
		return w, true
	})
	if stepErr != nil {
		return stepErr
	}
	if err != nil {
		return fmt.Errorf("cloudcost: record %s: %w", d.Format("2006-01-02"), err)
	}
	metering.Count(events, inserted)
	res.Reversed += reversed
	res.Posted += posted
	res.Withdrawn += withdrawn
	return nil
}

// reversal is the event answering event id with the opposite quantity: of the
// same kind, customer, pool and unit, at the same time and price, so the
// rollups' buckets net out where the original landed.
func (e *Engine) reversal(id, kind, customer, pool, unit string, quantity, price float64, at time.Time) metering.Event {
	return metering.Event{
		ID:         metering.EventID(metering.SourceCloudBilling, "reversal", id),
		CustomerID: customer, ExecutorID: poolExecutor(pool), Kind: kind, Quantity: quantity, Unit: unit,
		UnitPrice: price, Source: metering.SourceCloudBilling, OccurredAt: at,
	}
}

// poolExecutor is the executor id usage of a pool is recorded under.
func poolExecutor(pool string) string {
	if strings.TrimSpace(pool) == "" {
		return ""
	}
	return "pool:" + pool
}

// ResolveMarkup maps markup_percent's keys — customers' slugs or IDs — to
// customer IDs. problems names the keys that name no customer of db's, and the
// customers two keys name with different percentages, whose markup is not
// charged: which of two values was meant is not the hub's to guess.
func ResolveMarkup(db *statedb.DB, markup map[string]float64) (map[string]float64, []string, error) {
	out := map[string]float64{}
	if len(markup) == 0 {
		return out, nil, nil
	}
	customers, err := db.ListCustomers()
	if err != nil {
		return nil, nil, fmt.Errorf("cloudcost: read the hub's customers: %w", err)
	}
	keys := make([]string, 0, len(markup))
	for k := range markup {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var problems []string
	conflicted := map[string]bool{}
	for _, raw := range keys {
		k, v := strings.TrimSpace(raw), markup[raw]
		found := ""
		for _, c := range customers {
			if c.ID == k || strings.EqualFold(c.Slug, k) {
				found = c.ID
				break
			}
		}
		switch {
		case found == "":
			problems = append(problems, fmt.Sprintf("%s names no customer", k))
		case conflicted[found]:
		default:
			if prev, ok := out[found]; ok && prev != v {
				problems = append(problems, fmt.Sprintf("%s is named twice, at %g%% and %g%%", found, prev, v))
				conflicted[found] = true
				delete(out, found)
				continue
			}
			out[found] = v
		}
	}
	return out, problems, nil
}
