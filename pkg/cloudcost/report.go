package cloudcost

// report.go: what each customer's dedicated nodes cost over a period, for
// `cloop cost cloud report` and the billing that builds on it.
//
// The usage ledger holds the same sums (cloop usage report lists them by kind);
// this report reads the cloud cost record beside it, which says more: which
// days are billed and which are still estimated, which billed days the cloud
// may still revise, the markup apart from the cloud's own figure, and the
// resources behind the provider's overhead.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Day statuses.
const (
	// DayEstimated: the cloud reported nothing for the day yet; its figure is
	// the estimate.
	DayEstimated = "estimated"
	// DayBilledRevisable: the customer has a billed figure for the day, and
	// the day is still asked about again, so the cloud may revise it.
	DayBilledRevisable = "billed_revisable"
	// DayBilled: the customer has a billed figure for the day, and the day
	// was asked about for the last time. A standing estimate beside it — a
	// node outside the scope — is in Estimated.
	DayBilled = "billed"
)

// ReportQuery selects a report.
type ReportQuery struct {
	// Provider is the cloud, "azure" when empty.
	Provider string
	// CustomerID is the customer reported on, metering.ProviderBucket for the
	// provider's own pools, metering.OverheadBucket for its overhead, or ""
	// for all of them.
	CustomerID string
	// From and To bound the period in whole UTC days, [From, To).
	From, To time.Time
	// RequeryDays is the setting in force, which says until when a billed
	// day may change; 0 is 3.
	RequeryDays int
	// MaxLines bounds the overhead lines listed; 0 is 20.
	MaxLines int
}

// Report is the cloud cost of one or more customers over a period.
type Report struct {
	Provider  string         `json:"provider"`
	From      time.Time      `json:"from"`
	To        time.Time      `json:"to"`
	Syncs     []SyncStatus   `json:"syncs"`
	Customers []CustomerCost `json:"customers"`
	// Overhead is the cost no customer could be attributed, when the query
	// asks for it.
	Overhead *Overhead `json:"overhead,omitempty"`
}

// SyncStatus is how a scope's syncs stand.
type SyncStatus struct {
	Scope         string    `json:"scope"`
	LastSuccessAt time.Time `json:"last_success_at,omitempty"`
	LastAttemptAt time.Time `json:"last_attempt_at,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
	// Age is seconds since the last success, or since the first attempt for
	// a scope that never had one.
	Age float64 `json:"age_seconds"`
}

// Money is an amount in one currency, and its USD equivalent as the cloud
// converted it.
type Money struct {
	Currency string  `json:"currency"`
	Amount   float64 `json:"amount"`
	USD      float64 `json:"usd"`
	// USDKnown is false when the cloud gave no USD figure for some of it.
	USDKnown bool `json:"usd_known"`
}

// Estimated is node-hours priced at the cloud's public rate.
type Estimated struct {
	NodeHours float64 `json:"node_hours"`
	USD       float64 `json:"usd"`
	// Unpriced is the node-hours the cloud publishes no price for.
	Unpriced float64 `json:"unpriced_node_hours,omitempty"`
}

func (e *Estimated) addTotal(x Estimated) {
	e.NodeHours += x.NodeHours
	e.USD += x.USD
	e.Unpriced += x.Unpriced
}

// CustomerCost is one customer's cloud cost.
type CustomerCost struct {
	CustomerID string `json:"customer_id"`
	Slug       string `json:"slug,omitempty"`
	Name       string `json:"name,omitempty"`
	// Billed is what the cloud billed for the customer's resources.
	Billed []Money `json:"billed"`
	// Markup is the markup charged on Billed, apart from it.
	Markup []Money `json:"markup"`
	// MarkupPercent is the percentage it was charged at, when one applied
	// throughout.
	MarkupPercent float64 `json:"markup_percent,omitempty"`
	// Estimated is the estimate of the days the cloud has not billed yet.
	Estimated Estimated `json:"estimated"`
	// Replaced is the estimate of the days the cloud has billed, kept to
	// compare with what it billed.
	Replaced Estimated `json:"replaced_estimate"`
	// Days are the period's days that have a figure.
	Days []CostDay `json:"days"`
}

// CostDay is one customer's day.
type CostDay struct {
	Day    time.Time `json:"day"`
	Status string    `json:"status"`
	// RevisableUntil is when the cloud's figure stops being asked about
	// again, for a day DayBilledRevisable.
	RevisableUntil time.Time `json:"revisable_until,omitempty"`
	Billed         []Money   `json:"billed,omitempty"`
	Markup         []Money   `json:"markup,omitempty"`
	Estimated      Estimated `json:"estimated"`
}

// Overhead is the cost no customer could be attributed.
type Overhead struct {
	Billed []Money `json:"billed"`
	// ByReason is the same, by why nobody was attributed it.
	ByReason []ReasonTotal `json:"by_reason"`
	// Lines are the largest of its billed lines.
	Lines []OverheadLine `json:"lines"`
	// MoreLines is how many lines were left out of Lines.
	MoreLines int `json:"more_lines,omitempty"`
}

// ReasonTotal is the overhead of one reason.
type ReasonTotal struct {
	Reason string  `json:"reason"`
	Billed []Money `json:"billed"`
	Lines  int     `json:"lines"`
}

// OverheadLine is one billed line of the overhead.
type OverheadLine struct {
	Day         time.Time `json:"day"`
	ResourceID  string    `json:"resource_id"`
	Reason      string    `json:"reason"`
	CustomerTag string    `json:"customer_tag,omitempty"`
	PoolTag     string    `json:"pool_tag,omitempty"`
	Currency    string    `json:"currency"`
	Cost        float64   `json:"cost"`
}

// addMoney adds an amount to the matching currency.
func addMoney(ms []Money, currency string, amount, usd float64, usdKnown bool) []Money {
	for i := range ms {
		if ms[i].Currency == currency {
			ms[i].Amount += amount
			ms[i].USD += usd
			ms[i].USDKnown = ms[i].USDKnown && usdKnown
			return ms
		}
	}
	ms = append(ms, Money{Currency: currency, Amount: amount, USD: usd, USDKnown: usdKnown})
	sort.Slice(ms, func(i, j int) bool { return ms[i].Currency < ms[j].Currency })
	return ms
}

// ErrEmptyPeriod is a period that ends before it starts.
var ErrEmptyPeriod = errors.New("cloudcost: the period ends before it starts")

// BuildReport reads q's report from db at now.
func BuildReport(db *statedb.DB, q ReportQuery, now time.Time) (Report, error) {
	if db == nil {
		return Report{}, errors.New("cloudcost: no ledger to report from")
	}
	provider := firstNonEmpty(q.Provider, "azure")
	from, to := day(q.From), day(q.To)
	if q.To.After(to) {
		to = to.AddDate(0, 0, 1)
	}
	if !to.After(from) {
		return Report{}, ErrEmptyPeriod
	}
	rep := Report{Provider: provider, From: from, To: to, Customers: []CustomerCost{}}
	syncs, err := db.ListCloudCostSyncs()
	if err != nil {
		return Report{}, err
	}
	for _, s := range syncs {
		if s.Provider != provider {
			continue
		}
		st := SyncStatus{Scope: s.Scope, LastSuccessAt: s.LastSuccessAt, LastAttemptAt: s.LastAttemptAt,
			LastError: s.LastError}
		st.Age = SyncAge(s, now).Seconds()
		rep.Syncs = append(rep.Syncs, st)
	}
	requery := q.RequeryDays
	if requery < 1 {
		requery = DefaultRequeryDays
	}
	revisableFrom := day(now).AddDate(0, 0, -requery)
	days, err := db.ListCloudCostDays(provider, "", from, to)
	if err != nil {
		return Report{}, err
	}
	// A day is asked about for the last time once any scope's sync did.
	final := map[time.Time]bool{}
	for _, d := range days {
		if d.Final() {
			final[d.Day] = true
		}
	}
	estimates, err := db.CloudEstimateTotals(provider, q.CustomerID, from, to)
	if err != nil {
		return Report{}, err
	}
	postings, err := db.CloudPostingTotals(provider, q.CustomerID, from, to)
	if err != nil {
		return Report{}, err
	}
	names := map[string][2]string{
		metering.ProviderBucket: {metering.ProviderBucket, "Provider (pools no customer owns)"},
		metering.OverheadBucket: {metering.OverheadBucket, "Provider overhead (attributed to no customer)"},
	}
	if rows, err := db.ListCustomers(); err == nil {
		for _, c := range rows {
			names[c.ID] = [2]string{c.Slug, c.Name}
		}
	}
	type dayKey struct {
		customer string
		day      time.Time
	}
	byCustomer := map[string]*CustomerCost{}
	byDay := map[dayKey]*CostDay{}
	percents := map[string]map[float64]bool{}
	customer := func(id string) *CustomerCost {
		c := byCustomer[id]
		if c == nil {
			n := names[id]
			c = &CustomerCost{CustomerID: id, Slug: n[0], Name: n[1], Billed: []Money{}, Markup: []Money{}}
			byCustomer[id] = c
		}
		return c
	}
	dayOf := func(id string, d time.Time) *CostDay {
		k := dayKey{id, d}
		cd := byDay[k]
		if cd == nil {
			cd = &CostDay{Day: d, Status: DayEstimated}
			byDay[k] = cd
		}
		return cd
	}
	// A customer's day is billed once a billed figure of its stands, and
	// revisable until the day is asked about for the last time; until then
	// it is estimated. Status is the customer's own: another customer's
	// figures for the day say nothing about this one's.
	billed := func(cd *CostDay) {
		if cd.Status != DayEstimated {
			return
		}
		cd.Status = DayBilled
		if !final[cd.Day] && !cd.Day.Before(revisableFrom) {
			cd.Status = DayBilledRevisable
			cd.RevisableUntil = cd.Day.AddDate(0, 0, requery+1)
		}
	}
	for _, e := range estimates {
		c := customer(e.CustomerID)
		est := Estimated{NodeHours: e.Hours, USD: e.USD, Unpriced: e.UnpricedHours}
		if e.Standing {
			c.Estimated.addTotal(est)
			dayOf(e.CustomerID, e.Day).Estimated.addTotal(est)
		} else {
			c.Replaced.addTotal(est)
		}
	}
	for _, p := range postings {
		if p.CustomerID == metering.OverheadBucket && q.CustomerID != metering.OverheadBucket {
			continue // reported as the overhead below
		}
		c := customer(p.CustomerID)
		cd := dayOf(p.CustomerID, p.Day)
		billed(cd)
		switch p.Kind {
		case metering.KindCloudCostActual:
			c.Billed = addMoney(c.Billed, p.Currency, p.Amount, p.USD, p.USDKnown)
			cd.Billed = addMoney(cd.Billed, p.Currency, p.Amount, p.USD, p.USDKnown)
		case metering.KindCloudCostMarkup:
			c.Markup = addMoney(c.Markup, p.Currency, p.Amount, p.USD, p.USDKnown)
			cd.Markup = addMoney(cd.Markup, p.Currency, p.Amount, p.USD, p.USDKnown)
			if percents[p.CustomerID] == nil {
				percents[p.CustomerID] = map[float64]bool{}
			}
			percents[p.CustomerID][p.MarkupMin] = true
			percents[p.CustomerID][p.MarkupMax] = true
		}
	}
	for id, c := range byCustomer {
		if len(percents[id]) == 1 {
			for pct := range percents[id] {
				c.MarkupPercent = pct
			}
		}
		for k, d := range byDay {
			if k.customer == id {
				c.Days = append(c.Days, *d)
			}
		}
		sort.Slice(c.Days, func(i, j int) bool { return c.Days[i].Day.Before(c.Days[j].Day) })
		rep.Customers = append(rep.Customers, *c)
	}
	sort.Slice(rep.Customers, func(i, j int) bool {
		a, b := rep.Customers[i], rep.Customers[j]
		if ra, rb := reportRank(a.CustomerID), reportRank(b.CustomerID); ra != rb {
			return ra < rb
		}
		if a.Slug != b.Slug {
			return a.Slug < b.Slug
		}
		return a.CustomerID < b.CustomerID
	})
	if q.CustomerID == "" || q.CustomerID == metering.OverheadBucket {
		o, err := overhead(db, provider, from, to, q.MaxLines)
		if err != nil {
			return Report{}, err
		}
		rep.Overhead = &o
	}
	return rep, nil
}

// reportRank orders customers before the provider's own pools.
func reportRank(id string) int {
	switch id {
	case metering.ProviderBucket:
		return 1
	case metering.OverheadBucket:
		return 2
	}
	return 0
}

// overhead reads the provider's overhead over [from, to): what the standing
// postings hold, and the billed lines behind it.
func overhead(db *statedb.DB, provider string, from, to time.Time, maxLines int) (Overhead, error) {
	if maxLines <= 0 {
		maxLines = 20
	}
	o := Overhead{Billed: []Money{}, ByReason: []ReasonTotal{}, Lines: []OverheadLine{}}
	postings, err := db.CloudPostingTotals(provider, metering.OverheadBucket, from, to)
	if err != nil {
		return o, err
	}
	for _, p := range postings {
		if p.Kind == metering.KindCloudCostActual {
			o.Billed = addMoney(o.Billed, p.Currency, p.Amount, p.USD, p.USDKnown)
		}
	}
	totals, err := db.CloudLineTotals(provider, metering.OverheadBucket, from, to)
	if err != nil {
		return o, err
	}
	reasons := map[string]*ReasonTotal{}
	var order []string
	lines := 0
	for _, t := range totals {
		r := reasons[t.Attribution]
		if r == nil {
			r = &ReasonTotal{Reason: t.Attribution, Billed: []Money{}}
			reasons[t.Attribution] = r
			order = append(order, t.Attribution)
		}
		r.Billed = addMoney(r.Billed, t.Currency, t.Cost, t.CostUSD, t.USDKnown)
		r.Lines += t.Lines
		lines += t.Lines
	}
	for _, k := range order {
		o.ByReason = append(o.ByReason, *reasons[k])
	}
	largest, err := db.LargestCloudLines(provider, metering.OverheadBucket, from, to, maxLines)
	if err != nil {
		return o, err
	}
	for _, l := range largest {
		o.Lines = append(o.Lines, OverheadLine{Day: l.Day, ResourceID: l.ResourceID, Reason: l.Attribution,
			CustomerTag: l.CustomerTag, PoolTag: l.PoolTag, Currency: l.Currency, Cost: l.Cost})
	}
	o.MoreLines = lines - len(o.Lines)
	return o, nil
}

// SyncAge is how stale s is at now: since its last success, or since its first
// attempt for one that never succeeded.
func SyncAge(s statedb.CloudCostSync, now time.Time) time.Duration {
	since := s.LastSuccessAt
	if since.IsZero() {
		since = s.FirstAttemptAt
	}
	if since.IsZero() || now.Before(since) {
		return 0
	}
	return now.Sub(since)
}

// StaleAfter is how old the last successful sync may be before hub doctor
// fails the hub: two days of the default interval.
const StaleAfter = 48 * time.Hour

// FormatMoney renders an amount for a terminal: "€12.34"-style for the
// currencies with a sign, "12.34 SEK" for the rest.
func FormatMoney(currency string, amount float64) string {
	sign := map[string]string{"usd": "$", "eur": "€", "gbp": "£", "jpy": "¥"}[strings.ToLower(currency)]
	neg := ""
	if amount < 0 {
		neg, amount = "-", -amount
	}
	format := "%.2f"
	if amount != 0 && amount < 0.01 {
		format = "%.4f"
	}
	if sign != "" {
		return neg + sign + fmt.Sprintf(format, amount)
	}
	return neg + fmt.Sprintf(format, amount) + " " + strings.ToUpper(currency)
}
