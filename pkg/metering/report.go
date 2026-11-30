package metering

// report.go: what a customer used over a period, for `cloop usage report` and
// the billing that builds on it.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Query selects a report.
type Query struct {
	// CustomerID is the customer whose usage is reported, ProviderBucket for
	// the provider's own, or "" for every customer's.
	CustomerID string
	// From and To bound the period, [From, To). Taken to whole hours: From
	// down, To up.
	From, To time.Time
	// HourlyMaxAge is how long hourly rollups are kept (Retention). The
	// part of a period before then is counted in whole UTC days. Zero is
	// DefaultHourlyMaxAge; negative keeps them all.
	HourlyMaxAge time.Duration
}

// Report is the usage of one or more customers over a period.
type Report struct {
	From      time.Time       `json:"from"`
	To        time.Time       `json:"to"`
	Customers []CustomerUsage `json:"customers"`
	// AmountUSD is the sum of every customer's amount.
	AmountUSD float64 `json:"amount_usd"`
	// Notes say how the period was read, when it was not as asked.
	Notes []string `json:"notes,omitempty"`
}

// CustomerUsage is one customer's usage.
type CustomerUsage struct {
	CustomerID string `json:"customer_id"`
	Slug       string `json:"slug,omitempty"`
	Name       string `json:"name,omitempty"`
	// Usage is the customer's totals per kind.
	Usage     []KindUsage `json:"usage"`
	AmountUSD float64     `json:"amount_usd"`
	// Projects breaks the totals down by project; usage of no project is
	// under the empty project.
	Projects []ProjectUsage `json:"projects"`
}

// KindUsage is the total of one kind.
type KindUsage struct {
	Kind      string  `json:"kind"`
	Unit      string  `json:"unit"`
	Quantity  float64 `json:"quantity"`
	AmountUSD float64 `json:"amount_usd"`
	Events    int64   `json:"events"`
}

// ProjectUsage is one project's usage within a customer's.
type ProjectUsage struct {
	Project   string      `json:"project"`
	Usage     []KindUsage `json:"usage"`
	AmountUSD float64     `json:"amount_usd"`
}

// ErrEmptyPeriod is returned for a period that ends before it starts.
var ErrEmptyPeriod = errors.New("metering: the period ends before it starts")

// BuildReport reads q's report from db at now.
func BuildReport(db *statedb.DB, q Query, now time.Time) (Report, error) {
	if db == nil {
		return Report{}, errors.New("metering: no ledger to report from")
	}
	from, to := q.From.UTC(), q.To.UTC()
	if to.IsZero() {
		to = now.UTC()
	}
	if !to.After(from) {
		return Report{}, ErrEmptyPeriod
	}
	rep := Report{}
	hourly := q.HourlyMaxAge
	if hourly == 0 {
		hourly = DefaultHourlyMaxAge
	}
	from = floorTo(from, time.Hour)
	if up := floorTo(to, time.Hour); up.Before(to) {
		to = up.Add(time.Hour)
	}
	if hourly > 0 {
		horizon := now.UTC().Add(-hourly)
		if from.Before(horizon) && !from.Equal(floorTo(from, 24*time.Hour)) {
			from = floorTo(from, 24*time.Hour)
			rep.Notes = append(rep.Notes, fmt.Sprintf("hourly usage is kept for %s, so the period is read from the "+
				"start of %s UTC", humanAge(hourly), from.Format("2006-01-02")))
		}
		if to.Before(horizon) && !to.Equal(floorTo(to, 24*time.Hour)) {
			to = floorTo(to, 24*time.Hour).Add(24 * time.Hour)
			rep.Notes = append(rep.Notes, fmt.Sprintf("hourly usage is kept for %s, so the period is read to the "+
				"end of %s UTC", humanAge(hourly), to.Add(-time.Hour).Format("2006-01-02")))
		}
	}
	rep.From, rep.To = from, to
	totals, err := db.UsageTotals(strings.TrimSpace(q.CustomerID), from, to)
	if err != nil {
		return Report{}, fmt.Errorf("metering: read usage: %w", err)
	}
	names := map[string][2]string{
		ProviderBucket: {ProviderBucket, "Provider (usage no customer owns)"},
		OverheadBucket: {OverheadBucket, "Provider overhead (cloud cost attributed to no customer)"},
	}
	if rows, err := db.ListCustomers(); err == nil {
		for _, c := range rows {
			names[c.ID] = [2]string{c.Slug, c.Name}
		}
	}
	byCustomer := map[string]*CustomerUsage{}
	type pk struct{ customer, project string }
	byProject := map[pk]*ProjectUsage{}
	for _, t := range totals {
		cu := byCustomer[t.CustomerID]
		if cu == nil {
			n := names[t.CustomerID]
			cu = &CustomerUsage{CustomerID: t.CustomerID, Slug: n[0], Name: n[1]}
			byCustomer[t.CustomerID] = cu
		}
		cu.Usage = addKind(cu.Usage, t)
		cu.AmountUSD += t.AmountUSD
		key := pk{t.CustomerID, t.Project}
		pu := byProject[key]
		if pu == nil {
			pu = &ProjectUsage{Project: t.Project}
			byProject[key] = pu
		}
		pu.Usage = addKind(pu.Usage, t)
		pu.AmountUSD += t.AmountUSD
		rep.AmountUSD += t.AmountUSD
	}
	for key, pu := range byProject {
		sortKinds(pu.Usage)
		byCustomer[key.customer].Projects = append(byCustomer[key.customer].Projects, *pu)
	}
	for _, cu := range byCustomer {
		sortKinds(cu.Usage)
		sort.Slice(cu.Projects, func(i, j int) bool { return cu.Projects[i].Project < cu.Projects[j].Project })
		rep.Customers = append(rep.Customers, *cu)
	}
	sort.Slice(rep.Customers, func(i, j int) bool {
		a, b := rep.Customers[i], rep.Customers[j]
		// The provider's own usage last, its overhead after it.
		if ra, rb := bucketRank(a.CustomerID), bucketRank(b.CustomerID); ra != rb {
			return ra < rb
		}
		if a.Slug != b.Slug {
			return a.Slug < b.Slug
		}
		return a.CustomerID < b.CustomerID
	})
	if rep.Customers == nil {
		rep.Customers = []CustomerUsage{}
	}
	return rep, nil
}

// bucketRank orders customers before the provider's own usage, and that
// before the provider's overhead.
func bucketRank(customerID string) int {
	switch customerID {
	case ProviderBucket:
		return 1
	case OverheadBucket:
		return 2
	}
	return 0
}

// addKind adds t to the matching kind of usage.
func addKind(usage []KindUsage, t statedb.UsageTotal) []KindUsage {
	for i := range usage {
		if usage[i].Kind == t.Kind && usage[i].Unit == t.Unit {
			usage[i].Quantity += t.Quantity
			usage[i].AmountUSD += t.AmountUSD
			usage[i].Events += t.Events
			return usage
		}
	}
	return append(usage, KindUsage{Kind: t.Kind, Unit: t.Unit, Quantity: t.Quantity, AmountUSD: t.AmountUSD,
		Events: t.Events})
}

// sortKinds orders usage as Kinds lists them.
func sortKinds(usage []KindUsage) {
	rank := map[string]int{}
	for i, k := range Kinds() {
		rank[k] = i
	}
	sort.SliceStable(usage, func(i, j int) bool {
		ri, okI := rank[usage[i].Kind]
		rj, okJ := rank[usage[j].Kind]
		if !okI {
			ri = len(rank)
		}
		if !okJ {
			rj = len(rank)
		}
		if ri != rj {
			return ri < rj
		}
		return usage[i].Kind < usage[j].Kind
	})
}

// humanAge renders a retention window.
func humanAge(d time.Duration) string {
	days := int(d / (24 * time.Hour))
	if days >= 1 && d%(24*time.Hour) == 0 {
		if days == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", days)
	}
	return d.String()
}
