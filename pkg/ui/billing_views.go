package ui

// billing_views.go: what the Billing tab, its pushes and `cloop customer
// billing` and `cloop customer nodes` show of the customers' spend (Task
// 20530).
//
// Everything here is read from the control plane's database alone: the usage
// ledger (pkg/metering), the cloud cost record beside it (pkg/cloudcost), the
// budgets (pkg/customerbudget), the billing accounts (pkg/billing), the
// executor pools and the dedicated nodes their controllers report. A hub
// serves it, and a command on the hub's host prints it, from the same
// functions, so the two cannot tell a customer two different months.
//
// Two reads:
//
//   - BillingSummaries is each customer's month so far: its spend split into
//     model, the hub's own executor runtime (with storage and egress) and the
//     cloud cost of its dedicated nodes passed through, as the hub estimated
//     it and as the cloud billed it; its budget, as evaluated now; how it is
//     billed; its alerts; its pools with their live nodes. Asked for every
//     customer, it also says what the provider spent on its own pools and
//     what the cloud billed that no customer could be given.
//
//   - BillingUsageFor is one customer's spend over a period of whole days, by
//     day, by project and by pool, and its cloud cost per node, with the
//     cloud's own references: the nodes' Azure resource IDs and the billed
//     resources the cloud named.
//
// Amounts are US dollars as the ledger holds them. The cloud's billed figures
// are kept in the currency it billed in as well, beside its own conversion.

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/cloudcost"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/customerbudget"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

const (
	// BillingPeriodMaxDays bounds a usage period: a quarter, read a day at a
	// time.
	BillingPeriodMaxDays = 93
	// billingNodeLimit and billingLineLimit bound the nodes and billed
	// resources a usage read lists; the rest are counted.
	billingNodeLimit = 500
	billingLineLimit = 500
	// billingAlertLimit bounds the alerts a summary lists.
	billingAlertLimit = 20
	// billingOtherExecutors keys the spend of runs on no pool: the hub's
	// own executors and devices.
	billingOtherExecutors = "other"
)

// BillingSpend is spend split as the Billing tab shows it, in US dollars.
type BillingSpend struct {
	// ModelUSD is model spend; ModelTokens the tokens behind it.
	ModelUSD    float64 `json:"model_usd"`
	ModelTokens float64 `json:"model_tokens"`
	// RuntimeUSD is the hub's own executor time, volume storage and egress.
	RuntimeUSD float64 `json:"runtime_usd"`
	// CloudEstimatedUSD is the dedicated nodes' hours the cloud has not
	// billed yet, priced at its public rate; NodeHours those hours.
	CloudEstimatedUSD float64 `json:"cloud_estimated_usd"`
	NodeHours         float64 `json:"node_hours"`
	// CloudActualUSD is what the cloud billed, as it converted it, and
	// CloudMarkupUSD the markup charged on it; CloudActual and CloudMarkup
	// are the same in the currencies it billed in.
	CloudActualUSD float64           `json:"cloud_actual_usd"`
	CloudMarkupUSD float64           `json:"cloud_markup_usd"`
	CloudActual    []cloudcost.Money `json:"cloud_actual"`
	CloudMarkup    []cloudcost.Money `json:"cloud_markup"`
	// TotalUSD is all of it.
	TotalUSD float64 `json:"total_usd"`
}

// add counts one ledger total.
func (b *BillingSpend) add(kind, unit string, quantity, amountUSD float64) {
	switch kind {
	case metering.KindModelCostUSD:
		b.ModelUSD += amountUSD
	case metering.KindModelTokens:
		b.ModelTokens += quantity
		b.ModelUSD += amountUSD
	case metering.KindExecutorSeconds, metering.KindStorageGBHours, metering.KindEgressBytes:
		b.RuntimeUSD += amountUSD
	case metering.KindCloudComputeEstimate:
		b.CloudEstimatedUSD += amountUSD
		b.NodeHours += quantity
	case metering.KindCloudCostActual:
		b.CloudActualUSD += amountUSD
		b.CloudActual = addBillingMoney(b.CloudActual, unit, quantity, amountUSD)
	case metering.KindCloudCostMarkup:
		b.CloudMarkupUSD += amountUSD
		b.CloudMarkup = addBillingMoney(b.CloudMarkup, unit, quantity, amountUSD)
	default:
		// A kind this build does not split still counts in the total.
	}
	b.TotalUSD += amountUSD
}

// addSpend adds o to b.
func (b *BillingSpend) addSpend(o BillingSpend) {
	b.ModelUSD += o.ModelUSD
	b.ModelTokens += o.ModelTokens
	b.RuntimeUSD += o.RuntimeUSD
	b.CloudEstimatedUSD += o.CloudEstimatedUSD
	b.NodeHours += o.NodeHours
	b.CloudActualUSD += o.CloudActualUSD
	b.CloudMarkupUSD += o.CloudMarkupUSD
	for _, m := range o.CloudActual {
		b.CloudActual = addBillingMoney(b.CloudActual, m.Currency, m.Amount, m.USD)
	}
	for _, m := range o.CloudMarkup {
		b.CloudMarkup = addBillingMoney(b.CloudMarkup, m.Currency, m.Amount, m.USD)
	}
	b.TotalUSD += o.TotalUSD
}

// finish rounds away the float dust of many additions and turns nil lists
// into empty ones.
func (b *BillingSpend) finish() {
	for _, v := range []*float64{&b.ModelUSD, &b.ModelTokens, &b.RuntimeUSD, &b.CloudEstimatedUSD, &b.NodeHours,
		&b.CloudActualUSD, &b.CloudMarkupUSD, &b.TotalUSD} {
		*v = roundBilling(*v)
	}
	if b.CloudActual == nil {
		b.CloudActual = []cloudcost.Money{}
	}
	if b.CloudMarkup == nil {
		b.CloudMarkup = []cloudcost.Money{}
	}
	for i := range b.CloudActual {
		b.CloudActual[i].Amount, b.CloudActual[i].USD = roundBilling(b.CloudActual[i].Amount), roundBilling(b.CloudActual[i].USD)
	}
	for i := range b.CloudMarkup {
		b.CloudMarkup[i].Amount, b.CloudMarkup[i].USD = roundBilling(b.CloudMarkup[i].Amount), roundBilling(b.CloudMarkup[i].USD)
	}
}

// roundBilling keeps six decimals: a millionth of a dollar is below anything
// shown, and above the float error of summing a month of events.
func roundBilling(v float64) float64 {
	if v == 0 || math.IsNaN(v) || math.IsInf(v, 0) || math.Abs(v) >= 1e15 {
		// Past 1e15 a float has no millionths to keep: a terabyte of
		// egress bytes is shown as it is.
		return v
	}
	r := math.Round(v*1e6) / 1e6
	if r == 0 {
		return 0 // no negative zero
	}
	return r
}

// addBillingMoney adds an amount in the ledger's currency unit (lower-case
// ISO, metering.CurrencyUnit) to the matching currency.
func addBillingMoney(ms []cloudcost.Money, unit string, amount, usd float64) []cloudcost.Money {
	cur := strings.ToUpper(strings.TrimSpace(unit))
	known := usd != 0 || amount == 0
	for i := range ms {
		if ms[i].Currency == cur {
			ms[i].Amount += amount
			ms[i].USD += usd
			ms[i].USDKnown = ms[i].USDKnown && known
			return ms
		}
	}
	ms = append(ms, cloudcost.Money{Currency: cur, Amount: amount, USD: usd, USDKnown: known})
	sort.Slice(ms, func(i, j int) bool { return ms[i].Currency < ms[j].Currency })
	return ms
}

// spendOf splits a report's totals.
func spendOf(usage []metering.KindUsage) BillingSpend {
	var b BillingSpend
	for _, u := range usage {
		b.add(u.Kind, u.Unit, u.Quantity, u.AmountUSD)
	}
	b.finish()
	return b
}

// BillingCustomerRef names a customer.
type BillingCustomerRef struct {
	ID     string `json:"id"`
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// BillingAccountState is how a customer is billed through a billing system.
type BillingAccountState struct {
	Provider           string    `json:"provider"`
	ProviderCustomerID string    `json:"provider_customer_id,omitempty"`
	State              string    `json:"state"`
	Linked             bool      `json:"linked"`
	Status             string    `json:"status,omitempty"`
	StatusDetail       string    `json:"status_detail,omitempty"`
	StatusAt           time.Time `json:"status_at,omitzero"`
	LinkedAt           time.Time `json:"linked_at,omitzero"`
}

// BillingPool is one of a customer's executor pools and the dedicated nodes
// its controllers report.
type BillingPool struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Binding    string `json:"binding"`
	MaxRunners int    `json:"max_runners"`
	Cordoned   bool   `json:"cordoned"`
	// Nodes counts the pool's dedicated nodes that are up; Ready those of
	// them ready for runners.
	Nodes int `json:"nodes"`
	Ready int `json:"ready"`
	// Provisioner, VMSizes and Regions describe them, as reported.
	Provisioner string   `json:"provisioner,omitempty"`
	VMSizes     []string `json:"vm_sizes"`
	Regions     []string `json:"regions"`
	// LastReport is the newest report that named one of its nodes.
	LastReport time.Time `json:"last_report,omitzero"`
}

// BillingAlert is a budget threshold this period's spend crossed, and when
// its alert was sent.
type BillingAlert struct {
	Scope     string    `json:"scope"`
	Source    string    `json:"source"`
	Threshold int       `json:"threshold"`
	Cap       float64   `json:"cap"`
	Spent     float64   `json:"spent"`
	Currency  string    `json:"currency"`
	AlertedAt time.Time `json:"alerted_at,omitzero"`
}

// BillingCustomerSummary is one customer's month so far.
type BillingCustomerSummary struct {
	Customer BillingCustomerRef `json:"customer"`
	Spend    BillingSpend       `json:"spend"`
	// Budget is the customer's budget evaluated now: its caps against the
	// month's spend, the thresholds crossed, its credit, its billing status
	// and any hold on its runs.
	Budget  customerbudget.Status `json:"budget"`
	Account *BillingAccountState  `json:"account"`
	// MarkupPercent is the markup charged on its cloud cost (cloud_cost.
	// markup_percent), 0 for none.
	MarkupPercent float64        `json:"markup_percent"`
	Pools         []BillingPool  `json:"pools"`
	Alerts        []BillingAlert `json:"alerts"`
	// Problems name the parts that could not be read; what was read is
	// still shown.
	Problems []string `json:"problems,omitempty"`
}

// BillingUnattributed is the cloud cost no customer could be given: what the
// cloud billed for resources neither the hub's record nor the resources'
// tags tie to a customer.
type BillingUnattributed struct {
	Billed    []cloudcost.Money        `json:"billed"`
	USD       float64                  `json:"usd"`
	ByReason  []cloudcost.ReasonTotal  `json:"by_reason"`
	Lines     []cloudcost.OverheadLine `json:"lines"`
	MoreLines int                      `json:"more_lines,omitempty"`
}

// BillingOverview is every customer's month so far, for a hub administrator.
type BillingOverview struct {
	Period      string    `json:"period"`
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	HubCurrency string    `json:"hub_currency"`
	// Customers are the hub's customers, by slug.
	Customers []BillingCustomerSummary `json:"customers"`
	// Provider is the spend of what no customer owns — the hub's own
	// projects and pools; Unattributed the cloud cost of nobody's.
	Provider     *BillingSpend        `json:"provider,omitempty"`
	Unattributed *BillingUnattributed `json:"unattributed,omitempty"`
	// Cloud is how the cloud's billing syncs stand.
	Cloud []cloudcost.SyncStatus `json:"cloud_syncs"`
	// BillingProviders are the billing systems the hub bills through, and
	// BillingDefault the one a new link uses.
	BillingProviders []string  `json:"billing_providers"`
	BillingDefault   string    `json:"billing_default,omitempty"`
	GeneratedAt      time.Time `json:"generated_at"`
	// Problems name what could not be read hub-wide.
	Problems []string `json:"problems,omitempty"`
}

// BillingSummaryQuery selects what BillingSummaries reads.
type BillingSummaryQuery struct {
	// CustomerID narrows the read to one customer (an ID); "" reads every
	// customer, the provider's own spend and the unattributed cloud cost.
	CustomerID string
	Now        time.Time
	Rates      customerbudget.Rates
	// Config is the hub's: its markup, its cloud cost and billing settings.
	// Nil reads none of them.
	Config *config.Config
}

// BillingSummaries reads q's summaries from db.
func BillingSummaries(db *statedb.DB, q BillingSummaryQuery) (BillingOverview, error) {
	if db == nil {
		return BillingOverview{}, errors.New("billing: no control plane to read")
	}
	now := q.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	period := customerbudget.PeriodAt(now)
	out := BillingOverview{Period: period.Key(), From: period.Start, To: now, HubCurrency: q.Rates.HubCurrency(),
		Customers: []BillingCustomerSummary{}, Cloud: []cloudcost.SyncStatus{}, BillingProviders: []string{},
		GeneratedAt: now}
	rows, err := db.ListCustomers()
	if err != nil {
		return out, fmt.Errorf("billing: read the customers: %w", err)
	}
	var customers []statedb.CustomerRow
	for _, c := range rows {
		if q.CustomerID == "" || c.ID == q.CustomerID {
			customers = append(customers, c)
		}
	}
	if q.CustomerID != "" && len(customers) == 0 {
		return out, fmt.Errorf("%w: %s", statedb.ErrCustomerNotFound, q.CustomerID)
	}
	all := q.CustomerID == ""
	var problems []string
	problem := func(what string, err error) {
		problems = append(problems, what+": "+strings.TrimPrefix(err.Error(), "statedb: "))
	}

	// The month's spend of every customer asked about, in one read.
	spend := map[string]BillingSpend{}
	if rep, err := metering.BuildReport(db, metering.Query{CustomerID: q.CustomerID, From: period.Start, To: now}, now); err != nil {
		if !errors.Is(err, metering.ErrEmptyPeriod) {
			problem("the usage ledger", err)
		}
	} else {
		for _, cu := range rep.Customers {
			spend[cu.CustomerID] = spendOf(cu.Usage)
		}
	}

	markup := map[string]float64{}
	if q.Config != nil {
		m, _, err := cloudcost.ResolveMarkup(db, q.Config.CloudCost.MarkupPercent)
		if err != nil {
			problem("the markup", err)
		} else {
			markup = m
		}
		out.BillingDefault = q.Config.Billing.ProviderName()
		if names := q.Config.Billing.ProviderNames(); names != nil {
			out.BillingProviders = names
		}
	}

	pools, nodes, err := billingPoolsOf(db, q.CustomerID)
	if err != nil {
		problem("the executor pools", err)
	}

	for _, c := range customers {
		s := BillingCustomerSummary{Customer: BillingCustomerRef{ID: c.ID, Slug: c.Slug, Name: billingName(c),
			Status: c.Status}, Spend: spend[c.ID], MarkupPercent: markup[c.ID], Pools: []BillingPool{},
			Alerts: []BillingAlert{}}
		s.Spend.finish()
		st, err := customerbudget.Read(db, c.ID, c.Slug, q.Rates, now)
		if err != nil {
			s.Problems = append(s.Problems, "the budget: "+strings.TrimPrefix(err.Error(), "customerbudget: "))
		}
		s.Budget = st
		if a, found, err := db.GetBillingAccount(c.ID); err != nil {
			s.Problems = append(s.Problems, "the billing account: "+strings.TrimPrefix(err.Error(), "statedb: "))
		} else if found {
			s.Account = &BillingAccountState{Provider: a.Provider, ProviderCustomerID: a.ProviderCustomerID,
				State: a.State, Linked: a.Linked(), Status: a.Status, StatusDetail: a.StatusDetail, StatusAt: a.StatusAt,
				LinkedAt: a.LinkedAt}
		}
		for _, p := range pools {
			if p.customer == c.ID {
				s.Pools = append(s.Pools, p.view(nodes[p.ID]))
			}
		}
		s.Alerts = billingAlerts(db, c.ID, period.Key(), st, &s.Problems)
		out.Customers = append(out.Customers, s)
	}
	sort.SliceStable(out.Customers, func(i, j int) bool {
		return out.Customers[i].Customer.Slug < out.Customers[j].Customer.Slug
	})

	if all {
		p := spend[metering.ProviderBucket]
		p.finish()
		out.Provider = &p
		u := &BillingUnattributed{Billed: []cloudcost.Money{}, ByReason: []cloudcost.ReasonTotal{},
			Lines: []cloudcost.OverheadLine{}}
		rq := cloudcost.ReportQuery{CustomerID: metering.OverheadBucket, From: period.Start, To: now, MaxLines: 20}
		if q.Config != nil {
			rq.Provider, rq.RequeryDays = q.Config.CloudCost.ProviderName(), q.Config.CloudCost.RequeryDays
		}
		if rep, err := cloudcost.BuildReport(db, rq, now); err != nil {
			if !errors.Is(err, cloudcost.ErrEmptyPeriod) {
				problem("the cloud cost record", err)
			}
		} else {
			out.Cloud = append(out.Cloud, rep.Syncs...)
			if o := rep.Overhead; o != nil {
				u.Billed, u.ByReason, u.Lines, u.MoreLines = o.Billed, o.ByReason, o.Lines, o.MoreLines
				for _, m := range o.Billed {
					u.USD += m.USD
				}
				u.USD = roundBilling(u.USD)
			}
		}
		out.Unattributed = u
	}
	out.Problems = problems
	return out, nil
}

// billingName is a customer's name, its slug when it has none.
func billingName(c statedb.CustomerRow) string {
	if strings.TrimSpace(c.Name) != "" {
		return c.Name
	}
	return c.Slug
}

// billingPoolRow is a pool and its customer, as read for a summary.
type billingPoolRow struct {
	statedb.ExecutorPoolRow
	customer string
}

func (p billingPoolRow) view(nodes []statedb.PoolNodeRow) BillingPool {
	v := BillingPool{ID: p.ID, Name: p.Name, Binding: "pool:" + p.ID, MaxRunners: p.MaxRunners,
		Cordoned: !p.CordonedAt.IsZero(), VMSizes: []string{}, Regions: []string{}}
	sizes, regions := map[string]bool{}, map[string]bool{}
	for _, n := range nodes {
		// A node is its pool's customer's when it was recorded for that
		// customer: one a pool kept from its previous owner after a move is
		// that owner's, never shown to the new one.
		if !n.Live() || n.CustomerID != p.customer {
			continue
		}
		v.Nodes++
		if !n.ReadyAt.IsZero() {
			v.Ready++
		}
		if v.Provisioner == "" {
			v.Provisioner = n.Provisioner
		}
		if n.VMSize != "" && !sizes[n.VMSize] {
			sizes[n.VMSize] = true
			v.VMSizes = append(v.VMSizes, n.VMSize)
		}
		if n.Region != "" && !regions[n.Region] {
			regions[n.Region] = true
			v.Regions = append(v.Regions, n.Region)
		}
		if n.LastSeenAt.After(v.LastReport) {
			v.LastReport = n.LastSeenAt
		}
	}
	sort.Strings(v.VMSizes)
	sort.Strings(v.Regions)
	return v
}

// billingPoolsOf reads the pools of customerID ("" for every customer's) that
// are not revoked, and the live nodes of each, by pool ID.
func billingPoolsOf(db *statedb.DB, customerID string) ([]billingPoolRow, map[string][]statedb.PoolNodeRow, error) {
	rows, err := db.ListExecutorPools()
	if err != nil {
		return nil, nil, err
	}
	var out []billingPoolRow
	for _, r := range rows {
		owner := strings.TrimSpace(r.CustomerID)
		if !r.RevokedAt.IsZero() || owner == "" || (customerID != "" && owner != customerID) {
			continue
		}
		out = append(out, billingPoolRow{ExecutorPoolRow: r, customer: owner})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	nodes := map[string][]statedb.PoolNodeRow{}
	live, err := db.ListNodeLifecycle(statedb.NodeLifecycleFilter{CustomerID: customerID, LiveOnly: true})
	if err != nil {
		return out, nodes, err
	}
	for _, n := range live {
		nodes[n.PoolID] = append(nodes[n.PoolID], n)
	}
	return out, nodes, nil
}

// billingAlerts are the thresholds st has crossed this period, each with
// when its alert was recorded.
func billingAlerts(db *statedb.DB, customerID, period string, st customerbudget.Status, problems *[]string) []BillingAlert {
	out := []BillingAlert{}
	if len(st.Crossed) == 0 {
		return out
	}
	sent := map[string]time.Time{}
	if rows, err := db.ListCustomerBudgetAlerts(customerID, period, 0); err != nil {
		*problems = append(*problems, "the alerts: "+strings.TrimPrefix(err.Error(), "statedb: "))
	} else {
		for _, r := range rows {
			sent[r.Key] = r.RecordedAt
		}
	}
	for _, c := range st.Crossed {
		out = append(out, BillingAlert{Scope: string(c.Scope), Source: c.Source, Threshold: c.Threshold, Cap: c.Cap,
			Spent: c.Spent, Currency: st.Currency, AlertedAt: sent[c.Key(customerID, period)]})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Threshold != out[j].Threshold {
			return out[i].Threshold > out[j].Threshold
		}
		return out[i].Scope < out[j].Scope
	})
	if len(out) > billingAlertLimit {
		out = out[:billingAlertLimit]
	}
	return out
}

// ── one customer's period ─────────────────────────────────────────────────────

// BillingDay is one day's spend, split, and by project and pool.
type BillingDay struct {
	Day   time.Time    `json:"day"`
	Spend BillingSpend `json:"spend"`
	// Projects and Pools are the day's total by BillingSlice key.
	Projects map[string]float64 `json:"projects"`
	Pools    map[string]float64 `json:"pools"`
}

// BillingSlice is the spend of one project, or of one pool, over the period.
type BillingSlice struct {
	// Key is the project's hub path ("" for spend of no project), or the
	// pool's binding (pool:<id>, or "other" for the runs on no pool).
	Key   string       `json:"key"`
	Name  string       `json:"name"`
	Spend BillingSpend `json:"spend"`
}

// BillingNode is one dedicated node's hours in the period.
type BillingNode struct {
	PoolID   string `json:"pool_id"`
	PoolName string `json:"pool_name,omitempty"`
	NodeUID  string `json:"node_uid"`
	NodeName string `json:"node_name"`
	// ResourceID is the cloud's own name for the node's machine: an Azure
	// resource ID.
	ResourceID  string    `json:"resource_id,omitempty"`
	Provisioner string    `json:"provisioner,omitempty"`
	NodePool    string    `json:"node_pool,omitempty"`
	VMSize      string    `json:"vm_size,omitempty"`
	Region      string    `json:"region,omitempty"`
	Zone        string    `json:"zone,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitzero"`
	DeletedAt   time.Time `json:"deleted_at,omitzero"`
	Live        bool      `json:"live"`
	// Hours are its node-hours in the period; EstimatedUSD what the days
	// the cloud has not billed yet cost at its public rate, and BilledUSD
	// the estimate of the days it has billed, which its bill replaced.
	Hours        float64 `json:"hours"`
	EstimatedUSD float64 `json:"estimated_usd"`
	ReplacedUSD  float64 `json:"replaced_usd"`
	Unpriced     bool    `json:"unpriced,omitempty"`
}

// BillingLine is what the cloud billed for one of the customer's resources
// over the period.
type BillingLine struct {
	ResourceID  string    `json:"resource_id"`
	PoolID      string    `json:"pool_id,omitempty"`
	PoolName    string    `json:"pool_name,omitempty"`
	Attribution string    `json:"attribution"`
	Currency    string    `json:"currency"`
	Cost        float64   `json:"cost"`
	CostUSD     float64   `json:"cost_usd"`
	USDKnown    bool      `json:"usd_known"`
	Days        int       `json:"days"`
	First       time.Time `json:"first"`
	Last        time.Time `json:"last"`
}

// BillingLedgerLine is one day's ledger total of a project, executor, kind
// and unit: a line of the export.
type BillingLedgerLine struct {
	Day       time.Time `json:"day"`
	Project   string    `json:"project"`
	Executor  string    `json:"executor"`
	Pool      string    `json:"pool,omitempty"`
	Kind      string    `json:"kind"`
	Unit      string    `json:"unit"`
	Quantity  float64   `json:"quantity"`
	AmountUSD float64   `json:"amount_usd"`
}

// BillingUsage is one customer's spend over a period.
type BillingUsage struct {
	Customer BillingCustomerRef `json:"customer"`
	// From and To bound the period's days, [From, To).
	From       time.Time      `json:"from"`
	To         time.Time      `json:"to"`
	Totals     BillingSpend   `json:"totals"`
	Days       []BillingDay   `json:"days"`
	Projects   []BillingSlice `json:"projects"`
	Pools      []BillingSlice `json:"pools"`
	Nodes      []BillingNode  `json:"nodes"`
	MoreNodes  int            `json:"more_nodes,omitempty"`
	Billed     []BillingLine  `json:"billed"`
	MoreBilled int            `json:"more_billed,omitempty"`
	// Ledger is every day's ledger totals, for an export; a usage view
	// leaves it out.
	Ledger      []BillingLedgerLine `json:"ledger,omitempty"`
	GeneratedAt time.Time           `json:"generated_at"`
}

// BillingUsageQuery selects what BillingUsageFor reads.
type BillingUsageQuery struct {
	CustomerID string
	// From and To are the period's first and last days; both are taken to
	// whole UTC days, and To past Now to today.
	From, To time.Time
	Now      time.Time
	// ProjectName names a project by its hub path; nil names it by its
	// directory.
	ProjectName func(path string) string
	// Ledger keeps every day's ledger totals in the result.
	Ledger bool
	// AllPools names every pool, not only the customer's own: a hub
	// administrator's read.
	AllPools bool
}

// ErrBillingPeriod is a period that is empty, in the future or too long.
var ErrBillingPeriod = errors.New("billing: the period")

// BillingPeriodOf reads a period given as its first and last days, "" for
// the month so far: [from, to) in whole UTC days, ending no later than the
// end of today.
func BillingPeriodOf(fromDay, toDay string, now time.Time) (time.Time, time.Time, error) {
	now = now.UTC()
	today := now.Truncate(24 * time.Hour)
	from, to := customerbudget.PeriodAt(now).Start, today
	var err error
	if s := strings.TrimSpace(fromDay); s != "" {
		if from, err = time.Parse("2006-01-02", s); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("%w starts on %q, which is no day (2006-01-02)", ErrBillingPeriod, s)
		}
	}
	if s := strings.TrimSpace(toDay); s != "" {
		if to, err = time.Parse("2006-01-02", s); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("%w ends on %q, which is no day (2006-01-02)", ErrBillingPeriod, s)
		}
	}
	if to.After(today) {
		to = today
	}
	if from.After(to) {
		return time.Time{}, time.Time{}, fmt.Errorf("%w starts after it ends", ErrBillingPeriod)
	}
	end := to.AddDate(0, 0, 1)
	if days := int(end.Sub(from) / (24 * time.Hour)); days > BillingPeriodMaxDays {
		return time.Time{}, time.Time{}, fmt.Errorf("%w is %d days long, more than %d", ErrBillingPeriod, days, BillingPeriodMaxDays)
	}
	return from, end, nil
}

// BillingUsageFor reads q's usage from db. q.From and q.To come from
// BillingPeriodOf.
func BillingUsageFor(db *statedb.DB, q BillingUsageQuery) (BillingUsage, error) {
	if db == nil {
		return BillingUsage{}, errors.New("billing: no control plane to read")
	}
	now := q.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c, err := db.GetCustomer(q.CustomerID)
	if err != nil {
		return BillingUsage{}, err
	}
	from, to := q.From.UTC().Truncate(24*time.Hour), q.To.UTC().Truncate(24*time.Hour)
	if !to.After(from) || int(to.Sub(from)/(24*time.Hour)) > BillingPeriodMaxDays {
		return BillingUsage{}, ErrBillingPeriod
	}
	out := BillingUsage{Customer: BillingCustomerRef{ID: c.ID, Slug: c.Slug, Name: billingName(c), Status: c.Status},
		From: from, To: to, Days: []BillingDay{}, Projects: []BillingSlice{}, Pools: []BillingSlice{},
		Nodes: []BillingNode{}, Billed: []BillingLine{}, GeneratedAt: now}
	if q.Ledger {
		out.Ledger = []BillingLedgerLine{}
	}
	poolNames, err := billingPoolNames(db, c.ID, q.AllPools)
	if err != nil {
		return out, err
	}
	projectName := q.ProjectName
	if projectName == nil {
		projectName = func(path string) string { return filepath.Base(path) }
	}
	projects, pools := map[string]*BillingSlice{}, map[string]*BillingSlice{}
	slice := func(m map[string]*BillingSlice, key, name string) *BillingSlice {
		s := m[key]
		if s == nil {
			s = &BillingSlice{Key: key, Name: name}
			m[key] = s
		}
		return s
	}
	for d := from; d.Before(to); d = d.AddDate(0, 0, 1) {
		end := d.AddDate(0, 0, 1)
		if !d.Before(now) {
			break
		}
		if end.After(now) {
			end = now
		}
		totals, err := db.UsageTotals(c.ID, d, end)
		if err != nil {
			return out, fmt.Errorf("billing: read the usage of %s: %w", d.Format("2006-01-02"), err)
		}
		day := BillingDay{Day: d, Projects: map[string]float64{}, Pools: map[string]float64{}}
		for _, t := range totals {
			day.Spend.add(t.Kind, t.Unit, t.Quantity, t.AmountUSD)
			name := "No project"
			if t.Project != "" {
				name = projectName(t.Project)
			}
			slice(projects, t.Project, name).Spend.add(t.Kind, t.Unit, t.Quantity, t.AmountUSD)
			day.Projects[t.Project] += t.AmountUSD
			poolKey, poolName := billingOtherExecutors, "Not on a pool"
			if id, ok := strings.CutPrefix(t.ExecutorID, "pool:"); ok && id != "" {
				poolKey, poolName = t.ExecutorID, "pool "+id
				if n := poolNames[id]; n != "" {
					poolName = n
				}
			}
			slice(pools, poolKey, poolName).Spend.add(t.Kind, t.Unit, t.Quantity, t.AmountUSD)
			day.Pools[poolKey] += t.AmountUSD
			if q.Ledger {
				line := BillingLedgerLine{Day: d, Project: t.Project, Executor: t.ExecutorID, Kind: t.Kind, Unit: t.Unit,
					Quantity: roundBilling(t.Quantity), AmountUSD: roundBilling(t.AmountUSD)}
				if poolKey != billingOtherExecutors {
					line.Pool = poolName
				}
				out.Ledger = append(out.Ledger, line)
			}
		}
		day.Spend.finish()
		for k, v := range day.Projects {
			day.Projects[k] = roundBilling(v)
		}
		for k, v := range day.Pools {
			day.Pools[k] = roundBilling(v)
		}
		out.Totals.addSpend(day.Spend)
		out.Days = append(out.Days, day)
	}
	out.Totals.finish()
	out.Projects, out.Pools = billingSlices(projects), billingSlices(pools)
	nodes, more, err := billingNodes(db, c.ID, from, to, poolNames)
	if err != nil {
		return out, err
	}
	out.Nodes, out.MoreNodes = nodes, more
	lines, moreLines, err := billingLines(db, c.ID, from, to, poolNames)
	if err != nil {
		return out, err
	}
	out.Billed, out.MoreBilled = lines, moreLines
	return out, nil
}

// billingSlices lists m's slices, largest first.
func billingSlices(m map[string]*BillingSlice) []BillingSlice {
	list := make([]BillingSlice, 0, len(m))
	for _, s := range m {
		s.Spend.finish()
		list = append(list, *s)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Spend.TotalUSD != list[j].Spend.TotalUSD {
			return list[i].Spend.TotalUSD > list[j].Spend.TotalUSD
		}
		return list[i].Key < list[j].Key
	})
	return list
}

// billingPoolNames names the pools a customer's usage may mention: its own,
// or with all every pool's. A pool that has since gone to another customer
// is left unnamed, so its new owner's name for it is not shown here.
func billingPoolNames(db *statedb.DB, customerID string, all bool) (map[string]string, error) {
	rows, err := db.ListExecutorPools()
	if err != nil {
		return nil, fmt.Errorf("billing: read the executor pools: %w", err)
	}
	out := map[string]string{}
	for _, r := range rows {
		if all || strings.TrimSpace(r.CustomerID) == customerID {
			out[r.ID] = r.Name
		}
	}
	return out, nil
}

// billingNodes lists the dedicated nodes customerID had in [from, to): each
// node's hours as the hub estimated them, joined with what its controllers
// reported of it. The nodes that cost most come first; past billingNodeLimit
// they are counted.
func billingNodes(db *statedb.DB, customerID string, from, to time.Time, poolNames map[string]string) ([]BillingNode, int, error) {
	type key struct{ pool, uid string }
	byNode := map[key]*BillingNode{}
	node := func(pool, uid string) *BillingNode {
		k := key{pool, uid}
		n := byNode[k]
		if n == nil {
			n = &BillingNode{PoolID: pool, NodeUID: uid, PoolName: poolNames[pool]}
			byNode[k] = n
		}
		return n
	}
	estimates, err := db.ListCloudEstimates(statedb.CloudEstimateFilter{CustomerID: customerID, From: from, To: to})
	if err != nil {
		return nil, 0, fmt.Errorf("billing: read the nodes' estimates: %w", err)
	}
	for _, e := range estimates {
		n := node(e.PoolID, e.NodeUID)
		if n.NodeName == "" {
			n.NodeName = e.NodeName
		}
		if n.ResourceID == "" {
			n.ResourceID = e.ResourceID
		}
		if n.VMSize == "" {
			n.VMSize = e.VMSize
		}
		if n.Region == "" {
			n.Region = e.Region
		}
		n.Hours += e.Hours
		if !e.Priced {
			n.Unpriced = true
		}
		if e.Standing() {
			n.EstimatedUSD += e.Hours * e.UnitPrice
		} else {
			n.ReplacedUSD += e.Hours * e.UnitPrice
		}
	}
	// What the controllers reported: a node up in the period with no hour
	// estimated yet is listed too. Read a page at a time over the period, so
	// a customer whose pools churn nodes loses none of the period's.
	var reported []statedb.PoolNodeRow
	if err := db.EachNodeLifecycle(from, to, func(r statedb.PoolNodeRow) error {
		if r.CustomerID == customerID {
			reported = append(reported, r)
		}
		return nil
	}); err != nil {
		return nil, 0, fmt.Errorf("billing: read the nodes: %w", err)
	}
	for _, r := range reported {
		n := node(r.PoolID, r.NodeUID)
		n.NodeName, n.Provisioner, n.NodePool, n.Zone = r.NodeName, r.Provisioner, r.NodePool, r.Zone
		n.CreatedAt, n.DeletedAt, n.Live = r.CreatedAt, r.DeletedAt, r.Live()
		if r.ResourceID != "" {
			n.ResourceID = r.ResourceID
		}
		if r.VMSize != "" {
			n.VMSize = r.VMSize
		}
		if r.Region != "" {
			n.Region = r.Region
		}
	}
	list := make([]BillingNode, 0, len(byNode))
	for _, n := range byNode {
		n.Hours, n.EstimatedUSD, n.ReplacedUSD = roundBilling(n.Hours), roundBilling(n.EstimatedUSD), roundBilling(n.ReplacedUSD)
		list = append(list, *n)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if ca, cb := a.EstimatedUSD+a.ReplacedUSD, b.EstimatedUSD+b.ReplacedUSD; ca != cb {
			return ca > cb
		}
		if a.Live != b.Live {
			return a.Live
		}
		if a.NodeName != b.NodeName {
			return a.NodeName < b.NodeName
		}
		return a.NodeUID < b.NodeUID
	})
	more := 0
	if len(list) > billingNodeLimit {
		more = len(list) - billingNodeLimit
		list = list[:billingNodeLimit]
	}
	return list, more, nil
}

// billingLines sums what the cloud billed for each of customerID's resources
// in [from, to), largest first; past billingLineLimit they are counted.
func billingLines(db *statedb.DB, customerID string, from, to time.Time, poolNames map[string]string) ([]BillingLine, int, error) {
	rows, err := db.ListCloudCostLines(statedb.CloudPostingFilter{CustomerID: customerID, From: from, To: to})
	if err != nil {
		return nil, 0, fmt.Errorf("billing: read the cloud's billed lines: %w", err)
	}
	type key struct{ resource, currency string }
	byResource := map[key]*BillingLine{}
	days := map[key]map[time.Time]bool{}
	for _, r := range rows {
		k := key{r.ResourceID, strings.ToUpper(r.Currency)}
		l := byResource[k]
		if l == nil {
			l = &BillingLine{ResourceID: r.ResourceID, PoolID: r.PoolID, PoolName: poolNames[r.PoolID],
				Attribution: r.Attribution, Currency: k.currency, USDKnown: true, First: r.Day, Last: r.Day}
			byResource[k] = l
			days[k] = map[time.Time]bool{}
		}
		l.Cost += r.Cost
		l.CostUSD += r.CostUSD
		l.USDKnown = l.USDKnown && r.USDKnown
		if r.Day.Before(l.First) {
			l.First = r.Day
		}
		if r.Day.After(l.Last) {
			l.Last = r.Day
		}
		days[k][r.Day] = true
	}
	list := make([]BillingLine, 0, len(byResource))
	for k, l := range byResource {
		l.Days = len(days[k])
		l.Cost, l.CostUSD = roundBilling(l.Cost), roundBilling(l.CostUSD)
		list = append(list, *l)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].CostUSD != list[j].CostUSD {
			return list[i].CostUSD > list[j].CostUSD
		}
		if list[i].ResourceID != list[j].ResourceID {
			return list[i].ResourceID < list[j].ResourceID
		}
		return list[i].Currency < list[j].Currency
	})
	more := 0
	if len(list) > billingLineLimit {
		more = len(list) - billingLineLimit
		list = list[:billingLineLimit]
	}
	return list, more, nil
}
