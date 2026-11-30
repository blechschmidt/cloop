// Package cloudcost passes a cloud's bill for customer-dedicated nodes through
// to the customers they were for (Task 20526).
//
// An executor pool can run on nodes of its own (Task 20525), and the hub keeps a
// record of each one: its customer, VM size, region, and when it came and went
// (statedb's node_lifecycle). The cloud bills the provider for those nodes. This
// package records that cost in the hub's per-customer usage ledger (pkg/metering)
// in two steps:
//
//   - Estimate: every node-hour of every recorded node is priced at the cloud's
//     public pay-as-you-go rate for its VM size and region (Provider.Price,
//     cached for a day) and recorded as provisional usage of kind
//     cloud_compute_estimate, against the customer the hub recorded the node
//     for. A live node's hours are recorded once each is over and the node was
//     seen past it; a node that went, to the moment it went.
//   - Actual: once a day the cluster leader asks the cloud's billing what it
//     billed for each day, by resource and by the cloop-customer and
//     cloop-pool tags the provisioner puts on what it creates
//     (Provider.Costs). Each resource's cost is attributed to a customer by its
//     tags, checked against the hub's own record of whose the pool was that
//     day; the cost no customer can be given — untagged resources, tags naming
//     nobody the hub knows, tags the record contradicts — goes to the
//     provider's overhead bucket (metering.OverheadBucket), reported and never
//     spread. The figures are recorded as cloud_cost_actual in the currency
//     billed, exactly as the cloud reported them; a customer charged a markup
//     gets it as cloud_cost_markup, a line of its own.
//
// The billed figures replace the estimates of the days they cover, and since the
// ledger only appends, replacing is reversing: each estimate of a covered day is
// answered by an event with the opposite quantity, and a figure the cloud revises
// later — its data arrives late, so each sync asks about the last days again —
// by the reversal of the earlier figure and the new one. Every step is decided in
// one transaction with the record that makes it happen once (statedb's
// AdvanceCloudEstimate and ApplyCloudDay), so a second hub process, a retry or a
// restart never records it twice.
//
// The provider is Azure (azure.go): the Retail Prices API for prices, the Cost
// Management Query API for billed cost, signed in with the hub's own credential
// from its secret store or the workload identity of its Pod.
package cloudcost

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Provider is a cloud whose bill is passed through.
type Provider interface {
	// Name is the provider's: azure.
	Name() string
	// Scope is the billing scope Costs reports, as the provider names it,
	// normalized: what the record of synced days is kept under.
	Scope() string
	// Covers reports whether the cost of the resource with this ID is in
	// what Costs reports — whether its estimates are replaced when Costs
	// covers their day.
	Covers(resourceID string) bool
	// Price returns the cloud's public pay-as-you-go price of an hour of a VM
	// size in a region, in USD. ErrNoPrice when the cloud publishes none.
	Price(ctx context.Context, region, vmSize string) (Price, error)
	// Costs returns what the cloud billed in the scope on each UTC day in
	// [from, to), per resource and per tag.
	Costs(ctx context.Context, from, to time.Time) (Costs, error)
}

// Price is a cloud's public price for an hour of a VM size.
type Price struct {
	// USDPerHour is the price of an hour, in USD.
	USDPerHour float64
	// Meter and Product are the cloud's names for it.
	Meter, Product string
	// EffectiveAt is when the cloud's price took effect.
	EffectiveAt time.Time
}

// CostLine is what the cloud billed for one resource on one UTC day.
type CostLine struct {
	Day        time.Time
	ResourceID string
	// CustomerTag and PoolTag are the resource's cloop-customer and
	// cloop-pool tags, "" when it has none.
	CustomerTag string
	PoolTag     string
	// Ambiguous says the resource carried more than one value of a tag on
	// the day, and the cloud's answer did not say which part of its cost
	// went with which: nobody is attributed it.
	Ambiguous bool
	// Currency is the ISO 4217 code of the currency billed.
	Currency string
	// Cost is the amount billed, as the cloud reported it.
	Cost float64
	// CostUSD is the cloud's own conversion of Cost to USD, when USDKnown.
	CostUSD  float64
	USDKnown bool
}

// Costs is what Provider.Costs returns.
type Costs struct {
	Lines []CostLine
	// Throttled is how often the cloud told the hub to wait.
	Throttled int
	// Pages is how many pages of answers were read.
	Pages int
	// Notes say what the provider did differently from what was asked, such
	// as costs it could not convert to USD.
	Notes []string
}

// ErrNoPrice is returned for a VM size the cloud publishes no price for.
var ErrNoPrice = errors.New("cloudcost: the cloud publishes no pay-as-you-go price for this VM size in this region")

// ThrottledError is a cloud that asked the hub to wait longer than it waits.
type ThrottledError struct {
	API        string
	RetryAfter time.Duration
}

func (e *ThrottledError) Error() string {
	return fmt.Sprintf("cloudcost: %s is throttling this hub and asks it to wait %s; the sync is tried again then",
		e.API, e.RetryAfter.Round(time.Second))
}

// Attributions of a billed line: why it went to whom.
const (
	// AttrRecord: the resource is the scale set or the machine the hub
	// recorded the pool's nodes on that day.
	AttrRecord = "record"
	// AttrTags: both tags agree with the hub's record of the pool.
	AttrTags = "tags"
	// AttrPool: the pool tag, the hub's record naming the pool's customer.
	AttrPool = "pool"
	// AttrCustomer: a customer tag alone, naming a customer the hub knows.
	AttrCustomer = "customer"

	// The reasons a line is the provider's overhead.
	AttrUntagged        = "untagged"
	AttrUnknownCustomer = "unknown_customer"
	AttrUnknownPool     = "unknown_pool"
	AttrTagMismatch     = "tag_mismatch"
	AttrPoolMoved       = "pool_moved"
	AttrAmbiguous       = "ambiguous"
)

// OverheadReasons are the attributions that leave a line to the provider.
func OverheadReasons() []string {
	return []string{AttrUntagged, AttrUnknownCustomer, AttrUnknownPool, AttrTagMismatch, AttrPoolMoved, AttrAmbiguous}
}

// TagCustomerProvider is the cloop-customer tag of a pool no customer owns, as
// the executor controller's provisioner writes it.
const TagCustomerProvider = "provider"

// Tag names the provisioner writes (pkg/kubecontroller's TagCustomer and
// TagPool).
const (
	TagCustomer = "cloop-customer"
	TagPool     = "cloop-pool"
)

// day is the UTC day t falls in.
func day(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// NormalizeResourceID is a resource ID as cloudcost compares it: Azure's
// resource IDs are case-insensitive, and its billing reports them in lower
// case.
func NormalizeResourceID(id string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(id)), "/")
}

// within reports whether the resource with ID id lies in the ARM scope: the
// scope itself, or anything under it.
func within(scope, id string) bool {
	id = NormalizeResourceID(id)
	return id != "" && (id == scope || strings.HasPrefix(id, scope+"/"))
}
