package metering

// cloud.go: the kinds of usage a cloud bill passes through (Task 20526).
//
// A customer whose executor pool has nodes of its own (Task 20525) costs the
// provider what the cloud bills for those nodes, and pkg/cloudcost records
// that cost in this ledger in two steps:
//
//   - an estimate as the nodes run: each node-hour of a node's life, priced at
//     the cloud's public pay-as-you-go rate (KindCloudComputeEstimate, in node
//     hours, at a USD price per hour; source SourceCloudEstimate);
//   - the cloud's own figure once its billing has it: what it billed each day,
//     by resource, attributed by the resources' tags and checked against the
//     hub's record of the pool (KindCloudCostActual, in the currency the cloud
//     billed in; source SourceCloudBilling), and, for a customer charged a
//     markup, the markup as a line of its own (KindCloudCostMarkup).
//
// The ledger is append-only and its rollups only ever add, so an actual does
// not overwrite an estimate: it reverses it. When the cloud's figures for a day
// arrive, every estimate of that day is answered by an event of the same kind,
// customer, pool and hour with the opposite quantity (recorded by
// SourceCloudBilling), and the actual is recorded beside it. A later, revised
// figure for the same day reverses the earlier actual and records the new one.
// So the sum of these kinds over any period is the cloud's figure for the days
// its billing has, and the estimate for the days it has not yet — in the
// rollups too, without recomputing anything — and the ledger still shows every
// step. That is why these three kinds, and no other, may be negative: a
// reversal is, and so is a credit the cloud bills.
//
// Money the cloud billed is recorded in the currency it billed in: the event's
// unit is the ISO 4217 code in lower case ("usd", "eur"), its quantity the
// amount exactly as the cloud reported it, and its unit price the cloud's own
// conversion to USD (1 for usd, 0 when the cloud gave none), so amount_usd stays
// a USD figure and the rollups, which group by unit, never add two currencies.

import (
	"regexp"
	"strings"
)

// Kinds of cloud cost.
const (
	// KindCloudComputeEstimate is node-hours of a customer-dedicated node,
	// priced at the cloud's public pay-as-you-go rate: provisional, until
	// the cloud's billing reports the day.
	KindCloudComputeEstimate = "cloud_compute_estimate"
	// KindCloudCostActual is what the cloud billed, in the currency it
	// billed in.
	KindCloudCostActual = "cloud_cost_actual"
	// KindCloudCostMarkup is the markup a customer is charged on what the
	// cloud billed for it, kept apart from the cloud's own figure.
	KindCloudCostMarkup = "cloud_cost_markup"
)

// UnitNodeHours is the unit of KindCloudComputeEstimate: one node held for
// an hour.
const UnitNodeHours = "node_hours"

// Sources of cloud cost.
const (
	// SourceCloudEstimate records the estimates of nodes' hours.
	SourceCloudEstimate = "cloud_estimate"
	// SourceCloudBilling records the cloud's billed figures, the markups on
	// them, and the reversals of the estimates and figures they replace.
	SourceCloudBilling = "cloud_billing"
)

// OverheadBucket is the customer id of cloud cost no customer could be
// attributed: resources without the tags, tags naming no customer or pool
// the hub knows, and tags the hub's own record of the pool contradicts. It
// is the provider's to carry, reported as such, and never spread over the
// customers.
const OverheadBucket = "provider-overhead"

// currencyKinds are recorded in the currency the cloud billed in.
var currencyKinds = map[string]bool{KindCloudCostActual: true, KindCloudCostMarkup: true}

// signedKinds may be negative: a reversal of an earlier event, or a credit.
var signedKinds = map[string]bool{KindCloudComputeEstimate: true, KindCloudCostActual: true, KindCloudCostMarkup: true}

// currencyUnit is an ISO 4217 code as a unit: three lower-case letters.
var currencyUnit = regexp.MustCompile(`^[a-z]{3}$`)

// KnownKind reports whether kind is one the ledger records.
func KnownKind(kind string) bool { return UnitOf(kind) != "" || currencyKinds[kind] }

// InCurrency reports whether kind is recorded in the currency the cloud
// billed in, the event's unit naming it.
func InCurrency(kind string) bool { return currencyKinds[kind] }

// Signed reports whether kind's events may be negative.
func Signed(kind string) bool { return signedKinds[kind] }

// CurrencyUnit is the unit an amount in the ISO 4217 currency code is recorded
// in, "" for something that is not one.
func CurrencyUnit(code string) string {
	u := strings.ToLower(strings.TrimSpace(code))
	if !currencyUnit.MatchString(u) {
		return ""
	}
	return u
}

// IsCurrencyUnit reports whether unit names a currency.
func IsCurrencyUnit(unit string) bool { return currencyUnit.MatchString(unit) }
