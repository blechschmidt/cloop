package config

// metering: the prices and resolution of the hub's usage ledger (Task 20524).
//
// The hub records what each customer used — model spend, executor time,
// storage and egress — in the control plane's usage ledger (pkg/metering).
// Model spend is priced per model from pkg/cost's price table, as the relay and
// the cost ledger always were. The hub's own resources have no price until the
// operator gives them one here:
//
//	metering:
//	  prices:
//	    executor_hour_usd: 0.40     # per hour a run holds an executor
//	    storage_gb_hour_usd: 0.0002 # per GiB of pool volume capacity, per hour
//	    egress_gb_usd: 0.09         # per GiB through the egress proxy
//
// Each event records the price in force when it was recorded, so a change
// applies to usage from then on and never reprices what is in the ledger.
//
// How long the ledger keeps its raw events and hourly rollups is the janitor's
// (retention.usage_event_days and retention.usage_hourly_days).
//
// Hub-scope: read by `cloop ui` with its per-instance overlay merged in.

import (
	"fmt"
	"math"
	"time"
)

// Bounds for metering.
const (
	// MeteringPriceUpper bounds every price: far past any real rate, so a
	// misplaced decimal point is caught rather than billed.
	MeteringPriceUpper = 1_000_000

	// MeteringSliceSecondsDefault is how much of a run's time one usage
	// event records when runtime_slice_seconds is unset: an hour.
	MeteringSliceSecondsDefault = 3600
)

// MeteringConfig is the hub's usage ledger.
type MeteringConfig struct {
	// Prices are the rates the hub's own resources are recorded at.
	Prices MeteringPrices `yaml:"prices,omitempty"`

	// RuntimeSliceSeconds is how much of a run's executor time one usage event
	// records: the hub records each slice once it is over, and the rest when
	// the run ends. Zero is an hour. It must divide an hour, so a slice never
	// spans two of the hourly rollups; a smaller one records more events and
	// shows a run's time in the ledger sooner.
	RuntimeSliceSeconds int `yaml:"runtime_slice_seconds,omitempty"`
}

// MeteringPrices are rates in USD. Zero records the usage at no price.
type MeteringPrices struct {
	// ExecutorHourUSD is the price of an hour a run holds an executor.
	ExecutorHourUSD float64 `yaml:"executor_hour_usd,omitempty"`
	// StorageGBHourUSD is the price of a GiB of an executor pool's volume
	// capacity, held for an hour.
	StorageGBHourUSD float64 `yaml:"storage_gb_hour_usd,omitempty"`
	// EgressGBUSD is the price of a GiB a run moves through the hub's
	// egress proxy, up or down.
	EgressGBUSD float64 `yaml:"egress_gb_usd,omitempty"`
}

// RuntimeSlice returns the slice runs are metered in.
func (m MeteringConfig) RuntimeSlice() time.Duration {
	if m.RuntimeSliceSeconds <= 0 || validRuntimeSlice(m.RuntimeSliceSeconds) != nil {
		return MeteringSliceSecondsDefault * time.Second
	}
	return time.Duration(m.RuntimeSliceSeconds) * time.Second
}

func validRuntimeSlice(s int) error {
	if s < 1 || s > 3600 || 3600%s != 0 {
		return fmt.Errorf("metering.runtime_slice_seconds must divide an hour: 1 to 3600 seconds, such as 60, " +
			"300, 900 or 3600")
	}
	return nil
}

// ValidateMetering is the strict check of metering, shared by Load's repair
// and ValidateNumeric.
func ValidateMetering(m MeteringConfig) error {
	if m.RuntimeSliceSeconds != 0 {
		if err := validRuntimeSlice(m.RuntimeSliceSeconds); err != nil {
			return fmt.Errorf("%w (got %d)", err, m.RuntimeSliceSeconds)
		}
	}
	for _, p := range []struct {
		key string
		v   float64
	}{
		{"metering.prices.executor_hour_usd", m.Prices.ExecutorHourUSD},
		{"metering.prices.storage_gb_hour_usd", m.Prices.StorageGBHourUSD},
		{"metering.prices.egress_gb_usd", m.Prices.EgressGBUSD},
	} {
		if math.IsNaN(p.v) || math.IsInf(p.v, 0) || p.v < 0 || p.v > MeteringPriceUpper {
			return fmt.Errorf("%s must be between 0 and %d (got %v)", p.key, MeteringPriceUpper, p.v)
		}
	}
	return nil
}

// clampMetering is Load's repair of metering: an invalid value falls back to
// its default — no price, an hour's slice — and is recorded.
func (c *Config) clampMetering(warn func(field, msg string)) {
	m := &c.Metering
	if m.RuntimeSliceSeconds != 0 {
		if err := validRuntimeSlice(m.RuntimeSliceSeconds); err != nil {
			warn("metering.runtime_slice_seconds", fmt.Sprintf("value %d does not divide an hour", m.RuntimeSliceSeconds))
			m.RuntimeSliceSeconds = 0
		}
	}
	for _, p := range []struct {
		key string
		v   *float64
	}{
		{"metering.prices.executor_hour_usd", &m.Prices.ExecutorHourUSD},
		{"metering.prices.storage_gb_hour_usd", &m.Prices.StorageGBHourUSD},
		{"metering.prices.egress_gb_usd", &m.Prices.EgressGBUSD},
	} {
		if v := *p.v; math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > MeteringPriceUpper {
			warn(p.key, fmt.Sprintf("value %v outside [0, %d]", v, MeteringPriceUpper))
			*p.v = 0
		}
	}
}
