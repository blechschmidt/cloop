package metering

import (
	"errors"
	"testing"
	"time"
)

// TestOnlyCloudCostsMayBeNegative checks the kinds Task 20526 added: a
// reversal or a credit is negative, which no other kind may be; money a cloud
// billed names its currency as its unit.
func TestOnlyCloudCostsMayBeNegative(t *testing.T) {
	at := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	ok := []Event{
		{ID: "a", Kind: KindCloudComputeEstimate, Quantity: -3, Source: SourceCloudBilling, OccurredAt: at, UnitPrice: 0.19},
		{ID: "b", Kind: KindCloudCostActual, Quantity: -1.5, Unit: "eur", Source: SourceCloudBilling, OccurredAt: at},
		{ID: "c", Kind: KindCloudCostMarkup, Quantity: 0.4, Unit: "usd", UnitPrice: 1, Source: SourceCloudBilling, OccurredAt: at},
		{ID: "d", Kind: KindCloudComputeEstimate, Quantity: 1, Unit: UnitNodeHours, Source: SourceCloudEstimate, OccurredAt: at},
	}
	for _, e := range ok {
		if err := e.Validate(); err != nil {
			t.Errorf("%s %v: %v", e.Kind, e.Quantity, err)
		}
	}
	bad := []Event{
		{ID: "e", Kind: KindExecutorSeconds, Quantity: -1, Source: SourceRunMeter, OccurredAt: at},
		{ID: "f", Kind: KindModelCostUSD, Quantity: -1, Source: SourceModelRelay, OccurredAt: at},
		{ID: "g", Kind: KindCloudCostActual, Quantity: 1, Source: SourceCloudBilling, OccurredAt: at},              // no currency
		{ID: "h", Kind: KindCloudCostActual, Quantity: 1, Unit: "EUR", Source: SourceCloudBilling, OccurredAt: at}, // not lower case
		{ID: "i", Kind: KindCloudCostActual, Quantity: 1, Unit: "euro", Source: SourceCloudBilling, OccurredAt: at},
		{ID: "j", Kind: KindCloudComputeEstimate, Quantity: 1, Unit: "hours", Source: SourceCloudEstimate, OccurredAt: at},
		{ID: "k", Kind: KindCloudCostActual, Quantity: 1, Unit: "eur", UnitPrice: -1, Source: SourceCloudBilling, OccurredAt: at},
	}
	for _, e := range bad {
		if err := e.Validate(); !errors.Is(err, ErrInvalidEvent) {
			t.Errorf("%s %v %q: accepted", e.Kind, e.Quantity, e.Unit)
		}
	}
	if CurrencyUnit("EUR") != "eur" || CurrencyUnit("eu") != "" || CurrencyUnit("e1r") != "" {
		t.Error("CurrencyUnit")
	}
	if !KnownKind(KindCloudCostActual) || KnownKind("cloud_cost") {
		t.Error("KnownKind")
	}
}

// TestTheOverheadIsReportedLast checks where a report puts the buckets.
func TestTheOverheadIsReportedLast(t *testing.T) {
	db := openDB(t, "state.db")
	at := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	l := New(db, "m").WithClock(func() time.Time { return at.Add(time.Hour) })
	if _, err := l.Record(
		Event{ID: "1", CustomerID: OverheadBucket, Kind: KindCloudCostActual, Quantity: 2, Unit: "usd", UnitPrice: 1, Source: SourceCloudBilling, OccurredAt: at},
		Event{ID: "2", CustomerID: "", Kind: KindCloudCostActual, Quantity: 1, Unit: "usd", UnitPrice: 1, Source: SourceCloudBilling, OccurredAt: at},
		Event{ID: "3", CustomerID: "cus_x", Kind: KindCloudCostActual, Quantity: 3, Unit: "eur", UnitPrice: 1.1, Source: SourceCloudBilling, OccurredAt: at},
	); err != nil {
		t.Fatal(err)
	}
	rep, err := BuildReport(db, Query{From: at, To: at.Add(24 * time.Hour)}, at.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Customers) != 3 || rep.Customers[0].CustomerID != "cus_x" || rep.Customers[1].CustomerID != ProviderBucket ||
		rep.Customers[2].CustomerID != OverheadBucket {
		t.Fatalf("customers = %+v", rep.Customers)
	}
	if rep.Customers[2].Name == "" {
		t.Error("the overhead has no name in the report")
	}
}
