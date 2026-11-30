package statedb

import (
	"errors"
	"testing"
	"time"
)

// TestUsageDaysReadWholeDaysAndTheHoursAtTheEdges: a span starting inside a
// day reads that day's hours from the hour on, whole days from the daily
// rollup, and a day it ends inside up to its end — the sums the hours make.
func TestUsageDaysReadWholeDaysAndTheHoursAtTheEdges(t *testing.T) {
	db := billingDB(t)
	d1 := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	var evs []UsageEvent
	add := func(id string, at time.Time, q float64) {
		evs = append(evs, UsageEvent{ID: id, CustomerID: "c-acme", Kind: "executor_seconds", Quantity: q,
			Unit: "seconds", UnitPrice: 0.001, Source: "run_meter", OccurredAt: at})
	}
	add("before-from", d1.Add(8*time.Hour), 100)
	add("d1-late", d1.Add(15*time.Hour), 200)
	add("d2", d1.Add(30*time.Hour), 400)
	add("d3-early", d1.Add(49*time.Hour), 800)
	add("d3-after-to", d1.Add(60*time.Hour), 1600)
	evs = append(evs, UsageEvent{ID: "other", CustomerID: "c-globex", Kind: "executor_seconds", Quantity: 5,
		Unit: "seconds", Source: "run_meter", OccurredAt: d1.Add(30 * time.Hour)})
	if _, err := db.InsertUsageEvents(evs); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RollUpUsage(0, d1.Add(72*time.Hour), "test"); err != nil {
		t.Fatal(err)
	}
	from, to := d1.Add(10*time.Hour+20*time.Minute), d1.Add(52*time.Hour)
	got, err := db.UsageDaysOf("c-acme", []string{"executor_seconds"}, from, to)
	if err != nil || len(got) != 3 {
		t.Fatalf("days %v %+v", err, got)
	}
	want := []struct {
		day float64
		q   float64
	}{{0, 200}, {1, 400}, {2, 800}}
	for i, w := range want {
		if g := got[i]; !g.Day.Equal(d1.Add(time.Duration(w.day)*24*time.Hour)) || g.Quantity != w.q ||
			g.AmountUSD < w.q*0.001-1e-9 || g.AmountUSD > w.q*0.001+1e-9 {
			t.Fatalf("day %d: %+v", i, g)
		}
	}
	// Within one day: the hours alone.
	got, err = db.UsageDaysOf("c-acme", []string{"executor_seconds"}, d1.Add(9*time.Hour), d1.Add(16*time.Hour))
	if err != nil || len(got) != 1 || got[0].Quantity != 200 {
		t.Fatalf("one day %v %+v", err, got)
	}
}

func invoiceRow(key string) BillingSyncRow {
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	return BillingSyncRow{Key: key, Provider: "stripe", CustomerID: "c-acme", Kind: BillingSyncInvoice,
		PeriodStart: start, PeriodEnd: start.AddDate(0, 1, 0), Revision: 1, Quantity: 4.75, Currency: "usd",
		IdempotencyKey: "idem-" + key, Request: `{}`, State: BillingSyncPending}
}

// TestBillingInvoiceIsPlannedWithItsPartsOnce: an invoice row and its parts
// are written together, once per key, only for the link they were planned
// from; what they bill is read back by subject and day, and pruned with the
// row.
func TestBillingInvoiceIsPlannedWithItsPartsOnce(t *testing.T) {
	db := billingDB(t)
	a := linkAcme(t, db)
	d1 := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	parts := []BillingSyncPart{
		{Kind: BillingPartUsage, Subject: "model_cost_usd", PeriodStart: d1, PeriodEnd: d1.Add(24 * time.Hour),
			Quantity: 1.25, Usage: 1.25},
		{Kind: BillingPartUsage, Subject: "model_cost_usd", PeriodStart: d1.Add(24 * time.Hour),
			PeriodEnd: d1.Add(48 * time.Hour), Quantity: 0.5, Usage: 0.5},
		{Kind: BillingPartPassThrough, Subject: "azure/gpu/usd/cloud_cost_actual", PeriodStart: d1,
			PeriodEnd: d1.Add(24 * time.Hour), Quantity: 12.34, Currency: "USD"},
	}
	ins, cur, err := db.PlanBillingInvoiceFor(a, invoiceRow("invoice/1"), parts)
	if err != nil || !ins || !cur {
		t.Fatalf("plan: %v %v %v", ins, cur, err)
	}
	// The same key again — another process planning the same invoice from a
	// ledger that moved on — writes nothing: the first row keeps its parts.
	more := append(parts, BillingSyncPart{Kind: BillingPartUsage, Subject: "egress_bytes", PeriodStart: d1,
		PeriodEnd: d1.Add(24 * time.Hour), Quantity: 9})
	if ins, cur, err := db.PlanBillingInvoiceFor(a, invoiceRow("invoice/1"), more); err != nil || ins || !cur {
		t.Fatalf("again: %v %v %v", ins, cur, err)
	}
	got, err := db.ListBillingSyncParts("invoice/1")
	if err != nil || len(got) != 3 || got[2].Currency != "usd" || got[0].Part != 1 || got[2].Part != 3 {
		t.Fatalf("parts %v %+v", err, got)
	}
	billed, err := db.BillingPartsIn("stripe", "c-acme", BillingPartUsage, d1, d1.Add(72*time.Hour))
	if err != nil || len(billed) != 2 || billed[0].Quantity != 1.25 || billed[1].Usage != 0.5 || billed[0].Rows != 1 {
		t.Fatalf("billed %v %+v", err, billed)
	}
	if planned, err := db.BillingSyncPlanned("stripe", "c-acme", BillingSyncInvoice, invoiceRow("x").PeriodStart,
		invoiceRow("x").PeriodEnd); err != nil || !planned {
		t.Fatalf("planned %v %v", planned, err)
	}
	if planned, err := db.BillingSyncPlanned("stripe", "c-acme", BillingSyncInvoice, invoiceRow("x").PeriodStart,
		invoiceRow("x").PeriodEnd.Add(-time.Hour)); err != nil || planned {
		t.Fatalf("another period's end: %v %v", planned, err)
	}
	if through, err := db.BillingInvoicedThrough("stripe", "c-acme"); err != nil || !through.Equal(invoiceRow("x").PeriodEnd) {
		t.Fatalf("invoiced through %v %v", through, err)
	}
	// Parts planned from a read another invoice has moved on from: refused,
	// nothing written.
	stalePart := parts[0]
	stalePart.Prior = 0
	if _, _, err := db.PlanBillingInvoiceFor(a, invoiceRow("invoice/stale"), []BillingSyncPart{stalePart}); !errors.Is(err,
		ErrBillingPlanStale) {
		t.Fatalf("stale parts: %v", err)
	}
	if _, found, _ := db.GetBillingSync("invoice/stale"); found {
		t.Fatal("a stale invoice was written")
	}
	freshPart := parts[0]
	freshPart.Prior, freshPart.Quantity = 1.25, 0.5
	fresh := invoiceRow("invoice/fresh")
	fresh.CreatedAt = d1.Add(time.Hour)
	if ins, _, err := db.PlanBillingInvoiceFor(a, fresh, []BillingSyncPart{freshPart}); err != nil || !ins {
		t.Fatalf("fresh parts: %v %v", ins, err)
	}
	if latest, ok, err := db.LatestBillingInvoice("stripe", "c-acme"); err != nil || !ok || latest.Key != "invoice/fresh" {
		t.Fatalf("latest %v %v %+v", ok, err, latest)
	}
	// Unlinking leaves an invoice still to send to be sent.
	if _, err := db.UnlinkBillingAccount("c-acme", d1, "admin", nil); err != nil {
		t.Fatal(err)
	}
	if r, _, _ := db.GetBillingSync("invoice/fresh"); r.State != BillingSyncPending {
		t.Fatalf("an invoice was skipped by the unlink: %+v", r)
	}
	// Planned from a link that is no longer: nothing.
	stale := a
	stale.LinkGen++
	if ins, cur, err := db.PlanBillingInvoiceFor(stale, invoiceRow("invoice/2"), parts); err != nil || ins || cur {
		t.Fatalf("stale link: %v %v %v", ins, cur, err)
	}
	// A part of no kind is refused before anything is written.
	if _, _, err := db.PlanBillingInvoiceFor(a, invoiceRow("invoice/3"), []BillingSyncPart{{Kind: "meter",
		Subject: "x", PeriodStart: d1}}); err == nil {
		t.Fatal("a part of no kind was taken")
	}
	// Pruned with its row once sent and old enough.
	if _, err := db.SettleBillingSync("invoice/1", BillingSyncSent, "INV2-1", "test", "admin", d1, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := db.PruneBillingSync(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if got, err := db.ListBillingSyncParts("invoice/1"); err != nil || len(got) != 0 {
		t.Fatalf("parts after the prune: %v %+v", err, got)
	}
}

func TestBillingSubscriptionIsNotedOnALinkedAccountOnly(t *testing.T) {
	db := billingDB(t)
	at := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	if noted, err := db.NoteBillingSubscription("c-acme", "stripe", "I-1", at, "test"); err != nil || noted {
		t.Fatalf("unlinked: %v %v", noted, err)
	}
	linkAcme(t, db)
	if noted, err := db.NoteBillingSubscription("c-acme", "paypal", "I-1", at, "test"); err != nil || noted {
		t.Fatalf("another provider: %v %v", noted, err)
	}
	if noted, err := db.NoteBillingSubscription("c-acme", "stripe", "I-1", at, "test"); err != nil || !noted {
		t.Fatalf("linked: %v %v", noted, err)
	}
	a, _, _ := db.GetBillingAccount("c-acme")
	if a.SubscriptionID != "I-1" || a.AppliedSeq != a.SyncSeq || a.SyncSeq == 0 {
		t.Fatalf("account %+v", a)
	}
	// A read begun before the note does not apply over it.
	if applied, err := db.ApplyBillingStatus(BillingStatusUpdate{CustomerID: "c-acme", Provider: "stripe",
		Seq: a.SyncSeq - 1, Status: "canceled", At: at}, nil); err != nil || applied.Applied {
		t.Fatalf("an older read applied: %+v %v", applied, err)
	}
	// Another subscription does not stand in for the one the account is
	// read from.
	if noted, err := db.NoteBillingSubscription("c-acme", "stripe", "I-2", at, "test"); err != nil || noted {
		t.Fatalf("replaced: %v %v", noted, err)
	}
	if a, _, _ := db.GetBillingAccount("c-acme"); a.SubscriptionID != "I-1" {
		t.Fatalf("account %+v", a)
	}
}
