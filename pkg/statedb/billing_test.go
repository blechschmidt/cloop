package statedb

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func billingDB(t *testing.T) *DB {
	t.Helper()
	db := openFresh(t)
	for _, c := range []CustomerRow{{ID: "c-acme", Slug: "acme", Name: "Acme"}, {ID: "c-globex", Slug: "globex",
		Name: "Globex"}} {
		if _, err := db.CreateCustomer(c, nil); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func customerRow(provider, customer string, gen int) func(BillingAccount) BillingSyncRow {
	return func(a BillingAccount) BillingSyncRow {
		key := "customer/" + provider + "/" + customer + "/" + string(rune('0'+a.LinkGen))
		return BillingSyncRow{Key: key, Provider: provider, CustomerID: customer, Kind: BillingSyncCustomer,
			Revision: a.LinkGen, IdempotencyKey: "idem-" + key, Request: `{"link_gen":1}`}
	}
}

// linkAcme links c-acme to "stripe" as cus_1.
func linkAcme(t *testing.T, db *DB) BillingAccount {
	t.Helper()
	at := time.Date(2026, 11, 1, 10, 30, 0, 0, time.UTC)
	a, changed, err := db.RequestBillingLink(BillingLinkRequest{CustomerID: "c-acme", Provider: "stripe", At: at,
		By: "admin"}, customerRow("stripe", "c-acme", 1), nil)
	if err != nil || !changed || a.State != BillingAccountPending || a.LinkGen != 1 {
		t.Fatalf("request: %v %v %+v", err, changed, a)
	}
	if !a.ReportFrom.Equal(at.Truncate(time.Hour)) {
		t.Fatalf("report_from %v, want the hour of the link", a.ReportFrom)
	}
	a, linked, err := db.CompleteBillingLink("c-acme", "stripe", 1, "cus_1", at, "billing:stripe", nil)
	if err != nil || !linked || !a.Linked() {
		t.Fatalf("complete: %v %v %+v", err, linked, a)
	}
	return a
}

func TestBillingLinkIsRequestedOnceAndCompletedForItsGeneration(t *testing.T) {
	db := billingDB(t)
	a := linkAcme(t, db)
	// Asking again for the same provider changes nothing.
	again, changed, err := db.RequestBillingLink(BillingLinkRequest{CustomerID: "c-acme", Provider: "stripe"},
		customerRow("stripe", "c-acme", 2), nil)
	if err != nil || changed || again.LinkGen != a.LinkGen || !again.Linked() {
		t.Fatalf("relink: %v %v %+v", err, changed, again)
	}
	// A completion for a generation that moved on is ignored.
	if _, linked, err := db.CompleteBillingLink("c-acme", "stripe", 7, "cus_other", time.Time{}, "x", nil); err != nil || linked {
		t.Fatalf("stale completion: %v %v", err, linked)
	}
	// Another customer cannot take the same billing account.
	if _, _, err := db.RequestBillingLink(BillingLinkRequest{CustomerID: "c-globex", Provider: "stripe"},
		customerRow("stripe", "c-globex", 1), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CompleteBillingLink("c-globex", "stripe", 1, "cus_1", time.Time{}, "x", nil); !errors.Is(err, ErrBillingCustomerTaken) {
		t.Fatalf("taken: %v", err)
	}
	got, found, err := db.FindBillingAccount("stripe", "cus_1")
	if err != nil || !found || got.CustomerID != "c-acme" {
		t.Fatalf("find: %v %v %+v", err, found, got)
	}
	// Linking to another provider links anew: a new generation, no status.
	b, changed, err := db.RequestBillingLink(BillingLinkRequest{CustomerID: "c-acme", Provider: "paypal"},
		customerRow("paypal", "c-acme", 2), nil)
	if err != nil || !changed || b.LinkGen != 2 || b.State != BillingAccountPending || b.ProviderCustomerID != "" {
		t.Fatalf("other provider: %v %v %+v", err, changed, b)
	}
}

func TestBillingLinkRefusesAClosedCustomer(t *testing.T) {
	db := billingDB(t)
	if _, _, err := db.SetCustomerStatus("c-globex", CustomerStatusClosed, "admin", "gone", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RequestBillingLink(BillingLinkRequest{CustomerID: "c-globex", Provider: "stripe"},
		customerRow("stripe", "c-globex", 1), nil); !errors.Is(err, ErrCustomerClosed) {
		t.Fatalf("closed: %v", err)
	}
	if _, _, err := db.RequestBillingLink(BillingLinkRequest{CustomerID: "nobody", Provider: "stripe"},
		customerRow("stripe", "nobody", 1), nil); !errors.Is(err, ErrCustomerNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

func costControl(s string) string {
	switch s {
	case "active", "trialing":
		return CustomerBillingActive
	case "past_due":
		return CustomerBillingPastDue
	case "unpaid", "canceled":
		return CustomerBillingSuspended
	}
	return ""
}

// TestBillingStatusAppliesOnlyOverOlderReads: two reads of an account begun
// in one order and applied in the other leave the later read standing.
func TestBillingStatusAppliesOnlyOverOlderReads(t *testing.T) {
	db := billingDB(t)
	linkAcme(t, db)
	_, first, err := db.BeginBillingStatusRead("c-acme", "stripe")
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := db.BeginBillingStatusRead("c-acme", "stripe")
	if err != nil || second <= first {
		t.Fatalf("seq %d then %d: %v", first, second, err)
	}
	var audited []BillingChange
	audit := func(c BillingChange) ([]*AuditEvent, error) {
		audited = append(audited, c)
		return []*AuditEvent{{Actor: "billing:stripe", EventType: "billing.status.change", EntityType: "customer",
			EntityID: c.Customer.ID}}, nil
	}
	got, err := db.ApplyBillingStatus(BillingStatusUpdate{CustomerID: "c-acme", Provider: "stripe", Seq: second,
		Status: "past_due", CostControl: costControl, Reason: "stripe: subscription sub_1 is past_due"}, audit)
	if err != nil || !got.Applied || !got.Changed || !got.BillingChanged || got.BillingNext.Status != CustomerBillingPastDue {
		t.Fatalf("second read: %v %+v", err, got)
	}
	// The first read arrives late with an older answer: it does not apply.
	got, err = db.ApplyBillingStatus(BillingStatusUpdate{CustomerID: "c-acme", Provider: "stripe", Seq: first,
		Status: "active", CostControl: costControl}, audit)
	if err != nil || got.Applied || got.Changed {
		t.Fatalf("stale read applied: %v %+v", err, got)
	}
	// A read numbered past the last one begun is refused too.
	if got, err = db.ApplyBillingStatus(BillingStatusUpdate{CustomerID: "c-acme", Provider: "stripe", Seq: second + 5,
		Status: "active", CostControl: costControl}, audit); err != nil || got.Applied {
		t.Fatalf("unbegun read applied: %v %+v", err, got)
	}
	b, _, err := db.GetCustomerBilling("c-acme")
	if err != nil || b.Status != CustomerBillingPastDue || b.Source != "stripe" {
		t.Fatalf("billing %+v %v", b, err)
	}
	a, _, _ := db.GetBillingAccount("c-acme")
	if a.Status != "past_due" || a.AppliedSeq != second {
		t.Fatalf("account %+v", a)
	}
	if len(audited) != 1 || audited[0].BillingNext == nil || audited[0].AccountPrev.Status != "" {
		t.Fatalf("audited %+v", audited)
	}
}

// TestBillingStatusMovesCostControlOnlyWhenItsStandingMoves: the billing
// system's word moves the customer's billing status when it moves to another
// standing; a status an administrator set by hand it only ever tightens, so
// what a customer does at the billing system's pages cannot lift a hold the
// hub's administrators put on it.
func TestBillingStatusMovesCostControlOnlyWhenItsStandingMoves(t *testing.T) {
	db := billingDB(t)
	linkAcme(t, db)
	apply := func(status string) BillingStatusApplied {
		t.Helper()
		_, seq, err := db.BeginBillingStatusRead("c-acme", "stripe")
		if err != nil {
			t.Fatal(err)
		}
		got, err := db.ApplyBillingStatus(BillingStatusUpdate{CustomerID: "c-acme", Provider: "stripe", Seq: seq,
			Status: status, CostControl: costControl, Reason: "stripe says " + status}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	billing := func() CustomerBillingRow {
		t.Helper()
		b, _, err := db.GetCustomerBilling("c-acme")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	manual := func(status string) {
		t.Helper()
		if _, _, _, err := db.SetCustomerBilling(CustomerBillingRow{CustomerID: "c-acme", Status: status,
			Reason: "by hand", Source: "api"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := apply("active"); !got.BillingChanged || got.BillingNext.Status != CustomerBillingActive {
		t.Fatalf("first status: %+v", got)
	}
	// An administrator suspends the customer's billing by hand.
	manual(CustomerBillingSuspended)
	for _, st := range []string{"trialing", "past_due", "canceled", "active"} {
		if got := apply(st); got.BillingChanged {
			t.Fatalf("%s moved a status set by hand: %+v", st, got)
		}
		if b := billing(); b.Status != CustomerBillingSuspended || b.Source != "api" {
			t.Fatalf("after %s: %+v", st, b)
		}
	}
	// Set active by hand: the billing system tightens it, and owns it after.
	manual(CustomerBillingActive)
	if got := apply("past_due"); !got.BillingChanged || got.BillingNext.Source != "stripe" ||
		got.BillingNext.Status != CustomerBillingPastDue {
		t.Fatalf("past_due over active by hand: %+v", got)
	}
	if got := apply("active"); !got.BillingChanged || got.BillingNext.Status != CustomerBillingActive {
		t.Fatalf("active again: %+v", got)
	}
	// No status (no subscription) says nothing.
	if got := apply(""); !got.Changed || got.BillingChanged {
		t.Fatalf("none: %+v", got)
	}
}

func TestBillingStatusLeavesAClosedCustomersBillingAlone(t *testing.T) {
	db := billingDB(t)
	linkAcme(t, db)
	if _, _, err := db.SetCustomerStatus("c-acme", CustomerStatusClosed, "admin", "gone", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	_, seq, err := db.BeginBillingStatusRead("c-acme", "stripe")
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.ApplyBillingStatus(BillingStatusUpdate{CustomerID: "c-acme", Provider: "stripe", Seq: seq,
		Status: "canceled", CostControl: costControl}, nil)
	if err != nil || !got.Applied || got.BillingChanged {
		t.Fatalf("closed: %v %+v", err, got)
	}
}

func usageRow(key string, q float64, rev int) BillingSyncRow {
	hour := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	return BillingSyncRow{Key: key, Provider: "stripe", CustomerID: "c-acme", Kind: BillingSyncUsage,
		Subject: "model_cost_usd", PeriodStart: hour, PeriodEnd: hour.Add(time.Hour), Revision: rev, Quantity: q,
		IdempotencyKey: "idem-" + key, Request: `{}`, CreatedAt: hour.Add(2 * time.Hour)}
}

func TestBillingJournalPlansEachKeyOnce(t *testing.T) {
	db := billingDB(t)
	rows := []BillingSyncRow{usageRow("u/1", 2.5, 1), usageRow("u/1", 9, 1), usageRow("u/2", 0.5, 2)}
	ins, err := db.PlanBillingSync(rows)
	if err != nil || !ins[0] || ins[1] || !ins[2] {
		t.Fatalf("inserted %v %v", ins, err)
	}
	// The first write of a key stands: its quantity and request are frozen.
	r, _, err := db.GetBillingSync("u/1")
	if err != nil || r.Quantity != 2.5 || r.State != BillingSyncPending {
		t.Fatalf("row %+v %v", r, err)
	}
	rep, err := db.BillingReportedIn("stripe", "c-acme", BillingSyncUsage, time.Time{}, time.Now())
	if err != nil || len(rep) != 1 || rep[0].Quantity != 3 || rep[0].Revision != 2 || rep[0].Rows != 2 {
		t.Fatalf("reported %+v %v", rep, err)
	}
	if _, err := db.PlanBillingSync([]BillingSyncRow{{Key: "", IdempotencyKey: "x"}}); err == nil {
		t.Fatal("a row without a key was written")
	}
}

// TestBillingJournalClaimIsExclusive: of two processes claiming one row, one
// holds it until its claim lapses, and only the holder records its outcome.
func TestBillingJournalClaimIsExclusive(t *testing.T) {
	db := billingDB(t)
	if _, err := db.PlanBillingSync([]BillingSyncRow{usageRow("u/1", 1, 1)}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	wins := make(chan string, 8)
	for _, who := range []string{"a", "b", "c", "d"} {
		wg.Add(1)
		go func(who string) {
			defer wg.Done()
			if _, ok, err := db.ClaimBillingSync("u/1", who, now, now.Add(10*time.Minute)); err == nil && ok {
				wins <- who
			}
		}(who)
	}
	wg.Wait()
	close(wins)
	var winners []string
	for w := range wins {
		winners = append(winners, w)
	}
	if len(winners) != 1 {
		t.Fatalf("%d processes hold the claim: %v", len(winners), winners)
	}
	holder := winners[0]
	other := "z"
	// The loser's outcome is not recorded.
	if done, err := db.FinishBillingSync("u/1", other, BillingSyncOutcome{Sent: true, ProviderRef: "x"}, nil); err != nil || done {
		t.Fatalf("non-holder recorded: %v %v", done, err)
	}
	// The claim lapses: another process takes the row and sends it.
	later := now.Add(11 * time.Minute)
	r, ok, err := db.ClaimBillingSync("u/1", other, later, later.Add(10*time.Minute))
	if err != nil || !ok || r.Attempts != 2 || !r.FirstAttemptAt.Equal(now) {
		t.Fatalf("reclaim: %v %v %+v", err, ok, r)
	}
	if done, err := db.FinishBillingSync("u/1", holder, BillingSyncOutcome{Sent: true, ProviderRef: "late"}, nil); err != nil || done {
		t.Fatalf("a lapsed holder recorded: %v %v", done, err)
	}
	if done, err := db.FinishBillingSync("u/1", other, BillingSyncOutcome{Sent: true, ProviderRef: "evt_1", At: later}, nil); err != nil || !done {
		t.Fatalf("holder: %v %v", done, err)
	}
	r, _, _ = db.GetBillingSync("u/1")
	if r.State != BillingSyncSent || r.ProviderRef != "evt_1" {
		t.Fatalf("row %+v", r)
	}
	// A sent row is never claimed again.
	if _, ok, _ := db.ClaimBillingSync("u/1", "a", later.Add(time.Hour), later.Add(2*time.Hour)); ok {
		t.Fatal("a sent row was claimed")
	}
}

func TestBillingJournalRetryKeepsTheFirstUncertainAttempt(t *testing.T) {
	db := billingDB(t)
	if _, err := db.PlanBillingSync([]BillingSyncRow{usageRow("u/1", 1, 1)}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	step := func(at time.Time, o BillingSyncOutcome) BillingSyncRow {
		t.Helper()
		if _, ok, err := db.ClaimBillingSync("u/1", "a", at, at.Add(time.Minute)); err != nil || !ok {
			t.Fatalf("claim at %v: %v %v", at, ok, err)
		}
		o.At, o.Retry = at, at
		if done, err := db.FinishBillingSync("u/1", "a", o, nil); err != nil || !done {
			t.Fatalf("finish: %v %v", done, err)
		}
		r, _, _ := db.GetBillingSync("u/1")
		return r
	}
	r := step(t0, BillingSyncOutcome{Error: "400"})
	if !r.UncertainSince.IsZero() {
		t.Fatalf("a refused attempt is not uncertain: %+v", r)
	}
	r = step(t0.Add(time.Minute), BillingSyncOutcome{Uncertain: true, Error: "no answer"})
	if !r.UncertainSince.Equal(t0.Add(time.Minute)) {
		t.Fatalf("uncertain since %v", r.UncertainSince)
	}
	r = step(t0.Add(2*time.Minute), BillingSyncOutcome{Uncertain: true, Error: "500"})
	if !r.UncertainSince.Equal(t0.Add(time.Minute)) {
		t.Fatalf("the window moved: %v", r.UncertainSince)
	}
	r = step(t0.Add(3*time.Minute), BillingSyncOutcome{RestartWindow: true, Error: "400"})
	if !r.UncertainSince.IsZero() {
		t.Fatalf("restarted window: %v", r.UncertainSince)
	}
	if r.Attempts != 4 || r.LastError != "400" {
		t.Fatalf("row %+v", r)
	}
}

func TestBillingJournalSettleByAPerson(t *testing.T) {
	db := billingDB(t)
	if _, err := db.PlanBillingSync([]BillingSyncRow{usageRow("u/1", 1, 1), usageRow("u/2", 1, 2)}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	if _, ok, _ := db.ClaimBillingSync("u/1", "a", now, now.Add(time.Minute)); !ok {
		t.Fatal("claim")
	}
	if done, _ := db.FinishBillingSync("u/1", "a", BillingSyncOutcome{Unconfirmed: true, Uncertain: true, At: now}, nil); !done {
		t.Fatal("unconfirmed")
	}
	var audited []string
	audit := func(c BillingChange) ([]*AuditEvent, error) {
		audited = append(audited, c.Sync.State)
		return nil, nil
	}
	r, err := db.SettleBillingSync("u/1", BillingSyncPending, "", "resend", "admin", now, audit)
	if err != nil || r.State != BillingSyncPending || !r.UncertainSince.IsZero() || r.ResolvedBy != "admin" {
		t.Fatalf("resend: %v %+v", err, r)
	}
	r, err = db.SettleBillingSync("u/1", BillingSyncSent, "evt_9", "delivered", "admin", now, audit)
	if err != nil || r.State != BillingSyncSent || r.ProviderRef != "evt_9" {
		t.Fatalf("delivered: %v %+v", err, r)
	}
	if _, err := db.SettleBillingSync("u/1", BillingSyncSkipped, "", "", "admin", now, audit); err == nil {
		t.Fatal("a sent row was settled again")
	}
	r, err = db.SettleBillingSync("u/2", BillingSyncSkipped, "", "goodwill", "admin", now, audit)
	if err != nil || r.State != BillingSyncSkipped {
		t.Fatalf("skip: %v %+v", err, r)
	}
	if _, err := db.SettleBillingSync("nope", BillingSyncSkipped, "", "", "admin", now, audit); !errors.Is(err, ErrBillingSyncNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if len(audited) != 3 {
		t.Fatalf("audited %v", audited)
	}
	// A skipped row counts as reported: the planner never plans it again.
	rep, _ := db.BillingReportedIn("stripe", "c-acme", BillingSyncUsage, time.Time{}, now)
	if len(rep) != 1 || rep[0].Quantity != 2 {
		t.Fatalf("reported %+v", rep)
	}
	sum, err := db.SummarizeBillingSync("stripe", "")
	if err != nil || sum.Counts[BillingSyncSent] != 1 || sum.Counts[BillingSyncSkipped] != 1 {
		t.Fatalf("summary %+v %v", sum, err)
	}
}

func TestBillingUnlinkSkipsWhatWasStillToSend(t *testing.T) {
	db := billingDB(t)
	linkAcme(t, db)
	if _, err := db.PlanBillingSync([]BillingSyncRow{usageRow("u/1", 1, 1)}); err != nil {
		t.Fatal(err)
	}
	removed, err := db.UnlinkBillingAccount("c-acme", time.Time{}, "admin", nil)
	if err != nil || !removed {
		t.Fatalf("unlink: %v %v", removed, err)
	}
	if _, found, _ := db.GetBillingAccount("c-acme"); found {
		t.Fatal("the account is still there")
	}
	r, _, _ := db.GetBillingSync("u/1")
	if r.State != BillingSyncSkipped || r.ResolvedBy != "admin" {
		t.Fatalf("pending row %+v", r)
	}
	if removed, err := db.UnlinkBillingAccount("c-acme", time.Time{}, "admin", nil); err != nil || removed {
		t.Fatalf("second unlink: %v %v", removed, err)
	}
	// Linked again: a new generation, whose creation request is a new row.
	a, changed, err := db.RequestBillingLink(BillingLinkRequest{CustomerID: "c-acme", Provider: "stripe"},
		customerRow("stripe", "c-acme", 2), nil)
	if err != nil || !changed || a.LinkGen != 2 {
		t.Fatalf("relink after unlink: %v %v %+v", err, changed, a)
	}
	rows, err := db.ListBillingSync(BillingSyncFilter{Kind: BillingSyncCustomer, State: BillingSyncPending})
	if err != nil || len(rows) != 1 || rows[0].Revision != 2 {
		t.Fatalf("pending creation %+v %v", rows, err)
	}
}

func TestBillingWebhookEventIsTakenOnce(t *testing.T) {
	db := billingDB(t)
	ev := BillingWebhookEvent{Provider: "stripe", EventID: "evt_1", Type: "customer.subscription.updated",
		Created: time.Unix(1_800_000_000, 0)}
	got, act, err := db.TakeBillingWebhookEvent(ev)
	if err != nil || !act || got.Attempts != 1 {
		t.Fatalf("first: %v %v %+v", err, act, got)
	}
	// It failed: a retry of the delivery is acted on again.
	if err := db.FinishBillingWebhookEvent("stripe", "evt_1", BillingEventReceived, "", "c-acme", "timeout", time.Time{}); err != nil {
		t.Fatal(err)
	}
	got, act, err = db.TakeBillingWebhookEvent(ev)
	if err != nil || !act || got.Attempts != 2 || got.LastError != "timeout" {
		t.Fatalf("retry: %v %v %+v", err, act, got)
	}
	if err := db.FinishBillingWebhookEvent("stripe", "evt_1", BillingEventProcessed, "status active", "c-acme", "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	// Processed: a replay is not acted on.
	got, act, err = db.TakeBillingWebhookEvent(ev)
	if err != nil || act || got.State != BillingEventProcessed || got.CustomerID != "c-acme" {
		t.Fatalf("replay: %v %v %+v", err, act, got)
	}
	// The same ID from another provider is another event.
	if _, act, _ := db.TakeBillingWebhookEvent(BillingWebhookEvent{Provider: "paypal", EventID: "evt_1"}); !act {
		t.Fatal("an event of another provider was taken as a replay")
	}
	list, err := db.ListBillingWebhookEvents("stripe", 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("list %v %+v", err, list)
	}
	n, err := db.PruneBillingWebhookEvents(time.Now().Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("prune %d %v", n, err)
	}
}

func TestBillingUsageHoursReadTheHourlyRollups(t *testing.T) {
	db := billingDB(t)
	h := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	evs := []UsageEvent{
		{ID: "a", CustomerID: "c-acme", Project: "/p1", Kind: "model_cost_usd", Quantity: 1.5, Unit: "usd", UnitPrice: 1,
			Source: "model_relay", OccurredAt: h.Add(5 * time.Minute)},
		{ID: "b", CustomerID: "c-acme", Project: "/p2", Kind: "model_cost_usd", Quantity: 2, Unit: "usd", UnitPrice: 1,
			Source: "model_relay", OccurredAt: h.Add(50 * time.Minute)},
		{ID: "c", CustomerID: "c-acme", Kind: "executor_seconds", Quantity: 60, Unit: "seconds", Source: "run_meter",
			OccurredAt: h.Add(time.Hour)},
		{ID: "d", CustomerID: "c-globex", Kind: "model_cost_usd", Quantity: 9, Unit: "usd", UnitPrice: 1,
			Source: "model_relay", OccurredAt: h},
	}
	if _, err := db.InsertUsageEvents(evs); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RollUpUsage(0, h.Add(2*time.Hour), "test"); err != nil {
		t.Fatal(err)
	}
	got, err := db.UsageHoursOf("c-acme", []string{"model_cost_usd", "executor_seconds"}, h, h.Add(3*time.Hour))
	if err != nil || len(got) != 2 {
		t.Fatalf("hours %v %+v", err, got)
	}
	if got[0].Kind != "model_cost_usd" || got[0].Quantity != 3.5 || !got[0].Hour.Equal(h) ||
		got[1].Kind != "executor_seconds" || !got[1].Hour.Equal(h.Add(time.Hour)) {
		t.Fatalf("hours %+v", got)
	}
}

// TestBillingClaimOfALapsedAttemptIsUncertain: an attempt whose sender died
// before it recorded an answer — its claim lapsed rather than cleared — makes
// the row uncertain since that attempt, so the window in which it is safe to
// send it again under its key runs from then.
func TestBillingClaimOfALapsedAttemptIsUncertain(t *testing.T) {
	db := billingDB(t)
	if _, err := db.PlanBillingSync([]BillingSyncRow{usageRow("u/1", 1, 1), usageRow("u/2", 1, 1)}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	if _, ok, _ := db.ClaimBillingSync("u/1", "dead", t0, t0.Add(10*time.Minute)); !ok {
		t.Fatal("claim")
	}
	later := t0.Add(30 * time.Hour)
	r, ok, err := db.ClaimBillingSync("u/1", "next", later, later.Add(10*time.Minute))
	if err != nil || !ok || !r.UncertainSince.Equal(t0) || !r.LastAttemptAt.Equal(later) {
		t.Fatalf("after a lapsed claim: %v %v %+v", err, ok, r)
	}
	// One whose sender recorded its outcome is not uncertain.
	if _, ok, _ := db.ClaimBillingSync("u/2", "a", t0, t0.Add(10*time.Minute)); !ok {
		t.Fatal("claim")
	}
	if done, _ := db.FinishBillingSync("u/2", "a", BillingSyncOutcome{Error: "400", Retry: t0, At: t0}, nil); !done {
		t.Fatal("finish")
	}
	r, ok, _ = db.ClaimBillingSync("u/2", "b", later, later.Add(10*time.Minute))
	if !ok || !r.UncertainSince.IsZero() {
		t.Fatalf("after a recorded refusal: %+v", r)
	}
}

// TestBillingPlanningChecksTheLinkItWasPlannedFrom: rows planned from an
// account that was unlinked, or linked anew, meanwhile are not written.
func TestBillingPlanningChecksTheLinkItWasPlannedFrom(t *testing.T) {
	db := billingDB(t)
	a := linkAcme(t, db)
	ins, current, err := db.PlanBillingSyncFor(a, []BillingSyncRow{usageRow("u/1", 1, 1)})
	if err != nil || !current || !ins[0] {
		t.Fatalf("linked: %v %v %v", err, current, ins)
	}
	if _, err := db.UnlinkBillingAccount("c-acme", time.Time{}, "admin", nil); err != nil {
		t.Fatal(err)
	}
	ins, current, err = db.PlanBillingSyncFor(a, []BillingSyncRow{usageRow("u/2", 1, 2)})
	if err != nil || current || ins[0] {
		t.Fatalf("after unlink: %v %v %v", err, current, ins)
	}
	if _, found, _ := db.GetBillingSync("u/2"); found {
		t.Fatal("a row was planned for an unlinked customer")
	}
}

// TestBillingCustomerRowSettledAsSentLinksTheCustomer: a creation row settled
// as delivered links the customer to the account named, in the same
// transaction; without one it is refused, and a skipped one is linked anew.
func TestBillingCustomerRowSettledAsSentLinksTheCustomer(t *testing.T) {
	db := billingDB(t)
	a, _, err := db.RequestBillingLink(BillingLinkRequest{CustomerID: "c-acme", Provider: "stripe"},
		customerRow("stripe", "c-acme", 1), nil)
	if err != nil {
		t.Fatal(err)
	}
	key := "customer/stripe/c-acme/1"
	if _, err := db.SettleBillingSync(key, BillingSyncSent, "", "delivered", "admin", time.Time{}, nil); err == nil {
		t.Fatal("delivered without the billing system's customer ID")
	}
	if _, err := db.SettleBillingSync(key, BillingSyncSent, "cus_9", "delivered", "admin", time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := db.GetBillingAccount("c-acme"); !got.Linked() || got.ProviderCustomerID != "cus_9" ||
		got.LinkGen != a.LinkGen {
		t.Fatalf("account %+v", got)
	}
	// Globex's creation skipped by a person: linking it again starts anew.
	if _, _, err := db.RequestBillingLink(BillingLinkRequest{CustomerID: "c-globex", Provider: "stripe"},
		customerRow("stripe", "c-globex", 1), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SettleBillingSync("customer/stripe/c-globex/1", BillingSyncSkipped, "", "", "admin", time.Time{},
		nil); err != nil {
		t.Fatal(err)
	}
	g, changed, err := db.RequestBillingLink(BillingLinkRequest{CustomerID: "c-globex", Provider: "stripe"},
		customerRow("stripe", "c-globex", 2), nil)
	if err != nil || !changed || g.LinkGen != 2 || g.State != BillingAccountPending {
		t.Fatalf("relink after a skipped creation: %v %v %+v", err, changed, g)
	}
}
