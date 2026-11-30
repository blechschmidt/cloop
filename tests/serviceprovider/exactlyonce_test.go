package serviceprovider_test

// exactlyonce_test.go: what "exactly once" means at each billing system, and
// how the suite checks it — against the billing systems' own record of what
// they were sent, the hub's billing journal, and the usage ledger.

import (
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
)

// meteredKinds are the kinds the hub reports to Stripe's meters, and each
// meter's event name and divisor, as the hub's configuration says.
var meteredKinds = map[string]struct {
	event   string
	divisor float64
}{
	"executor_seconds": {meterExecutorHours, 3600},
	"model_cost_usd":   {meterModelSpend, 1},
	"model_tokens":     {meterModelTokens, 1},
}

// usageHours are the hours tn's metered usage may fall in: from the start of
// the hour the test began to the hour now.
func (w *world) usageHours() []time.Time {
	var out []time.Time
	for h := w.began.UTC().Truncate(time.Hour); !h.After(time.Now().UTC()); h = h.Add(time.Hour) {
		out = append(out, h)
	}
	return out
}

// reported sums tn's sent usage reports per kind and hour.
func reportedUsage(rows []journalRow) map[string]map[time.Time]float64 {
	out := map[string]map[time.Time]float64{}
	for _, r := range rows {
		if r.Kind != "usage" || r.State != "sent" {
			continue
		}
		if out[r.Subject] == nil {
			out[r.Subject] = map[time.Time]float64{}
		}
		out[r.Subject][r.PeriodStart.UTC()] += r.Quantity
	}
	return out
}

// awaitUsageReported waits until every hour of tn's metered usage in the
// ledger has been reported in full: the sent reports of each kind and hour
// add up to what the ledger holds for it.
func (w *world) awaitUsageReported(tn *tenant) {
	w.t.Helper()
	waitFor(w.t, tn.slug+"'s usage reported in full", 6*time.Minute, func() (bool, string) {
		rows := w.journal(tn)
		for _, r := range rows {
			if r.State != "sent" {
				return false, "row " + r.Key + " is " + r.State
			}
		}
		rep := reportedUsage(rows)
		for _, h := range w.usageHours() {
			u := w.usage(tn, h, h.Add(time.Hour))
			for kind := range meteredKinds {
				ledger, sent := u[kind].Quantity, rep[kind][h]
				if !near(ledger, sent, 1e-9) {
					return false, fmt.Sprintf("%s in the hour from %s: ledger %v, reported %v", kind,
						h.Format("15:04"), ledger, sent)
				}
			}
		}
		return true, ""
	})
}

// checkStripe holds Stripe's record to the journal and the ledger: one meter
// event per usage report, under the report's own identifier, for tn's Stripe
// customer, of the report's quantity in the meter's unit, at the end of the
// report's hour; no meter event that is no report; one invoice item per
// pass-through report, of its amount; the held request answered again from
// Stripe's idempotency memory rather than applied twice.
func (w *world) checkStripe(tn *tenant, rows []journalRow, heldKey string) {
	t := w.t
	st := w.bill.stripe
	events := map[string][]int{}
	all := st.MeterEvents()
	for i, ev := range all {
		events[ev.Identifier] = append(events[ev.Identifier], i)
	}
	items := map[string]int{}
	for _, it := range st.InvoiceItems() {
		items[it.Metadata["cloop_sync_key"]]++
	}
	usageRows, passRows := 0, 0
	for _, r := range rows {
		switch r.Kind {
		case "usage":
			usageRows++
			m, ok := meteredKinds[r.Subject]
			if !ok {
				t.Errorf("a usage report of %s, a kind no meter reports", r.Subject)
				continue
			}
			got := events[billing.IdempotencyKey(r.Key)]
			if len(got) != 1 {
				t.Errorf("report %s reached Stripe as %d meter events", r.Key, len(got))
				continue
			}
			ev := all[got[0]]
			// The report's quantity in the meter's unit, as a meter event
			// carries a value: at most nine decimal places.
			if want, _ := billing.FormatValue(r.Quantity / m.divisor); ev.Payload["value"] != want {
				t.Errorf("meter event %s reports %q %s, the report %q (%v)", ev.Identifier, ev.Payload["value"],
					ev.EventName, want, r.Quantity/m.divisor)
			}
			if ev.EventName != m.event || ev.Payload["stripe_customer_id"] != tn.stripeCustomer {
				t.Errorf("meter event %s went to meter %s for %s", ev.Identifier, ev.EventName,
					ev.Payload["stripe_customer_id"])
			}
			if want := r.PeriodEnd.Add(-time.Second).Unix(); ev.Timestamp != want {
				t.Errorf("meter event %s is timed %d, the end of its hour is %d", ev.Identifier, ev.Timestamp, want)
			}
		case "pass_through":
			passRows++
			if n := items[r.Key]; n != 1 {
				t.Errorf("pass-through report %s reached Stripe as %d invoice items", r.Key, n)
			}
		}
	}
	if len(all) != usageRows {
		t.Errorf("Stripe holds %d meter events and the journal %d usage reports", len(all), usageRows)
	}
	if n := len(st.InvoiceItems()); n != passRows {
		t.Errorf("Stripe holds %d invoice items and the journal %d pass-through reports", n, passRows)
	}
	if usageRows == 0 {
		t.Error("no usage of Acme's was reported to Stripe")
	}

	// Each invoice item is its report's amount, for tn, and together they
	// are the cloud cost of tn's final days: the billed figure and its
	// markup, to the cent.
	finals := map[time.Time]bool{}
	today := dayOf(time.Now())
	rep := w.cloudReport(today.Add(-3*24*time.Hour), today.Add(24*time.Hour))
	c := rep.of(tn)
	wantDay := map[string]int64{}
	for _, d := range c.Days {
		if d.Status != "billed" {
			continue
		}
		finals[d.Day.UTC()] = true
		wantDay[d.Day.UTC().Format("2006-01-02")+"/cloud_cost_actual"] += cents(usd(d.Billed))
		wantDay[d.Day.UTC().Format("2006-01-02")+"/cloud_cost_markup"] += cents(usd(d.Markup))
	}
	gotDay := map[string]int64{}
	for _, it := range st.InvoiceItems() {
		if it.Customer != tn.stripeCustomer || it.Currency != "usd" {
			t.Errorf("invoice item %s is for %s in %s", it.ID, it.Customer, it.Currency)
		}
		day, err := time.Parse("2006-01-02", it.Metadata["cloop_day"])
		if err != nil || !finals[day] {
			t.Errorf("invoice item %s invoices %q, which is no final day of %s's cloud cost", it.ID,
				it.Metadata["cloop_day"], tn.slug)
		}
		gotDay[it.Metadata["cloop_day"]+"/"+it.Metadata["cloop_kind"]] += it.Amount
	}
	for k, v := range wantDay {
		if v != 0 && gotDay[k] != v {
			t.Errorf("Stripe invoiced %d cents of %s's %s; the hub's report has %d", gotDay[k], tn.slug, k, v)
		}
	}
	if len(finals) == 0 || len(gotDay) == 0 {
		t.Errorf("no final day of %s's cloud cost was invoiced: report %s", tn.slug, jsonOf(c))
	}

	// The held request: applied once, and answered again from memory.
	var applied, replayed int
	for _, r := range st.Requests() {
		if r.IdempotencyKey != heldKey {
			continue
		}
		if r.Replayed {
			replayed++
		} else if r.Status == http.StatusOK {
			applied++
		}
	}
	if applied != 1 || replayed < 1 {
		t.Errorf("the held meter event was applied %d time(s) and replayed %d; want once, then from memory",
			applied, replayed)
	}
	for _, r := range rows {
		if billing.IdempotencyKey(r.Key) == heldKey && (r.Attempts < 2 || r.UncertainSince.IsZero()) {
			t.Errorf("the held report %s: %d attempt(s), uncertain since %v; the restarted hub should have sent it "+
				"again as one whose outcome it did not know", r.Key, r.Attempts, r.UncertainSince)
		}
	}
}

// checkPayPal holds the one PayPal invoice the hub made for tn, of those not
// in before, to the ledger. It is the first the hub made for tn, so it bills
// everything from the hour tn is billed from: a line for each
// kind of usage the hub prices, at the ledger's amount up to the invoice's
// end, and the cloud's bill of each whole day before the one the invoice
// ends on that is final, at what the cloud billed and the markup apart;
// nothing else, and nothing twice.
func (w *world) checkPayPal(tn *tenant, before map[string]bool) {
	t := w.t
	pp := w.bill.paypal
	var row *journalRow
	for _, r := range w.journal(tn) {
		if r.Kind == "invoice" && r.State == "sent" {
			rr := r
			if row != nil {
				t.Errorf("two invoices of %s were sent: %s and %s", tn.slug, row.Key, rr.Key)
			}
			row = &rr
		}
	}
	if row == nil {
		t.Fatalf("no invoice of %s's was sent; journal %s", tn.slug, jsonOf(w.journal(tn)))
	}
	var lines []struct {
		name  string
		minor int64
	}
	var total int64
	var sentTimes int
	for _, inv := range pp.Invoices() {
		if before[inv.ID] {
			continue
		}
		if inv.Detail.Reference != "cloop-"+tn.id {
			t.Errorf("PayPal's invoice %s is for %q, not %s", inv.ID, inv.Detail.Reference, tn.slug)
			continue
		}
		if inv.ID != row.ProviderRef {
			t.Errorf("PayPal's invoice %s is not the one the journal sent, %s", inv.ID, row.ProviderRef)
		}
		sentTimes = inv.SentTimes
		for _, it := range inv.Items {
			q, err1 := strconv.ParseFloat(it.Quantity, 64)
			a, err2 := strconv.ParseFloat(it.UnitAmount.Value, 64)
			if err1 != nil || err2 != nil {
				t.Errorf("invoice item %q: quantity %q, amount %q", it.Name, it.Quantity, it.UnitAmount.Value)
				continue
			}
			minor := int64(math.Round(q * a * 100))
			lines = append(lines, struct {
				name  string
				minor int64
			}{it.Name, minor})
			total += minor
		}
		to := ""
		if len(inv.PrimaryRecipients) > 0 {
			to = inv.PrimaryRecipients[0].BillingInfo.EmailAddress
		}
		if to != tn.contact {
			t.Errorf("PayPal's invoice goes to %q, %s's billing contact is %s", to, tn.slug, tn.contact)
		}
	}
	if sentTimes != 1 {
		t.Errorf("PayPal sent %s's invoice %d time(s)", tn.slug, sentTimes)
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i].name < lines[j].name })
	sum := func(prefix string) (int64, int) {
		var v int64
		n := 0
		for _, l := range lines {
			if strings.HasPrefix(l.name, prefix) {
				v += l.minor
				n++
			}
		}
		return v, n
	}
	u := w.usage(tn, w.reportFrom, row.PeriodEnd)
	for kind, prefix := range map[string]string{"executor_seconds": "Executor runtime",
		"model_cost_usd": "Model usage"} {
		want := cents(u[kind].AmountUSD)
		got, n := sum(prefix)
		if want == 0 && n == 0 {
			continue
		}
		if n == 0 || math.Abs(float64(got-want)) > 1 {
			t.Errorf("%s's invoice bills %d cents in %d line(s) of %q; the ledger holds %d cents of %s from %s to %s",
				tn.slug, got, n, prefix, want, kind, w.reportFrom.Format(time.RFC3339), row.PeriodEnd.Format(time.RFC3339))
		}
	}
	today := dayOf(time.Now())
	rep := w.cloudReport(today.Add(-3*24*time.Hour), today.Add(24*time.Hour))
	var billed, marked float64
	var days []string
	for _, d := range rep.of(tn).Days {
		day := d.Day.UTC()
		if d.Status == "billed" && !day.Before(w.reportFrom) && day.Before(dayOf(row.PeriodEnd)) {
			billed += usd(d.Billed)
			marked += usd(d.Markup)
			days = append(days, day.Format("2006-01-02"))
		}
	}
	got, n := sum("Azure compute")
	markup, _ := sum("Markup on Azure")
	if len(days) == 0 || got != cents(billed) || markup != cents(marked) {
		t.Errorf("%s's invoice passes %d cents of Azure compute through in %d line(s), and %d of markup; the final "+
			"days it covers (%v) hold %d and %d", tn.slug, got, n, markup, days, cents(billed), cents(marked))
	}
	if total <= 0 {
		t.Errorf("%s's invoice totals %d cents: %v", tn.slug, total, lines)
	}
	w.t.Logf("%s's closing invoice %s: %v", tn.slug, row.ProviderRef, lines)
}
