package billing

// invoice.go: the invoices the hub makes for a billing system that bills by
// invoice (Task 20529).
//
// One invoice per linked customer and calendar month (UTC), made once the
// month has ended and the ledger has had a day (InvoiceSettings.Delay) to
// take in its last usage. Its lines are the month's usage of each kind the
// ledger prices, at the ledger's own prices, and the cloud cost passed
// through to the customer at cost, each pool's markup on a line of its own.
//
// It is planned a day at a time, as the journal of a billing system with
// meters is planned an hour at a time: for each kind of usage, and each cloud
// cost subject, and each day, what the ledger holds beyond what earlier
// invoices billed of it (statedb.BillingPartsIn). So the first invoice after
// a link bills from the hour of the link; usage the ledger records for a day
// after its invoice was made — a device's run settling late — is billed on
// the next invoice as a line of its own; a cloud day that becomes final, or
// is revised, after its month's invoice is billed then too, a revision down
// as a credit taken off the total. What an invoice billed is written with it,
// as its parts, in one transaction: the next one never bills it again.
//
// Every invoice row is sent under a number derived from its key alone
// (InvoiceNumber), which the billing system refuses a second invoice under:
// a row sent twice — after a lost answer, a restart, or a leader that died
// between making the invoice and sending it — is one invoice.

import (
	"errors"
	"fmt"
	"math"
	"net/mail"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Bounds of an invoice line's words: PayPal's.
const (
	maxLineName        = 200
	maxLineDescription = 1000
	// maxInvoiceLines bounds an invoice's lines: PayPal takes 100 items.
	maxInvoiceLines = 100
)

// DueInvoicePeriod returns the billing period whose invoice is due at now:
// the latest month that ended at least delay ago.
func DueInvoicePeriod(now time.Time, delay time.Duration) Period {
	cur := MonthOf(now.Add(-delay))
	return Period{Start: cur.Start.AddDate(0, -1, 0), End: cur.Start}
}

// invoiceLine accumulates one line while it is planned.
type invoiceLine struct {
	kind, subject string
	month         Period
	from, to      time.Time
	amount        float64 // in the billing currency
	usage         float64 // the ledger's quantity, for usage
	corrects      bool    // it bills days billed before
	markups       map[string]bool
	conversion    string
	posting       statedb.CloudPosting
}

func (l *invoiceLine) cover(day time.Time) {
	if l.from.IsZero() || day.Before(l.from) {
		l.from = day
	}
	if end := day.Add(24 * time.Hour); end.After(l.to) {
		l.to = end
	}
}

// planInvoice plans a's invoice for the billing period due now, unless it has
// one: a row with its parts to send, or — when there is nothing to bill, or
// only credits — a skipped row without parts, which says so and carries
// what there is to the next invoice.
func (e *Engine) planInvoice(a statedb.BillingAccount, now time.Time, res *PassResult) error {
	period := DueInvoicePeriod(now, e.set.Invoice.Delay)
	if !period.End.After(a.ReportFrom.UTC().Truncate(time.Hour)) {
		return nil // linked after the period ended: its first invoice is the next one
	}
	planned, err := e.db.BillingSyncPlanned(e.name(), a.CustomerID, statedb.BillingSyncInvoice, period.Start,
		period.End)
	if err != nil || planned {
		return err
	}
	_, err = e.planInvoiceFor(a, period, InvoiceKey(e.name(), a.CustomerID, period.Start, 1), now, false, res)
	return err
}

// ClosingInvoiceKey is the journal key of customerID's closing invoice at
// provider for the period [start, end): the invoice made when the customer
// stops being billed there, up to end.
func ClosingInvoiceKey(provider, customerID string, start, end time.Time) string {
	return strings.Join([]string{statedb.BillingSyncInvoice, keyPart(provider), keyPart(customerID),
		strconv.FormatInt(start.UTC().Unix(), 10), "close", strconv.FormatInt(end.UTC().Unix(), 10)}, "/")
}

// CloseInvoice plans customerID's closing invoice — everything the ledger
// holds for it beyond what its invoices billed, up to the hour — when it is
// linked to this engine's billing system and that bills by invoice: for a
// customer about to be unlinked, or linked to another billing system, whose
// month in progress no invoice would bill otherwise. It reports whether it
// planned one: there may be nothing to bill. An error says the customer's
// usage cannot be invoiced as it stands, and why.
func (e *Engine) CloseInvoice(customerID string) (bool, error) {
	if e.invoicer == nil {
		return false, nil
	}
	a, found, err := e.db.GetBillingAccount(customerID)
	if err != nil || !found || a.Provider != e.name() || !a.Linked() {
		return false, err
	}
	now := e.now()
	end := now.Truncate(time.Hour)
	if !end.After(a.ReportFrom.UTC().Truncate(time.Hour)) {
		return false, nil
	}
	start := MonthOf(end.Add(-time.Nanosecond)).Start
	var res PassResult
	planned, err := e.planInvoiceFor(a, Period{Start: start, End: end}, ClosingInvoiceKey(e.name(), customerID, start,
		end), now, true, &res)
	if err == nil && !planned && len(res.Problems) > 0 {
		err = fmt.Errorf("billing: %s", strings.Join(res.Problems, "; "))
	}
	return planned, err
}

// planInvoiceFor plans a's invoice under key for period: a regular one for a
// month, or a closing one up to the hour. It reports whether it planned an
// invoice to send.
func (e *Engine) planInvoiceFor(a statedb.BillingAccount, period Period, key string, now time.Time, closing bool, res *PassResult) (bool, error) {
	inv := e.set.Invoice
	reportFrom := a.ReportFrom.UTC().Truncate(time.Hour)
	c, err := e.db.GetCustomer(a.CustomerID)
	if err != nil {
		res.problem("cannot invoice %s: %v", a.CustomerID, err)
		return false, nil
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(c.BillingContact))
	if err != nil || addr.Address == "" {
		// Tried again on every pass: the invoice waits for an address, and
		// bills everything when it has one.
		res.problem("cannot invoice %s for %s: its billing contact %q is no email address to send the invoice to",
			c.Slug, period.Label(), truncateRunes(c.BillingContact, 80))
		return false, nil
	}
	if e.set.Currency != "usd" && e.set.RateFromUSD <= 0 {
		res.problem("cannot invoice %s for %s: the ledger prices in USD, and the hub has no rate into %s",
			c.Slug, period.Label(), strings.ToUpper(e.set.Currency))
		return false, nil
	}

	// Where to look from: the days the invoices billed up to, and a lookback
	// before them for what the ledger gained since — or, for a customer no
	// invoice billed anything yet, the hour it was linked. An invoice that
	// was not made for months, for want of an address or with only credits,
	// leaves its days to the next one however long that takes.
	through, err := e.db.BillingInvoicedThrough(e.name(), a.CustomerID)
	if err != nil {
		return false, err
	}
	from := reportFrom
	if !through.IsZero() {
		from = period.Start
		if through.Before(from) {
			from = through
		}
		from = from.Add(-inv.Lookback)
		if reportFrom.After(from) {
			from = reportFrom
		}
	}
	// What the last invoice billed under: a kind of usage, or the cloud's
	// bill, it did not bill is billed from its end — never back to days it
	// was not billed for when they passed.
	kindFrom := map[string]time.Time{}
	ptFrom := from.Truncate(24 * time.Hour)
	if rf := reportFrom.Truncate(24 * time.Hour); rf.After(ptFrom) {
		ptFrom = rf
	}
	if last, ok, err := e.db.LatestBillingInvoice(e.name(), a.CustomerID); err != nil {
		return false, err
	} else if ok {
		if prev, err := DecodeInvoice(last.Request); err == nil && prev.Configured {
			had := map[string]bool{}
			for _, k := range prev.Kinds {
				had[k] = true
			}
			for _, k := range inv.Kinds {
				if !had[k] && last.PeriodEnd.After(from) {
					kindFrom[k] = last.PeriodEnd
				}
			}
			if !prev.PassThrough && last.PeriodEnd.After(ptFrom) {
				ptFrom = last.PeriodEnd
			}
		}
	}

	var parts []statedb.BillingSyncPart
	lines := map[string]*invoiceLine{}
	line := func(kind, subject string, day time.Time) *invoiceLine {
		month := MonthOf(day)
		k := kind + "\x00" + subject + "\x00" + strconv.FormatInt(month.Start.Unix(), 10)
		l, ok := lines[k]
		if !ok {
			l = &invoiceLine{kind: kind, subject: subject, month: month, markups: map[string]bool{}}
			lines[k] = l
		}
		l.cover(day)
		return l
	}

	// Usage the ledger priced, a day at a time.
	days, err := e.db.UsageDaysOf(a.CustomerID, inv.Kinds, from, period.End)
	if err != nil {
		return false, err
	}
	billed, err := e.db.BillingPartsIn(e.name(), a.CustomerID, statedb.BillingPartUsage,
		from.Truncate(24*time.Hour), period.End)
	if err != nil {
		return false, err
	}
	byDay := make(map[string]statedb.BillingReported, len(billed))
	for _, b := range billed {
		byDay[reportedKey(b.Subject, b.PeriodStart)] = b
	}
	for _, d := range days {
		if kf, ok := kindFrom[d.Kind]; ok && d.Day.Before(kf.Truncate(24*time.Hour)) {
			continue
		}
		r := byDay[reportedKey(d.Kind, d.Day)]
		delta := d.AmountUSD - r.Quantity
		tol := 1e-9 * math.Max(1, math.Abs(d.AmountUSD))
		if delta < -tol {
			res.problem("%s's %s on %s is priced at %v USD, below the %v USD invoiced already", c.Slug, d.Kind,
				d.Day.Format("2006-01-02"), d.AmountUSD, r.Quantity)
			continue
		}
		if delta <= tol {
			continue
		}
		parts = append(parts, statedb.BillingSyncPart{Kind: statedb.BillingPartUsage, Subject: d.Kind,
			PeriodStart: d.Day, PeriodEnd: d.Day.Add(24 * time.Hour), Revision: r.Revision + 1, Quantity: delta,
			Usage: d.Quantity - r.Usage, Prior: r.Quantity})
		l := line(d.Kind, "", d.Day)
		l.amount += delta * e.set.RateFromUSD
		l.usage += d.Quantity - r.Usage
		l.corrects = l.corrects || r.Rows > 0
	}

	// Cloud cost passed through, for the days the cloud's bill is final.
	cloud := strings.ToLower(strings.TrimSpace(e.set.CloudProvider))
	if e.set.PassThrough && cloud != "" {
		if err := e.invoicePassThrough(a, c.Slug, cloud, ptFrom, period.End, &parts, line, res); err != nil {
			return false, err
		}
	}

	out, credit, credits, err := e.invoiceLines(lines, period, a.CustomerID)
	if err != nil {
		res.problem("cannot invoice %s for %s: %v", c.Slug, period.Label(), err)
		return false, nil
	}
	spec := InvoiceSpec{Key: key, IdempotencyKey: IdempotencyKey(key), Number: InvoiceNumber(inv.Prefix, key, period.Start),
		CustomerRef: a.ProviderCustomerID, CustomerID: c.ID, Slug: c.Slug, Name: c.Name, Email: addr.Address,
		Currency: e.set.Currency, Period: period, Date: now.UTC().Truncate(24 * time.Hour), Lines: out,
		CreditMinor: credit, Closing: closing, Configured: true, Kinds: append([]string(nil), inv.Kinds...),
		PassThrough: e.set.PassThrough && cloud != ""}
	if credit > 0 {
		spec.CreditNote = truncateRunes("Credit for cloud cost revised down after it was invoiced: "+
			strings.Join(credits, "; ")+".", 500)
	}
	row := statedb.BillingSyncRow{Key: key, Provider: e.name(), CustomerID: a.CustomerID,
		Kind: statedb.BillingSyncInvoice, Subject: period.Start.Format("2006-01"), PeriodStart: period.Start,
		PeriodEnd: period.End, Revision: 1, Currency: e.set.Currency, IdempotencyKey: spec.IdempotencyKey,
		State: statedb.BillingSyncPending, CreatedAt: now, CreatedBy: e.set.Holder}
	total := spec.TotalMinor()
	if len(out) == 0 || total <= 0 {
		if closing {
			// Nothing to bill: no closing invoice. A credit is left with
			// the days it is for.
			return false, nil
		}
		// Nothing to bill: the period is settled with a row that says so,
		// and holds no parts — whatever there was, a credit among it, is
		// planned again with the next period's invoice.
		row.State, row.DoneAt = statedb.BillingSyncSkipped, now
		row.LastError = "nothing to invoice for " + period.Label()
		if credit > 0 {
			row.LastError += fmt.Sprintf(": a credit of %s waits for the next invoice", FormatMinor(credit, e.set.Currency))
		}
		parts = nil
		spec.Lines, spec.CreditMinor, spec.CreditNote = nil, 0, ""
		total = 0
	}
	row.Quantity = FromMinor(total, e.set.Currency)
	req, err := encodeRequest(spec)
	if err != nil {
		return false, err
	}
	row.Request = req
	inserted, current, err := e.db.PlanBillingInvoiceFor(a, row, parts)
	if errors.Is(err, statedb.ErrBillingPlanStale) {
		// Another invoice billed some of these days since they were read:
		// planned again from what is billed now.
		if closing {
			return false, err
		}
		res.problem("%s's invoice for %s is planned again: %v", c.Slug, period.Label(), err)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	planned := inserted && current && row.State == statedb.BillingSyncPending
	if planned && !closing {
		res.Planned++
	}
	return planned, nil
}

// invoiceLines turns the lines planned into an invoice's — those that bill
// something, in minor units — and its credit: what lines that bill less than
// nothing take off. A line per kind or subject and month, unless that makes
// more than an invoice takes: then one per kind or subject.
func (e *Engine) invoiceLines(lines map[string]*invoiceLine, period Period, customerID string) ([]InvoiceLine, int64, []string, error) {
	group := func(byMonth bool) []*invoiceLine {
		if byMonth {
			out := make([]*invoiceLine, 0, len(lines))
			for _, l := range lines {
				out = append(out, l)
			}
			return out
		}
		merged := map[string]*invoiceLine{}
		var out []*invoiceLine
		for _, l := range lines {
			k := l.kind + "\x00" + l.subject
			m, ok := merged[k]
			if !ok {
				c := *l
				c.markups = map[string]bool{}
				m = &c
				m.month = Period{Start: l.from, End: l.to}
				m.amount, m.usage = 0, 0
				merged[k] = m
				out = append(out, m)
			}
			m.amount += l.amount
			m.usage += l.usage
			m.corrects = m.corrects || l.corrects
			for p := range l.markups {
				m.markups[p] = true
			}
			if l.from.Before(m.from) {
				m.from = l.from
			}
			if l.to.After(m.to) {
				m.to = l.to
			}
			m.month = Period{Start: m.from, End: m.to}
			if l.conversion != "" {
				m.conversion = l.conversion
			}
		}
		return out
	}
	invoiced := map[int64]bool{}
	for _, l := range lines {
		ms := l.month.Start
		if _, ok := invoiced[ms.Unix()]; ok || !ms.Before(period.Start) {
			continue
		}
		done, err := e.db.BillingSyncPlanned(e.name(), customerID, statedb.BillingSyncInvoice, ms, l.month.End)
		if err != nil {
			return nil, 0, nil, err
		}
		invoiced[ms.Unix()] = done
	}
	for _, byMonth := range []bool{true, false} {
		ordered := group(byMonth)
		sort.Slice(ordered, func(i, j int) bool {
			a, b := ordered[i], ordered[j]
			if !a.month.Start.Equal(b.month.Start) {
				return a.month.Start.Before(b.month.Start)
			}
			if ra, rb := lineRank(a.kind), lineRank(b.kind); ra != rb {
				return ra < rb
			}
			return a.subject < b.subject
		})
		var out []InvoiceLine
		var credit int64
		var credits []string
		for _, l := range ordered {
			minor, err := ToMinor(l.amount, e.set.Currency)
			if err != nil {
				return nil, 0, nil, err
			}
			invoicedMonth := byMonth && invoiced[l.month.Start.Unix()]
			switch {
			case minor > 0:
				out = append(out, e.lineOf(l, minor, period, invoicedMonth))
			case minor < 0:
				credit += -minor
				credits = append(credits, fmt.Sprintf("%s (%s)", strings.TrimSuffix(
					e.lineOf(l, -minor, period, invoicedMonth).Name, "."), FormatMinor(-minor, e.set.Currency)))
			}
		}
		if len(out) <= maxInvoiceLines {
			return out, credit, credits, nil
		}
	}
	return nil, 0, nil, fmt.Errorf("more lines than the %d an invoice takes", maxInvoiceLines)
}

// invoicePassThrough adds to parts, and to the lines, the cloud cost passed
// through to a for the final days in [from, to) beyond what earlier invoices
// billed of it.
func (e *Engine) invoicePassThrough(a statedb.BillingAccount, slug, cloud string, from, to time.Time, parts *[]statedb.BillingSyncPart, line func(kind, subject string, day time.Time) *invoiceLine, res *PassResult) error {
	if !to.After(from) {
		return nil
	}
	postings, err := e.db.ListCloudPostings(statedb.CloudPostingFilter{Provider: cloud, CustomerID: a.CustomerID,
		From: from, To: to})
	if err != nil || len(postings) == 0 {
		return err
	}
	final := map[string]bool{}
	scopes := map[string]bool{}
	for _, p := range postings {
		scopes[p.Scope] = true
	}
	for scope := range scopes {
		days, err := e.db.ListCloudCostDays(cloud, scope, from, to)
		if err != nil {
			return err
		}
		for _, d := range days {
			if !d.FinalAt.IsZero() {
				final[scope+"\x00"+strconv.FormatInt(d.Day.Unix(), 10)] = true
			}
		}
	}
	billed, err := e.db.BillingPartsIn(e.name(), a.CustomerID, statedb.BillingPartPassThrough, from, to)
	if err != nil {
		return err
	}
	byDay := make(map[string]statedb.BillingReported, len(billed))
	for _, b := range billed {
		byDay[reportedKey(b.Subject, b.PeriodStart)] = b
	}
	for _, p := range postings {
		if p.Kind != metering.KindCloudCostActual && p.Kind != metering.KindCloudCostMarkup {
			continue
		}
		day := p.Day.UTC().Truncate(24 * time.Hour)
		if !final[p.Scope+"\x00"+strconv.FormatInt(day.Unix(), 10)] {
			continue
		}
		subject := PassThroughSubject(cloud, p.PoolID, p.Currency, p.Kind)
		r := byDay[reportedKey(subject, day)]
		srcDelta := p.Amount - r.Quantity
		if math.Abs(srcDelta) <= 1e-9*math.Max(1, math.Abs(p.Amount)) {
			continue
		}
		_, amount, conversion, ok := e.convert(srcDelta, p.Currency, p.USDRate)
		if !ok {
			res.problem("cannot invoice %s's %s of %s for pool %s on %s: it is in %s, and the hub has no rate from "+
				"it into %s", slug, p.Kind, cloud, p.PoolID, day.Format("2006-01-02"), strings.ToUpper(p.Currency),
				strings.ToUpper(e.set.Currency))
			continue
		}
		*parts = append(*parts, statedb.BillingSyncPart{Kind: statedb.BillingPartPassThrough, Subject: subject,
			PeriodStart: day, PeriodEnd: day.Add(24 * time.Hour), Revision: r.Revision + 1, Quantity: srcDelta,
			Currency: strings.ToLower(p.Currency), Prior: r.Quantity})
		l := line(p.Kind, subject, day)
		l.amount += amount
		l.corrects = l.corrects || r.Rows > 0
		if p.Kind == metering.KindCloudCostMarkup {
			l.markups[strconv.FormatFloat(p.MarkupPercent, 'f', -1, 64)] = true
		}
		if conversion != "" {
			l.conversion = conversion
		}
		l.posting = p
	}
	return nil
}

// lineRank orders an invoice's lines: usage first, then the cloud's cost and
// its markup.
func lineRank(kind string) int {
	order := []string{metering.KindModelCostUSD, metering.KindExecutorSeconds, metering.KindStorageGBHours,
		metering.KindEgressBytes, metering.KindCloudCostActual, metering.KindCloudCostMarkup}
	for i, k := range order {
		if k == kind {
			return i
		}
	}
	return len(order)
}

// lineOf is the invoice line l bills, minor its amount. invoiced says the
// month of its days had an invoice of its own already.
func (e *Engine) lineOf(l *invoiceLine, minor int64, period Period, invoiced bool) InvoiceLine {
	span := Period{Start: l.from, End: l.to}
	// The invoice's own month by its name; days of an earlier one, or days
	// billed before, precisely.
	when := l.month.Label()
	if l.corrects || l.month.Start.Before(period.Start) {
		when = span.Label()
		if l.to.Sub(l.from) == 24*time.Hour {
			when = l.from.Format("2006-01-02")
		}
	}
	late := ""
	switch {
	case l.corrects:
		late = " Recorded after an earlier invoice billed these days."
	case invoiced:
		late = " Recorded after " + l.month.Label() + " was invoiced."
	}
	var name, desc string
	switch l.kind {
	case metering.KindModelCostUSD:
		name = "Model usage, " + when
		desc = "Model API usage at its estimated cost, " + when + " (UTC)."
	case metering.KindExecutorSeconds:
		name = "Executor runtime, " + when
		desc = fmt.Sprintf("%s executor-hours, %s (UTC).", formatQuantity(l.usage/3600, 2), when)
	case metering.KindStorageGBHours:
		name = "Storage, " + when
		desc = fmt.Sprintf("%s GiB-hours of runner volumes, %s (UTC).", formatQuantity(l.usage, 2), when)
	case metering.KindEgressBytes:
		name = "Egress, " + when
		desc = fmt.Sprintf("%s GiB through the egress proxy, %s (UTC).", formatQuantity(l.usage/(1<<30), 3), when)
	case metering.KindCloudCostActual, metering.KindCloudCostMarkup:
		cloud := cloudName(strings.SplitN(l.subject, "/", 2)[0])
		pool := l.posting.PoolID
		if l.kind == metering.KindCloudCostMarkup {
			name = fmt.Sprintf("Markup on %s compute, pool %s, %s", cloud, pool, when)
			pct := ""
			if len(l.markups) == 1 {
				for m := range l.markups {
					pct = " of " + m + "%"
				}
			}
			desc = fmt.Sprintf("Markup%s on %s compute for pool %s, %s (UTC).", pct, cloud, pool, when)
		} else {
			name = fmt.Sprintf("%s compute, pool %s, %s, at cost", cloud, pool, when)
			desc = fmt.Sprintf("%s compute for pool %s, %s (UTC), passed through at cost.", cloud, pool, when)
		}
		if cloud == "Azure" {
			desc += fmt.Sprintf(" Azure cost reference: Cost Management scope %s, tag cloop-pool=%s.",
				truncateRunes(l.posting.Scope, 160), pool)
		}
		if l.conversion != "" {
			desc += " Last day " + l.conversion + "."
		}
	default:
		name = l.kind + ", " + when
		desc = l.kind + ", " + when + " (UTC)."
	}
	return InvoiceLine{Kind: l.kind, Subject: l.subject, Name: truncateRunes(name, maxLineName),
		Description: truncateRunes(desc+late, maxLineDescription), AmountMinor: minor, Period: span}
}

// formatQuantity renders a quantity for an invoice's words.
func formatQuantity(v float64, decimals int) string {
	return strconv.FormatFloat(v, 'f', decimals, 64)
}
