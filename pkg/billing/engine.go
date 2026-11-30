package billing

// engine.go: planning the billing journal from the usage ledger, sending it,
// settling what cannot be sent, and acting on the billing system's
// notifications.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Meter maps a kind of usage the ledger records to a meter at the billing
// system.
type Meter struct {
	// Kind is the ledger's kind: model_cost_usd, model_tokens,
	// executor_seconds, storage_gb_hours or egress_bytes.
	Kind string `json:"kind"`
	// Name is the meter's name at the billing system (Stripe's event_name).
	Name string `json:"name"`
	// DivideBy converts the ledger's unit to the meter's: 3600 reports
	// executor seconds as hours. 0 or 1 reports the ledger's unit.
	DivideBy float64 `json:"divide_by,omitempty"`
}

func (m Meter) divisor() float64 {
	if m.DivideBy > 0 {
		return m.DivideBy
	}
	return 1
}

// MeterableKinds are the kinds of usage a meter may report. The cloud's bill
// is not among them: it is passed through as invoice items, at cost.
func MeterableKinds() []string {
	return []string{metering.KindModelCostUSD, metering.KindModelTokens, metering.KindExecutorSeconds,
		metering.KindStorageGBHours, metering.KindEgressBytes}
}

// InvoiceableKinds are the kinds of usage an invoice the hub makes may bill:
// those the ledger prices. Model tokens carry no price — the model calls'
// cost is model_cost_usd — and the cloud's bill is passed through on lines of
// its own.
func InvoiceableKinds() []string {
	return []string{metering.KindModelCostUSD, metering.KindExecutorSeconds, metering.KindStorageGBHours,
		metering.KindEgressBytes}
}

// Defaults and bounds of Settings.
const (
	// DefaultUsageLookback is how far back hours are looked at again for
	// usage the rollups gained after they were reported.
	DefaultUsageLookback = 72 * time.Hour
	// MaxUsageLookback stays inside the 35 days a meter event's timestamp
	// may be in the past.
	MaxUsageLookback = 30 * 24 * time.Hour
	// DefaultPassThroughLookback covers the 62 days a cloud cost sync can
	// reach back, and the week it takes to finalise them.
	DefaultPassThroughLookback = 70 * 24 * time.Hour
	// DefaultSettle is how long after an hour ends its usage is first
	// reported: long enough for the runtime meters' last slices and the
	// rollup to have it.
	DefaultSettle = 10 * time.Minute
	// DefaultLease is how long a claim on a journal row lasts.
	DefaultLease = 10 * time.Minute
	// DefaultBatchSize is how many rows a pass sends at most.
	DefaultBatchSize = 200
	// DefaultKeyWindow is how long a billing system is trusted to remember an
	// idempotency key: Stripe keeps them at least 24 hours.
	DefaultKeyWindow = 23 * time.Hour
	// DefaultInvoiceDelay is how long after a billing period ends its invoice
	// is made: a day, for the ledger to have the period's last usage.
	DefaultInvoiceDelay = 24 * time.Hour
	// MaxInvoiceDelay bounds it: a week.
	MaxInvoiceDelay = 7 * 24 * time.Hour
	// DefaultInvoiceLookback is how far before a billing period's start an
	// invoice looks at days again, for usage and cloud cost the ledger gained
	// after they were invoiced — two months, past the weeks a cloud takes to
	// finalise its bill.
	DefaultInvoiceLookback = 62 * 24 * time.Hour
	// DefaultInvoicePrefix begins an invoice number.
	DefaultInvoicePrefix = "CLOOP"
	// JournalKeep is how long sent and skipped journal rows are kept, by the
	// start of the period they report.
	JournalKeep = 400 * 24 * time.Hour
	// WebhookEventKeep is how long a notification's event ID is kept: past
	// the three days a billing system retries a delivery.
	WebhookEventKeep = 30 * 24 * time.Hour

	retryFloor = time.Minute
	retryCap   = time.Hour
	refusedCap = 6 * time.Hour
)

// Settings say what an Engine reports and how.
type Settings struct {
	// Meters are the kinds of usage reported, and to which meters.
	Meters []Meter
	// PassThrough invoices the cloud cost passed through to customers
	// (cloud_cost) at cost, and any markup as an item of its own.
	PassThrough bool
	// CloudProvider is the cloud whose postings are passed through.
	CloudProvider string
	// Currency is the hub's billing currency (usd when empty); RateFromUSD
	// how many units of it a US dollar buys. A cloud figure in another
	// currency is converted through USD at the cloud's own rate and this one.
	Currency    string
	RateFromUSD float64
	// UsageLookback and PassThroughLookback bound how far back the planner
	// looks; Settle is how long after an hour ends it is first reported.
	UsageLookback       time.Duration
	PassThroughLookback time.Duration
	Settle              time.Duration
	// Invoice says what goes on the invoices of a billing system that bills
	// by invoice; Meters are for one with meters.
	Invoice InvoiceSettings
	// Holder names this hub process in claims and records.
	Holder string
	// Lease, BatchSize and KeyWindow tune sending.
	Lease     time.Duration
	BatchSize int
	KeyWindow time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// InvoiceSettings say what the invoices the hub makes for a billing system
// that bills by invoice bill, and when they are made.
type InvoiceSettings struct {
	// Kinds are the kinds of usage invoiced, a line each per month; empty is
	// InvoiceableKinds. The cloud's bill, with Settings.PassThrough, has lines
	// of its own.
	Kinds []string
	// Delay is how long after a billing period ends its invoice is made;
	// 0 is DefaultInvoiceDelay.
	Delay time.Duration
	// Lookback is how far before a period's start days are looked at again;
	// 0 is DefaultInvoiceLookback.
	Lookback time.Duration
	// Prefix begins every invoice number: up to eight capitals and digits; empty
	// is DefaultInvoicePrefix.
	Prefix string
}

// Engine plans, sends and settles the billing journal of one provider, and
// acts on its notifications. It holds no state between calls: everything it
// decides by is in the control plane, so any hub process can take over.
type Engine struct {
	db       *statedb.DB
	provider Provider
	set      Settings

	// What the provider takes: usage per meter and hour, items its own
	// invoices take in, or invoices the hub makes.
	reporter UsageReporter
	items    ItemInvoicer
	invoicer PeriodInvoicer

	// beforeRecord, when set, runs after the provider answered a batch and
	// before the answers are recorded; returning true abandons the batch
	// unrecorded, as a process that died then would. For tests.
	beforeRecord func() bool
}

// NewEngine returns an engine reporting db's ledger to provider.
func NewEngine(db *statedb.DB, provider Provider, set Settings) (*Engine, error) {
	if db == nil || provider == nil {
		return nil, errors.New("billing: an engine needs a control plane and a provider")
	}
	if set.UsageLookback <= 0 {
		set.UsageLookback = DefaultUsageLookback
	}
	if set.UsageLookback > MaxUsageLookback {
		set.UsageLookback = MaxUsageLookback
	}
	if set.PassThroughLookback <= 0 {
		set.PassThroughLookback = DefaultPassThroughLookback
	}
	if set.Settle <= 0 {
		set.Settle = DefaultSettle
	}
	if set.Lease <= 0 {
		set.Lease = DefaultLease
	}
	if set.BatchSize <= 0 {
		set.BatchSize = DefaultBatchSize
	}
	if set.KeyWindow <= 0 {
		set.KeyWindow = DefaultKeyWindow
	}
	if strings.TrimSpace(set.Holder) == "" {
		set.Holder = "hub"
	}
	set.Currency = strings.ToLower(strings.TrimSpace(set.Currency))
	if set.Currency == "" {
		set.Currency = "usd"
	}
	if set.Currency == "usd" {
		set.RateFromUSD = 1
	}
	e := &Engine{db: db, provider: provider}
	e.reporter, _ = provider.(UsageReporter)
	e.items, _ = provider.(ItemInvoicer)
	e.invoicer, _ = provider.(PeriodInvoicer)
	if e.reporter == nil && e.items == nil && e.invoicer == nil {
		return nil, fmt.Errorf("billing: %s neither takes usage nor bills by invoice", provider.Name())
	}
	if len(set.Meters) > 0 && e.reporter == nil {
		return nil, fmt.Errorf("billing: %s has no meters: it bills by invoice, and the invoice's kinds say what "+
			"it bills", provider.Name())
	}
	if e.invoicer != nil {
		inv, err := invoiceSettings(set.Invoice)
		if err != nil {
			return nil, err
		}
		set.Invoice = inv
	}
	seen := map[string]bool{}
	for _, m := range set.Meters {
		if !meterable(m.Kind) {
			return nil, fmt.Errorf("billing: %q is not a kind of usage a meter reports (one of %s)", m.Kind,
				strings.Join(MeterableKinds(), ", "))
		}
		if seen[m.Kind] {
			return nil, fmt.Errorf("billing: %s is metered twice", m.Kind)
		}
		if strings.TrimSpace(m.Name) == "" {
			return nil, fmt.Errorf("billing: the meter for %s has no name", m.Kind)
		}
		if math.IsNaN(m.DivideBy) || math.IsInf(m.DivideBy, 0) || m.DivideBy < 0 {
			return nil, fmt.Errorf("billing: the meter for %s divides by %v", m.Kind, m.DivideBy)
		}
		seen[m.Kind] = true
	}
	e.set = set
	return e, nil
}

// invoicePrefixOK reports whether p may begin an invoice number.
func invoicePrefixOK(p string) bool {
	if p == "" || len(p) > 8 {
		return false
	}
	for _, r := range p {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// invoiceSettings checks inv and fills in its defaults.
func invoiceSettings(inv InvoiceSettings) (InvoiceSettings, error) {
	if len(inv.Kinds) == 0 {
		inv.Kinds = InvoiceableKinds()
	}
	seen := map[string]bool{}
	for _, k := range inv.Kinds {
		ok := false
		for _, known := range InvoiceableKinds() {
			ok = ok || k == known
		}
		if !ok {
			return inv, fmt.Errorf("billing: %q is not a kind of usage an invoice bills (one of %s)", k,
				strings.Join(InvoiceableKinds(), ", "))
		}
		if seen[k] {
			return inv, fmt.Errorf("billing: %s is invoiced twice", k)
		}
		seen[k] = true
	}
	if inv.Delay <= 0 {
		inv.Delay = DefaultInvoiceDelay
	}
	if inv.Delay > MaxInvoiceDelay {
		inv.Delay = MaxInvoiceDelay
	}
	if inv.Lookback <= 0 {
		inv.Lookback = DefaultInvoiceLookback
	}
	inv.Prefix = strings.ToUpper(strings.TrimSpace(inv.Prefix))
	if inv.Prefix == "" {
		inv.Prefix = DefaultInvoicePrefix
	}
	if !invoicePrefixOK(inv.Prefix) {
		return inv, fmt.Errorf("billing: the invoice prefix %q is not one to eight capitals and digits", inv.Prefix)
	}
	return inv, nil
}

func meterable(kind string) bool {
	for _, k := range MeterableKinds() {
		if k == kind {
			return true
		}
	}
	return false
}

// Provider returns the engine's provider.
func (e *Engine) Provider() Provider { return e.provider }

func (e *Engine) now() time.Time {
	if e.set.Now != nil {
		return e.set.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) name() string { return e.provider.Name() }

// actor is who the audit rows of the billing system's own word name.
func (e *Engine) actor() string { return "billing:" + e.name() }

// PassResult says what one pass did.
type PassResult struct {
	// Planned is how many journal rows were written.
	Planned int
	// Sent, Retried and Unconfirmed count the rows sent this pass by what
	// came of them.
	Sent, Retried, Unconfirmed int
	// Problems are what the pass could not do, for the log.
	Problems []string
}

func (r *PassResult) problem(format string, args ...any) {
	if len(r.Problems) < 50 {
		r.Problems = append(r.Problems, fmt.Sprintf(format, args...))
	}
}

// maxBatchesPerPass bounds the batches one pass sends.
const maxBatchesPerPass = 50

// Pass plans what the ledger gained and sends what is due: batch after batch,
// while a batch finds rows to send and ctx allows.
func (e *Engine) Pass(ctx context.Context) (PassResult, error) {
	var res PassResult
	if err := e.Plan(ctx, &res); err != nil {
		return res, err
	}
	for i := 0; i < maxBatchesPerPass; i++ {
		before := res.Sent + res.Retried + res.Unconfirmed
		if err := e.Send(ctx, &res); err != nil {
			return res, err
		}
		if ctx.Err() != nil || res.Sent+res.Retried+res.Unconfirmed-before < e.set.BatchSize {
			break
		}
	}
	if err := e.RefreshStale(ctx, &res); err != nil {
		return res, err
	}
	return res, nil
}

// StatusMaxAge is how long an account's standing stands without being read
// again: notifications move it as it changes, and a read this often catches
// what they missed — one dropped while the hub was down past the billing
// system's retries, or a first read that failed.
const StatusMaxAge = 6 * time.Hour

// maxRefreshesPerPass bounds the accounts a pass reads.
const maxRefreshesPerPass = 50

// RefreshStale reads the standing of the linked accounts not read for
// StatusMaxAge, or never, oldest first.
func (e *Engine) RefreshStale(ctx context.Context, res *PassResult) error {
	accts, err := e.db.ListBillingAccounts(e.name())
	if err != nil {
		return err
	}
	now := e.now()
	var stale []statedb.BillingAccount
	for _, a := range accts {
		if a.Linked() && now.Sub(a.StatusAt) >= StatusMaxAge {
			stale = append(stale, a)
		}
	}
	sort.Slice(stale, func(i, j int) bool { return stale[i].StatusAt.Before(stale[j].StatusAt) })
	for i, a := range stale {
		if i >= maxRefreshesPerPass || ctx.Err() != nil {
			break
		}
		if _, err := e.RefreshStatus(ctx, a.CustomerID); err != nil && !errors.Is(err, ErrNotLinked) {
			res.problem("read the standing of %s: %s", a.CustomerID, scrubError(err))
		}
	}
	return nil
}

// ── planning ────────────────────────────────────────────────────────────────

// Plan writes a journal row for everything each linked customer's ledger holds
// beyond what the journal reported of it.
func (e *Engine) Plan(ctx context.Context, res *PassResult) error {
	accts, err := e.db.ListBillingAccounts(e.name())
	if err != nil {
		return err
	}
	now := e.now()
	for _, a := range accts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !a.Linked() {
			continue
		}
		if e.invoicer != nil {
			if err := e.planInvoice(a, now, res); err != nil {
				return err
			}
			continue
		}
		var rows []statedb.BillingSyncRow
		usage, err := e.planUsage(a, now, res)
		if err != nil {
			return err
		}
		rows = append(rows, usage...)
		pass, err := e.planPassThrough(a, now, res)
		if err != nil {
			return err
		}
		rows = append(rows, pass...)
		inserted, current, err := e.db.PlanBillingSyncFor(a, rows)
		if err != nil {
			return err
		}
		if !current {
			continue // unlinked or linked anew meanwhile: the next pass plans from what it is now
		}
		for _, ok := range inserted {
			if ok {
				res.Planned++
			}
		}
	}
	return nil
}

// reportedKey keys what the journal reported by subject and period.
func reportedKey(subject string, start time.Time) string {
	return subject + "\x00" + strconv.FormatInt(start.UTC().Unix(), 10)
}

func (e *Engine) reported(a statedb.BillingAccount, kind string, from, to time.Time) (map[string]statedb.BillingReported, error) {
	rows, err := e.db.BillingReportedIn(e.name(), a.CustomerID, kind, from, to)
	if err != nil {
		return nil, err
	}
	out := make(map[string]statedb.BillingReported, len(rows))
	for _, r := range rows {
		out[reportedKey(r.Subject, r.PeriodStart)] = r
	}
	return out, nil
}

// planUsage plans a's usage of the metered kinds per hour since the later of
// its report_from and the lookback, up to the last hour that has settled.
func (e *Engine) planUsage(a statedb.BillingAccount, now time.Time, res *PassResult) ([]statedb.BillingSyncRow, error) {
	if len(e.set.Meters) == 0 || e.reporter == nil {
		return nil, nil
	}
	end := now.Add(-e.set.Settle).Truncate(time.Hour)
	from := now.Add(-e.set.UsageLookback).Truncate(time.Hour)
	if rf := a.ReportFrom.UTC().Truncate(time.Hour); rf.After(from) {
		from = rf
	}
	if !end.After(from) {
		return nil, nil
	}
	meters := map[string]Meter{}
	kinds := make([]string, 0, len(e.set.Meters))
	for _, m := range e.set.Meters {
		meters[m.Kind] = m
		kinds = append(kinds, m.Kind)
	}
	hours, err := e.db.UsageHoursOf(a.CustomerID, kinds, from, end)
	if err != nil {
		return nil, err
	}
	rep, err := e.reported(a, statedb.BillingSyncUsage, from, end)
	if err != nil {
		return nil, err
	}
	var rows []statedb.BillingSyncRow
	for _, h := range hours {
		m := meters[h.Kind]
		r := rep[reportedKey(h.Kind, h.Hour)]
		delta := h.Quantity - r.Quantity
		tol := 1e-9 * math.Max(1, math.Abs(h.Quantity))
		if delta < -tol {
			res.problem("%s's %s in the hour from %s is %v, below the %v already reported", a.CustomerID, h.Kind,
				h.Hour.Format(time.RFC3339), h.Quantity, r.Quantity)
			continue
		}
		if delta <= tol {
			continue
		}
		value, ok := FormatValue(delta / m.divisor())
		if !ok {
			continue
		}
		rev := r.Revision + 1
		key := UsageKey(e.name(), a.CustomerID, h.Kind, h.Hour, rev)
		line := UsageLine{Key: key, IdempotencyKey: IdempotencyKey(key), CustomerRef: a.ProviderCustomerID,
			Meter: m.Name, Kind: h.Kind, Value: value, Timestamp: h.Hour.Add(time.Hour - time.Second)}
		req, err := encodeRequest(line)
		if err != nil {
			return nil, err
		}
		rows = append(rows, statedb.BillingSyncRow{Key: key, Provider: e.name(), CustomerID: a.CustomerID,
			Kind: statedb.BillingSyncUsage, Subject: h.Kind, PeriodStart: h.Hour, PeriodEnd: h.Hour.Add(time.Hour),
			Revision: rev, Quantity: delta, Currency: "", Request: req, IdempotencyKey: line.IdempotencyKey,
			State: statedb.BillingSyncPending, CreatedAt: now, CreatedBy: e.set.Holder})
	}
	return rows, nil
}

// planPassThrough plans the cloud cost passed through to a, per day, pool,
// currency and kind, for the days the cloud's figures are final for.
func (e *Engine) planPassThrough(a statedb.BillingAccount, now time.Time, res *PassResult) ([]statedb.BillingSyncRow, error) {
	cloud := strings.ToLower(strings.TrimSpace(e.set.CloudProvider))
	if !e.set.PassThrough || cloud == "" || e.items == nil {
		return nil, nil
	}
	today := now.UTC().Truncate(24 * time.Hour)
	to := today.Add(24 * time.Hour)
	from := today.Add(-e.set.PassThroughLookback)
	if rf := a.ReportFrom.UTC().Truncate(24 * time.Hour); rf.After(from) {
		from = rf
	}
	if !to.After(from) {
		return nil, nil
	}
	postings, err := e.db.ListCloudPostings(statedb.CloudPostingFilter{Provider: cloud, CustomerID: a.CustomerID,
		From: from, To: to})
	if err != nil {
		return nil, err
	}
	if len(postings) == 0 {
		return nil, nil
	}
	final := map[string]bool{}
	scopes := map[string]bool{}
	for _, p := range postings {
		scopes[p.Scope] = true
	}
	for scope := range scopes {
		days, err := e.db.ListCloudCostDays(cloud, scope, from, to)
		if err != nil {
			return nil, err
		}
		for _, d := range days {
			if !d.FinalAt.IsZero() {
				final[scope+"\x00"+strconv.FormatInt(d.Day.Unix(), 10)] = true
			}
		}
	}
	rep, err := e.reported(a, statedb.BillingSyncPassThrough, from, to)
	if err != nil {
		return nil, err
	}
	var rows []statedb.BillingSyncRow
	for _, p := range postings {
		if p.Kind != metering.KindCloudCostActual && p.Kind != metering.KindCloudCostMarkup {
			continue
		}
		day := p.Day.UTC().Truncate(24 * time.Hour)
		if !final[p.Scope+"\x00"+strconv.FormatInt(day.Unix(), 10)] {
			continue
		}
		subject := PassThroughSubject(cloud, p.PoolID, p.Currency, p.Kind)
		r := rep[reportedKey(subject, day)]
		srcDelta := p.Amount - r.Quantity
		currency, amount, conversion, ok := e.convert(srcDelta, p.Currency, p.USDRate)
		if !ok {
			res.problem("cannot invoice %s's %s of %s for pool %s on %s: it is in %s, and the hub has no rate from it "+
				"into %s", a.CustomerID, p.Kind, cloud, p.PoolID, day.Format("2006-01-02"), strings.ToUpper(p.Currency),
				strings.ToUpper(e.set.Currency))
			continue
		}
		minor, err := ToMinor(amount, currency)
		if err != nil {
			res.problem("cannot invoice %s's %s for pool %s on %s: %v", a.CustomerID, p.Kind, p.PoolID,
				day.Format("2006-01-02"), err)
			continue
		}
		if minor == 0 {
			continue
		}
		quantity := srcDelta
		if currency == strings.ToLower(p.Currency) {
			// The exact amount invoiced, so what was invoiced and what the
			// cloud billed are compared in whole minor units next time.
			quantity = FromMinor(minor, currency)
		}
		rev := r.Revision + 1
		key := PassThroughKey(e.name(), a.CustomerID, subject, day, rev)
		item := PassThroughItem{Key: key, IdempotencyKey: IdempotencyKey(key), CustomerRef: a.ProviderCustomerID,
			Currency: currency, AmountMinor: minor, Description: passThroughDescription(cloud, p, day, rev, srcDelta,
				conversion), Period: Period{Start: day, End: day.Add(24 * time.Hour)},
			Metadata: map[string]string{
				"cloop_sync_key": truncateRunes(key, 500), "cloop_customer": a.CustomerID, "cloop_kind": p.Kind,
				"cloop_pool": p.PoolID, "cloop_day": day.Format("2006-01-02"), "cloud": cloud,
				"cloud_scope": truncateRunes(p.Scope, 500), "source_currency": strings.ToLower(p.Currency),
				"source_amount": strconv.FormatFloat(srcDelta, 'f', -1, 64), "revision": strconv.Itoa(rev),
			}}
		req, err := encodeRequest(item)
		if err != nil {
			return nil, err
		}
		rows = append(rows, statedb.BillingSyncRow{Key: key, Provider: e.name(), CustomerID: a.CustomerID,
			Kind: statedb.BillingSyncPassThrough, Subject: subject, PeriodStart: day, PeriodEnd: day.Add(24 * time.Hour),
			Revision: rev, Quantity: quantity, Currency: strings.ToLower(p.Currency), Request: req,
			IdempotencyKey: item.IdempotencyKey, State: statedb.BillingSyncPending, CreatedAt: now,
			CreatedBy: e.set.Holder})
	}
	return rows, nil
}

// convert turns amount in currency into the billing currency: as it is when
// that is the billing currency, else through USD at usdRate (USD per unit of
// currency, the cloud's own conversion) and the hub's rate. conversion says
// how, for the invoice; ok is false when there is no rate.
func (e *Engine) convert(amount float64, currency string, usdRate float64) (to string, out float64, conversion string, ok bool) {
	cur := strings.ToLower(strings.TrimSpace(currency))
	if cur == e.set.Currency {
		return cur, amount, "", true
	}
	rate := e.set.RateFromUSD
	if cur == "usd" {
		usdRate = 1
	}
	if usdRate <= 0 || rate <= 0 || math.IsNaN(usdRate) || math.IsNaN(rate) {
		return "", 0, "", false
	}
	factor := usdRate * rate
	conversion = fmt.Sprintf("billed by the cloud as %s %s, converted at %s %s per %s",
		strconv.FormatFloat(amount, 'f', 2, 64), strings.ToUpper(cur), strconv.FormatFloat(factor, 'f', -1, 64),
		strings.ToUpper(e.set.Currency), strings.ToUpper(cur))
	return e.set.Currency, amount * factor, conversion, true
}

// cloudName is how an invoice names a cloud.
func cloudName(cloud string) string {
	switch cloud {
	case "azure":
		return "Azure"
	}
	return strings.ToUpper(cloud)
}

// passThroughDescription is the line an invoice shows for a pass-through item:
// what it is, the pool and the day, and where to find the figure at the
// cloud.
func passThroughDescription(cloud string, p statedb.CloudPosting, day time.Time, rev int, srcDelta float64, conversion string) string {
	name := cloudName(cloud)
	date := day.Format("2006-01-02")
	var b strings.Builder
	if rev > 1 {
		fmt.Fprintf(&b, "Correction %d: %s revised its bill. ", rev-1, name)
	}
	switch p.Kind {
	case metering.KindCloudCostMarkup:
		fmt.Fprintf(&b, "Markup of %s%% on %s compute for pool %s, %s (UTC).",
			strconv.FormatFloat(p.MarkupPercent, 'f', -1, 64), name, p.PoolID, date)
	default:
		fmt.Fprintf(&b, "%s compute for pool %s, %s (UTC), at cost.", name, p.PoolID, date)
	}
	if cloud == "azure" {
		fmt.Fprintf(&b, " Azure cost reference: Cost Management scope %s, tag cloop-pool=%s, %s.",
			truncateRunes(p.Scope, 160), p.PoolID, date)
	} else {
		fmt.Fprintf(&b, " %s cost reference: %s, %s.", name, truncateRunes(p.Scope, 160), date)
	}
	if conversion != "" {
		b.WriteString(" ")
		b.WriteString(conversion)
		b.WriteString(".")
	}
	_ = srcDelta
	return truncateRunes(b.String(), 480)
}

func truncateRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// ── sending ─────────────────────────────────────────────────────────────────

// Send sends the journal rows that are due, and records what came of each.
func (e *Engine) Send(ctx context.Context, res *PassResult) error {
	now := e.now()
	due, err := e.db.ListBillingSync(statedb.BillingSyncFilter{Provider: e.name(), Due: now, Limit: e.set.BatchSize})
	if err != nil {
		return err
	}
	var claimed []statedb.BillingSyncRow
	restart := map[string]bool{}
	for _, r := range due {
		c, ok, err := e.db.ClaimBillingSync(r.Key, e.set.Holder, now, now.Add(e.set.Lease))
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if !c.UncertainSince.IsZero() && now.Sub(c.UncertainSince) >= e.set.KeyWindow {
			// Sent without an answer, and the billing system may have
			// forgotten the key since: sending it again could apply it twice.
			send, err := e.settleUncertain(ctx, c, res)
			if err != nil {
				return err
			}
			if !send {
				continue
			}
			restart[c.Key] = true
		}
		claimed = append(claimed, c)
	}
	if len(claimed) == 0 {
		return nil
	}
	sctx, cancel := context.WithTimeout(ctx, e.set.Lease-e.set.Lease/5)
	defer cancel()
	type answered struct {
		row statedb.BillingSyncRow
		ref string
		err error
	}
	var answers []answered
	var usage []statedb.BillingSyncRow
	var items []statedb.BillingSyncRow
	for _, c := range claimed {
		switch c.Kind {
		case statedb.BillingSyncCustomer:
			// Created, and linked, one at a time: the link is what makes the
			// customer's other rows sendable.
			ref, err := e.sendCustomer(sctx, c)
			if e.beforeRecord != nil && e.beforeRecord() {
				return nil
			}
			e.record(c, ref, err, restart[c.Key], res)
		case statedb.BillingSyncInvoice:
			// One at a time too: each is a request of its own.
			ref, err := e.sendInvoice(sctx, c)
			if e.beforeRecord != nil && e.beforeRecord() {
				return nil
			}
			e.record(c, ref, err, restart[c.Key], res)
		case statedb.BillingSyncUsage:
			usage = append(usage, c)
		case statedb.BillingSyncPassThrough:
			items = append(items, c)
		default:
			answers = append(answers, answered{row: c, err: fmt.Errorf("billing: no such journal kind %q", c.Kind)})
		}
	}
	// Usage, one call per hour.
	byPeriod := map[int64][]statedb.BillingSyncRow{}
	var periods []int64
	for _, r := range usage {
		k := r.PeriodStart.Unix()
		if _, ok := byPeriod[k]; !ok {
			periods = append(periods, k)
		}
		byPeriod[k] = append(byPeriod[k], r)
	}
	sort.Slice(periods, func(i, j int) bool { return periods[i] < periods[j] })
	for _, k := range periods {
		rows := byPeriod[k]
		lines := make([]UsageLine, 0, len(rows))
		var sendable []statedb.BillingSyncRow
		for _, r := range rows {
			l, err := DecodeUsage(r.Request)
			if err != nil {
				answers = append(answers, answered{row: r, err: err})
				continue
			}
			lines = append(lines, l)
			sendable = append(sendable, r)
		}
		if len(lines) == 0 {
			continue
		}
		results := e.reportUsage(sctx, Period{Start: sendable[0].PeriodStart, End: sendable[0].PeriodEnd}, lines)
		for i, r := range sendable {
			a := answered{row: r}
			if i < len(results) {
				a.ref, a.err = results[i].Ref, results[i].Err
			} else {
				a.err = &Error{Provider: e.name(), Op: "report usage", Message: "no answer for this line", Retry: true,
					Uncertain: true}
			}
			answers = append(answers, a)
		}
	}
	// Pass-through, one call for all.
	if len(items) > 0 {
		var batch []PassThroughItem
		var sendable []statedb.BillingSyncRow
		for _, r := range items {
			it, err := DecodePassThrough(r.Request)
			if err != nil {
				answers = append(answers, answered{row: r, err: err})
				continue
			}
			batch = append(batch, it)
			sendable = append(sendable, r)
		}
		if len(batch) > 0 {
			results := e.createItems(sctx, batch)
			for i, r := range sendable {
				a := answered{row: r}
				if i < len(results) {
					a.ref, a.err = results[i].Ref, results[i].Err
				} else {
					a.err = &Error{Provider: e.name(), Op: "create invoice item", Message: "no answer for this item",
						Retry: true, Uncertain: true}
				}
				answers = append(answers, a)
			}
		}
	}
	if e.beforeRecord != nil && e.beforeRecord() {
		return nil
	}
	sentUsage := map[string][]statedb.BillingSyncRow{}
	for _, a := range answers {
		if e.record(a.row, a.ref, a.err, restart[a.row.Key], res) && a.row.Kind == statedb.BillingSyncUsage {
			sentUsage[a.row.CustomerID] = append(sentUsage[a.row.CustomerID], a.row)
		}
	}
	e.auditUsage(sentUsage)
	return nil
}

// reportUsage sends lines to a provider with meters, or fails each for want of
// one: a row planned while the provider had meters, sent after it stopped.
func (e *Engine) reportUsage(ctx context.Context, period Period, lines []UsageLine) []Result {
	if e.reporter == nil {
		out := make([]Result, len(lines))
		for i := range out {
			out[i].Err = &Error{Provider: e.name(), Op: "report usage", Message: e.name() + " has no meters"}
		}
		return out
	}
	return e.reporter.ReportUsage(ctx, period, lines)
}

// createItems sends items to a provider whose invoices take them in.
func (e *Engine) createItems(ctx context.Context, items []PassThroughItem) []Result {
	if e.items == nil {
		out := make([]Result, len(items))
		for i := range out {
			out[i].Err = &Error{Provider: e.name(), Op: "create invoice item", Message: e.name() +
				" takes no invoice items"}
		}
		return out
	}
	return e.items.CreatePassThroughItems(ctx, items)
}

// sendInvoice sends a claimed invoice row.
func (e *Engine) sendInvoice(ctx context.Context, row statedb.BillingSyncRow) (string, error) {
	spec, err := DecodeInvoice(row.Request)
	if err != nil {
		return "", err
	}
	if e.invoicer == nil {
		return "", &Error{Provider: e.name(), Op: "create invoice", Message: e.name() + " does not bill by invoice"}
	}
	return e.invoicer.CreateInvoice(ctx, spec)
}

// record writes what came of sending row, and reports whether it was sent.
// restart starts the window of uncertainty afresh: the row was looked for at
// the billing system and not found, so what earlier attempts did is known.
func (e *Engine) record(row statedb.BillingSyncRow, ref string, err error, restart bool, res *PassResult) bool {
	now := e.now()
	o := statedb.BillingSyncOutcome{At: now, RestartWindow: restart}
	outcome := hubmetrics.BillingReportSent
	if err == nil {
		o.Sent, o.ProviderRef = true, ref
	} else {
		be, isProvider := AsError(err)
		o.Error = scrubError(err)
		switch {
		case isProvider && be.KeyConflict:
			// The key was used for something else: nothing sent under it can
			// be trusted to have been this request. A person decides.
			o.Unconfirmed, outcome = true, hubmetrics.BillingReportUnconfirmed
		default:
			o.Retry = now.Add(retryDelay(row.Attempts, be))
			o.Uncertain = isProvider && be.Uncertain
			outcome = hubmetrics.BillingReportRetry
		}
	}
	done, ferr := e.db.FinishBillingSync(row.Key, e.set.Holder, o, e.syncAudit())
	if ferr != nil {
		res.problem("record %s: %v", row.Key, ferr)
		return false
	}
	if !done {
		// The claim lapsed and another process took the row, or a person
		// settled it: theirs is the record.
		return false
	}
	hubmetrics.BillingReports.Inc(e.name(), row.Kind, outcome)
	switch outcome {
	case hubmetrics.BillingReportSent:
		res.Sent++
	case hubmetrics.BillingReportUnconfirmed:
		res.Unconfirmed++
	default:
		res.Retried++
		res.problem("%s: %s", row.Key, o.Error)
	}
	return outcome == hubmetrics.BillingReportSent
}

// retryDelay is how long after its attempts-th failed attempt a row is sent
// again: doubling from a minute, to an hour for a failure that may pass and
// six hours for a refusal, which waits for a person to fix the cause — and
// never sooner than the billing system asked.
func retryDelay(attempts int, be *Error) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	shift := attempts - 1
	if shift > 12 {
		shift = 12
	}
	d := retryFloor << shift
	limit := retryCap
	if be == nil || !be.Retry {
		limit = refusedCap
	}
	if d > limit {
		d = limit
	}
	if be != nil && be.RetryAfter > d {
		d = be.RetryAfter
		if d > refusedCap {
			d = refusedCap
		}
	}
	return d
}

// scrubError renders err for the journal and the log, without credentials.
func scrubError(err error) string {
	if err == nil {
		return ""
	}
	return truncateRunes(redact.Scrub(err.Error()), 1000)
}

// settleUncertain decides about a row this process claimed that was sent
// without an answer longer ago than the billing system keeps idempotency keys.
// A provider that can look for it does: found, the row is sent; not found,
// it is sent again (send). Otherwise it is unconfirmed, for a person.
func (e *Engine) settleUncertain(ctx context.Context, row statedb.BillingSyncRow, res *PassResult) (send bool, err error) {
	if rc, ok := e.provider.(Reconciler); ok {
		ref, found, rerr := rc.Reconcile(ctx, row.Kind, row.Request, row.UncertainSince.Add(-time.Hour))
		switch {
		case rerr == nil && found:
			if row.Kind == statedb.BillingSyncCustomer {
				// Created after all: the customer is linked to it before
				// the row is recorded, or the row is not recorded.
				if err := e.completeCustomer(ctx, row, ref); err != nil {
					e.record(row, "", err, false, res)
					return false, nil
				}
			}
			e.record(row, ref, nil, false, res)
			return false, nil
		case rerr == nil:
			return true, nil
		case !errors.Is(rerr, ErrCannotReconcile):
			// The billing system could not be asked now: next pass.
			o := statedb.BillingSyncOutcome{At: e.now(), Retry: e.now().Add(retryDelay(row.Attempts, nil)),
				Error: "looking for it at the billing system: " + scrubError(rerr)}
			if _, err := e.db.FinishBillingSync(row.Key, e.set.Holder, o, nil); err != nil {
				return false, err
			}
			res.Retried++
			return false, nil
		}
	}
	o := statedb.BillingSyncOutcome{At: e.now(), Unconfirmed: true, Error: "sent without an answer since " +
		row.UncertainSince.UTC().Format(time.RFC3339) + ", longer ago than the billing system keeps idempotency " +
		"keys; check the billing system for it, then settle it: delivered, resend or skip"}
	done, err := e.db.FinishBillingSync(row.Key, e.set.Holder, o, e.syncAudit())
	if err != nil {
		return false, err
	}
	if done {
		hubmetrics.BillingReports.Inc(e.name(), row.Kind, hubmetrics.BillingReportUnconfirmed)
		res.Unconfirmed++
	}
	return false, nil
}

// sendCustomer sends a claimed customer row: the account is created, or the
// existing one checked, and the customer linked to it.
func (e *Engine) sendCustomer(ctx context.Context, row statedb.BillingSyncRow) (string, error) {
	spec, err := DecodeCustomer(row.Request)
	if err != nil {
		return "", err
	}
	ref, err := e.provider.EnsureCustomer(ctx, spec)
	if err != nil {
		return "", err
	}
	if err := e.completeCustomer(ctx, row, ref); err != nil {
		return "", err
	}
	return ref, nil
}

// completeCustomer links the customer of a creation row to ref, the account
// created or found for it, and reads the account's standing.
func (e *Engine) completeCustomer(ctx context.Context, row statedb.BillingSyncRow, ref string) error {
	spec, err := DecodeCustomer(row.Request)
	if err != nil {
		return err
	}
	_, linked, err := e.db.CompleteBillingLink(row.CustomerID, e.name(), spec.LinkGen, ref, e.now(), e.actor(),
		e.linkAudit(e.actor(), "billing", spec.ExistingRef != ""))
	if err != nil {
		return &Error{Provider: e.name(), Op: "link customer", Message: scrubError(err)}
	}
	if linked {
		// Its standing so far: what a linked account had, or none. A read
		// that fails is made again by the leader's pass (RefreshStale).
		_, _ = e.RefreshStatus(ctx, row.CustomerID)
	}
	return nil
}

// SendNow sends the journal row key now, if it is due and unclaimed, and
// reports what came of it.
func (e *Engine) SendNow(ctx context.Context, key string) (PassResult, error) {
	var res PassResult
	now := e.now()
	c, ok, err := e.db.ClaimBillingSync(key, e.set.Holder, now, now.Add(e.set.Lease))
	if err != nil || !ok {
		return res, err
	}
	restart := false
	if !c.UncertainSince.IsZero() && now.Sub(c.UncertainSince) >= e.set.KeyWindow {
		send, err := e.settleUncertain(ctx, c, &res)
		if err != nil || !send {
			return res, err
		}
		restart = true
	}
	var ref string
	var serr error
	switch c.Kind {
	case statedb.BillingSyncCustomer:
		ref, serr = e.sendCustomer(ctx, c)
	case statedb.BillingSyncUsage:
		l, derr := DecodeUsage(c.Request)
		if derr != nil {
			serr = derr
			break
		}
		r := e.reportUsage(ctx, Period{Start: c.PeriodStart, End: c.PeriodEnd}, []UsageLine{l})
		if len(r) == 1 {
			ref, serr = r[0].Ref, r[0].Err
		}
	case statedb.BillingSyncPassThrough:
		it, derr := DecodePassThrough(c.Request)
		if derr != nil {
			serr = derr
			break
		}
		r := e.createItems(ctx, []PassThroughItem{it})
		if len(r) == 1 {
			ref, serr = r[0].Ref, r[0].Err
		}
	case statedb.BillingSyncInvoice:
		ref, serr = e.sendInvoice(ctx, c)
	}
	if e.record(c, ref, serr, restart, &res) && c.Kind == statedb.BillingSyncUsage {
		e.auditUsage(map[string][]statedb.BillingSyncRow{c.CustomerID: {c}})
	}
	return res, nil
}

// ── accounts ────────────────────────────────────────────────────────────────

// LinkRequest asks for a customer to be billed.
type LinkRequest struct {
	CustomerID string
	// ExistingRef links the billing system's account of that ID instead of
	// creating one.
	ExistingRef string
	// ReportFrom is the first hour whose usage is reported; zero is now.
	ReportFrom time.Time
	// By is the actor, Via how they asked ("api", "cli").
	By, Via string
	// Leaving, when set, is called for a customer linked to another billing
	// system, once the link is checked and before it moves: it closes what
	// that billing system bills (Engine.CloseInvoice). An error refuses the
	// link.
	Leaving func(previous statedb.BillingAccount) error
}

// ErrLinkedElsewhere is returned for a link to an account other than the one
// the customer is linked to.
var ErrLinkedElsewhere = errors.New("billing: the customer is linked to another account; unlink it first")

// ErrLinkPending is returned for a link to another account than the one a
// link in progress is for.
var ErrLinkPending = errors.New("billing: the customer is being linked to another account; unlink it first")

// Link links a customer to an account at the billing system: it records the
// link and sends the request creating, or checking, the account right away.
// The account it returns is linked, or still pending when the billing system
// could not be reached — the leader sends the request again.
func (e *Engine) Link(ctx context.Context, req LinkRequest) (statedb.BillingAccount, error) {
	c, err := e.db.GetCustomer(req.CustomerID)
	if err != nil {
		return statedb.BillingAccount{}, err
	}
	existing := strings.TrimSpace(req.ExistingRef)
	if ck, ok := e.provider.(CustomerChecker); ok {
		// Refused now, and said why, rather than planned and failed on every
		// pass.
		if err := ck.CheckCustomer(CustomerSpec{CustomerID: c.ID, Slug: c.Slug, Name: c.Name, Email: c.BillingContact,
			ExistingRef: existing}); err != nil {
			return statedb.BillingAccount{}, err
		}
	}
	if a, found, err := e.db.GetBillingAccount(c.ID); err != nil {
		return statedb.BillingAccount{}, err
	} else if found && a.Provider == e.name() {
		switch {
		case a.Linked() && existing != "" && a.ProviderCustomerID != existing:
			return a, ErrLinkedElsewhere
		case !a.Linked():
			// Being linked: to the account asked for now, or the request is
			// refused rather than dropped in silence.
			if row, ok, err := e.db.GetBillingSync(CustomerKey(e.name(), c.ID, a.LinkGen)); err == nil && ok &&
				row.State != statedb.BillingSyncSkipped {
				if spec, err := DecodeCustomer(row.Request); err == nil && spec.ExistingRef != existing {
					return a, ErrLinkPending
				}
			}
		}
	}
	if req.Leaving != nil {
		if prev, found, err := e.db.GetBillingAccount(c.ID); err != nil {
			return statedb.BillingAccount{}, err
		} else if found && prev.Provider != e.name() && prev.Linked() {
			if err := req.Leaving(prev); err != nil {
				return prev, fmt.Errorf("%w: %v", ErrCannotClose, err)
			}
		}
	}
	now := e.now()
	plan := func(a statedb.BillingAccount) statedb.BillingSyncRow {
		key := CustomerKey(e.name(), c.ID, a.LinkGen)
		spec := CustomerSpec{CustomerID: c.ID, Slug: c.Slug, Name: c.Name, Email: c.BillingContact,
			LinkGen: a.LinkGen, ExistingRef: existing, IdempotencyKey: IdempotencyKey(key)}
		req, _ := encodeRequest(spec)
		return statedb.BillingSyncRow{Key: key, Provider: e.name(), CustomerID: c.ID, Kind: statedb.BillingSyncCustomer,
			Revision: a.LinkGen, Request: req, IdempotencyKey: spec.IdempotencyKey, State: statedb.BillingSyncPending,
			CreatedAt: now, CreatedBy: e.set.Holder}
	}
	acct, _, err := e.db.RequestBillingLink(statedb.BillingLinkRequest{CustomerID: c.ID, Provider: e.name(),
		ReportFrom: req.ReportFrom, At: now, By: req.By}, plan, e.linkAudit(req.By, req.Via, existing != ""))
	if err != nil {
		return statedb.BillingAccount{}, err
	}
	if acct.Linked() {
		return acct, nil
	}
	if _, err := e.SendNow(ctx, CustomerKey(e.name(), c.ID, acct.LinkGen)); err != nil {
		return acct, err
	}
	acct, _, err = e.db.GetBillingAccount(c.ID)
	return acct, err
}

// Unlink stops billing a customer. A billing system that bills by invoice is
// left a closing invoice first, for what no invoice billed yet — or the
// customer is not unlinked, and the error says why.
func (e *Engine) Unlink(customerID, by, via string) (bool, error) {
	if _, err := e.CloseInvoice(customerID); err != nil {
		return false, fmt.Errorf("%w: %v", ErrCannotClose, err)
	}
	return UnlinkAccount(e.db, customerID, e.now(), by, via)
}

// ErrCannotClose is returned when a customer billed by invoice cannot be
// unlinked or linked elsewhere because its closing invoice cannot be made.
var ErrCannotClose = errors.New("billing: the customer's closing invoice cannot be made")

// UnlinkAccount stops billing a customer, whichever billing system it is
// linked to — one the hub no longer bills through among them: it asks the
// billing system nothing. It reports whether the customer had an account.
func UnlinkAccount(db *statedb.DB, customerID string, at time.Time, by, via string) (bool, error) {
	return db.UnlinkBillingAccount(customerID, at, by, unlinkAudit(by, via))
}

// RefreshStatus reads a linked customer's standing from the billing system
// and applies it over every older read: the account's status, and with it the
// customer's billing status for cost control.
func (e *Engine) RefreshStatus(ctx context.Context, customerID string) (statedb.BillingStatusApplied, error) {
	return e.refreshStatus(ctx, customerID, "")
}

// refreshStatus is RefreshStatus reading hint — a subscription a notification
// named — besides the account's own.
func (e *Engine) refreshStatus(ctx context.Context, customerID, hint string) (statedb.BillingStatusApplied, error) {
	acct, seq, err := e.db.BeginBillingStatusRead(customerID, e.name())
	if err != nil {
		if errors.Is(err, statedb.ErrBillingAccountNotFound) {
			return statedb.BillingStatusApplied{}, fmt.Errorf("%w: %v", ErrNotLinked, err)
		}
		return statedb.BillingStatusApplied{}, err
	}
	st, err := e.provider.AccountStatus(ctx, AccountQuery{CustomerRef: acct.ProviderCustomerID,
		SubscriptionID: acct.SubscriptionID, Hint: strings.TrimSpace(hint)})
	if err != nil {
		return statedb.BillingStatusApplied{}, err
	}
	status, detail := st.Status, st.Detail
	if st.CustomerDeleted {
		status, detail = StatusCanceled, "the customer "+acct.ProviderCustomerID+" was deleted at "+e.name()
	}
	reason := e.name() + ": " + detail
	if detail == "" {
		reason = e.name() + ": the account is " + string(status)
	}
	return e.db.ApplyBillingStatus(statedb.BillingStatusUpdate{CustomerID: customerID, Provider: e.name(), Seq: seq,
		Status: string(status), Detail: truncateRunes(detail, 300), SubscriptionID: st.SubscriptionID, At: e.now(),
		By: e.actor(), CostControl: CostControlOf, Reason: truncateRunes(reason, 300)}, e.statusAudit())
}

// Resolutions a person may make of an unconfirmed or stuck row.
const (
	// ResolveDelivered: the billing system has it.
	ResolveDelivered = "delivered"
	// ResolveResend: the billing system does not have it; send it again.
	ResolveResend = "resend"
	// ResolveSkip: it is not to be sent; it counts as reported.
	ResolveSkip = "skip"
)

// Resolve settles a journal row as a person decided: delivered (with the
// billing system's ID for it, when known), resend or skip.
func (e *Engine) Resolve(key, action, providerRef, by, via string) (statedb.BillingSyncRow, error) {
	var state string
	switch action {
	case ResolveDelivered:
		state = statedb.BillingSyncSent
	case ResolveResend:
		state = statedb.BillingSyncPending
	case ResolveSkip:
		state = statedb.BillingSyncSkipped
	default:
		return statedb.BillingSyncRow{}, fmt.Errorf("billing: %q is not delivered, resend or skip", action)
	}
	return e.db.SettleBillingSync(key, state, strings.TrimSpace(providerRef), "settled by "+by+": "+action, by,
		e.now(), e.resolveAudit(by, via, action), e.linkAudit(by, via, true))
}

// ── hosted pages ────────────────────────────────────────────────────────────

// ErrAlreadySubscribed is returned for a checkout of a customer whose
// subscription stands: it changes it in the portal instead.
var ErrAlreadySubscribed = errors.New("billing: the customer has a subscription; manage it in the customer portal")

// ErrNoHostedPages is returned when the provider hosts no pages.
var ErrNoHostedPages = errors.New("billing: this billing system hosts no checkout or portal")

func (e *Engine) linked(customerID string) (statedb.BillingAccount, error) {
	a, found, err := e.db.GetBillingAccount(customerID)
	if err != nil {
		return statedb.BillingAccount{}, err
	}
	if !found || a.Provider != e.name() || !a.Linked() {
		return a, ErrNotLinked
	}
	return a, nil
}

// Checkout opens the billing system's checkout for a linked customer that has
// no subscription in good standing.
func (e *Engine) Checkout(ctx context.Context, customerID, successURL, cancelURL string) (HostedSession, error) {
	hp, ok := e.provider.(HostedPages)
	if !ok {
		return HostedSession{}, ErrNoHostedPages
	}
	a, err := e.linked(customerID)
	if err != nil {
		return HostedSession{}, err
	}
	if e.invoicer == nil {
		// A billing system with meters reads an account's standing from its
		// subscriptions alone: one in good standing is a subscription. One
		// that bills by invoice reads it from its invoices too, and decides
		// by the subscription itself.
		switch Status(a.Status) {
		case StatusActive, StatusTrialing, StatusPastDue:
			return HostedSession{}, ErrAlreadySubscribed
		}
	}
	sess, err := hp.Checkout(ctx, CheckoutSpec{CustomerRef: a.ProviderCustomerID, CustomerID: customerID,
		SuccessURL: successURL, CancelURL: cancelURL, SubscriptionID: a.SubscriptionID})
	if err != nil {
		return HostedSession{}, err
	}
	if sub := strings.TrimSpace(sess.SubscriptionID); sub != "" {
		// The billing system cannot be asked for it by the customer later:
		// the account's standing is read from it from now on. A failure here
		// costs only until a notification names it.
		_, _ = e.db.NoteBillingSubscription(customerID, e.name(), sub, e.now(), e.actor())
	}
	return sess, nil
}

// Portal opens the billing system's customer portal for a linked customer.
func (e *Engine) Portal(ctx context.Context, customerID, returnURL string) (HostedSession, error) {
	hp, ok := e.provider.(HostedPages)
	if !ok {
		return HostedSession{}, ErrNoHostedPages
	}
	a, err := e.linked(customerID)
	if err != nil {
		return HostedSession{}, err
	}
	return hp.Portal(ctx, PortalSpec{CustomerRef: a.ProviderCustomerID, ReturnURL: returnURL})
}

// Invoices returns up to limit of a linked customer's invoices, newest first.
func (e *Engine) Invoices(ctx context.Context, customerID string, limit int) ([]Invoice, error) {
	a, err := e.linked(customerID)
	if err != nil {
		return nil, err
	}
	return e.provider.ListInvoices(ctx, a.ProviderCustomerID, limit)
}

// ── notifications ───────────────────────────────────────────────────────────

// WebhookOutcome is what came of a notification.
type WebhookOutcome struct {
	Event WebhookEvent
	// Outcome is hubmetrics' BillingWebhook* value: applied, unchanged,
	// ignored or replay.
	Outcome    string
	CustomerID string
	Applied    statedb.BillingStatusApplied
	// Note says why, for the answer and the log.
	Note string
}

// HandleWebhook authenticates a notification, takes it once by its event ID,
// and — for one that can change a linked customer's standing — reads the
// standing back from the billing system and applies it.
//
// It reads the standing rather than taking it from the notification because
// notifications arrive in no particular order, and twice: what the billing
// system says now is never older than the notification that prompted the
// read, and a read applies only over older reads (statedb.ApplyBillingStatus).
//
// An error wrapping ErrWebhookRefused is a notification that does not
// authenticate. Any other error leaves the event to be acted on when the
// billing system delivers it again.
func (e *Engine) HandleWebhook(ctx context.Context, header map[string][]string, body []byte) (WebhookOutcome, error) {
	ev, err := e.VerifyWebhook(ctx, header, body)
	if err != nil {
		return WebhookOutcome{}, err
	}
	return e.ProcessWebhook(ctx, ev)
}

// VerifiesRemotely reports whether verifying a notification asks the billing
// system: a request per delivery, which the hub bounds.
func (e *Engine) VerifiesRemotely() bool {
	rv, ok := e.provider.(RemoteVerifier)
	return ok && rv.VerifiesRemotely()
}

// PrecheckWebhook refuses a notification for what costs nothing to check,
// when the provider can, before VerifyWebhook spends a request to the billing
// system on it. A provider that verifies only by what costs nothing checks
// nothing here.
func (e *Engine) PrecheckWebhook(header map[string][]string, body []byte) error {
	if pc, ok := e.provider.(WebhookPrechecker); ok {
		return pc.PrecheckWebhook(header, body, e.now())
	}
	return nil
}

// VerifyWebhook authenticates a notification and reads it, acting on nothing:
// the half of HandleWebhook a caller rate-limits behind, so that what does not
// authenticate cannot spend the rate of what does.
func (e *Engine) VerifyWebhook(ctx context.Context, header map[string][]string, body []byte) (WebhookEvent, error) {
	return e.provider.HandleWebhook(ctx, header, body, e.now())
}

// ProcessWebhook acts on an authenticated notification: the other half of
// HandleWebhook.
func (e *Engine) ProcessWebhook(ctx context.Context, ev WebhookEvent) (WebhookOutcome, error) {
	now := e.now()
	out := WebhookOutcome{Event: ev}
	stored, act, err := e.db.TakeBillingWebhookEvent(statedb.BillingWebhookEvent{Provider: e.name(), EventID: ev.ID,
		Type: ev.Type, Created: ev.Created, ReceivedAt: now, ReceivedBy: e.set.Holder})
	if err != nil {
		return out, err
	}
	if !act {
		out.Outcome, out.CustomerID = hubmetrics.BillingWebhookReplay, stored.CustomerID
		out.Note = "event " + ev.ID + " was " + stored.State + " already"
		return out, nil
	}
	ignore := func(note, customerID string) (WebhookOutcome, error) {
		out.Outcome, out.Note, out.CustomerID = hubmetrics.BillingWebhookIgnored, note, customerID
		return out, e.db.FinishBillingWebhookEvent(e.name(), ev.ID, statedb.BillingEventIgnored, note, customerID, "", e.now())
	}
	switch {
	case ev.WrongMode:
		return ignore("an event of the billing system's other mode", "")
	case !ev.AffectsStatus:
		return ignore("an event that changes no account's standing", "")
	case ev.CustomerRef == "":
		return ignore("an event that names no customer", "")
	}
	acct, found, err := e.db.FindBillingAccount(e.name(), ev.CustomerRef)
	if err != nil {
		return out, err
	}
	if !found || !acct.Linked() {
		return ignore("not an account this hub bills", "")
	}
	out.CustomerID = acct.CustomerID
	applied, err := e.refreshStatus(ctx, acct.CustomerID, ev.SubscriptionRef)
	if err != nil {
		if errors.Is(err, ErrNotLinked) {
			return ignore("the account was unlinked meanwhile", acct.CustomerID)
		}
		_ = e.db.FinishBillingWebhookEvent(e.name(), ev.ID, statedb.BillingEventReceived, "", acct.CustomerID,
			scrubError(err), e.now())
		return out, err
	}
	out.Applied = applied
	switch {
	case applied.Changed:
		out.Outcome = hubmetrics.BillingWebhookApplied
		out.Note = fmt.Sprintf("status %s → %s", statusWord(applied.Prev.Status), statusWord(applied.Next.Status))
	case applied.Applied:
		out.Outcome, out.Note = hubmetrics.BillingWebhookUnchanged, "status "+statusWord(applied.Next.Status)+", unchanged"
	default:
		out.Outcome, out.Note = hubmetrics.BillingWebhookUnchanged, "a newer read of the status stands"
	}
	return out, e.db.FinishBillingWebhookEvent(e.name(), ev.ID, statedb.BillingEventProcessed, out.Note,
		acct.CustomerID, "", e.now())
}

func statusWord(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// ── housekeeping ────────────────────────────────────────────────────────────

// Prune deletes journal rows and notification IDs older than the hub keeps
// them, and returns how many of each went.
func (e *Engine) Prune() (journal, events int, err error) {
	now := e.now()
	journal, err = e.db.PruneBillingSync(now.Add(-JournalKeep))
	if err != nil {
		return journal, 0, err
	}
	events, err = e.db.PruneBillingWebhookEvents(now.Add(-WebhookEventKeep))
	return journal, events, err
}
