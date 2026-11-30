package ui

// billing.go: the hub's side of billing its customers through a billing
// system (Task 20528).
//
// pkg/billing decides what is reported and how; this file runs it. A leader
// duty (watchBilling), so a cluster reports once: every few minutes — and at
// once when a customer is linked — it plans what each linked customer's ledger
// gained into the billing journal and sends what is due. The journal is in the
// control plane and every request in it is idempotent, so a leader change in
// the middle sends nothing twice: the new leader waits out the old one's
// claims and sends the same requests under the same keys.
//
// Any member takes the billing system's notifications (billing_api.go); what
// it changes — a customer's billing status — is in the control plane, and the
// budget watch, nudged, holds or releases the customer's runs.
//
// The configuration is read on every pass, overlay included, as every
// hub-scope setting is. A hub may bill through several billing systems at
// once (Task 20529) — Stripe's meters, PayPal's invoices — each customer
// through the one it is linked to: a pass runs one engine per provider. Each
// provider is kept while its section is unchanged, so the credentials it
// opened from the secret store — a hub credential each
// (secretbroker.HubCredential), never handed to an executor — are not opened
// on every request.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
	"github.com/blechschmidt/cloop/pkg/billing/paypal"
	"github.com/blechschmidt/cloop/pkg/billing/stripe"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/provision"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Billing timing.
const (
	// billingTick is how often the leader looks whether a pass is due;
	// billingFirst is when it first looks after it starts.
	billingTick  = time.Minute
	billingFirst = time.Minute
	// billingPassTimeout bounds one pass.
	billingPassTimeout = 9 * time.Minute
	// billingPruneEvery is how often the journal and the notification IDs
	// are pruned.
	billingPruneEvery = 24 * time.Hour
)

// billingState is a member's billing machinery.
type billingState struct {
	mu sync.Mutex
	// providers are the providers made, by name, each with the billing
	// configuration it was made for.
	providers map[string]billingProviderEntry
	// limiter bounds the webhook; limiterRate is the rate it was made for.
	limiter     *provision.RateLimiter
	limiterRate int
	// verifier bounds the deliveries that may cost a request to the
	// billing system to verify, per address, and verifierAll all of them
	// together; verifierRate is the rate they were made for.
	verifier     *provision.RateLimiter
	verifierAll  *provision.RateLimiter
	verifierRate int
	// refusals bounds the audit rows refused notifications write.
	refusals refusalLog
	// warned is the last configuration problem logged, so it is said once.
	warned string
	// passed is when this member last ran a pass; pruned when it last
	// pruned.
	passed, pruned time.Time

	nudgeOnce sync.Once
	nudge     chan struct{}

	// providerFor, when set, makes the provider name instead of billing's
	// configuration — a fake billing system's, in tests. Set before the hub
	// serves.
	providerFor func(name string, cfg config.BillingConfig) (billing.Provider, error)
	// now, when set, is the clock of the engine and the webhook, in tests.
	now func() time.Time
}

type billingProviderEntry struct {
	fingerprint string
	provider    billing.Provider
}

// forgetProviders drops the providers made, so the next request makes them
// from the configuration again. The caller holds mu.
func (st *billingState) forgetProviders() { st.providers = nil }

func (st *billingState) nudges() chan struct{} {
	st.nudgeOnce.Do(func() { st.nudge = make(chan struct{}, 1) })
	return st.nudge
}

// SetBillingProvider makes the hub bill through the provider f makes for a
// billing system its configuration names, instead of the one the
// configuration describes: for tests driving the hub against fake billing
// systems. Call it before the hub serves.
func (s *Server) SetBillingProvider(f func(name string, cfg config.BillingConfig) (billing.Provider, error), now func() time.Time) {
	s.billing.mu.Lock()
	defer s.billing.mu.Unlock()
	s.billing.providerFor, s.billing.now = f, now
	s.billing.forgetProviders()
}

// defaultBillingClock is the clock SetBillingClock gave the servers made
// after it; nil, the wall clock, in cloop itself.
var defaultBillingClock struct {
	sync.Mutex
	now func() time.Time
}

// SetBillingClock makes every server made after it run its billing — the
// journal's planning, claims and retries, and the billing systems' webhook
// and invoice clocks — on now instead of the wall clock. The cloop binary
// never calls it. It is for a test build of the whole CLI
// (tests/serviceprovider), whose hub has to bill hours and months that would
// otherwise take an hour or a month to end, against fakes that keep the same
// time. Everything else in the hub keeps the wall clock.
func SetBillingClock(now func() time.Time) {
	defaultBillingClock.Lock()
	defer defaultBillingClock.Unlock()
	defaultBillingClock.now = now
}

// billingClockDefault is SetBillingClock's clock, nil when none was set.
func billingClockDefault() func() time.Time {
	defaultBillingClock.Lock()
	defer defaultBillingClock.Unlock()
	return defaultBillingClock.now
}

// nudgeBilling asks the leader for a pass now.
func (s *Server) nudgeBilling() {
	select {
	case s.billing.nudges() <- struct{}{}:
	default:
	}
}

func (s *Server) billingNow() time.Time {
	s.billing.mu.Lock()
	now := s.billing.now
	s.billing.mu.Unlock()
	if now != nil {
		return now().UTC()
	}
	return time.Now().UTC()
}

// billingWarn logs msg unless it was the last thing logged.
func (s *Server) billingWarn(msg string) {
	st := &s.billing
	st.mu.Lock()
	repeat := st.warned == msg
	st.warned = msg
	st.mu.Unlock()
	if !repeat {
		s.log().Warn("billing", 0, msg, nil)
	}
}

// errBillingOff is returned when the hub bills through no billing system.
var errBillingOff = errors.New("this hub bills through no billing system: Settings → Billing sets one up")

// errBillingProviderOff is returned for a billing system the hub does not
// bill through (any more).
var errBillingProviderOff = errors.New("this hub does not bill through that billing system")

// billingProviderOff says name is not one the hub bills through.
func billingProviderOff(name string) error {
	return fmt.Errorf("%w: %s is not among billing.providers — Settings → Billing sets it up", errBillingProviderOff,
		billingDisplayName(name))
}

// billingDisplayName is how messages name a billing system.
func billingDisplayName(name string) string {
	switch name {
	case config.BillingStripe:
		return "Stripe"
	case config.BillingPayPal:
		return "PayPal"
	}
	return name
}

// billingProviderFor returns the provider name that billing describes, made
// when its section is not what it was made for.
func (s *Server) billingProviderFor(b config.BillingConfig, name string) (billing.Provider, error) {
	if !b.ProviderEnabled() {
		return nil, errBillingOff
	}
	if !b.HasProvider(name) {
		return nil, billingProviderOff(name)
	}
	var section any
	switch name {
	case config.BillingStripe:
		section = b.Stripe
	case config.BillingPayPal:
		section = b.PayPal
	}
	raw, err := json.Marshal(struct {
		P string
		S any
		C string
	}{name, section, b.CurrencyCode()})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	fp := hex.EncodeToString(sum[:])
	st := &s.billing
	st.mu.Lock()
	defer st.mu.Unlock()
	if e, ok := st.providers[name]; ok && e.fingerprint == fp {
		return e.provider, nil
	}
	var p billing.Provider
	switch {
	case st.providerFor != nil:
		p, err = st.providerFor(name, b)
	case name == config.BillingStripe:
		p, err = s.stripeProvider(b, st.now)
	case name == config.BillingPayPal:
		p, err = s.paypalProvider(b, st.now)
	default:
		err = billingProviderOff(name)
	}
	if err != nil {
		return nil, err
	}
	if st.providers == nil {
		st.providers = map[string]billingProviderEntry{}
	}
	st.providers[name] = billingProviderEntry{fingerprint: fp, provider: p}
	return p, nil
}

// stripeProvider is the Stripe provider billing.stripe describes, its
// credentials opened from the hub's secret store when first needed.
func (s *Server) stripeProvider(b config.BillingConfig, now func() time.Time) (billing.Provider, error) {
	sc := b.Stripe
	keyRef, hookRef := strings.TrimSpace(sc.SecretKeyRef), strings.TrimSpace(sc.WebhookSecretRef)
	cfg := stripe.Config{
		SecretKey: func() ([]byte, error) { return s.hubCredential(keyRef) },
		WebhookSecret: func() ([]byte, error) {
			if hookRef == "" {
				return nil, errors.New("billing.stripe.webhook_secret_ref names no signing secret")
			}
			return s.hubCredential(hookRef)
		},
		APIBase: sc.APIBase, APIVersion: sc.APIVersion, Tolerance: sc.EffectiveWebhookTolerance(),
		PortalConfiguration: sc.PortalConfiguration, Prices: sc.Prices, Now: now,
	}
	for _, cp := range sc.CheckoutPrices {
		cfg.CheckoutPrices = append(cfg.CheckoutPrices, stripe.CheckoutPrice{Price: cp.Price, Quantity: cp.Quantity})
	}
	return stripe.New(cfg)
}

// paypalProvider is the PayPal provider billing.paypal describes, its
// credentials opened from the hub's secret store when first needed.
func (s *Server) paypalProvider(b config.BillingConfig, now func() time.Time) (billing.Provider, error) {
	pc := b.PayPal
	idRef, secretRef := strings.TrimSpace(pc.ClientIDRef), strings.TrimSpace(pc.ClientSecretRef)
	return paypal.New(paypal.Config{
		ClientID:     func() ([]byte, error) { return s.hubCredential(idRef) },
		ClientSecret: func() ([]byte, error) { return s.hubCredential(secretRef) },
		WebhookID:    pc.WebhookID, APIBase: pc.APIBase, Sandbox: pc.Sandbox(), Verification: pc.WebhookVerification,
		PaymentTerm: pc.PaymentTerm, SuspendAfter: pc.EffectiveSuspendAfter(), PlanID: pc.PlanID,
		BrandName: pc.BrandName, Note: pc.Note, Now: now,
	})
}

// billingSettings is the settings of provider name's engine as cfg states
// them.
func (s *Server) billingSettings(cfg *config.Config, name string) billing.Settings {
	b := cfg.Billing
	set := billing.Settings{
		PassThrough: b.PassThroughOn(), CloudProvider: cfg.CloudCost.ProviderName(),
		Currency: b.CurrencyCode(), RateFromUSD: b.RateFromUSD(), UsageLookback: b.EffectiveUsageLookback(),
		Holder: leaseHolderIDOrProcess(),
	}
	switch name {
	case config.BillingStripe:
		for _, m := range b.Stripe.Meters {
			set.Meters = append(set.Meters, billing.Meter{Kind: strings.TrimSpace(m.Kind),
				Name: strings.TrimSpace(m.EventName), DivideBy: m.DivideBy})
		}
	case config.BillingPayPal:
		set.Invoice = billing.InvoiceSettings{Kinds: b.PayPal.InvoiceKinds, Delay: b.PayPal.EffectiveInvoiceDelay(),
			Prefix: b.PayPal.InvoicePrefix}
	}
	s.billing.mu.Lock()
	set.Now = s.billing.now
	s.billing.mu.Unlock()
	return set
}

// billingEngineFor returns the engine over db of the billing system name —
// the default one for "" — as the hub's configuration describes it, and the
// configuration.
func (s *Server) billingEngineFor(db *statedb.DB, name string) (*billing.Engine, *config.Config, error) {
	cfg, err := s.loadHubConfig()
	if err != nil {
		return nil, nil, err
	}
	if cfg == nil || !cfg.Billing.ProviderEnabled() {
		return nil, cfg, errBillingOff
	}
	if name = strings.ToLower(strings.TrimSpace(name)); name == "" {
		name = cfg.Billing.ProviderName()
	}
	p, err := s.billingProviderFor(cfg.Billing, name)
	if err != nil {
		return nil, cfg, err
	}
	e, err := billing.NewEngine(db, p, s.billingSettings(cfg, name))
	return e, cfg, err
}

// billingEngineOf returns the engine of the billing system customerID's
// account is at: its provider, which may not be the hub's default.
func (s *Server) billingEngineOf(db *statedb.DB, customerID string) (*billing.Engine, *config.Config, error) {
	a, found, err := db.GetBillingAccount(customerID)
	if err != nil {
		return nil, nil, err
	}
	if !found {
		return s.billingEngineFor(db, "")
	}
	return s.billingEngineFor(db, a.Provider)
}

// watchBilling is the leader's billing duty, until ctx ends.
func (s *Server) watchBilling(ctx context.Context) {
	defer recoverGoroutine("watchBilling")
	first := time.NewTimer(billingFirst)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
	case <-s.billing.nudges():
	}
	s.billingPass(ctx, true)
	t := time.NewTicker(billingTick)
	defer t.Stop()
	for {
		forced := false
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.billing.nudges():
			forced = true
		}
		s.billingPass(ctx, forced)
	}
}

// BillingPass runs one pass of the leader's billing duty now, for a process
// that serves the hub's Handler without Run, and for tests.
func (s *Server) BillingPass(ctx context.Context) (billing.PassResult, error) {
	return s.billingPassOnce(ctx)
}

// billingPass is one look of watchBilling: a pass when the report interval has
// passed since the last, or when forced.
func (s *Server) billingPass(ctx context.Context, forced bool) {
	defer recoverGoroutine("billing pass")
	cfg, err := s.loadHubConfig()
	if err != nil || cfg == nil || !cfg.Billing.ProviderEnabled() {
		return
	}
	now := s.billingNow()
	st := &s.billing
	st.mu.Lock()
	due := forced || now.Sub(st.passed) >= cfg.Billing.EffectiveReportInterval()-time.Second
	if due {
		st.passed = now
	}
	st.mu.Unlock()
	if !due {
		return
	}
	res, err := s.billingPassOnce(ctx)
	if err != nil && ctx.Err() == nil && !errors.Is(err, errBillingOff) {
		s.billingWarn("billing: " + err.Error())
	}
	if res.Planned+res.Sent+res.Retried+res.Unconfirmed > 0 {
		// An invoice made, or an account linked or read (Task 20530).
		s.billingChanged()
	}
}

// billingPassOnce runs a pass of every billing system the hub bills through,
// one after another, and returns what they did together: the error is the
// first one's, the others still run.
func (s *Server) billingPassOnce(ctx context.Context) (billing.PassResult, error) {
	cfg, err := s.loadHubConfig()
	if err != nil {
		return billing.PassResult{}, err
	}
	if cfg == nil || !cfg.Billing.ProviderEnabled() {
		return billing.PassResult{}, errBillingOff
	}
	db, err := openUsageDB()
	if err != nil {
		return billing.PassResult{}, err
	}
	defer func() { _ = db.Close() }()
	var total billing.PassResult
	var firstErr error
	var pruner *billing.Engine
	for _, name := range cfg.Billing.ProviderNames() {
		e, _, err := s.billingEngineFor(db, name)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", name, err)
			}
			continue
		}
		if pruner == nil {
			pruner = e
		}
		// Each billing system its own time: one with a backlog, or that
		// does not answer, does not leave the next none.
		pctx, cancel := context.WithTimeout(ctx, billingPassTimeout)
		res, err := e.Pass(pctx)
		cancel()
		s.logBillingPass(e.Provider().Name(), res, err)
		total.Planned += res.Planned
		total.Sent += res.Sent
		total.Retried += res.Retried
		total.Unconfirmed += res.Unconfirmed
		total.Problems = append(total.Problems, res.Problems...)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if pruner != nil {
		s.pruneBilling(pruner)
	}
	return total, firstErr
}

// logBillingPass logs what a provider's pass did, when it did anything.
func (s *Server) logBillingPass(provider string, res billing.PassResult, err error) {
	if res.Sent+res.Retried+res.Unconfirmed == 0 && len(res.Problems) == 0 && err == nil {
		return
	}
	fields := map[string]interface{}{"provider": provider, "planned": res.Planned, "sent": res.Sent,
		"retried": res.Retried, "unconfirmed": res.Unconfirmed}
	if len(res.Problems) > 0 {
		fields["problems"] = strings.Join(res.Problems, "; ")
	}
	if err != nil {
		fields["error"] = err.Error()
	}
	if res.Retried+res.Unconfirmed > 0 || len(res.Problems) > 0 || err != nil {
		s.log().Warn("billing", 0, "a billing pass did not send everything it planned", fields)
	} else {
		s.log().Info("billing", 0, "reported to the billing system", fields)
	}
}

// pruneBilling prunes the journal and the notification IDs, at most once a
// day: every provider's alike, so one engine does it.
func (s *Server) pruneBilling(e *billing.Engine) {
	st := &s.billing
	now := s.billingNow()
	st.mu.Lock()
	prune := now.Sub(st.pruned) >= billingPruneEvery
	if prune {
		st.pruned = now
	}
	st.mu.Unlock()
	if prune {
		if j, ev, perr := e.Prune(); perr != nil {
			s.log().Warn("billing", 0, "pruning the billing journal failed", map[string]interface{}{"error": perr.Error()})
		} else if j+ev > 0 {
			s.log().Info("billing", 0, "pruned the billing journal", map[string]interface{}{"rows": j, "events": ev})
		}
	}
}

// collectBilling publishes the billing journal's rows by state and the age of
// its oldest pending row (Task 20528). Leader only: both are read from the
// shared database. A hub that bills through no billing system exports
// neither.
func collectBilling(sc *metricsScrape) {
	if !sc.leader {
		return
	}
	cfg, err := sc.srv.loadHubConfig()
	if err != nil || cfg == nil || !cfg.Billing.ProviderEnabled() {
		return
	}
	db := sc.controlDB()
	if db == nil {
		return
	}
	for _, provider := range cfg.Billing.ProviderNames() {
		sum, err := db.SummarizeBillingSync(provider, "")
		if err != nil {
			return
		}
		for _, state := range statedb.BillingSyncStates() {
			hubmetrics.BillingJournalRows.Set(float64(sum.Counts[state]), provider, state)
		}
		age := 0.0
		if !sum.OldestPendingCreated.IsZero() {
			age = time.Since(sum.OldestPendingCreated).Seconds()
			if age < 0 {
				age = 0
			}
		}
		hubmetrics.BillingOldestPending.Set(age, provider)
	}
}
