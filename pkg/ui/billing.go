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
// hub-scope setting is. The provider is kept while billing.stripe is
// unchanged, so the credentials it opened from the secret store — a hub
// credential each (secretbroker.HubCredential), never handed to an executor —
// are not opened on every request.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/billing"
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
	// fingerprint is the billing configuration provider was made for.
	fingerprint string
	provider    billing.Provider
	// limiter bounds the webhook; limiterRate is the rate it was made for.
	limiter     *provision.RateLimiter
	limiterRate int
	// refusals bounds the audit rows refused notifications write.
	refusals refusalLog
	// warned is the last configuration problem logged, so it is said once.
	warned string
	// passed is when this member last ran a pass; pruned when it last
	// pruned.
	passed, pruned time.Time

	nudgeOnce sync.Once
	nudge     chan struct{}

	// providerFor, when set, makes the provider instead of billing's
	// configuration — a fake billing system's, in tests. Set before the hub
	// serves.
	providerFor func(cfg config.BillingConfig) (billing.Provider, error)
	// now, when set, is the clock of the engine and the webhook, in tests.
	now func() time.Time
}

func (st *billingState) nudges() chan struct{} {
	st.nudgeOnce.Do(func() { st.nudge = make(chan struct{}, 1) })
	return st.nudge
}

// SetBillingProvider makes the hub bill through provider whenever billing
// names a provider, instead of the one its configuration describes: for tests
// driving the hub against a fake billing system. Call it before the hub
// serves.
func (s *Server) SetBillingProvider(f func(cfg config.BillingConfig) (billing.Provider, error), now func() time.Time) {
	s.billing.mu.Lock()
	defer s.billing.mu.Unlock()
	s.billing.providerFor, s.billing.now = f, now
	s.billing.provider, s.billing.fingerprint = nil, ""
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

// billingProviderFor returns the provider billing describes, made when
// billing is not what it was made for.
func (s *Server) billingProviderFor(b config.BillingConfig) (billing.Provider, error) {
	if !b.ProviderEnabled() {
		return nil, errBillingOff
	}
	raw, err := json.Marshal(struct {
		P string
		S config.StripeBillingConfig
	}{b.ProviderName(), b.Stripe})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	fp := hex.EncodeToString(sum[:])
	st := &s.billing
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.provider != nil && st.fingerprint == fp {
		return st.provider, nil
	}
	var p billing.Provider
	if st.providerFor != nil {
		p, err = st.providerFor(b)
	} else {
		p, err = s.stripeProvider(b, st.now)
	}
	if err != nil {
		return nil, err
	}
	st.provider, st.fingerprint = p, fp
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

// billingSettings is the engine's settings as cfg states them.
func (s *Server) billingSettings(cfg *config.Config) billing.Settings {
	b := cfg.Billing
	set := billing.Settings{
		PassThrough: b.PassThroughOn(), CloudProvider: cfg.CloudCost.ProviderName(),
		Currency: b.CurrencyCode(), RateFromUSD: b.RateFromUSD(), UsageLookback: b.EffectiveUsageLookback(),
		Holder: leaseHolderIDOrProcess(),
	}
	for _, m := range b.Stripe.Meters {
		set.Meters = append(set.Meters, billing.Meter{Kind: strings.TrimSpace(m.Kind),
			Name: strings.TrimSpace(m.EventName), DivideBy: m.DivideBy})
	}
	s.billing.mu.Lock()
	set.Now = s.billing.now
	s.billing.mu.Unlock()
	return set
}

// billingEngine returns the engine over db the hub's configuration
// describes, and the configuration.
func (s *Server) billingEngine(db *statedb.DB) (*billing.Engine, *config.Config, error) {
	cfg, err := s.loadHubConfig()
	if err != nil {
		return nil, nil, err
	}
	if cfg == nil || !cfg.Billing.ProviderEnabled() {
		return nil, cfg, errBillingOff
	}
	p, err := s.billingProviderFor(cfg.Billing)
	if err != nil {
		return nil, cfg, err
	}
	e, err := billing.NewEngine(db, p, s.billingSettings(cfg))
	return e, cfg, err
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
	if _, err := s.billingPassOnce(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, errBillingOff) {
		s.billingWarn("billing: " + err.Error())
	}
}

func (s *Server) billingPassOnce(ctx context.Context) (billing.PassResult, error) {
	db, err := openUsageDB()
	if err != nil {
		return billing.PassResult{}, err
	}
	defer func() { _ = db.Close() }()
	e, _, err := s.billingEngine(db)
	if err != nil {
		return billing.PassResult{}, err
	}
	pctx, cancel := context.WithTimeout(ctx, billingPassTimeout)
	defer cancel()
	res, err := e.Pass(pctx)
	if res.Sent+res.Retried+res.Unconfirmed > 0 || len(res.Problems) > 0 || err != nil {
		fields := map[string]interface{}{"provider": e.Provider().Name(), "planned": res.Planned, "sent": res.Sent,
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
	return res, err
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
	provider := cfg.Billing.ProviderName()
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
