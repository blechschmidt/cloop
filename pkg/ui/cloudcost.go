package ui

// cloudcost.go: the hub's side of passing a cloud's bill through (Task 20526).
//
// pkg/cloudcost decides what is recorded; this file runs it. A leader duty
// (watchCloudCost), so a cluster estimates and syncs once: every quarter hour
// it estimates the dedicated nodes' new hours, and once the sync interval has
// passed since the last successful sync — an hour after a failed one — it asks
// the cloud for its billed figures. Both are idempotent in the database, so a
// leader change in the middle, or `cloop cost cloud sync` run at the same
// time, records nothing twice.
//
// The configuration is read on every pass, overlay included, as every
// hub-scope setting is. The provider is kept while cloud_cost.azure is
// unchanged, so its token outlives one pass; the client secret, a hub
// credential (secretbroker.HubCredential), is opened only when a token is
// needed and never handed to an executor.

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/cloudcost"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/metering"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// Cloud cost timing.
const (
	// cloudCostTick is how often the leader looks whether an estimate or a
	// sync is due; cloudCostFirst is when it first looks after it starts.
	cloudCostTick  = 5 * time.Minute
	cloudCostFirst = time.Minute
	// cloudCostEstimateEvery is how often new node-hours are estimated.
	cloudCostEstimateEvery = 15 * time.Minute
	// cloudCostRetry is how long after a failed sync the next is tried.
	cloudCostRetry = time.Hour
	// cloudCostSyncTimeout bounds one sync, throttling waits included.
	cloudCostSyncTimeout = 30 * time.Minute
)

// cloudCostState is a member's cloud cost provider, made on first use.
type cloudCostState struct {
	mu       sync.Mutex
	cfg      config.AzureCostConfig
	provider cloudcost.Provider
	// estimated is when the leader last estimated.
	estimated time.Time
	// warned is the last configuration problem logged, so it is said once.
	warned string
}

// providerFor returns the provider for cc, made when cc.Azure is not what it
// was made for.
func (st *cloudCostState) providerFor(cc config.CloudCostConfig, secret func(string) ([]byte, error)) (cloudcost.Provider, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.provider != nil && st.cfg == cc.Azure {
		return st.provider, nil
	}
	p, err := cloudcost.FromConfig(cc, secret, cloudcost.AzureConfig{})
	if err != nil {
		return nil, err
	}
	st.cfg, st.provider = cc.Azure, p
	return p, nil
}

// drop forgets the provider, for a hub whose pass-through was turned off.
func (st *cloudCostState) drop() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.provider, st.cfg = nil, config.AzureCostConfig{}
}

// warnOnce logs msg unless it was the last thing logged.
func (s *Server) cloudCostWarn(msg string) {
	st := &s.cloudCost
	st.mu.Lock()
	repeat := st.warned == msg
	st.warned = msg
	st.mu.Unlock()
	if !repeat {
		s.log().Warn("cloudcost", 0, msg, nil)
	}
}

// watchCloudCost is the leader's cloud cost duty, until ctx ends.
func (s *Server) watchCloudCost(ctx context.Context) {
	defer recoverGoroutine("watchCloudCost")
	first := time.NewTimer(cloudCostFirst)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
	}
	s.cloudCostPass(ctx, time.Now())
	t := time.NewTicker(cloudCostTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.cloudCostPass(ctx, now)
		}
	}
}

// cloudCostPass is one look of watchCloudCost.
func (s *Server) cloudCostPass(ctx context.Context, now time.Time) {
	defer recoverGoroutine("cloud cost pass")
	cfg, err := s.loadHubConfig()
	if err != nil || cfg == nil || !cfg.CloudCost.Enabled() {
		s.cloudCost.drop()
		return
	}
	cc := cfg.CloudCost
	provider, err := s.cloudCost.providerFor(cc, s.hubCredential)
	if err != nil {
		s.cloudCostWarn("cloud_cost is on and cannot be used: " + err.Error())
		return
	}
	db, err := openUsageDB()
	if err != nil {
		return
	}
	defer func() { _ = db.Close() }()
	settings, problems, err := cloudcost.SettingsFromConfig(db, cc)
	if err != nil {
		s.cloudCostWarn("cloud_cost: " + err.Error())
		return
	}
	if len(problems) > 0 {
		s.cloudCostWarn("cloud_cost.markup_percent: " + strings.Join(problems, "; ") + "; no markup is charged there")
	}
	engine := cloudcost.NewEngine(db, provider, leaseHolderIDOrProcess(), settings)

	st := &s.cloudCost
	st.mu.Lock()
	estimate := cc.EstimatesOn() && now.Sub(st.estimated) >= cloudCostEstimateEvery-time.Second
	if estimate {
		st.estimated = now
	}
	st.mu.Unlock()
	if estimate {
		res, err := engine.Estimate(ctx)
		if err != nil && ctx.Err() == nil {
			s.log().Warn("cloudcost", 0, "estimating the dedicated nodes' hours failed", map[string]interface{}{
				"error": err.Error(), "waiting": strings.Join(res.Waiting, ", ")})
		}
	}
	due, err := cloudCostSyncDue(db, provider, cc, now)
	if err != nil || !due {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, cloudCostSyncTimeout)
	res, err := engine.Sync(sctx, cloudcost.SyncOptions{})
	cancel()
	fields := map[string]interface{}{"scope": res.Scope, "from": res.From.Format("2006-01-02"),
		"to": res.To.Format("2006-01-02"), "lines": res.Lines, "estimates_replaced": res.Reversed,
		"posted": res.Posted, "withdrawn": res.Withdrawn, "throttled": res.Throttled}
	for cur, amount := range res.Unattributed {
		fields["unattributed_"+cur] = amount
	}
	if err != nil {
		if ctx.Err() != nil {
			return // the leader stepped down or the hub stopped; the next leader syncs
		}
		fields["error"] = err.Error()
		s.log().Warn("cloudcost", 0, "the cloud's billed figures could not be synced", fields)
		return
	}
	s.log().Info("cloudcost", 0, "synced the cloud's billed figures", fields)
	if res.Lines+res.Reversed+res.Posted+res.Withdrawn > 0 {
		// The Billing tab's estimated and billed figures (Task 20530).
		s.billingChanged()
	}
}

// cloudCostSyncDue reports whether provider's scope is due a sync at now: the
// sync interval after the last success, or an hour after an attempt that did
// not succeed — or, after one the cloud asked to wait, when it said.
func cloudCostSyncDue(db *statedb.DB, provider cloudcost.Provider, cc config.CloudCostConfig, now time.Time) (bool, error) {
	st, ok, err := db.GetCloudCostSync(provider.Name(), provider.Scope())
	if err != nil || !ok {
		return err == nil, err
	}
	if st.LastAttemptAt.After(st.LastSuccessAt) {
		if !st.RetryAt.IsZero() {
			return !now.Before(st.RetryAt), nil
		}
		return now.Sub(st.LastAttemptAt) >= cloudCostRetry, nil
	}
	return now.Sub(st.LastSuccessAt) >= cc.EffectiveSyncInterval(), nil
}

// collectCloudCost publishes how stale the configured scope's sync is and the
// provider's unattributed cost this UTC month (Task 20526). Leader only: both
// are read from the shared database. A hub with the pass-through off exports
// neither.
func collectCloudCost(sc *metricsScrape) {
	if !sc.leader {
		return
	}
	cfg, err := sc.srv.loadHubConfig()
	if err != nil || cfg == nil || !cfg.CloudCost.Enabled() {
		return
	}
	db := sc.controlDB()
	if db == nil {
		return
	}
	provider := cfg.CloudCost.ProviderName()
	now := time.Now().UTC()
	if st, ok, err := db.GetCloudCostSync(provider, cfg.CloudCost.Azure.NormalizedScope()); err == nil && ok {
		hubmetrics.CloudCostSyncAge.Set(cloudcost.SyncAge(st, now).Seconds(), provider)
	}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	totals, err := db.CloudPostedTotals(provider, metering.OverheadBucket, metering.KindCloudCostActual, month,
		month.AddDate(0, 1, 0))
	if err != nil {
		return
	}
	for currency, amount := range totals {
		hubmetrics.CloudCostUnattributed.Set(amount, provider, currency)
	}
}
