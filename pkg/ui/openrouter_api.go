package ui

// The dashboard's OpenRouter surface (Task 20551): the model catalog its
// pickers search, and the credit and rate limit of a person's own key, for the
// limits views.
//
// Both ask OpenRouter with the caller's own key — an openrouter_api_key secret
// they own, or on a hub without sign-on the hub's shared one — and never with
// a key of somebody else's. The key goes to OpenRouter, or to the gateway the
// hub's configuration names in front of it (personOpenRouterBaseURL), and
// nowhere else; no answer of these routes carries it or OpenRouter's masked
// copy of it (the key endpoint's label, which openrouter.Account never reads).
//
// The catalog is the same for every caller, so it is fetched once an hour per
// hub member, whoever asks — on a cold cache with the asker's key, or with
// none when they hold none, since OpenRouter publishes it — and the caller is
// gated as the picker's write is: config.write on the project, or for a
// project not yet created, project.write. A key's figures are the key's
// owner's: fetched at most once a minute, kept by the sealed secret's
// fingerprint (never the key), and pushed to the owner's open dashboards
// (openrouter_key) once a minute while they watch, rather than polled.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/hubcluster"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/projectmember"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
)

const (
	// openRouterCatalogTTL is how long a fetched catalog is served before the
	// next request fetches it again. OpenRouter adds models a few times a
	// week; an hour is fresh enough for a picker and keeps a hub's requests
	// for it to two dozen a day.
	openRouterCatalogTTL = time.Hour
	// openRouterCatalogRetry is how long a failed fetch is answered from
	// what it left — the older catalog, or the failure — before the next
	// request tries again: OpenRouter being down must not turn every picker
	// opened into a request to it.
	openRouterCatalogRetry = time.Minute
	// openRouterKeyTTL is how long a key's figures are served before they
	// are asked for again, and how often a watching dashboard is sent them.
	openRouterKeyTTL = time.Minute
	// openRouterFetchTimeout bounds one request to OpenRouter.
	openRouterFetchTimeout = 20 * time.Second
	// maxOpenRouterKeyEntries bounds the figures kept: one per key asked
	// about, the oldest dropped first.
	maxOpenRouterKeyEntries = 512
	// maxOpenRouterWatchers bounds the people whose dashboards are sent their
	// key's figures, the longest-unasked dropped first.
	maxOpenRouterWatchers = 1024
)

// openRouterHub is a hub member's OpenRouter caches. The zero value is ready.
type openRouterHub struct {
	mu sync.Mutex

	// The catalog, the time it was fetched, and the last failed fetch.
	catalog     []openRouterModelView
	fetchedAt   time.Time
	failedAt    time.Time
	failure     string
	catalogWait chan struct{} // closed when the fetch in flight ends

	// The figures of each key asked about, by cache key (openRouterKeyRef).
	keys     map[string]*openRouterKeyEntry
	keyWaits map[string]chan struct{}

	// The people whose dashboards asked for their key's figures, with when
	// they last asked: the owner key ("" on a hub without sign-on).
	watchers map[string]time.Time
}

// openRouterKeyEntry is one key's figures, or why they could not be had.
type openRouterKeyEntry struct {
	info      *openrouter.KeyInfo
	err       string
	code      string
	fetchedAt time.Time
}

// openRouterModelView is one model of the catalog, as the dashboard reads it.
type openRouterModelView struct {
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	ContextLength int    `json:"context_length,omitempty"`
	// Prompt and Completion are prices in US dollars per million tokens, the
	// unit the dashboard's cost estimates use; null when OpenRouter states
	// none, or a variable one.
	Prompt     *float64 `json:"prompt_per_mtok"`
	Completion *float64 `json:"completion_per_mtok"`
}

// openRouterCatalogView is GET /api/openrouter/models's answer.
type openRouterCatalogView struct {
	Models    []openRouterModelView `json:"models"`
	FetchedAt time.Time             `json:"fetched_at"`
	// Stale is a catalog older than an hour served because fetching a newer
	// one failed; Error says why.
	Stale bool   `json:"stale,omitempty"`
	Error string `json:"error,omitempty"`
}

// orNow is the clock the OpenRouter caches read; a test sets openRouterNow.
func (s *Server) orNow() time.Time {
	if s.openRouterNow != nil {
		return s.openRouterNow()
	}
	return time.Now()
}

// defaultOpenRouterAPI, when set, is the API root of every hub that names none
// of its own: pkg/ui's tests point it at a server answering 503, so no test hub
// reaches openrouter.ai by accident.
var defaultOpenRouterAPI string

// openRouterAPIBase is the API root a person's key is sent to: a test's fake,
// or personOpenRouterBaseURL — OpenRouter, or the gateway the hub's
// configuration names — never a base URL a project's config.yaml names.
func (s *Server) openRouterAPIBase() string {
	if s.openRouterAPI != "" {
		return s.openRouterAPI
	}
	if defaultOpenRouterAPI != "" {
		return defaultOpenRouterAPI
	}
	return personOpenRouterBaseURL()
}

// perMillion turns a price per token into one per million tokens, rounded to
// a millionth of a dollar so 0.000008 reads 8, not 7.999999999999999.
func perMillion(v *float64) *float64 {
	if v == nil {
		return nil
	}
	m := math.Round(*v*1e12) / 1e6
	return &m
}

// ── the caller's key ─────────────────────────────────────────────────────────

// openRouterKeyRef is which key a caller's requests to OpenRouter use: one of
// their secrets, or on a hub without sign-on the hub's configured key.
type openRouterKeyRef struct {
	// Owner is the person the key is theirs, "" for the hub's.
	Owner string
	// Secret is the secret holding it; zero for the hub's configured key.
	Secret secretbroker.Secret
	// Keys is how many OpenRouter keys the caller owns.
	Keys int
	// cacheKey names the key without holding it: the secret's id and sealed
	// fingerprint, which a replacement changes, or a digest of the hub's.
	cacheKey string
	// open returns the bare key; the caller zeroes it.
	open func() ([]byte, error)
}

// signedInNobody reports a caller on a hub with sign-on who is nobody in
// particular — the static token — and so holds no key of their own.
func (s *Server) signedInNobody(owner string) bool {
	return owner == "" && s.oidcEnabled()
}

// callerOpenRouterKey finds the caller's own OpenRouter key: for a person, an
// openrouter_api_key secret they own (owned — a key a colleague shared with
// them is the colleague's to watch); on a hub without sign-on, a shared one,
// or failing that the key the hub's configuration or environment holds. When
// someone holds several, the newest is theirs here: it is the one the Secrets
// tab added last. ok is false when they hold none.
func (s *Server) callerOpenRouterKey(r *http.Request) (openRouterKeyRef, bool, error) {
	owner := s.secretViewer(r).Identity
	if s.signedInNobody(owner) {
		return openRouterKeyRef{}, false, nil
	}
	return s.openRouterKeyOf(owner)
}

// openRouterKeyOf is callerOpenRouterKey for an owner key: a person's, or ""
// for whoever is at a hub without sign-on.
func (s *Server) openRouterKeyOf(owner string) (openRouterKeyRef, bool, error) {
	bs, err := s.openBrokers()
	if err != nil {
		return openRouterKeyRef{}, false, err
	}
	var secrets []secretbroker.Secret
	if bs.secret != nil {
		secrets, err = bs.secret.ListSecretsFor(secretbroker.Viewer{Identity: owner})
	}
	bs.close()
	if err != nil {
		return openRouterKeyRef{}, false, err
	}
	ref := openRouterKeyRef{Owner: owner}
	for _, sec := range ownOpenRouterKeys(secrets, owner) {
		ref.Keys++
		if ref.Secret.ID == "" || sec.CreatedAt.After(ref.Secret.CreatedAt) ||
			(sec.CreatedAt.Equal(ref.Secret.CreatedAt) && sec.ID > ref.Secret.ID) {
			ref.Secret = sec
		}
	}
	if ref.Secret.ID != "" {
		sec := ref.Secret
		ref.cacheKey = "secret:" + sec.ID + ":" + secretFingerprint(sec.Sealed)
		ref.open = func() ([]byte, error) {
			bs, err := s.openBrokers()
			if err != nil {
				return nil, err
			}
			defer bs.close()
			return bs.secret.OpenRouterKey(sec.ID, owner)
		}
		return ref, true, nil
	}
	if owner != "" {
		return ref, false, nil
	}
	// A hub without sign-on: its operator is whoever is here, and their key
	// may be the one the hub runs with.
	key := hubOpenRouterKey()
	if key == "" {
		return ref, false, nil
	}
	sum := sha256.Sum256([]byte(key))
	ref.cacheKey = "hub:" + hex.EncodeToString(sum[:8])
	ref.open = func() ([]byte, error) { return []byte(hubOpenRouterKey()), nil }
	return ref, true, nil
}

// ownOpenRouterKeys are the openrouter_api_key secrets among secrets that are
// owner's own: personal and theirs, or shared when owner is "".
func ownOpenRouterKeys(secrets []secretbroker.Secret, owner string) []secretbroker.Secret {
	var out []secretbroker.Secret
	for _, sec := range secrets {
		if sec.Kind != secretbroker.KindOpenRouterKey {
			continue
		}
		if (owner == "" && !sec.Personal()) || (owner != "" && sec.OwnedBy(owner)) {
			out = append(out, sec)
		}
	}
	return out
}

// hubOpenRouterKey is the key the hub's configuration holds, or its
// environment: what `cloop run` on the hub's host would spend.
func hubOpenRouterKey() string {
	configured := ""
	if cfg, err := controlPlaneConfig(); err == nil && cfg != nil {
		configured = cfg.OpenRouter.APIKey
	}
	return openrouter.ResolveAPIKey(configured)
}

// ── the catalog ──────────────────────────────────────────────────────────────

// handleOpenRouterModels serves GET /api/openrouter/models (a project's
// pickers: config.write on it) and GET /api/projects/new/openrouter-models
// (the New project dialog's: project.write).
func (s *Server) handleOpenRouterModels(w http.ResponseWriter, r *http.Request) {
	view, err := s.openRouterCatalog(r.Context(), func() (string, error) {
		ref, ok, err := s.callerOpenRouterKey(r)
		if err != nil || !ok {
			// No key of theirs, or none readable: the catalog is public,
			// and is asked for with no key rather than with someone else's.
			return "", nil
		}
		key, err := ref.open()
		if err != nil {
			return "", nil
		}
		defer clear(key)
		return string(key), nil
	})
	if err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
			"OpenRouter's model catalog could not be read: "+err.Error()+". Type the model's slug instead, "+
				"such as anthropic/claude-opus-5.5.").WithStatus(http.StatusBadGateway).
			WithDetails(map[string]any{"reason": "openrouter_catalog_unavailable"}))
		return
	}
	jsonOK(w, view)
}

// openRouterCatalog returns the catalog: the cached one while it is younger
// than an hour, else one fetched now — once, for every caller waiting on it,
// with the key the first of them holds. A failed fetch leaves the older
// catalog served, marked stale, and is not tried again for a minute.
func (s *Server) openRouterCatalog(ctx context.Context, key func() (string, error)) (openRouterCatalogView, error) {
	o := &s.openRouter
	for {
		o.mu.Lock()
		now := s.orNow()
		fresh := o.catalog != nil && now.Sub(o.fetchedAt) < openRouterCatalogTTL
		resting := !o.failedAt.IsZero() && now.Sub(o.failedAt) < openRouterCatalogRetry
		if fresh || resting {
			view, err := o.catalogViewLocked(now)
			o.mu.Unlock()
			return view, err
		}
		if wait := o.catalogWait; wait != nil {
			o.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return openRouterCatalogView{}, ctx.Err()
			}
		}
		done := make(chan struct{})
		o.catalogWait = done
		o.mu.Unlock()
		return s.refreshOpenRouterCatalog(ctx, key, done)
	}
}

// refreshOpenRouterCatalog fetches the catalog for openRouterCatalog and
// records what came of it, then wakes the callers waiting on done — on every
// way out, a panic's included, so no caller waits on a fetch that is over.
func (s *Server) refreshOpenRouterCatalog(ctx context.Context, key func() (string, error), done chan struct{}) (view openRouterCatalogView, err error) {
	o := &s.openRouter
	models, ferr := []openRouterModelView(nil), errors.New("the fetch did not finish")
	defer func() {
		o.mu.Lock()
		o.catalogWait = nil
		if ferr != nil {
			o.failedAt, o.failure = s.orNow(), ferr.Error()
		} else {
			o.catalog, o.fetchedAt = models, s.orNow()
			o.failedAt, o.failure = time.Time{}, ""
		}
		close(done)
		view, err = o.catalogViewLocked(s.orNow())
		o.mu.Unlock()
		if ferr != nil {
			s.log().Warn("openrouter_catalog", 0, "OpenRouter's model catalog could not be fetched",
				map[string]interface{}{"error": ferr.Error(), "cached": len(view.Models)})
		}
	}()
	models, ferr = s.fetchOpenRouterCatalog(ctx, key)
	return view, err
}

// catalogViewLocked is what a caller is answered with now: the catalog,
// stale when a later fetch failed, or that failure when there is none.
func (o *openRouterHub) catalogViewLocked(now time.Time) (openRouterCatalogView, error) {
	if o.catalog == nil {
		if o.failure == "" {
			return openRouterCatalogView{}, errors.New("no catalog has been fetched")
		}
		return openRouterCatalogView{}, errors.New(o.failure)
	}
	return openRouterCatalogView{
		Models: o.catalog, FetchedAt: o.fetchedAt,
		Stale: now.Sub(o.fetchedAt) >= openRouterCatalogTTL, Error: o.failure,
	}, nil
}

// fetchOpenRouterCatalog asks OpenRouter for its models. Detached from the
// asking request, which other callers may be waiting on, and bounded.
func (s *Server) fetchOpenRouterCatalog(ctx context.Context, key func() (string, error)) ([]openRouterModelView, error) {
	k, err := key()
	if err != nil {
		return nil, err
	}
	acct, err := openrouter.NewAccount(s.openRouterAPIBase(), k, s.openRouterClient)
	if err != nil {
		return nil, errors.New(cleanOpenRouterError(err, k))
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), openRouterFetchTimeout)
	defer cancel()
	models, err := acct.Models(ctx)
	if err != nil {
		return nil, errors.New(cleanOpenRouterError(err, k))
	}
	out := make([]openRouterModelView, 0, len(models))
	for _, m := range models {
		out = append(out, openRouterModelView{
			Slug: m.ID, Name: m.Name, ContextLength: m.ContextLength,
			Prompt: perMillion(m.Prompt), Completion: perMillion(m.Completion),
		})
	}
	return out, nil
}

// cleanOpenRouterError is err's message with key — and anything else shaped
// like a credential — taken out, cut to a sentence's length.
func cleanOpenRouterError(err error, key string) string {
	msg := err.Error()
	if key != "" {
		msg = strings.ReplaceAll(msg, key, redact.Marker)
	}
	msg = redact.Scrub(msg)
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	return msg
}

// ── a key's credit and rate limit ────────────────────────────────────────────

// openRouterKeyView is GET /api/openrouter/key's answer, and the openrouter_key
// push: what OpenRouter says of the caller's own key — never the key, nor its
// masked label.
type openRouterKeyView struct {
	HasKey bool `json:"has_key"`
	// SecretID and SecretName name the secret the figures are of; empty for
	// the hub's configured key on a hub without sign-on.
	SecretID   string `json:"secret_id,omitempty"`
	SecretName string `json:"secret_name,omitempty"`
	// Keys is how many OpenRouter keys the caller owns; the newest is the
	// one described.
	Keys int `json:"keys,omitempty"`
	// Hub is a key the hub's configuration holds rather than a secret.
	Hub bool `json:"hub,omitempty"`

	Limit        *float64              `json:"limit"`
	Remaining    *float64              `json:"limit_remaining"`
	LimitReset   string                `json:"limit_reset,omitempty"`
	Usage        *float64              `json:"usage,omitempty"`
	UsageDaily   *float64              `json:"usage_daily,omitempty"`
	UsageWeekly  *float64              `json:"usage_weekly,omitempty"`
	UsageMonthly *float64              `json:"usage_monthly,omitempty"`
	FreeTier     bool                  `json:"is_free_tier,omitempty"`
	FreeRequests *openRouterDailyView  `json:"free_model_requests,omitempty"`
	RateLimit    *openRouterRateView   `json:"rate_limit,omitempty"`
	ExpiresAt    *time.Time            `json:"expires_at,omitempty"`
	FetchedAt    *time.Time            `json:"fetched_at,omitempty"`
	Error        string                `json:"error,omitempty"`
	Code         string                `json:"code,omitempty"`
	Signed       *openRouterSignInView `json:"sign_in,omitempty"`
}

type openRouterDailyView struct {
	Used      int `json:"used"`
	Limit     int `json:"limit"`
	Remaining int `json:"remaining"`
}

type openRouterRateView struct {
	Requests int    `json:"requests"`
	Interval string `json:"interval"`
}

// openRouterSignInView says that a caller with no identity on a hub with
// sign-on holds no key here.
type openRouterSignInView struct {
	Required bool `json:"required"`
}

// handleOpenRouterKey serves GET /api/openrouter/key: the figures of the
// caller's own key, at most a minute old. The caller's open dashboards are then
// sent them once a minute while they stay connected (openrouter_key).
func (s *Server) handleOpenRouterKey(w http.ResponseWriter, r *http.Request) {
	ref, ok, err := s.callerOpenRouterKey(r)
	if err != nil {
		s.log().Error(logger.EventAuthz, 0, "openrouter: find the caller's key",
			map[string]interface{}{"error": err.Error()})
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "could not read the secret store"))
		return
	}
	owner := s.secretViewer(r).Identity
	if s.signedInNobody(owner) {
		jsonOK(w, openRouterKeyView{Signed: &openRouterSignInView{Required: true}})
		return
	}
	s.watchOpenRouterKey(owner)
	// On a control plane several hub members serve, the dashboard's socket
	// may be another member's: each member pushes to the sockets it holds.
	if n := s.clusterNode(); n != nil {
		n.Publish(busTopicOpenRouterWatch, "", busOpenRouterWatch{Owner: owner})
	}
	jsonOK(w, s.openRouterKeyFigures(r.Context(), ref, ok))
}

// busTopicOpenRouterWatch tells the other hub members that a person's
// dashboard asked for their key's figures: whichever member holds that
// dashboard's socket sends them, and the others forget the watch at their next
// minute, holding no socket of that person's.
const busTopicOpenRouterWatch = "openrouter_watch"

// busOpenRouterWatch is the person who asked: an owner key, "" on a hub
// without sign-on.
type busOpenRouterWatch struct {
	Owner string `json:"owner"`
}

// onBusOpenRouterWatch records another member's watch here.
func (s *Server) onBusOpenRouterWatch(ev hubcluster.Event) {
	var p busOpenRouterWatch
	if err := ev.Decode(&p); err != nil {
		return
	}
	s.watchOpenRouterKey(p.Owner)
}

// watchOpenRouterKey records that owner's dashboard asked for their key's
// figures, so it is sent them while it stays connected.
func (s *Server) watchOpenRouterKey(owner string) {
	o := &s.openRouter
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.watchers == nil {
		o.watchers = map[string]time.Time{}
	}
	if _, ok := o.watchers[owner]; !ok && len(o.watchers) >= maxOpenRouterWatchers {
		oldest, at := "", time.Time{}
		for k, t := range o.watchers {
			if oldest == "" || t.Before(at) {
				oldest, at = k, t
			}
		}
		delete(o.watchers, oldest)
	}
	o.watchers[owner] = s.orNow()
}

// openRouterKeyFigures is the view of ref's figures: cached when younger than
// a minute, else asked for now — once, for every caller waiting on the key.
func (s *Server) openRouterKeyFigures(ctx context.Context, ref openRouterKeyRef, ok bool) openRouterKeyView {
	if !ok {
		return openRouterKeyView{}
	}
	view := openRouterKeyView{
		HasKey: true, SecretID: ref.Secret.ID, SecretName: ref.Secret.Name, Keys: ref.Keys, Hub: ref.Secret.ID == "",
	}
	o := &s.openRouter
	for {
		o.mu.Lock()
		e := o.keys[ref.cacheKey]
		if e != nil && s.orNow().Sub(e.fetchedAt) < openRouterKeyTTL {
			o.mu.Unlock()
			return e.fill(view)
		}
		if wait := o.keyWaits[ref.cacheKey]; wait != nil {
			o.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				view.Error = "the request ended before OpenRouter answered"
				return view
			}
		}
		if o.keyWaits == nil {
			o.keyWaits = map[string]chan struct{}{}
		}
		done := make(chan struct{})
		o.keyWaits[ref.cacheKey] = done
		o.mu.Unlock()
		return s.refreshOpenRouterKey(ctx, ref, done).fill(view)
	}
}

// refreshOpenRouterKey asks OpenRouter about ref's key for
// openRouterKeyFigures, keeps the answer, and wakes the callers waiting on
// done — on every way out, a panic's included.
func (s *Server) refreshOpenRouterKey(ctx context.Context, ref openRouterKeyRef, done chan struct{}) (e *openRouterKeyEntry) {
	o := &s.openRouter
	e = &openRouterKeyEntry{fetchedAt: s.orNow(), err: "the request to OpenRouter did not finish",
		code: "openrouter_unreachable"}
	defer func() {
		o.mu.Lock()
		delete(o.keyWaits, ref.cacheKey)
		if o.keys == nil {
			o.keys = map[string]*openRouterKeyEntry{}
		}
		if _, had := o.keys[ref.cacheKey]; !had && len(o.keys) >= maxOpenRouterKeyEntries {
			o.dropOldestKeyLocked()
		}
		o.keys[ref.cacheKey] = e
		close(done)
		o.mu.Unlock()
	}()
	e = s.fetchOpenRouterKey(ctx, ref)
	return e
}

// dropOldestKeyLocked forgets the figures fetched longest ago.
func (o *openRouterHub) dropOldestKeyLocked() {
	oldest, at := "", time.Time{}
	for k, e := range o.keys {
		if oldest == "" || e.fetchedAt.Before(at) {
			oldest, at = k, e.fetchedAt
		}
	}
	delete(o.keys, oldest)
}

// fetchOpenRouterKey asks OpenRouter about ref's key. A failure is an entry
// too, kept for the minute like figures are: a refused key asked about once a
// minute, not once a page load.
func (s *Server) fetchOpenRouterKey(ctx context.Context, ref openRouterKeyRef) *openRouterKeyEntry {
	e := &openRouterKeyEntry{fetchedAt: s.orNow()}
	key, err := ref.open()
	if err != nil {
		e.err, e.code = "the key could not be read from the secret store", "openrouter_key_unreadable"
		return e
	}
	defer clear(key)
	acct, err := openrouter.NewAccount(s.openRouterAPIBase(), string(key), s.openRouterClient)
	if err != nil {
		e.err, e.code = cleanOpenRouterError(err, string(key)), "openrouter_unreachable"
		return e
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), openRouterFetchTimeout)
	defer cancel()
	info, err := acct.Key(ctx)
	if err != nil {
		e.err, e.code = cleanOpenRouterError(err, string(key)), "openrouter_unreachable"
		if errors.Is(err, openrouter.ErrUnauthorized) {
			e.code = "openrouter_key_refused"
		}
		return e
	}
	e.info = info
	return e
}

// fill completes view with the entry's figures, or its failure.
func (e *openRouterKeyEntry) fill(view openRouterKeyView) openRouterKeyView {
	at := e.fetchedAt
	view.FetchedAt = &at
	if e.info == nil {
		view.Error, view.Code = e.err, e.code
		return view
	}
	k := e.info
	usage := k.Usage
	view.Limit, view.Remaining, view.LimitReset, view.Usage = k.Limit, k.Remaining, k.LimitReset, &usage
	view.UsageDaily, view.UsageWeekly, view.UsageMonthly = k.UsageDaily, k.UsageWeekly, k.UsageMonthly
	view.FreeTier, view.ExpiresAt = k.FreeTier, k.ExpiresAt
	if f := k.FreeModelRequests; f != nil {
		view.FreeRequests = &openRouterDailyView{Used: f.Used, Limit: f.Limit, Remaining: f.Remaining}
	}
	if rl := k.RateLimit; rl != nil {
		view.RateLimit = &openRouterRateView{Requests: rl.Requests, Interval: rl.Interval}
	}
	return view
}

// ── pushing the figures ──────────────────────────────────────────────────────

// watchOpenRouterKeys sends each watching person's dashboards their key's
// figures once a minute, until ctx ends. Every member does this for the
// dashboards connected to it.
func (s *Server) watchOpenRouterKeys(ctx context.Context) {
	t := time.NewTicker(openRouterKeyTTL)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pushOpenRouterKeys(ctx)
		}
	}
}

// pushOpenRouterKeys sends every watching person still connected to this
// member their key's figures, and forgets those who are not.
func (s *Server) pushOpenRouterKeys(ctx context.Context) {
	connected := s.connectedOwners()
	o := &s.openRouter
	o.mu.Lock()
	var owners []string
	for owner := range o.watchers {
		if connected[ownerMatchKey(owner)] {
			owners = append(owners, owner)
		} else {
			delete(o.watchers, owner)
		}
	}
	o.mu.Unlock()
	sort.Strings(owners)
	for _, owner := range owners {
		if ctx.Err() != nil {
			return
		}
		s.pushOpenRouterKey(ctx, owner)
	}
}

// pushOpenRouterKey sends owner's dashboards on this member their key's
// figures: a person's own, or on a hub without sign-on every dashboard.
func (s *Server) pushOpenRouterKey(ctx context.Context, owner string) {
	ref, ok, err := s.openRouterKeyOf(owner)
	if err != nil {
		return
	}
	data, err := json.Marshal(s.openRouterKeyFigures(ctx, ref, ok))
	if err != nil {
		return
	}
	msg := wsMessage{Type: "openrouter_key", Data: data}
	if owner == "" {
		s.deliverToAll(msg)
		return
	}
	s.deliverToPeople([]string{owner}, msg)
}

// ownerMatchKey is how an owner key is compared with a connected client's.
func ownerMatchKey(owner string) string {
	if owner == "" {
		return ""
	}
	return projectmember.NormalizeKey(owner)
}

// connectedOwners is the set of people — by every key deliverToPeople would
// match them on — with a dashboard connected to this member, and "" when any
// dashboard is.
func (s *Server) connectedOwners() map[string]bool {
	out := map[string]bool{}
	s.hubMu.Lock()
	defer s.hubMu.Unlock()
	for _, room := range s.hubClients {
		for hc := range room {
			out[""] = true
			id := hc.user
			if id == nil && hc.token != nil {
				id = identityFromOwner(hc.token.OwnerBinding())
			}
			if id == nil {
				continue
			}
			for _, k := range personKeysOf(*subjectFromIdentity(id)) {
				out[k] = true
			}
		}
	}
	return out
}

// ── replacing a key ──────────────────────────────────────────────────────────

// openRouterKeyReplaced is POST /api/secrets/{id}/renew's answer for an
// OpenRouter key. No credential: the new key went one way.
type openRouterKeyReplaced struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Replaced bool   `json:"replaced"`
}

// replaceOpenRouterKey puts the key token into target, an openrouter_api_key
// secret the caller may write (handleSecretRenew decided that), in place: the
// secret keeps its id, owner and grants, so the projects it is granted to
// spend the new key from their next dispatch. The answer names the secret and
// never holds the key; nor does a refusal, which says what is wrong with the
// paste without quoting it.
func (s *Server) replaceOpenRouterKey(w http.ResponseWriter, r *http.Request, bs *brokerSet, target secretbroker.Secret, token string) {
	key := []byte(strings.TrimSpace(token))
	defer clear(key)
	if len(key) == 0 {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput,
			"token is required: the new OpenRouter key (sk-or-v1-…), from https://openrouter.ai/settings/keys"))
		return
	}
	if err := secretbroker.ValidateOpenRouterKey(key); err != nil {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, err.Error()))
		return
	}
	updated, err := bs.secret.RenewSecret(context.WithoutCancel(r.Context()), secretbroker.RenewSecretRequest{
		Ref: target.ID, Kind: secretbroker.KindOpenRouterKey, Actor: s.auditActor(r),
		Renew: func(context.Context, secretbroker.Secret, []byte) (secretbroker.RenewedPayload, error) {
			return secretbroker.RenewedPayload{
				Payload: append([]byte(nil), key...),
				Reason:  "OpenRouter key replaced by a paste from the dashboard",
			}, nil
		},
	})
	if err != nil {
		writeBrokerError(w, err, "replace the key")
		return
	}
	s.broadcastAuditAppend(string(secretbroker.ActionRenew))
	s.broadcastSecretsUpdate("secret_renewed", updated.ID)
	jsonOK(w, openRouterKeyReplaced{ID: updated.ID, Name: updated.Name, Kind: string(updated.Kind), Replaced: true})
}
