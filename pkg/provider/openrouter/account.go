package openrouter

// account.go asks OpenRouter about an account rather than a model (Task
// 20551): the model catalog (GET /models) and a key's own status (GET /key),
// for a caller that holds the key itself — a hub asking on its owner's behalf.
//
// New is for a run: it takes the key and the base URL from the environment
// when the settings name none, and from the hub's model relay when a sandbox
// has one. A hub serving a person's dashboard must do neither — the hub's own
// OPENROUTER_API_KEY is not the person's, and the variables a hub process
// happens to export say nothing about where that person's key may go — so an
// Account is built from exactly the key and the base URL it is given, and
// reads nothing else.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/blechschmidt/cloop/pkg/provider"
)

// Bounds on what an Account reads from OpenRouter. The catalog is ~0.9 MB for
// ~470 models (2026-12); these leave room for it to grow and none for a
// server that answers without end.
const (
	// MaxCatalogBytes bounds the catalog response.
	MaxCatalogBytes = 16 << 20
	// MaxCatalogModels bounds the models kept from one catalog.
	MaxCatalogModels = 5000
	// MaxModelNameRunes bounds a model's display name.
	MaxModelNameRunes = 120
	// maxKeyBytes bounds the key endpoint's response.
	maxKeyBytes = 256 << 10
	// maxKeyWord bounds a short word the key endpoint sends, such as
	// limit_reset's "monthly" or a rate limit's interval.
	maxKeyWord = 40
	// maxContextLength is the largest context length taken as stated: ten
	// times the largest any model offers today.
	maxContextLength = 100_000_000
)

// ErrNoKey is a key status asked of an Account that holds no key.
var ErrNoKey = errors.New("openrouter: no API key to ask about")

// Account calls OpenRouter's account endpoints with one key, or none. It is
// safe for concurrent use.
type Account struct {
	p *Provider
}

// NewAccount returns an Account for the API root baseURL ("" is OpenRouter's,
// DefaultBaseURL) and key, which may be empty: the catalog is public, and a
// key status needs one. client nil is provider.NewHTTPClient(). Nothing is
// read from the environment.
func NewAccount(baseURL, key string, client *http.Client) (*Account, error) {
	if err := ValidateBaseURL(baseURL); err != nil {
		return nil, fmt.Errorf("openrouter: %w", err)
	}
	key = strings.TrimSpace(key)
	if err := validateKey(key); err != nil {
		return nil, fmt.Errorf("openrouter: %w", err)
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	if client == nil {
		client = provider.NewHTTPClient()
	}
	return &Account{p: &Provider{apiKey: key, baseURL: base, client: client}}, nil
}

// get sends one GET to path under the API root, with the key when there is
// one, and returns the response for a 200 or the error for anything else.
func (a *Account) get(ctx context.Context, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.p.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("openrouter: building the request: %w", err)
	}
	if a.p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+a.p.apiKey)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := a.p.client.Do(req)
	if err != nil {
		return nil, a.p.transportError("request failed", err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		return nil, a.p.statusError(resp)
	}
	return resp, nil
}

// Model is one model of OpenRouter's catalog, as much of it as a model picker
// and a cost estimate need.
type Model struct {
	// ID is the model's slug, what a request names: anthropic/claude-opus-5.5.
	ID string `json:"slug"`
	// Name is OpenRouter's display name for it.
	Name string `json:"name"`
	// ContextLength is its context window in tokens; 0 when not stated.
	ContextLength int `json:"context_length"`
	// Prompt and Completion are its prices in US dollars per token; nil when
	// OpenRouter states none, or a variable one (a router's -1).
	Prompt     *float64 `json:"prompt_usd_per_token"`
	Completion *float64 `json:"completion_usd_per_token"`
}

// catalogEntry is the part of one catalog row this package reads.
type catalogEntry struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	ContextLength json.RawMessage `json:"context_length"`
	Pricing       *struct {
		Prompt     json.RawMessage `json:"prompt"`
		Completion json.RawMessage `json:"completion"`
	} `json:"pricing"`
}

// Models returns OpenRouter's model catalog, in the order OpenRouter lists it,
// at most MaxCatalogModels models.
//
// Each row is read on its own and a row that cannot be read — no valid slug,
// a field of another type — is left out, so a change to the catalog's shape
// costs those rows rather than the whole list. A slug listed twice is kept
// once.
func (a *Account) Models(ctx context.Context) ([]Model, error) {
	resp, err := a.get(ctx, "/models")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := provider.ReadResponseBody(resp.Body, MaxCatalogBytes)
	if err != nil {
		return nil, a.p.transportError("reading the model catalog", err)
	}
	var body struct {
		Data  []json.RawMessage `json:"data"`
		Error *errorObject      `json:"error"`
	}
	if err := decode(raw, &body); err != nil {
		return nil, fmt.Errorf("openrouter: the model catalog is not JSON: %w", err)
	}
	if body.Error != nil {
		return nil, a.p.apiError(http.StatusBadGateway, body.Error, false)
	}
	if body.Data == nil {
		return nil, errors.New("openrouter: the model catalog has no data")
	}
	out := make([]Model, 0, min(len(body.Data), MaxCatalogModels))
	seen := make(map[string]bool, len(body.Data))
	for _, r := range body.Data {
		if len(out) == MaxCatalogModels {
			break
		}
		var e catalogEntry
		if json.Unmarshal(r, &e) != nil || ValidateModel(e.ID) != nil || seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		m := Model{ID: e.ID, Name: CleanModelName(e.Name), ContextLength: contextLength(e.ContextLength)}
		if m.Name == "" {
			m.Name = e.ID
		}
		if e.Pricing != nil {
			m.Prompt, m.Completion = price(e.Pricing.Prompt), price(e.Pricing.Completion)
		}
		out = append(out, m)
	}
	return out, nil
}

// price reads one of the catalog's prices: a decimal string ("0.000008"), or
// a number. Negative — a router's variable price is "-1" — and anything
// unreadable is no price.
func price(raw json.RawMessage) *float64 {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		if json.Unmarshal(raw, &s) != nil {
			return nil
		}
	}
	if len(s) > 32 {
		return nil
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || v < 0 || math.IsInf(v, 0) || math.IsNaN(v) {
		return nil
	}
	return &v
}

// contextLength reads a context length: a whole number of tokens up to
// maxContextLength, else 0.
func contextLength(raw json.RawMessage) int {
	var v float64
	if json.Unmarshal(raw, &v) != nil || v < 0 || v > maxContextLength || v != math.Trunc(v) {
		return 0
	}
	return int(v)
}

// CleanModelName makes a display name safe to show: valid UTF-8, no control
// or format characters (a bidi override among them), whitespace collapsed, at
// most MaxModelNameRunes long.
func CleanModelName(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > MaxModelNameRunes {
		s = strings.TrimSpace(string(r[:MaxModelNameRunes]))
	}
	return s
}

// KeyInfo is what OpenRouter says about a key: its credit limit and spend, in
// US dollars, and the limits on its request rate.
type KeyInfo struct {
	// Limit is the key's own credit limit; nil when it has none.
	Limit *float64
	// Usage is what the key has spent.
	Usage float64
	// Remaining is what is left under Limit; nil when the key has no limit.
	Remaining *float64
	// FreeTier is true for an account that has never bought credits.
	FreeTier bool

	// LimitReset is how often Limit starts again — "daily", "weekly",
	// "monthly" — and empty when it never does (Task 20551).
	LimitReset string
	// UsageDaily, UsageWeekly and UsageMonthly are what the key spent in the
	// current UTC day, week and month; nil when not stated.
	UsageDaily, UsageWeekly, UsageMonthly *float64
	// FreeModelRequests is today's count against the daily cap on requests
	// to free (:free) models; nil when not stated.
	FreeModelRequests *DailyRequests
	// RateLimit is the request rate the key states for itself; nil when it
	// states none. OpenRouter has deprecated the field and may send -1, which
	// is no rate limit stated.
	RateLimit *RateLimit
	// ExpiresAt is when the key stops working; nil when it does not.
	ExpiresAt *time.Time
}

// DailyRequests is a count against a daily request cap.
type DailyRequests struct {
	Used, Limit, Remaining int
}

// RateLimit is a request rate: Requests per Interval ("10s", "1h").
type RateLimit struct {
	Requests int
	Interval string
}

// keyBody is the part of the key endpoint's answer this package reads. The
// label field, which holds part of the key, is deliberately not one of them.
type keyBody struct {
	Data *struct {
		Limit          *float64 `json:"limit"`
		Usage          float64  `json:"usage"`
		LimitRemaining *float64 `json:"limit_remaining"`
		IsFreeTier     bool     `json:"is_free_tier"`

		LimitReset   json.RawMessage `json:"limit_reset"`
		UsageDaily   json.RawMessage `json:"usage_daily"`
		UsageWeekly  json.RawMessage `json:"usage_weekly"`
		UsageMonthly json.RawMessage `json:"usage_monthly"`
		ExpiresAt    json.RawMessage `json:"expires_at"`
		FreeDaily    json.RawMessage `json:"free_model_daily_requests"`
		RateLimit    json.RawMessage `json:"rate_limit"`
	} `json:"data"`
	Error *errorObject `json:"error"`
}

// Key asks OpenRouter about the account's key (GET <base URL>/key). It costs
// nothing and needs no model. A key OpenRouter does not accept fails with an
// error wrapping ErrUnauthorized; an Account with no key fails ErrNoKey
// without asking.
func (a *Account) Key(ctx context.Context) (*KeyInfo, error) {
	if a.p.apiKey == "" {
		return nil, ErrNoKey
	}
	return a.p.keyInfo(ctx)
}

// keyInfo asks the key endpoint about p's key and reads its answer.
func (p *Provider) keyInfo(ctx context.Context) (*KeyInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/key", nil)
	if err != nil {
		return nil, fmt.Errorf("openrouter: building the request: %w", err)
	}
	p.setHeaders(req)
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, p.transportError("request failed", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, p.statusError(resp)
	}
	raw, err := provider.ReadResponseBody(resp.Body, maxKeyBytes)
	if err != nil {
		return nil, p.transportError("reading the response", err)
	}
	var body keyBody
	if err := decode(raw, &body); err != nil {
		return nil, fmt.Errorf("openrouter: the key endpoint's answer is not JSON: %w", err)
	}
	if body.Error != nil {
		return nil, p.apiError(http.StatusBadGateway, body.Error, false)
	}
	d := body.Data
	if d == nil {
		return nil, errors.New("openrouter: the key endpoint's answer has no data")
	}
	info := &KeyInfo{
		Limit:     finiteOrNil(d.Limit),
		Usage:     finiteOr0(d.Usage),
		Remaining: finiteOrNil(d.LimitRemaining),
		FreeTier:  d.IsFreeTier,

		LimitReset:   word(d.LimitReset),
		UsageDaily:   amount(d.UsageDaily),
		UsageWeekly:  amount(d.UsageWeekly),
		UsageMonthly: amount(d.UsageMonthly),
	}
	if s := word(d.ExpiresAt); s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			info.ExpiresAt = &t
		}
	}
	var free struct {
		Used, Limit, Remaining *float64
	}
	if json.Unmarshal(d.FreeDaily, &free) == nil && count(free.Limit) > 0 {
		info.FreeModelRequests = &DailyRequests{Used: count(free.Used), Limit: count(free.Limit), Remaining: count(free.Remaining)}
	}
	var rate struct {
		Requests *float64        `json:"requests"`
		Interval json.RawMessage `json:"interval"`
	}
	if json.Unmarshal(d.RateLimit, &rate) == nil && count(rate.Requests) > 0 {
		if iv := word(rate.Interval); iv != "" {
			info.RateLimit = &RateLimit{Requests: count(rate.Requests), Interval: iv}
		}
	}
	return info, nil
}

// finiteOrNil is v when it is a finite number, else nil.
func finiteOrNil(v *float64) *float64 {
	if v == nil || math.IsInf(*v, 0) || math.IsNaN(*v) {
		return nil
	}
	return v
}

// finiteOr0 is v when it is a finite number, else 0.
func finiteOr0(v float64) float64 {
	if math.IsInf(v, 0) || math.IsNaN(v) {
		return 0
	}
	return v
}

// amount reads a dollar amount: a finite number, else nil.
func amount(raw json.RawMessage) *float64 {
	var v *float64
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	return finiteOrNil(v)
}

// count reads a count: a whole, non-negative number below a billion, else 0.
func count(v *float64) int {
	if v == nil || *v < 0 || *v >= 1e9 || *v != math.Trunc(*v) {
		return 0
	}
	return int(*v)
}

// word reads a short string — an interval, a reset period, a timestamp — of
// letters, digits and the punctuation those use; anything else is "".
func word(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxKeyWord {
		return ""
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(":.-+_ ", r)) {
			return ""
		}
	}
	return s
}
