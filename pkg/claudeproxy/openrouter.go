package claudeproxy

// openrouter.go is the relay's second dialect (Task 20550): OpenRouter's
// chat completions API, for a sandboxed run on the openrouter provider whose
// person's key stays on the hub.
//
// The engine is the one the Anthropic relay runs — the same registry, the same
// session tokens standing on the run's lease, the same order of checks and the
// one place the credential is attached — and a proxy serves one API, named by
// Options.API. What differs is the wire:
//
//   - one endpoint: POST /api/v1/chat/completions, which is all the provider
//     calls. The key endpoint (/api/v1/key) is account state the run has no
//     business reading, and the rest of the API manages the account.
//   - the models a request may be billed on are its "model" and every entry of
//     its "models" fallback list, and each must be permitted. A request naming
//     no model would be served by the account's default model, which the relay
//     cannot see, so it is refused.
//   - the key goes in Authorization: Bearer, and no Anthropic header is sent.
//   - spend is read from the response's "usage" object, the last one in a
//     stream, and includes "cost": what OpenRouter charged the key in US
//     dollars, which the relay books instead of estimating from a price table
//     that does not know OpenRouter's models.
//   - the relay's own refusals are shaped like OpenRouter's errors, so the
//     provider surfaces their message.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// API names the model API a proxy serves and a session's upstream speaks.
type API string

const (
	// APIAnthropic is the Anthropic Messages API: the zero value, which every
	// proxy and session before Task 20550 spoke.
	APIAnthropic API = ""
	// APIOpenRouter is OpenRouter's chat completions API (Task 20550).
	APIOpenRouter API = "openrouter"
)

// String names the API for messages.
func (a API) String() string {
	if a == APIOpenRouter {
		return "OpenRouter"
	}
	return "Anthropic"
}

const (
	// DefaultOpenRouterUpstream is OpenRouter's origin. The provider's base
	// URL is it plus /api/v1, which the relay receives in the request path.
	DefaultOpenRouterUpstream = "https://openrouter.ai"

	// OpenRouterChatPath is the one endpoint an OpenRouter session reaches.
	OpenRouterChatPath = "/api/v1/chat/completions"

	// OpenRouterKeyKind is Upstream.Kind for an OpenRouter key.
	OpenRouterKeyKind = "openrouter_key"

	// MaxOpenRouterFallbacks bounds the fallback list a request may name, as
	// the provider's own settings are bounded.
	MaxOpenRouterFallbacks = 10
)

// openRouterPaths is the API surface an OpenRouter session may reach.
var openRouterPaths = []apiPath{{OpenRouterChatPath, "POST"}}

// apiPath is a path pattern and the method it is reached with.
type apiPath struct {
	pattern string
	methods string
}

// forwardedOpenRouterHeaders are the headers copied from the client to
// OpenRouter: the body's type, what it accepts, and the attribution headers
// the provider sends.
var forwardedOpenRouterHeaders = []string{
	"Content-Type",
	"Accept",
	"HTTP-Referer",
	"X-Title",
	"X-OpenRouter-Title",
}

// ChatRequest is the handful of fields the policy reads out of a chat
// completions request. Everything else is passed through untouched.
type ChatRequest struct {
	Model string `json:"model"`
	// Models are the fallbacks OpenRouter tries after Model.
	Models              []string `json:"models,omitempty"`
	MaxCompletionTokens *int     `json:"max_completion_tokens,omitempty"`
	MaxTokens           *int     `json:"max_tokens,omitempty"`
	Stream              bool     `json:"stream,omitempty"`
}

// chatFields are the fields DecideChat reads, by their exact names.
var chatFields = []string{"model", "models", "max_completion_tokens", "max_tokens", "stream", "reasoning", "preset"}

// DecideChat applies the policy to an OpenRouter chat completions request and
// returns the body to forward. It differs from the request only in its output
// limits: one over the policy's cap is lowered to it, as DecideMessages does,
// and a request naming none is given the cap when the hub's configuration sets
// one (MaxOutputTokens) — OpenRouter, unlike the Messages API, takes a request
// without one, and would answer it with as much as the model gives. A
// reasoning budget is kept below a limit the relay lowered.
func (p Policy) DecideChat(body []byte) ([]byte, ChatRequest, *Denial) {
	var req ChatRequest
	malformed := func(msg string) ([]byte, ChatRequest, *Denial) {
		return nil, req, &Denial{Reason: DenyBodyMalformed, Status: http.StatusBadRequest, Message: msg}
	}
	fields, err := policyFields(body, chatFields...)
	if err != nil {
		return malformed(err.Error())
	}
	for _, f := range []struct {
		name string
		v    any
	}{
		{"model", &req.Model}, {"models", &req.Models}, {"max_completion_tokens", &req.MaxCompletionTokens},
		{"max_tokens", &req.MaxTokens}, {"stream", &req.Stream},
	} {
		if err := fieldInto(fields, f.name, f.v); err != nil {
			return malformed(err.Error())
		}
	}
	if _, ok := fields["preset"]; ok {
		// A preset is configured on the account, and may name a model of its
		// own: what it bills is the account's to say, not the request's.
		return nil, req, &Denial{Reason: DenyModelNotAllowed, Status: http.StatusForbidden,
			Message: "the request names a preset, which the relay does not relay: name the model itself"}
	}
	if strings.TrimSpace(req.Model) == "" {
		// OpenRouter would answer with the account's default model, which
		// nothing here can see, let alone permit.
		return malformed("request body names no model; the relay permits only the models it can see")
	}
	if len(req.Models) > MaxOpenRouterFallbacks {
		return malformed(fmt.Sprintf("request names %d fallback models, at most %d", len(req.Models), MaxOpenRouterFallbacks))
	}
	for _, m := range append([]string{req.Model}, req.Models...) {
		if !p.AllowsModel(m) {
			return nil, req, &Denial{Reason: DenyModelNotAllowed, Status: http.StatusForbidden,
				Message: fmt.Sprintf("model %q is not permitted for this run", m)}
		}
	}

	// The reasoning budget, read as strictly as the rest: its tokens are
	// output, billed as such.
	var reasoningBudget *int
	if raw, ok := fields["reasoning"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		rf, err := policyFields(raw, "max_tokens")
		if err != nil {
			return malformed("reasoning: " + err.Error())
		}
		if err := fieldInto(rf, "max_tokens", &reasoningBudget); err != nil {
			return malformed("reasoning: " + err.Error())
		}
	}

	cap := p.OutputCap()
	over := func(v *int) bool { return v != nil && *v > cap }
	insert := req.MaxCompletionTokens == nil && req.MaxTokens == nil && p.MaxOutputTokens > 0
	completion, clampLegacy := over(req.MaxCompletionTokens) || insert, over(req.MaxTokens)
	v := cap
	if completion {
		req.MaxCompletionTokens = &v
	}
	if clampLegacy {
		req.MaxTokens = &v
	}
	// The output limit the call is held to: the lowest it names after the
	// clamp, or the cap when it names none.
	limit := cap
	for _, l := range []*int{req.MaxCompletionTokens, req.MaxTokens} {
		if l != nil && *l < limit {
			limit = *l
		}
	}
	reasoningOver := reasoningBudget != nil && *reasoningBudget >= limit
	if !completion && !clampLegacy && !reasoningOver {
		return body, req, nil
	}
	clamped, err := clampChat(body, cap, completion, clampLegacy, limit)
	if err != nil {
		return malformed("request body could not be rewritten")
	}
	return clamped, req, nil
}

// clampChat sets the output limits named to cap — max_completion_tokens,
// written when the request named none, and max_tokens, its older name — and
// keeps a reasoning budget below the output limit the call is held to, which
// providers refuse otherwise.
func clampChat(body []byte, cap int, completion, legacy bool, limit int) ([]byte, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(cap)
	if err != nil {
		return nil, err
	}
	if completion {
		m["max_completion_tokens"] = raw
	}
	if legacy {
		m["max_tokens"] = raw
	}
	if r, ok := m["reasoning"]; ok {
		reasoning, err := clampReasoningBudget(r, limit)
		if err != nil {
			return nil, err
		}
		m["reasoning"] = reasoning
	}
	return json.Marshal(m)
}

// clampReasoningBudget keeps a reasoning object's max_tokens below cap, or
// drops it — leaving any effort the object names — where the smallest budget
// a provider takes does not fit below cap. Anything else is left as it is.
func clampReasoningBudget(raw json.RawMessage, cap int) (json.RawMessage, error) {
	fields, err := policyFields(raw, "max_tokens")
	if err != nil {
		// DecideChat read it strictly already; a null is left alone.
		return raw, nil //nolint:nilerr // refused before it gets here
	}
	var budget int
	if fieldInto(fields, "max_tokens", &budget) != nil || budget < cap {
		return raw, nil
	}
	var r map[string]json.RawMessage
	if err := json.Unmarshal(raw, &r); err != nil {
		return raw, nil //nolint:nilerr // read above; unreachable
	}
	if cap-1 < minThinkingBudget {
		delete(r, "max_tokens")
	} else {
		b, err := json.Marshal(cap - 1)
		if err != nil {
			return nil, err
		}
		r["max_tokens"] = b
	}
	return json.Marshal(r)
}

// allowsPathFor is AllowsPath for the API a proxy serves.
func allowsPathFor(api API, method, p string) *Denial {
	if api != APIOpenRouter {
		return AllowsPath(method, p)
	}
	return allowsPathIn(openRouterPaths, method, p)
}

// allowsPathIn checks method and path against an allowlist; see AllowsPath.
func allowsPathIn(allowed []apiPath, method, p string) *Denial {
	clean := path.Clean("/" + strings.TrimPrefix(p, "/"))
	known := false
	for _, a := range allowed {
		ok, err := path.Match(a.pattern, clean)
		if err != nil || !ok {
			continue
		}
		known = true
		if a.methods == method {
			return nil
		}
	}
	if known {
		return &Denial{Reason: DenyMethodNotAllowd, Status: http.StatusMethodNotAllowed,
			Message: fmt.Sprintf("%s is not permitted on %s", method, clean)}
	}
	return &Denial{Reason: DenyPathNotAllowed, Status: http.StatusNotFound,
		Message: fmt.Sprintf("%s is not part of the API surface this session may reach", clean)}
}

// writeOpenRouterError answers in OpenRouter's error shape, which the
// openrouter provider reads its message out of.
func writeOpenRouterError(w http.ResponseWriter, status int, message string) {
	if w == nil {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":     status,
			"message":  "the cloop hub's model relay: " + message,
			"metadata": map[string]any{"relay": "cloop"},
		},
	})
}

// ---------------------------------------------------------------------------
// Usage metering
// ---------------------------------------------------------------------------

// openRouterUsage is OpenRouter's usage object: the OpenAI token counts, and
// the cost of the call in US dollars.
type openRouterUsage struct {
	PromptTokens        int64 `json:"prompt_tokens"`
	CompletionTokens    int64 `json:"completion_tokens"`
	PromptTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	Cost        json.RawMessage `json:"cost"`
	IsBYOK      bool            `json:"is_byok"`
	CostDetails *struct {
		UpstreamInferenceCost json.RawMessage `json:"upstream_inference_cost"`
	} `json:"cost_details"`
}

// openRouterChunk is a response, or one chunk of a streamed one.
type openRouterChunk struct {
	ID    string           `json:"id"`
	Model string           `json:"model"`
	Usage *openRouterUsage `json:"usage"`
}

// dollars reads a cost: a number, or a number written as a string. Anything
// else — null, negative, infinite — is no amount, which is not a zero.
func dollars(raw json.RawMessage) (float64, bool) {
	s := strings.TrimSpace(string(raw))
	if unquoted, err := strconv.Unquote(s); err == nil {
		s = strings.TrimSpace(unquoted)
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 || math.IsInf(v, 0) || math.IsNaN(v) {
		return 0, false
	}
	return v, true
}

// apply records u in t: the cached part of the prompt as a cache read, the
// rest as input, and the cost as the provider would report it — the key's
// charge, plus what a key the account brought itself was charged upstream.
func (u *openRouterUsage) apply(t *usageTotals) {
	if u == nil {
		return
	}
	cached := int64(0)
	if d := u.PromptTokensDetails; d != nil && d.CachedTokens > 0 && d.CachedTokens <= u.PromptTokens {
		cached = d.CachedTokens
	}
	t.input = nonNegative(u.PromptTokens - cached)
	t.cacheRead = cached
	t.output = nonNegative(u.CompletionTokens)
	t.costUSD, t.costReported = 0, false
	usd, ok := dollars(u.Cost)
	if !ok {
		return
	}
	if u.IsBYOK && u.CostDetails != nil {
		if up, ok := dollars(u.CostDetails.UpstreamInferenceCost); ok {
			usd += up
		}
	}
	t.costUSD, t.costReported = usd, true
}

// openRouterEdgeBytes is how much of the head and of the tail of an answer
// too large to keep whole is kept, for its id and model and for its usage.
const openRouterEdgeBytes = 64 << 10

// observeOpenRouter is the meter's reader for an OpenRouter response. One
// that is not streamed is kept whole up to maxMeteredResponseBytes; past that
// its head and its tail are kept, which is where its id and its usage are.
func (m *usageMeter) observeOpenRouter(chunk []byte) {
	if m.sse {
		m.splitLines(chunk, m.scanOpenRouterLine)
		return
	}
	if !m.big {
		if len(m.buf)+len(chunk) <= maxMeteredResponseBytes {
			m.buf = append(m.buf, chunk...)
			return
		}
		m.big = true
		all := append(m.buf, chunk...)
		m.head = append([]byte(nil), all[:min(len(all), openRouterEdgeBytes)]...)
		m.tail = append([]byte(nil), all[max(0, len(all)-openRouterEdgeBytes):]...)
		m.buf = nil
		return
	}
	m.tail = append(m.tail, chunk...)
	if len(m.tail) > 2*openRouterEdgeBytes {
		m.tail = append([]byte(nil), m.tail[len(m.tail)-openRouterEdgeBytes:]...)
	}
}

// scanOpenRouterLine reads one server-sent-event line of a streamed chat
// completion: the generation's id and model from the first chunk that names
// them, and the usage from the last chunk that carries one. A comment
// (": OPENROUTER PROCESSING") and the [DONE] marker carry neither.
func (m *usageMeter) scanOpenRouterLine(line []byte) {
	data, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:"))
	if !ok {
		return
	}
	data = bytes.TrimSpace(data)
	needID := m.totals.generation == "" || m.totals.model == ""
	hasUsage := bytes.Contains(data, []byte(`"usage"`))
	if !needID && !hasUsage {
		return
	}
	var c openRouterChunk
	if json.Unmarshal(data, &c) != nil {
		return
	}
	if m.totals.generation == "" && validGenerationID(c.ID) {
		m.totals.generation = c.ID
	}
	if m.totals.model == "" && c.Model != "" {
		m.totals.model = c.Model
	}
	c.Usage.apply(&m.totals)
}

// openRouterResult reads a whole (not streamed) response, or the head and
// tail kept of one too large to keep.
func (m *usageMeter) openRouterResult() {
	if m.big {
		m.openRouterEdges()
		return
	}
	var c openRouterChunk
	if json.Unmarshal(m.buf, &c) != nil {
		return
	}
	if validGenerationID(c.ID) {
		m.totals.generation = c.ID
	}
	m.totals.model = c.Model
	c.Usage.apply(&m.totals)
}

// Field patterns for an answer's head: its first "id" and "model" strings.
var (
	headIDRe    = regexp.MustCompile(`"id"\s*:\s*"([^"\\]{1,256})"`)
	headModelRe = regexp.MustCompile(`"model"\s*:\s*"([^"\\]{1,256})"`)
)

// openRouterEdges reads an answer too large to keep from its edges: the id
// and model from its head, where OpenRouter writes them first, and the usage
// object from its tail, where it is written last.
func (m *usageMeter) openRouterEdges() {
	if g := headIDRe.FindSubmatch(m.head); g != nil && validGenerationID(string(g[1])) {
		m.totals.generation = string(g[1])
	}
	if g := headModelRe.FindSubmatch(m.head); g != nil {
		m.totals.model = string(g[1])
	}
	i := bytes.LastIndex(m.tail, []byte(`"usage"`))
	if i < 0 {
		return
	}
	rest := bytes.TrimLeft(m.tail[i+len(`"usage"`):], " \t\r\n")
	if len(rest) == 0 || rest[0] != ':' {
		return
	}
	var u openRouterUsage
	if json.NewDecoder(bytes.NewReader(rest[1:])).Decode(&u) == nil {
		u.apply(&m.totals)
	}
}

// defaultRecoverDelays are the waits before each time a generation's cost is
// asked of OpenRouter. Its stats appear once the generation is over, which is
// seconds after a stream OpenRouter could stop, and as long as the model takes
// to finish for one it could not — some of its providers carry on after the
// client has gone. About eleven minutes in all.
var defaultRecoverDelays = []time.Duration{
	time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second, 30 * time.Second,
	time.Minute, 2 * time.Minute, 3 * time.Minute, 4 * time.Minute,
}

// MaxCostLookups bounds how many of one session's answers may await their
// cost at once before the session is relayed nothing more (DenyCostPending).
const MaxCostLookups = 4

// generationData is what GET /api/v1/generation says about one generation:
// what it cost and the tokens it counted. total_cost is OpenRouter's charge to
// the key; for a key the account brought itself (is_byok) the provider's own
// charge is upstream_inference_cost, which the provider adds as well.
type generationData struct {
	Model                 string          `json:"model"`
	TotalCost             json.RawMessage `json:"total_cost"`
	IsBYOK                bool            `json:"is_byok"`
	UpstreamInferenceCost json.RawMessage `json:"upstream_inference_cost"`
	TokensPrompt          *int64          `json:"tokens_prompt"`
	TokensCompletion      *int64          `json:"tokens_completion"`
}

// generationStats is the endpoint's answer, {"data": {...}}.
type generationStats struct {
	Data *generationData `json:"data"`
}

// recoverOpenRouterSpend asks OpenRouter what a relayed generation cost, for
// an answer that ended before its usage did, and books it through OnSpend as
// the answer's own spend: under the generation's id, once. It gives up — and
// says so through OnUnmetered — when OpenRouter does not know the generation
// after the last wait, or refuses the key.
func (p *Proxy) recoverOpenRouterSpend(sess *Session, up Upstream, spent Spend) {
	defer sess.costLookups.Add(-1)
	counted := spent
	delays := p.recoverDelays
	if delays == nil {
		delays = defaultRecoverDelays
	}
	var total time.Duration
	for _, d := range delays {
		total += d
	}
	ctx, cancel := context.WithTimeout(context.Background(), total+30*time.Second)
	defer cancel()
	why := "OpenRouter never reported it"
	for _, d := range delays {
		select {
		case <-ctx.Done():
			p.unmetered(sess, spent.RequestID, why)
			return
		case <-time.After(d):
		}
		stats, again, err := p.generationStats(ctx, up, spent.RequestID)
		if err == nil {
			usd, ok := dollars(stats.TotalCost)
			if !ok {
				why = "OpenRouter's stats for it name no cost"
				break
			}
			if stats.IsBYOK {
				if upUSD, ok := dollars(stats.UpstreamInferenceCost); ok {
					usd += upUSD
				}
			}
			spent.CostUSD, spent.CostReported = usd, true
			if stats.TokensPrompt != nil {
				// OpenRouter's prompt count includes a cached part the
				// answer may have reported as read from the cache.
				spent.Input = nonNegative(*stats.TokensPrompt - counted.CacheRead)
			}
			if stats.TokensCompletion != nil {
				spent.Output = nonNegative(*stats.TokensCompletion)
			}
			if stats.Model != "" {
				spent.Model = stats.Model
			}
			// Only what the answer had not reported is added to the
			// session's counters, which counted that already.
			sess.inTok.Add(nonNegative(spent.Input - counted.Input))
			sess.outTok.Add(nonNegative(spent.Output - counted.Output))
			p.onSpend(sess, spent)
			return
		}
		why = err.Error()
		if !again {
			break
		}
	}
	p.unmetered(sess, spent.RequestID, why)
}

// unmetered tells OnUnmetered of an answer whose cost could not be read.
func (p *Proxy) unmetered(sess *Session, requestID, why string) {
	if p.onUnmetered != nil {
		p.onUnmetered(sess, requestID, why)
	}
}

// generationStats asks OpenRouter for one generation's stats with the
// session's key, and reports whether a failure is worth asking again: a
// generation not known yet, a rate limit or a failing upstream are; a refused
// key is not.
func (p *Proxy) generationStats(ctx context.Context, up Upstream, id string) (*generationData, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		up.Base()+"/api/v1/generation?id="+url.QueryEscape(id), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", p.userAgent)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(up.AuthToken))
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("asking OpenRouter for it failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body, read-only
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode >= 500:
		return nil, true, fmt.Errorf("OpenRouter answered HTTP %d when asked for it", resp.StatusCode)
	default:
		return nil, false, fmt.Errorf("OpenRouter refused to say (HTTP %d)", resp.StatusCode)
	}
	var stats generationStats
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&stats); err != nil || stats.Data == nil {
		return nil, true, errors.New("OpenRouter's stats for it could not be read")
	}
	return stats.Data, false, nil
}

// validGenerationID reports whether id can name a response in a ledger.
func validGenerationID(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	for _, r := range id {
		if r <= 0x20 || r >= 0x7f {
			return false
		}
	}
	return true
}
