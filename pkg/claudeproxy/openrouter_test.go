package claudeproxy

// openrouter_test.go: the relay's OpenRouter dialect (Task 20550) — the key
// goes upstream as a bearer and nowhere else, every model a request may be
// billed on is checked, spend is read from OpenRouter's own usage object
// (cost included), and a token is never relayed to the other API.

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
)

// fakeOpenRouter records what reached it and answers like OpenRouter.
type fakeOpenRouter struct {
	srv *httptest.Server

	mu       sync.Mutex
	requests []recordedOR

	// stream, when set, is the SSE body answered to a streamed request.
	stream string
	// answer, when set, answers a chat completion instead of the default.
	answer func(w http.ResponseWriter, r *http.Request)
	// generation answers GET /api/v1/generation: its call number (1 for
	// the first) and the id asked about.
	generation func(w http.ResponseWriter, n int, id string)
	genCalls   int
	genAuths   []string
}

type recordedOR struct {
	Method, Path, Query string
	Header              http.Header
	Body                map[string]any
}

func newFakeOpenRouter(t *testing.T) *fakeOpenRouter {
	t.Helper()
	f := &fakeOpenRouter{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/generation" {
			f.mu.Lock()
			f.genCalls++
			n, gen := f.genCalls, f.generation
			f.genAuths = append(f.genAuths, r.Header.Get("Authorization"))
			f.mu.Unlock()
			if gen == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			gen(w, n, r.URL.Query().Get("id"))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		f.mu.Lock()
		f.requests = append(f.requests, recordedOR{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery,
			Header: r.Header.Clone(), Body: body})
		stream, answer := f.stream, f.answer
		f.mu.Unlock()
		if answer != nil {
			answer(w, r)
			return
		}
		if s, _ := body["stream"].(bool); s {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, stream)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// OpenRouter pads a 200 with whitespace while the model works.
		_, _ = io.WriteString(w, "\n\n"+`{"id":"gen-1700-abc","model":"anthropic/claude-opus-5.5",`+
			`"choices":[{"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}],`+
			`"usage":{"prompt_tokens":1200,"completion_tokens":300,"total_tokens":1500,`+
			`"prompt_tokens_details":{"cached_tokens":200},"cost":0.0375}}`)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOpenRouter) seen() []recordedOR {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedOR(nil), f.requests...)
}

// orHarness is an OpenRouter relay in front of the fake.
type orHarness struct {
	t     *testing.T
	up    *fakeOpenRouter
	reg   *Registry
	proxy *Proxy
	front *httptest.Server

	mu         sync.Mutex
	spends     []Spend
	admits     int
	admit      func(*Session, string) *Denial
	unmetered  []string
	maxOutputs int
}

func newORHarness(t *testing.T, maxOutput ...int) *orHarness {
	t.Helper()
	h := &orHarness{t: t, up: newFakeOpenRouter(t), maxOutputs: 8000}
	if len(maxOutput) > 0 {
		h.maxOutputs = maxOutput[0]
	}
	h.reg = NewRegistryWithPrefix("", runPrefix)
	px, err := New(h.reg, Options{
		API:              APIOpenRouter,
		PathPrefix:       "/_openrouter",
		Transport:        h.up.srv.Client().Transport,
		SessionUpstreams: true,
		ExplainClosed:    true,
		UserAgent:        "cloop-model-relay/1",
		RecoverDelays:    []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond},
		OnUnmetered: func(_ *Session, id, why string) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.unmetered = append(h.unmetered, id+": "+why)
		},
		Admit: func(s *Session, model string) *Denial {
			h.mu.Lock()
			h.admits++
			a := h.admit
			h.mu.Unlock()
			if a != nil {
				return a(s, model)
			}
			return nil
		},
		OnSpend: func(s *Session, sp Spend) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.spends = append(h.spends, sp)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.proxy = px
	h.front = httptest.NewServer(px)
	t.Cleanup(h.front.Close)
	return h
}

func (h *orHarness) key(seed uint64) string {
	return redacttest.OpenRouterKey(rand.New(rand.NewPCG(20550, seed)))
}

func (h *orHarness) mint(key string, models ...string) *Minted {
	h.t.Helper()
	if len(models) == 0 {
		models = []string{"anthropic/*", "openai/gpt-5*"}
	}
	m, err := h.reg.Mint(MintRequest{
		Policy:  Policy{Models: models, MaxOutputTokens: h.maxOutputs},
		Project: "/srv/app", RunID: "run-1", LeaseID: "lease-1", GrantID: "grant-1",
		ExecutorID: "exec-1", Payer: "alice@example.com", TTL: 15 * time.Minute,
		Upstream: &Upstream{API: APIOpenRouter, AuthToken: key, BaseURL: h.up.srv.URL},
	})
	if err != nil {
		h.t.Fatalf("Mint: %v", err)
	}
	return m
}

func (h *orHarness) post(token, path, body string, hdr ...string) (*http.Response, string) {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.front.URL+"/_openrouter"+path, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

// waitSpent returns the spends reported once there are n of them, or after
// two seconds: OnSpend runs after the body has been relayed, on the
// request's goroutine, so the client can hold the answer before it has run.
func (h *orHarness) waitSpent(n int) []Spend {
	deadline := time.Now().Add(2 * time.Second)
	for {
		h.mu.Lock()
		out := append([]Spend(nil), h.spends...)
		h.mu.Unlock()
		if len(out) >= n || time.Now().After(deadline) {
			return out
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestOpenRouterRelayInjectsTheKeyAndMetersReportedCost: the session's key —
// and only it — reaches OpenRouter, as a bearer, with the attribution headers
// and none of the Anthropic API's; the spend is OpenRouter's own count and
// cost, keyed on the generation id.
func TestOpenRouterRelayInjectsTheKeyAndMetersReportedCost(t *testing.T) {
	h := newORHarness(t)
	key := h.key(1)
	m := h.mint(key)

	resp, body := h.post(m.Token, OpenRouterChatPath,
		`{"model":"anthropic/claude-opus-5.5","models":["openai/gpt-5"],"messages":[{"role":"user","content":"hi"}]}`,
		"HTTP-Referer", "https://example.com", "X-Title", "cloop", "Anthropic-Version", "2023-06-01",
		"Cookie", "a=b")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"hello"`) {
		t.Fatalf("relayed call answered %d: %s", resp.StatusCode, body)
	}
	seen := h.up.seen()
	if len(seen) != 1 {
		t.Fatalf("upstream saw %d requests", len(seen))
	}
	got := seen[0]
	if got.Path != OpenRouterChatPath || got.Method != http.MethodPost {
		t.Errorf("upstream got %s %s", got.Method, got.Path)
	}
	if a := got.Header.Get("Authorization"); a != "Bearer "+key {
		t.Errorf("Authorization upstream = %q, want the session's key", a)
	}
	for _, h := range []string{"X-Api-Key", "Anthropic-Version", "Anthropic-Beta", "Cookie"} {
		if v := got.Header.Get(h); v != "" {
			t.Errorf("%s reached OpenRouter: %q", h, v)
		}
	}
	if got.Header.Get("Http-Referer") != "https://example.com" || got.Header.Get("X-Title") != "cloop" {
		t.Errorf("attribution headers were not forwarded: %v", got.Header)
	}
	if strings.Contains(strings.Join(got.Header.Values("Authorization"), " "), m.Token) {
		t.Error("the session token reached OpenRouter")
	}

	sp := h.waitSpent(1)
	if len(sp) != 1 {
		t.Fatalf("spend reported %d times", len(sp))
	}
	s := sp[0]
	if s.Model != "anthropic/claude-opus-5.5" || s.Input != 1000 || s.CacheRead != 200 || s.Output != 300 {
		t.Errorf("spend = %+v", s)
	}
	if !s.CostReported || s.CostUSD != 0.0375 {
		t.Errorf("cost = %v reported=%v, want OpenRouter's 0.0375", s.CostUSD, s.CostReported)
	}
	if s.RequestID != "gen-1700-abc" {
		t.Errorf("request id = %q, want the generation id", s.RequestID)
	}
	if u := m.Session.Usage(); u.InputTokens != 1000 || u.OutputTokens != 300 || u.CacheRead != 200 {
		t.Errorf("session counters = %+v", u)
	}
	h.mu.Lock()
	admits := h.admits
	h.mu.Unlock()
	if admits != 1 {
		t.Errorf("admit asked %d times, want once", admits)
	}
}

// TestOpenRouterRelayMetersAStream: the usage of a streamed call is read from
// the last chunk, a cost written as a string included, and the stream reaches
// the client whole, comments and all.
func TestOpenRouterRelayMetersAStream(t *testing.T) {
	h := newORHarness(t)
	h.up.stream = ": OPENROUTER PROCESSING\n\n" +
		`data: {"id":"gen-stream-1","model":"openai/gpt-5","choices":[{"delta":{"role":"assistant","content":""}}]}` + "\n\n" +
		`data: {"id":"gen-stream-1","model":"openai/gpt-5","choices":[{"delta":{"content":"hel"}}]}` + "\n\n" +
		`data: {"id":"gen-stream-1","model":"openai/gpt-5","choices":[{"delta":{"content":"lo"},"finish_reason":"stop"}]}` + "\n\n" +
		`data: {"id":"gen-stream-1","model":"openai/gpt-5","choices":[],"usage":{"prompt_tokens":50,"completion_tokens":7,` +
		`"cost":"0.00042","is_byok":true,"cost_details":{"upstream_inference_cost":0.001}}}` + "\n\n" +
		"data: [DONE]\n\n"
	m := h.mint(h.key(2))
	resp, body := h.post(m.Token, OpenRouterChatPath,
		`{"model":"openai/gpt-5","stream":true,"messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusOK || body != h.up.stream {
		t.Fatalf("stream relayed as %d:\n%s", resp.StatusCode, body)
	}
	sp := h.waitSpent(1)
	if len(sp) != 1 {
		t.Fatalf("spend reported %d times", len(sp))
	}
	if s := sp[0]; s.Input != 50 || s.Output != 7 || !s.CostReported || s.CostUSD < 0.00141 || s.CostUSD > 0.00143 ||
		s.RequestID != "gen-stream-1" || s.Model != "openai/gpt-5" {
		t.Errorf("stream spend = %+v (BYOK: the key's charge plus the upstream's)", s)
	}
}

// TestOpenRouterRelayChecksEveryModelABillCanLandOn: the primary and every
// fallback must be permitted; a request naming no model, a path beyond chat
// completions or a wrong method is refused before OpenRouter hears of it; an
// output limit over the policy's is clamped.
func TestOpenRouterRelayChecksEveryModelABillCanLandOn(t *testing.T) {
	h := newORHarness(t)
	m := h.mint(h.key(3))
	for _, c := range []struct {
		name, path, body string
		status           int
		want             string
	}{
		{"model not permitted", OpenRouterChatPath, `{"model":"openai/o3-pro","messages":[]}`, 403, "openai/o3-pro"},
		{"fallback not permitted", OpenRouterChatPath,
			`{"model":"anthropic/claude-opus-5.5","models":["x-ai/grok-9"],"messages":[]}`, 403, "x-ai/grok-9"},
		{"no model", OpenRouterChatPath, `{"messages":[]}`, 400, "names no model"},
		{"model of the wrong type", OpenRouterChatPath, `{"model":{"id":"anthropic/x"}}`, 400, "is not what the API takes there"},
		{"the model spelled twice", OpenRouterChatPath,
			`{"model":"openai/o3-pro","MODEL":"anthropic/claude-opus-5.5","messages":[]}`, 400, `names "model" as "MODEL"`},
		{"the model named twice", OpenRouterChatPath,
			`{"model":"openai/o3-pro","model":"anthropic/claude-opus-5.5","messages":[]}`, 400, `names "model" twice`},
		{"a fallback list spelled another way", OpenRouterChatPath,
			`{"model":"anthropic/a","Models":["x-ai/grok-9"],"messages":[]}`, 400, `names "models" as "Models"`},
		{"a preset", OpenRouterChatPath, `{"model":"anthropic/a","preset":"house","messages":[]}`, 403, "preset"},
		{"two bodies", OpenRouterChatPath, `{"model":"anthropic/a"} {"model":"openai/o3-pro"}`, 400, "not one JSON object"},
		{"too many fallbacks", OpenRouterChatPath, `{"model":"anthropic/a","models":["anthropic/1","anthropic/2",` +
			`"anthropic/3","anthropic/4","anthropic/5","anthropic/6","anthropic/7","anthropic/8","anthropic/9",` +
			`"anthropic/10","anthropic/11"]}`, 400, "fallback models"},
		{"the key endpoint", "/api/v1/key", `{}`, 404, "not part of the API surface"},
		{"an Anthropic path", "/v1/messages", `{"model":"anthropic/a"}`, 404, "not part of the API surface"},
		{"a traversal", "/api/v1/chat/completions/../../v1/credits", `{}`, 404, "not part of the API surface"},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := len(h.up.seen())
			resp, body := h.post(m.Token, c.path, c.body)
			var shaped struct {
				Error struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if json.Unmarshal([]byte(body), &shaped) != nil || shaped.Error.Code != c.status ||
				!strings.Contains(shaped.Error.Message, "model relay") {
				t.Errorf("refusal is not shaped like OpenRouter's errors: %s", body)
			}
			if resp.StatusCode != c.status || !strings.Contains(shaped.Error.Message, c.want) {
				t.Fatalf("answered %d %s; want %d naming %q", resp.StatusCode, body, c.status, c.want)
			}
			if len(h.up.seen()) != before {
				t.Error("a refused request reached OpenRouter")
			}
		})
	}

	resp, body := h.post(m.Token, OpenRouterChatPath,
		`{"model":"anthropic/claude-opus-5.5","max_completion_tokens":64000,"max_tokens":100,"messages":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clamped call answered %d: %s", resp.StatusCode, body)
	}
	seen := h.up.seen()
	last := seen[len(seen)-1].Body
	if v, _ := last["max_completion_tokens"].(float64); v != 8000 {
		t.Errorf("max_completion_tokens upstream = %v, want the policy's 8000", last["max_completion_tokens"])
	}
	if v, _ := last["max_tokens"].(float64); v != 100 {
		t.Errorf("max_tokens under the cap was changed to %v", last["max_tokens"])
	}

	req, _ := http.NewRequest(http.MethodGet, h.front.URL+"/_openrouter"+OpenRouterChatPath, nil)
	req.Header.Set("Authorization", "Bearer "+m.Token)
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET on chat completions answered %d", resp2.StatusCode)
	}
}

// TestRelayNeverSendsACredentialToTheOtherAPI: an OpenRouter session's token
// at the Anthropic relay, and a Claude session's at OpenRouter's, are refused
// before either credential leaves the hub.
func TestRelayNeverSendsACredentialToTheOtherAPI(t *testing.T) {
	or := newORHarness(t)
	an := newRunHarness(t)

	// One registry behind both mounts, as the hub runs them.
	anOnShared, err := New(or.reg, Options{
		PathPrefix: "/_anthropic", Transport: an.up.srv.Client().Transport, SessionUpstreams: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(anOnShared)
	t.Cleanup(front.Close)

	orSession := or.mint(or.key(4))
	req, _ := http.NewRequest(http.MethodPost, front.URL+"/_anthropic/v1/messages",
		strings.NewReader(`{"model":"claude-opus-5-5","max_tokens":10,"messages":[]}`))
	req.Header.Set("Authorization", "Bearer "+orSession.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), "OpenRouter API") {
		t.Fatalf("an OpenRouter session at the Anthropic relay answered %d: %s", resp.StatusCode, raw)
	}
	if n := an.up.count(); n != 0 {
		t.Fatalf("the Anthropic upstream was called %d times with an OpenRouter session", n)
	}

	claude, err := or.reg.Mint(MintRequest{
		Policy: Policy{Models: []string{"*/*", "claude-*"}}, LeaseID: "lease-2", GrantID: "grant-2",
		Payer: "alice@example.com", TTL: 10 * time.Minute,
		Upstream: &Upstream{AuthToken: runOAuthToken, OAuth: true, BaseURL: an.up.srv.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp2, body := or.post(claude.Token, OpenRouterChatPath, `{"model":"anthropic/claude-opus-5.5","messages":[]}`)
	if resp2.StatusCode != http.StatusForbidden || !strings.Contains(body, "Anthropic API") {
		t.Fatalf("a Claude session at the OpenRouter relay answered %d: %s", resp2.StatusCode, body)
	}
	for _, r := range or.up.seen() {
		if strings.Contains(r.Header.Get("Authorization"), runOAuthToken) {
			t.Fatal("the Claude token reached OpenRouter")
		}
	}
	if len(or.up.seen()) != 0 {
		t.Fatal("OpenRouter was called with a Claude session")
	}
}

// TestOpenRouterSessionEndRefusesItsNextCall: a session closed with its run
// answers the holder of its token with a 403 naming why, in OpenRouter's
// shape, and OpenRouter is not called.
func TestOpenRouterSessionEndRefusesItsNextCall(t *testing.T) {
	h := newORHarness(t)
	m := h.mint(h.key(5))
	if resp, _ := h.post(m.Token, OpenRouterChatPath, `{"model":"anthropic/x","messages":[]}`); resp.StatusCode != 200 {
		t.Fatalf("first call answered %d", resp.StatusCode)
	}
	if n := h.reg.CloseForLease("lease-1", "the run ended"); n != 1 {
		t.Fatalf("closed %d sessions", n)
	}
	resp, body := h.post(m.Token, OpenRouterChatPath, `{"model":"anthropic/x","messages":[]}`)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "the run ended") ||
		!strings.Contains(body, `"code":403`) {
		t.Fatalf("after the run ended the relay answered %d: %s", resp.StatusCode, body)
	}
	if n := len(h.up.seen()); n != 1 {
		t.Fatalf("OpenRouter saw %d calls; the second must not have reached it", n)
	}

	// A token that is no session at all gets a 401 in the same shape.
	resp, body = h.post("cloop_relay_nope.nope", OpenRouterChatPath, `{"model":"anthropic/x"}`)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, `"code":401`) {
		t.Fatalf("an unknown token answered %d: %s", resp.StatusCode, body)
	}
}

// TestOpenRouterBudgetRefusalReachesTheProvider: a payer over budget is refused
// before the call is counted or relayed.
func TestOpenRouterBudgetRefusalReachesTheProvider(t *testing.T) {
	h := newORHarness(t)
	h.admit = func(*Session, string) *Denial {
		return &Denial{Reason: DenyBudget, Status: http.StatusForbidden, Message: "the daily spend budget is spent"}
	}
	m := h.mint(h.key(6))
	resp, body := h.post(m.Token, OpenRouterChatPath, `{"model":"anthropic/x","messages":[]}`)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "daily spend budget") {
		t.Fatalf("over budget answered %d: %s", resp.StatusCode, body)
	}
	if len(h.up.seen()) != 0 || m.Session.Usage().Requests != 0 {
		t.Fatal("a call refused for its budget was relayed or counted")
	}
}

// TestOpenRouterUpstreamValidation: an OpenRouter upstream is a bearer key,
// over https or to a loopback address, with no path.
func TestOpenRouterUpstreamValidation(t *testing.T) {
	key := redacttest.OpenRouterKey(rand.New(rand.NewPCG(20550, 7)))
	for _, c := range []struct {
		up   Upstream
		fail string
	}{
		{Upstream{API: APIOpenRouter, AuthToken: key}, ""},
		{Upstream{API: APIOpenRouter, APIKey: key}, "AuthToken"},
		{Upstream{API: APIOpenRouter, AuthToken: key, OAuth: true}, "AuthToken"},
		{Upstream{API: APIOpenRouter, AuthToken: key, BaseURL: "http://openrouter.example"}, "https"},
		{Upstream{API: APIOpenRouter, AuthToken: key, BaseURL: "https://openrouter.ai/api/v1"}, "no path"},
		{Upstream{API: "gemini", AuthToken: key}, "unknown upstream API"},
	} {
		err := c.up.Validate()
		if (err == nil) != (c.fail == "") || (err != nil && !strings.Contains(err.Error(), c.fail)) {
			t.Errorf("%+v: Validate = %v, want %q", c.up.Redacted(), err, c.fail)
		}
	}
	u := Upstream{API: APIOpenRouter, AuthToken: key}
	if u.Base() != DefaultOpenRouterUpstream || u.Kind() != OpenRouterKeyKind || strings.Contains(u.Redacted(), key) {
		t.Errorf("base %q kind %q redacted %q", u.Base(), u.Kind(), u.Redacted())
	}
	if _, err := New(NewRegistryWithPrefix("", runPrefix), Options{API: APIOpenRouter, Upstream: Upstream{AuthToken: "x"}}); err == nil {
		t.Error("an OpenRouter proxy accepted an Anthropic credential of its own")
	}
}

// TestOpenRouterAnAbortedStreamIsChargedWhatOpenRouterBilled: a stream the
// client breaks off before the usage arrives is still billed to the key, so
// its cost is asked of OpenRouter by its generation id — once it knows it —
// and booked under that id, rather than as nothing.
func TestOpenRouterAnAbortedStreamIsChargedWhatOpenRouterBilled(t *testing.T) {
	h := newORHarness(t)
	key := h.key(8)
	released := make(chan struct{})
	h.up.answer = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Generation-Id", "gen-cut-1")
		_, _ = io.WriteString(w, `data: {"id":"gen-cut-1","model":"openai/gpt-5","choices":[{"delta":{"content":"hel"}}]}`+"\n\n")
		w.(http.Flusher).Flush()
		select { // the model would go on; the client leaves first
		case <-r.Context().Done():
		case <-released:
		}
	}
	defer close(released)
	h.up.generation = func(w http.ResponseWriter, n int, id string) {
		if n < 2 { // not known yet
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"data":{"id":%q,"model":"openai/gpt-5","total_cost":0.0021,"tokens_prompt":50,`+
			`"tokens_completion":12,"is_byok":false,"upstream_inference_cost":null,"cancelled":true}}`, id)
	}
	m := h.mint(key)
	req, _ := http.NewRequest(http.MethodPost, h.front.URL+"/_openrouter"+OpenRouterChatPath,
		strings.NewReader(`{"model":"openai/gpt-5","stream":true,"messages":[]}`))
	req.Header.Set("Authorization", "Bearer "+m.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if _, err := resp.Body.Read(buf); err != nil {
		t.Fatalf("reading the first chunk: %v", err)
	}
	_ = resp.Body.Close() // the sandbox breaks off

	sp := h.waitSpent(1)
	if len(sp) != 1 {
		t.Fatalf("an aborted stream was charged %d times, want once", len(sp))
	}
	if s := sp[0]; !s.CostReported || s.CostUSD != 0.0021 || s.RequestID != "gen-cut-1" || s.Input != 50 || s.Output != 12 {
		t.Fatalf("recovered spend %+v, want OpenRouter's stats for gen-cut-1", s)
	}
	h.up.mu.Lock()
	auths := append([]string(nil), h.up.genAuths...)
	h.up.mu.Unlock()
	for _, a := range auths {
		if a != "Bearer "+key {
			t.Fatal("the generation was asked about with another credential")
		}
	}
	if u := m.Session.Usage(); u.InputTokens != 50 || u.OutputTokens != 12 {
		t.Errorf("session counters %+v, want the recovered tokens", u)
	}
}

// TestOpenRouterAnUnknowableCostIsReported: when OpenRouter never says what a
// generation cost, the relay gives up after its waits and says so, and books
// nothing it did not read.
func TestOpenRouterAnUnknowableCostIsReported(t *testing.T) {
	h := newORHarness(t)
	h.up.answer = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"gen-nocost","model":"openai/gpt-5","choices":[{"message":{"content":"x"}}]}`)
	}
	m := h.mint(h.key(9))
	if resp, _ := h.post(m.Token, OpenRouterChatPath, `{"model":"openai/gpt-5","messages":[]}`); resp.StatusCode != 200 {
		t.Fatalf("call answered %d", resp.StatusCode)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		n := len(h.unmetered)
		h.mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.unmetered) != 1 || !strings.HasPrefix(h.unmetered[0], "gen-nocost: ") || len(h.spends) != 0 {
		t.Fatalf("unmetered %v, spends %+v; want one report and nothing booked", h.unmetered, h.spends)
	}
	if h.up.genCalls != 3 {
		t.Errorf("OpenRouter was asked %d times, want once per wait", h.up.genCalls)
	}
}

// TestOpenRouterALargeAnswerIsMeteredFromItsEdges: an answer too large to keep
// whole is metered from its head and its tail, where its id and its usage are.
func TestOpenRouterALargeAnswerIsMeteredFromItsEdges(t *testing.T) {
	h := newORHarness(t)
	h.up.answer = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"gen-big-1","model":"openai/gpt-5","choices":[{"message":{"content":"`)
		chunk := strings.Repeat("a", 64<<10)
		for i := 0; i < (maxMeteredResponseBytes/len(chunk))+8; i++ {
			_, _ = io.WriteString(w, chunk)
		}
		_, _ = io.WriteString(w, `"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":7000,`+
			`"cost":"0.42"}}`)
	}
	m := h.mint(h.key(10))
	if resp, _ := h.post(m.Token, OpenRouterChatPath, `{"model":"openai/gpt-5","messages":[]}`); resp.StatusCode != 200 {
		t.Fatalf("call answered %d", resp.StatusCode)
	}
	sp := h.waitSpent(1)
	if len(sp) != 1 || !sp[0].CostReported || sp[0].CostUSD != 0.42 || sp[0].Output != 7000 || sp[0].RequestID != "gen-big-1" {
		t.Fatalf("a %d MiB answer was metered as %+v", maxMeteredResponseBytes>>20, sp)
	}
}

// TestOpenRouterOutputCapIsSetWhenTheHubSetsOne: with max_output_tokens set,
// a call naming no output limit is given it, a reasoning budget at or above it
// is kept below it, and nothing the client adds to the query is forwarded.
func TestOpenRouterOutputCapIsSetWhenTheHubSetsOne(t *testing.T) {
	h := newORHarness(t, 4000)
	m := h.mint(h.key(11))
	req, _ := http.NewRequest(http.MethodPost, h.front.URL+"/_openrouter"+OpenRouterChatPath+"?debug=1",
		strings.NewReader(`{"model":"anthropic/x","reasoning":{"max_tokens":9000},"messages":[]}`))
	req.Header.Set("Authorization", "Bearer "+m.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	seen := h.up.seen()
	if len(seen) != 1 {
		t.Fatalf("OpenRouter saw %d calls", len(seen))
	}
	got := seen[0]
	if v, _ := got.Body["max_completion_tokens"].(float64); v != 4000 {
		t.Errorf("max_completion_tokens upstream = %v, want the hub's 4000", got.Body["max_completion_tokens"])
	}
	if r, _ := got.Body["reasoning"].(map[string]any); r == nil || r["max_tokens"] != float64(3999) {
		t.Errorf("reasoning upstream = %v, want its budget below the cap", got.Body["reasoning"])
	}
	if got.Query != "" {
		t.Errorf("the client's query %q reached OpenRouter", got.Query)
	}

	// With no cap of the hub's own, a call naming none is left as it is.
	h2 := newORHarness(t, 0)
	m2 := h2.mint(h2.key(12))
	if resp, _ := h2.post(m2.Token, OpenRouterChatPath, `{"model":"anthropic/x","messages":[]}`); resp.StatusCode != 200 {
		t.Fatalf("call answered %d", resp.StatusCode)
	}
	if _, set := h2.up.seen()[0].Body["max_completion_tokens"]; set {
		t.Error("a limit was set though the hub configures none")
	}
}

// TestMessagesBodyIsReadByExactNames: the Anthropic dialect refuses a body
// naming its model twice or under another case, as the OpenRouter one does.
func TestMessagesBodyIsReadByExactNames(t *testing.T) {
	p := Policy{Models: []string{"claude-haiku-*"}}
	for _, body := range []string{
		`{"model":"claude-opus-5-5","Model":"claude-haiku-4-5","max_tokens":10}`,
		`{"model":"claude-opus-5-5","model":"claude-haiku-4-5","max_tokens":10}`,
		`{"model":"claude-haiku-4-5","max_tokens":10,"MAX_TOKENS":999999}`,
	} {
		if _, _, d := p.DecideMessages([]byte(body)); d == nil || d.Reason != DenyBodyMalformed {
			t.Errorf("DecideMessages(%s) = %v, want it refused", body, d)
		}
	}
	if _, req, d := p.DecideMessages([]byte(`{"model":"claude-haiku-4-5","max_tokens":10}`)); d != nil || req.Model != "claude-haiku-4-5" {
		t.Fatalf("a plain body: %v %+v", d, req)
	}
}

// TestOpenRouterReasoningIsReadStrictlyAndKeptUnderTheLimit: a reasoning
// budget is read by its exact name, as an integer, and kept below the output
// limit the call is held to — the request's own, when it names a lower one.
func TestOpenRouterReasoningIsReadStrictlyAndKeptUnderTheLimit(t *testing.T) {
	p := Policy{Models: []string{"*/*"}}
	for _, body := range []string{
		`{"model":"anthropic/x","reasoning":{"max_tokens":200000,"MAX_TOKENS":1}}`,
		`{"model":"anthropic/x","reasoning":{"max_tokens":200000.0}}`,
		`{"model":"anthropic/x","reasoning":"high"}`,
	} {
		if _, _, d := p.DecideChat([]byte(body)); d == nil || d.Reason != DenyBodyMalformed {
			t.Errorf("DecideChat(%s) = %v, want it refused", body, d)
		}
	}
	out, _, d := p.DecideChat([]byte(`{"model":"anthropic/x","max_completion_tokens":1500,"reasoning":{"max_tokens":200000,"effort":"high"}}`))
	if d != nil {
		t.Fatal(d)
	}
	var got struct {
		MaxCompletionTokens int `json:"max_completion_tokens"`
		Reasoning           struct {
			MaxTokens int    `json:"max_tokens"`
			Effort    string `json:"effort"`
		} `json:"reasoning"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.MaxCompletionTokens != 1500 || got.Reasoning.MaxTokens != 1499 || got.Reasoning.Effort != "high" {
		t.Fatalf("rewritten to %s, want the reasoning budget under the request's own 1500", out)
	}
	if out, _, d := p.DecideChat([]byte(`{"model":"anthropic/x","reasoning":{"effort":"low"}}`)); d != nil ||
		string(out) != `{"model":"anthropic/x","reasoning":{"effort":"low"}}` {
		t.Fatalf("an effort alone was rewritten to %s (%v)", out, d)
	}
}

// TestOpenRouterPendingCostsHoldTheSession: while MaxCostLookups of a
// session's answers await their cost, it is relayed nothing more; once one is
// booked, it is again.
func TestOpenRouterPendingCostsHoldTheSession(t *testing.T) {
	h := newORHarness(t)
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	h.up.answer = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Generation-Id", fmt.Sprintf("gen-pending-%d", time.Now().UnixNano()))
		_, _ = io.WriteString(w, `{"model":"openai/gpt-5","choices":[{"message":{"content":"x"}}]}`)
	}
	h.up.generation = func(w http.ResponseWriter, n int, id string) {
		<-release // OpenRouter does not know them yet
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"data":{"id":%q,"total_cost":0.001,"tokens_prompt":1,"tokens_completion":1}}`, id)
	}
	m := h.mint(h.key(13))
	for i := 0; i < MaxCostLookups; i++ {
		if resp, body := h.post(m.Token, OpenRouterChatPath, `{"model":"openai/gpt-5","messages":[]}`); resp.StatusCode != 200 {
			t.Fatalf("call %d answered %d %s", i, resp.StatusCode, body)
		}
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor("the lookups to start", func() bool { return m.Session.costLookups.Load() == MaxCostLookups })
	resp, body := h.post(m.Token, OpenRouterChatPath, `{"model":"openai/gpt-5","messages":[]}`)
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "still being read") {
		t.Fatalf("a call past the pending lookups answered %d %s", resp.StatusCode, body)
	}
	if n := len(h.up.seen()); n != MaxCostLookups {
		t.Fatalf("OpenRouter saw %d calls, want %d", n, MaxCostLookups)
	}
	once.Do(func() { close(release) })
	waitFor("the lookups to end", func() bool { return m.Session.costLookups.Load() == 0 })
	if sp := h.waitSpent(MaxCostLookups); len(sp) != MaxCostLookups {
		t.Fatalf("booked %d of %d recovered costs", len(sp), MaxCostLookups)
	}
	if resp, _ := h.post(m.Token, OpenRouterChatPath, `{"model":"openai/gpt-5","messages":[]}`); resp.StatusCode != 200 {
		t.Fatalf("once the costs were booked a call answered %d", resp.StatusCode)
	}
}

// TestOpenRouterAnAnswerThatNamesNoGenerationIsReported: an answer that never
// named its generation cannot be asked about, and is reported unmetered.
func TestOpenRouterAnAnswerThatNamesNoGenerationIsReported(t *testing.T) {
	h := newORHarness(t)
	h.up.answer = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, ": OPENROUTER PROCESSING\n\n")
	}
	m := h.mint(h.key(14))
	if resp, _ := h.post(m.Token, OpenRouterChatPath, `{"model":"openai/gpt-5","stream":true,"messages":[]}`); resp.StatusCode != 200 {
		t.Fatalf("call answered %d", resp.StatusCode)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		n := len(h.unmetered)
		h.mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.unmetered) != 1 || !strings.Contains(h.unmetered[0], "named its generation") {
		t.Fatalf("unmetered = %v", h.unmetered)
	}
}
