package openrouter

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
)

// testKey is built when the tests run, so no key-shaped literal is in the
// source for a push-protection scanner to stop.
var testKey = redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 1)))

// fake stands in for OpenRouter: it records every request and answers each
// with the handler, which is told the request's number (1 for the first).
type fake struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []seen
}

type seen struct {
	Method, Path string
	Header       http.Header
	Body         map[string]any
}

func newFake(t *testing.T, answer func(w http.ResponseWriter, r *http.Request, n int)) *fake {
	t.Helper()
	f := &fake{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		f.mu.Lock()
		f.reqs = append(f.reqs, seen{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: body})
		n := len(f.reqs)
		f.mu.Unlock()
		answer(w, r, n)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) requests() []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seen(nil), f.reqs...)
}

// newTestProvider builds a provider for the fake with the retry delays cut to
// milliseconds and a breaker of the test's own, so no test's failures open
// the breaker another test calls through.
func newTestProvider(t *testing.T, f *fake, edit func(*provider.OpenRouterSettings)) *Provider {
	t.Helper()
	s := provider.OpenRouterSettings{
		APIKey:  testKey,
		BaseURL: f.srv.URL + "/api/v1",
		Model:   "anthropic/claude-opus-5.5",
	}
	if edit != nil {
		edit(&s)
	}
	p, err := New(s)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	p.retry = provider.RetryConfig{MaxAttempts: 3, InitialDelay: time.Millisecond, MaxDelay: 2 * time.Millisecond,
		BreakerKey: "openrouter-test/" + t.Name()}
	t.Cleanup(func() { provider.GetBreaker(p.retry.BreakerKey).Reset() })
	return p
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// sse writes server-sent events, flushing after each so the client reads
// them as a stream.
func sse(w http.ResponseWriter, events ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	fl := w.(http.Flusher)
	for _, e := range events {
		_, _ = io.WriteString(w, e)
		fl.Flush()
	}
}

func completionBody(model, content, finish, usage string) string {
	if usage == "" {
		usage = "null"
	}
	return fmt.Sprintf(`{"id":"gen-1","object":"chat.completion","model":%q,"choices":[{"index":0,`+
		`"message":{"role":"assistant","content":%q},"finish_reason":%q}],"usage":%s}`, model, content, finish, usage)
}

func chunk(content, finish string) string {
	f := "null"
	if finish != "" {
		f = fmt.Sprintf("%q", finish)
	}
	return fmt.Sprintf(`data: {"id":"gen-2","object":"chat.completion.chunk","model":"anthropic/claude-opus-5.5",`+
		`"choices":[{"index":0,"delta":{"role":"assistant","content":%q},"finish_reason":%s}]}`+"\n\n", content, f)
}

func TestCompleteSendsOpenRouterRequest(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		// A fallback answered: the response names the model that did.
		writeJSON(w, http.StatusOK, completionBody("openai/gpt-5", "TASK_DONE", "stop",
			`{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150,"cost":0.0123,`+
				`"completion_tokens_details":{"reasoning_tokens":7},"prompt_tokens_details":{"cached_tokens":0}}`))
	})
	allow := false
	p := newTestProvider(t, f, func(s *provider.OpenRouterSettings) {
		s.Models = []string{"openai/gpt-5", "anthropic/claude-opus-5.5", "google/gemini-3.1-pro-preview"}
		s.Routing = provider.OpenRouterRouting{Order: []string{"anthropic", "google-vertex"}, AllowFallbacks: &allow,
			DataCollection: "deny"}
		s.Referer = "https://cloop.example"
		s.Title = "cloop tests"
	})
	temp := 0.2
	res, err := p.Complete(context.Background(), "Do the task.", provider.Options{
		SystemPrompt: "You are cloop.", MaxTokens: 2048, Temperature: &temp, Effort: "high",
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}

	reqs := f.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests, want 1", len(reqs))
	}
	r := reqs[0]
	if r.Method != http.MethodPost || r.Path != "/api/v1/chat/completions" {
		t.Errorf("request %s %s, want POST /api/v1/chat/completions", r.Method, r.Path)
	}
	for header, want := range map[string]string{
		"Authorization":      "Bearer " + testKey,
		"Content-Type":       "application/json",
		"Accept":             "application/json",
		"HTTP-Referer":       "https://cloop.example",
		"X-Title":            "cloop tests",
		"X-OpenRouter-Title": "cloop tests",
	} {
		if got := r.Header.Get(header); got != want {
			t.Errorf("header %s = %q, want %q", header, got, want)
		}
	}

	want := map[string]any{
		"model": "anthropic/claude-opus-5.5",
		// The call's own model is not repeated among its fallbacks.
		"models": []any{"openai/gpt-5", "google/gemini-3.1-pro-preview"},
		"messages": []any{
			map[string]any{"role": "system", "content": "You are cloop."},
			map[string]any{"role": "user", "content": "Do the task."},
		},
		"max_completion_tokens": float64(2048),
		"temperature":           0.2,
		"provider": map[string]any{
			"order":           []any{"anthropic", "google-vertex"},
			"allow_fallbacks": false,
			"data_collection": "deny",
		},
		"reasoning": map[string]any{"effort": "high"},
	}
	if !reflect.DeepEqual(r.Body, want) {
		got, _ := json.MarshalIndent(r.Body, "", "  ")
		t.Errorf("request body:\n%s", got)
	}

	if res.Output != "TASK_DONE" || res.Provider != ProviderName {
		t.Errorf("result %q from %q", res.Output, res.Provider)
	}
	if res.Model != "openai/gpt-5" {
		t.Errorf("result model %q, want the model that answered, openai/gpt-5", res.Model)
	}
	if res.InputTokens != 120 || res.OutputTokens != 30 || res.ThinkingTokens != 7 {
		t.Errorf("tokens %d in, %d out, %d thinking; want 120, 30, 7", res.InputTokens, res.OutputTokens, res.ThinkingTokens)
	}
	if !res.CostReported || math.Abs(res.CostUSD-0.0123) > 1e-12 {
		t.Errorf("cost %v (reported %v), want 0.0123 reported", res.CostUSD, res.CostReported)
	}
}

func TestCompleteSendsNoPreferencesItWasNotGiven(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		writeJSON(w, http.StatusOK, completionBody("anthropic/claude-opus-5.5", "ok", "stop", ""))
	})
	p := newTestProvider(t, f, nil)
	res, err := p.Complete(context.Background(), "hi", provider.Options{})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	r := f.requests()[0]
	for _, key := range []string{"models", "provider", "reasoning", "stream", "max_completion_tokens", "temperature"} {
		if _, ok := r.Body[key]; ok {
			t.Errorf("request carries %q, which nothing set", key)
		}
	}
	for _, h := range []string{"HTTP-Referer", "X-Title", "X-OpenRouter-Title"} {
		if v := r.Header.Get(h); v != "" {
			t.Errorf("header %s = %q, want none", h, v)
		}
	}
	if res.CostReported {
		t.Errorf("a response without usage reported a cost of %v", res.CostUSD)
	}
}

func TestCompleteModel(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		writeJSON(w, http.StatusOK, completionBody("openai/gpt-5", "ok", "stop", ""))
	})

	// The call's model wins over the settings'.
	p := newTestProvider(t, f, nil)
	if _, err := p.Complete(context.Background(), "hi", provider.Options{Model: "openai/gpt-5"}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if got := f.requests()[0].Body["model"]; got != "openai/gpt-5" {
		t.Errorf("model %v, want the call's", got)
	}
	if p.DefaultModel() != "anthropic/claude-opus-5.5" {
		t.Errorf("DefaultModel %q, want the settings' model", p.DefaultModel())
	}

	// No model anywhere: refused before anything is sent.
	none := newTestProvider(t, f, func(s *provider.OpenRouterSettings) { s.Model = "" })
	if _, err := none.Complete(context.Background(), "hi", provider.Options{}); !errors.Is(err, ErrNoModel) {
		t.Errorf("no model: %v, want ErrNoModel", err)
	}
	// Anthropic's own model ID is not an OpenRouter slug.
	_, err := p.Complete(context.Background(), "hi", provider.Options{Model: "claude-opus-5-5"})
	if err == nil || !strings.Contains(err.Error(), "author") {
		t.Errorf("a bare model name: %v, want a refusal naming the missing author", err)
	}
	if n := len(f.requests()); n != 1 {
		t.Errorf("%d requests; the refused calls must send nothing", n)
	}
}

func TestReasoningFollowsTheOptions(t *testing.T) {
	p := &Provider{model: "anthropic/claude-opus-5.5"}
	for _, tc := range []struct {
		name string
		opts provider.Options
		want *reasoning
	}{
		{"none", provider.Options{}, nil},
		{"thinking with a budget", provider.Options{ExtendedThinking: true, ThinkingBudget: 8000, Effort: "low"}, &reasoning{MaxTokens: 8000}},
		{"thinking without a budget", provider.Options{ExtendedThinking: true}, &reasoning{Effort: "high"}},
		{"thinking at a chosen effort", provider.Options{ExtendedThinking: true, Effort: "max"}, &reasoning{Effort: "max"}},
		{"an effort alone", provider.Options{Effort: "xhigh"}, &reasoning{Effort: "xhigh"}},
		{"an effort cloop does not know", provider.Options{Effort: "turbo"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := p.request("anthropic/claude-opus-5.5", "hi", tc.opts).Reasoning
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("reasoning %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestStreaming(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		sse(w,
			": OPENROUTER PROCESSING\n\n",
			chunk("Hel", ""),
			": OPENROUTER PROCESSING\n\n",
			// No space after "data:" is the same event.
			strings.Replace(chunk("lo", ""), "data: ", "data:", 1),
			`data: {"id":"gen-2","model":"anthropic/claude-opus-5.5","choices":[{"index":0,"delta":{"content":""},`+
				`"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12,`+
				`"cost":0.0004,"is_byok":true,"cost_details":{"upstream_inference_cost":0.0016}}}`+"\n\n",
			"data: [DONE]\n\n",
		)
	})
	p := newTestProvider(t, f, nil)
	var tokens []string
	res, err := p.Complete(context.Background(), "hi", provider.Options{OnToken: func(s string) { tokens = append(tokens, s) }})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if !reflect.DeepEqual(tokens, []string{"Hel", "lo"}) {
		t.Errorf("tokens %q, want Hel, lo", tokens)
	}
	if res.Output != "Hello" {
		t.Errorf("output %q, want Hello", res.Output)
	}
	r := f.requests()[0]
	if r.Body["stream"] != true || r.Header.Get("Accept") != "text/event-stream" {
		t.Errorf("stream %v, Accept %q", r.Body["stream"], r.Header.Get("Accept"))
	}
	if res.InputTokens != 10 || res.OutputTokens != 2 {
		t.Errorf("tokens %d in, %d out; want 10, 2", res.InputTokens, res.OutputTokens)
	}
	// A key the account brought itself: OpenRouter's fee plus what the
	// model's provider charged that key.
	if !res.CostReported || math.Abs(res.CostUSD-0.002) > 1e-12 {
		t.Errorf("cost %v (reported %v), want 0.002", res.CostUSD, res.CostReported)
	}
}

func TestStreamingFailsOnAnErrorPartWay(t *testing.T) {
	for _, tc := range []struct {
		name, event      string
		status           int
		code, inMessage  string
		providerReported string
	}{
		{
			name: "numeric code",
			event: `data: {"id":"gen-3","object":"chat.completion.chunk","model":"openai/gpt-5","provider":"openai",` +
				`"error":{"code":502,"message":"Provider disconnected unexpectedly","metadata":{"provider_name":"Azure",` +
				`"error_type":"provider_unavailable"}},"choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]}` + "\n\n",
			status: 502, inMessage: "Provider disconnected unexpectedly", providerReported: "Azure",
		},
		{
			name: "word code",
			event: `data: {"id":"gen-3","error":{"code":"server_error","message":"upstream reset"},` +
				`"choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]}` + "\n\n",
			status: 502, code: "server_error", inMessage: "upstream reset",
		},
		{
			name:   "finish reason alone",
			event:  `data: {"id":"gen-3","choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]}` + "\n\n",
			status: 502, inMessage: "failed while answering",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
				sse(w, chunk("Partial ", ""), tc.event, "data: [DONE]\n\n")
			})
			p := newTestProvider(t, f, nil)
			var tokens []string
			_, err := p.Complete(context.Background(), "hi", provider.Options{OnToken: func(s string) { tokens = append(tokens, s) }})
			var apiErr *APIError
			if !errors.As(err, &apiErr) || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("error %v, want an *APIError wrapping ErrUnavailable", err)
			}
			if !apiErr.MidStream || apiErr.Status != tc.status || apiErr.Code != tc.code || apiErr.Provider != tc.providerReported {
				t.Errorf("error %+v", apiErr)
			}
			if !strings.Contains(err.Error(), tc.inMessage) || !strings.Contains(err.Error(), "part-way") {
				t.Errorf("message %q lacks %q", err, tc.inMessage)
			}
			// The caller saw part of an answer, so the call is not repeated.
			if n := len(f.requests()); n != 1 {
				t.Errorf("%d requests, want 1", n)
			}
			if !reflect.DeepEqual(tokens, []string{"Partial "}) {
				t.Errorf("tokens %q", tokens)
			}
		})
	}
}

func TestStreamingRetriesAnErrorBeforeAnyToken(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, n int) {
		if n == 1 {
			sse(w, ": OPENROUTER PROCESSING\n\n",
				`data: {"error":{"code":429,"message":"Rate limit exceeded","metadata":{"error_type":"rate_limit_exceeded"}},`+
					`"choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]}`+"\n\n")
			return
		}
		sse(w, chunk("second", ""), chunk("", "stop"), "data: [DONE]\n\n")
	})
	p := newTestProvider(t, f, nil)
	var tokens []string
	res, err := p.Complete(context.Background(), "hi", provider.Options{OnToken: func(s string) { tokens = append(tokens, s) }})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if n := len(f.requests()); n != 2 {
		t.Errorf("%d requests, want 2", n)
	}
	if res.Output != "second" || !reflect.DeepEqual(tokens, []string{"second"}) {
		t.Errorf("output %q, tokens %q", res.Output, tokens)
	}
}

func TestStreamingThatStopsShortFails(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		sse(w, chunk("half an ans", "")) // and the connection closes
	})
	p := newTestProvider(t, f, nil)
	_, err := p.Complete(context.Background(), "hi", provider.Options{OnToken: func(string) {}})
	if !errors.Is(err, ErrStreamCut) {
		t.Fatalf("error %v, want ErrStreamCut", err)
	}
	if n := len(f.requests()); n != 1 {
		t.Errorf("%d requests, want 1: tokens had been emitted", n)
	}
}

func TestStreamingLineOverTheCap(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		sse(w, "data: "+strings.Repeat("x", provider.MaxStreamLineBytes+1)+"\n\n")
	})
	p := newTestProvider(t, f, nil)
	_, err := p.Complete(context.Background(), "hi", provider.Options{OnToken: func(string) {}})
	if !errors.Is(err, bufio.ErrTooLong) {
		t.Fatalf("error %v, want one wrapping bufio.ErrTooLong", err)
	}
}

// TestErrorStatuses holds each status OpenRouter documents to its error and
// to the retry and breaker decision the existing logic makes from it.
func TestErrorStatuses(t *testing.T) {
	for _, tc := range []struct {
		status   int
		kind     error
		retried  bool
		body     string
		contains []string
		absent   []string
	}{
		{status: 400, kind: ErrRequest, body: `{"error":{"code":400,"message":"messages: Required"}}`,
			contains: []string{"HTTP 400", "messages: Required"}},
		{status: 401, kind: ErrUnauthorized, body: `{"error":{"code":401,"message":"User not found."}}`,
			contains: []string{"API key was refused", "HTTP 401", "User not found.", "OPENROUTER_API_KEY"}},
		{status: 402, kind: ErrOutOfCredits,
			body:     `{"error":{"code":402,"message":"Insufficient credits. Add more using https://openrouter.ai/credits"}}`,
			contains: []string{"out of credits", "HTTP 402", "Insufficient credits", "settings/credits"}},
		{status: 403, kind: ErrRefused,
			body: `{"error":{"code":403,"message":"openai/gpt-5 requires moderation on OpenAI. Your input was flagged for ` +
				`\"violence\".","metadata":{"reasons":["violence"],"flagged_input":"how to hurt...","provider_name":"OpenAI",` +
				`"model_slug":"openai/gpt-5"}}}`,
			contains: []string{"refused", "HTTP 403", "flagged for violence", "provider OpenAI", "moderates"},
			// What the prompt said is not repeated into a task's annotations.
			absent: []string{"how to hurt"}},
		{status: 404, kind: ErrRequest, body: `{"error":{"code":404,"message":"No endpoints found for anthropic/x."}}`,
			contains: []string{"HTTP 404", "model slug"}},
		{status: 408, kind: ErrTimeout, retried: true, body: `{"error":{"code":408,"message":"Request timed out"}}`,
			contains: []string{"timed out", "HTTP 408"}},
		{status: 429, kind: ErrRateLimited, retried: true,
			body:     `{"error":{"code":429,"message":"Rate limit exceeded","metadata":{"error_type":"rate_limit_exceeded"}}}`,
			contains: []string{"rate limited", "HTTP 429"}},
		{status: 500, kind: ErrRequest, retried: true, body: `{"error":{"code":500,"message":"Internal Server Error"}}`,
			contains: []string{"HTTP 500"}},
		{status: 502, kind: ErrUnavailable, retried: true,
			body:     `{"error":{"code":502,"message":"Provider returned error","metadata":{"provider_name":"Together","raw":"boom"}}}`,
			contains: []string{"HTTP 502", "provider Together"}, absent: []string{"boom"}},
		{status: 503, kind: ErrUnavailable, retried: true,
			body:     `{"error":{"code":503,"message":"No allowed providers are available for the selected model."}}`,
			contains: []string{"HTTP 503", "provider_prefs"}},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) { writeJSON(w, tc.status, tc.body) })
			p := newTestProvider(t, f, nil)
			_, err := p.Complete(context.Background(), "hi", provider.Options{})
			var apiErr *APIError
			if !errors.As(err, &apiErr) || !errors.Is(err, tc.kind) || apiErr.Status != tc.status {
				t.Fatalf("error %v, want an *APIError for HTTP %d wrapping %v", err, tc.status, tc.kind)
			}
			for _, s := range tc.contains {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("message %q lacks %q", err, s)
				}
			}
			for _, s := range append(tc.absent, testKey) {
				if strings.Contains(err.Error(), s) {
					t.Errorf("message %q carries %q", err, s)
				}
			}
			attempts, failures := 1, 0
			if tc.retried {
				attempts, failures = 3, 3
			}
			if n := len(f.requests()); n != attempts {
				t.Errorf("%d attempts, want %d", n, attempts)
			}
			if got := provider.GetBreaker(p.retry.BreakerKey).Status().RecentFailures; got != failures {
				t.Errorf("breaker counted %d failures, want %d", got, failures)
			}
		})
	}
}

func TestAnErrorInAnOKBody(t *testing.T) {
	t.Run("retried when its code says so", func(t *testing.T) {
		f := newFake(t, func(w http.ResponseWriter, _ *http.Request, n int) {
			if n == 1 {
				writeJSON(w, http.StatusOK, "\n\n   "+`{"error":{"code":429,"message":"Rate limit exceeded"}}`)
				return
			}
			// OpenRouter's keep-alive whitespace ahead of the answer.
			writeJSON(w, http.StatusOK, "\n \n"+completionBody("anthropic/claude-opus-5.5", "ok", "stop", ""))
		})
		p := newTestProvider(t, f, nil)
		res, err := p.Complete(context.Background(), "hi", provider.Options{})
		if err != nil || res.Output != "ok" {
			t.Fatalf("Complete: %v, %+v", err, res)
		}
		if n := len(f.requests()); n != 2 {
			t.Errorf("%d requests, want 2", n)
		}
	})
	t.Run("final when it is out of credits", func(t *testing.T) {
		f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
			writeJSON(w, http.StatusOK, `{"error":{"code":402,"message":"Insufficient credits"}}`)
		})
		p := newTestProvider(t, f, nil)
		_, err := p.Complete(context.Background(), "hi", provider.Options{})
		if !errors.Is(err, ErrOutOfCredits) {
			t.Fatalf("error %v, want ErrOutOfCredits", err)
		}
		if n := len(f.requests()); n != 1 {
			t.Errorf("%d requests, want 1", n)
		}
	})
	t.Run("no choices", func(t *testing.T) {
		f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
			writeJSON(w, http.StatusOK, `{"id":"gen-1","choices":[]}`)
		})
		p := newTestProvider(t, f, nil)
		if _, err := p.Complete(context.Background(), "hi", provider.Options{}); !errors.Is(err, ErrRequest) {
			t.Fatalf("error %v, want ErrRequest", err)
		}
	})
	t.Run("an answer the token limit cut off before it began", func(t *testing.T) {
		f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
			writeJSON(w, http.StatusOK, completionBody("openai/gpt-5", "", "length", `{"prompt_tokens":5,"completion_tokens":512}`))
		})
		p := newTestProvider(t, f, nil)
		_, err := p.Complete(context.Background(), "hi", provider.Options{MaxTokens: 512})
		if err == nil || !strings.Contains(err.Error(), "token limit") {
			t.Fatalf("error %v, want one naming the token limit", err)
		}
		if n := len(f.requests()); n != 1 {
			t.Errorf("%d requests, want 1", n)
		}
	})
}

// TestTheAdviceSurvivesAShortNote: a failed task's note keeps the first 200
// characters of the provider's error, and OpenRouter's own message can be
// longer than that. What to do about the error comes before it, so the note
// still says where to add credits.
func TestTheAdviceSurvivesAShortNote(t *testing.T) {
	long := "This request requires more credits, or fewer max_tokens. You requested up to 64000 tokens, but can " +
		"only afford 1812. To increase, visit https://openrouter.ai/settings/credits and upgrade to a paid account"
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		writeJSON(w, http.StatusPaymentRequired, `{"error":{"code":402,"message":"`+long+`"}}`)
	})
	p := newTestProvider(t, f, nil)
	_, err := p.Complete(context.Background(), "hi", provider.Options{})
	if !errors.Is(err, ErrOutOfCredits) {
		t.Fatalf("error %v, want ErrOutOfCredits", err)
	}
	msg := err.Error()
	note := msg[:min(len(msg), 200)]
	for _, want := range []string{"out of credits", "HTTP 402", "add credits at https://openrouter.ai/settings/credits"} {
		if !strings.Contains(note, want) {
			t.Errorf("the first 200 characters of the error lack %q: %q", want, note)
		}
	}
	if !strings.Contains(msg, "OpenRouter said: This request requires more credits") {
		t.Errorf("the error lacks OpenRouter's own message: %q", msg)
	}
}

// TestKeyNeverInAnError has the server echo the key back, in OpenRouter's
// error object and in a page a proxy in front of it returned.
func TestKeyNeverInAnError(t *testing.T) {
	other := redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 2)))
	for _, tc := range []struct {
		name, ctype, body string
		status            int
	}{
		{"error object", "application/json", `{"error":{"code":401,"message":"Invalid key ` + testKey +
			` (did you mean ` + other + `?)"}}`, 401},
		{"proxy page", "text/html", "<html><body><h1>502 Bad Gateway</h1><pre>Authorization: Bearer " + testKey +
			"\nkey=" + other + "</pre></body></html>", 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
				w.Header().Set("Content-Type", tc.ctype)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			p := newTestProvider(t, f, nil)
			_, err := p.Complete(context.Background(), "hi", provider.Options{})
			if err == nil {
				t.Fatal("no error")
			}
			msg := err.Error()
			if strings.Contains(msg, testKey) || strings.Contains(msg, other) || strings.Contains(msg, testKey[9:41]) {
				t.Errorf("the key is in the error: %s", msg)
			}
			if !strings.Contains(msg, redact.Marker) {
				t.Errorf("message %q does not show where the key was removed", msg)
			}
			if last := provider.GetBreaker(p.retry.BreakerKey).Status().LastError; strings.Contains(last, testKey) {
				t.Errorf("the breaker's last error holds the key: %s", last)
			}
		})
	}

	// Settings errors quote the value they refuse; a key pasted into the
	// wrong field must not be quoted back.
	for _, s := range []provider.OpenRouterSettings{
		{APIKey: testKey, Model: testKey},
		{APIKey: testKey, Models: []string{"openai/gpt-5", testKey}},
		{APIKey: testKey, BaseURL: "http://gateway.example/" + testKey},
		{APIKey: testKey[:30] + "\n" + testKey[30:]},
		{APIKey: "x", Routing: provider.OpenRouterRouting{Order: []string{testKey + "/x/y/z/w"}}},
	} {
		if _, err := New(s); err == nil || strings.Contains(err.Error(), testKey) {
			t.Errorf("New refused with %v", err)
		}
	}
}

func TestUsage(t *testing.T) {
	for _, tc := range []struct {
		name, usage string
		cost        float64
		reported    bool
	}{
		{"charged", `{"cost":0.25}`, 0.25, true},
		{"a free model", `{"cost":0}`, 0, true},
		{"no cost", `{}`, 0, false},
		{"null", `{"cost":null}`, 0, false},
		{"a negative cost", `{"cost":-1}`, 0, false},
		{"a number written as a string", `{"cost":"0.5"}`, 0.5, true},
		{"not a number", `{"cost":"NaN"}`, 0, false},
		{"infinite", `{"cost":"+Inf"}`, 0, false},
		{"an object", `{"cost":{"usd":1}}`, 0, false},
		{"a key of the account's own", `{"cost":0.01,"is_byok":true,"cost_details":{"upstream_inference_cost":0.2}}`, 0.21, true},
		{"a key of the account's own, upstream unknown", `{"cost":0.01,"is_byok":true,"cost_details":{"upstream_inference_cost":null}}`, 0.01, true},
		{"upstream cost on OpenRouter's own key", `{"cost":0.01,"cost_details":{"upstream_inference_cost":0.2}}`, 0.01, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(tc.usage, "{", `{"prompt_tokens":3,"completion_tokens":4,"completion_tokens_details":{"reasoning_tokens":2},`, 1)
			raw = strings.Replace(raw, ",}", "}", 1)
			var u usage
			if err := decode([]byte(raw), &u); err != nil {
				t.Fatalf("decode %s: %v", raw, err)
			}
			var r provider.Result
			u.applyTo(&r)
			if r.CostReported != tc.reported || math.Abs(r.CostUSD-tc.cost) > 1e-12 {
				t.Errorf("cost %v reported %v, want %v reported %v", r.CostUSD, r.CostReported, tc.cost, tc.reported)
			}
			if r.InputTokens != 3 || r.OutputTokens != 4 || r.ThinkingTokens != 2 {
				t.Errorf("tokens %+v", r)
			}
		})
	}

	// A usage field in a shape this code does not expect costs that field,
	// not the answer.
	srv := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		writeJSON(w, http.StatusOK, completionBody("openai/gpt-5", "still here", "stop",
			`{"prompt_tokens":"one","completion_tokens":2,"cost":{"usd":0.5}}`))
	})
	p := newTestProvider(t, srv, nil)
	res, err := p.Complete(context.Background(), "hi", provider.Options{})
	if err != nil || res.Output != "still here" || res.CostReported || res.OutputTokens != 2 {
		t.Errorf("Complete: %v, %+v", err, res)
	}
}

func TestContextCancellation(t *testing.T) {
	t.Run("waiting for an answer", func(t *testing.T) {
		f := newFake(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		})
		p := newTestProvider(t, f, nil)
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		start := time.Now()
		_, err := p.Complete(ctx, "hi", provider.Options{})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v, want context.Canceled", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("returned after %s", d)
		}
		if n := len(f.requests()); n != 1 {
			t.Errorf("%d requests: a cancelled call was retried", n)
		}
	})
	t.Run("mid-stream", func(t *testing.T) {
		f := newFake(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			sse(w, chunk("first", ""))
			<-r.Context().Done()
		})
		p := newTestProvider(t, f, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		_, err := p.Complete(ctx, "hi", provider.Options{OnToken: func(string) { cancel() }})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v, want context.Canceled", err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		f := newFake(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			<-r.Context().Done()
		})
		p := newTestProvider(t, f, nil)
		_, err := p.Complete(context.Background(), "hi", provider.Options{Timeout: 100 * time.Millisecond})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error %v, want context.DeadlineExceeded", err)
		}
	})
}

func TestErrorBodyIsBounded(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, strings.Repeat("A long proxy page. ", 1<<16))
	})
	p := newTestProvider(t, f, nil)
	_, err := p.Complete(context.Background(), "hi", provider.Options{})
	if err == nil || len(err.Error()) > 600 {
		t.Fatalf("error of %d bytes: %.200v", len(fmt.Sprint(err)), err)
	}
}

func TestCheckKey(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 2 {
			writeJSON(w, http.StatusUnauthorized, `{"error":{"code":401,"message":"User not found."}}`)
			return
		}
		writeJSON(w, http.StatusOK, `{"data":{"label":"sk-or-v1-0e6...1c96","limit":25,"usage":3.17,`+
			`"limit_remaining":21.83,"is_free_tier":false,"rate_limit":{"requests":-1,"interval":"10s"}}}`)
	})
	p := newTestProvider(t, f, nil)
	info, err := p.CheckKey(context.Background())
	if err != nil {
		t.Fatalf("CheckKey: %v", err)
	}
	if info.Limit == nil || *info.Limit != 25 || info.Usage != 3.17 || info.Remaining == nil || *info.Remaining != 21.83 || info.FreeTier {
		t.Errorf("key info %+v", info)
	}
	r := f.requests()[0]
	if r.Method != http.MethodGet || r.Path != "/api/v1/key" || r.Header.Get("Authorization") != "Bearer "+testKey {
		t.Errorf("request %s %s", r.Method, r.Path)
	}
	if _, err := p.CheckKey(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("a refused key: %v, want ErrUnauthorized", err)
	}
}

func TestNew(t *testing.T) {
	t.Setenv(EnvAPIKey, "")
	t.Setenv(EnvCloopAPIKey, "")
	for _, tc := range []struct {
		name    string
		s       provider.OpenRouterSettings
		wantErr string
	}{
		{"defaults", provider.OpenRouterSettings{APIKey: testKey}, ""},
		{"a gateway over https", provider.OpenRouterSettings{APIKey: testKey, BaseURL: "https://llm-gw.corp.example/openrouter/v1/"}, ""},
		{"plain http on loopback", provider.OpenRouterSettings{APIKey: testKey, BaseURL: "http://127.0.0.1:8080/api/v1"}, ""},
		{"plain http to localhost", provider.OpenRouterSettings{APIKey: testKey, BaseURL: "http://localhost:8080/api/v1"}, ""},
		{"plain http on IPv6 loopback", provider.OpenRouterSettings{APIKey: testKey, BaseURL: "http://[::1]:8080/api/v1"}, ""},
		{"plain http beyond the machine", provider.OpenRouterSettings{APIKey: testKey, BaseURL: "http://openrouter.ai/api/v1"}, "unencrypted"},
		{"credentials in the URL", provider.OpenRouterSettings{APIKey: testKey, BaseURL: "https://u:secret@openrouter.ai/api/v1"}, "user name or password"},
		{"a query", provider.OpenRouterSettings{APIKey: testKey, BaseURL: "https://openrouter.ai/api/v1?key=x"}, "query"},
		{"the metadata service", provider.OpenRouterSettings{APIKey: testKey, BaseURL: "https://169.254.169.254/api/v1"}, "metadata"},
		{"another scheme", provider.OpenRouterSettings{APIKey: testKey, BaseURL: "ftp://openrouter.ai/api/v1"}, "https"},
		{"no key", provider.OpenRouterSettings{}, "no API key"},
		{"a key over two lines", provider.OpenRouterSettings{APIKey: "sk-or-v1-abc\ndef"}, "line break"},
		{"a fallback twice", provider.OpenRouterSettings{APIKey: testKey, Models: []string{"openai/gpt-5", "openai/gpt-5"}}, "twice"},
		{"a referer that is no URL", provider.OpenRouterSettings{APIKey: testKey, Referer: "my app"}, "referer"},
		{"a title with a line break", provider.OpenRouterSettings{APIKey: testKey, Title: "a\r\nX-Evil: 1"}, "title"},
		{"an unknown data collection", provider.OpenRouterSettings{APIKey: testKey,
			Routing: provider.OpenRouterRouting{DataCollection: "maybe"}}, "data_collection"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := New(tc.s)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				if strings.HasSuffix(p.baseURL, "/") {
					t.Errorf("base URL %q keeps its trailing slash", p.baseURL)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("New: %v, want an error about %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("the error repeats the URL's password: %v", err)
			}
		})
	}
}

func TestKeyFromTheEnvironment(t *testing.T) {
	plain := redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 3)))
	cloopOnly := redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 4)))
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		writeJSON(w, http.StatusOK, completionBody("openai/gpt-5", "ok", "stop", ""))
	})
	sent := func(configured string) string {
		t.Helper()
		p := newTestProvider(t, f, func(s *provider.OpenRouterSettings) { s.APIKey = configured })
		if _, err := p.Complete(context.Background(), "hi", provider.Options{}); err != nil {
			t.Fatalf("Complete: %v", err)
		}
		reqs := f.requests()
		return strings.TrimPrefix(reqs[len(reqs)-1].Header.Get("Authorization"), "Bearer ")
	}

	t.Setenv(EnvCloopAPIKey, "")
	t.Setenv(EnvAPIKey, plain)
	if got := sent(""); got != plain {
		t.Errorf("OPENROUTER_API_KEY alone: sent another key")
	}
	t.Setenv(EnvCloopAPIKey, cloopOnly)
	if got := sent(""); got != cloopOnly {
		t.Errorf("both set: CLOOP_OPENROUTER_API_KEY must win")
	}
	if got := sent(testKey); got != testKey {
		t.Errorf("a configured key must win over the environment")
	}
}

func TestConcurrentCalls(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.Header.Get("Accept") == "text/event-stream" {
			sse(w, chunk("streamed", ""), chunk("", "stop"), "data: [DONE]\n\n")
			return
		}
		writeJSON(w, http.StatusOK, completionBody("openai/gpt-5", "whole", "stop", `{"prompt_tokens":1,"completion_tokens":1,"cost":0.001}`))
	})
	p := newTestProvider(t, f, func(s *provider.OpenRouterSettings) {
		s.Models = []string{"openai/gpt-5"}
		s.Routing = provider.OpenRouterRouting{Order: []string{"anthropic"}}
	})
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			opts := provider.Options{}
			want := "whole"
			if i%2 == 0 {
				opts.OnToken = func(string) {}
				want = "streamed"
			}
			res, err := p.Complete(context.Background(), fmt.Sprint("prompt ", i), opts)
			if err == nil && res.Output != want {
				err = fmt.Errorf("call %d got %q", i, res.Output)
			}
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
}
