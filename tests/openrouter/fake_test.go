package openrouter_test

// fake_test.go: a stand-in for openrouter.ai, on httptest with TLS.

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The markers a task's title carries to choose how the stand-in answers it.
const (
	// markHold holds the task's call until the suite releases it: the
	// headers and OpenRouter's processing comment go out at once, the answer
	// after the release.
	markHold = "[or:hold]"
	// mark429 answers the task's first call 429, and the calls after it as
	// usual.
	mark429 = "[or:429]"
	// mark402 answers every call of the task 402: the key is out of credits.
	mark402 = "[or:402]"
)

// The model the project runs on and the one the catalogue lists beside it.
const (
	fakeModel      = "e2e/coder"
	fakeOtherModel = "e2e/reviewer"
)

// Token counts every answer reports.
const (
	fakePromptTokens     = 1200
	fakeCompletionTokens = 300
)

// fakeCall is one request the stand-in received.
type fakeCall struct {
	At        time.Time
	Method    string
	Path      string
	Auth      string // the Authorization header, as received
	UserAgent string
	Model     string
	Models    []string
	Stream    bool
	// TaskID and TaskTitle are the current task of a task prompt; 0 and ""
	// for any other call.
	TaskID    int
	TaskTitle string
	Status    int
	// Generation and Cost are what a 200 answer billed: its id and its cost
	// in US dollars as written in the answer.
	Generation string
	Cost       string
}

// fakeOpenRouter answers as OpenRouter does, for the keys it was given.
type fakeOpenRouter struct {
	t     *testing.T
	srv   *httptest.Server
	caPEM string

	mu    sync.Mutex
	keys  map[string]bool
	calls []fakeCall
	gens  int
	// limited records the tasks already rate limited once.
	limited map[int]bool
	// holding is closed when a held call is waiting; release lets it go.
	holding     chan struct{}
	holdingOnce sync.Once
	release     chan struct{}
	releaseOnce sync.Once
}

// newFakeOpenRouter starts the stand-in. keys are the OpenRouter keys it
// accepts; any other bearer is refused 401, as OpenRouter refuses it.
func newFakeOpenRouter(t *testing.T, keys ...string) *fakeOpenRouter {
	t.Helper()
	f := &fakeOpenRouter{t: t, keys: map[string]bool{}, limited: map[int]bool{},
		holding: make(chan struct{}), release: make(chan struct{})}
	for _, k := range keys {
		f.keys[k] = true
	}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.srv.StartTLS()
	t.Cleanup(func() {
		f.releaseHeld()
		f.srv.Close()
	})
	f.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}))
	return f
}

// origin is the stand-in's origin, which the hub's relay is pointed at.
func (f *fakeOpenRouter) origin() string { return f.srv.URL }

// releaseHeld lets a held call go, once.
func (f *fakeOpenRouter) releaseHeld() { f.releaseOnce.Do(func() { close(f.release) }) }

// seen returns a copy of every request so far.
func (f *fakeOpenRouter) seen() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCall(nil), f.calls...)
}

// chats returns the chat completions requests among calls.
func chats(calls []fakeCall) []fakeCall {
	var out []fakeCall
	for _, c := range calls {
		if c.Path == "/api/v1/chat/completions" {
			out = append(out, c)
		}
	}
	return out
}

// billed returns the costs of the generations among calls, sorted.
func billed(calls []fakeCall) []string {
	var out []string
	for _, c := range calls {
		if c.Generation != "" {
			out = append(out, c.Cost)
		}
	}
	sort.Strings(out)
	return out
}

// record adds c to the log and returns its index.
func (f *fakeOpenRouter) record(c fakeCall) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
	return len(f.calls) - 1
}

// finish records how request i was answered.
func (f *fakeOpenRouter) finish(i, status int, generation, cost string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[i].Status, f.calls[i].Generation, f.calls[i].Cost = status, generation, cost
}

// nextGeneration names the next billed generation and its cost: distinct
// for every generation, so a ledger that books one twice, or another's
// instead, does not add up.
func (f *fakeOpenRouter) nextGeneration() (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gens++
	return fmt.Sprintf("gen-e2e-%04d", f.gens), fmt.Sprintf("%.6f", 0.0125+0.0011*float64(f.gens))
}

// currentTask finds the task a task prompt is for. The prompt names the
// project's finished tasks too, so the current one is the one under its
// heading.
var currentTask = regexp.MustCompile(`## CURRENT TASK\n\*\*Task (\d+): ([^\n]*)\*\*`)

func (f *fakeOpenRouter) serve(w http.ResponseWriter, r *http.Request) {
	c := fakeCall{At: time.Now(), Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization"),
		UserAgent: r.Header.Get("User-Agent")}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/chat/completions":
		f.chat(w, r, c)
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/models":
		i := f.record(c)
		f.finish(i, http.StatusOK, "", "")
		writeJSON(w, http.StatusOK, map[string]any{"data": []map[string]any{
			{"id": fakeModel, "name": "E2E Coder", "context_length": 131072,
				"pricing": map[string]string{"prompt": "0.000002", "completion": "0.000008"}},
			{"id": fakeOtherModel, "name": "E2E Reviewer", "context_length": 65536,
				"pricing": map[string]string{"prompt": "0.000001", "completion": "0.000004"}},
		}})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/key":
		i := f.record(c)
		key, ok := f.bearer(c.Auth)
		if !ok {
			f.finish(i, http.StatusUnauthorized, "", "")
			writeError(w, http.StatusUnauthorized, "No auth credentials found")
			return
		}
		f.finish(i, http.StatusOK, "", "")
		// The label is the key, masked, as OpenRouter sends it: the hub must
		// never show it.
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"label": maskedLabel(key), "limit": 25.0, "usage": 1.25, "limit_remaining": 23.75,
			"is_free_tier": false, "limit_reset": "monthly", "usage_daily": 0.5, "usage_weekly": 1.0,
			"usage_monthly": 1.25, "rate_limit": map[string]any{"requests": 500, "interval": "10s"},
		}})
	default:
		i := f.record(c)
		f.finish(i, http.StatusNotFound, "", "")
		writeError(w, http.StatusNotFound, "Not Found")
	}
}

// bearer returns the key a request presents and whether it is one the
// stand-in accepts.
func (f *fakeOpenRouter) bearer(auth string) (string, bool) {
	key, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok {
		return "", false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return key, f.keys[key]
}

// chatRequest is what the stand-in reads of a chat completions request.
type chatRequest struct {
	Model    string   `json:"model"`
	Models   []string `json:"models"`
	Stream   bool     `json:"stream"`
	Messages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
}

func (f *fakeOpenRouter) chat(w http.ResponseWriter, r *http.Request, c fakeCall) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	var req chatRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		i := f.record(c)
		f.finish(i, http.StatusBadRequest, "", "")
		writeError(w, http.StatusBadRequest, "the body is not JSON")
		return
	}
	c.Model, c.Models, c.Stream = req.Model, req.Models, req.Stream
	prompt := ""
	for _, m := range req.Messages {
		if m.Role == "user" {
			prompt = m.Content
		}
	}
	if m := currentTask.FindStringSubmatch(prompt); m != nil {
		c.TaskID, _ = strconv.Atoi(m[1])
		c.TaskTitle = m[2]
	}
	i := f.record(c)
	if _, ok := f.bearer(c.Auth); !ok {
		f.finish(i, http.StatusUnauthorized, "", "")
		writeError(w, http.StatusUnauthorized, "No auth credentials found")
		return
	}
	switch {
	case strings.Contains(c.TaskTitle, mark402):
		f.finish(i, http.StatusPaymentRequired, "", "")
		writeError(w, http.StatusPaymentRequired,
			"This request requires more credits, or fewer max_tokens. You requested up to 300 tokens, but can only "+
				"afford 0. To increase, visit https://openrouter.ai/settings/credits and add more credits")
		return
	case strings.Contains(c.TaskTitle, mark429) && f.firstTry(c.TaskID):
		f.finish(i, http.StatusTooManyRequests, "", "")
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "Rate limit exceeded: e2e/coder is temporarily rate-limited upstream")
		return
	}
	answer := "Done."
	if c.TaskID > 0 {
		answer = fmt.Sprintf("I did the work of task %d.\n\nTASK_DONE", c.TaskID)
	}
	hold := strings.Contains(c.TaskTitle, markHold)
	if !req.Stream {
		if hold {
			f.waitRelease()
		}
		gen, cost := f.nextGeneration()
		f.finish(i, http.StatusOK, gen, cost)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"id":%q,"object":"chat.completion","model":%q,"choices":[{"index":0,"message":`+
			`{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,`+
			`"completion_tokens":%d,"total_tokens":%d,"cost":%s,"is_byok":false}}`,
			gen, fakeModel, jsonString(answer), fakePromptTokens, fakeCompletionTokens,
			fakePromptTokens+fakeCompletionTokens, cost)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	flush := func() {
		if flusher != nil {
			flusher.Flush()
		}
	}
	// OpenRouter commits to 200 at once and keeps the stream open with
	// comments while the model starts.
	fmt.Fprint(w, ": OPENROUTER PROCESSING\n\n")
	flush()
	if hold {
		f.waitRelease()
	}
	gen, cost := f.nextGeneration()
	f.finish(i, http.StatusOK, gen, cost)
	half := len(answer) / 2
	for _, piece := range []string{answer[:half], answer[half:]} {
		fmt.Fprintf(w, "data: {\"id\":%q,\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":"+
			"[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":%s},\"finish_reason\":null}]}\n\n",
			gen, fakeModel, jsonString(piece))
		flush()
	}
	fmt.Fprintf(w, "data: {\"id\":%q,\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":"+
		"[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":%d,"+
		"\"completion_tokens\":%d,\"total_tokens\":%d,\"cost\":%s,\"is_byok\":false}}\n\n",
		gen, fakeModel, fakePromptTokens, fakeCompletionTokens, fakePromptTokens+fakeCompletionTokens, cost)
	fmt.Fprint(w, "data: [DONE]\n\n")
	flush()
}

// firstTry reports whether this is the task's first call, and records it.
func (f *fakeOpenRouter) firstTry(task int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.limited[task] {
		return false
	}
	f.limited[task] = true
	return true
}

// waitRelease says a call is held, and waits for the suite to let it go.
func (f *fakeOpenRouter) waitRelease() {
	f.holdingOnce.Do(func() { close(f.holding) })
	select {
	case <-f.release:
	case <-time.After(5 * time.Minute):
	}
}

// maskedLabel is a key as GET /api/v1/key labels it: its start and its end.
func maskedLabel(key string) string { return key[:14] + "..." + key[len(key)-3:] }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError answers in OpenRouter's error shape.
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": status, "message": message}})
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
