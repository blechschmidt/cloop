package doctor

// The OpenRouter checks (Task 20549): the key is set, and OpenRouter accepts
// it, asked at GET /api/v1/key rather than with a completion that would cost
// money and need a model.

import (
	"context"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
)

func openRouterConfig(t *testing.T, answer string, status int) (*config.Config, *int) {
	t.Helper()
	t.Setenv("OPENROUTER_API_KEY", "")
	t.Setenv("CLOOP_OPENROUTER_API_KEY", "")
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/key" {
			t.Errorf("doctor asked %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	cfg := config.Default()
	cfg.Provider = "openrouter"
	cfg.OpenRouter = config.OpenRouterConfig{
		APIKey:  redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 30))),
		Model:   "anthropic/claude-opus-5.5",
		BaseURL: srv.URL + "/api/v1",
	}
	return cfg, &calls
}

func results(run func(addFn)) []Result {
	var out []Result
	run(func(r Result) { out = append(out, r) })
	return out
}

func TestOpenRouterKeyCheck(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		status       int
		level        Level
		inMessage    string
	}{
		{"credit left", `{"data":{"label":"sk-or-v1-0e6...1c96","limit":25,"usage":3.17,"limit_remaining":21.83,"is_free_tier":false}}`,
			200, Pass, "$21.83 of its $25.00 limit left"},
		{"no limit", `{"data":{"limit":null,"usage":0.5,"limit_remaining":null}}`, 200, Pass, "no credit limit"},
		{"free tier", `{"data":{"limit":null,"usage":0,"limit_remaining":null,"is_free_tier":true}}`, 200, Pass, ":free models"},
		{"limit used up", `{"data":{"limit":10,"usage":10,"limit_remaining":0}}`, 200, Warn, "HTTP 402"},
		{"key refused", `{"error":{"code":401,"message":"User not found."}}`, 401, Fail, "API key was refused"},
		{"OpenRouter down", `<html>bad gateway</html>`, 502, Fail, "key check failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, calls := openRouterConfig(t, tc.answer, tc.status)
			got := results(func(add addFn) { checkOpenRouterKey(context.Background(), cfg, add) })
			if len(got) != 1 || got[0].Level != tc.level || !strings.Contains(got[0].Message, tc.inMessage) {
				t.Fatalf("results %+v, want one %v naming %q", got, tc.level, tc.inMessage)
			}
			if strings.Contains(got[0].Message, "sk-or-v1-") || strings.Contains(got[0].Message, cfg.OpenRouter.APIKey) {
				t.Errorf("the result shows the key or its label: %s", got[0].Message)
			}
			if *calls != 1 {
				t.Errorf("%d requests, want 1", *calls)
			}
		})
	}
}

func TestOpenRouterChecksRunOnlyWhenOpenRouterIsUsed(t *testing.T) {
	cfg, calls := openRouterConfig(t, `{"data":{"usage":0}}`, 200)
	cfg.Provider = "anthropic"
	cfg.OpenRouter.APIKey = ""
	if usesOpenRouter(cfg) {
		t.Fatal("a config that neither uses OpenRouter nor holds its key counts as using it")
	}
	if got := results(func(add addFn) { checkOpenRouterSettings(cfg, add) }); len(got) != 0 {
		t.Errorf("results %+v for a config that does not use OpenRouter", got)
	}
	cfg.Router.Routes = map[string]string{"docs": "openrouter"}
	if !usesOpenRouter(cfg) {
		t.Error("a role routed to OpenRouter does not count")
	}
	if *calls != 0 {
		t.Errorf("%d requests to OpenRouter", *calls)
	}
}

func TestOpenRouterKeySetting(t *testing.T) {
	cfg, _ := openRouterConfig(t, "", 200)
	for _, tc := range []struct {
		name, key string
		level     Level
	}{
		{"set", cfg.OpenRouter.APIKey, Pass},
		{"missing", "", Fail},
		{"not an OpenRouter key", "sk-proj-" + strings.Repeat("x7", 20), Warn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := *cfg
			c.OpenRouter.APIKey = tc.key
			got := results(func(add addFn) { checkOpenRouterSettings(&c, add) })
			if len(got) != 1 || got[0].Level != tc.level {
				t.Fatalf("results %+v, want one %v", got, tc.level)
			}
			if tc.key != "" && strings.Contains(got[0].Message+got[0].Fix, tc.key) {
				t.Errorf("the result shows the key")
			}
		})
	}
}
