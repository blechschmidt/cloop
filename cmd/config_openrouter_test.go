package cmd

// `cloop config set openrouter.*` (Task 20549): each key parsed, the section
// checked whole before anything is assigned.

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
)

func TestApplyConfigKey_OpenRouter(t *testing.T) {
	key := redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 20)))
	cfg := config.Default()
	for _, kv := range [][2]string{
		{"provider", "openrouter"},
		{"openrouter.api_key", "  " + key + "\n"},
		{"openrouter.model", "anthropic/claude-opus-5.5"},
		{"openrouter.base_url", "https://llm-gw.corp.example/openrouter/v1"},
		{"openrouter.models", "openai/gpt-5, google/gemini-3.1-pro-preview,"},
		{"openrouter.referer", "https://cloop.example"},
		{"openrouter.title", "cloop"},
		{"openrouter.provider_prefs.order", "anthropic,google-vertex/us-east5"},
		{"openrouter.provider_prefs.only", "anthropic, google-vertex"},
		{"openrouter.provider_prefs.ignore", "together"},
		{"openrouter.provider_prefs.allow_fallbacks", "false"},
		{"openrouter.provider_prefs.require_parameters", "yes"},
		{"openrouter.provider_prefs.data_collection", "DENY"},
		{"openrouter.provider_prefs.zdr", "on"},
		{"openrouter.provider_prefs.sort", "throughput"},
		{"openrouter.provider_prefs.max_price.prompt", "5"},
		{"openrouter.provider_prefs.max_price.completion", "25.5"},
	} {
		if err := applyConfigKey(cfg, kv[0], kv[1]); err != nil {
			t.Fatalf("%s: %v", kv[0], err)
		}
	}
	o := cfg.OpenRouter
	p := o.ProviderPrefs
	if cfg.Provider != "openrouter" || o.APIKey != key || o.Model != "anthropic/claude-opus-5.5" ||
		strings.Join(o.Models, ",") != "openai/gpt-5,google/gemini-3.1-pro-preview" ||
		strings.Join(p.Order, ",") != "anthropic,google-vertex/us-east5" || strings.Join(p.Only, ",") != "anthropic,google-vertex" ||
		p.AllowFallbacks == nil || *p.AllowFallbacks || p.RequireParameters == nil || !*p.RequireParameters ||
		p.DataCollection != "deny" || p.ZDR == nil || !*p.ZDR || p.Sort != "throughput" ||
		p.MaxPrice == nil || *p.MaxPrice.Prompt != 5 || *p.MaxPrice.Completion != 25.5 {
		t.Fatalf("section after the keys: %+v / %+v", o, p)
	}
	if err := cfg.ValidateNumeric(); err != nil {
		t.Fatalf("the section the keys built fails ValidateNumeric: %v", err)
	}

	// An empty value clears a preference and a list.
	for _, k := range []string{"openrouter.provider_prefs.allow_fallbacks", "openrouter.provider_prefs.max_price.prompt",
		"openrouter.provider_prefs.max_price.completion", "openrouter.models"} {
		if err := applyConfigKey(cfg, k, ""); err != nil {
			t.Fatalf("clearing %s: %v", k, err)
		}
	}
	if cfg.OpenRouter.ProviderPrefs.AllowFallbacks != nil || cfg.OpenRouter.ProviderPrefs.MaxPrice != nil || cfg.OpenRouter.Models != nil {
		t.Errorf("not cleared: %+v", cfg.OpenRouter)
	}
}

func TestApplyConfigKey_OpenRouterRefusals(t *testing.T) {
	for _, tc := range []struct{ key, value, inErr string }{
		{"openrouter.model", "claude-opus-5-5", "no author"},
		{"openrouter.base_url", "http://openrouter.example/api/v1", "unencrypted"},
		{"openrouter.base_url", "https://169.254.169.254/v1", "metadata"},
		{"openrouter.models", "openai/gpt-5,gpt-4o", "models[1]"},
		{"openrouter.provider_prefs.data_collection", "sometimes", "data_collection"},
		{"openrouter.provider_prefs.sort", "random", "sort"},
		{"openrouter.provider_prefs.allow_fallbacks", "maybe", "true or false"},
		{"openrouter.provider_prefs.max_price.prompt", "cheap", "dollars"},
		{"openrouter.provider_prefs.max_price.prompt", "-3", "max_price.prompt"},
		{"openrouter.title", "two\nlines", "title"},
		{"openrouter.referer", "not a url", "referer"},
		{"openrouter.no_such_key", "x", "unknown config key"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			cfg := config.Default()
			cfg.OpenRouter.Model = "openai/gpt-5"
			before := cfg.OpenRouter
			err := applyConfigKey(cfg, tc.key, tc.value)
			if err == nil || !strings.Contains(err.Error(), tc.inErr) {
				t.Fatalf("applyConfigKey = %v, want an error about %q", err, tc.inErr)
			}
			// Nothing of a refused value is kept.
			if cfg.OpenRouter.Model != before.Model || cfg.OpenRouter.BaseURL != before.BaseURL ||
				cfg.OpenRouter.Models != nil || !cfg.OpenRouter.ProviderPrefs.IsZero() {
				t.Errorf("a refused value was assigned: %+v", cfg.OpenRouter)
			}
		})
	}
}

func TestDisplayValue_OpenRouterKeyMasked(t *testing.T) {
	key := redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 21)))
	if got := displayValue("openrouter.api_key", key); strings.Contains(got, key[8:]) {
		t.Errorf("displayValue shows the key: %q", got)
	}
}
