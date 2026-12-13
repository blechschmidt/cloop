package openrouter

import (
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/provider"
)

func TestValidateModel(t *testing.T) {
	for _, ok := range []string{
		"anthropic/claude-opus-5.5",
		// Anthropic's own spelling under the author OpenRouter wants: a slug
		// in form, and OpenRouter's to accept or refuse.
		"anthropic/claude-opus-5-5",
		"openai/gpt-5",
		"openai/gpt-6.1-sol",
		"~anthropic/claude-opus-latest",
		"meta-llama/llama-3.3-70b-instruct:free",
		"poolside/laguna-s-2.1:free:nitro",
		"openrouter/auto",
		"x-ai/grok-4.7:batch",
	} {
		if err := ValidateModel(ok); err != nil {
			t.Errorf("ValidateModel(%q): %v", ok, err)
		}
	}
	for _, tc := range []struct{ model, inErr string }{
		{"", "empty"},
		{"claude-opus-5-5", "no author"},
		{"gpt-5", "no author"},
		{"anthropic/", "not an OpenRouter model slug"},
		{"/gpt-5", "not an OpenRouter model slug"},
		{"anthropic/claude opus", "not an OpenRouter model slug"},
		{"anthropic/claude-opus\n", "not an OpenRouter model slug"},
		{"anthropic/claude/opus", "not an OpenRouter model slug"},
		{"../../etc/passwd", "not an OpenRouter model slug"},
		{"-openai/gpt-5", "not an OpenRouter model slug"},
		{"openai/gpt-5:", "not an OpenRouter model slug"},
		{"~~anthropic/claude", "not an OpenRouter model slug"},
		{"anthropic/" + strings.Repeat("a", MaxModelSlugLen), "at most"},
	} {
		err := ValidateModel(tc.model)
		if err == nil || !strings.Contains(err.Error(), tc.inErr) {
			t.Errorf("ValidateModel(%q) = %v, want an error about %q", tc.model, err, tc.inErr)
		}
	}
}

// TestSlugPatternAcceptsOpenRoutersIDs holds the slug pattern to the IDs
// OpenRouter's own model list carried when this was written.
func TestSlugPatternAcceptsOpenRoutersIDs(t *testing.T) {
	for _, id := range []string{
		"anthropic/claude-fable-5.2", "anthropic/claude-haiku-5.5:batch", "google/gemini-3.1-pro-preview-customtools",
		"deepseek/deepseek-v4-flash-0731:batch", "~deepseek/deepseek-flash-latest:tee", "~google/gemini-pro-latest",
		"openai/gpt-5.2-pro", "meta-llama/llama-4-maverick", "deepseek/deepseek-chat-v3-0324",
	} {
		if err := ValidateModel(id); err != nil {
			t.Errorf("ValidateModel(%q): %v", id, err)
		}
	}
}

func TestValidateModels(t *testing.T) {
	if err := ValidateModels(nil); err != nil {
		t.Errorf("no fallbacks: %v", err)
	}
	if err := ValidateModels([]string{"openai/gpt-5", "google/gemini-3.1-pro-preview"}); err != nil {
		t.Errorf("two fallbacks: %v", err)
	}
	many := make([]string, MaxFallbackModels+1)
	for i := range many {
		many[i] = "openai/gpt-5-" + strings.Repeat("x", i+1)
	}
	for _, tc := range []struct {
		models []string
		inErr  string
	}{
		{many, "at most"},
		{[]string{"openai/gpt-5", "openai/gpt-5"}, "twice"},
		{[]string{"openai/gpt-5", "gpt-4o"}, "models[1]"},
	} {
		if err := ValidateModels(tc.models); err == nil || !strings.Contains(err.Error(), tc.inErr) {
			t.Errorf("ValidateModels(%q) = %v, want an error about %q", tc.models, err, tc.inErr)
		}
	}
}

func TestValidateBaseURL(t *testing.T) {
	for _, ok := range []string{
		"",
		DefaultBaseURL,
		"https://openrouter.ai/api/v1/",
		"https://llm-gateway.corp.example:8443/openrouter/v1",
		"http://127.0.0.1:4000/api/v1",
		"http://127.0.0.2/api/v1",
		"http://localhost/api/v1",
		"http://gateway.localhost:8080/v1",
		"http://[::1]:8080/v1",
	} {
		if err := ValidateBaseURL(ok); err != nil {
			t.Errorf("ValidateBaseURL(%q): %v", ok, err)
		}
	}
	for _, tc := range []struct{ url, inErr string }{
		{"http://openrouter.ai/api/v1", "unencrypted"},
		{"http://10.0.0.5:4000/v1", "unencrypted"},
		{"http://localhost.attacker.example/v1", "unencrypted"},
		{"https://user:pass@openrouter.ai/api/v1", "user name or password"},
		{"https://openrouter.ai/api/v1?api_key=x", "query"},
		{"https://openrouter.ai/api/v1#frag", "query or a fragment"},
		{"https://169.254.169.254/api/v1", "metadata"},
		{"https://[fd00:ec2::254]/api/v1", "metadata"},
		{"ftp://openrouter.ai/api/v1", "not an https URL"},
		{"openrouter.ai/api/v1", "absolute"},
		{"https:///api/v1", "absolute"},
		{"https://openrouter.ai/api/v1 ", "space"},
		{"https://openrouter.ai/\napi/v1", "control"},
		{"https://openrouter.ai/" + strings.Repeat("a", MaxBaseURLLen), "at most"},
	} {
		err := ValidateBaseURL(tc.url)
		if err == nil || !strings.Contains(err.Error(), tc.inErr) {
			t.Errorf("ValidateBaseURL(%q) = %v, want an error about %q", tc.url, err, tc.inErr)
		}
		if err != nil && strings.Contains(err.Error(), "pass@") {
			t.Errorf("the error repeats the URL's credentials: %v", err)
		}
	}
}

func TestValidateRouting(t *testing.T) {
	no, yes := false, true
	price := func(v float64) *float64 { return &v }
	valid := provider.OpenRouterRouting{
		Order: []string{"anthropic", "google-vertex/us-east5", "deepinfra/turbo", "baseten/fp4/us"},
		Only:  []string{"anthropic", "google-vertex"}, Ignore: []string{"together"},
		AllowFallbacks: &no, RequireParameters: &yes, DataCollection: "deny", ZDR: &yes, Sort: "throughput",
		MaxPrice: &provider.OpenRouterMaxPrice{Prompt: price(5), Completion: price(25)},
	}
	if err := ValidateRouting(valid); err != nil {
		t.Errorf("ValidateRouting(valid): %v", err)
	}
	if err := ValidateRouting(provider.OpenRouterRouting{}); err != nil {
		t.Errorf("ValidateRouting(empty): %v", err)
	}
	many := make([]string, MaxProviderSlugs+1)
	for i := range many {
		many[i] = "p" + strings.Repeat("x", i)
	}
	for _, tc := range []struct {
		name  string
		r     provider.OpenRouterRouting
		inErr string
	}{
		{"data collection", provider.OpenRouterRouting{DataCollection: "maybe"}, "data_collection"},
		{"data collection in capitals", provider.OpenRouterRouting{DataCollection: "DENY"}, "data_collection"},
		{"sort", provider.OpenRouterRouting{Sort: "cheapest"}, "sort"},
		{"a display name", provider.OpenRouterRouting{Order: []string{"Google AI Studio"}}, "provider slug"},
		{"too deep", provider.OpenRouterRouting{Only: []string{"a/b/c/d/e"}}, "provider slug"},
		{"listed twice", provider.OpenRouterRouting{Ignore: []string{"azure", "azure"}}, "twice"},
		{"too many", provider.OpenRouterRouting{Order: many}, "at most"},
		{"only and ignore", provider.OpenRouterRouting{Only: []string{"azure"}, Ignore: []string{"azure"}}, "both only and ignore"},
		{"a negative price", provider.OpenRouterRouting{MaxPrice: &provider.OpenRouterMaxPrice{Prompt: price(-1)}}, "max_price.prompt"},
		{"no price at all", provider.OpenRouterRouting{MaxPrice: &provider.OpenRouterMaxPrice{Completion: price(math.NaN())}}, "max_price.completion"},
		{"a typo of a price", provider.OpenRouterRouting{MaxPrice: &provider.OpenRouterMaxPrice{Prompt: price(1e9)}}, "max_price.prompt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateRouting(tc.r); err == nil || !strings.Contains(err.Error(), tc.inErr) {
				t.Errorf("ValidateRouting = %v, want an error about %q", err, tc.inErr)
			}
		})
	}
}

// TestRoutingIsOpenRoutersObject holds the request's "provider" object to the
// field names OpenRouter documents, and to sending nothing that was not set.
func TestRoutingIsOpenRoutersObject(t *testing.T) {
	no := false
	five := 5.0
	raw, err := json.Marshal(provider.OpenRouterRouting{
		Order: []string{"anthropic"}, AllowFallbacks: &no, DataCollection: "deny",
		MaxPrice: &provider.OpenRouterMaxPrice{Completion: &five},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"order":["anthropic"],"allow_fallbacks":false,"data_collection":"deny","max_price":{"completion":5}}`
	if string(raw) != want {
		t.Errorf("marshalled %s, want %s", raw, want)
	}
	if !(provider.OpenRouterRouting{}).IsZero() || !(provider.OpenRouterRouting{MaxPrice: &provider.OpenRouterMaxPrice{}}).IsZero() {
		t.Error("an empty preference is not zero")
	}
	if (provider.OpenRouterRouting{AllowFallbacks: &no}).IsZero() {
		t.Error("allow_fallbacks: false is a preference")
	}
}

func TestValidateAttribution(t *testing.T) {
	for _, ok := range []string{"", "https://cloop.example", "http://localhost:3000/app"} {
		if err := ValidateReferer(ok); err != nil {
			t.Errorf("ValidateReferer(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"cloop", "javascript:alert(1)", "https://u:p@x.example", "https://x.example/\r\nX: 1", "https://bücher.example"} {
		if err := ValidateReferer(bad); err == nil {
			t.Errorf("ValidateReferer(%q) passed", bad)
		}
	}
	for _, ok := range []string{"", "cloop", "Acme Software Factory"} {
		if err := ValidateTitle(ok); err != nil {
			t.Errorf("ValidateTitle(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"line\nbreak", "x\r\nX-Evil: 1", "Bücher", " padded", strings.Repeat("t", MaxTitleLen+1)} {
		if err := ValidateTitle(bad); err == nil {
			t.Errorf("ValidateTitle(%q) passed", bad)
		}
	}
}

func TestValidateSettingsLeavesKeyAndModelToTheirSources(t *testing.T) {
	// Neither is required here: the key may come from the environment and
	// the model from the call.
	if err := ValidateSettings(provider.OpenRouterSettings{}); err != nil {
		t.Errorf("empty settings: %v", err)
	}
	if err := ValidateSettings(provider.OpenRouterSettings{Model: "gpt-5"}); err == nil {
		t.Error("a model that is set is checked")
	}
}

func TestResolveAPIKeyTrims(t *testing.T) {
	t.Setenv(EnvAPIKey, "  from-the-env\n")
	t.Setenv(EnvCloopAPIKey, "")
	if got := ResolveAPIKey(""); got != "from-the-env" {
		t.Errorf("ResolveAPIKey = %q", got)
	}
	if got := ResolveAPIKey("  configured "); got != "configured" {
		t.Errorf("ResolveAPIKey = %q", got)
	}
	os.Unsetenv(EnvAPIKey)
	if got := ResolveAPIKey(""); got != "" {
		t.Errorf("ResolveAPIKey = %q, want empty", got)
	}
}
