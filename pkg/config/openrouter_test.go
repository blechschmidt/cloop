package config

// The openrouter section (Task 20549): its key from either environment
// variable and never written back, its values checked by every writer, and
// nothing in the file for a project that does not use it.

import (
	"math/rand/v2"
	"os"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
	"github.com/blechschmidt/cloop/pkg/redact/redacttest"
)

// Keys are built when the tests run, so none is a literal in the source.
var (
	fileKey  = redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 10)))
	plainKey = redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 11)))
	cloopKey = redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 12)))
	typedKey = redacttest.OpenRouterKey(rand.New(rand.NewPCG(20549, 13)))
)

func seedOpenRouter(t *testing.T, key string) string {
	t.Helper()
	dir := t.TempDir()
	cfg := Default()
	cfg.Provider = "openrouter"
	cfg.OpenRouter = OpenRouterConfig{APIKey: key, Model: "anthropic/claude-opus-5.5"}
	if err := Save(dir, cfg); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return dir
}

func TestOpenRouterKeyFromTheEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name               string
		file, plain, cloop string
		want               string
	}{
		{"file only", fileKey, "", "", fileKey},
		{"OPENROUTER_API_KEY over the file", fileKey, plainKey, "", plainKey},
		{"CLOOP_OPENROUTER_API_KEY over the file", fileKey, "", cloopKey, cloopKey},
		{"CLOOP_OPENROUTER_API_KEY over OPENROUTER_API_KEY", fileKey, plainKey, cloopKey, cloopKey},
		{"both, and nothing in the file", "", plainKey, cloopKey, cloopKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := seedOpenRouter(t, tc.file)
			t.Setenv(openrouter.EnvAPIKey, tc.plain)
			t.Setenv(openrouter.EnvCloopAPIKey, tc.cloop)

			loaded, err := Load(dir)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if loaded.OpenRouter.APIKey != tc.want {
				t.Fatalf("the key in force is not the expected one")
			}
			// An unrelated change, saved the way every writer saves.
			loaded.OpenRouter.Title = "cloop"
			if err := Save(dir, loaded); err != nil {
				t.Fatalf("save: %v", err)
			}
			raw := readRawConfig(t, dir)
			for _, envKey := range []string{tc.plain, tc.cloop} {
				if envKey != "" && strings.Contains(raw, envKey) {
					t.Fatalf("a key from the environment was written into config.yaml")
				}
			}
			if tc.file != "" && !strings.Contains(raw, tc.file) {
				t.Errorf("the file's own key was lost:\n%s", raw)
			}
			if !strings.Contains(raw, "title: cloop") {
				t.Errorf("the unrelated change was not saved:\n%s", raw)
			}
		})
	}
}

// TestOpenRouterKeyTypedOverTheEnvironmentIsSaved is the other half: a key
// somebody sets on a machine that also exports one is theirs to save.
func TestOpenRouterKeyTypedOverTheEnvironmentIsSaved(t *testing.T) {
	dir := seedOpenRouter(t, fileKey)
	t.Setenv(openrouter.EnvAPIKey, plainKey)
	t.Setenv(openrouter.EnvCloopAPIKey, cloopKey)
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	loaded.OpenRouter.APIKey = typedKey
	if err := Save(dir, loaded); err != nil {
		t.Fatalf("save: %v", err)
	}
	raw := readRawConfig(t, dir)
	if !strings.Contains(raw, typedKey) || strings.Contains(raw, plainKey) || strings.Contains(raw, cloopKey) {
		t.Fatalf("config.yaml does not hold exactly the typed key")
	}
}

func TestOpenRouterSectionRoundTrip(t *testing.T) {
	dir := t.TempDir()
	no, yes := false, true
	price := 12.5
	cfg := Default()
	cfg.OpenRouter = OpenRouterConfig{
		Model:  "anthropic/claude-opus-5.5",
		Models: []string{"openai/gpt-5", "google/gemini-3.1-pro-preview"},
		ProviderPrefs: provider.OpenRouterRouting{
			Order: []string{"anthropic", "google-vertex"}, AllowFallbacks: &no, DataCollection: "deny",
			ZDR: &yes, Sort: "price", MaxPrice: &provider.OpenRouterMaxPrice{Completion: &price},
		},
		Referer: "https://cloop.example",
		Title:   "cloop",
	}
	if err := Save(dir, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	raw := readRawConfig(t, dir)
	for _, want := range []string{"openrouter:", "provider_prefs:", "allow_fallbacks: false", "data_collection: deny",
		"zdr: true", "max_price:", "completion: 12.5"} {
		if !strings.Contains(raw, want) {
			t.Errorf("config.yaml lacks %q:\n%s", want, raw)
		}
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	got := loaded.OpenRouter.Settings()
	if got.Model != cfg.OpenRouter.Model || len(got.Models) != 2 || got.Routing.AllowFallbacks == nil ||
		*got.Routing.AllowFallbacks || got.Routing.DataCollection != "deny" || got.Routing.MaxPrice == nil ||
		*got.Routing.MaxPrice.Completion != 12.5 || got.Referer != "https://cloop.example" || got.Title != "cloop" {
		t.Errorf("settings after a round trip: %+v", got)
	}
	// Settings is a copy: the provider cannot change the config's list.
	got.Models[0] = "changed/model"
	if loaded.OpenRouter.Models[0] != "openai/gpt-5" {
		t.Error("Settings shares the config's fallback list")
	}
}

func TestOpenRouterSectionAbsentWhenUnused(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, Default()); err != nil {
		t.Fatalf("save: %v", err)
	}
	if raw := readRawConfig(t, dir); strings.Contains(raw, "openrouter") {
		t.Errorf("a config that does not use OpenRouter mentions it:\n%s", raw)
	}
}

func TestValidateOpenRouter(t *testing.T) {
	temp := 2.5
	for _, tc := range []struct {
		name  string
		o     OpenRouterConfig
		inErr string
	}{
		{"empty", OpenRouterConfig{}, ""},
		{"complete", OpenRouterConfig{APIKey: fileKey, Model: "openai/gpt-5", Models: []string{"anthropic/claude-opus-5.5"},
			ProviderPrefs: provider.OpenRouterRouting{DataCollection: "deny"}, BaseURL: "https://openrouter.ai/api/v1"}, ""},
		{"a bare model", OpenRouterConfig{Model: "gpt-5"}, "openrouter.model"},
		{"plain http beyond the machine", OpenRouterConfig{BaseURL: "http://gateway.example/v1"}, "openrouter.base_url"},
		{"a bad fallback", OpenRouterConfig{Models: []string{"gpt-4o"}}, "openrouter.models[0]"},
		{"a bad preference", OpenRouterConfig{ProviderPrefs: provider.OpenRouterRouting{Sort: "random"}}, "openrouter.provider_prefs"},
		{"a bad title", OpenRouterConfig{Title: "a\nb"}, "openrouter.title"},
		{"a temperature out of range", OpenRouterConfig{Temperature: &temp}, "openrouter.temperature"},
		{"negative max tokens", OpenRouterConfig{MaxTokens: -1}, "openrouter.max_tokens"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateOpenRouter(tc.o)
			if tc.inErr == "" {
				if err != nil {
					t.Fatalf("ValidateOpenRouter: %v", err)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), tc.inErr) {
				t.Fatalf("ValidateOpenRouter = %v, want an error starting %q", err, tc.inErr)
			}
			// ValidateNumeric, which `cloop config set` runs before a save,
			// refuses the same section.
			cfg := Default()
			cfg.OpenRouter = tc.o
			if err := cfg.ValidateNumeric(); err == nil {
				t.Error("ValidateNumeric accepted it")
			}
		})
	}
}

func TestOpenRouterKeyFromEnvReportsEitherVariable(t *testing.T) {
	t.Setenv(openrouter.EnvAPIKey, "")
	t.Setenv(openrouter.EnvCloopAPIKey, "")
	if OpenRouterKeyFromEnv() {
		t.Fatal("no variable set")
	}
	t.Setenv(openrouter.EnvCloopAPIKey, cloopKey)
	if !OpenRouterKeyFromEnv() {
		t.Fatal("CLOOP_OPENROUTER_API_KEY not seen")
	}
	os.Unsetenv(openrouter.EnvCloopAPIKey)
	t.Setenv(openrouter.EnvAPIKey, plainKey)
	if !OpenRouterKeyFromEnv() {
		t.Fatal("OPENROUTER_API_KEY not seen")
	}
}
