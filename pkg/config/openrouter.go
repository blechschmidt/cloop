package config

import (
	"fmt"
	"strings"

	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/provider/openrouter"
)

// OpenRouterConfig is the openrouter section: OpenRouter's key, the model a
// run uses, the fallback models and provider-routing preferences sent with
// every request, and the attribution headers.
//
//	openrouter:
//	  api_key: sk-or-v1-…              # or OPENROUTER_API_KEY / CLOOP_OPENROUTER_API_KEY
//	  model: anthropic/claude-opus-5.5
//	  models: [openai/gpt-5]           # tried in order when the model fails
//	  provider_prefs:
//	    order: [anthropic, google-vertex]
//	    allow_fallbacks: false
//	    data_collection: deny
//	  referer: https://example.com     # HTTP-Referer
//	  title: Example                   # X-Title
type OpenRouterConfig struct {
	// APIKey is the sk-or-v1-… key. The OPENROUTER_API_KEY and
	// CLOOP_OPENROUTER_API_KEY environment variables override it, the second
	// winning when both are set, and are never written back to the file.
	APIKey string `yaml:"api_key,omitempty"`
	// Model is the model slug runs use, such as anthropic/claude-opus-5.5.
	// OpenRouter has no default model, so a project on OpenRouter needs one.
	Model string `yaml:"model,omitempty"`
	// BaseURL is the API's root; empty means https://openrouter.ai/api/v1.
	// It must be https, or http to a loopback host.
	BaseURL string `yaml:"base_url,omitempty"`
	// Models are fallback model slugs OpenRouter tries, in order, when the
	// model fails.
	Models []string `yaml:"models,omitempty"`
	// ProviderPrefs are OpenRouter's provider-routing preferences, sent with
	// every request as its "provider" object.
	ProviderPrefs provider.OpenRouterRouting `yaml:"provider_prefs,omitempty"`
	// Referer and Title are sent as the HTTP-Referer and X-Title headers,
	// which name the calling app on openrouter.ai. Nothing is sent when they
	// are empty.
	Referer string `yaml:"referer,omitempty"`
	Title   string `yaml:"title,omitempty"`

	// Inference parameters (nil = use the model's default).
	Temperature *float64 `yaml:"temperature,omitempty"`
	TopP        *float64 `yaml:"top_p,omitempty"`
	MaxTokens   int      `yaml:"max_tokens,omitempty"`
}

// Settings returns what the openrouter provider is built from.
func (o OpenRouterConfig) Settings() provider.OpenRouterSettings {
	return provider.OpenRouterSettings{
		APIKey:  o.APIKey,
		BaseURL: o.BaseURL,
		Model:   o.Model,
		Models:  append([]string(nil), o.Models...),
		Routing: o.ProviderPrefs,
		Referer: o.Referer,
		Title:   o.Title,
	}
}

// ValidateOpenRouter is the strict check of the openrouter section, shared by
// `cloop config set`, `cloop config validate` and the provider itself, which
// refuses to start on a section that fails it. It checks what the file holds,
// not whether it is complete: a key may come from the environment, and the
// model from a flag. `cloop config validate` reports a missing model.
func ValidateOpenRouter(o OpenRouterConfig) error {
	if err := openrouter.ValidateSettings(o.Settings()); err != nil {
		return fmt.Errorf("openrouter.%w", err)
	}
	if o.Temperature != nil && (*o.Temperature < 0 || *o.Temperature > 2) {
		return fmt.Errorf("openrouter.temperature is %g; it must be between 0 and 2", *o.Temperature)
	}
	if o.TopP != nil && (*o.TopP < 0 || *o.TopP > 1) {
		return fmt.Errorf("openrouter.top_p is %g; it must be between 0 and 1", *o.TopP)
	}
	if o.MaxTokens < 0 {
		return fmt.Errorf("openrouter.max_tokens is %d; it must be 0 (the model's default) or more", o.MaxTokens)
	}
	return nil
}

// OpenRouterKeyFromEnv reports whether the environment supplies an OpenRouter
// key, for the commands that pick a provider from the keys they find.
func OpenRouterKeyFromEnv() bool {
	return strings.TrimSpace(openrouter.ResolveAPIKey("")) != ""
}
