package provider

// OpenRouterSettings carries config.yaml's openrouter section to the
// openrouter factory. It is a plain struct here for the reason
// BackgroundPolicyConfig is one: a provider must compile without the
// configuration package. pkg/provider/openrouter validates it.
type OpenRouterSettings struct {
	// APIKey is the sk-or-v1-… key. Empty falls back to the
	// CLOOP_OPENROUTER_API_KEY and then the OPENROUTER_API_KEY environment
	// variable.
	APIKey string
	// BaseURL is the API's root. Empty means https://openrouter.ai/api/v1.
	BaseURL string
	// Model is the model slug ("anthropic/claude-opus-5.5") a call that names
	// no model uses: openrouter.model.
	Model string
	// Models are fallback model slugs. OpenRouter tries them in order when the
	// call's own model fails: it is down, rate-limited, refuses the prompt or
	// cannot fit it.
	Models []string
	// Routing is sent as the request's provider-routing preferences.
	Routing OpenRouterRouting
	// Referer and Title are sent as the HTTP-Referer and X-Title attribution
	// headers, which name the calling app on openrouter.ai. Nothing is sent
	// for an empty one.
	Referer string
	Title   string
}

// OpenRouterRouting is OpenRouter's provider-routing preference object: which
// of the providers that serve a model may take a request, and in what order.
// The field names are OpenRouter's own, in the request body and in
// config.yaml's openrouter.provider_prefs alike. The zero value sets no
// preference, and the request then carries none.
type OpenRouterRouting struct {
	// Order lists provider slugs ("anthropic", "deepinfra/turbo") to try
	// first, in order.
	Order []string `json:"order,omitempty" yaml:"order,omitempty"`
	// Only restricts the request to these providers.
	Only []string `json:"only,omitempty" yaml:"only,omitempty"`
	// Ignore keeps the request away from these providers.
	Ignore []string `json:"ignore,omitempty" yaml:"ignore,omitempty"`
	// AllowFallbacks set to false stops OpenRouter from trying providers
	// other than those in Order. Unset leaves OpenRouter's default, true.
	AllowFallbacks *bool `json:"allow_fallbacks,omitempty" yaml:"allow_fallbacks,omitempty"`
	// RequireParameters set to true sends a request only to providers that
	// support every parameter in it.
	RequireParameters *bool `json:"require_parameters,omitempty" yaml:"require_parameters,omitempty"`
	// DataCollection "deny" keeps requests away from providers that store
	// prompts or may train on them. "allow" is OpenRouter's default.
	DataCollection string `json:"data_collection,omitempty" yaml:"data_collection,omitempty"`
	// ZDR set to true sends requests only to endpoints that retain no data.
	ZDR *bool `json:"zdr,omitempty" yaml:"zdr,omitempty"`
	// Sort ranks providers by "price", "throughput" or "latency" instead of
	// OpenRouter's load balancing.
	Sort string `json:"sort,omitempty" yaml:"sort,omitempty"`
	// MaxPrice is the most a request may cost. OpenRouter refuses it when no
	// provider is that cheap.
	MaxPrice *OpenRouterMaxPrice `json:"max_price,omitempty" yaml:"max_price,omitempty"`
}

// OpenRouterMaxPrice caps a request's price, in US dollars per million
// tokens.
type OpenRouterMaxPrice struct {
	Prompt     *float64 `json:"prompt,omitempty" yaml:"prompt,omitempty"`
	Completion *float64 `json:"completion,omitempty" yaml:"completion,omitempty"`
}

// IsZero reports whether r sets no preference at all. yaml.v3 calls it to
// leave an unset provider_prefs out of config.yaml, and the provider to leave
// the "provider" object out of a request.
func (r OpenRouterRouting) IsZero() bool {
	return len(r.Order) == 0 && len(r.Only) == 0 && len(r.Ignore) == 0 &&
		r.AllowFallbacks == nil && r.RequireParameters == nil && r.ZDR == nil &&
		r.DataCollection == "" && r.Sort == "" &&
		(r.MaxPrice == nil || (r.MaxPrice.Prompt == nil && r.MaxPrice.Completion == nil))
}
