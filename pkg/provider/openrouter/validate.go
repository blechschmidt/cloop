package openrouter

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/blechschmidt/cloop/pkg/cloudmeta"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/redact"
	"github.com/blechschmidt/cloop/pkg/tlsconf"
)

// Bounds on what the openrouter settings may hold. Every one of these values
// goes into each request's body or headers.
const (
	// MaxModelSlugLen bounds a model slug.
	MaxModelSlugLen = 200
	// MaxFallbackModels bounds the fallback list. OpenRouter documents no
	// limit; each entry is one more model a failing request may be billed on.
	MaxFallbackModels = 10
	// MaxProviderSlugs bounds each provider list in the routing preferences.
	MaxProviderSlugs = 32
	// MaxProviderSlugLen bounds one provider slug.
	MaxProviderSlugLen = 64
	// MaxBaseURLLen, MaxRefererLen and MaxTitleLen bound the base URL and the
	// attribution headers.
	MaxBaseURLLen = 512
	MaxRefererLen = 512
	MaxTitleLen   = 100
	// MaxPricePerMillion bounds max_price, which is in US dollars per million
	// tokens. No model costs anything near it; a larger value is a typo.
	MaxPricePerMillion = 100_000
)

// modelSlugRe is an OpenRouter model ID: author/model, optionally led by "~"
// (an alias for the newest model of a family) and followed by variants
// (":free", ":nitro", or both). "anthropic/claude-opus-5.5", "openai/gpt-5",
// "~anthropic/claude-sonnet-latest", "meta-llama/llama-3.3-70b-instruct:free".
var modelSlugRe = regexp.MustCompile(`^~?[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*(:[A-Za-z0-9][A-Za-z0-9._-]*)*$`)

// providerSlugRe is a provider slug in the routing preferences: a provider,
// then optionally a variant, region and tier ("anthropic", "deepinfra/turbo",
// "google-vertex/us-east5", "baseten/fp4/us").
var providerSlugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*){0,3}$`)

// DataCollection and Sort values the routing preferences accept.
var (
	dataCollectionValues = []string{"allow", "deny"}
	sortValues           = []string{"price", "throughput", "latency", "exacto"}
)

// ValidateModel reports whether slug is an OpenRouter model ID. A bare model
// name such as "claude-opus-5-5", Anthropic's own ID, is refused with the form
// to use instead: OpenRouter needs the author in front, and writes the version
// with a dot (anthropic/claude-opus-5.5).
func ValidateModel(slug string) error {
	switch {
	case slug == "":
		return errors.New("the model is empty")
	case len(slug) > MaxModelSlugLen:
		return fmt.Errorf("the model is %d bytes, at most %d", len(slug), MaxModelSlugLen)
	case modelSlugRe.MatchString(slug):
		return nil
	case !strings.Contains(slug, "/") && strings.IndexFunc(slug, notSlugRune) < 0:
		return fmt.Errorf("model %s has no author: OpenRouter names models author/model, such as "+
			"anthropic/claude-opus-5.5 or openai/gpt-5", quote(slug))
	default:
		return fmt.Errorf("model %s is not an OpenRouter model slug (author/model with letters, digits, "+
			". _ -, optionally led by ~ and followed by :variant), such as anthropic/claude-opus-5.5", quote(slug))
	}
}

func notSlugRune(r rune) bool {
	return !(r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-' || r == ':'))
}

// ValidateModels checks the fallback list: each entry a slug, no repeats,
// at most MaxFallbackModels.
func ValidateModels(models []string) error {
	if len(models) > MaxFallbackModels {
		return fmt.Errorf("models lists %d fallback models, at most %d", len(models), MaxFallbackModels)
	}
	seen := make(map[string]bool, len(models))
	for i, m := range models {
		if err := ValidateModel(m); err != nil {
			return fmt.Errorf("models[%d]: %w", i, err)
		}
		if seen[m] {
			return fmt.Errorf("models[%d]: %s is listed twice", i, quote(m))
		}
		seen[m] = true
	}
	return nil
}

// ValidateBaseURL checks the API root the key is sent to. Empty means the
// default. It must be https, or http to a loopback host (a local gateway or a
// test server): the key is in every request's Authorization header, and plain
// http beyond the machine would send it over the network unencrypted. A URL
// with a user name or password, a query or a fragment is refused, since the
// request paths are appended to it, and so is a cloud metadata service.
func ValidateBaseURL(raw string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > MaxBaseURLLen {
		return fmt.Errorf("base_url is %d bytes, at most %d", len(raw), MaxBaseURLLen)
	}
	if strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return errors.New("base_url holds a space or control character")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.Opaque != "" {
		return fmt.Errorf("base_url %s is not an absolute https URL", quote(raw))
	}
	if u.User != nil {
		return errors.New("base_url carries a user name or password; the key goes in openrouter.api_key")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("base_url %s has a query or a fragment; it must be the API's root, such as %s",
			quote(u.Redacted()), DefaultBaseURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !tlsconf.IsLoopbackHost(u.Hostname()) {
			return fmt.Errorf("base_url %s is plain http to %s, which is not a loopback address: the API key "+
				"would cross the network unencrypted; use https", quote(u.Redacted()), quote(u.Hostname()))
		}
	default:
		return fmt.Errorf("base_url %s is not an https URL", quote(u.Redacted()))
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		if svc, ok := cloudmeta.LookupDialed(a); ok {
			return fmt.Errorf("base_url points at the cloud metadata service %s, which is never sent the key",
				svc.Describe())
		}
	}
	return nil
}

// ValidateReferer checks the HTTP-Referer attribution value: an absolute
// http(s) URL, the address of the site or app making the calls.
func ValidateReferer(v string) error {
	if v == "" {
		return nil
	}
	if len(v) > MaxRefererLen {
		return fmt.Errorf("referer is %d bytes, at most %d", len(v), MaxRefererLen)
	}
	if strings.IndexFunc(v, func(r rune) bool { return r > unicode.MaxASCII || unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return errors.New("referer must be a URL in printable ASCII, without spaces")
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || (!strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http")) {
		return fmt.Errorf("referer %s is not an absolute http(s) URL, such as https://example.com", quote(v))
	}
	if u.User != nil {
		return errors.New("referer carries a user name or password")
	}
	return nil
}

// ValidateTitle checks the X-Title attribution value: printable ASCII, since
// it is sent as a header.
func ValidateTitle(v string) error {
	if v == "" {
		return nil
	}
	if len(v) > MaxTitleLen {
		return fmt.Errorf("title is %d bytes, at most %d", len(v), MaxTitleLen)
	}
	for _, r := range v {
		if r < 0x20 || r > 0x7e {
			return errors.New("title must be printable ASCII: it is sent as an HTTP header")
		}
	}
	if strings.TrimSpace(v) != v {
		return errors.New("title starts or ends with a space")
	}
	return nil
}

// ValidateRouting checks the provider-routing preferences against the values
// OpenRouter accepts. The request carries them as they are, and OpenRouter
// refuses a request whose preferences it does not know.
func ValidateRouting(r provider.OpenRouterRouting) error {
	for _, list := range []struct {
		name  string
		slugs []string
	}{{"order", r.Order}, {"only", r.Only}, {"ignore", r.Ignore}} {
		if err := validateProviderSlugs(list.name, list.slugs); err != nil {
			return err
		}
	}
	if r.DataCollection != "" && !contains(dataCollectionValues, r.DataCollection) {
		return fmt.Errorf("data_collection %s is not %s", quote(r.DataCollection), strings.Join(dataCollectionValues, " or "))
	}
	if r.Sort != "" && !contains(sortValues, r.Sort) {
		return fmt.Errorf("sort %s is not one of %s", quote(r.Sort), strings.Join(sortValues, ", "))
	}
	for _, only := range r.Only {
		if contains(r.Ignore, only) {
			return fmt.Errorf("provider %s is in both only and ignore", quote(only))
		}
	}
	if mp := r.MaxPrice; mp != nil {
		for _, p := range []struct {
			name string
			v    *float64
		}{{"max_price.prompt", mp.Prompt}, {"max_price.completion", mp.Completion}} {
			if p.v == nil {
				continue
			}
			if math.IsNaN(*p.v) || math.IsInf(*p.v, 0) || *p.v < 0 || *p.v > MaxPricePerMillion {
				return fmt.Errorf("%s is %v; it is US dollars per million tokens, from 0 to %d", p.name, *p.v, MaxPricePerMillion)
			}
		}
	}
	return nil
}

func validateProviderSlugs(field string, slugs []string) error {
	if len(slugs) > MaxProviderSlugs {
		return fmt.Errorf("%s lists %d providers, at most %d", field, len(slugs), MaxProviderSlugs)
	}
	seen := make(map[string]bool, len(slugs))
	for i, s := range slugs {
		if len(s) > MaxProviderSlugLen || !providerSlugRe.MatchString(s) {
			return fmt.Errorf("%s[%d]: %s is not a provider slug, such as anthropic, deepinfra/turbo or "+
				"google-vertex/us-east5", field, i, quote(s))
		}
		if seen[s] {
			return fmt.Errorf("%s[%d]: %s is listed twice", field, i, quote(s))
		}
		seen[s] = true
	}
	return nil
}

// ValidateSettings checks everything in the settings that reaches a request
// or a header. It does not require a key or a model: either may come from
// elsewhere (the environment, or the call), and New and Complete say so when
// neither does.
func ValidateSettings(s provider.OpenRouterSettings) error {
	if err := ValidateBaseURL(s.BaseURL); err != nil {
		return err
	}
	if s.Model != "" {
		if err := ValidateModel(s.Model); err != nil {
			return err
		}
	}
	if err := ValidateModels(s.Models); err != nil {
		return err
	}
	if err := ValidateRouting(s.Routing); err != nil {
		return fmt.Errorf("provider_prefs: %w", err)
	}
	if err := ValidateReferer(s.Referer); err != nil {
		return err
	}
	if err := ValidateTitle(s.Title); err != nil {
		return err
	}
	return validateKey(s.APIKey)
}

// validateKey refuses a key that cannot be sent as a header value. It never
// quotes the key.
func validateKey(key string) error {
	if strings.IndexFunc(strings.TrimSpace(key), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r > unicode.MaxASCII
	}) >= 0 {
		return errors.New("api_key holds a space, a line break or a character that is not ASCII; " +
			"it was probably pasted with something else")
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// quote renders a value for an error message: credentials scrubbed, since a
// key pasted into the wrong field is exactly the kind of value that reaches
// one, and cut to a length a message can carry.
func quote(v string) string {
	v = redact.Scrub(v)
	const max = 80
	if len(v) > max {
		v = v[:max] + "…"
	}
	return fmt.Sprintf("%q", v)
}
