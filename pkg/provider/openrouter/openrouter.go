// Package openrouter is the provider for OpenRouter (https://openrouter.ai),
// which serves models from many vendors behind one key and the OpenAI
// chat-completions protocol.
//
// The wire format is pkg/provider/openai's, and the stream is read with
// pkg/provider's SSE reader. What is OpenRouter's own is here: model slugs and
// the fallback models tried after them, provider-routing preferences, the
// attribution headers, the error codes and what each means for a retry, the
// cost every response reports, and the key endpoint `cloop doctor` asks.
//
// Every request carries the key in its Authorization header, so the base URL
// is checked before anything is sent (https, or http to a loopback host), and
// no error this package returns contains the key or anything shaped like a
// credential.
package openrouter

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/provider/openai"
)

const (
	// ProviderName is the name the provider is registered and configured as.
	ProviderName = "openrouter"
	// DefaultBaseURL is OpenRouter's API root.
	DefaultBaseURL = "https://openrouter.ai/api/v1"
	// EnvAPIKey and EnvCloopAPIKey supply the key when the settings hold
	// none. The cloop-specific one wins, so a shell that exports a key for
	// other tools does not decide which account cloop spends.
	EnvAPIKey      = "OPENROUTER_API_KEY"
	EnvCloopAPIKey = "CLOOP_OPENROUTER_API_KEY"

	// EnvRelayURL and EnvRelayToken are how a run in a sandbox reaches
	// OpenRouter through the hub's model relay (Task 20550): the relay's
	// address — OpenRouter's API root as the relay serves it — and the run's
	// session token, which the relay replaces with the person's key on its
	// way upstream. When they are set they are the provider's base URL and
	// key, whatever the settings and the other variables say, so the token
	// goes to the relay and nowhere else; one without the other is refused.
	// EnvRelayCA, when set, holds the certificates (PEM) of the CA the hub
	// issued the relay's certificate under, which the provider then trusts
	// for the relay — and the relay is all it talks to.
	EnvRelayURL   = "CLOOP_OPENROUTER_RELAY_URL"
	EnvRelayToken = "CLOOP_OPENROUTER_RELAY_TOKEN"
	EnvRelayCA    = "CLOOP_OPENROUTER_RELAY_CA"

	// EnvBaseURL, when set, is the API root the key is sent to, whatever the
	// settings say. A hub with single sign-on sets it on a person's run on its
	// own host (Task 20550), so the person's key goes where the hub's
	// administrator decided, never where a project's config.yaml points it.
	// The relay's variables win over it.
	EnvBaseURL = "CLOOP_OPENROUTER_BASE_URL"

	// MaxRelayCACerts bounds EnvRelayCA: the hub's CA, and while it is being
	// rotated the one replacing it or the one it replaced.
	MaxRelayCACerts = 2
	// maxRelayCABytes bounds EnvRelayCA's PEM.
	maxRelayCABytes = 64 << 10

	// defaultTimeout bounds a call whose options set no timeout.
	defaultTimeout = 10 * time.Minute
)

// Provider calls OpenRouter's chat completions API. It is safe for
// concurrent use: nothing in it changes after New.
type Provider struct {
	apiKey  string
	baseURL string
	model   string
	models  []string
	routing *provider.OpenRouterRouting
	referer string
	title   string
	client  *http.Client
	// retry is the retry and breaker policy every call goes through: the
	// defaults, under the provider's own breaker.
	retry provider.RetryConfig
	// relayed: the provider talks to the hub's model relay (EnvRelayURL),
	// which holds the key; apiKey is the run's relay session token.
	relayed bool
}

// ResolveAPIKey returns the key a provider built with configured uses: the
// configured key, else CLOOP_OPENROUTER_API_KEY, else OPENROUTER_API_KEY.
func ResolveAPIKey(configured string) string {
	for _, v := range []string{configured, os.Getenv(EnvCloopAPIKey), os.Getenv(EnvAPIKey)} {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// New returns a provider for the settings, or an error naming the first
// setting that cannot be used. Everything that reaches a request or a header
// is checked here rather than at the first call, the base URL above all: a
// URL that would carry the key off the machine unencrypted is refused before
// any request is made.
func New(s provider.OpenRouterSettings) (*Provider, error) {
	if err := ValidateSettings(s); err != nil {
		return nil, fmt.Errorf("openrouter: %w", err)
	}
	relay, err := relayFromEnv()
	if err != nil {
		return nil, fmt.Errorf("openrouter: %w", err)
	}
	key := ResolveAPIKey(s.APIKey)
	base := strings.TrimRight(s.BaseURL, "/")
	if pinned := strings.TrimSpace(os.Getenv(EnvBaseURL)); pinned != "" {
		if err := ValidateBaseURL(pinned); err != nil {
			return nil, fmt.Errorf("openrouter: %s: %w", EnvBaseURL, err)
		}
		base = strings.TrimRight(pinned, "/")
	}
	client := provider.NewHTTPClient()
	if relay != nil {
		// The hub's relay holds the key; the run holds a token worth only its
		// own calls, and it goes to the relay and nowhere else.
		key, base = relay.token, relay.url
		if relay.roots != nil {
			client = provider.NewHTTPClientTrusting(relay.roots)
		}
	}
	if key == "" {
		return nil, ErrNoAPIKey
	}
	if err := validateKey(key); err != nil {
		return nil, fmt.Errorf("openrouter: %w", err)
	}
	if base == "" {
		base = DefaultBaseURL
	}
	p := &Provider{
		apiKey:  key,
		baseURL: base,
		model:   s.Model,
		models:  append([]string(nil), s.Models...),
		referer: s.Referer,
		title:   s.Title,
		client:  client,
		retry:   provider.RetryConfig{BreakerKey: ProviderName},
		relayed: relay != nil,
	}
	if !s.Routing.IsZero() {
		r := s.Routing
		p.routing = &r
	}
	return p, nil
}

// Name returns "openrouter".
func (p *Provider) Name() string { return ProviderName }

// Relayed reports whether the provider reaches OpenRouter through the hub's
// model relay (EnvRelayURL), which holds the key.
func (p *Provider) Relayed() bool { return p.relayed }

// relayEnv is the hub's model relay as a sandbox's environment names it.
type relayEnv struct {
	url, token string
	// roots, when the hub issued the relay's certificate itself, are the
	// CAs it is verified with instead of the system's.
	roots *x509.CertPool
}

// relayFromEnv reads EnvRelayURL, EnvRelayToken and EnvRelayCA: nil when none
// is set, and an error for a relay named in part — a token with no address is
// never sent to the default one, and an address with no token is no relay.
func relayFromEnv() (*relayEnv, error) {
	url := strings.TrimSpace(os.Getenv(EnvRelayURL))
	token := strings.TrimSpace(os.Getenv(EnvRelayToken))
	ca := os.Getenv(EnvRelayCA)
	if url == "" && token == "" && strings.TrimSpace(ca) == "" {
		return nil, nil
	}
	switch {
	case url == "":
		return nil, fmt.Errorf("%s is set without %s: the run's relay session names no relay, and its token "+
			"is sent nowhere else", nonEmpty(EnvRelayToken, token, EnvRelayCA), EnvRelayURL)
	case token == "":
		return nil, fmt.Errorf("%s is set without %s: the hub's model relay accepts only the run's session "+
			"token", EnvRelayURL, EnvRelayToken)
	}
	if err := ValidateBaseURL(url); err != nil {
		return nil, fmt.Errorf("%s: %w", EnvRelayURL, err)
	}
	r := &relayEnv{url: strings.TrimRight(url, "/"), token: token}
	if strings.TrimSpace(ca) != "" {
		roots, err := relayRoots([]byte(ca))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", EnvRelayCA, err)
		}
		r.roots = roots
	}
	return r, nil
}

// nonEmpty names the first variable whose value is set.
func nonEmpty(name, value, other string) string {
	if value != "" {
		return name
	}
	return other
}

// relayRoots parses the relay's CA bundle: one or two CA certificates, and
// nothing else — a private key in the variable would be a mistake upstream,
// and is refused rather than ignored.
func relayRoots(pemData []byte) (*x509.CertPool, error) {
	if len(pemData) > maxRelayCABytes {
		return nil, fmt.Errorf("the bundle is %d bytes, at most %d", len(pemData), maxRelayCABytes)
	}
	pool := x509.NewCertPool()
	n := 0
	rest := pemData
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the bundle holds a %q block; only CA certificates belong in it", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("a certificate in the bundle does not parse: %w", err)
		}
		if !cert.IsCA {
			return nil, errors.New("a certificate in the bundle is not a CA's")
		}
		if n++; n > MaxRelayCACerts {
			return nil, fmt.Errorf("the bundle holds more than %d certificates", MaxRelayCACerts)
		}
		pool.AddCert(cert)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("the bundle holds something that is not PEM")
	}
	if n == 0 {
		return nil, errors.New("the bundle holds no certificate")
	}
	return pool, nil
}

// DefaultModel returns the model the settings name, which a call that names
// none uses. It is empty when they name none: OpenRouter has no default
// model, and picking one would pick what the account is billed for.
func (p *Provider) DefaultModel() string { return p.model }

// request is the chat completions request body. Messages are the OpenAI
// wire format's; the rest is OpenRouter's.
type request struct {
	Model    string           `json:"model"`
	Models   []string         `json:"models,omitempty"`
	Messages []openai.Message `json:"messages"`
	Stream   bool             `json:"stream,omitempty"`
	// MaxCompletionTokens is OpenRouter's current name for max_tokens.
	MaxCompletionTokens int                         `json:"max_completion_tokens,omitempty"`
	Temperature         *float64                    `json:"temperature,omitempty"`
	TopP                *float64                    `json:"top_p,omitempty"`
	FrequencyPenalty    *float64                    `json:"frequency_penalty,omitempty"`
	Reasoning           *reasoning                  `json:"reasoning,omitempty"`
	Provider            *provider.OpenRouterRouting `json:"provider,omitempty"`
}

// reasoning asks a reasoning model to think first: either an effort level or
// a token budget, never both, which OpenRouter refuses.
type reasoning struct {
	Effort    string `json:"effort,omitempty"`
	MaxTokens int    `json:"max_tokens,omitempty"`
}

// completion is a response, or one chunk of a streamed one. Model names the
// model that answered, a fallback included, which is the one it is billed on.
type completion struct {
	Model   string          `json:"model"`
	Choices []openai.Choice `json:"choices"`
	Usage   *usage          `json:"usage"`
	Error   *errorObject    `json:"error"`
}

// usage is the OpenAI usage object with what OpenRouter adds: the cost of the
// call in credits, which are US dollars.
type usage struct {
	openai.Usage
	Cost        money        `json:"cost"`
	IsBYOK      bool         `json:"is_byok"`
	CostDetails *costDetails `json:"cost_details"`
}

// costDetails breaks the cost down.
type costDetails struct {
	// UpstreamInferenceCost is what the model's provider charged a key the
	// account brought itself (BYOK); Cost is then only OpenRouter's fee.
	UpstreamInferenceCost money `json:"upstream_inference_cost"`
}

// money is a cost in US dollars: a JSON number, or a number written as a
// string. Anything else, null and a negative or infinite amount included,
// is no amount at all, and never a zero: a cost booked as zero is a call the
// budget never sees.
type money struct {
	usd float64
	ok  bool
}

// UnmarshalJSON reads the amount, and never fails: a cost in a shape this
// code does not know is no report, not a reason to drop the answer.
func (m *money) UnmarshalJSON(b []byte) error {
	*m = money{}
	s := strings.TrimSpace(string(b))
	if unquoted, err := strconv.Unquote(s); err == nil {
		s = strings.TrimSpace(unquoted)
	}
	if v, err := strconv.ParseFloat(s, 64); err == nil && validCost(v) {
		*m = money{usd: v, ok: true}
	}
	return nil
}

// applyTo copies the token counts and the reported cost onto r.
func (u *usage) applyTo(r *provider.Result) {
	if u == nil {
		return
	}
	u.Usage.ApplyTo(r)
	if !u.Cost.ok {
		return
	}
	total := u.Cost.usd
	if u.IsBYOK && u.CostDetails != nil && u.CostDetails.UpstreamInferenceCost.ok {
		total += u.CostDetails.UpstreamInferenceCost.usd
	}
	r.CostUSD, r.CostReported = total, true
}

func validCost(v float64) bool { return v >= 0 && !math.IsInf(v, 0) && !math.IsNaN(v) }

// decode unmarshals data into v, tolerating a field of an unexpected type,
// which encoding/json skips while it decodes the rest. An answer whose usage
// carries a field in a shape this code does not expect is still an answer,
// and its tokens must not be dropped for it.
func decode(data []byte, v any) error {
	err := json.Unmarshal(data, v)
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return nil
	}
	return err
}

// Complete sends prompt to the model the options name, or to the settings'
// model, with the settings' fallbacks and routing preferences. It streams when
// opts.OnToken is set.
func (p *Provider) Complete(ctx context.Context, prompt string, opts provider.Options) (*provider.Result, error) {
	model := strings.TrimSpace(opts.Model)
	if model == "" {
		model = p.model
	}
	if model == "" {
		return nil, ErrNoModel
	}
	if err := ValidateModel(model); err != nil {
		return nil, fmt.Errorf("openrouter: %w", err)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	data, err := json.Marshal(p.request(model, prompt, opts))
	if err != nil {
		return nil, fmt.Errorf("openrouter: encoding the request: %w", err)
	}
	start := time.Now()
	result := &provider.Result{Provider: ProviderName, Model: model}
	if opts.OnToken != nil {
		err = p.stream(ctx, data, result, opts.OnToken)
	} else {
		err = p.complete(ctx, data, result)
	}
	if err != nil {
		return nil, err
	}
	result.Duration = time.Since(start)
	return result, nil
}

// request builds the body for one call.
func (p *Provider) request(model, prompt string, opts provider.Options) request {
	req := request{
		Model: model,
		// OpenRouter passes a system message on to every model, converting it
		// for those without a system role, so it is always sent.
		Messages:            openai.Messages(opts.SystemPrompt, prompt, true),
		Stream:              opts.OnToken != nil,
		MaxCompletionTokens: opts.MaxTokens,
		Temperature:         opts.Temperature,
		TopP:                opts.TopP,
		FrequencyPenalty:    opts.FrequencyPenalty,
		Provider:            p.routing,
	}
	for _, m := range p.models {
		if m != model {
			req.Models = append(req.Models, m)
		}
	}
	// cloop's effort levels are OpenRouter's own: low, medium, high, xhigh and
	// max. A model that does not reason ignores the setting.
	effort := ""
	if provider.ValidEffort(opts.Effort) {
		effort = opts.Effort
	}
	switch {
	case opts.ExtendedThinking && opts.ThinkingBudget > 0:
		req.Reasoning = &reasoning{MaxTokens: opts.ThinkingBudget}
	case opts.ExtendedThinking && effort == "":
		req.Reasoning = &reasoning{Effort: "high"}
	case effort != "":
		req.Reasoning = &reasoning{Effort: effort}
	}
	return req
}

// post sends one request to the chat completions endpoint.
func (p *Provider) post(ctx context.Context, body []byte, stream bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("openrouter: building the request: %w", err)
	}
	p.setHeaders(req)
	req.Header.Set("Content-Type", "application/json")
	if stream {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, p.transportError("request failed", err)
	}
	return resp, nil
}

// setHeaders adds the key and the attribution headers. The title goes in both
// the header OpenRouter has always read, X-Title, and the name its current
// examples use, X-OpenRouter-Title.
func (p *Provider) setHeaders(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+p.apiKey)
	if p.referer != "" {
		req.Header.Set("HTTP-Referer", p.referer)
	}
	if p.title != "" {
		req.Header.Set("X-Title", p.title)
		req.Header.Set("X-OpenRouter-Title", p.title)
	}
}

// transportError wraps an error that is not OpenRouter's answer: a dial, a
// TLS handshake or a read that failed, or the call's context ending. The cause
// stays visible to errors.Is, context.Canceled and DeadlineExceeded included.
func (p *Provider) transportError(what string, err error) error {
	return fmt.Errorf("openrouter: %s: %w", what, err)
}

// readErrorBody reads an error response's body through the bounded reader.
func readErrorBody(resp *http.Response) ([]byte, bool, error) {
	return provider.ReadResponseBodyTruncated(resp.Body, provider.MaxErrorBodyBytes)
}

// complete makes a call that does not stream, retrying as DoWithRetry
// decides from the status each attempt reports.
func (p *Provider) complete(ctx context.Context, data []byte, result *provider.Result) error {
	return provider.DoWithRetry(ctx, p.retry, func() (int, error) {
		resp, err := p.post(ctx, data, false)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, p.statusError(resp)
		}
		raw, err := provider.ReadResponseBody(resp.Body, provider.MaxResponseBytes)
		if err != nil {
			return provider.BodyErrorStatus(resp.StatusCode), p.transportError("reading the response", err)
		}
		var body completion
		if err := decode(raw, &body); err != nil {
			return provider.BodyErrorStatus(resp.StatusCode), fmt.Errorf("openrouter: the response is not JSON: %w", err)
		}
		// OpenRouter commits to 200 early and keeps the connection open while
		// the model works, so an error found later arrives in a 200's body.
		if body.Error != nil {
			e := p.apiError(http.StatusBadGateway, body.Error, false)
			return e.Status, e
		}
		if len(body.Choices) == 0 {
			return resp.StatusCode, fmt.Errorf("%w (HTTP 200): the response has no choices", ErrRequest)
		}
		choice := body.Choices[0]
		if choice.FinishReason == "error" {
			e := &APIError{Status: http.StatusBadGateway, Message: "the model's provider failed while answering",
				kind: kindFor(http.StatusBadGateway)}
			return e.Status, e
		}
		if body.Model != "" {
			result.Model = body.Model
		}
		if choice.Message.Content == "" && choice.FinishReason == "length" {
			return resp.StatusCode, emptyAnswer(result.Model)
		}
		result.Output = choice.Message.Content
		body.Usage.applyTo(result)
		return resp.StatusCode, nil
	})
}

// stream makes a streaming call. Tokens reach onToken as they arrive, so a
// failed attempt is retried only while none has: once the caller has seen
// part of an answer, starting another would hand it a second one. An error
// OpenRouter sends part-way through ends the call with that error, and a
// stream that stops before the model finished ends it with ErrStreamCut.
func (p *Provider) stream(ctx context.Context, data []byte, result *provider.Result, onToken func(string)) error {
	emitted := false
	// final turns a failure after tokens were emitted into one the retry
	// loop neither repeats nor counts against the breaker: the call cannot
	// be repeated, and the upstream did answer.
	final := func(status int) int {
		if emitted {
			return http.StatusOK
		}
		return status
	}
	return provider.DoWithRetry(ctx, p.retry, func() (int, error) {
		resp, err := p.post(ctx, data, true)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, p.statusError(resp)
		}

		// This attempt's answer. A retried attempt starts from nothing, since
		// a retry only follows one that emitted nothing.
		attempt := provider.Result{Model: result.Model}
		var out strings.Builder
		var streamErr *APIError
		finish := ""
		done, readErr := provider.ReadSSEData(resp.Body, func(payload []byte) error {
			var chunk completion
			if err := decode(payload, &chunk); err != nil {
				// Not an event this reader knows; the stream goes on.
				return nil
			}
			if chunk.Error != nil {
				streamErr = p.apiError(http.StatusBadGateway, chunk.Error, true)
				return streamErr
			}
			if chunk.Model != "" {
				attempt.Model = chunk.Model
			}
			for _, c := range chunk.Choices {
				if tok := c.Delta.Content; tok != "" {
					out.WriteString(tok)
					emitted = true
					onToken(tok)
				}
				if c.FinishReason == "error" {
					streamErr = &APIError{Status: http.StatusBadGateway, MidStream: true,
						Message: "the model's provider failed while answering", kind: kindFor(http.StatusBadGateway)}
					return streamErr
				}
				if c.FinishReason != "" {
					finish = c.FinishReason
				}
			}
			chunk.Usage.applyTo(&attempt)
			return nil
		})
		switch {
		case streamErr != nil:
			return final(streamErr.Status), streamErr
		case readErr != nil:
			return final(0), p.transportError("reading the stream", readErr)
		case !done && finish == "":
			return final(0), ErrStreamCut
		case out.Len() == 0 && finish == "length":
			return http.StatusOK, emptyAnswer(attempt.Model)
		}
		result.Model = attempt.Model
		result.Output = out.String()
		result.InputTokens, result.OutputTokens = attempt.InputTokens, attempt.OutputTokens
		result.ThinkingTokens = attempt.ThinkingTokens
		result.CostUSD, result.CostReported = attempt.CostUSD, attempt.CostReported
		return http.StatusOK, nil
	})
}

// emptyAnswer is the error for a model that stopped at the token limit before
// it wrote anything, which a reasoning model does when its thinking uses the
// whole limit. Returned as an error so the task says why, instead of looking
// like an agent that had nothing to say.
func emptyAnswer(model string) error {
	return fmt.Errorf("%w: %s used the whole token limit before writing an answer; raise the max tokens or "+
		"lower the reasoning effort", ErrRequest, quote(model))
}

// KeyInfo is what OpenRouter says about a key: its credit limit and spend, in
// US dollars.
type KeyInfo struct {
	// Limit is the key's own credit limit; nil when it has none.
	Limit *float64
	// Usage is what the key has spent.
	Usage float64
	// Remaining is what is left under Limit; nil when the key has no limit.
	Remaining *float64
	// FreeTier is true for an account that has never bought credits.
	FreeTier bool
}

// CheckKey asks OpenRouter about the provider's key (GET <base URL>/key). It
// costs nothing and needs no model, which is why `cloop doctor` uses it to
// show that the key works and the API is reachable. A key OpenRouter does not
// accept fails with an error wrapping ErrUnauthorized. The response's label
// field, which holds part of the key, is never read.
func (p *Provider) CheckKey(ctx context.Context) (*KeyInfo, error) {
	if p.relayed {
		// The key is the hub's to look after; the relay serves the run's
		// calls and nothing about the account.
		return nil, ErrRelayedKey
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/key", nil)
	if err != nil {
		return nil, fmt.Errorf("openrouter: building the request: %w", err)
	}
	p.setHeaders(req)
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, p.transportError("request failed", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, p.statusError(resp)
	}
	raw, err := provider.ReadResponseBody(resp.Body, provider.MaxErrorBodyBytes)
	if err != nil {
		return nil, p.transportError("reading the response", err)
	}
	var body struct {
		Data *struct {
			Limit          *float64 `json:"limit"`
			Usage          float64  `json:"usage"`
			LimitRemaining *float64 `json:"limit_remaining"`
			IsFreeTier     bool     `json:"is_free_tier"`
		} `json:"data"`
		Error *errorObject `json:"error"`
	}
	if err := decode(raw, &body); err != nil {
		return nil, fmt.Errorf("openrouter: the key endpoint's answer is not JSON: %w", err)
	}
	if body.Error != nil {
		return nil, p.apiError(http.StatusBadGateway, body.Error, false)
	}
	if body.Data == nil {
		return nil, errors.New("openrouter: the key endpoint's answer has no data")
	}
	return &KeyInfo{
		Limit:     body.Data.Limit,
		Usage:     body.Data.Usage,
		Remaining: body.Data.LimitRemaining,
		FreeTier:  body.Data.IsFreeTier,
	}, nil
}
