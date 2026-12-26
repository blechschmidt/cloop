// Package anthropic provides direct access to the Anthropic Messages API.
package anthropic

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/ratelimit"
)

const (
	ProviderName   = "anthropic"
	DefaultModel   = "claude-opus-4-6"
	defaultBaseURL = "https://api.anthropic.com/v1"
	apiVersion     = "2023-06-01"
)

type Provider struct {
	APIKey  string
	BaseURL string
	client  *http.Client
}

func New(apiKey, baseURL string) *Provider {
	if apiKey == "" {
		apiKey = os.Getenv("ANTHROPIC_API_KEY")
	}
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	return &Provider{
		APIKey:  apiKey,
		BaseURL: baseURL,
		client:  provider.NewHTTPClient(),
	}
}

func (p *Provider) Name() string         { return ProviderName }
func (p *Provider) DefaultModel() string { return DefaultModel }

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// thinkingConfig is the request's thinking block: {type: "adaptive"} for the
// models from the 4.6 generation on, {type: "enabled", budget_tokens: N} for
// older ones.
type thinkingConfig struct {
	Type         string `json:"type"`
	BudgetTokens int    `json:"budget_tokens,omitempty"`
	// Display is how thinking comes back: "summarized", or empty for the
	// model's default, which from Claude Opus 4.7 on is not at all.
	Display string `json:"display,omitempty"`
}

type requestBody struct {
	Model       string          `json:"model"`
	MaxTokens   int             `json:"max_tokens"`
	System      string          `json:"system,omitempty"`
	Messages    []message       `json:"messages"`
	Stream      bool            `json:"stream,omitempty"`
	Temperature *float64        `json:"temperature,omitempty"`
	TopP        *float64        `json:"top_p,omitempty"`
	Thinking    *thinkingConfig `json:"thinking,omitempty"`
}

type contentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Thinking string `json:"thinking"`
}

type responseBody struct {
	Content []contentBlock `json:"content"`
	Usage   *struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
	Error *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

// SSE event types for streaming
type sseEvent struct {
	Type    string    `json:"type"`
	Index   int       `json:"index"`
	Delta   *sseDelta `json:"delta"`
	Usage   *sseUsage `json:"usage"`
	Message *struct {
		Usage *sseUsage `json:"usage"`
	} `json:"message"`
	// ContentBlock is present in content_block_start events and reveals the block type.
	ContentBlock *struct {
		Type string `json:"type"`
	} `json:"content_block"`
	Error *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

type sseDelta struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Thinking string `json:"thinking"`
}

type sseUsage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

func (p *Provider) Complete(ctx context.Context, prompt string, opts provider.Options) (*provider.Result, error) {
	if p.APIKey == "" {
		return nil, fmt.Errorf("anthropic: ANTHROPIC_API_KEY not set")
	}

	model := opts.Model
	if model == "" {
		model = DefaultModel
	}

	maxTokens := opts.MaxTokens
	if maxTokens == 0 {
		maxTokens = 8192
	}

	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	useStream := opts.OnToken != nil || opts.OnActivity != nil

	body := requestBody{
		Model:     model,
		MaxTokens: maxTokens,
		Messages:  []message{{Role: "user", Content: prompt}},
		Stream:    useStream,
	}
	if opts.SystemPrompt != "" {
		body.System = opts.SystemPrompt
	}
	// Extended thinking: omit temperature/top_p (incompatible with thinking
	// mode). The request shape follows the model's generation (models.go):
	// a budget_tokens block or a sampling parameter sent to a model that
	// refuses it fails every call with a 400. Without --think, the Fable
	// models and Claude Opus 5.5 and 5.6 still think, at the API's default
	// effort: thinking cannot be turned off on them.
	if opts.ExtendedThinking {
		if adaptiveThinking(model) {
			body.Thinking = &thinkingConfig{Type: "adaptive"}
		} else {
			budget := opts.ThinkingBudget
			if budget <= 0 {
				budget = 8000
			}
			body.Thinking = &thinkingConfig{Type: "enabled", BudgetTokens: budget}
		}
	} else if acceptsSampling(model) {
		body.Temperature = opts.Temperature
		body.TopP = opts.TopP
	}
	// A call somebody watches (Task 20559) asks a model that thinks for a
	// summary of it, which the newer ones otherwise leave out. That changes what
	// comes back, not how much the model thinks or what the call costs; a model
	// that would not have thought is not made to.
	if opts.OnActivity != nil && adaptiveThinking(model) && (opts.ExtendedThinking || thinksByDefault(model)) {
		body.Thinking = &thinkingConfig{Type: "adaptive", Display: "summarized"}
	}

	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}

	url := p.BaseURL + "/messages"
	start := time.Now()

	var result *provider.Result

	if useStream {
		if opts.OnToken != nil {
			result, _, err = p.completeStreaming(ctx, url, data, model, start, opts)
			return result, err
		}
		// Streamed only to be watched: a failed attempt is repeated as it is for
		// a call that does not stream, since nobody was handed part of an answer.
		err = provider.DoWithRetry(ctx, provider.RetryConfig{BreakerKey: ProviderName}, func() (status int, err error) {
			result, status, err = p.completeStreaming(ctx, url, data, model, start, opts)
			return status, err
		})
		return result, err
	}

	retryErr := provider.DoWithRetry(ctx, provider.RetryConfig{BreakerKey: ProviderName}, func() (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
		if err != nil {
			return 0, err
		}
		req.Header.Set("x-api-key", p.APIKey)
		req.Header.Set("anthropic-version", apiVersion)
		req.Header.Set("content-type", "application/json")

		resp, err := p.client.Do(req)
		if err != nil {
			return 0, fmt.Errorf("anthropic: request failed: %w", err)
		}
		defer resp.Body.Close()

		// Capture anthropic-ratelimit-* headers regardless of status code.
		ratelimit.Record(model, resp.Header)

		respData, err := provider.ReadResponseBody(resp.Body, provider.MaxResponseBytes)
		if err != nil {
			return provider.BodyErrorStatus(resp.StatusCode), fmt.Errorf("anthropic: reading response: %w", err)
		}

		var body responseBody
		if err := json.Unmarshal(respData, &body); err != nil {
			return provider.BodyErrorStatus(resp.StatusCode), fmt.Errorf("anthropic: parsing response: %w", err)
		}

		if body.Error != nil {
			return resp.StatusCode, fmt.Errorf("anthropic API error (%s): %s", body.Error.Type, body.Error.Message)
		}

		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, fmt.Errorf("anthropic: HTTP %d: %s", resp.StatusCode, string(respData))
		}

		var output string
		var thinkingText string
		for _, c := range body.Content {
			switch c.Type {
			case "text":
				output += c.Text
			case "thinking":
				thinkingText += c.Thinking
			}
		}
		result = &provider.Result{
			Output:         output,
			Duration:       time.Since(start),
			Provider:       ProviderName,
			Model:          model,
			ThinkingTokens: len([]rune(thinkingText)) / 4,
		}
		if body.Usage != nil {
			result.InputTokens = body.Usage.InputTokens
			result.OutputTokens = body.Usage.OutputTokens
		}
		return resp.StatusCode, nil
	})
	return result, retryErr
}

// streamErrorStatus is the HTTP status the API answers with for an error it
// sent inside a stream instead.
func streamErrorStatus(kind string) int {
	switch kind {
	case "overloaded_error":
		return 529
	case "rate_limit_error":
		return http.StatusTooManyRequests
	case "api_error":
		return http.StatusInternalServerError
	}
	return http.StatusBadRequest
}

// completeStreaming makes a streaming call, passing the text to opts.OnToken
// and the text and thinking to opts.OnActivity, whichever are set. The status
// is the one DoWithRetry decides a retry by.
func (p *Provider) completeStreaming(ctx context.Context, url string, data []byte, model string, start time.Time, opts provider.Options) (*provider.Result, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("x-api-key", p.APIKey)
	req.Header.Set("anthropic-version", apiVersion)
	req.Header.Set("content-type", "application/json")
	req.Header.Set("accept", "text/event-stream")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("anthropic: request failed: %w", err)
	}
	defer resp.Body.Close()

	// Capture anthropic-ratelimit-* headers regardless of status code.
	ratelimit.Record(model, resp.Header)

	if resp.StatusCode != http.StatusOK {
		body, _, _ := provider.ReadResponseBodyTruncated(resp.Body, provider.MaxErrorBodyBytes)
		var errResp responseBody
		if jsonErr := json.Unmarshal(body, &errResp); jsonErr == nil && errResp.Error != nil {
			return nil, resp.StatusCode, fmt.Errorf("anthropic API error (%s): %s", errResp.Error.Type, errResp.Error.Message)
		}
		return nil, resp.StatusCode, fmt.Errorf("anthropic: HTTP %d: %s", resp.StatusCode, string(body))
	}

	var sb strings.Builder
	var thinkingSb strings.Builder
	var inputTokens, outputTokens int
	// Track which content block type is currently streaming.
	// Blocks are indexed; we detect type from content_block_start events.
	currentBlockIsThinking := false
	// ended says that the message did, not only the connection.
	ended := false

	// shown is the kind of the stretch being shown, until it ends.
	var shown provider.ActivityKind
	show := func(kind provider.ActivityKind, text string, end bool) {
		if opts.OnActivity == nil || (text == "" && !end) {
			return
		}
		opts.OnActivity(provider.Activity{Kind: kind, Text: text, End: end})
		if shown = kind; end {
			shown = ""
		}
	}
	say := func(token string) {
		sb.WriteString(token)
		if opts.OnToken != nil {
			opts.OnToken(token)
		}
		show(provider.ActivityText, token, false)
	}
	think := func(text string) {
		thinkingSb.WriteString(text)
		show(provider.ActivityThinking, text, false)
	}

	scanner := provider.NewStreamScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := strings.TrimPrefix(line, "data: ")
		if payload == "[DONE]" {
			ended = true
			break
		}

		var event sseEvent
		if err := json.Unmarshal([]byte(payload), &event); err != nil {
			continue
		}

		if event.Error != nil {
			return nil, streamErrorStatus(event.Error.Type), fmt.Errorf("anthropic stream error (%s): %s", event.Error.Type, event.Error.Message)
		}

		switch event.Type {
		case "message_start":
			if event.Message != nil && event.Message.Usage != nil {
				inputTokens = event.Message.Usage.InputTokens
			}
		case "content_block_start":
			// Detect block type from the content_block field in the event.
			currentBlockIsThinking = event.ContentBlock != nil && event.ContentBlock.Type == "thinking"
		case "content_block_delta":
			if event.Delta != nil {
				switch event.Delta.Type {
				case "text_delta":
					say(event.Delta.Text)
				case "thinking_delta":
					think(event.Delta.Thinking)
				default:
					if currentBlockIsThinking && event.Delta.Thinking != "" {
						think(event.Delta.Thinking)
					} else if !currentBlockIsThinking && event.Delta.Text != "" {
						say(event.Delta.Text)
					}
				}
			}
		case "content_block_stop":
			if shown != "" {
				show(shown, "", true)
			}
		case "message_delta":
			// It comes after the last block, with why the message stopped.
			ended = true
			if event.Usage != nil {
				outputTokens = event.Usage.OutputTokens
			}
		case "message_stop":
			ended = true
		}
	}

	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, resp.StatusCode, fmt.Errorf("anthropic: stream event exceeded %d-byte cap: %w", provider.MaxStreamLineBytes, err)
		}
		return nil, 0, fmt.Errorf("anthropic: reading stream: %w", err)
	}
	if !ended {
		// Part of an answer, which must not pass for one. A gateway that gives
		// up on the API closes the connection as if all had been said.
		return nil, 0, errors.New("anthropic: the stream ended before the message did")
	}

	thinkingText := thinkingSb.String()
	if opts.OnActivity != nil && omitsThinkingText(model) {
		// A summary asked for only to be shown: unwatched, this model returns
		// none, and what is counted must not depend on who is watching.
		thinkingText = ""
	}
	return &provider.Result{
		Output:         sb.String(),
		Duration:       time.Since(start),
		Provider:       ProviderName,
		Model:          model,
		InputTokens:    inputTokens,
		OutputTokens:   outputTokens,
		ThinkingTokens: len([]rune(thinkingText)) / 4,
	}, resp.StatusCode, nil
}
