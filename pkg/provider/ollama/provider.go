// Package ollama provides access to locally running Ollama models.
package ollama

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/provider"
)

const (
	ProviderName   = "ollama"
	DefaultModel   = "llama3.2"
	defaultBaseURL = "http://localhost:11434"
)

type Provider struct {
	BaseURL string
	client  *http.Client
}

func New(baseURL string) *Provider {
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	return &Provider{
		BaseURL: baseURL,
		client:  provider.NewHTTPClient(),
	}
}

func (p *Provider) Name() string         { return ProviderName }
func (p *Provider) DefaultModel() string { return DefaultModel }

type ollamaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type requestBody struct {
	Model    string          `json:"model"`
	Messages []ollamaMessage `json:"messages"`
	Stream   bool            `json:"stream"`
	Options  *ollamaOptions  `json:"options,omitempty"`
}

type ollamaOptions struct {
	NumPredict  int      `json:"num_predict,omitempty"`
	Temperature *float64 `json:"temperature,omitempty"`
	TopP        *float64 `json:"top_p,omitempty"`
}

type responseBody struct {
	Message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
		// Thinking is a reasoning model's, before its answer.
		Thinking string `json:"thinking"`
	} `json:"message"`
	Error           string `json:"error"`
	Done            bool   `json:"done"`
	PromptEvalCount int    `json:"prompt_eval_count"`
	EvalCount       int    `json:"eval_count"`
}

func (p *Provider) Complete(ctx context.Context, prompt string, opts provider.Options) (*provider.Result, error) {
	model := opts.Model
	if model == "" {
		model = DefaultModel
	}

	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	messages := []ollamaMessage{}
	if opts.SystemPrompt != "" {
		messages = append(messages, ollamaMessage{Role: "system", Content: opts.SystemPrompt})
	}
	messages = append(messages, ollamaMessage{Role: "user", Content: prompt})

	// Streamed for a caller that takes the answer as it is written, or for
	// people watching the model think (Task 20559).
	useStream := opts.OnToken != nil || opts.OnActivity != nil

	reqBody := requestBody{
		Model:    model,
		Messages: messages,
		Stream:   useStream,
	}
	if opts.MaxTokens > 0 || opts.Temperature != nil || opts.TopP != nil {
		reqBody.Options = &ollamaOptions{
			NumPredict:  opts.MaxTokens,
			Temperature: opts.Temperature,
			TopP:        opts.TopP,
		}
	}

	data, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	url := p.BaseURL + "/api/chat"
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
		req.Header.Set("Content-Type", "application/json")

		resp, err := p.client.Do(req)
		if err != nil {
			return 0, fmt.Errorf("ollama: request failed (is ollama running at %s?): %w", p.BaseURL, err)
		}
		defer resp.Body.Close()

		respData, err := provider.ReadResponseBody(resp.Body, provider.MaxResponseBytes)
		if err != nil {
			return provider.BodyErrorStatus(resp.StatusCode), fmt.Errorf("ollama: reading response: %w", err)
		}

		var body responseBody
		if err := json.Unmarshal(respData, &body); err != nil {
			return provider.BodyErrorStatus(resp.StatusCode), fmt.Errorf("ollama: parsing response: %w", err)
		}

		if body.Error != "" {
			return resp.StatusCode, fmt.Errorf("ollama error: %s", body.Error)
		}

		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, fmt.Errorf("ollama: HTTP %d: %s", resp.StatusCode, string(respData))
		}

		result = &provider.Result{
			Output:       body.Message.Content,
			Duration:     time.Since(start),
			Provider:     ProviderName,
			Model:        model,
			InputTokens:  body.PromptEvalCount,
			OutputTokens: body.EvalCount,
		}
		return resp.StatusCode, nil
	})
	return result, retryErr
}

// completeStreaming uses Ollama's newline-delimited JSON streaming, passing the
// answer to opts.OnToken and the answer and the thinking before it to
// opts.OnActivity, whichever are set. The status is the one DoWithRetry decides
// a retry by.
func (p *Provider) completeStreaming(ctx context.Context, url string, data []byte, model string, start time.Time, opts provider.Options) (*provider.Result, int, error) {
	onToken := opts.StreamText()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("ollama: request failed (is ollama running at %s?): %w", p.BaseURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _, _ := provider.ReadResponseBodyTruncated(resp.Body, provider.MaxErrorBodyBytes)
		return nil, resp.StatusCode, fmt.Errorf("ollama: HTTP %d: %s", resp.StatusCode, string(body))
	}

	var sb strings.Builder
	var inputTokens, outputTokens int
	done := false

	scanner := provider.NewStreamScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var chunk responseBody
		if err := json.Unmarshal(line, &chunk); err != nil {
			continue
		}

		if chunk.Error != "" {
			return nil, resp.StatusCode, fmt.Errorf("ollama error: %s", chunk.Error)
		}

		if thought := chunk.Message.Thinking; thought != "" && opts.OnActivity != nil {
			opts.OnActivity(provider.Activity{Kind: provider.ActivityThinking, Text: thought})
		}
		token := chunk.Message.Content
		if token != "" {
			sb.WriteString(token)
			onToken(token)
		}

		if chunk.Done {
			inputTokens = chunk.PromptEvalCount
			outputTokens = chunk.EvalCount
			done = true
			break
		}
	}

	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, resp.StatusCode, fmt.Errorf("ollama: stream event exceeded %d-byte cap: %w", provider.MaxStreamLineBytes, err)
		}
		return nil, 0, fmt.Errorf("ollama: reading stream: %w", err)
	}
	if !done {
		// Ollama marks its last chunk. Without the mark this is part of an
		// answer, which must not pass for one.
		return nil, 0, errors.New("ollama: the stream ended before the answer did")
	}

	return &provider.Result{
		Output:       sb.String(),
		Duration:     time.Since(start),
		Provider:     ProviderName,
		Model:        model,
		InputTokens:  inputTokens,
		OutputTokens: outputTokens,
	}, resp.StatusCode, nil
}
