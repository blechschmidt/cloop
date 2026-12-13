package openai

import "github.com/blechschmidt/cloop/pkg/provider"

// The chat-completions wire format, shared with the providers whose APIs
// speak it too (pkg/provider/openrouter): the messages a request carries, and
// the choices and usage a response or a streamed chunk returns. Each provider
// adds its own fields around these by embedding them.

// Message is one entry of a request's messages.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Messages returns the messages for one prompt: the system prompt first when
// there is one and withSystem allows it, then the prompt as the user's.
func Messages(systemPrompt, prompt string, withSystem bool) []Message {
	msgs := make([]Message, 0, 2)
	if systemPrompt != "" && withSystem {
		msgs = append(msgs, Message{Role: "system", Content: systemPrompt})
	}
	return append(msgs, Message{Role: "user", Content: prompt})
}

// Choice is one entry of choices: Message is set in a whole response, Delta
// in a streamed chunk.
type Choice struct {
	Message      Content `json:"message"`
	Delta        Content `json:"delta"`
	FinishReason string  `json:"finish_reason"`
}

// Content is a message's or a delta's text.
type Content struct {
	Content string `json:"content"`
}

// Usage is a response's token counts.
type Usage struct {
	PromptTokens            int                      `json:"prompt_tokens"`
	CompletionTokens        int                      `json:"completion_tokens"`
	CompletionTokensDetails *CompletionTokensDetails `json:"completion_tokens_details"`
}

// CompletionTokensDetails breaks the completion tokens down.
type CompletionTokensDetails struct {
	// ReasoningTokens are the completion tokens a reasoning model spent
	// thinking before it answered.
	ReasoningTokens int `json:"reasoning_tokens"`
}

// ApplyTo copies the counts onto a provider result. A nil Usage leaves it
// as it is.
func (u *Usage) ApplyTo(r *provider.Result) {
	if u == nil || r == nil {
		return
	}
	r.InputTokens = u.PromptTokens
	r.OutputTokens = u.CompletionTokens
	if u.CompletionTokensDetails != nil {
		r.ThinkingTokens = u.CompletionTokensDetails.ReasoningTokens
	}
}
