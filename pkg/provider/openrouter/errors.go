package openrouter

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/blechschmidt/cloop/pkg/redact"
)

// Errors an OpenRouter call fails with. A failed call's error wraps one of
// them, so a caller can tell them apart with errors.Is; *APIError carries the
// details. The retry loop decides from the HTTP status, which keeps its usual
// meaning: 408, 429, 502 and 503 are retried and count against the circuit
// breaker, while 401, 402 and 403 are neither, since another attempt meets the
// same refusal.
var (
	// ErrNoAPIKey is a provider built with no key in its settings or the
	// environment.
	ErrNoAPIKey = errors.New("openrouter: no API key: set openrouter.api_key, or OPENROUTER_API_KEY or " +
		"CLOOP_OPENROUTER_API_KEY in the environment")
	// ErrNoModel is a call that names no model, from a provider whose
	// settings name none either.
	ErrNoModel = errors.New("openrouter: no model: set openrouter.model to a model slug such as " +
		"anthropic/claude-opus-5.5, or name one for the call")
	// ErrUnauthorized is HTTP 401: the key is wrong, disabled or expired.
	ErrUnauthorized = errors.New("openrouter: the API key was refused")
	// ErrOutOfCredits is HTTP 402: the account, or the key's own limit, has
	// no credit left for the request.
	ErrOutOfCredits = errors.New("openrouter: out of credits")
	// ErrRefused is HTTP 403: moderation flagged the input, or a guardrail or
	// budget on the key refused the request.
	ErrRefused = errors.New("openrouter: the request was refused")
	// ErrTimeout is HTTP 408: the request took too long to start.
	ErrTimeout = errors.New("openrouter: the request timed out")
	// ErrRateLimited is HTTP 429.
	ErrRateLimited = errors.New("openrouter: rate limited")
	// ErrUnavailable is HTTP 502 or 503: the model's provider is down or sent
	// an answer OpenRouter could not use, or no provider meets the routing
	// preferences.
	ErrUnavailable = errors.New("openrouter: no provider could serve the request")
	// ErrRequest is any other error OpenRouter answered with.
	ErrRequest = errors.New("openrouter: the request failed")
	// ErrStreamCut is a stream that ended before the model finished.
	ErrStreamCut = errors.New("openrouter: the stream ended before the model finished")
	// ErrRelayedKey is CheckKey on a provider that reaches OpenRouter through
	// the hub's model relay (Task 20550): the key is on the hub, and the
	// relay answers a run's calls, not questions about the account.
	ErrRelayedKey = errors.New("openrouter: this run reaches OpenRouter through the hub's model relay, " +
		"which holds the key; ask the hub about it")
)

// APIError is an error OpenRouter answered a request with: a status other
// than 200, an error object in a 200's body, or one sent part-way through a
// stream.
type APIError struct {
	// Status is the HTTP status the error stands for. For an error in a 200's
	// body or in a stream it is the error object's code, or 502 when that is
	// not a status.
	Status int
	// Code is the error object's code when it is a word rather than a status,
	// such as "server_error".
	Code string
	// Message is OpenRouter's message, with credentials removed and cut to a
	// line.
	Message string
	// Reasons are what moderation flagged, for a 403.
	Reasons []string
	// Provider names the upstream provider that failed, when OpenRouter says.
	Provider string
	// MidStream is true for an error sent after a stream had started.
	MidStream bool

	kind error
}

// Error says what failed, then what to do about it, then what OpenRouter
// said. The advice comes before OpenRouter's message, which can run to a few
// hundred characters: a failed task's note keeps only the first 200 of an
// error, and "add credits at …" is the part a person needs.
func (e *APIError) Error() string {
	var b strings.Builder
	b.WriteString(e.kind.Error())
	if e.MidStream {
		b.WriteString(" part-way through the stream")
	}
	fmt.Fprintf(&b, " (HTTP %d", e.Status)
	if e.Code != "" {
		b.WriteString(", " + e.Code)
	}
	b.WriteString(")")
	if len(e.Reasons) > 0 {
		b.WriteString("; flagged for " + strings.Join(e.Reasons, ", "))
	}
	if e.Provider != "" {
		b.WriteString("; provider " + e.Provider)
	}
	hint := hintFor(e.Status, len(e.Reasons) > 0)
	if hint != "" {
		b.WriteString(" — " + hint)
	}
	if e.Message != "" {
		if hint != "" {
			b.WriteString(". OpenRouter said: ")
		} else {
			b.WriteString(": ")
		}
		b.WriteString(e.Message)
	}
	return b.String()
}

// Unwrap returns the sentinel for the status, so errors.Is(err,
// ErrOutOfCredits) holds for a 402.
func (e *APIError) Unwrap() error { return e.kind }

// kindFor maps an HTTP status to the error it wraps.
func kindFor(status int) error {
	switch status {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusPaymentRequired:
		return ErrOutOfCredits
	case http.StatusForbidden:
		return ErrRefused
	case http.StatusRequestTimeout:
		return ErrTimeout
	case http.StatusTooManyRequests:
		return ErrRateLimited
	case http.StatusBadGateway, http.StatusServiceUnavailable:
		return ErrUnavailable
	}
	return ErrRequest
}

// hintFor says what to do about an error, where there is something to do.
func hintFor(status int, flagged bool) string {
	switch status {
	case http.StatusUnauthorized:
		return "check openrouter.api_key or OPENROUTER_API_KEY; the key may have been disabled or deleted"
	case http.StatusPaymentRequired:
		return "add credits at https://openrouter.ai/settings/credits or raise the key's credit limit"
	case http.StatusForbidden:
		if flagged {
			return "the model's provider moderates its input; rephrase the task or choose another model"
		}
		return "a guardrail or budget on the key refused it; check the key's settings on openrouter.ai"
	case http.StatusNotFound:
		return "check the model slug; https://openrouter.ai/models lists them"
	case http.StatusServiceUnavailable:
		return "no provider meets openrouter.provider_prefs; relax only, ignore, data_collection, zdr or " +
			"max_price, or add fallback models"
	}
	return ""
}

// errorObject is the error object OpenRouter answers with:
// {"error": {"code": 402, "message": "…", "metadata": {…}}}. code is a number,
// but a string on some streamed errors, and metadata's shape depends on the
// error, so both are read leniently.
type errorObject struct {
	Code     json.RawMessage `json:"code"`
	Message  string          `json:"message"`
	Metadata json.RawMessage `json:"metadata"`
}

// status returns the HTTP status the code stands for, and the code itself
// when it is a word. A missing or out-of-range code stands for fallback.
func (e *errorObject) status(fallback int) (int, string) {
	raw := strings.TrimSpace(string(e.Code))
	if raw == "" || raw == "null" {
		return fallback, ""
	}
	if n, err := strconv.ParseFloat(raw, 64); err == nil {
		if n >= 400 && n <= 599 && n == float64(int(n)) {
			return int(n), ""
		}
		return fallback, ""
	}
	var word string
	if json.Unmarshal(e.Code, &word) == nil {
		if n, err := strconv.Atoi(word); err == nil && n >= 400 && n <= 599 {
			return n, ""
		}
		return fallback, word
	}
	return fallback, ""
}

// meta returns one field of the metadata, nil when the metadata is not an
// object or lacks it.
func (e *errorObject) meta(key string) json.RawMessage {
	var fields map[string]json.RawMessage
	if len(e.Metadata) == 0 || json.Unmarshal(e.Metadata, &fields) != nil {
		return nil
	}
	return fields[key]
}

// metaString reads a string field of the metadata, "" when it is absent or
// not a string.
func (e *errorObject) metaString(key string) string {
	var s string
	if raw := e.meta(key); raw != nil && json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

// metaStrings reads a list of strings from the metadata.
func (e *errorObject) metaStrings(key string) []string {
	var out []string
	if raw := e.meta(key); raw != nil && json.Unmarshal(raw, &out) == nil {
		return out
	}
	return nil
}

// apiError builds the error for an error object. fallback is the status to
// report when the object's code is not one: the response's own status for a
// non-200, or 502 for an error carried by a 200 or a stream, which is the
// upstream failing after OpenRouter answered.
func (p *Provider) apiError(fallback int, e *errorObject, midStream bool) *APIError {
	status, word := e.status(fallback)
	out := &APIError{
		Status:    status,
		Code:      p.clean(word, 40),
		Message:   p.clean(e.Message, maxMessageLen),
		Provider:  p.clean(e.metaString("provider_name"), 60),
		MidStream: midStream,
		kind:      kindFor(status),
	}
	for _, r := range e.metaStrings("reasons") {
		if len(out.Reasons) == 8 {
			break
		}
		if r = p.clean(r, 60); r != "" {
			out.Reasons = append(out.Reasons, r)
		}
	}
	return out
}

// statusError builds the error for a response whose status is not 200. The
// body is read through the bounded error-body reader; a body that is not
// OpenRouter's error object (an HTML page from a proxy in front of it) is
// quoted, cut short.
func (p *Provider) statusError(resp *http.Response) *APIError {
	raw, _, _ := readErrorBody(resp)
	var body struct {
		Error *errorObject `json:"error"`
	}
	if decode(raw, &body) == nil && body.Error != nil {
		return p.apiError(resp.StatusCode, body.Error, false)
	}
	return &APIError{
		Status:  resp.StatusCode,
		Message: p.clean(string(raw), maxBodyQuote),
		kind:    kindFor(resp.StatusCode),
	}
}

// Lengths a message keeps of what OpenRouter sent.
const (
	maxMessageLen = 400
	maxBodyQuote  = 200
)

// clean makes text from a response fit for an error message: the provider's
// own key and anything else shaped like a credential removed, control
// characters and line breaks folded into spaces, and the result cut to max
// bytes. OpenRouter has no reason to echo a key, and a proxy in front of it
// has no reason not to.
func (p *Provider) clean(s string, max int) string {
	if s == "" {
		return ""
	}
	if p != nil && p.apiKey != "" {
		s = strings.ReplaceAll(s, p.apiKey, redact.Marker)
	}
	s = redact.Scrub(s)
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		cut := max
		for cut > 0 && !utf8Start(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

// utf8Start reports whether b begins a UTF-8 sequence, so a cut never splits
// a character.
func utf8Start(b byte) bool { return b&0xC0 != 0x80 }
