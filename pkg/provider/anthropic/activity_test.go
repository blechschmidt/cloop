package anthropic

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/blechschmidt/cloop/pkg/provider"
)

// thinkingStream answers with a stretch of thinking and one of text.
func thinkingStream(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, ev := range []string{
		`{"type":"message_start","message":{"usage":{"input_tokens":12}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"thinking"}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"The label is "}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"wrong."}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"c2ln"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"text"}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Draw from "}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Mixed."}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"message_delta","usage":{"output_tokens":34}}`,
		`{"type":"message_stop"}`,
	} {
		fmt.Fprintf(w, "data: %s\n\n", ev)
	}
}

// TestAWatchedCallShowsThinking (Task 20559): pieces as they are written, in
// order, and the result an unwatched call returns.
func TestAWatchedCallShowsThinking(t *testing.T) {
	_, p := makeServer(t, func(w http.ResponseWriter, r *http.Request) { thinkingStream(w) })
	var got []provider.Activity
	res, err := p.Complete(context.Background(), "which box?", provider.Options{Model: "claude-opus-5-5",
		OnActivity: func(a provider.Activity) { got = append(got, a) }})
	if err != nil {
		t.Fatal(err)
	}
	think, text := provider.ActivityThinking, provider.ActivityText
	want := []provider.Activity{
		{Kind: think, Text: "The label is "}, {Kind: think, Text: "wrong."}, {Kind: think, End: true},
		{Kind: text, Text: "Draw from "}, {Kind: text, Text: "Mixed."}, {Kind: text, End: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("shown %+v\nwant %+v", got, want)
	}
	if res.Output != "Draw from Mixed." || res.InputTokens != 12 || res.OutputTokens != 34 {
		t.Errorf("result = %+v", res)
	}
	if res.ThinkingTokens != 0 {
		t.Errorf("ThinkingTokens = %d: a summary asked for to be shown was counted, on top of output tokens that include it", res.ThinkingTokens)
	}
}

// TestWatchingAsksForASummaryAndNothingElse: only a model that thinks anyway is
// asked for the text of it, and an unwatched request is what it always was.
func TestWatchingAsksForASummaryAndNothingElse(t *testing.T) {
	type thinking = map[string]any
	for _, tc := range []struct {
		name  string
		model string
		think bool
		watch bool
		want  any
	}{
		{"thinks by default", "claude-opus-5-6", false, true, thinking{"type": "adaptive", "display": "summarized"}},
		{"thinks by default, unwatched", "claude-opus-5-6", false, false, nil},
		{"fable", "claude-fable-5-2", false, true, thinking{"type": "adaptive", "display": "summarized"}},
		{"told to think", "claude-opus-4-8", true, true, thinking{"type": "adaptive", "display": "summarized"}},
		{"told to think, unwatched", "claude-opus-4-8", true, false, thinking{"type": "adaptive"}},
		{"would not think", "claude-opus-4-8", false, true, nil},
		{"has a budget", "claude-haiku-4-5", true, true, thinking{"type": "enabled", "budget_tokens": 8000.0}},
		{"a gateway's own name", "our-model", false, true, nil},
	} {
		var body map[string]any
		_, p := makeServer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["stream"] == true {
				thinkingStream(w)
				return
			}
			successHandler("ok", 1, 1)(w, r)
		})
		opts := provider.Options{Model: tc.model, ExtendedThinking: tc.think}
		if tc.watch {
			opts.OnActivity = func(provider.Activity) {}
		}
		if _, err := p.Complete(context.Background(), "p", opts); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !reflect.DeepEqual(body["thinking"], tc.want) {
			t.Errorf("%s: thinking = %v, want %v", tc.name, body["thinking"], tc.want)
		}
		if streamed := body["stream"] == true; streamed != tc.watch {
			t.Errorf("%s: stream = %v", tc.name, body["stream"])
		}
	}
}

// TestAWatchedCallIsRetried: streaming is how it is watched, not a reason for
// an overloaded API to fail it where the same call unwatched would be repeated.
func TestAWatchedCallIsRetried(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(w http.ResponseWriter)
	}{
		{"refused", func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }},
		{"broken off", func(w http.ResponseWriter) {
			fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"half \"}}\n\n"+
				"data: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"Internal server error\"}}\n\n")
		}},
		{"cut short", func(w http.ResponseWriter) {
			fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"half \"}}\n\n")
		}},
	} {
		provider.GetBreaker(ProviderName).Reset()
		var calls atomic.Int32
		_, p := makeServer(t, func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				tc.fail(w)
				return
			}
			thinkingStream(w)
		})
		var said strings.Builder
		res, err := p.Complete(context.Background(), "p", provider.Options{OnActivity: func(a provider.Activity) { said.WriteString(a.Text) }})
		if err != nil || res.Output != "Draw from Mixed." {
			t.Errorf("%s: %+v, %v", tc.name, res, err)
		}
		if calls.Load() != 2 {
			t.Errorf("%s: %d calls, want 2", tc.name, calls.Load())
		}
	}
}

// TestAStreamThatIsCutShortIsAnError: whoever takes the answer token by token has
// part of one, and is told so instead of being handed it as the whole.
func TestAStreamThatIsCutShortIsAnError(t *testing.T) {
	_, p := makeServer(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"half \"}}\n\n")
	})
	var tokens strings.Builder
	res, err := p.Complete(context.Background(), "p", provider.Options{OnToken: func(s string) { tokens.WriteString(s) }})
	if err == nil || !strings.Contains(err.Error(), "ended before the message did") {
		t.Errorf("Complete = %+v, %v", res, err)
	}
	if tokens.String() != "half " {
		t.Errorf("tokens %q", tokens.String())
	}
}
