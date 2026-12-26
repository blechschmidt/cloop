package openai

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/blechschmidt/cloop/pkg/provider"
)

// TestWatchingShowsAnAnswerThatStreams (Task 20559): what a caller takes token
// by token is shown to whoever watches too.
func TestWatchingShowsAnAnswerThatStreams(t *testing.T) {
	_, p := makeServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(`data: {"choices":[{"delta":{"content":"Hel"}}]}` + "\n\n" +
			`data: {"choices":[{"delta":{"content":"lo"},"finish_reason":"stop"}]}` + "\n\n" + "data: [DONE]\n\n"))
	})
	var tokens []string
	var shown []provider.Activity
	res, err := p.Complete(context.Background(), "hi", provider.Options{
		OnToken:    func(s string) { tokens = append(tokens, s) },
		OnActivity: func(a provider.Activity) { shown = append(shown, a) },
	})
	if err != nil {
		t.Fatal(err)
	}
	text := provider.ActivityText
	if want := []provider.Activity{{Kind: text, Text: "Hel"}, {Kind: text, Text: "lo"}}; !slices.Equal(shown, want) {
		t.Errorf("shown %+v, want %+v", shown, want)
	}
	if res.Output != "Hello" || !slices.Equal(tokens, []string{"Hel", "lo"}) {
		t.Errorf("output %q, tokens %q", res.Output, tokens)
	}
}

// TestWatchingAloneDoesNotStream: OpenAI returns no reasoning to show, and a
// streamed answer comes without the token counts the budgets are kept by. So a
// call that is only watched is made as it always was.
func TestWatchingAloneDoesNotStream(t *testing.T) {
	_, p := makeServer(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["stream"] == true {
			t.Error("the call streamed")
		}
		successHandler("Hello", 4, 2)(w, r)
	})
	res, err := p.Complete(context.Background(), "hi", provider.Options{
		OnActivity: func(a provider.Activity) { t.Errorf("shown %+v", a) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Output != "Hello" || res.InputTokens != 4 || res.OutputTokens != 2 {
		t.Errorf("result = %+v", res)
	}
}
